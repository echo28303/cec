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
fn only(s: &State) -> Id {
    let ids = s.pool_ids();
    assert_eq!(ids.len(), 1);
    ids[0]
}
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
    FIXTURE.get_or_init(|| build_fixture(0))
}
fn build_fixture(rate: u32) -> Fixture {
    build_fixture_sized(rate, false)
}
fn build_fixture_sized(rate: u32, small: bool) -> Fixture {
    build_fixture_count(rate, small, 1)
}
fn build_fixture_count(rate: u32, small: bool, count: usize) -> Fixture {
    build_fixture_count_mode(rate, small, count, false)
}
fn build_fixture_count_mode(rate: u32, small: bool, count: usize, inactive_core: bool) -> Fixture {
    build_fixture_schedule(
        rate,
        small,
        count,
        inactive_core,
        2,
        gp::Schedule {
            origin_height: 10,
            interval_blocks: 172800,
        },
    )
}
fn build_fixture_schedule(
    rate: u32,
    small: bool,
    count: usize,
    inactive_core: bool,
    protocol_minimum: u64,
    schedule: gp::Schedule,
) -> Fixture {
    build_fixture_schedule_policy(
        rate,
        small,
        count,
        inactive_core,
        protocol_minimum,
        schedule,
        resource_policy(),
    )
}
fn build_fixture_schedule_policy(
    rate: u32,
    small: bool,
    count: usize,
    inactive_core: bool,
    protocol_minimum: u64,
    schedule: gp::Schedule,
    selected_policy: cec_nam::fees::ResourcePolicy,
) -> Fixture {
    build_fixture_schedule_policy_with_rates(
        rate,
        small,
        count,
        inactive_core,
        protocol_minimum,
        schedule,
        selected_policy,
        None,
    )
}
fn build_fixture_schedule_policy_with_rates(
    rate: u32,
    small: bool,
    count: usize,
    inactive_core: bool,
    protocol_minimum: u64,
    schedule: gp::Schedule,
    selected_policy: cec_nam::fees::ResourcePolicy,
    uniform_rate: Option<u32>,
) -> Fixture {
    let proof = nam_artifacts().identity();
    let policy = selected_policy.id().unwrap();
    let network = [43; 32];
    let t = gp::TRILLION;
    let owners = [77, 88, 44].map(|n| FieldBytes::from_field(note::owner_hash(scalar(n).field())));
    let finalizer = SigningKey::from_bytes(&[51; 32]);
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
            protocol_self_bond_minimum: protocol_minimum,
            schedule,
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
    let mut ids = Vec::new();
    for i in 0..count {
        let admin = SigningKey::from_bytes(&[52 + i as u8 * 2; 32]);
        let consensus = SigningKey::from_bytes(&[53 + i as u8 * 2; 32]);
        let local_rate = uniform_rate.unwrap_or_else(|| {
            if count == 1 {
                rate
            } else if count == 33 && i == 0 {
                100_000
            } else {
                [0, 100_000, 1_000_000][i % 3]
            }
        });
        let registration = gp::Registration {
            pool: gp::stable_pool_id(network, admin.verifying_key().to_bytes()),
            operator: admin.verifying_key().to_bytes(),
            consensus: consensus.verifying_key().to_bytes(),
            financial_owner: owners[0],
            initial_commission: local_rate,
            commission: local_rate,
            maximum_commission: local_rate,
            self_bond_minimum: 1,
            metadata: String::new(),
            sequence: 0,
            paused: count == 5 && i == 4,
            retired: false,
        };
        ids.push(registration.pool);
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
    }
    plan.registrations.sort_by_key(|r| r.registration.pool);
    let ic = plan
        .instruction_context(&allocation_state, proof, policy)
        .unwrap();
    let artifacts = gp::OwnerArtifacts::derive().unwrap();
    for (ordinal, amount, role, secret) in [
        (0, if small { 3 } else { 3 * t }, Role::SelfBond, 77),
        (
            2,
            if count == 33 {
                40
            } else if small {
                1
            } else {
                t
            },
            Role::Delegation,
            44,
        ),
    ] {
        let instruction = gp::Instruction {
            allocation: gp::AllocationKey {
                asset: NATIVE,
                ordinal,
            },
            revision: 1,
            legs: if role == Role::SelfBond {
                let mut legs = ids
                    .iter()
                    .enumerate()
                    .map(|(i, id)| gp::Leg {
                        pool: *id,
                        amount: if count == 1 {
                            amount
                        } else {
                            if count == 5 && i == 3 && !inactive_core {
                                1
                            } else {
                                ((3 + i) as u64).max(protocol_minimum)
                            }
                        },
                        role,
                    })
                    .collect::<Vec<_>>();
                legs.sort_by_key(|l| l.pool);
                legs
            } else {
                let mut legs = vec![gp::Leg {
                    pool: ids[0],
                    amount,
                    role,
                }];
                if count == 5 {
                    for id in &ids[3..] {
                        legs.push(gp::Leg {
                            pool: *id,
                            amount: 1,
                            role,
                        });
                    }
                }
                if count == 33 {
                    for id in &ids[1..] {
                        legs.push(gp::Leg {
                            pool: *id,
                            amount: 1,
                            role,
                        });
                    }
                }
                legs.sort_by_key(|l| l.pool);
                legs
            },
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
    let bytes = genesis::build_partitioned(&gc, proof, policy, &plan.encode().unwrap()).unwrap();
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
        protocol_minimum,
        trust_seconds: 5,
        evidence_seconds: 6,
        unbonding_seconds: 7,
        local_profile: if inactive_core {
            reserve_core_profile()
        } else if rate == 0 && count == 1 {
            cec_core::pndr_s28_capacity::DposI5Local::identity()
        } else {
            commission_core_profile()
        },
    };
    Fixture {
        state: State::initialize(&genesis, &trust, config).unwrap(),
        trust,
        delegator,
    }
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
    // COMPONENT DATA: retain both the distinct synthetic SHARE source and
    // Reserved append, matching the genuine common evaluator's count invariant.
    s.commitments.push(scalar(200));
    s.commitments.push(scalar(201));
    s.spent.insert(id);
    s.requests.insert(
        id,
        scheduler::Request {
            mode: scheduler::RequestMode::Fixed,
            statement: [82; 32],
            pending,
            requested_height: s.height.max(s.config.initial_height),
            requested_seconds: s.height.max(s.config.initial_height),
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
    assert_eq!(r.pending.units.get(), u128::from(500_000_000_000 * Q + 1));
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
    let quote = s.pools[&only(&s)].pool;
    let units = s.requests[&id].pending.units;
    let expected = quote.exit(units).unwrap();
    let begun = s
        .begin_finalized(242, 242, 0, [22; 32], [99; 32], &[])
        .unwrap();
    assert_eq!(begun.exits, vec![id]);
    assert_eq!(s.pools[&only(&s)].pool, expected.0);
    assert_eq!(s.pools[&only(&s)].held, expected.1);
    assert!(s.encode().is_err());
    s.finish_finalized(4_000_000, 7).unwrap();
    let result = s.result(id).unwrap().clone();
    assert_eq!(result.quote_backing, quote.backing);
    assert_eq!(result.metadata.maturity_seconds, 249);
    assert_eq!(
        s.pools[&only(&s)].pool.backing,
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
    // A complete historical S08 extension wrapper cannot be reinterpreted as
    // main's newer staking body, even when its permit is canonical and valid.
    let permit_raw = cec_core::pndr_swaps_s08_extension::approved_permit_bytes().unwrap();
    let permit =
        cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension::verify(&permit_raw)
            .unwrap();
    let mut old_extension = b"CECSTK\x10\x00".to_vec();
    old_extension.extend(permit.identity());
    old_extension.extend((permit_raw.len() as u32).to_le_bytes());
    old_extension.extend(&permit_raw);
    old_extension.extend(&bytes[8..]);
    assert!(matches!(
        State::decode(&f.state.genesis, &f.trust, s.config, &old_extension),
        Err(Reject::Encoding)
    ));
    // Version refusal precedes any NAM/body interpretation at the probe too.
    assert!(matches!(
        State::decode_operational_data(&[], &old_extension),
        Err(Reject::Encoding)
    ));
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(State::decode(&f.state.genesis, &f.trust, s.config, &trailing).is_err());
    let mut version = bytes.clone();
    version[6] = 1;
    assert!(State::decode(&f.state.genesis, &f.trust, s.config, &version).is_err());
    for n in [0, 8, 100, bytes.len() - 1] {
        assert!(State::decode(&f.state.genesis, &f.trust, s.config, &bytes[..n]).is_err());
    }
    assert!(s.closure_metadata(&result.metadata).is_err());
    for h in 243..=250 {
        block(&mut s, h, 4_000_000);
    }
    assert!(s.result(id) == Some(&result));
    // COMPONENT DATA: this scheduler-only seam marks the separate realization;
    // the joined wallet/writer test proves that operation with its real proof.
    assert!(s.closure_metadata(&result.metadata).is_err());
    s.requests.get_mut(&id).unwrap().realized = true;
    let resolved = s.closure_metadata(&result.metadata).unwrap();
    let (carry, payout) = s.redeemed_metadata(&resolved).unwrap();
    assert_eq!(
        Units::from_atoms(payout)
            .unwrap()
            .checked_add(carry.units)
            .unwrap(),
        result.metadata.units
    );
    assert!(carry.units.get() < u128::from(Q));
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
    let mut candidate = cec_nam::operation::Candidate {
        body: cec_nam::operation::Body {
            admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            context: ledger.descriptor().nam_context().clone(),
            root: native_root,
            nullifiers: witness.statement.nullifiers.clone(),
            outputs: witness.statement.payout_commitment.into_iter().collect(),
            fee: 0,
            kind: cec_nam::operation::Kind::DposClaim {
                statement: witness.statement.encode().unwrap(),
            },
        },
        proof: vec![],
        signature: None,
    };
    let intent = candidate.body.intent().unwrap();
    let e = a.prove_bound(&witness, intent).unwrap();
    let checked = a.verify_bound(&e, intent).unwrap();
    candidate.proof = cec_nam::proof::encode_claim_proofs(&e.proof, &[]).unwrap();
    // The SAME genuine intent-bound proof must pass the maintained receipt/evaluator
    // fold, consume the actual entitlement, and append no ordinary native value.
    let crypto = crate::NativeCrypto::new();
    let entry = claim_receipt(&ledger, &candidate);
    let candidate = {
        let mut view = crate::state_view::MemoryView { ledger: &ledger };
        let mut evaluator =
            crate::state_view::Evaluator::new(&mut view, ledger.descriptor(), ledger.context());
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
        assert!(
            evaluator
                .validate_candidate(&crypto, &candidate.encode().unwrap())
                .is_err()
        );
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
    let powers = ledger.staking().unwrap().current();
    assert_eq!(powers.len(), 1);
    let p = powers[0];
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
        assert!(
            crate::state_view::Evaluator::new(&mut view, ledger.descriptor(), ledger.context(),)
                .validate_candidate(&crypto, &candidate)
                .is_err()
        );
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
    wrong.outputs[0].1.units = Units::new(1).unwrap().into();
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
    // COMPONENT DATA: realization is exercised genuinely by the joined path.
    s.requests.get_mut(&id).unwrap().realized = true;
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
        validator: Some(s.pools[&only(&s)].consensus),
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

#[test]
fn s06_p2_closure_preserves_maturity_liability_and_historical_authority() {
    // COMPONENT DATA: this focused scheduler/codec test uses a synthetic staged
    // request and realization marker. Genuine ownership, proof, certificates and
    // once-only writer application are exercised by the joined wallet test.
    let f = fixture();
    let mut config = f.state.config;
    config.trust_seconds = TRUST_SECONDS;
    config.evidence_seconds = EVIDENCE_SECONDS;
    config.unbonding_seconds = UNBONDING_SECONDS;
    let mut s = State::initialize(&f.state.genesis, &f.trust, config).unwrap();
    let id = staged(&mut s);
    for h in 1..=241 {
        block(&mut s, h, 4_000_000);
    }
    s.begin_finalized(242, 242, 37, [22; 32], [99; 32], &[])
        .unwrap();
    s.finish_finalized(4_000_000, 0).unwrap();
    let result = s.result(id).unwrap().clone();
    assert_eq!(result.effective_nanos, 37);
    assert_eq!(result.metadata.maturity_seconds, 605043);
    assert_eq!(result.liability_deadline, 518642);
    s.requests.get_mut(&id).unwrap().realized = true;

    // A higher height with a frozen canonical clock does not mature the Exit.
    s.begin_finalized(243, 242, 37, [23; 32], [99; 32], &[])
        .unwrap();
    assert!(s.closure_metadata(&result.metadata).is_err());
    s.finish_finalized(4_000_000, 0).unwrap();
    s.begin_finalized(
        244,
        result.liability_deadline,
        999_999_999,
        [24; 32],
        [99; 32],
        &[],
    )
    .unwrap();
    assert!(s.closure_metadata(&result.metadata).is_err());
    s.finish_finalized(4_000_000, 0).unwrap();
    s.begin_finalized(245, 605042, 999_999_999, [25; 32], [99; 32], &[])
        .unwrap();
    assert!(s.closure_metadata(&result.metadata).is_err());
    s.finish_finalized(4_000_000, 0).unwrap();
    s.begin_finalized(246, 605043, 0, [26; 32], [99; 32], &[])
        .unwrap();
    let held = s.account(result.metadata.pool).unwrap().held;
    let resolved = s.closure_metadata(&result.metadata).unwrap();
    let mut expected = result.metadata.clone();
    expected.class = Class::Resolved;
    assert!(resolved == expected);
    assert_eq!(s.account(result.metadata.pool).unwrap().held, held);
    assert!(
        s.historical_closure_metadata(&result.metadata, 246)
            .is_err()
    );
    s.finish_finalized(4_000_000, 0).unwrap();
    assert!(
        s.historical_closure_metadata(&result.metadata, 246)
            .unwrap()
            == resolved
    );
    assert!(
        s.historical_closure_metadata(&result.metadata, 245)
            .is_err()
    );
    assert!(
        s.historical_closure_metadata(&result.metadata, 247)
            .is_err()
    );
    assert!(s.result(id) == Some(&result));

    let mut unrealized = s.clone();
    unrealized.requests.get_mut(&id).unwrap().realized = false;
    assert!(unrealized.closure_metadata(&result.metadata).is_err());
    for field in 0..3 {
        // Malformed state/metadata counterexamples, not valid penalty states.
        // Even an exact stored match must not silently erase nonzero accounting.
        let mut unsupported = s.clone();
        let metadata = &mut unsupported
            .requests
            .get_mut(&id)
            .unwrap()
            .result
            .as_mut()
            .unwrap()
            .metadata;
        let exposure = &mut metadata.exposures[0];
        match field {
            0 => exposure.accounted = Units::new(1).unwrap(),
            1 => exposure.paid = Units::new(1).unwrap(),
            _ => exposure.debt = Units::new(1).unwrap(),
        }
        let metadata = metadata.clone();
        assert!(unsupported.closure_metadata(&metadata).is_err());
    }
    let mut wrong = result.metadata.clone();
    wrong.maturity_seconds -= 1;
    assert!(s.closure_metadata(&wrong).is_err());
    let mut wrong = result.metadata.clone();
    wrong.units = wrong.units.checked_add(Units::new(1).unwrap()).unwrap();
    assert!(s.closure_metadata(&wrong).is_err());
    let mut wrong = result.metadata.clone();
    wrong.effective_height -= 1;
    assert!(s.closure_metadata(&wrong).is_err());
    let mut wrong = result.metadata.clone();
    wrong.exposures[0].basis = wrong.exposures[0]
        .basis
        .checked_add(Units::new(1).unwrap())
        .unwrap();
    assert!(s.closure_metadata(&wrong).is_err());

    let bytes = s.encode().unwrap();
    assert!(
        s.begin_finalized(248, 605044, 0, [28; 32], [99; 32], &[])
            .is_err()
    );
    assert!(
        s.begin_finalized(247, 605042, 999_999_999, [27; 32], [99; 32], &[])
            .is_err()
    );
    assert!(
        s.begin_finalized(247, 605044, 0, [27; 32], [0; 32], &[])
            .is_err()
    );
    assert_eq!(s.encode().unwrap(), bytes);
    let mut missing = s.clone();
    missing.blocks.remove(&100);
    assert!(missing.encode().is_err());

    // Isolated reducer forks are DATA, with no real signer's journal forked.
    // Known, unknown, unrelated and unclassified observations all block this case.
    for (index, (validator, kind)) in [
        (Some(s.account(result.metadata.pool).unwrap().consensus), 1),
        (Some([198; 32]), 1),
        (None, 1),
        (None, 999),
    ]
    .into_iter()
    .enumerate()
    {
        let evidence = ObservedEvidence {
            identity: [100 + index as u8; 32],
            validator,
            offense_height: 242,
            offense_seconds: 242,
            offense_nanos: 37,
            finalized_height: 247,
            finalized_seconds: 605044,
            finalized_nanos: 0,
            kind,
        };
        let mut observed = s.clone();
        observed
            .begin_finalized(247, 605044, 0, [27; 32], [99; 32], &[evidence])
            .unwrap();
        // Evidence is already effective in its containing block, before closure.
        assert_eq!(observed.evidence_status(), EvidenceStatus::Unresolved);
        assert!(observed.closure_metadata(&result.metadata).is_err());
        observed.finish_finalized(4_000_000, 0).unwrap();
        assert!(
            observed
                .historical_closure_metadata(&result.metadata, 247)
                .is_err()
        );
        assert!(
            observed
                .historical_closure_metadata(&result.metadata, 246)
                .unwrap()
                == resolved
        );
        let archived = State::decode(
            &f.state.genesis,
            &f.trust,
            config,
            &observed.encode().unwrap(),
        )
        .unwrap();
        assert!(archived.closure_metadata(&result.metadata).is_err());
        assert!(
            archived
                .historical_closure_metadata(&result.metadata, 246)
                .unwrap()
                == resolved
        );
        assert_eq!(archived.observed_evidence().len(), 1);
        assert!(archived.result(id) == Some(&result));
    }
    println!(
        "S06-P2 scheduler/codec PASS: COMPONENT DATA; original 5/6/7-day clocks, exact ceiling, frozen time, realized-result/zero-liability checks, every observation blocks current closure, later evidence preserves historical inclusion audit"
    );
}

#[test]
fn s06_p3_redemption_rechecks_exact_result_and_preserves_historical_audit() {
    // COMPONENT DATA: staged request/realization only. Accepted Settle membership,
    // genuine Redeem proof, payout append and debit are joined in the wallet test.
    let f = fixture();
    let mut state = f.state.clone();
    let id = staged(&mut state);
    for height in 1..=250 {
        block(&mut state, height, 4_000_000);
    }
    state.requests.get_mut(&id).unwrap().realized = true;
    let exit = state.result(id).unwrap().metadata.clone();
    let resolved = state.closure_metadata(&exit).unwrap();
    let expected = state.redeemed_metadata(&resolved).unwrap();
    assert_eq!(expected.0.class, Class::Mature);
    assert!(expected.0.role == Role::Delegation);
    assert_eq!(expected.0.pool, resolved.pool);
    assert_eq!(
        Units::from_atoms(expected.1)
            .unwrap()
            .checked_add(expected.0.units)
            .unwrap(),
        resolved.units
    );
    assert!(expected.0.units.get() < u128::from(Q));
    assert!(state.historical_redeemed_metadata(&resolved, 250).unwrap() == expected);
    assert!(state.historical_redeemed_metadata(&resolved, 248).is_err());
    assert!(state.historical_redeemed_metadata(&resolved, 251).is_err());
    for field in 0..7 {
        let mut changed = resolved.clone();
        match field {
            0 => changed.units = changed.units.checked_add(Units::new(1).unwrap()).unwrap(),
            1 => changed.maturity_seconds -= 1,
            2 => changed.effective_height -= 1,
            3 => changed.exposures[0].basis = Units::new(1).unwrap().into(),
            4 => changed.reservation = [75; 32],
            5 => changed.role = Role::SelfBond,
            _ => changed.pool = [76; 32],
        }
        assert!(state.redeemed_metadata(&changed).is_err());
        assert!(state.historical_redeemed_metadata(&changed, 250).is_err());
    }
    for field in 0..3 {
        // Even a matching retained result cannot clear unsupported liabilities.
        let mut unsupported = state.clone();
        let metadata = &mut unsupported
            .requests
            .get_mut(&id)
            .unwrap()
            .result
            .as_mut()
            .unwrap()
            .metadata;
        match field {
            0 => metadata.exposures[0].accounted = Units::new(1).unwrap(),
            1 => metadata.exposures[0].paid = Units::new(1).unwrap(),
            _ => metadata.exposures[0].debt = Units::new(1).unwrap(),
        }
        let mut matching = metadata.clone();
        matching.class = Class::Resolved;
        assert!(unsupported.redeemed_metadata(&matching).is_err());
        assert!(
            unsupported
                .historical_redeemed_metadata(&matching, 250)
                .is_err()
        );
    }
    let mut missing = state.clone();
    missing.requests.clear();
    assert!(missing.redeemed_metadata(&resolved).is_err());
    let mut unrealized = state.clone();
    unrealized.requests.get_mut(&id).unwrap().realized = false;
    assert!(unrealized.redeemed_metadata(&resolved).is_err());
    let mut wrong_cohort = resolved.clone();
    wrong_cohort.exposures[0].history = [77; 32];
    assert!(state.redeemed_metadata(&wrong_cohort).is_err());

    let observation = ObservedEvidence {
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
    state
        .begin_finalized(251, 251, 0, [24; 32], [99; 32], &[observation])
        .unwrap();
    assert!(state.redeemed_metadata(&resolved).is_err());
    assert!(state.historical_redeemed_metadata(&resolved, 251).is_err());
    state.finish_finalized(4_000_000, 0).unwrap();
    assert!(state.historical_redeemed_metadata(&resolved, 251).is_err());
    assert!(state.historical_redeemed_metadata(&resolved, 250).unwrap() == expected);
    let archived = State::decode(
        &f.state.genesis,
        &f.trust,
        state.config(),
        &state.encode().unwrap(),
    )
    .unwrap();
    assert!(archived.redeemed_metadata(&resolved).is_err());
    assert!(
        archived
            .historical_redeemed_metadata(&resolved, 250)
            .unwrap()
            == expected
    );

    // Symbolic divmod/codec boundaries, not invented accepted balances or notes.
    for quanta in [0, 1, Q - 1, Q, Q + 1] {
        let units = Units::new(quanta).unwrap();
        let (atoms, carry) = units.atoms_and_carry();
        assert_eq!(atoms * Q + carry.get(), quanta);
        assert!(carry.get() < Q);
        assert_eq!(atoms > 0, quanta >= Q);
        let mut metadata = expected.0.clone();
        metadata.units = carry.into();
        assert!(Metadata::decode(&metadata.encode().unwrap()).unwrap() == metadata);
    }
}

fn initialized_ledger() -> (crate::Ledger, Vec<u8>, crate::InitializationTrust) {
    initialized_ledger_from(fixture())
}
fn initialized_ledger_from(f: &Fixture) -> (crate::Ledger, Vec<u8>, crate::InitializationTrust) {
    let config = f.state.config();
    let schema = if config.local_profile == commission_core_profile() {
        "cec-network-dpos-s05-p2-core-v1"
    } else {
        "cec-network-dpos-i5-local-v1"
    };
    let member = serde_json::json!({"cec_public_key_hex":hex::encode(SigningKey::from_bytes(&[52;32]).verifying_key().to_bytes()),"comet_public_key_hex":hex::encode(f.state.pools[&only(&f.state)].consensus),"transport_peer_id":libp2p_identity::Keypair::generate_ed25519().public().to_peer_id().to_string()});
    let bytes=cec_core::cj::encode(&serde_json::json!({"schema_version":schema,"genesis_artifact":hex::encode(f.trust.artifact),"profile_id":hex::encode(f.trust.proof),"roster":[member],"consensus_limits":{"max_transaction_bytes":cec_nam::operation::MAX_CANDIDATE,"max_frame_bytes":2*1024*1024,"max_checkpoint_bytes":8*1024*1024,"max_checkpoint_transactions":64},"resource_policy":{"weights":[1,1,1,1,1,1,1],"max_public_bytes":resource_policy().max_public_bytes,"max_work":resource_policy().max_work.to_string()},"staking":{"initial_height":config.initial_height,"protocol_minimum":config.protocol_minimum,"trust_seconds":config.trust_seconds,"evidence_seconds":config.evidence_seconds,"unbonding_seconds":config.unbonding_seconds,"local_profile_hex":hex::encode(config.local_profile)}})).unwrap();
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
    let native = crate::NativeBlockInput {
        current: scheduler::native_powers(st.authority_at(1).unwrap()),
        next: scheduler::native_powers(st.authority_at(2).unwrap()),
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

fn claim_receipt(ledger: &crate::Ledger, candidate: &cec_nam::operation::Candidate) -> Vec<u8> {
    use cec_core::{
        certificate::{Certificate, Receipt, ReceiptProfile, Vote},
        wire::Phase,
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

#[test]
fn s05_p1_finite_commission_bounds_price_carry_and_partition() {
    use cec_nam::genesis_partition::COMMISSION_SCALE as D;
    use rewards::accrue;
    for rate in [0, 1, 100_000, D - 1, D] {
        for backing in [1, 3, 100, 4096, 1_000_000] {
            for supply in [1, backing] {
                let mut pool =
                    Pool::new(Units::new(backing).unwrap(), Units::new(supply).unwrap()).unwrap();
                let mut reserve = Units::ZERO;
                let mut carry = 0;
                let mut assigned = 0u128;
                let mut gross_sum = 0u128;
                for gross in [0, 1, 7, 3, 4096, 1, 1, 0] {
                    let old = pool;
                    let a = accrue(pool, reserve, Units::new(gross).unwrap(), rate, carry).unwrap();
                    assert_eq!(
                        a.pool.backing.get() + a.reserve.get(),
                        old.backing.get() + reserve.get() + gross
                    );
                    let post_net = old.backing.get() + gross - a.commission.get();
                    assert!(a.pool.supply <= a.pool.backing);
                    assert!(a.reserve.get() < post_net.div_ceil(old.supply.get()));
                    let error = u128::from(a.cost.get()) * u128::from(old.supply.get())
                        - u128::from(a.minted.get()) * u128::from(post_net);
                    assert!(error < u128::from(a.pool.supply.get()));
                    assigned += u128::from(a.commission.get());
                    gross_sum += u128::from(gross);
                    assert_eq!(
                        assigned * u128::from(D) + u128::from(a.rate_carry),
                        gross_sum * u128::from(rate)
                    );
                    pool = a.pool;
                    reserve = a.reserve;
                    carry = a.rate_carry;
                }
                let once = accrue(
                    Pool::new(Units::new(backing).unwrap(), Units::new(supply).unwrap()).unwrap(),
                    Units::ZERO,
                    Units::new(gross_sum as u64).unwrap(),
                    rate,
                    0,
                )
                .unwrap();
                assert_eq!(once.commission.get() as u128, assigned);
                assert_eq!(once.rate_carry, carry);
            }
        }
    }
    let p = Pool::new(Units::new(100).unwrap(), Units::new(100).unwrap()).unwrap();
    let a = accrue(p, Units::ZERO, Units::new(10).unwrap(), 100_000, 0).unwrap();
    assert_eq!(
        (a.pool.backing.get(), a.pool.supply.get(), a.reserve.get()),
        (109, 100, 1)
    );
    assert_eq!(a.commission.get(), 1); // ideal 100/109 shares remains an owned reserve at this scale.
    for rate in [0, 1_000_000] {
        let a = accrue(p, Units::ZERO, Units::new(10).unwrap(), rate, 0).unwrap();
        assert_eq!(a.pool.backing.get() + a.reserve.get(), 110);
        assert_eq!(a.pool.supply.get(), if rate == 0 { 100 } else { 110 });
    }
    assert!(accrue(p, Units::ZERO, Units::ZERO, 1_000_001, 0).is_err());
    assert!(accrue(p, Units::ZERO, Units::ZERO, 1, 1_000_000).is_err());
    let max = cec_nam::dpos::MAX;
    for rate in [0, 100_000, 1_000_000] {
        let a = accrue(
            Pool::new(Units::new(1).unwrap(), Units::new(1).unwrap()).unwrap(),
            Units::ZERO,
            Units::new(max - 1).unwrap(),
            rate,
            0,
        )
        .unwrap();
        assert_eq!(a.pool.backing.get() + a.reserve.get(), max);
        assert!(a.pool.supply.get() <= max);
    }
}
#[test]
fn s05_p1_authenticated_rate_provenance_epoch_exit_and_codec() {
    for rate in [100_000, 1_000_000] {
        let f = build_fixture(rate);
        let mut s = f.state.clone();
        assert_eq!(s.commission_rate(only(&s)).unwrap(), rate);
        let mut wrong = s.config;
        wrong.local_profile = cec_core::pndr_s28_capacity::DposI5Local::identity();
        assert!(State::initialize(&s.genesis, &f.trust, wrong).is_err());
        let before = s.pools[&only(&s)].pool;
        block(&mut s, 1, 4_000_000);
        assert_eq!(
            s.pools[&only(&s)].pool.backing.get() + s.pools[&only(&s)].commission.reserve.get(),
            before.backing.get() + 4_000_000 * Q
        );
        let credit = s
            .commission_credit(only(&s), CommissionKind::Shares)
            .unwrap();
        assert_ne!(
            credit.metadata.exposures[0].history,
            s.pools[&only(&s)].cohort
        );
        assert_eq!(credit.metadata.units, s.pools[&only(&s)].commission.minted);
        assert_eq!(s.current, f.state.current);
        // Reserve a real delegation exit without touching operator credit ownership.
        let id = [81; 32];
        let input = s.initial_metadata(f.delegator).unwrap();
        let pending = s
            .requested_metadata(&input, Units::new(input.units.get() / 2 + 1).unwrap(), id)
            .unwrap()
            .pop()
            .unwrap();
        s.commitments.push(scalar(200)); // DATA: distinct SHARE source append.
        s.commitments.push(scalar(202));
        s.spent.insert(id);
        s.requests.insert(
            id,
            scheduler::Request {
                mode: scheduler::RequestMode::Fixed,
                statement: [82; 32],
                pending,
                requested_height: 1,
                requested_seconds: 1,
                effective_height: None,
                result: None,
                realized: false,
            },
        );
        for h in 2..=240 {
            block(&mut s, h, 4_000_000);
        }
        let emitted = s.authority_at(242).unwrap();
        let snapshot = s.pools[&only(&s)].pool;
        block(&mut s, 241, 4_000_000);
        assert_eq!(s.authority_at(242).unwrap(), emitted);
        let before_e = s.pools[&only(&s)].pool;
        block(&mut s, 242, 4_000_000);
        let result = s.result(id).unwrap();
        assert_eq!(result.quote_backing, before_e.backing);
        assert_eq!(result.quote_supply, before_e.supply);
        assert_eq!(result.metadata.maturity_seconds, 249);
        assert_eq!(s.current, emitted);
        assert!(snapshot.backing < before_e.backing);
        let bytes = s.encode().unwrap();
        let decoded = State::decode(&s.genesis, &f.trust, s.config, &bytes).unwrap();
        assert_eq!(decoded.state_hash().unwrap(), s.state_hash().unwrap());
        let mut old = bytes.clone();
        old[6] = 1;
        assert!(State::decode(&s.genesis, &f.trust, s.config, &old).is_err());
        let mut changed = s.clone();
        let id = only(&changed);
        changed.pools.get_mut(&id).unwrap().commission.rate_carry ^= 1;
        assert!(changed.encode().is_err());
        let mut changed = s.clone();
        let id = only(&changed);
        changed
            .blocks
            .get_mut(&1)
            .unwrap()
            .allocations
            .get_mut(&id)
            .unwrap()
            .minted = Units::ZERO;
        assert!(changed.encode().is_err());
    }
}

#[test]
fn s05_p1_terminal_post_reward_owner_claims_without_extra_block() {
    let f = build_fixture_sized(100_000, true);
    let mut state = f.state.clone();
    // This is the admitted core horizon, not a native network or a 200M-block replay.
    for h in 1..MAX_BLOCKS as u64 {
        block(&mut state, h, 1);
    }
    let anchor = state.checkpoint();
    let h = MAX_BLOCKS as u64;
    let mut quote = state.clone();
    block(&mut quote, h, 7);
    // Current containing block hash is excluded from the authorization digest:
    // owners can quote economics without predicting a hash containing their proof.
    quote.blocks.get_mut(&h).unwrap().block = [123; 32];
    let shares = quote
        .commission_credit_after_reward(only(&quote), CommissionKind::Shares)
        .unwrap();
    let reserve = quote
        .commission_credit_after_reward(only(&quote), CommissionKind::Reserve)
        .unwrap();
    let artifacts = Artifacts::derive().unwrap();
    let witness = |credit: &CommissionCredit| {
        let witness = Witness::commission_adoption(
            state.binding(),
            anchor,
            credit.identity,
            scalar(77).field(),
            credit.metadata.clone(),
            state.genesis.context().identity(),
            state.genesis.root(),
        )
        .unwrap();
        if credit.kind == CommissionKind::Shares {
            witness
                .with_commission_selection(credit.selection())
                .unwrap()
        } else {
            witness
        }
    };
    let share_proof = artifacts.prove(&witness(&shares)).unwrap();
    let reserve_proof = artifacts.prove(&witness(&reserve)).unwrap();
    let share_checked = artifacts.verify(&share_proof).unwrap();
    let reserve_checked = artifacts.verify(&reserve_proof).unwrap();
    block(&mut state, h, 7);
    assert_eq!(
        state
            .commission_credit_after_reward(only(&state), CommissionKind::Shares)
            .unwrap()
            .identity,
        shares.identity
    );
    let before = state.pools[&only(&state)].pool;
    let held = state.pools[&only(&state)].held;
    assert!(state.apply_checked(&share_checked).is_err());
    state
        .apply_commission_after_reward(&share_checked, anchor)
        .unwrap();
    state
        .apply_commission_after_reward(&reserve_checked, anchor)
        .unwrap();
    assert_eq!(state.pools[&only(&state)].pool, before);
    assert_eq!(
        state.pools[&only(&state)].held,
        held.checked_add(reserve.metadata.units).unwrap()
    );
    assert_eq!(
        state.pools[&only(&state)].commission.minted,
        state.pools[&only(&state)].commission.claimed_units
    );
    assert_eq!(state.pools[&only(&state)].commission.reserve, Units::ZERO);
    assert!(
        state
            .apply_commission_after_reward(&share_checked, anchor)
            .is_err()
    );
    let bytes = state.encode().unwrap();
    let reopened = State::decode(&state.genesis, &f.trust, state.config, &bytes).unwrap();
    assert_eq!(reopened.encode().unwrap(), bytes);
    assert!(
        state
            .begin_finalized(h + 1, h + 1, 0, [1; 32], [99; 32], &[])
            .is_err()
    );
    println!(
        "S05-P1 terminal PASS: two genuine post-reward owner association proofs, final shares+reserve materialized in existing last block; no extra block/quota/subsidy change"
    );
}

#[test]
fn s05_p2_subsidy_counter_boundary_and_fees_only_commission() {
    let f = build_fixture_count(100_000, true, 3);
    let mut state = f.state;
    let mut registry = state.genesis.registry().clone();
    let old = registry.encode_records().unwrap();
    let native = NativeSupply {
        precision: 0,
        genesis_issued: supply::GENESIS_CEC,
        future_issued: 4_000_000 * u128::from(supply::ELIGIBLE_BLOCKS - 1),
        burned: 0,
        eligible_rewards: supply::ELIGIBLE_BLOCKS - 1,
    };
    let records = supply::encode_registry(&native, &[]).unwrap();
    assert_eq!(records.len(), old.len());
    let mut bytes = registry.encode().unwrap();
    let start = bytes.windows(old.len()).position(|w| w == old).unwrap();
    bytes[start..start + old.len()].copy_from_slice(&records);
    registry = cec_nam::registry::Registry::decode(&bytes).unwrap();
    let last = registry.finalize_native_subsidy().unwrap();
    assert_eq!(last, 4_000_000);
    block(&mut state, 1, last);
    assert_eq!(registry.native().future_issued, 800_000_000_000_000);
    assert_eq!(
        registry.native().genesis_issued + registry.native().future_issued,
        1_000_000_000_000_000
    );
    let exhausted = registry.encode().unwrap();
    assert_eq!(registry.finalize_native_subsidy().unwrap(), 0);
    assert_eq!(registry.encode().unwrap(), exhausted);
    let before = state.diagnostics();
    state
        .begin_finalized(2, 2, 0, [2; 32], [99; 32], &[])
        .unwrap();
    state.finish_finalized(0, 7).unwrap();
    let after = state.diagnostics();
    assert_eq!(
        after.backing.get() + after.commission_reserve.get(),
        before.backing.get() + before.commission_reserve.get() + 7 * Q
    );
    assert_eq!(state.funded_subsidy_atoms(), 4_000_000);
    assert_eq!(state.funded_fee_atoms(), 7);
    let expected = registry::allocate(7, &state.current()).unwrap();
    assert_eq!(
        state.blocks[&2]
            .allocations
            .iter()
            .map(|(id, a)| (*id, a.allocation_atoms))
            .collect::<BTreeMap<_, _>>(),
        expected
    );
    let before = state.pools.clone();
    block(&mut state, 3, 0);
    assert!(state.pools == before);
    assert!(
        state.blocks[&3]
            .allocations
            .values()
            .all(|a| a.allocation_atoms == 0)
    );
    state.encode().unwrap();
}

#[cfg(feature = "pndr-local-network-candidate")]
#[test]
fn s05_p1_core_profile_refuses_native_permits() {
    let f = build_fixture(100_000);
    let (mut ledger, _, _) = initialized_ledger_from(&f);
    assert!(!ledger.descriptor().network_admission_allowed());
    assert!(ledger.authorize_dpos_i5_local(b"{}", [1; 32]).is_err());
    assert!(ledger.authorize_pndr_local(b"{}", [1; 32]).is_err());
    assert!(!ledger.descriptor().network_admission_allowed());
}

#[test]
fn s05_p2_combined_largest_remainder_bounds_and_authority() {
    for n in [1usize, 3, 32] {
        let powers = (1..=n)
            .map(|i| Power {
                pool: [i as u8; 32],
                consensus: [i as u8 + 40; 32],
                power: i as u64,
            })
            .collect::<Vec<_>>();
        for gross in [0u64, 1, 2, 7, 4_000_001, cec_nam::supply::TOTAL_CEC as u64] {
            let a = registry::allocate(gross, &powers).unwrap();
            assert_eq!(a.values().sum::<u64>(), gross);
            let total = powers.iter().map(|p| u128::from(p.power)).sum::<u128>();
            for p in &powers {
                let numerator = u128::from(gross) * u128::from(p.power);
                let assigned = u128::from(a[&p.pool]) * total;
                assert!(assigned.abs_diff(numerator) < total);
                assert!(
                    a[&p.pool] == (numerator / total) as u64
                        || a[&p.pool] == numerator.div_ceil(total) as u64
                );
            }
            let reverse_map = powers
                .iter()
                .rev()
                .map(|p| (p.pool, *p))
                .collect::<BTreeMap<_, _>>();
            assert_eq!(
                registry::allocate(gross, &reverse_map.into_values().collect::<Vec<_>>()).unwrap(),
                a
            );
            let mut reversed = powers.clone();
            reversed.reverse();
            if n > 1 {
                assert!(registry::allocate(gross, &reversed).is_err());
            }
        }
    }
    let ps = (1..=3)
        .map(|i| Power {
            pool: [i; 32],
            consensus: [i + 10; 32],
            power: 1,
        })
        .collect::<Vec<_>>();
    let a = registry::allocate(4_000_001, &ps).unwrap();
    assert_eq!(
        a.values().copied().collect::<Vec<_>>(),
        vec![1_333_334, 1_333_334, 1_333_333]
    );
    let subsidy = registry::allocate(4_000_000, &ps).unwrap();
    let fee = registry::allocate(1, &ps).unwrap();
    assert_ne!(a[&ps[0].pool], subsidy[&ps[0].pool] + fee[&ps[0].pool]);
    assert_eq!(
        registry::allocate(4_000_000 + [2, 3, 2].iter().sum::<u64>(), &ps).unwrap(),
        registry::allocate(4_000_007, &ps).unwrap()
    );
    for mut bad in [
        vec![],
        vec![ps[0]; 2],
        (1..=33)
            .map(|i| Power {
                pool: [i; 32],
                consensus: [i + 40; 32],
                power: 1,
            })
            .collect(),
    ] {
        assert!(registry::allocate(1, &bad).is_err());
        bad.clear();
    }
    for (index, changed) in [
        (0, Power { power: 0, ..ps[0] }),
        (
            1,
            Power {
                consensus: ps[0].consensus,
                ..ps[1]
            },
        ),
        (
            0,
            Power {
                pool: [0; 32],
                ..ps[0]
            },
        ),
        (
            0,
            Power {
                power: u64::MAX,
                ..ps[0]
            },
        ),
    ] {
        let mut bad = ps.clone();
        bad[index] = changed;
        assert!(registry::allocate(1, &bad).is_err());
    }
    assert!(registry::allocate(u64::MAX, &ps).is_err());
}

#[test]
fn s05_p2_same_owner_pool_bound_credits_and_nonfirst_tamper() {
    let f = build_fixture_count(100_000, true, 3);
    let mut s = f.state.clone();
    block(&mut s, 1, 4_000_000);
    let ids = s.pool_ids();
    assert_eq!(s.current().len(), 3);
    let paying = ids
        .iter()
        .copied()
        .filter(|id| s.commission_rate(*id).unwrap() > 0)
        .collect::<Vec<_>>();
    let a = s
        .commission_credit(paying[0], CommissionKind::Shares)
        .unwrap();
    let b = s
        .commission_credit(paying[1], CommissionKind::Shares)
        .unwrap();
    assert!(s.financial_owner(paying[0]).unwrap() == s.financial_owner(paying[1]).unwrap());
    assert_ne!(a.identity, b.identity);
    let artifacts = Artifacts::derive().unwrap();
    let witness = Witness::adoption(
        s.binding(),
        s.checkpoint(),
        a.identity,
        scalar(77).field(),
        a.metadata.clone(),
        s.genesis.context().identity(),
        s.genesis.root(),
    )
    .unwrap()
    .with_commission_selection(a.selection())
    .unwrap();
    let proof = artifacts.prove(&witness).unwrap();
    let checked = artifacts.verify(&proof).unwrap();
    let mut foreign_metadata = a.metadata.clone();
    foreign_metadata.pool = paying[1];
    let foreign_witness = Witness::adoption(
        s.binding(),
        s.checkpoint(),
        a.identity,
        scalar(77).field(),
        foreign_metadata,
        s.genesis.context().identity(),
        s.genesis.root(),
    )
    .unwrap()
    .with_commission_selection(a.selection())
    .unwrap();
    let foreign = artifacts.prove(&foreign_witness).unwrap();
    // This owner's proof is genuine for both pools. The current pool/credit
    // association, rather than a broken old proof, refuses the crossed right.
    artifacts.verify(&foreign).unwrap();
    assert!(s.check(&foreign.statement).is_err());
    block(&mut s, 2, 4_000_000);
    block(&mut s, 3, 4_000_000);
    assert!(s.check(&checked.statement()).is_ok());
    let before = s.diagnostics_for(paying[0]).unwrap();
    s.begin_finalized(4, 4, 0, [3; 32], [99; 32], &[]).unwrap();
    s.apply_checked(&checked).unwrap();
    assert!(s.apply_checked(&checked).is_err());
    let materialized = s
        .commission_credits(paying[0])
        .unwrap()
        .get(&a.identity)
        .unwrap();
    assert_eq!(materialized.applied_height, 4);
    assert_eq!(materialized.through_height, 1);
    let after = s.diagnostics_for(paying[0]).unwrap();
    assert_eq!(after.backing, before.backing);
    assert_eq!(after.operator_units, before.operator_units);
    assert_eq!(after.commission_units, before.commission_units);
    assert_eq!(after.commission_materialized_units, a.metadata.units);
    s.finish_finalized(0, 0).unwrap();
    let suffix = s.commission_credit_through(paying[0], 3).unwrap();
    assert_eq!(suffix.from_height, 2);
    assert_eq!(
        suffix.metadata.units.checked_add(a.metadata.units).unwrap(),
        after.commission_units
    );
    assert!(s.commission_credit_through(paying[0], 1).is_err());
    let bytes = s.encode().unwrap();
    assert_eq!(
        State::decode(&s.genesis, &f.trust, s.config, &bytes)
            .unwrap()
            .encode()
            .unwrap(),
        bytes
    );
    let mut bad = s.clone();
    bad.pools.get_mut(&ids[1]).unwrap().commission.rate_carry ^= 1;
    assert!(bad.encode().is_err());
    let mut bad = s.clone();
    bad.blocks
        .get_mut(&1)
        .unwrap()
        .allocations
        .get_mut(&ids[1])
        .unwrap()
        .allocation_atoms += 1;
    assert!(bad.encode().is_err());
    let mut bad = s.clone();
    bad.current[1].power += 1;
    bad.history.get_mut(&1).unwrap()[1].power += 1;
    assert!(bad.encode().is_err());
    let mut wrong = checked.statement().clone();
    wrong.binding = [7; 32];
    assert!(s.check(&wrong).is_err());
    assert!(s.authority_snapshot(0).is_err());
    assert!(s.authority_snapshot(7).is_err());
}

/// The P2 owner wrapper uses ordinary Adopt with a finalized-prefix commission
/// selector. It must reach the existing credit checks rather than P5's closed
/// genesis-only gate. This is an economic/proof component, not native history.
#[test]
fn b10_p2_commission_uses_existing_exact_credit_without_widening_p1() {
    let f = build_fixture_count(100_000, true, 4);
    let config = Config {
        local_profile: cec_core::pndr_dpos_b10_p2_binding::profile(),
        trust_seconds: TRUST_SECONDS,
        evidence_seconds: EVIDENCE_SECONDS,
        unbonding_seconds: UNBONDING_SECONDS,
        ..f.state.config()
    };
    let mut state = State::initialize(&f.state.genesis, &f.trust, config).unwrap();
    block(&mut state, 1, 4_000_000);
    let pool = state
        .pool_ids()
        .into_iter()
        .find(|pool| state.commission_rate(*pool).unwrap() > 0)
        .unwrap();
    let credit = state.commission_credit_through(pool, 1).unwrap();
    let witness = Witness::adoption(
        state.binding(),
        state.checkpoint(),
        credit.identity,
        scalar(77).field(),
        credit.metadata.clone(),
        state.genesis.context().identity(),
        state.genesis.root(),
    )
    .unwrap()
    .with_commission_selection(credit.selection())
    .unwrap();
    let artifacts = Artifacts::shared().unwrap();
    let checked = artifacts
        .verify(&artifacts.prove(&witness).unwrap())
        .unwrap();
    state.check(checked.statement()).unwrap();
    let mut wrong = checked.statement().clone();
    wrong.commission_selection.as_mut().unwrap().predecessor += 1;
    assert!(state.check(&wrong).is_err());
    let mut older = State::initialize(
        &f.state.genesis,
        &f.trust,
        Config {
            local_profile: cec_core::pndr_dpos_b10_binding::profile(),
            ..config
        },
    )
    .unwrap();
    block(&mut older, 1, 4_000_000);
    let credit = older.commission_credit_through(pool, 1).unwrap();
    let original = Witness::adoption(
        older.binding(),
        older.checkpoint(),
        credit.identity,
        scalar(77).field(),
        credit.metadata.clone(),
        older.genesis.context().identity(),
        older.genesis.root(),
    )
    .unwrap()
    .with_commission_selection(credit.selection())
    .unwrap();
    assert!(older.check(&original.statement).is_err());
}

#[test]
fn s05_p2_inactive_exits_selection_and_storage_bounds() {
    let f = build_fixture_count(100_000, true, 5);
    let s = f.state;
    let authority = s.current();
    assert_eq!(authority.len(), 3);
    for p in s.genesis.partition().pools().iter().filter(|p| !p.selected) {
        let e = s
            .genesis
            .partition()
            .entitlements()
            .iter()
            .find(|e| e.pool == p.registration.pool && e.role == Role::Delegation)
            .unwrap();
        let m = s.initial_metadata(e.identity).unwrap();
        s.requested_metadata(&m, m.units, [91; 32]).unwrap();
        let mut state = s.clone();
        block(&mut state, 1, 0);
        state
            .begin_finalized(2, 2, 17, [2; 32], [99; 32], &[])
            .unwrap();
        let id = [91; 32];
        let pending = state
            .requested_metadata(&m, m.units, id)
            .unwrap()
            .pop()
            .unwrap();
        state.commitments.push(scalar(208)); // DATA: distinct SHARE source append.
        state.commitments.push(scalar(209));
        state.spent.insert(id);
        state.requests.insert(
            id,
            scheduler::Request {
                mode: scheduler::RequestMode::Fixed,
                statement: [92; 32],
                pending,
                requested_height: 2,
                requested_seconds: 2,
                effective_height: None,
                result: None,
                realized: false,
            },
        );
        state.finish_finalized(0, 0).unwrap();
        let result = state.result(id).unwrap();
        assert_eq!(result.effective_height, 2);
        assert_eq!(result.metadata.maturity_seconds, 10);
        assert_eq!(state.current, authority);
        state.encode().unwrap();
    }
    assert_eq!(s.current(), authority);
    let mut funded = s.clone();
    block(&mut funded, 1, 4_000_001);
    for p in s.genesis.partition().pools().iter().filter(|p| !p.selected) {
        let id = p.registration.pool;
        assert_eq!(funded.diagnostics_for(id).unwrap().funded_rewards, 0);
        assert!(funded.pools[&id].commission == s.pools[&id].commission);
    }
    // Existing exact ranking sees all33 candidates, truncates32, excludes one;
    // stable-ID input normalization and incumbent ties cannot change fee tie policy.
    let f = build_fixture_count(100_000, true, 33);
    let mut s = f.state;
    assert_eq!(s.current().len(), 32);
    block(&mut s, 1, 1);
    assert_eq!(s.blocks[&1].allocations.len(), 32);
    for id in s
        .pool_ids()
        .into_iter()
        .filter(|id| !s.blocks[&1].allocations.contains_key(id))
    {
        assert_eq!(s.diagnostics_for(id).unwrap().funded_rewards, 0);
    }
    let lifetime_bound = codec::capacity_bytes(32, 32, 32, EPOCH).unwrap();
    // The previously corrected entry layout was 16_657_560 bytes. QN01
    // adds five private-counter widths per pool (5*8 bytes), and widens the
    // conservative shared claim slot from 704 to 720 bytes. Target encoding
    // derives original/withdrawn quantities instead of serializing duplicates:
    // target<=1108, credit<=319, (1108+319)/2<=714<=720 bytes per occupied slot.
    // This layout expectation is independent of capacity_bytes itself.
    assert_eq!(lifetime_bound, 16_657_560 + 32 * 40 + 4096 * 16);
    assert_eq!(MAX_STATE_BYTES, 16_777_216);
    assert_eq!(MAX_STATE_BYTES - lifetime_bound, 52_840);
    // The same 32-member envelope with five-block epochs exceeds the cap:
    // the extra retained authority vectors must refuse, not raise the cap.
    assert_eq!(codec::capacity_bytes(32, 32, 32, 5), Err(Reject::Bounds));
    assert!(codec::capacity_bytes(0, 0, 0, EPOCH).is_err());
    let id = s.pool_ids()[1];
    for field in [0, 1] {
        let mut bad = s.clone();
        let p = bad.pools.get_mut(&id).unwrap();
        if field == 0 {
            p.funded_rewards = u128::MAX;
        } else {
            p.paid_native = u128::MAX;
        }
        assert!(bad.encode().is_err());
    }
}

#[test]
fn s05_p2_membership_change_retains_local_carry_and_emitted_backing() {
    emitted_backing_with_late_exit_role(Role::Delegation);
}

#[test]
fn s06_p5_operator_committed_activation_preserves_emitted_backing() {
    emitted_backing_with_late_exit_role(Role::SelfBond);
}

fn emitted_backing_with_late_exit_role(late_role: Role) {
    let f = build_fixture_count(100_000, true, 33);
    let mut s = f.state;
    let leaving = s
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.role == Role::Delegation && e.amount == 40)
        .unwrap()
        .clone();
    assert!(s.current.iter().any(|p| p.pool == leaving.pool));
    block(&mut s, 1, 1);
    let request = [211; 32];
    let m = s.initial_metadata(leaving.identity).unwrap();
    let pending = s
        .requested_metadata(&m, m.units, request)
        .unwrap()
        .pop()
        .unwrap();
    s.commitments.push(scalar(206)); // DATA: distinct SHARE source append.
    s.commitments.push(scalar(207));
    s.spent.insert(request);
    s.requests.insert(
        request,
        scheduler::Request {
            mode: scheduler::RequestMode::Fixed,
            statement: [212; 32],
            pending,
            requested_height: 1,
            requested_seconds: 1,
            effective_height: None,
            result: None,
            realized: false,
        },
    );
    for h in 2..=240 {
        block(&mut s, h, 0);
    }
    let emitted = s.authority_at(242).unwrap();
    let entering = emitted
        .iter()
        .find(|p| !s.current.iter().any(|old| old.pool == p.pool))
        .unwrap()
        .pool;
    assert!(!emitted.iter().any(|p| p.pool == leaving.pool));
    block(&mut s, 241, 1);
    // Entering backing is committed by the finalized H update. A later owner
    // withdrawal must not rewrite it or take backing out before activation.
    let right = s
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.pool == entering && e.role == late_role)
        .unwrap()
        .identity;
    let m = s.initial_metadata(right).unwrap();
    let late = [213; 32];
    let pending = s
        .requested_metadata(&m, m.units, late)
        .unwrap()
        .pop()
        .unwrap();
    s.commitments.push(scalar(205)); // DATA: distinct SHARE source append.
    s.commitments.push(scalar(208));
    s.spent.insert(late);
    s.requests.insert(
        late,
        scheduler::Request {
            mode: scheduler::RequestMode::Fixed,
            statement: [214; 32],
            pending,
            requested_height: 241,
            requested_seconds: 241,
            effective_height: None,
            result: None,
            realized: false,
        },
    );
    let leaving_commission = s.pools[&leaving.pool].commission.clone();
    let entering_before = s.diagnostics_for(entering).unwrap();
    block(&mut s, 242, 4_000_000);
    assert_eq!(s.current, emitted);
    assert!(s.result(late).is_none());
    assert!(s.pools[&leaving.pool].commission == leaving_commission);
    assert_eq!(
        s.blocks[&242].allocations.contains_key(&leaving.pool),
        false
    );
    assert!(s.diagnostics_for(entering).unwrap().funded_rewards > entering_before.funded_rewards);
    for h in 243..=482 {
        block(&mut s, h, 4_000_000);
    }
    assert_eq!(s.result(late).unwrap().effective_height, 482);
    assert!(s.pools[&leaving.pool].commission == leaving_commission);
    let bytes = s.encode().unwrap();
    assert_eq!(
        State::decode(&s.genesis, &f.trust, s.config, &bytes)
            .unwrap()
            .encode()
            .unwrap(),
        bytes
    );
}

#[path = "p3_tests.rs"]
mod p3_tests;

#[test]
fn s05_p7_prefix_selection_is_bounded_and_live_cursor_checked() {
    let f = build_fixture(250_000);
    let mut state = f.state.clone();
    let pool = only(&state);
    block(&mut state, 1, 4_000_000);
    let first = state.commission_credit_through(pool, 1).unwrap();
    let witness = Witness::adoption(
        state.binding(),
        state.checkpoint(),
        first.identity,
        scalar(77).field(),
        first.metadata.clone(),
        state.genesis.context().identity(),
        state.genesis.root(),
    )
    .unwrap()
    .with_commission_selection(first.selection())
    .unwrap();
    let encoded = witness.statement.encode().unwrap();
    assert!(cec_nam::dpos::Statement::decode(&encoded).unwrap() == witness.statement);
    assert!(encoded.len() <= cec_nam::dpos::MAX_STATEMENT_BYTES);
    // Historical cutoff binds the actual containing block, unlike the separately
    // constrained terminal projection which must avoid a containing-proof cycle.
    let mut different = state.clone();
    different.blocks.get_mut(&1).unwrap().block[0] ^= 1;
    assert_ne!(
        different
            .commission_credit_through(pool, 1)
            .unwrap()
            .identity,
        first.identity
    );
    block(&mut state, 2, 4_000_000);
    let later = state.commission_credit_through(pool, 2).unwrap();
    assert!(later.metadata.units > first.metadata.units);
    assert_ne!(later.identity, first.identity);
    assert_eq!(
        first.selection().source(state.binding(), pool),
        later.selection().source(state.binding(), pool)
    );
    assert_eq!(
        state.commission_credit_through(pool, 1).unwrap().identity,
        first.identity
    );
    assert!(state.check(&witness.statement).is_ok());
    assert!(state.commission_credit_through(pool, 0).is_err());
    assert!(state.commission_credit_through(pool, 3).is_err());
    assert!(state.commission_credit_through([9; 32], 1).is_err());
    for mutate in 0..9 {
        let mut bad = witness.statement.clone();
        match mutate {
            0 => bad.genesis_owner = scalar(9),
            1 => bad.binding = [9; 32],
            2 => bad.profile = [9; 32],
            3 => bad.commission_selection.as_mut().unwrap().predecessor = 1,
            4 => bad.commission_selection.as_mut().unwrap().through_height = 3,
            5 => bad.outputs[0].1.units = Units::ZERO.into(),
            6 => {
                bad.outputs[0].1.units = bad.outputs[0]
                    .1
                    .units
                    .checked_add(Units::new(1).unwrap())
                    .unwrap()
            }
            7 => bad.outputs[0].1.class = Class::BondedReserve,
            8 => bad.commission_selection = None,
            _ => unreachable!(),
        }
        assert!(state.check(&bad).is_err(), "variant {mutate}");
    }
    let mut missing = state.clone();
    missing.blocks.remove(&1);
    assert!(missing.commission_credit_through(pool, 2).is_err());
    let mut cursor = state.clone();
    cursor
        .pools
        .get_mut(&pool)
        .unwrap()
        .commission
        .claimed_units = Units::new(1).unwrap().into();
    assert!(cursor.commission_credit_through(pool, 1).is_err());
    // Structural capacity seam: these canonical unique public commitments do
    // not assert valid private openings. Genuine all-pool terminal installation
    // is covered separately by the joined guarded-store test.
    let mut full = state.clone();
    let optional_slots = 1 + witness.statement.outputs[0].1.reserved_slots() as usize;
    let exact_count = MAX_CLAIMS - full.reserved_slots as usize - optional_slots;
    let leaf = |n: u64| {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&n.to_le_bytes());
        FieldBytes::new(bytes).unwrap()
    };
    full.commitments = (0..exact_count).map(|i| leaf(10_000 + i as u64)).collect();
    let mut at_limit = witness.statement.clone();
    at_limit.checkpoint = full.checkpoint();
    assert!(full.check(&at_limit).is_ok());
    full.commitments.push(leaf(10_000 + exact_count as u64));
    at_limit.checkpoint = full.checkpoint();
    assert_eq!(full.check(&at_limit), Err(Reject::Bounds));
    let terminal_slots = full.reserved_slots;
    let claim_count = full.commitments.len();
    let minted = full.diagnostics_for(pool).unwrap().commission_units;
    block(&mut full, 3, 4_000_000);
    assert!(full.diagnostics_for(pool).unwrap().commission_units > minted);
    assert_eq!(full.commitments.len(), claim_count);
    assert_eq!(full.reserved_slots, terminal_slots);
    assert!(full.commitments.len() + full.reserved_slots as usize <= MAX_CLAIMS);
    println!(
        "S05-P7 economic prefix checks PASS: exact completed history, stable old quote, common overlap source, current cursor, bounded selection and nine economic refusals; two genuine genesis-owner setup proofs, no claim proof construction"
    );
}

#[path = "reserve_tests.rs"]
mod reserve_tests;

#[test]
fn s06_p4_mature_merge_arithmetic_keeps_successor_headroom() {
    let f = fixture();
    let state = &f.state;
    let mut a = state.initial_metadata(f.delegator).unwrap();
    a.class = Class::Mature;
    a.maturity_seconds = 0;
    a.reservation = [0; 32];
    a.exposures.clear();
    a.effective_height = 3;
    let mut b = a.clone();
    b.effective_height = 7;
    // Metadata/accountant boundary DATA. The joined component trace supplies
    // real redemption lineage, proof, both nullifiers, held debit and payout.
    for (left, right, atoms, carry) in [
        (0, 0, 0, 0),
        (1, Q - 2, 0, Q - 1),
        (1, Q - 1, 1, 0),
        (Q - 1, Q - 1, 1, Q - 2),
    ] {
        a.units = Units::new(left).unwrap().into();
        b.units = Units::new(right).unwrap().into();
        let (successor, payout) = state.merged_metadata(&a, &b).unwrap();
        assert_eq!(payout, atoms);
        assert_eq!(successor.units.get(), u128::from(carry));
        assert_eq!(successor.effective_height, 7);
        assert_eq!(
            left + right,
            payout * Q + successor.units.units().unwrap().get()
        );
        // Both inputs release only their own reservations. Appending the
        // successor consumes one, and its future carry slot remains reserved.
        assert_eq!(a.reserved_slots() + b.reserved_slots(), 2);
        assert_eq!(successor.reserved_slots(), 1);
        assert_eq!(1 + successor.reserved_slots(), 2);
    }
    for variant in 0..4 {
        let mut invalid = b.clone();
        match variant {
            0 => invalid.pool = [99; 32],
            1 => invalid.role = Role::SelfBond,
            2 => invalid.class = Class::Resolved,
            3 => invalid.units = Units::new(Q).unwrap().into(),
            _ => unreachable!(),
        }
        assert!(state.merged_metadata(&a, &invalid).is_err());
    }
}

#[test]
fn s06_p1_genuine_partial_request_reserves_completion_and_refuses_overflow() {
    let f = fixture();
    let mut state = f.state.clone();
    let artifacts = Artifacts::shared().unwrap();
    let secret = scalar(44);
    let adoption = Witness::adoption(
        state.binding(),
        state.checkpoint(),
        f.delegator,
        secret.field(),
        state.initial_metadata(f.delegator).unwrap(),
        state.genesis.context().identity(),
        state.genesis.root(),
    )
    .unwrap();
    let evidence = artifacts.prove(&adoption).unwrap();
    state
        .apply_checked(&artifacts.verify(&evidence).unwrap())
        .unwrap();
    let input = adoption.output_claims()[0].clone();
    let cm = input
        .commitment(state.binding(), Artifacts::profile())
        .unwrap();
    let tree = cec_nam::proof::NoteTree::new(state.commitments()).unwrap();
    let index = state.commitments().iter().position(|c| *c == cm).unwrap();
    let nf = input
        .nullifier(state.binding(), Artifacts::profile(), secret.field())
        .unwrap();
    let outputs = state
        .requested_metadata(
            &input.metadata,
            Units::new(input.metadata.units.get() / 2 + 1).unwrap(),
            nf.bytes(),
        )
        .unwrap();
    let request = Witness::continuation(
        state.binding(),
        state.checkpoint(),
        state.root().unwrap(),
        &[input.clone()],
        vec![tree.membership(index as u32).unwrap()],
        secret.field(),
        outputs,
        Action::RequestExit,
        None,
        state.genesis.context().identity(),
        state.genesis.root(),
    )
    .unwrap();
    let checked = artifacts
        .verify(&artifacts.prove(&request).unwrap())
        .unwrap();
    state.check(&request.statement).unwrap();
    let freed = input.metadata.reserved_slots();
    let added: u32 = request
        .statement
        .outputs
        .iter()
        .map(|(_, m)| m.reserved_slots())
        .sum();
    assert!(added > freed);
    // Only the finite occupancy counter is synthetic. Both proofs, membership,
    // owner, outputs and economics are genuine, with the current claim anchor.
    let mut exact = state.clone();
    exact.reserved_slots = (MAX_CLAIMS
        - exact.commitments.len()
        - request.statement.outputs.len()
        - exact.reserve_record_slots()) as u32
        + freed
        - added;
    exact.check(&request.statement).unwrap();
    let mut overflow = exact.clone();
    overflow.reserved_slots += 1;
    let original = overflow.encode().unwrap();
    assert!(matches!(
        overflow.apply_checked(&checked),
        Err(Reject::Bounds)
    ));
    assert_eq!(overflow.encode().unwrap(), original);
    exact.apply_checked(&checked).unwrap();
    assert_eq!(
        exact.commitments.len() + exact.reserved_slots as usize + exact.reserve_record_slots(),
        MAX_CLAIMS
    );
    let reserved = request.output_claims().last().unwrap();
    assert_eq!(reserved.metadata.reserved_slots(), 4);
    // Both subsequent zero-payout appends are already prepaid: changing the
    // representation consumes one append and releases exactly one terminal slot.
    // These are metadata-only capacity DATA, not accepted settlement outputs.
    let mut exit_budget = reserved.metadata.clone();
    exit_budget.class = Class::Exit;
    let mut resolved_budget = exit_budget.clone();
    resolved_budget.class = Class::Resolved;
    assert_eq!(
        reserved.metadata.reserved_slots(),
        1 + exit_budget.reserved_slots()
    );
    assert_eq!(
        exit_budget.reserved_slots(),
        1 + resolved_budget.reserved_slots()
    );
    assert_eq!(
        reserved.metadata.exposures,
        input
            .metadata
            .exposures
            .iter()
            .map(|e| {
                let mut e = e.clone();
                e.basis = request.statement.outputs.last().unwrap().1.units;
                e
            })
            .collect::<Vec<_>>()
    );
    println!(
        "S06-P1 capacity PASS: two genuine proofs, partial outputs prepay terminal slots, optional overflow refuses atomically; occupancy counter synthetic, no cap increase"
    );
}

#[test]
fn s06_p5_exact_selfbond_minimum_and_genuine_shortfall_reducer() {
    genuine_shortfall_reducer(false);
}

#[test]
fn s06_fast_epoch_genuine_shortfall_h5_h6_e7() {
    genuine_shortfall_reducer(true);
}

fn genuine_shortfall_reducer(fast: bool) {
    let f = build_fixture_count(100_000, true, 4);
    let mut config = f.state.config;
    if fast {
        config.local_profile = cec_core::pndr_s28_capacity::DposS06Local::identity();
    }
    let mut s = State::initialize(&f.state.genesis, &f.trust, config).unwrap();
    let snapshot = config.epoch_blocks();
    assert_eq!(snapshot, if fast { 5 } else { 240 });
    let effective = snapshot + 2;
    // The original first pool has 3 operator atoms, one foreign delegation atom,
    // and zero commission. Select from authenticated rights, not sorted IDs.
    let right = s
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.role == Role::Delegation)
        .unwrap()
        .clone();
    let pool = right.pool;
    let initial = s
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.pool == pool && e.role == Role::SelfBond)
        .unwrap()
        .clone();
    let m = s.initial_metadata(initial.identity).unwrap();
    let account = s.pools[&pool].clone();
    assert_eq!(account.operator.get(), u128::from(3 * Q));
    assert_eq!(account.delegation.get(), u128::from(Q));
    assert_eq!(s.commission_rate(pool).unwrap(), 0);
    let equality = Units::new(Q).unwrap();
    let shortfall = Units::new(Q + 1).unwrap();
    let equal_pool = account.pool.exit(equality).unwrap().0;
    assert!(
        registry::select(
            pool,
            account.consensus,
            equal_pool,
            account.operator.checked_sub(equality).unwrap(),
            account.minimum
        )
        .is_ok()
    );
    let below_pool = account.pool.exit(shortfall).unwrap().0;
    assert!(
        registry::select(
            pool,
            account.consensus,
            below_pool,
            account.operator.checked_sub(shortfall).unwrap(),
            account.minimum
        )
        .is_err()
    );
    // Public composition accepts both financial requests, without rounding the
    // fractional-quanta shortfall or trapping funds to retain validator status.
    assert!(s.requested_metadata(&m, equality, [91; 32]).is_ok());
    assert!(s.requested_metadata(&m, shortfall, [91; 32]).is_ok());

    let a = Artifacts::shared().unwrap();
    let adopt = Witness::adoption(
        s.binding(),
        s.checkpoint(),
        initial.identity,
        scalar(77).field(),
        m,
        s.genesis.context().identity(),
        s.genesis.root(),
    )
    .unwrap();
    let adopt_proof = a.prove(&adopt).unwrap();
    s.begin_finalized(1, 1, 0, [1; 32], [99; 32], &[]).unwrap();
    s.apply_checked(&a.verify(&adopt_proof).unwrap()).unwrap();
    s.finish_finalized(0, 0).unwrap();
    let claim = adopt.output_claims()[0].clone();
    let request_id = claim
        .nullifier(s.binding(), Artifacts::profile(), scalar(77).field())
        .unwrap()
        .bytes();
    let outputs = s
        .requested_metadata(&claim.metadata, shortfall, request_id)
        .unwrap();
    let tree = cec_nam::proof::NoteTree::new(s.commitments()).unwrap();
    let request = Witness::continuation(
        s.binding(),
        s.checkpoint(),
        tree.root(),
        &[claim],
        vec![tree.membership(0).unwrap()],
        scalar(77).field(),
        outputs,
        Action::RequestExit,
        None,
        s.genesis.context().identity(),
        s.genesis.root(),
    )
    .unwrap();
    let request_proof = a.prove(&request).unwrap();
    let checked = a.verify(&request_proof).unwrap();
    s.begin_finalized(2, 2, 0, [2; 32], [99; 32], &[]).unwrap();
    s.apply_checked(&checked).unwrap();
    s.finish_finalized(0, 0).unwrap();
    let pending = s.diagnostics_for(pool).unwrap();
    assert_eq!(pending.operator_units, account.operator);
    assert_eq!(pending.delegator_units, account.delegation);
    assert_eq!(pending.effective_operator_exited_units, 0);
    for h in 3..=snapshot {
        block(&mut s, h, 0);
    }
    let emitted = s.authority_at(effective).unwrap();
    assert_eq!(s.current().len(), 4);
    assert_eq!(emitted.len(), 3);
    assert!(!emitted.iter().any(|p| p.pool == pool));
    assert!(s.result(request_id).is_none());
    assert_eq!(s.pools[&pool].pool, account.pool);
    assert_eq!(s.pools[&pool].held, Units::ZERO);
    // H+1 still rewards the old book even when that makes a later ordinary
    // eligibility calculation different. The emitted removal is immutable.
    block(&mut s, snapshot + 1, 4_000_000);
    assert!(s.pools[&pool].funded_rewards > 0);
    assert!(
        s.funding_record(snapshot + 1)
            .unwrap()
            .allocations
            .contains_key(&pool)
    );
    assert_eq!(s.authority_at(effective).unwrap(), emitted);
    let before_e = s.pools[&pool].clone();
    let (expected_pool, expected_held) = before_e.pool.exit(shortfall).unwrap();
    block(&mut s, effective, 0);
    assert_eq!(s.current(), emitted);
    assert!(
        !s.funding_record(effective)
            .unwrap()
            .allocations
            .contains_key(&pool)
    );
    assert_eq!(s.result(request_id).unwrap().effective_height, effective);
    assert_eq!(
        s.result(request_id).unwrap().metadata.maturity_seconds,
        u128::from(effective + config.unbonding_seconds)
    );
    assert_eq!(s.pools[&pool].pool, expected_pool);
    assert_eq!(s.pools[&pool].held, expected_held);
    assert_eq!(s.pools[&pool].delegation, account.delegation);
    assert_eq!(
        s.pools[&pool].operator,
        account.operator.checked_sub(shortfall).unwrap()
    );
    assert_eq!(
        s.diagnostics_for(pool)
            .unwrap()
            .effective_operator_exited_units,
        u128::from(shortfall.get())
    );
    assert_eq!(
        s.result(request_id).unwrap().quote_backing,
        before_e.pool.backing
    );
    let bytes = s.encode().unwrap();
    let mut reopened = State::decode(&s.genesis, &f.trust, s.config, &bytes).unwrap();
    assert_eq!(reopened.encode().unwrap(), bytes);
    assert!(reopened.apply_checked(&checked).is_err());
    assert_eq!(reopened.encode().unwrap(), bytes);
    let mut wrong_role = s.clone();
    wrong_role
        .requests
        .get_mut(&request_id)
        .unwrap()
        .pending
        .role = Role::Delegation;
    assert!(wrong_role.encode().is_err());
    // This is economic/scheduler COMPONENT evidence. No post-removal financial
    // certificate or changed-member signing permission is constructed here.
}

#[test]
fn s06_p5_commission_history_refusals_and_role_pending_bounds() {
    let f = build_fixture_count(100_000, true, 3);
    let mut s = f.state.clone();
    block(&mut s, 1, 4_000_000);
    let pool = s
        .pool_ids()
        .into_iter()
        .find(|id| s.commission_rate(*id).unwrap() > 0)
        .unwrap();
    let c = s.commission_credit_through(pool, 1).unwrap();
    // A real funded quote is still not accepted/materialized ownership.
    assert!(
        s.requested_metadata(&c.metadata, c.metadata.units, [91; 32])
            .is_err()
    );
    let a = Artifacts::shared().unwrap();
    let w = Witness::adoption(
        s.binding(),
        s.checkpoint(),
        c.identity,
        scalar(77).field(),
        c.metadata.clone(),
        s.genesis.context().identity(),
        s.genesis.root(),
    )
    .unwrap()
    .with_commission_selection(c.selection())
    .unwrap();
    let proof = a.prove(&w).unwrap();
    s.begin_finalized(2, 2, 0, [2; 32], [99; 32], &[]).unwrap();
    s.apply_checked(&a.verify(&proof).unwrap()).unwrap();
    s.finish_finalized(0, 0).unwrap();
    assert!(
        s.requested_metadata(&c.metadata, c.metadata.units, [91; 32])
            .is_ok()
    );
    for mutation in 0..6 {
        let mut m = c.metadata.clone();
        match mutation {
            0 => m.role = Role::Delegation,
            1 => m.pool = s.pool_ids().into_iter().find(|id| *id != pool).unwrap(),
            2 => m.exposures[0].history = [89; 32],
            3 => {
                m.exposures[0].basis = m.exposures[0]
                    .basis
                    .checked_add(Units::new(1).unwrap())
                    .unwrap()
            }
            4 => m.exposures[0].debt = Units::new(1).unwrap(),
            _ => m.effective_height += 1,
        }
        assert!(s.requested_metadata(&m, m.units, [91; 32]).is_err());
    }
    for profile in [
        cec_core::pndr_s28_capacity::DposI5Local::identity(),
        cec_core::pndr_s28_capacity::DposP3Local::identity(),
        cec_core::pndr_s28_capacity::DposP5Local::identity(),
        cec_core::pndr_s28_capacity::DposP6Local::identity(),
        cec_core::pndr_s28_capacity::DposP7Local::identity(),
        cec_core::pndr_s28_capacity::DposP9Local::identity(),
        cec_core::pndr_s28_capacity::DposP10Local::identity(),
        cec_core::pndr_s28_capacity::DposP11Local::identity(),
    ] {
        let mut live = s.clone();
        live.config.local_profile = profile;
        assert!(!live.config.operator_share_exits());
        assert!(
            live.requested_metadata(&c.metadata, c.metadata.units, [91; 32])
                .is_err()
        );
    }
    // Reserve each role independently. DATA occupancy uses real source metadata;
    // the joined test supplies genuine requests and durable monetary persistence.
    let initial = s
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.role == Role::SelfBond && e.pool == pool)
        .unwrap()
        .identity;
    let m = s.initial_metadata(initial).unwrap();
    let pending = s
        .requested_metadata(&m, m.units, [91; 32])
        .unwrap()
        .pop()
        .unwrap();
    s.commitments.push(scalar(209)); // DATA: original genesis SHARE source append.
    s.commitments.push(scalar(210));
    s.spent.insert([91; 32]);
    s.requests.insert(
        [91; 32],
        scheduler::Request {
            mode: scheduler::RequestMode::Fixed,
            statement: [92; 32],
            pending,
            requested_height: 2,
            requested_seconds: 2,
            effective_height: None,
            result: None,
            realized: false,
        },
    );
    // Funded commission is additional current SelfBond. Reserving just the
    // initial claim cannot exhaust that role subtotal. Reserve a distinct
    // accepted prefix branch too, leaving one share quantum unrequested.
    let commission_units = c
        .metadata
        .units
        .checked_sub(Units::new(1).unwrap())
        .unwrap();
    let pending = s
        .requested_metadata(&c.metadata, commission_units, [93; 32])
        .unwrap()
        .pop()
        .unwrap();
    s.commitments.push(scalar(212));
    s.spent.insert([93; 32]);
    s.requests.insert(
        [93; 32],
        scheduler::Request {
            mode: scheduler::RequestMode::Fixed,
            statement: [94; 32],
            pending,
            requested_height: 2,
            requested_seconds: 2,
            effective_height: None,
            result: None,
            realized: false,
        },
    );
    assert!(s.requested_metadata(&m, m.units, [95; 32]).is_err());
    let bytes = s.encode().unwrap();
    assert_eq!(
        State::decode(&s.genesis, &f.trust, s.config, &bytes)
            .unwrap()
            .encode()
            .unwrap(),
        bytes
    );
}

#[test]
fn s06_p5_operator_inactive_finality_and_mixed_role_reservations() {
    let f = build_fixture_count(100_000, true, 5);
    let mut s = f.state.clone();
    block(&mut s, 1, 0);
    let inactive = s
        .genesis
        .partition()
        .pools()
        .iter()
        .find(|p| p.registration.paused)
        .unwrap()
        .registration
        .pool;
    // The paused pool has both independently owned genesis roles. Its pending
    // operator and foreign-delegator obligations coexist without role borrowing.
    s.begin_finalized(2, 2, 17, [2; 32], [99; 32], &[]).unwrap();
    let mut requests = Vec::new();
    for (i, role) in [Role::SelfBond, Role::Delegation].into_iter().enumerate() {
        let entitlement = s
            .genesis
            .partition()
            .entitlements()
            .iter()
            .find(|e| e.pool == inactive && e.role == role)
            .unwrap()
            .identity;
        let m = s.initial_metadata(entitlement).unwrap();
        let id = [101 + i as u8; 32];
        let units = Units::new(m.units.get() / 2).unwrap();
        let pending = s.requested_metadata(&m, units, id).unwrap().pop().unwrap();
        s.commitments.push(scalar(221 + i as u8)); // DATA: distinct SHARE source append.
        s.commitments.push(scalar(211 + i as u8));
        s.spent.insert(id);
        s.requests.insert(
            id,
            scheduler::Request {
                mode: scheduler::RequestMode::Fixed,
                statement: [103 + i as u8; 32],
                pending,
                requested_height: 2,
                requested_seconds: 2,
                effective_height: None,
                result: None,
                realized: false,
            },
        );
        requests.push((id, role, units));
    }
    let before = s.pools[&inactive].clone();
    s.finish_finalized(0, 0).unwrap();
    for (id, role, units) in requests {
        let r = s.result(id).unwrap();
        assert_eq!(r.effective_height, 2);
        assert!(r.metadata.role == role);
        assert_eq!(r.metadata.maturity_seconds, 10);
        assert_eq!(
            s.pools[&inactive].role_units(role),
            before.role_units(role).checked_sub(units).unwrap()
        );
    }
    let bytes = s.encode().unwrap();
    assert_eq!(
        State::decode(&s.genesis, &f.trust, s.config, &bytes)
            .unwrap()
            .encode()
            .unwrap(),
        bytes
    );
}

#[path = "target_tests.rs"]
mod target_tests;

#[path = "horizon_tests.rs"]
mod horizon_tests;

#[path = "p8_tests.rs"]
mod p8_tests;

pub(super) fn redelegation_fixture() -> State {
    reserve_tests::reserve_fixture().0
}

#[path = "entry_tests.rs"]
mod entry_tests;

#[test]
fn swaps_s08_fast_epoch_snapshot_and_retained_state() {
    let f = build_fixture_count(100_000, true, 4);
    let mut config = f.state.config;
    config.local_profile = cec_core::pndr_s28_capacity::SwapsS08Local::identity();
    let mut swaps = State::initialize(&f.state.genesis, &f.trust, config).unwrap();
    // The shared empty-tree root must retain the staking codec's exact relation.
    let mut empty = FieldBytes::new([0; 32]).unwrap().field();
    for level in 0..cec_nam::note::DEPTH {
        empty = cec_nam::note::tree_hash(level, empty, empty);
    }
    assert!(swaps.commitments().is_empty());
    assert_eq!(
        swaps.root().unwrap().bytes(),
        FieldBytes::from_field(empty).bytes()
    );
    assert_eq!(swaps.config().epoch_blocks(), 5);
    assert!(swaps.is_snapshot(5));
    assert!(swaps.is_snapshot(10));
    assert!(!swaps.is_snapshot(6));
    assert_eq!((1..=4096).filter(|h| swaps.is_snapshot(*h)).count(), 819);
    let initial_receipt = swaps.checked_reward_history.clone();
    assert!(swaps.checked_reward_history_matches(swaps.encode_with_hash().unwrap().1));
    assert!(
        !f.state
            .checked_reward_history_matches(f.state.state_hash().unwrap())
    );
    // Ordinary and epoch transitions retain exact public-codec equivalence,
    // including nonzero common-ledger reward and fee accounting.
    for height in 1..=25 {
        swaps
            .begin_finalized(height, height, 0, [height as u8 | 1; 32], [99; 32], &[])
            .unwrap();
        assert!(swaps.encode_with_hash().is_err());
        swaps.finish_finalized(height * 100, height % 3).unwrap();
        let (bytes, hash) = swaps.encode_with_hash().unwrap();
        assert!(swaps.checked_reward_history_matches(hash));
        if [4, 5, 25].contains(&height) {
            assert_eq!(bytes, swaps.encode().unwrap());
        }
    }
    assert!(swaps.monetary.is_none());
    let before = swaps.clone();
    let (bytes, hash) = swaps.encode_with_hash().unwrap();
    assert_eq!(hash, swaps.state_hash().unwrap());
    assert!(swaps == before);
    let restored = State::decode(&swaps.genesis, &f.trust, config, &bytes).unwrap();
    assert_eq!(restored.encode().unwrap(), bytes);
    assert!(restored.checked_reward_history_matches(hash));

    // A missing or crossed receipt is not authority. A complete old state can
    // establish a fresh receipt only through the full audit before advancing.
    for receipt in [codec::CheckedRewardHistory::default(), initial_receipt] {
        let mut missing = restored.clone();
        missing.checked_reward_history = receipt;
        assert!(missing == restored);
        assert!(!missing.checked_reward_history_matches(hash));
        assert_eq!(missing.encode_with_hash().unwrap().0, bytes);
        block(&mut missing, 26, 2_600);
        let (advanced, advanced_hash) = missing.encode_with_hash().unwrap();
        assert!(missing.checked_reward_history_matches(advanced_hash));
        assert_eq!(advanced, missing.encode().unwrap());
    }

    let mut pending = restored.clone();
    pending
        .begin_finalized(26, 26, 0, [27; 32], [99; 32], &[])
        .unwrap();
    let mut missing_pending = pending.clone();
    missing_pending.checked_reward_history = codec::CheckedRewardHistory::default();
    let mut changed_pending = pending.clone();
    changed_pending
        .in_progress
        .as_mut()
        .unwrap()
        .exits
        .push([7; 32]);
    let mut owner_append = pending;
    // COMPONENT DATA mutation of an owner field, not a newly authorized claim.
    owner_append.commitments.push(scalar(237));
    for mut changed in [missing_pending, changed_pending, owner_append] {
        changed.finish_finalized(2_600, 2).unwrap();
        let (changed_bytes, changed_hash) = changed.encode_with_hash().unwrap();
        assert!(!changed.checked_reward_history_matches(changed_hash));
        assert_eq!(changed_bytes, changed.encode().unwrap());
    }

    // These fields are omitted from the ordinary encoded bytes. They still
    // invalidate reuse, including the permit omitted through its anchor.
    let mut crossed_binding = restored.clone();
    crossed_binding.binding[0] ^= 1;
    assert!(!crossed_binding.checked_reward_history_matches(hash));
    assert!(crossed_binding.encode_with_hash().is_err());
    let mut armed = restored.clone();
    let permit = cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension::verify(
        &cec_core::pndr_swaps_s08_extension::approved_permit_bytes().unwrap(),
    )
    .unwrap();
    assert!(armed.height <= permit.anchor().height);
    armed.operational_extension = Some(permit);
    assert!(!armed.checked_reward_history_matches(hash));
    assert_eq!(armed.encode_with_hash().unwrap().0, bytes);
    let successor = cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension::verify(
        &cec_core::pndr_swaps_s08_extension::approved_successor_permit_bytes().unwrap(),
    )
    .unwrap();
    armed.operational_extension = Some(successor);
    assert!(!armed.checked_reward_history_matches(hash));
    assert_eq!(armed.encode_with_hash().unwrap().0, bytes);

    let mut reserve_transient = restored.clone();
    reserve_transient
        .transient_reserve_captures
        .insert([1; 32], ([2; 32], 25, Units::ZERO));
    let mut move_transient = restored.clone();
    move_transient
        .transient_move_flows
        .insert([1; 32], ([2; 32], [3; 32], Units::ZERO));
    let mut entry_transient = restored.clone();
    entry_transient
        .transient_entry_units
        .insert([1; 32], ([2; 32], Role::SelfBond, Units::ZERO));
    for transient in [reserve_transient, move_transient, entry_transient] {
        assert!(!transient.checked_reward_history_matches(hash));
        assert!(transient.encode_with_hash().is_err());
    }

    let mut corrupt = restored.clone();
    corrupt.blocks.get_mut(&1).unwrap().reward_atoms += 1;
    assert!(corrupt.encode().is_err());
    assert!(corrupt.state_hash().is_err());
    assert!(corrupt.encode_with_hash().is_err());
    assert!(
        corrupt
            .begin_finalized(26, 26, 0, [27; 32], [99; 32], &[])
            .is_err()
    );
    assert_eq!(restored.config().epoch_blocks(), 5);
    assert_eq!(restored.is_snapshot(5), swaps.is_snapshot(5));
    config.local_profile =
        hex::decode("9a5fd3d60c65f13e1ed8e4eff30ac0f462492d0ae2d978fb857f1b7f5c5fcda1")
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(config.epoch_blocks(), 240);
    assert!(!config.native_financial());
}
#[test]
fn swaps_s07_fast_epoch_snapshot_and_retained_state() {
    let f = build_fixture_count(100_000, true, 4);
    let mut config = f.state.config;
    config.local_profile = cec_core::pndr_s28_capacity::SwapsS07Local::identity();
    let swaps = State::initialize(&f.state.genesis, &f.trust, config).unwrap();
    assert_eq!(swaps.config().epoch_blocks(), 5);
    assert!(swaps.is_snapshot(5));
    assert!(swaps.is_snapshot(10));
    assert!(!swaps.is_snapshot(6));
    assert_eq!((1..=4096).filter(|h| swaps.is_snapshot(*h)).count(), 819);
    let restored =
        State::decode(&swaps.genesis, &f.trust, config, &swaps.encode().unwrap()).unwrap();
    assert_eq!(restored.config().epoch_blocks(), 5);
    assert_eq!(restored.is_snapshot(5), swaps.is_snapshot(5));
    config.local_profile =
        hex::decode("9a5fd3d60c65f13e1ed8e4eff30ac0f462492d0ae2d978fb857f1b7f5c5fcda1")
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(config.epoch_blocks(), 240);
    assert!(!config.native_financial());
}

#[test]
fn swaps_s06_fast_epoch_snapshot_and_retained_state() {
    let f = build_fixture_count(100_000, true, 4);
    let mut config = f.state.config;
    config.local_profile = cec_core::pndr_s28_capacity::SwapsS06Local::identity();
    let swaps = State::initialize(&f.state.genesis, &f.trust, config).unwrap();
    assert_eq!(swaps.config().epoch_blocks(), 5);
    assert!(swaps.is_snapshot(5));
    assert!(swaps.is_snapshot(10));
    assert!(!swaps.is_snapshot(6));
    assert_eq!((1..=4096).filter(|h| swaps.is_snapshot(*h)).count(), 819);
    let restored =
        State::decode(&swaps.genesis, &f.trust, config, &swaps.encode().unwrap()).unwrap();
    assert_eq!(restored.config().epoch_blocks(), 5);
    assert_eq!(restored.is_snapshot(5), swaps.is_snapshot(5));
    config.local_profile =
        hex::decode("9a5fd3d60c65f13e1ed8e4eff30ac0f462492d0ae2d978fb857f1b7f5c5fcda1")
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(config.epoch_blocks(), 240);
    assert!(!config.native_financial());
}

#[test]
fn s06_fast_epoch_profile_capacity_horizon_and_terminal_reopen() {
    let f = build_fixture_count(100_000, true, 4);
    let mut config = f.state.config;
    assert_eq!(config.epoch_blocks(), 240);
    for profile in [
        cec_core::pndr_s28_capacity::DposI5Local::identity(),
        cec_core::pndr_s28_capacity::DposP11Local::identity(),
        cec_core::pndr_s28_capacity::NamS10Local::identity(),
        cec_core::pndr_s28_capacity::NamS12Local::identity(),
        cec_core::pndr_s28_capacity::SwapsS04Local::identity(),
        cec_core::pndr_s28_capacity::SwapsS05Local::identity(),
    ] {
        config.local_profile = profile;
        assert_eq!(config.epoch_blocks(), 240);
    }
    config.local_profile = cec_core::pndr_s28_capacity::DposS06Local::identity();
    assert_eq!(config.epoch_blocks(), 5);
    let mut state = State::initialize(&f.state.genesis, &f.trust, config).unwrap();
    // Same independently counted QN01 layout delta: 4*40 + 4096*16.
    assert_eq!(
        state.maximum_encoded_bytes().unwrap(),
        6_295_008 + 4 * 40 + 4096 * 16
    );
    assert_eq!(
        codec::capacity_bytes(4, 5, 4, EPOCH).unwrap(),
        6_054_408 + 4 * 40 + 4096 * 16
    );
    assert!(codec::capacity_bytes(4, 5, 4, 0).is_err());
    assert!(state.is_snapshot(5));
    assert!(!state.is_snapshot(6));
    assert_eq!((1..=4096).filter(|h| state.is_snapshot(*h)).count(), 819);
    let units = Units::new(1).unwrap();
    // Full, retained and all-retained targets reserve the actual E5 cadence.
    for (last, retained, withdrawn) in [
        (4090, Units::ZERO, units),
        (4085, units, units),
        (4088, units, Units::ZERO),
    ] {
        assert!(
            state
                .check_target_horizon_at(last, retained, withdrawn)
                .is_ok()
        );
        assert!(
            state
                .check_target_horizon_at(last + 1, retained, withdrawn)
                .is_err()
        );
    }
    // Each latent active exit needs one epoch and three remaining steps.
    state.completion_active = 1;
    let fast_reserve = state.completion_block_reserve().unwrap();
    let mut default = state.clone();
    default.config.local_profile = funded_entry_core_profile();
    assert_eq!(default.config.epoch_blocks(), 240);
    assert_eq!(
        default.completion_block_reserve().unwrap() - fast_reserve,
        235
    );
    state.completion_active = 0;
    // Genuine finalized zero-reward records exercise all lifetime history slots.
    for height in 1..=4096 {
        block(&mut state, height, 0);
    }
    assert!(state.blocks.contains_key(&4095));
    assert!(state.blocks.contains_key(&4096));
    assert!(!state.blocks.contains_key(&4097));
    assert_eq!(state.history.len(), 819);
    assert_eq!(state.schedules.len(), 1);
    assert!(state.schedules.contains_key(&4097));
    assert!(state.authority_at(4097).is_ok());
    assert!(state.historical(4097).is_err());
    let bytes = state.encode().unwrap();
    assert!(bytes.len() <= state.maximum_encoded_bytes().unwrap());
    let mut reopened = State::decode(&state.genesis, &f.trust, config, &bytes).unwrap();
    assert_eq!(reopened.encode().unwrap(), bytes);
    assert!(
        reopened
            .begin_finalized(4097, 4097, 0, [1; 32], [99; 32], &[])
            .is_err()
    );
    assert_eq!(reopened.encode().unwrap(), bytes);
    assert!(State::decode(&state.genesis, &f.trust, f.state.config, &bytes).is_err());
}

#[path = "monetary_state_tests.rs"]
mod monetary_state_tests;
#[path = "retained_move_tests.rs"]
mod retained_move_tests;
#[path = "retained_partial_exit_tests.rs"]
mod retained_partial_exit_tests;
#[path = "retirement_tests.rs"]
mod retirement_tests;
#[path = "rotation_tests.rs"]
mod rotation_tests;
#[path = "s07_evidence_tests.rs"]
mod s07_evidence_tests;

#[cfg(test)]
pub(super) fn pr01_fixture() -> State {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    let fixture = FIXTURE.get_or_init(|| build_fixture_count(0, false, 4));
    State::initialize(
        &fixture.state.genesis,
        &fixture.trust,
        Config {
            initial_height: 1,
            protocol_minimum: 2,
            trust_seconds: TRUST_SECONDS,
            evidence_seconds: EVIDENCE_SECONDS,
            unbonding_seconds: UNBONDING_SECONDS,
            local_profile: s07_profile(),
        },
    )
    .unwrap()
}

#[path = "emergency_removal_tests.rs"]
mod emergency_removal_tests;

#[path = "rotation_removal_tests.rs"]
mod rotation_removal_tests;

#[path = "b03_tests.rs"]
mod b03_tests;

#[path = "vesting_tests.rs"]
mod vesting_tests;

#[path = "b10_p4_profile_tests.rs"]
mod b10_p4_profile_tests;

#[path = "b10_p5_profile_tests.rs"]
mod b10_p5_profile_tests;

#[path = "b10_p6_profile_tests.rs"]
mod b10_p6_profile_tests;

#[path = "b10_p7_profile_tests.rs"]
mod b10_p7_profile_tests;

#[path = "lifetime_tests.rs"]
mod lifetime_tests;

#[path = "lifetime_feasibility_tests.rs"]
mod lifetime_feasibility_tests;

#[path = "reward_sufficiency_tests.rs"]
mod reward_sufficiency_tests;

#[test]
fn a1_retained_state_roundtrip_and_publication_refusal() {
    // COMPONENT DATA through the actual canonical reducer/codec/storage owners.
    // No native signatures, owner proof, live elapsed clocks or financial primary.
    let fixture = build_fixture_count(100_000, false, 4);
    let config = Config {
        local_profile: cec_core::pndr_dpos_b10_a1_binding::profile(),
        trust_seconds: TRUST_SECONDS,
        evidence_seconds: EVIDENCE_SECONDS,
        unbonding_seconds: UNBONDING_SECONDS,
        ..fixture.state.config
    };
    let directory = std::env::temp_dir().join(format!("cec-a1-state-pages-{}", std::process::id()));
    assert!(!directory.exists());
    let context = State::retained_page_context(&fixture.state.genesis, config);
    assert!(State::initialize(&fixture.state.genesis, &fixture.trust, config).is_err());
    let mut state = State::initialize_retained(
        &fixture.state.genesis,
        &fixture.trust,
        config,
        &directory,
        context,
    )
    .unwrap();
    for height in 1..=10 {
        state
            .begin_finalized(height, height * 12, 0, [height as u8; 32], [99; 32], &[])
            .unwrap();
        if height == 1 {
            state.record_admission_permission([61; 32], 1).unwrap();
        }
        state.finish_finalized(4_000_000, 0).unwrap();
        assert_eq!(state.blocks.len(), 1);
        assert_eq!(state.retained_blocks.as_ref().unwrap().count(), height);
    }
    assert_eq!(
        state.max_native_height(),
        cec_core::pndr_dpos_b10_a1_binding::SEGMENT_BLOCKS
    );
    assert_eq!(state.retained_history_generation(), Some(0));
    assert_eq!(state.admission_permission(&[61; 32]).unwrap(), Some(1));
    assert_eq!(state.funded_subsidy_atoms(), 40_000_000);
    assert!(state.history_record(1).unwrap().is_some());
    state.validate().unwrap();
    {
        let mut crossed = state.clone();
        let mut older = crossed.history_record(9).unwrap().unwrap();
        older.block[0] ^= 1;
        crossed.blocks.insert(9, older);
        assert_eq!(crossed.encode(), Err(Reject::State));
        assert_eq!(
            crossed.retained_history_root(),
            state.retained_history_root()
        );
    }
    let rows = state
        .history_records(config.initial_height, state.height)
        .collect::<Result<Vec<_>>>()
        .expect("all retained public record codecs");
    assert_eq!(rows.len(), 10);
    state
        .validate_durable()
        .expect("full retained economic replay");
    let raw = state.encode().unwrap();
    let mut reopened = State::decode_retained(
        &state.genesis,
        &fixture.trust,
        config,
        &raw,
        &directory,
        context,
    )
    .unwrap();
    assert!(reopened == state);
    assert_eq!(reopened.encode().unwrap(), raw);
    assert!(State::decode(&state.genesis, &fixture.trust, config, &raw).is_err());
    let mut wrong = context;
    wrong.config[0] ^= 1;
    assert!(
        State::decode_retained(
            &state.genesis,
            &fixture.trust,
            config,
            &raw,
            &directory,
            wrong
        )
        .is_err()
    );
    reopened
        .begin_finalized(11, 132, 0, [11; 32], [99; 32], &[])
        .unwrap();
    let before = reopened.clone();
    let root = before.retained_history_root();
    reopened
        .set_retained_publication_budget(Some(std::sync::Arc::new(|_, _| Err(()))))
        .unwrap();
    assert!(reopened.finish_finalized(4_000_000, 0).is_err());
    assert!(reopened == before);
    assert_eq!(reopened.retained_history_root(), root);
    reopened.set_retained_publication_budget(None).unwrap();
    reopened.finish_finalized(4_000_000, 0).unwrap();
    assert_eq!(reopened.funded_subsidy_atoms(), 44_000_000);
    drop(before);
    drop(reopened);
    drop(state);
    std::fs::remove_dir_all(directory).unwrap();
}

#[path = "history_receipt_tests.rs"]
mod history_receipt_tests;

#[cfg(feature = "local-fault-tests")]
#[path = "retained_family_tests.rs"]
mod retained_family_tests;

#[cfg(feature = "local-fault-tests")]
#[path = "retained_wide_tests.rs"]
mod retained_wide_tests;

#[cfg(feature = "local-fault-tests")]
#[path = "retained_controls_tests.rs"]
mod retained_controls_tests;

#[cfg(feature = "local-fault-tests")]
#[path = "retained_evidence_tests.rs"]
mod retained_evidence_tests;
