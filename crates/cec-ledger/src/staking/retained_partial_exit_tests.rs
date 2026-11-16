//! Prospective A3 COMPONENT DATA through the production State reducer. Genesis
//! authorization is genuine; public claim appends, block hashes and signed-offline
//! aging coordinates are DATA, not owner-proof, native-signing or payout evidence.
use super::*;
use cec_nam::dpos::{Class, Metadata, Statement};
use monetary_state::{EconomicDebit, EconomicDebitKind};

pub(super) fn genesis_fixture() -> Fixture {
    let count = 4usize;
    let protocol_minimum = 2;
    let schedule = gp::Schedule {
        origin_height: 0,
        interval_blocks: 1,
    };
    let selected_policy = resource_policy();
    let proof = nam_artifacts().identity();
    let policy = selected_policy.id().unwrap();
    let network = [143; 32];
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
    let allocations = [
        (0, 100, owners[2]),
        (1, 30 * t - 1000, owners[0]),
        (2, 120 * t, owners[1]),
        (3, 50 * t, owners[0]),
        (4, 300, owners[0]),
        (5, 300, owners[0]),
        (6, 300, owners[0]),
    ]
    .map(|(ordinal, amount, owner)| Allocation {
        asset: NATIVE,
        ordinal,
        amount,
        owner,
    });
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
            classes: (0..7)
                .map(|i| {
                    if i == 3 {
                        gp::AllocationClass::PeerLync
                    } else {
                        gp::AllocationClass::PublicRecipient
                    }
                })
                .collect(),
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
        let local_rate = 250_000;
        let registration = gp::Registration {
            pool: gp::stable_pool_id(network, admin.verifying_key().to_bytes()),
            operator: admin.verifying_key().to_bytes(),
            consensus: consensus.verifying_key().to_bytes(),
            financial_owner: owners[1],
            initial_commission: local_rate,
            commission: local_rate,
            maximum_commission: local_rate,
            self_bond_minimum: 10,
            metadata: String::new(),
            sequence: 0,
            paused: false,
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
    ids.sort();
    let ic = plan
        .instruction_context(&allocation_state, proof, policy)
        .unwrap();
    let artifacts = gp::OwnerArtifacts::derive().unwrap();
    for (ordinal, role, secret, amounts) in [
        (1, Role::Delegation, 77, [69, 0, 9, 9]),
        (2, Role::SelfBond, 88, [10; 4]),
    ] {
        let instruction = gp::Instruction {
            allocation: gp::AllocationKey {
                asset: NATIVE,
                ordinal,
            },
            revision: 1,
            legs: ids
                .iter()
                .zip(amounts)
                .filter(|(_, amount)| *amount > 0)
                .map(|(pool, amount)| gp::Leg {
                    pool: *pool,
                    amount,
                    role,
                })
                .collect(),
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
        .find(|e| e.role == Role::Delegation && e.amount == 69)
        .unwrap()
        .identity;
    let config = Config {
        initial_height: 1,
        protocol_minimum,
        trust_seconds: 5,
        evidence_seconds: 6,
        unbonding_seconds: 7,
        local_profile: commission_core_profile(),
    };
    Fixture {
        state: State::initialize(&genesis, &trust, config).unwrap(),
        trust,
        delegator,
    }
}

pub(super) fn seconds(height: u64) -> u64 {
    100 + 12 * (height - 1)
}
pub(super) fn begin(state: &mut State, height: u64, age: u64) {
    state
        .begin_finalized(
            height,
            seconds(height) + age,
            0,
            [height as u8; 32],
            [199; 32],
            &[],
        )
        .unwrap();
}
pub(super) fn finish(state: &mut State) {
    state.finish_finalized(4_000_000, 0).unwrap();
}
pub(super) fn statement(
    state: &State,
    action: Action,
    tag: u8,
    input: Option<Metadata>,
    outputs: Vec<Metadata>,
) -> Statement {
    Statement {
        nam_context: state.genesis.context().identity(),
        native_root: state.genesis.root(),
        binding: state.binding(),
        profile: Artifacts::profile(),
        checkpoint: state.checkpoint(),
        action,
        entitlement: [0; 32],
        commission_selection: None,
        reserve_selection: None,
        target_atoms: None,
        move_destination: None,
        genesis_owner: scalar(0),
        root: if input.is_some() {
            state.root().unwrap()
        } else {
            scalar(0)
        },
        nullifiers: input.iter().map(|_| scalar(tag)).collect(),
        inputs: input.into_iter().collect(),
        outputs: outputs
            .into_iter()
            .enumerate()
            .map(|(i, m)| (scalar(150 + 4 * tag + i as u8), m))
            .collect(),
        payout_atoms: 0,
        payout_commitment: None,
    }
}

/// The same public component-data seam as monetary_state_tests: genuine owning
/// metadata/checks, completion and monetary reducers; no manufactured CheckedClaim.
pub(super) fn apply_data(state: &mut State, s: &Statement) {
    state.check(s).unwrap_or_else(|error| {
        panic!(
            "A3 component H{} action{} check: {error:?}",
            state.height, s.action as u8
        )
    });
    let before = state.clone();
    let freed = if s.action == Action::Adopt {
        8
    } else {
        s.inputs.iter().map(Metadata::reserved_slots).sum()
    };
    state.reserved_slots = state.reserved_slots - freed
        + s.outputs
            .iter()
            .map(|(_, m)| m.reserved_slots())
            .sum::<u32>();
    state
        .commitments
        .extend(s.outputs.iter().map(|(cm, _)| *cm));
    if s.action == Action::Adopt {
        state.consumed.insert(s.entitlement);
    } else {
        state.spent.extend(s.nullifiers.iter().map(|nf| nf.bytes()));
    }
    let kind = match s.action {
        Action::RequestExit | Action::RequestMove => {
            state.requests.insert(
                s.nullifiers[0].bytes(),
                scheduler::Request {
                    mode: if s.action == Action::RequestMove {
                        scheduler::RequestMode::Move(redelegation::MoveRecord {
                            accepted_operation: 0,
                            destination: s.move_destination.unwrap(),
                            result: None,
                        })
                    } else {
                        scheduler::RequestMode::Fixed
                    },
                    statement: digest(b"CEC/DPoS/owner-request/v1", &[&s.encode().unwrap()]),
                    pending: s.outputs.last().unwrap().1.clone(),
                    requested_height: state.height,
                    requested_seconds: state.seconds,
                    effective_height: None,
                    result: None,
                    realized: false,
                },
            );
            Some(EconomicDebitKind::ReserveBranches {
                count: before.economic_reservation_count(s).unwrap() as u32,
            })
        }
        Action::RealizeExit | Action::RealizeMove => {
            state
                .requests
                .get_mut(&s.inputs[0].reservation)
                .unwrap()
                .realized = true;
            None
        }
        Action::Redeem => Some(EconomicDebitKind::Redeem {
            domain: before.economic_exit_domain(&s.inputs[0]).unwrap(),
        }),
        _ => None,
    };
    if s.payout_atoms > 0 {
        let height = state.height;
        let paid = Units::from_atoms(s.payout_atoms).unwrap();
        let p = state.account_mut(s.inputs[0].pool).unwrap();
        p.held = p.held.checked_sub(paid).unwrap();
        p.paid_native += u128::from(paid.get());
        *p.paid_by_height.entry(height).or_default() += u128::from(paid.get());
    }
    state
        .apply_completion_transition(&before, s, false)
        .unwrap();
    if let Some(kind) = kind {
        let reservation = matches!(kind, EconomicDebitKind::ReserveBranches { .. });
        let debit = EconomicDebit {
            height: state.height,
            operation_index: 0,
            statement: digest(b"CEC/DPoS/owner-request/v1", &[&s.encode().unwrap()]),
            nullifier: s.nullifiers[0].bytes(),
            second_nullifier: None,
            pool: s.inputs[0].pool,
            role: s.inputs[0].role,
            kind,
            input_units: if reservation {
                Units::ZERO
            } else {
                s.inputs[0].units.units().unwrap()
            },
            payout_atoms: s.payout_atoms,
            carry: if reservation {
                Units::ZERO
            } else {
                s.outputs[0].1.units.units().unwrap()
            },
        };
        state.monetary_debits.push(debit.clone());
        state
            .update_economic(|current, book| current.economic_apply_debit(book, &debit))
            .unwrap();
    }
    state.validate().unwrap();
}
pub(super) fn unchanged_refusal(state: &State, s: &Statement) {
    let before = state.clone();
    let root = state.retained_history_root();
    let generation = state.retained_page_generation();
    assert!(state.check(s).is_err());
    assert!(*state == before);
    assert_eq!(state.retained_history_root(), root);
    assert_eq!(state.retained_page_generation(), generation);
}

#[test]
fn a3_genuine_genesis_partial_exit_prices_origin_branches_and_retained_crossing() {
    let fixture = genesis_fixture();
    let config = Config {
        local_profile: cec_core::pndr_dpos_b10_a1_binding::profile(),
        trust_seconds: 5 * 86400,
        evidence_seconds: 6 * 86400,
        unbonding_seconds: 7 * 86400,
        ..fixture.state.config
    };
    let directory =
        std::env::temp_dir().join(format!("cec-a3-partial-data-{}", std::process::id()));
    assert!(!directory.exists());
    let context = State::retained_page_context(&fixture.state.genesis, config);
    let mut state = State::initialize_retained(
        &fixture.state.genesis,
        &fixture.trust,
        config,
        &directory,
        context,
    )
    .unwrap();
    assert_eq!(config.epoch_blocks(), 5);
    let active = state.initial_metadata(fixture.delegator).unwrap();
    assert!(active.role == Role::Delegation);
    assert_eq!(active.units, Units::from_atoms(69).unwrap());
    assert!(
        state.entitlement(fixture.delegator).unwrap().owner
            != state.financial_owner(active.pool).unwrap()
    );
    let units = Shares::new(active.units.get() / 2);
    assert!(units > Units::ZERO && units < active.units);
    for height in 1..=10 {
        begin(&mut state, height, 0);
        finish(&mut state);
    }
    begin(&mut state, 11, 0);
    let mut adopt = statement(&state, Action::Adopt, 1, None, vec![active.clone()]);
    adopt.entitlement = fixture.delegator;
    adopt.genesis_owner = state.entitlement(fixture.delegator).unwrap().owner;
    let mut wrong_owner = adopt.clone();
    wrong_owner.genesis_owner = state.financial_owner(active.pool).unwrap();
    unchanged_refusal(&state, &wrong_owner);
    apply_data(&mut state, &adopt);
    unchanged_refusal(&state, &adopt);
    finish(&mut state);
    for height in 12..=18 {
        begin(&mut state, height, 0);
        finish(&mut state);
    }
    let missing_segment = state.clone();
    let transition = crate::retained_lifetime::Transition {
        context: crate::Context {
            network: context.network,
            config: context.config,
            profile: state.genesis.context().proof,
        },
        genesis: state.genesis.context().genesis,
        engine_genesis: [171; 32],
        generation: 1,
        predecessor: [0; 32],
        predecessor_end: 20,
        cut_height: 18,
        cut_state: [172; 32],
        cut_block: state.history_record(18).unwrap().unwrap().block,
        history_root: state.retained_history_root().unwrap(),
        native_input: [173; 32],
    };
    begin(&mut state, 19, 0);
    let mut crossed = transition.clone();
    crossed.history_root[0] ^= 1;
    let before = state.clone();
    assert!(
        state
            .select_retained_segment(crate::retained_lifetime::SelectedSegment {
                transition: crossed,
                selecting_block: [19; 32],
            })
            .is_err()
    );
    assert!(state == before);
    state
        .select_retained_segment(crate::retained_lifetime::SelectedSegment {
            transition,
            selecting_block: [19; 32],
        })
        .unwrap();
    finish(&mut state);
    begin(&mut state, 20, 0);
    let request_id = scalar(2).bytes();
    let original_assets = state.owned_assets(&active).unwrap();
    let outputs = state
        .requested_metadata(&active, units, request_id)
        .unwrap();
    assert_eq!(outputs.len(), 2);
    let residual = outputs[0].clone();
    let pending = outputs[1].clone();
    assert_eq!(
        (residual.class, pending.class),
        (Class::Active, Class::Reserved)
    );
    assert_eq!(
        residual.units.checked_add(pending.units).unwrap(),
        active.units
    );
    assert_eq!(residual.exposures[0].history, active.exposures[0].history);
    assert_eq!(pending.exposures[0].history, active.exposures[0].history);
    assert!(
        state
            .requested_metadata(&active, Units::ZERO, request_id)
            .is_err()
    );
    assert!(
        state
            .requested_metadata(
                &active,
                active.units.checked_add(Units::new(1).unwrap()).unwrap(),
                request_id
            )
            .is_err()
    );
    // Full withdrawal remains legal, but is outside A3's strict-partial shape.
    assert_eq!(
        state
            .requested_metadata(&active, active.units, request_id)
            .unwrap()
            .len(),
        1
    );
    let mut wrong_origin = active.clone();
    wrong_origin.exposures[0].history[0] ^= 1;
    assert!(
        state
            .requested_metadata(&wrong_origin, units, request_id)
            .is_err()
    );
    let request = statement(
        &state,
        Action::RequestExit,
        2,
        Some(active.clone()),
        outputs,
    );
    assert_eq!(state.economic_portion_count(&active), Ok(1));
    assert_eq!(state.economic_reservation_count(&request), Ok(2));
    let mut altered = request.clone();
    altered.outputs[1].1.units = altered.outputs[1]
        .1
        .units
        .checked_add(Units::new(1).unwrap())
        .unwrap();
    unchanged_refusal(&state, &altered);
    // Exhaust only a disposable prospective book. Failed capacity reservation
    // leaves its original selected contents untouched.
    let mut capped = state.monetary.clone().unwrap();
    capped.limits.branches = capped.branches.len() + capped.reserved_branches;
    let capped_before = capped.clone();
    assert!(capped.reserve_branches(2).is_err());
    assert!(capped == capped_before);
    apply_data(&mut state, &request);
    unchanged_refusal(&state, &request);
    assert_eq!(state.monetary.as_ref().unwrap().reserved_branches, 2);
    assert!(state.realized_metadata(&pending).is_err());
    assert!(state.redeemed_metadata(&pending).is_err());
    finish(&mut state);
    assert_eq!(state.retained_selected_end(), Some(40));
    assert!(state.result(request_id).is_none());
    assert_eq!(
        residual.units.checked_add(pending.units).unwrap(),
        active.units
    );
    begin(&mut state, 21, 0);
    finish(&mut state);
    begin(&mut state, 22, 0);
    let effective = state.result(request_id).unwrap().clone();
    assert_eq!(effective.effective_height, 22);
    assert_eq!(effective.effective_seconds, seconds(22));
    assert_eq!(state.monetary.as_ref().unwrap().reserved_branches, 0);
    let origin = active.exposures[0].history;
    let branches = state
        .monetary
        .as_ref()
        .unwrap()
        .branches
        .values()
        .filter(|branch| branch.origin == origin)
        .collect::<Vec<_>>();
    assert!(
        branches
            .iter()
            .any(|b| b.kind == monetary::BranchKind::Terminal)
    );
    assert_eq!(
        branches
            .iter()
            .filter(|b| b.kind == monetary::BranchKind::Held)
            .count(),
        1
    );
    assert_eq!(
        branches
            .iter()
            .filter(|b| b.kind == monetary::BranchKind::Bonded(Role::Delegation))
            .count(),
        1
    );
    let exit_assets = effective.metadata.units.units().unwrap();
    let residual_assets_at_e = state.owned_assets(&residual).unwrap();
    assert!(exit_assets > Units::ZERO && residual_assets_at_e > Units::ZERO);
    let owned_at_e = branches
        .iter()
        .try_fold(Units::ZERO, |sum, b| sum.checked_add(b.assets))
        .unwrap();
    assert_eq!(
        owned_at_e,
        exit_assets.checked_add(residual_assets_at_e).unwrap()
    );
    assert!(owned_at_e >= original_assets);
    assert_eq!(
        branches
            .iter()
            .try_fold(Units::ZERO, |sum, b| sum.checked_add(b.shares))
            .unwrap(),
        active.units
    );
    finish(&mut state);
    for height in 23..=24 {
        begin(&mut state, height, 0);
        finish(&mut state);
    }
    let age = u64::try_from(effective.metadata.maturity_seconds)
        .unwrap()
        .max(effective.liability_deadline + 1)
        .saturating_sub(seconds(25));
    let before_age = state.clone();
    assert!(before_age.closure_metadata(&effective.metadata).is_err());
    assert!(before_age.redeemed_metadata(&effective.metadata).is_err());
    begin(&mut state, 25, age);
    let exit = state.realized_metadata(&pending).unwrap();
    let realization = statement(
        &state,
        Action::RealizeExit,
        3,
        Some(pending.clone()),
        vec![exit.clone()],
    );
    apply_data(&mut state, &realization);
    finish(&mut state);
    begin(&mut state, 26, age);
    finish(&mut state);
    begin(&mut state, 27, age);
    let resolved = state.closure_metadata(&exit).unwrap();
    let settle = statement(
        &state,
        Action::Settle,
        4,
        Some(exit),
        vec![resolved.clone()],
    );
    apply_data(&mut state, &settle);
    finish(&mut state);
    begin(&mut state, 28, age);
    finish(&mut state);
    begin(&mut state, 29, age);
    let (carry, payout) = state.redeemed_metadata(&resolved).unwrap();
    assert!(payout > 0);
    assert_eq!(
        Units::from_atoms(payout)
            .unwrap()
            .checked_add(carry.units)
            .unwrap(),
        exit_assets
    );
    let residual_before_pay = state.owned_assets(&residual).unwrap();
    let mut redeem = statement(
        &state,
        Action::Redeem,
        5,
        Some(resolved),
        vec![carry.clone()],
    );
    redeem.payout_atoms = payout;
    redeem.payout_commitment = Some(scalar(222));
    let mut overpaid = redeem.clone();
    overpaid.payout_atoms += 1;
    unchanged_refusal(&state, &overpaid);
    apply_data(&mut state, &redeem);
    assert_eq!(state.owned_assets(&residual).unwrap(), residual_before_pay);
    unchanged_refusal(&state, &redeem);
    assert!(
        state
            .requested_metadata(&residual, residual.units, scalar(6).bytes())
            .is_ok()
    );
    finish(&mut state);
    begin(&mut state, 30, age);
    finish(&mut state);
    let encoded = state.encode().unwrap();
    let reopened = State::decode_retained(
        &state.genesis,
        &fixture.trust,
        config,
        &encoded,
        &directory,
        context,
    )
    .unwrap();
    assert!(reopened == state);
    assert_eq!(reopened.encode().unwrap(), encoded);
    println!(
        "A3_COMPONENT_QUOTE requested_shares={} original_assets_H20={} E={} exit_units={} payout_atoms={} carry_units={} residual_assets_E={} residual_assets_F={} claims={} reserved_claim_slots={} native_completion_reserve={} completion_block_reserve={}",
        units.get(),
        original_assets.get(),
        effective.effective_height,
        exit_assets.get(),
        payout,
        carry.units.get(),
        residual_assets_at_e.get(),
        state.owned_assets(&residual).unwrap().get(),
        state.commitments.len(),
        state.reserved_slots,
        state.native_completion_reserve(),
        state.completion_block_reserve().unwrap()
    );
    // Missing the genuine selection remains a separate refusal; no later
    // retained segment can be fabricated by simply advancing the height.
    let mut missing = missing_segment;
    for height in 19..=20 {
        begin(&mut missing, height, 0);
        finish(&mut missing);
    }
    let before_missing = missing.clone();
    assert!(
        missing
            .begin_finalized(21, seconds(21), 0, [21; 32], [199; 32], &[])
            .is_err()
    );
    assert!(missing == before_missing);
    drop(missing);
    drop(before_missing);
    drop(reopened);
    drop(state);
    std::fs::remove_dir_all(directory).unwrap();
}
