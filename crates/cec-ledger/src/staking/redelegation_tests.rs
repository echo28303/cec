//! COMPONENT DATA: arithmetic, scheduling and finite-resource seams only.
//! These synthetic books/requests do not establish owner proof acceptance,
//! signed finality, native activation, or a genuine monetary journey.
use super::*;
use cec_nam::dpos::{Action, Artifacts, Statement};

fn u(value: impl TryInto<u64>) -> Units {
    Units::new(value).unwrap()
}

fn scalar(value: u8) -> FieldBytes {
    let mut bytes = [0; 32];
    bytes[0] = value;
    FieldBytes::new(bytes).unwrap()
}

/// Four real authenticated registrations, with explicitly synthetic book,
/// authority-weight and global-funding-headroom DATA for exact small bounds.
fn component(headroom_atoms: u64) -> (State, [Id; 4]) {
    let mut state = crate::staking::redelegation_fixture();
    let ids: [Id; 4] = state
        .current
        .iter()
        .map(|p| p.pool)
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    state.height = EPOCH;
    state.seconds = EPOCH;
    state.nanos = 0;
    for power in &mut state.current {
        power.power = 1;
    }
    for (index, id) in ids.iter().enumerate() {
        let p = state.pools.get_mut(id).unwrap();
        let backing = if index == 3 {
            cec_nam::dpos::MAX - headroom_atoms * Q - 3 * 4 * Q
        } else {
            4 * Q
        };
        p.pool = Pool::new(u(backing), u(4 * Q)).unwrap();
        p.operator = u(2 * Q).into();
        p.delegation = u(2 * Q).into();
        p.minimum = 2;
        p.initial_assets = u(backing);
        p.funded_rewards = 0;
        p.commission = rewards::Commission::default();
        p.held = Units::ZERO;
        p.paid_native = 0;
        p.completion_carries = [0; 2];
    }
    state.completion_steps = 0;
    state.completion_active = 0;
    state.completion_unrequested = 0;
    state.requests.clear();
    (state, ids)
}

fn active(state: &State, pool: Id, units: u64) -> Metadata {
    Metadata {
        pool,
        role: Role::Delegation,
        class: Class::Active,
        units: u(units).into(),
        effective_height: 1,
        maturity_seconds: 0,
        reservation: [0; 32],
        target_lineage: [0; 32],
        move_lineage: [0; 32],
        exposures: vec![Exposure::new(state.pools[&pool].cohort, u(units))],
    }
}

fn stage(state: &mut State, id: Id, source: Id, destination: Id, units: u64) -> Metadata {
    let mut pending = active(state, source, units);
    pending.class = Class::MoveReserved;
    pending.reservation = id;
    state.requests.insert(
        id,
        Request {
            mode: RequestMode::Move(MoveRecord {
                accepted_operation: 0,
                destination,
                result: None,
            }),
            statement: [83; 32],
            pending: pending.clone(),
            requested_height: EPOCH - 1,
            requested_seconds: EPOCH - 1,
            effective_height: None,
            result: None,
            realized: false,
        },
    );
    pending
}

fn transition(
    state: &State,
    action: Action,
    inputs: Vec<Metadata>,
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
        root: state.root().unwrap(),
        nullifiers: (0..inputs.len()).map(|i| scalar(100 + i as u8)).collect(),
        inputs,
        outputs: outputs
            .into_iter()
            .enumerate()
            .map(|(i, m)| (scalar(200 + i as u8), m))
            .collect(),
        payout_atoms: 0,
        payout_commitment: None,
    }
}

fn trade(state: &mut State, statement: &Statement) -> Result<()> {
    let before = state.clone();
    state.apply_completion_transition(&before, statement, false)
}

/// Finalize a reducer-only lot against explicitly synthetic E observation DATA.
/// No signature, consensus finality or writer persistence is claimed here.
fn retain_result_data(
    state: &mut State,
    mut result: MoveResult,
    seconds: u64,
    nanos: u32,
    block: Id,
) -> MoveResult {
    if result.quote.is_some() {
        result.vector = vector_digest(&state.current);
        state
            .history
            .insert(result.effective_height, state.current.clone());
        state.blocks.insert(
            result.effective_height,
            scheduler::BlockRecord {
                seconds,
                nanos,
                block,
                evidence_hash: [99; 32],
                reward_atoms: 0,
                fee_atoms: 0,
                authority: result.vector,
                allocations: BTreeMap::new(),
            },
        );
    }
    let RequestMode::Move(movement) = &mut state.requests.get_mut(&result.request).unwrap().mode
    else {
        unreachable!()
    };
    movement.result = Some(result.clone());
    result
}

#[test]
fn s06_p9_nominal_unit_lost_to_h_plus_one_selects_productive_no_move() {
    let (mut state, ids) = component(4);
    let request = [61; 32];
    let pending = stage(&mut state, request, ids[0], ids[1], 1);
    let source = state.pools[&ids[0]].pool;
    let destination = state.pools[&ids[1]].pool;
    assert_eq!(
        convert(source, destination, u(1))
            .unwrap()
            .2
            .destination_units,
        u(1)
    );

    // One funded atom to each equal-weight pool is an allowed H+1 allocation.
    let allocations = registry::allocate(4, &state.current).unwrap();
    assert_eq!(allocations[&ids[0]], 1);
    assert_eq!(allocations[&ids[1]], 1);
    let source_e = rewards::accrue(source, Units::ZERO, u(Q), 0, 0)
        .unwrap()
        .pool;
    let destination_e = rewards::accrue(destination, Units::ZERO, u(Q), 0, 0)
        .unwrap()
        .pool;
    assert_eq!(convert(source_e, destination_e, u(1)), Err(Reject::Bounds));

    let before = state.pools.clone();
    let projected = projection(&state, &before, &state.current, &[request], EPOCH).unwrap();
    assert_eq!(projected.no_moves, vec![request]);
    assert!(projected.moves.is_empty());
    assert!(projected.scheduled.is_empty());
    for id in ids {
        assert_eq!(projected.accounts[&id].pool, before[&id].pool);
        assert_eq!(projected.accounts[&id].delegation, before[&id].delegation);
        assert_eq!(projected.accounts[&id].held, before[&id].held);
    }
    let result = make_result(
        request,
        &state.requests[&request],
        EPOCH,
        EPOCH,
        1,
        [91; 32],
        None,
        state.config,
        state.binding(),
    )
    .unwrap();
    let result = retain_result_data(&mut state, result, EPOCH, 1, [91; 32]);
    assert!(state.move_activation(request).unwrap().is_none());
    assert!(result.destination_metadata().unwrap().is_none());
    assert!(result.residual_metadata(0).unwrap().is_none());
    let output = result.outputs(None).unwrap().pop().unwrap();
    let mut expected = pending;
    expected.class = Class::Active;
    expected.reservation = [0; 32];
    expected.move_lineage = result.identity().unwrap();
    assert!(output == expected);
    assert_eq!(output.effective_height, 1);
    assert_eq!(output.maturity_seconds, 0);
}

#[test]
fn s06_p9_accepted_bound_preserves_positive_units_and_exact_conservation() {
    let (mut state, ids) = component(4);
    let request = [62; 32];
    stage(&mut state, request, ids[0], ids[1], 2);
    let projected = projection(&state, &state.pools, &state.current, &[request], EPOCH).unwrap();
    assert_eq!(projected.scheduled, vec![request]);
    assert!(projected.no_moves.is_empty());
    // Exhaust this bounded gross interval, including commission carry/reserve
    // rounding. The scheduler bound itself conservatively assumes all net.
    for gross in 0..=4 {
        let allocations = registry::allocate(gross, &state.current).unwrap();
        for rate in [0, 100_000, 1_000_000] {
            let source = rewards::accrue(
                state.pools[&ids[0]].pool,
                u(1),
                u(allocations[&ids[0]] * Q),
                rate,
                999_999,
            )
            .unwrap()
            .pool;
            let destination = rewards::accrue(
                state.pools[&ids[1]].pool,
                u(1),
                u(allocations[&ids[1]] * Q),
                rate,
                999_999,
            )
            .unwrap()
            .pool;
            let (_, _, quote) = convert(source, destination, u(2)).unwrap();
            assert!(quote.destination_units > Units::ZERO);
            assert_eq!(
                quote.assets,
                quote.cost.checked_add(quote.residual).unwrap()
            );
            assert!(quote.cost > Units::ZERO);
        }
    }
    let source = Pool::new(u(16), u(8)).unwrap();
    let destination = Pool::new(u(7), u(3)).unwrap();
    let (source_after, destination_after, quote) = convert(source, destination, u(3)).unwrap();
    assert_eq!(
        (
            quote.assets,
            quote.destination_units,
            quote.cost,
            quote.residual
        ),
        (u(6), u(2), u(5), u(1))
    );
    assert_eq!(
        source.backing.checked_add(destination.backing).unwrap(),
        source_after
            .backing
            .checked_add(destination_after.backing)
            .unwrap()
            .checked_add(quote.residual)
            .unwrap()
    );
    assert_eq!(
        source.supply.checked_sub(source_after.supply).unwrap(),
        u(3)
    );
    assert_eq!(
        destination_after
            .supply
            .checked_sub(destination.supply)
            .unwrap(),
        u(2)
    );
}

#[test]
fn s06_p9_canonical_role_conflicts_return_before_emission() {
    let (mut state, ids) = component(4);
    let first = [63; 32];
    let chained = [64; 32];
    let incoming = [65; 32];
    stage(&mut state, first, ids[0], ids[1], 2);
    stage(&mut state, chained, ids[1], ids[2], 2);
    stage(&mut state, incoming, ids[2], ids[1], 2);
    let p = projection(
        &state,
        &state.pools,
        &state.current,
        &[first, chained, incoming],
        EPOCH,
    )
    .unwrap();
    assert_eq!(p.scheduled, vec![first, incoming]);
    assert_eq!(p.no_moves, vec![chained]);
    assert_eq!(p.moves.len(), 2);
    assert_eq!(
        p.accounts[&ids[1]].delegation,
        state.pools[&ids[1]]
            .delegation
            .checked_add(p.moves[&first].destination_units)
            .unwrap()
            .checked_add(p.moves[&incoming].destination_units)
            .unwrap()
    );
    assert!(matches!(
        projection(
            &state,
            &state.pools,
            &state.current,
            &[chained, first],
            EPOCH
        ),
        Err(Reject::State)
    ));
    assert!(matches!(
        projection(&state, &state.pools, &state.current, &[first, first], EPOCH),
        Err(Reject::State)
    ));

    // Independent metadata-shape seam: do not reuse the competing reservations
    // above as though their source units were available a second time.
    state.requests.clear();
    let original = active(&state, ids[0], 2 * Q);
    let output = state
        .requested_move_metadata(&original, u(2), ids[1], [66; 32])
        .unwrap();
    assert_eq!(output.len(), 2);
    assert_eq!(output[0].target_lineage, [66; 32]);
    assert_eq!(output[0].units, u(2 * Q - 2));
    let full = state
        .requested_move_metadata(&original, original.units, ids[1], [69; 32])
        .unwrap();
    assert_eq!(full.len(), 1);
    assert!(full[0].class == Class::MoveReserved);
    assert_eq!(full[0].units, original.units);
    let mut retained = original.clone();
    retained.target_lineage = [67; 32];
    let output = state
        .requested_move_metadata(&retained, u(2), ids[1], [68; 32])
        .unwrap();
    assert_eq!(output[0].target_lineage, [67; 32]);
    assert!(
        state
            .requested_move_metadata(&original, Units::ZERO, ids[1], [69; 32])
            .is_err()
    );
    assert!(
        state
            .requested_move_metadata(&original, u(2), ids[0], [69; 32])
            .is_err()
    );
    let mut operator = original;
    operator.role = Role::SelfBond;
    assert!(
        state
            .requested_move_metadata(&operator, u(2), ids[1], [69; 32])
            .is_err()
    );
}

#[test]
fn s06_p9_move_carries_stay_prepaid_until_realization_for_all_shapes() {
    for shape in 0..3 {
        let (mut state, ids) = component(4);
        let request = [70 + shape; 32];
        let pending = stage(
            &mut state,
            request,
            ids[0],
            ids[1],
            if shape == 2 { 3 } else { 2 },
        );
        let mut input = pending.clone();
        input.class = Class::Active;
        input.reservation = [0; 32];
        let admission = transition(
            &state,
            Action::RequestMove,
            vec![input],
            vec![pending.clone()],
        );
        trade(&mut state, &admission).unwrap();
        assert_eq!(state.completion_steps, 7);
        assert_eq!(state.completion_active, 1);
        assert_eq!(state.pools[&ids[0]].completion_carries, [0, 1]);
        assert_eq!(state.pools[&ids[1]].completion_carries, [0, 1]);
        let quote = match shape {
            0 => None,
            1 => Some(
                convert(
                    Pool::new(u(8), u(8)).unwrap(),
                    Pool::new(u(8), u(8)).unwrap(),
                    u(2),
                )
                .unwrap()
                .2,
            ),
            _ => Some(
                convert(
                    Pool::new(u(16), u(8)).unwrap(),
                    Pool::new(u(7), u(3)).unwrap(),
                    u(3),
                )
                .unwrap()
                .2,
            ),
        };
        let result = make_result(
            request,
            &state.requests[&request],
            EPOCH + 2,
            EPOCH + 2,
            1,
            [92; 32],
            quote,
            state.config,
            state.binding(),
        )
        .unwrap();
        let result = retain_result_data(&mut state, result, EPOCH + 2, 1, [92; 32]);
        let activation = state.move_activation(request).unwrap();
        if shape != 0 {
            let activation = activation.unwrap();
            assert_eq!(
                activation.maturity_seconds,
                u128::from(EPOCH + 2 + state.config.unbonding_seconds + 1)
            );
            assert_eq!(
                activation.liability_deadline,
                EPOCH + 2 + state.config.evidence_seconds
            );
        } else {
            assert!(activation.is_none());
        }
        // Effective public knowledge, including R=0/NO_MOVE, cannot refund a
        // private realization's promised work or either unknown carry early.
        assert_eq!(state.completion_steps, 7);
        assert_eq!(state.pools[&ids[0]].completion_carries, [0, 1]);
        assert_eq!(state.pools[&ids[1]].completion_carries, [0, 1]);
        let outputs = result.outputs(activation).unwrap();
        let realization = transition(&state, Action::RealizeMove, vec![pending], outputs);
        trade(&mut state, &realization).unwrap();
        assert_eq!(state.completion_active, 1);
        assert_eq!(state.completion_steps, if shape == 2 { 6 } else { 4 });
        assert_eq!(
            state.pools[&ids[0]].completion_carries,
            [0, u32::from(shape != 1)]
        );
        assert_eq!(
            state.pools[&ids[1]].completion_carries,
            [0, u32::from(shape != 0)]
        );
        assert!(state.validate_completion_counters().is_ok());
    }
}

#[test]
fn s06_p9_exact_tail_headroom_and_unknown_destination_refusal() {
    let (mut state, ids) = component(4);
    let request = [74; 32];
    let pending = stage(&mut state, request, ids[0], ids[1], 2);
    let mut input = pending.clone();
    input.class = Class::Active;
    input.reservation = [0; 32];
    let admission = transition(
        &state,
        Action::RequestMove,
        vec![input],
        vec![pending.clone()],
    );
    trade(&mut state, &admission).unwrap();
    let result = make_result(
        request,
        &state.requests[&request],
        EPOCH,
        EPOCH,
        0,
        [93; 32],
        None,
        state.config,
        state.binding(),
    )
    .unwrap();
    let RequestMode::Move(m) = &mut state.requests.get_mut(&request).unwrap().mode else {
        unreachable!()
    };
    m.result = Some(result);
    let required = state.completion_block_reserve().unwrap();
    assert_eq!(required, 7 + (EPOCH + 3) as usize);
    let terminal = state.config.initial_height + MAX_BLOCKS as u64 - 1;
    state.height = terminal - required as u64;
    assert!(state.check_completion_horizon(0).is_ok());
    assert_eq!(state.check_completion_horizon(1), Err(Reject::Bounds));
    // An unrelated block cannot consume an unchanged exact-fit promise.
    assert_eq!(
        state.check_completion_horizon_at(state.height + 1, 0),
        Err(Reject::Bounds)
    );
    let realization = transition(
        &state,
        Action::RealizeMove,
        vec![pending.clone()],
        state
            .move_result(request)
            .unwrap()
            .outputs(state.move_activation(request).unwrap())
            .unwrap(),
    );
    trade(&mut state, &realization).unwrap();
    state.height += 1;
    assert!(state.check_completion_horizon(0).is_ok());
    assert_eq!(
        state.completion_block_reserve().unwrap(),
        4 + (EPOCH + 3) as usize
    );

    let (mut missing, ids) = component(4);
    let pending = stage(&mut missing, [75; 32], ids[0], ids[1], 2);
    let mut wrong = pending.clone();
    wrong.units = u(3).into();
    wrong.exposures[0].basis = u(3).into();
    let bad = transition(&missing, Action::RealizeMove, vec![wrong], vec![]);
    assert_eq!(trade(&mut missing, &bad), Err(Reject::Context));
    let RequestMode::Move(m) = &mut missing.requests.get_mut(&[75; 32]).unwrap().mode else {
        unreachable!()
    };
    m.destination = ids[0];
    let bad = transition(&missing, Action::RealizeMove, vec![pending], vec![]);
    assert_eq!(trade(&mut missing, &bad), Err(Reject::Context));
}

fn observed(source: Id, finalized_height: u64) -> ObservedEvidence {
    // COMPONENT DATA: one complete synthetic evidence observation, not an
    // engine-authenticated misconduct proof or a selected penalty allocation.
    ObservedEvidence {
        identity: [96; 32],
        validator: Some(source),
        offense_height: EPOCH - 1,
        offense_seconds: EPOCH - 1,
        offense_nanos: 0,
        finalized_height,
        finalized_seconds: finalized_height,
        finalized_nanos: 0,
        kind: 1,
    }
}

#[test]
fn s06_p9_request_refuses_unsupported_destination_units_role_and_evidence() {
    let (state, ids) = component(4);
    let input = active(&state, ids[0], 2 * Q);
    let request = [76; 32];
    assert!(
        state
            .requested_move_metadata(&input, u(2), ids[1], request)
            .is_ok()
    );
    for destination in [ids[0], [97; 32]] {
        assert!(matches!(
            state.requested_move_metadata(&input, u(2), destination, request),
            Err(Reject::Authorization)
        ));
    }
    for amount in [Units::ZERO, u(input.units.get() + 1)] {
        assert!(matches!(
            state.requested_move_metadata(&input, amount, ids[1], request),
            Err(Reject::Authorization)
        ));
    }
    let mut operator = input.clone();
    operator.role = Role::SelfBond;
    assert!(matches!(
        state.requested_move_metadata(&operator, u(2), ids[1], request),
        Err(Reject::Authorization)
    ));
    let mut reserved = input.clone();
    reserved.class = Class::Reserved;
    reserved.reservation = [77; 32];
    assert!(matches!(
        state.requested_move_metadata(&reserved, u(2), ids[1], request),
        Err(Reject::Authorization)
    ));

    // Membership DATA models a known funded registration excluded from the
    // current effective set (for example paused or ineligible). Its surviving
    // book cannot turn registration alone into direct-move eligibility.
    let mut absent = state.clone();
    absent.current.retain(|p| p.pool != ids[1]);
    assert!(absent.pools.contains_key(&ids[1]));
    assert!(absent.pools[&ids[1]].pool.backing > Units::ZERO);
    assert!(matches!(
        absent.requested_move_metadata(&input, u(2), ids[1], request),
        Err(Reject::Authorization)
    ));

    // A retained active identity does not authorize depleted-book reopening.
    let mut depleted = state.clone();
    depleted.pools.get_mut(&ids[1]).unwrap().pool.backing = Units::ZERO;
    assert!(depleted.current.iter().any(|p| p.pool == ids[1]));
    assert!(matches!(
        depleted.requested_move_metadata(&input, u(2), ids[1], request),
        Err(Reject::Authorization)
    ));

    let mut evidence = state.clone();
    evidence
        .evidence
        .push(observed(state.pools[&ids[0]].consensus, EPOCH));
    assert_eq!(evidence.evidence_status(), EvidenceStatus::Unresolved);
    assert!(matches!(
        evidence.requested_move_metadata(&input, u(2), ids[1], request),
        Err(Reject::Authorization)
    ));
    assert_eq!(evidence.observed_evidence().len(), 1);
}

#[test]
fn s06_p9_later_evidence_preserves_h_projection_but_guards_current_clearance() {
    let (mut state, ids) = component(4);
    let request = [78; 32];
    stage(&mut state, request, ids[0], ids[1], 2);
    let original = projection(&state, &state.pools, &state.current, &[request], EPOCH).unwrap();
    assert_eq!(original.scheduled, vec![request]);

    let evidence = observed(state.pools[&ids[0]].consensus, EPOCH + 1);
    state.evidence.push(evidence.clone());
    let retained = projection(&state, &state.pools, &state.current, &[request], EPOCH).unwrap();
    assert_eq!(retained.scheduled, original.scheduled);
    assert_eq!(retained.no_moves, original.no_moves);
    assert_eq!(retained.moves, original.moves);
    assert_eq!(retained.powers, original.powers);
    for id in ids {
        assert_eq!(retained.accounts[&id].pool, original.accounts[&id].pool);
        assert_eq!(retained.accounts[&id].held, original.accounts[&id].held);
        assert_eq!(
            retained.accounts[&id].delegation,
            original.accounts[&id].delegation
        );
    }
    assert_eq!(state.observed_evidence(), &[evidence.clone()]);

    let mut already_observed = state.clone();
    already_observed.evidence[0].finalized_height = EPOCH;
    already_observed.evidence[0].finalized_seconds = EPOCH;
    let guarded = projection(
        &already_observed,
        &already_observed.pools,
        &already_observed.current,
        &[request],
        EPOCH,
    )
    .unwrap();
    assert_eq!(guarded.no_moves, vec![request]);
    assert!(guarded.scheduled.is_empty());
    assert!(guarded.moves.is_empty());
    assert_eq!(already_observed.observed_evidence().len(), 1);

    // Reproduce the committed move at E; later evidence cannot erase its
    // original quote or clock, but current clearance never treats history as
    // proof that this source obligation has become clear.
    let result = make_result(
        request,
        &state.requests[&request],
        EPOCH + 2,
        EPOCH + 2,
        0,
        [98; 32],
        Some(original.moves[&request].clone()),
        state.config,
        state.binding(),
    )
    .unwrap();
    let result = retain_result_data(&mut state, result, EPOCH + 2, 0, [98; 32]);
    let activation = state.move_activation(request).unwrap().unwrap();
    let destination = result.destination_metadata().unwrap().unwrap();
    state.height = EPOCH + 10;
    state.seconds = u64::try_from(activation.maturity_seconds)
        .unwrap()
        .max(activation.liability_deadline)
        + 1;
    assert_eq!(
        state.check_move_clearance(
            &destination,
            state.height,
            state.seconds,
            state.evidence_status() == EvidenceStatus::Complete,
        ),
        Err(Reject::Authorization)
    );
    assert!(matches!(
        state.requested_move_metadata(&destination, destination.units, ids[2], [79; 32]),
        Err(Reject::Authorization)
    ));
    assert_eq!(state.observed_evidence(), &[evidence]);
    assert_eq!(state.move_result(request).unwrap().quote, result.quote);
    assert_eq!(
        state
            .move_activation(request)
            .unwrap()
            .unwrap()
            .liability_deadline,
        activation.liability_deadline
    );

    // A separate no-observation DATA case isolates the clearance predicate;
    // the observed case above retains its full evidence vector and result.
    let mut no_evidence = state.clone();
    no_evidence.evidence.clear();
    assert!(
        no_evidence
            .check_move_clearance(
                &destination,
                no_evidence.height,
                no_evidence.seconds,
                no_evidence.evidence_status() == EvidenceStatus::Complete,
            )
            .is_ok()
    );
}
