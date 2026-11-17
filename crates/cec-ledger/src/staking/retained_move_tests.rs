//! A4 COMPONENT DATA through the owning production State reducers. The genesis
//! entitlement is genuine; claim appends, placeholder headers, selector and clock
//! coordinates below are DATA, not owner-proof, signed finality or native PASS.
use super::retained_partial_exit_tests::{
    apply_data, begin, finish, genesis_fixture, seconds, statement, unchanged_refusal,
};
use super::*;
use cec_nam::dpos::{Class, Statement};

fn reopen(state: &State, trust: &Trust, directory: &std::path::Path) -> State {
    let encoded = state.encode().unwrap();
    let context = State::retained_page_context(&state.genesis, state.config);
    let reopened = State::decode_retained(
        &state.genesis,
        trust,
        state.config,
        &encoded,
        directory,
        context,
    )
    .unwrap();
    assert!(reopened == *state);
    assert_eq!(reopened.encode().unwrap(), encoded);
    reopened
}

fn wrong_context_refuses(state: &State, request: &Statement) {
    let mut crossed = request.clone();
    crossed.nam_context[0] ^= 1;
    unchanged_refusal(state, &crossed);
    let mut crossed = request.clone();
    crossed.binding[0] ^= 1;
    unchanged_refusal(state, &crossed);
}

#[cfg(feature = "local-fault-tests")]
#[test]
fn a4_full_move_retains_h_quote_h_plus_one_basis_and_observed_e() {
    full_move(false);
}

#[cfg(feature = "local-fault-tests")]
#[test]
fn a5_move_descendants_close_independently_and_preserve_carries() {
    full_move(true);
}

#[cfg(feature = "local-fault-tests")]
fn full_move(dual: bool) {
    // Reuse A3's genuine 69-atom, noncommission genesis delegation and its four
    // registered 25%-commission pools. No synthetic pool price or power override.
    let fixture = genesis_fixture();
    let config = Config {
        local_profile: cec_core::pndr_dpos_b10_a1_binding::profile(),
        trust_seconds: 5 * 86400,
        evidence_seconds: 6 * 86400,
        unbonding_seconds: 7 * 86400,
        ..fixture.state.config
    };
    assert_eq!(config.epoch_blocks(), 5);
    let directory =
        std::env::temp_dir().join(format!("cec-move-data-{}-{}", dual, std::process::id()));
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
    let active = state.initial_metadata(fixture.delegator).unwrap();
    assert!(active.class == Class::Active && active.role == Role::Delegation);
    assert_eq!(active.units.get(), 282_624);
    let owner = state.entitlement(fixture.delegator).unwrap().owner;
    assert!(owner != state.financial_owner(active.pool).unwrap());
    let destination = state
        .pool_ids()
        .into_iter()
        .find(|pool| {
            *pool != active.pool && state.account(*pool).unwrap().delegation == Units::ZERO
        })
        .unwrap();
    assert!(state.current.iter().any(|p| p.pool == destination));
    for height in 1..=10 {
        begin(&mut state, height, 0);
        finish(&mut state);
    }
    begin(&mut state, 11, 0);
    let mut adopt = statement(&state, Action::Adopt, 1, None, vec![active.clone()]);
    adopt.entitlement = fixture.delegator;
    adopt.genesis_owner = owner;
    let mut wrong_owner = adopt.clone();
    wrong_owner.genesis_owner = state.financial_owner(active.pool).unwrap();
    unchanged_refusal(&state, &wrong_owner);
    apply_data(&mut state, &adopt);
    unchanged_refusal(&state, &adopt);
    finish(&mut state);
    for height in 12..=17 {
        begin(&mut state, height, 0);
        finish(&mut state);
    }

    let request_id = scalar(2).bytes();
    let outputs = state
        .requested_move_metadata(&active, active.units, destination, request_id)
        .unwrap();
    assert_eq!(outputs.len(), 1); // Full lot; a later economic carry is separate.
    let pending = outputs[0].clone();
    assert!(pending.class == Class::MoveReserved);
    let mut request = statement(
        &state,
        Action::RequestMove,
        2,
        Some(active.clone()),
        outputs,
    );
    request.move_destination = Some(destination);
    assert_eq!(state.economic_reservation_count(&request), Ok(2));
    // This profile delegates finite completion debt to its native financial
    // path. The ordinary owning check still runs; no horizon guard is bypassed.
    assert!(config.native_financial());
    let before_forecast = state.clone();
    let forecast = state
        .retained_move_component_forecast(&request, 20, 4_000_000)
        .unwrap();
    assert!(state == before_forecast);
    assert_eq!(
        (forecast.settled_height, forecast.effective_height),
        (20, 22)
    );
    let expected = forecast
        .quote
        .as_ref()
        .expect("positive full Move forecast");
    assert!(expected.destination_units > Units::ZERO);
    assert!(expected.cost > Units::ZERO && expected.residual > Units::ZERO);
    assert_eq!(
        expected.cost.checked_add(expected.residual).unwrap(),
        expected.assets
    );
    assert!(
        state
            .retained_move_component_forecast(&request, 25, 4_000_000)
            .is_err()
    );
    assert!(
        state
            .retained_move_component_forecast(&request, 19, 4_000_000)
            .is_err()
    );
    wrong_context_refuses(&state, &request);
    for invalid_destination in [active.pool, [0; 32]] {
        assert!(
            state
                .requested_move_metadata(&active, active.units, invalid_destination, request_id,)
                .is_err()
        );
        let mut wrong = request.clone();
        wrong.move_destination = Some(invalid_destination);
        unchanged_refusal(&state, &wrong);
    }
    for units in [
        Units::ZERO,
        active
            .units
            .units()
            .unwrap()
            .checked_add(Units::new(1).unwrap())
            .unwrap(),
    ] {
        assert!(
            state
                .requested_move_metadata(&active, units, destination, request_id)
                .is_err()
        );
    }
    let mut wrong_source = request.clone();
    wrong_source.inputs[0].pool = destination;
    unchanged_refusal(&state, &wrong_source);
    let mut wrong_origin = request.clone();
    wrong_origin.inputs[0].exposures[0].history[0] ^= 1;
    unchanged_refusal(&state, &wrong_origin);
    let mut wrong_units = request.clone();
    wrong_units.outputs[0].1.units = Units::new(1).unwrap().into();
    unchanged_refusal(&state, &wrong_units);

    begin(&mut state, 18, 0);
    finish(&mut state);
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
    let before_selection = state.clone();
    let mut crossed = transition.clone();
    crossed.history_root[0] ^= 1;
    assert!(
        state
            .select_retained_segment(crate::retained_lifetime::SelectedSegment {
                transition: crossed,
                selecting_block: [19; 32],
            })
            .is_err()
    );
    assert!(state == before_selection);
    state
        .select_retained_segment(crate::retained_lifetime::SelectedSegment {
            transition,
            selecting_block: [19; 32],
        })
        .unwrap();
    finish(&mut state); // Selector is the sole operation at H19.
    begin(&mut state, 20, 0);
    apply_data(&mut state, &request);
    unchanged_refusal(&state, &request);
    assert_eq!(state.monetary.as_ref().unwrap().reserved_branches, 2);
    assert!(state.realized_move_metadata(&pending).is_err());
    let stock_before_h = state
        .monetary
        .as_ref()
        .unwrap()
        .stock()
        .unwrap()
        .checked_add(
            state
                .pools
                .values()
                .try_fold(Units::ZERO, |sum, pool| {
                    sum.checked_add(pool.commission.reserve)
                })
                .unwrap(),
        )
        .unwrap();
    finish(&mut state);
    assert_eq!(state.retained_selected_end(), Some(40));
    let lot = state.move_result(request_id).unwrap().clone();
    let quote = lot.quote.as_ref().unwrap();
    assert_eq!(quote, expected); // Eight exact price/value/share/carry fields.
    assert_eq!((lot.settled_height, lot.effective_height), (20, 22));
    assert_eq!(
        lot.statement,
        digest(b"CEC/DPoS/owner-request/v1", &[&request.encode().unwrap()])
    );
    assert!(lot.source == pending);
    assert_eq!(lot.destination, destination);
    assert_eq!(state.monetary.as_ref().unwrap().reserved_branches, 0);
    assert_eq!(
        state
            .monetary
            .as_ref()
            .unwrap()
            .stock()
            .unwrap()
            .checked_add(
                state
                    .pools
                    .values()
                    .try_fold(Units::ZERO, |sum, pool| {
                        sum.checked_add(pool.commission.reserve)
                    })
                    .unwrap()
            )
            .unwrap(),
        stock_before_h
            .checked_add(Units::from_atoms(4_000_000).unwrap())
            .unwrap()
    );
    let immutable = lot.body_identity().unwrap();
    assert!(state.move_activation(request_id).unwrap().is_none());
    assert!(state.realized_move_metadata(&pending).is_err());
    let origin = active.exposures[0].history;
    let branches = state
        .monetary
        .as_ref()
        .unwrap()
        .branches
        .values()
        .filter(|b| b.origin == origin)
        .collect::<Vec<_>>();
    assert_eq!(branches.len(), 3);
    assert_eq!(
        branches
            .iter()
            .filter(|b| b.kind == monetary::BranchKind::Terminal)
            .count(),
        1
    );
    let held = branches
        .iter()
        .find(|b| b.kind == monetary::BranchKind::Held)
        .unwrap();
    assert_eq!(held.pool, active.pool);
    assert_eq!(held.assets, quote.residual);
    assert_eq!(held.economic_shares, Units::ZERO);
    let moved = branches
        .iter()
        .find(|b| b.kind == monetary::BranchKind::Bonded(Role::Delegation))
        .unwrap();
    assert_eq!(moved.pool, destination);
    assert_eq!(moved.shares, quote.destination_units);
    state = reopen(&state, &fixture.trust, &directory);

    let before_attribution = state.clone();
    assert_eq!(
        state
            .retained_move_component_attribution(request_id)
            .unwrap(),
        (quote.assets, quote.cost, 2),
    );
    assert!(state == before_attribution);
    begin(&mut state, 21, 0);
    assert!(state.move_activation(request_id).unwrap().is_none());
    assert!(state.realized_move_metadata(&pending).is_err());
    finish(&mut state);
    let before_e_book = state.monetary.clone().unwrap();
    begin(&mut state, 22, 0);
    assert!(state.monetary.as_ref().unwrap() == &before_e_book); // E is not another debit or issuance.
    let activation = state.move_activation(request_id).unwrap().unwrap();
    assert_eq!(activation.effective_height, 22);
    assert_eq!(activation.effective_seconds, seconds(22));
    assert_eq!(activation.block, [22; 32]);
    assert_eq!(
        activation.maturity_seconds,
        u128::from(seconds(22) + config.unbonding_seconds)
    );
    assert_eq!(
        activation.liability_deadline,
        seconds(22) + config.evidence_seconds
    );
    assert_eq!(
        state
            .move_result(request_id)
            .unwrap()
            .body_identity()
            .unwrap(),
        immutable
    );
    let successors = state.realized_move_metadata(&pending).unwrap();
    assert_eq!(successors.len(), 2);
    assert_eq!(successors[0].pool, destination);
    assert_eq!(successors[0].units, quote.destination_units);
    assert!(successors[0].class == Class::Active);
    assert_eq!(successors[1].pool, active.pool);
    assert_eq!(successors[1].units, quote.residual);
    assert!(successors[1].class == Class::Exit);
    for successor in &successors {
        state.check_cohort(successor).unwrap();
    }
    let mut missing_e = state.clone();
    missing_e.blocks.remove(&22);
    assert!(missing_e.move_activation(request_id).unwrap().is_none());
    assert!(missing_e.realized_move_metadata(&pending).is_err());
    let mut crossed_e = state.clone();
    crossed_e.history.get_mut(&22).unwrap()[0].power += 1;
    assert!(crossed_e.move_activation(request_id).is_err());
    let mut altered_lot = state.clone();
    let scheduler::RequestMode::Move(m) =
        &mut altered_lot.requests.get_mut(&request_id).unwrap().mode
    else {
        unreachable!()
    };
    m.result.as_mut().unwrap().quote.as_mut().unwrap().cost =
        quote.cost.checked_add(Units::new(1).unwrap()).unwrap();
    assert!(altered_lot.validate_durable().is_err());
    let mut missing_lot = state.clone();
    missing_lot.requests.remove(&request_id);
    assert!(missing_lot.check_cohort(&successors[0]).is_err());
    assert!(missing_lot.check_cohort(&successors[1]).is_err());
    finish(&mut state);
    for height in 23..=24 {
        begin(&mut state, height, 0);
        finish(&mut state);
    }
    begin(&mut state, 25, 0);
    let realization = statement(
        &state,
        Action::RealizeMove,
        3,
        Some(pending.clone()),
        successors.clone(),
    );
    wrong_context_refuses(&state, &realization);
    let mut omitted_residual = realization.clone();
    omitted_residual.outputs.pop();
    unchanged_refusal(&state, &omitted_residual);
    let mut duplicate_residual = realization.clone();
    duplicate_residual
        .outputs
        .push((scalar(180), successors[1].clone()));
    unchanged_refusal(&state, &duplicate_residual);
    let mut wrong_price = realization.clone();
    wrong_price.outputs[0].1.units = quote
        .destination_units
        .checked_add(Units::new(1).unwrap())
        .unwrap()
        .into();
    unchanged_refusal(&state, &wrong_price);
    apply_data(&mut state, &realization);
    unchanged_refusal(&state, &realization);
    assert!(state.realized_move_metadata(&pending).is_err());
    assert!(state.closure_metadata(&successors[1]).is_err());
    assert!(state.redeemed_metadata(&successors[1]).is_err());
    assert!(state.owned_assets(&successors[0]).unwrap() > Units::ZERO);
    assert_eq!(state.owned_assets(&successors[1]).unwrap(), quote.residual);
    assert_eq!(state.account(active.pool).unwrap().paid_native, 0);
    assert_eq!(state.account(destination).unwrap().paid_native, 0);
    finish(&mut state);
    state = reopen(&state, &fixture.trust, &directory);
    assert_eq!(
        state
            .move_result(request_id)
            .unwrap()
            .body_identity()
            .unwrap(),
        immutable
    );
    assert!(
        state
            .historical_realized_move_metadata(&pending, 25)
            .unwrap()
            == successors
    );
    println!(
        "A4_COMPONENT_QUOTE H=20 E=22 source_backing={} source_supply={} destination_backing={} destination_supply={} assets={} destination_units={} cost={} legitimate_residual={} claims={} reserved_claim_slots={} native_completion_reserve={} completion_block_reserve={}",
        quote.source_backing.get(),
        quote.source_supply.get(),
        quote.destination_backing.get(),
        quote.destination_supply.get(),
        quote.assets.get(),
        quote.destination_units.get(),
        quote.cost.get(),
        quote.residual.get(),
        state.commitments.len(),
        state.reserved_slots,
        state.native_completion_reserve(),
        state.completion_block_reserve().unwrap()
    );

    if dual {
        dual_closure(
            &mut state,
            &successors,
            &fixture.trust,
            &directory,
            &missing_segment,
        );
    }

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
    drop(missing_e);
    drop(crossed_e);
    drop(altered_lot);
    drop(missing_lot);
    drop(state);
    std::fs::remove_dir_all(directory).unwrap();
}

#[cfg(feature = "local-fault-tests")]
fn dual_closure(
    state: &mut State,
    successors: &[Metadata],
    trust: &Trust,
    directory: &std::path::Path,
    before_e: &State,
) {
    fn begin(state: &mut State, height: u64, age: u64) {
        state
            .begin_finalized(
                height,
                seconds(height) + age,
                0,
                [height as u8; 32],
                [199; 32],
                &[],
            )
            .unwrap_or_else(|e| panic!("A5 COMPONENT begin H{height}: {e:?}"));
    }
    let dest = &successors[0];
    let source = &successors[1];
    assert!(source.units.get() >= 4096);
    let activation = state
        .move_activation(
            state
                .requests
                .keys()
                .copied()
                .find(|id| state.move_result(*id).is_some())
                .unwrap(),
        )
        .unwrap()
        .unwrap();
    let age1 = u64::try_from(activation.maturity_seconds).unwrap() - seconds(27);
    begin(state, 26, 0);
    finish(state);
    begin(state, 27, age1);
    let requested = state
        .requested_metadata(dest, Shares::new(dest.units.get()), scalar(4).bytes())
        .unwrap();
    assert_eq!(requested.len(), 1);
    let request = statement(
        state,
        Action::RequestExit,
        4,
        Some(dest.clone()),
        requested.clone(),
    );
    wrong_context_refuses(state, &request);
    apply_data(state, &request);
    unchanged_refusal(state, &request);
    finish(state);
    let pending = &requested[0];
    assert!(state.realized_metadata(pending).is_err());
    begin(state, 28, age1);
    finish(state);
    begin(state, 29, age1);
    let resolved = state.closure_metadata(source).unwrap();
    let close = statement(
        state,
        Action::Settle,
        5,
        Some(source.clone()),
        vec![resolved.clone()],
    );
    wrong_context_refuses(state, &close);
    let mut changed = close.clone();
    changed.inputs[0].effective_height += 1;
    unchanged_refusal(state, &changed);
    let mut changed = close.clone();
    changed.inputs[0].maturity_seconds -= 1;
    unchanged_refusal(state, &changed);
    apply_data(state, &close);
    unchanged_refusal(state, &close);
    finish(state);
    begin(state, 30, age1);
    finish(state);
    begin(state, 31, age1);
    let (source_carry, atoms) = state.redeemed_metadata(&resolved).unwrap();
    assert!(atoms > 0);
    let mut source_redeem = statement(
        state,
        Action::Redeem,
        6,
        Some(resolved),
        vec![source_carry.clone()],
    );
    source_redeem.payout_atoms = atoms;
    source_redeem.payout_commitment = Some(scalar(223));
    let mut over = source_redeem.clone();
    over.payout_atoms += 1;
    unchanged_refusal(state, &over);
    apply_data(state, &source_redeem);
    unchanged_refusal(state, &source_redeem);
    finish(state);
    for h in 32..=33 {
        begin(state, h, age1);
        finish(state);
    }
    assert!(!state.history.contains_key(&activation.effective_height));
    assert_eq!(
        state.move_activation(scalar(2).bytes()).unwrap(),
        Some(activation)
    );
    let mut absent = state.clone();
    absent.retained_authority = before_e.retained_authority.clone();
    assert!(absent.move_activation(scalar(2).bytes()).is_err());
    let mut crossed = state.clone();
    let mut powers = state.authority_at(activation.effective_height).unwrap();
    powers[0].power += 1;
    crossed
        .retained_authority
        .as_mut()
        .unwrap()
        .put(activation.effective_height, &powers)
        .unwrap();
    assert!(crossed.move_activation(scalar(2).bytes()).is_err());
    let result = state.result(pending.reservation).unwrap().clone();
    assert_eq!(result.effective_height, 32);
    assert!(state.closure_metadata(&result.metadata).is_err());
    let exit = state.realized_metadata(pending).unwrap();
    let age2 = u64::try_from(exit.maturity_seconds).unwrap() - seconds(34);
    begin(state, 34, age2);
    let realize = statement(
        state,
        Action::RealizeExit,
        7,
        Some(pending.clone()),
        vec![exit.clone()],
    );
    wrong_context_refuses(state, &realize);
    apply_data(state, &realize);
    unchanged_refusal(state, &realize);
    finish(state);
    begin(state, 35, age2);
    finish(state);
    begin(state, 36, age2);
    let resolved = state.closure_metadata(&exit).unwrap();
    let close = statement(
        state,
        Action::Settle,
        8,
        Some(exit.clone()),
        vec![resolved.clone()],
    );
    apply_data(state, &close);
    unchanged_refusal(state, &close);
    finish(state);
    begin(state, 37, age2);
    finish(state);
    begin(state, 38, age2);
    let (dest_carry, dest_atoms) = state.redeemed_metadata(&resolved).unwrap();
    assert!(dest_atoms > 0);
    let mut redeem = statement(
        state,
        Action::Redeem,
        9,
        Some(resolved),
        vec![dest_carry.clone()],
    );
    redeem.payout_atoms = dest_atoms;
    redeem.payout_commitment = Some(scalar(224));
    let mut crossed = redeem.clone();
    crossed.outputs[0].1.pool = source.pool;
    unchanged_refusal(state, &crossed);
    apply_data(state, &redeem);
    unchanged_refusal(state, &redeem);
    finish(state);
    begin(state, 39, age2);
    finish(state);
    assert_eq!(
        u128::from(atoms) * 4096 + source_carry.units.get(),
        source.units.get()
    );
    assert_eq!(
        u128::from(dest_atoms) * 4096 + dest_carry.units.get(),
        exit.units.get()
    );
    assert_eq!(
        state.account(source.pool).unwrap().paid_native,
        u128::from(atoms) * 4096
    );
    assert_eq!(
        state.account(dest.pool).unwrap().paid_native,
        u128::from(dest_atoms) * 4096
    );
    assert!(state.merged_metadata(&source_carry, &dest_carry).is_err());
    assert!(state.owned_assets(&source_carry).unwrap().get() as u128 == source_carry.units.get());
    assert!(state.owned_assets(&dest_carry).unwrap().get() as u128 == dest_carry.units.get());
    *state = reopen(state, trust, directory);
    println!(
        "A5_COMPONENT_DUAL_PAYOUT source_atoms={atoms} source_carry={} dest_atoms={dest_atoms} dest_carry={} destination_E={} destination_E_seconds={} destination_maturity={} destination_deadline={} age1={age1} age2={age2}",
        source_carry.units.get(),
        dest_carry.units.get(),
        result.effective_height,
        result.effective_seconds,
        exit.maturity_seconds,
        result.liability_deadline
    );
}
