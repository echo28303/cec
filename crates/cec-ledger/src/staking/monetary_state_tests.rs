//! COMPONENT DATA: authenticated genesis and the maintained State reducer seams.
//! Synthetic owner appends, evidence tokens and timestamps are not owner-proof
//! verification, native consensus acceptance or public activation evidence.
use super::*;
use crate::evidence_verifier::CheckedEvidenceBatch;
use cec_nam::dpos::Statement;
use monetary_state::{EconomicDebit, EconomicDebitKind};
use scheduler::{Request, RequestMode};

fn monetary_fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| build_fixture_count(0, false, 4))
}

fn initial() -> State {
    let fixture = monetary_fixture();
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

fn u(value: impl TryInto<u64>) -> Units {
    Units::new(value).unwrap()
}

fn begin(state: &mut State, height: u64, seconds: u64) {
    state
        .begin_finalized(height, seconds, 0, [height as u8 | 1; 32], [99; 32], &[])
        .unwrap();
}

fn finish(state: &mut State, reward: u64) {
    state.finish_finalized(reward, 0).unwrap();
}

fn statement(
    state: &State,
    action: Action,
    tag: u8,
    inputs: Vec<Metadata>,
    outputs: Vec<Metadata>,
) -> Statement {
    let extra_source = usize::from(!inputs.is_empty());
    Statement {
        nam_context: state.genesis.context().identity(),
        native_root: state.genesis.root(),
        binding: state.binding,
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
        nullifiers: inputs
            .iter()
            .enumerate()
            .map(|(i, _)| scalar(tag + i as u8))
            .collect(),
        inputs,
        outputs: outputs
            .into_iter()
            .enumerate()
            .map(|(i, metadata)| {
                (
                    scalar(100 + (state.commitments.len() + extra_source + i) as u8),
                    metadata,
                )
            })
            .collect(),
        payout_atoms: 0,
        payout_commitment: None,
    }
}

fn reserve_for_statement(state: &mut State, statement: &Statement, operation: u32) {
    let count = state.economic_reservation_count(statement).unwrap();
    if count == 0 {
        return;
    }
    let input = &statement.inputs[0];
    let debit = EconomicDebit {
        height: state.height,
        operation_index: operation,
        statement: digest(
            b"CEC/DPoS/owner-request/v1",
            &[&statement.encode().unwrap()],
        ),
        nullifier: statement.nullifiers[0].bytes(),
        second_nullifier: None,
        pool: input.pool,
        role: input.role,
        kind: EconomicDebitKind::ReserveBranches {
            count: count as u32,
        },
        input_units: Units::ZERO,
        payout_atoms: 0,
        carry: Units::ZERO,
    };
    state.monetary_debits.push(debit.clone());
    state
        .update_economic(|current, book| current.economic_apply_debit(book, &debit))
        .unwrap();
}

fn apply_claim_data(state: &mut State, before: &State, statement: &Statement) {
    // Keep distinct source/output appends for the durable count invariant.
    // These are public COMPONENT DATA, not membership or private authorization.
    if !statement.inputs.is_empty() {
        state
            .commitments
            .push(scalar(100 + state.commitments.len() as u8));
    }
    state
        .commitments
        .extend(statement.outputs.iter().map(|(commitment, _)| *commitment));
    state.spent.extend(
        statement
            .nullifiers
            .iter()
            .map(|nullifier| nullifier.bytes()),
    );
    let freed: u32 = statement.inputs.iter().map(Metadata::reserved_slots).sum();
    let added: u32 = statement
        .outputs
        .iter()
        .map(|(_, m)| m.reserved_slots())
        .sum();
    state.reserved_slots = state.reserved_slots - freed + added;
    state
        .apply_completion_transition(before, statement, false)
        .unwrap();
    state.validate().unwrap();
}

fn accept_later_entry(state: &mut State, old: &Metadata) -> Metadata {
    let source = [61; 32];
    let pending = state
        .pending_entry_metadata(old.pool, Role::Delegation, old.units, source)
        .unwrap();
    let mut claim = statement(state, Action::Deposit, 60, vec![], vec![pending.clone()]);
    claim.entitlement = source;
    let before = state.clone();
    state
        .accept_entry(source, [62; 32], pending.clone())
        .unwrap();
    apply_claim_data(state, &before, &claim);
    pending
}

fn state_before_seventh_block() -> (State, Metadata, Metadata) {
    let mut state = initial();
    let old = state
        .initial_metadata(monetary_fixture().delegator)
        .unwrap();
    begin(&mut state, 1, 1);
    let pending = accept_later_entry(&mut state, &old);
    finish(&mut state, 0);
    for height in 2..=6 {
        begin(&mut state, height, height);
        finish(&mut state, 0);
    }
    (state, old, pending)
}

fn stage_exit(
    state: &mut State,
    input: &Metadata,
    units: impl Into<Shares>,
    tag: u8,
    operation: u32,
) -> Metadata {
    let id = scalar(tag).bytes();
    let outputs = state.requested_metadata(input, units, id).unwrap();
    let pending = outputs.last().unwrap().clone();
    let claim = statement(
        state,
        Action::RequestExit,
        tag,
        vec![input.clone()],
        outputs,
    );
    state.check(&claim).unwrap();
    let before = state.clone();
    state.requests.insert(
        id,
        Request {
            mode: RequestMode::Fixed,
            statement: digest(b"CEC/DPoS/owner-request/v1", &[&claim.encode().unwrap()]),
            pending: pending.clone(),
            requested_height: state.height,
            requested_seconds: state.seconds,
            effective_height: None,
            result: None,
            realized: false,
        },
    );
    reserve_for_statement(state, &claim, operation);
    apply_claim_data(state, &before, &claim);
    pending
}

#[test]
#[cfg(feature = "local-fault-tests")]
fn s07_component_exit_move_forecast_is_exact_bounded_and_read_only() {
    let (mut state, old, _) = state_before_seventh_block();
    begin(&mut state, 7, 7);
    finish(&mut state, 19);
    assert_eq!(state.commission_rate(old.pool), Ok(0));
    let destination = state
        .pool_ids()
        .into_iter()
        .find(|pool| state.commission_rate(*pool).unwrap() > 0)
        .unwrap();
    let amount = u(old.units.get() / 3 + 1);
    let outputs = state
        .requested_metadata(&old, amount, scalar(41).bytes())
        .unwrap();
    let request = statement(
        &state,
        Action::RequestExit,
        41,
        vec![old.clone()],
        outputs.clone(),
    );
    let original = state.encode().unwrap();
    let forecast = state
        .s07_component_exit_move_forecast(&request, 16, 19, destination)
        .unwrap();
    assert_eq!(state.encode().unwrap(), original);
    for end_height in [6, 7, 17] {
        assert!(
            state
                .s07_component_exit_move_forecast(&request, end_height, 19, destination)
                .is_err()
        );
    }
    let mut wrong = request.clone();
    wrong.action = Action::RequestMove;
    assert!(
        state
            .s07_component_exit_move_forecast(&wrong, 16, 19, destination)
            .is_err()
    );
    wrong = request.clone();
    wrong.inputs[0].pool = destination;
    assert!(
        state
            .s07_component_exit_move_forecast(&wrong, 16, 19, old.pool)
            .is_err()
    );
    wrong = request.clone();
    wrong.binding = [0; 32];
    assert!(
        state
            .s07_component_exit_move_forecast(&wrong, 16, 19, destination)
            .is_err()
    );
    let mut other_profile = state.clone();
    other_profile.config.local_profile = funded_entry_core_profile();
    assert!(
        other_profile
            .s07_component_exit_move_forecast(&request, 16, 19, destination)
            .is_err()
    );
    assert_eq!(state.encode().unwrap(), original);

    // Independently stage the same public request through the maintained
    // component reducer seams, with different later block/evidence hashes.
    begin(&mut state, 8, 8);
    assert!(
        state
            .s07_component_exit_move_forecast(&request, 16, 19, destination)
            .is_err()
    );
    let pending = stage_exit(&mut state, &old, amount, 41, 0);
    finish(&mut state, 19);
    for height in 9..=16 {
        begin(&mut state, height, height);
        finish(&mut state, 19);
    }
    let result = state.result(pending.reservation).unwrap();
    assert_eq!(result.effective_height, 12);
    assert_eq!(forecast.0, result.metadata.units);
    assert_eq!(forecast.1, state.owned_assets(&outputs[0]).unwrap());
    assert_eq!(forecast.2, state.account(destination).unwrap().pool);
}

#[test]
#[cfg(feature = "local-fault-tests")]
fn s07_state_scheduled_positive_partial_and_full_moves_replay_original_source() {
    const REWARD: u64 = 1_000_000_000_000;
    for partial in [false, true] {
        let (mut state, old, _) = state_before_seventh_block();
        begin(&mut state, 7, 7);
        finish(&mut state, REWARD);
        let destination = state
            .pool_ids()
            .into_iter()
            .find(|pool| state.commission_rate(*pool).unwrap() == 100_000)
            .unwrap();
        // Bounded public COMPONENT DATA selects a positive residual before
        // staging either request. No signer, proof, or retained state is used.
        let mut selected = None;
        for offset in 1..=64 {
            let exit_units = u(old.units.get() / 3 + offset);
            let outputs = state
                .requested_metadata(&old, exit_units, scalar(41).bytes())
                .unwrap();
            let exit = statement(
                &state,
                Action::RequestExit,
                41,
                vec![old.clone()],
                outputs.clone(),
            );
            let (_, remaining_assets, pool) = state
                .s07_component_exit_move_forecast(&exit, 16, REWARD, destination)
                .unwrap();
            let active = outputs[0].clone();
            let move_units = if partial {
                u(active.units.get() / 2 + 1)
            } else {
                active.units.units().unwrap()
            };
            let assets = u(
                (u128::from(remaining_assets.get()) * u128::from(move_units.get())
                    / u128::from(active.units.get())) as u64,
            );
            let units = u((u128::from(assets.get()) * u128::from(pool.supply.get())
                / u128::from(pool.backing.get())) as u64);
            let (_, entry) = pool.deposit_units(units, assets).unwrap();
            if entry.carry > Units::ZERO {
                selected = Some((exit_units, active, move_units, assets, entry.carry));
                break;
            }
        }
        let (exit_units, active, move_units, expected_assets, expected_residual) =
            selected.expect("positive residual among bounded public inputs");
        begin(&mut state, 8, 8);
        stage_exit(&mut state, &old, exit_units, 41, 0);
        finish(&mut state, REWARD);
        for height in 9..=12 {
            begin(&mut state, height, height);
            finish(&mut state, REWARD);
        }
        begin(&mut state, 13, 13);
        let move_id = scalar(42).bytes();
        let outputs = state
            .requested_move_metadata(&active, move_units, destination, move_id)
            .unwrap();
        assert_eq!(outputs.len(), if partial { 2 } else { 1 });
        let pending = outputs.last().unwrap().clone();
        let mut claim = statement(&state, Action::RequestMove, 42, vec![active], outputs);
        claim.move_destination = Some(destination);
        state.check(&claim).unwrap();
        let before = state.clone();
        state.requests.insert(
            move_id,
            Request {
                mode: RequestMode::Move(redelegation::MoveRecord {
                    destination,
                    projection: None,
                    result: None,
                }),
                statement: digest(b"CEC/DPoS/owner-request/v1", &[&claim.encode().unwrap()]),
                pending: pending.clone(),
                requested_height: 13,
                requested_seconds: 13,
                effective_height: None,
                result: None,
                realized: false,
            },
        );
        reserve_for_statement(&mut state, &claim, 0);
        apply_claim_data(&mut state, &before, &claim);
        finish(&mut state, REWARD);
        for height in 14..=16 {
            begin(&mut state, height, height);
            finish(&mut state, REWARD);
        }
        assert_eq!(state.requests[&move_id].effective_height, Some(17));
        let before_book = state.monetary.clone().unwrap();
        let lower = state.economic_lower_assets(&before_book, &pending).unwrap();
        begin(&mut state, 17, 17);
        let result = state.move_result(move_id).unwrap();
        let quote = result.quote.as_ref().unwrap();
        assert_eq!(quote.assets, expected_assets);
        assert_eq!(quote.residual, expected_residual);
        assert!(quote.residual > Units::ZERO);
        // A retained final result must not change valuation of the earlier
        // source book. Current inventory still follows both resulting branches.
        assert_eq!(
            state.economic_lower_assets(&before_book, &pending),
            Ok(lower)
        );
        assert_eq!(
            state.economic_assets(&before_book, &pending),
            Err(Reject::Context)
        );
        assert!(state.owned_assets(&pending).unwrap() > Units::ZERO);
        finish(&mut state, REWARD);
        // Encode/decode replays H15's projection and E17's conversion from
        // original source ownership although self already holds the final lot.
        reopen(&state);
    }
}

fn evidence_at_next_block(state: &mut State, pool: Id, identity: u8) {
    evidence_with_reward(state, pool, identity, 0);
}

fn evidence_with_reward(state: &mut State, pool: Id, identity: u8, reward: u64) {
    evidence_with_reference(state, pool, identity, reward, 1);
}

fn evidence_with_reference(state: &mut State, pool: Id, identity: u8, reward: u64, reference: u64) {
    let height = state.height + 1;
    let historical = state
        .authority_at(reference)
        .unwrap()
        .into_iter()
        .find(|power| power.pool == pool)
        .unwrap();
    let observed = ObservedEvidence {
        identity: [identity; 32],
        validator: None,
        offense_height: reference,
        offense_seconds: reference,
        offense_nanos: 0,
        finalized_height: height,
        finalized_seconds: height,
        finalized_nanos: 0,
        kind: 0,
    };
    let verdict = EvidenceVerdict {
        identity: observed.identity,
        category: Some(EvidenceCategory::DuplicateVote),
        disposition: EvidenceDisposition::VerifiedTimely,
        engine_expired: false,
        reference_height: reference,
        reference_seconds: reference,
        reference_nanos: 0,
        conflicting_height: None,
        trusted_height: reference,
        trusted_header: [92; 32],
        history_digest: [93; 32],
        offenders: vec![EvidenceOffender {
            consensus: historical.consensus,
            power: historical.power,
            attribution_height: reference,
        }],
    };
    let block = [height as u8 | 1; 32];
    let token = CheckedEvidenceBatch::from_test_records(
        height,
        height,
        0,
        block,
        [99; 32],
        &[observed.clone()],
        vec![verdict],
    );
    state
        .begin_finalized_checked(
            height,
            height,
            0,
            block,
            [99; 32],
            &[observed],
            Some(&token),
        )
        .unwrap();
    finish(state, reward);
}

#[test]
fn s07_p4_queued_security_reward_bound() {
    const REWARD: u64 = 4_000_000;
    for (amount, positive) in [(1053, false), (1_000_000_000_000_000u64, true)] {
        let mut state = initial();
        let old = state
            .initial_metadata(monetary_fixture().delegator)
            .unwrap();
        let destination = state
            .pool_ids()
            .into_iter()
            .find(|p| *p != old.pool && state.commission_rate(*p).unwrap() == 0)
            .unwrap();
        begin(&mut state, 1, 1);
        let id = scalar(43).bytes();
        let outputs = state
            .requested_move_metadata(&old, u(amount), destination, id)
            .unwrap();
        let pending = outputs.last().unwrap().clone();
        let mut claim = statement(&state, Action::RequestMove, 43, vec![old.clone()], outputs);
        claim.move_destination = Some(destination);
        state.check(&claim).unwrap();
        let before = state.clone();
        state.requests.insert(
            id,
            Request {
                mode: RequestMode::Move(redelegation::MoveRecord {
                    destination,
                    projection: None,
                    result: None,
                }),
                statement: digest(b"CEC/DPoS/owner-request/v1", &[&claim.encode().unwrap()]),
                pending: pending.clone(),
                requested_height: 1,
                requested_seconds: 1,
                effective_height: None,
                result: None,
                realized: false,
            },
        );
        reserve_for_statement(&mut state, &claim, 0);
        apply_claim_data(&mut state, &before, &claim);
        finish(&mut state, REWARD);
        for height in 2..=3 {
            begin(&mut state, height, height);
            finish(&mut state, REWARD);
        }
        evidence_with_reward(&mut state, old.pool, 89, REWARD); // H-1=4, correction at 6
        begin(&mut state, 5, 5);
        finish(&mut state, REWARD);
        let RequestMode::Move(record) = &state.requests[&id].mode else {
            unreachable!()
        };
        eprintln!(
            "P4 H5 projection={:?} source={} destination={:?}",
            record.projection,
            state.owned_assets(&pending).unwrap().get(),
            state.pool_for(destination).unwrap()
        );
        if !positive {
            let book = state.monetary.as_ref().unwrap();
            assert_eq!(
                state.economic_lower_assets(book, &pending).unwrap(),
                u(1000)
            );
            let mut predecessor = pending.clone();
            predecessor.units = u(1052).into();
            predecessor.exposures[0].basis = u(1052).into();
            assert_eq!(
                state.economic_lower_assets(book, &predecessor).unwrap(),
                u(999)
            );
        }
        assert_eq!(record.projection.is_some(), positive);
        assert_eq!(
            state.requests[&id].effective_height,
            Some(if positive { 7 } else { 5 })
        );
        reopen(&state);
        begin(&mut state, 6, 6);
        finish(&mut state, REWARD);
        let treasury = state.locked_treasury();
        begin(&mut state, 7, 7);
        finish(&mut state, REWARD);
        let result = state.move_result(id).unwrap();
        assert_eq!(result.quote.is_some(), positive);
        if let Some(quote) = &result.quote {
            assert!(quote.assets > Units::ZERO && quote.destination_units > Units::ZERO);
            assert_eq!(
                quote.cost.checked_add(quote.residual).unwrap(),
                quote.assets
            );
        } else {
            assert_eq!(result.effective_height, 5);
            assert_eq!(result.outputs().unwrap()[0].pool, old.pool);
            assert_eq!(result.outputs().unwrap()[0].units, u(amount));
        }
        assert_eq!(state.locked_treasury(), treasury);
        assert!(state.terminal_halt().is_none());
        reopen(&state);
        // A future retained block must not make historical replay select H+2's
        // authority while reconstructing H's H+1 reward ceiling.
        begin(&mut state, 8, 8);
        finish(&mut state, REWARD);
        reopen(&state);
    }
}

fn realize_exit_data(state: &mut State, pending: &Metadata, tag: u8) -> Metadata {
    let output = state.realized_metadata(pending).unwrap();
    let claim = statement(
        state,
        Action::RealizeExit,
        tag,
        vec![pending.clone()],
        vec![output.clone()],
    );
    let before = state.clone();
    state
        .requests
        .get_mut(&pending.reservation)
        .unwrap()
        .realized = true;
    apply_claim_data(state, &before, &claim);
    output
}

fn reopen(state: &State) {
    reopen_with_trust(state, &monetary_fixture().trust);
}

fn reopen_with_trust(state: &State, trust: &Trust) {
    let bytes = state.encode().unwrap();
    let restored = State::decode(&state.genesis, trust, state.config, &bytes).unwrap();
    assert!(restored == *state);
    assert_eq!(restored.encode().unwrap(), bytes);
}

#[test]
fn s07_state_old_later_funding_fractional_reward_commission_and_replay() {
    let (mut state, old, pending) = state_before_seventh_block();
    begin(&mut state, 7, 7);
    finish(&mut state, 0);
    let later = state.realized_entry_metadata(&pending).unwrap().remove(0);
    assert_eq!(state.owned_assets(&old), Ok(old.units.units().unwrap()));
    assert_eq!(state.owned_assets(&later), Ok(old.units.units().unwrap()));
    evidence_at_next_block(&mut state, old.pool, 71);
    assert_eq!(state.owned_assets(&old), Ok(u(old.units.get() / 20 * 19)));
    assert_eq!(state.owned_assets(&later), Ok(old.units.units().unwrap()));
    let assessed = state.monetary_assessment(old.pool).unwrap();
    assert_eq!(assessed.collected, assessed.nominal);
    assert_eq!(assessed.debt, Units::ZERO);
    assert_eq!(state.locked_treasury(), assessed.nominal);
    let before = state.diagnostics().backing;
    begin(&mut state, 9, 9);
    finish(&mut state, 1_000_000_000_000);
    assert!(state.diagnostics().backing > before);
    let record = state.funding_record(9).unwrap();
    let mut converted = 0;
    for (pool, allocation) in record.allocations {
        if allocation.minted != Units::ZERO {
            let origin = state.commission_origin(pool, 9).unwrap();
            let book = state.monetary.as_ref().unwrap();
            assert_eq!(book.branches[&origin].shares, allocation.minted);
            assert_eq!(book.origins[&origin].accepted_height, 9);
            assert!(allocation.cost > Units::ZERO);
            converted += 1;
        }
    }
    assert!(
        converted > 0,
        "actual per-block commission conversion was exercised"
    );
    let cuts = BTreeSet::from([(old.pool, 1), (old.pool, 7)]);
    let (_, snapshots) = state.reconstruct_monetary(&cuts).unwrap();
    assert!(
        !snapshots[&(old.pool, 1)]
            .basis
            .contains_key(&pending.reservation)
    );
    assert!(
        snapshots[&(old.pool, 7)]
            .basis
            .contains_key(&pending.reservation)
    );
    state.validate().unwrap();
    reopen(&state);
}

#[test]
fn s07_state_private_commission_split_refuses_fractional_origin_units() {
    let mut state = initial();
    begin(&mut state, 1, 1);
    finish(&mut state, 1_000_000_000_000);
    begin(&mut state, 2, 2);
    finish(&mut state, 2_000_000_000_000);
    begin(&mut state, 3, 3);
    let pool = state
        .pool_ids()
        .into_iter()
        .find(|pool| state.commission_rate(*pool).unwrap() == 100_000)
        .unwrap();
    let credit = state
        .commission_credit(pool, CommissionKind::Shares)
        .unwrap();
    // Accepted owner association COMPONENT DATA, without generating a new
    // private owner proof. Actual accrual rows and prefix mapping are retained.
    state.materialize_credit(credit.clone()).unwrap();
    state.consumed.insert(credit.identity);
    assert_eq!(state.economic_portions(&credit.metadata).unwrap().len(), 2);
    let outputs = cec_nam::dpos::split_metadata(&credit.metadata, u(1)).unwrap();
    let split = statement(
        &state,
        Action::Split,
        91,
        vec![credit.metadata.clone()],
        outputs,
    );
    let before = state.clone();
    assert_eq!(
        state.economic_portions(&split.outputs[0].1),
        Err(Reject::Bounds)
    );
    assert_eq!(state.check(&split), Err(Reject::Bounds));
    assert!(state == before);
}

#[test]
fn s07_state_pending_partial_exit_survives_penalty_with_later_owner_intact() {
    let (mut state, old, pending_entry) = state_before_seventh_block();
    begin(&mut state, 7, 7);
    let later = state
        .realized_entry_metadata(&pending_entry)
        .unwrap()
        .remove(0);
    let requested = u(old.units.get() / 3);
    let pending = stage_exit(&mut state, &old, requested, 31, 0);
    finish(&mut state, 0);
    evidence_at_next_block(&mut state, old.pool, 72);
    let remaining_old = state.owned_assets(&old).unwrap();
    assert_eq!(state.owned_assets(&later), Ok(later.units.units().unwrap()));
    for height in 9..=12 {
        begin(&mut state, height, height);
        finish(&mut state, 0);
    }
    let result = state.result(pending.reservation).unwrap().clone();
    assert_eq!(result.requested_units, requested);
    assert_eq!(
        result.metadata.units,
        u(
            (u128::from(remaining_old.get()) * u128::from(requested.get())
                / u128::from(old.units.get())) as u64
        )
    );
    assert_eq!(state.owned_assets(&later), Ok(later.units.units().unwrap()));
    assert_eq!(
        state.owned_assets(&result.metadata),
        Ok(result.metadata.units.units().unwrap())
    );
    assert_eq!(
        result.metadata.maturity_seconds,
        10 + u128::from(UNBONDING_SECONDS)
    );
    state.validate().unwrap();
    reopen(&state);
}

#[test]
fn s07_state_equal_same_origin_exits_keep_distinct_request_domains() {
    let (mut state, old, _) = state_before_seventh_block();
    begin(&mut state, 7, 7);
    let halves = cec_nam::dpos::split_metadata(&old, u(old.units.get() / 2)).unwrap();
    let split = statement(&state, Action::Split, 30, vec![old.clone()], halves.clone());
    let before = state.clone();
    reserve_for_statement(&mut state, &split, 0);
    apply_claim_data(&mut state, &before, &split);
    let first = stage_exit(&mut state, &halves[0], halves[0].units, 31, 1);
    let second = stage_exit(&mut state, &halves[1], halves[1].units, 32, 2);
    finish(&mut state, 0);
    for height in 8..=12 {
        begin(&mut state, height, height);
        finish(&mut state, 0);
    }
    let first_result = state.result(first.reservation).unwrap();
    let second_result = state.result(second.reservation).unwrap();
    assert_eq!(first_result.metadata.units, second_result.metadata.units);
    assert_eq!(
        first_result.effective_height,
        second_result.effective_height
    );
    assert_ne!(
        first_result.metadata.target_lineage,
        second_result.metadata.target_lineage
    );
    assert_eq!(
        state.economic_exit_domain(&first_result.metadata),
        Ok(first.reservation)
    );
    assert_eq!(
        state.economic_exit_domain(&second_result.metadata),
        Ok(second.reservation)
    );
    let mut changed = first_result.metadata.clone();
    changed.target_lineage = [222; 32];
    assert!(state.economic_exit_domain(&changed).is_err());
    changed = first_result.metadata.clone();
    changed.exposures[0].history = [223; 32];
    assert!(state.economic_exit_domain(&changed).is_err());
    reopen(&state);
}

#[test]
fn s07_state_current_redeem_reduces_retained_gross_candidate_and_clearance_is_scoped() {
    let (mut state, old, _) = state_before_seventh_block();
    begin(&mut state, 7, 7);
    let pending = stage_exit(&mut state, &old, old.units, 31, 0);
    finish(&mut state, 0);
    for height in 8..=11 {
        begin(&mut state, height, height);
        finish(&mut state, 0);
    }
    begin(&mut state, 12, 12);
    let exit = realize_exit_data(&mut state, &pending, 33);
    finish(&mut state, 0);
    evidence_at_next_block(&mut state, old.pool, 73);
    begin(&mut state, 14, 14 + UNBONDING_SECONDS);
    // Retained gross certificate COMPONENT DATA: this is not a claim that a
    // timely offense appeared after lawful seven-day settlement inclusion.
    let mut retained = exit.clone();
    retained.class = Class::Resolved;
    retained.units = old.units;
    let original = retained.clone();
    let (carry, atoms) = state.redeemed_metadata(&retained).unwrap();
    assert!(retained == original);
    assert_eq!(
        Units::from_atoms(atoms).unwrap().checked_add(carry.units),
        state.owned_assets(&exit)
    );
    assert!(atoms < old.units.units().unwrap().atoms_and_carry().0);
    let mut fresh = statement(
        &state,
        Action::Redeem,
        34,
        vec![retained.clone()],
        vec![carry.clone()],
    );
    fresh.payout_atoms = atoms;
    fresh.payout_commitment = Some(scalar(222));
    state.check(&fresh).unwrap();
    let mut stale = fresh.clone();
    stale.payout_atoms = retained.units.units().unwrap().atoms_and_carry().0;
    stale.outputs[0].1.units = retained.units.units().unwrap().atoms_and_carry().1.into();
    assert!(state.check(&stale).is_err());
    assert_eq!(state.claim_evidence_clear(&exit, state.height), Ok(true));
    let other_pool = state
        .pool_ids()
        .into_iter()
        .find(|pool| *pool != old.pool)
        .unwrap();
    let mut classified = state.clone();
    let mut observed = classified.evidence[0].clone();
    observed.identity = [74; 32];
    observed.validator = Some(other_pool);
    observed.finalized_height = state.height;
    let mut record = classified.evidence_verdicts[0].clone();
    record.finalized_height = state.height;
    record.verdict.identity = observed.identity;
    record.verdict.disposition = EvidenceDisposition::VerifiedLate;
    classified.evidence.push(observed.clone());
    classified.evidence_verdicts.push(record.clone());
    assert_eq!(
        classified.claim_evidence_clear(&exit, state.height),
        Ok(true)
    );
    classified.evidence.last_mut().unwrap().validator = Some(old.pool);
    assert_eq!(
        classified.claim_evidence_clear(&exit, state.height),
        Ok(true)
    );
    // Local missing DATA never becomes innocence, even with an unrelated
    // caller-supplied validator label. No accepted unresolved record exists.
    classified.evidence_verdicts.pop();
    assert_eq!(
        classified.claim_evidence_clear(&exit, state.height),
        Ok(false)
    );
    classified.evidence.last_mut().unwrap().validator = Some(other_pool);
    assert_eq!(
        classified.claim_evidence_clear(&exit, state.height),
        Ok(false)
    );
    assert_eq!(
        classified.claim_evidence_clear(&exit, state.height),
        Ok(false)
    );
    finish(&mut state, 0);
    reopen(&state);
}

#[test]
fn s07_state_actual_byte_guard_exact_reserved_branch_boundary() {
    let state = initial();
    let mut candidate = state.monetary.as_ref().unwrap().clone();
    let maximum = candidate.limits.branches - candidate.branches.len();
    let mut lower = 0;
    let mut upper = maximum;
    while lower < upper {
        let middle = lower + (upper - lower + 1) / 2;
        candidate.reserved_branches = middle;
        if state.check_monetary_capacity(&candidate).is_ok() {
            lower = middle;
        } else {
            upper = middle - 1;
        }
    }
    assert!(lower > 0 && lower < maximum);
    candidate.reserved_branches = lower;
    assert_eq!(state.check_monetary_capacity(&candidate), Ok(()));
    candidate.reserved_branches += 1;
    candidate.validate().unwrap();
    assert_eq!(
        state.check_monetary_capacity(&candidate),
        Err(Reject::Bounds)
    );
}

#[test]
fn s07_state_zero_no_move_then_later_exit_has_terminal_completion() {
    let mut state = initial();
    let old = state
        .initial_metadata(monetary_fixture().delegator)
        .unwrap();
    let destination = state
        .pool_ids()
        .into_iter()
        .find(|pool| *pool != old.pool)
        .unwrap();
    begin(&mut state, 1, 1);
    let move_id = scalar(41).bytes();
    let pending = state
        .requested_move_metadata(&old, old.units, destination, move_id)
        .unwrap()
        .pop()
        .unwrap();
    let mut claim = statement(
        &state,
        Action::RequestMove,
        41,
        vec![old.clone()],
        vec![pending.clone()],
    );
    claim.move_destination = Some(destination);
    let before = state.clone();
    state.requests.insert(
        move_id,
        Request {
            mode: RequestMode::Move(redelegation::MoveRecord {
                destination,
                projection: None,
                result: None,
            }),
            statement: digest(b"CEC/DPoS/owner-request/v1", &[&claim.encode().unwrap()]),
            pending: pending.clone(),
            requested_height: 1,
            requested_seconds: 1,
            effective_height: Some(2),
            result: None,
            realized: false,
        },
    );
    reserve_for_statement(&mut state, &claim, 0);
    apply_claim_data(&mut state, &before, &claim);
    assert_eq!(state.monetary.as_ref().unwrap().reserved_branches, 2);

    // Pathological arithmetic COMPONENT DATA, deliberately NOT a canonical
    // offense assessment or sealed misconduct authority: a basis of20 times
    // this one delegation's available value exhausts that origin only. Its
    // operator and all other genesis pools remain solvent. Effective heights
    // below directly exercise reducer callbacks, not a native emitted schedule.
    let origin = old.exposures[0].history;
    state
        .update_economic(|_, book| {
            book.assess_batch(vec![monetary::AssessmentInput {
                order: monetary::EventOrder {
                    finalized_height: 1,
                    identity: [81; 32],
                },
                validator: old.pool,
                reference_height: 1,
                basis: BTreeMap::from([(origin, old.units.units()?.mul_small(20)?)]),
                scopes: BTreeMap::from([(origin, BTreeSet::from([origin]))]),
            }])?;
            Ok(())
        })
        .unwrap();
    assert_eq!(state.owned_assets(&old), Ok(Units::ZERO));
    assert!(state.pool_for(old.pool).unwrap().backing > Units::ZERO);
    finish(&mut state, 0);

    begin(&mut state, 2, 2);
    let request = state.requests[&move_id].clone();
    let source_before = state.pool_for(old.pool).unwrap();
    let destination_before = state.pool_for(destination).unwrap();
    let (source_after, destination_after, no_move) = state
        .update_economic(|current, book| {
            current.economic_move(book, move_id, &request, 2, 2, 0, [3; 32])
        })
        .unwrap();
    assert_eq!(source_after, source_before);
    assert_eq!(destination_after, destination_before);
    assert!(no_move.quote.is_none());
    assert_eq!(state.monetary.as_ref().unwrap().reserved_branches, 0);
    let RequestMode::Move(record) = &mut state.requests.get_mut(&move_id).unwrap().mode else {
        unreachable!()
    };
    record.result = Some(no_move.clone());
    let returned = state.realized_move_metadata(&pending).unwrap().remove(0);
    assert_eq!(returned.move_lineage, no_move.identity().unwrap());
    state.check_cohort(&returned).unwrap();
    assert_eq!(state.owned_assets(&returned), Ok(Units::ZERO));
    let realization = statement(
        &state,
        Action::RealizeMove,
        42,
        vec![pending],
        vec![returned.clone()],
    );
    let before = state.clone();
    state.requests.get_mut(&move_id).unwrap().realized = true;
    apply_claim_data(&mut state, &before, &realization);
    finish(&mut state, 0);

    begin(&mut state, 3, 3);
    let exit_pending = stage_exit(&mut state, &returned, returned.units, 43, 0);
    state
        .requests
        .get_mut(&exit_pending.reservation)
        .unwrap()
        .effective_height = Some(3);
    state.settle_request(exit_pending.reservation).unwrap();
    let exit = realize_exit_data(&mut state, &exit_pending, 44);
    assert_eq!(exit.target_lineage, exit_pending.reservation);
    assert_eq!(exit.move_lineage, returned.move_lineage);
    assert_eq!(exit.effective_height, 3);
    assert_ne!(exit.effective_height, no_move.source.effective_height);
    // This was refused when NO_MOVE required an Exit's effective height to
    // equal the earlier source SHARE's height.
    state.check_cohort(&exit).unwrap();
    assert_eq!(state.owned_assets(&exit), Ok(Units::ZERO));
    assert_eq!(exit.maturity_seconds, 3 + u128::from(UNBONDING_SECONDS));
    finish(&mut state, 0);

    begin(&mut state, 4, 4 + UNBONDING_SECONDS);
    let resolved = state.closure_metadata(&exit).unwrap();
    assert_eq!(resolved.units, Units::ZERO);
    assert_eq!(resolved.maturity_seconds, exit.maturity_seconds);
    let settlement = statement(
        &state,
        Action::Settle,
        45,
        vec![exit],
        vec![resolved.clone()],
    );
    let before = state.clone();
    apply_claim_data(&mut state, &before, &settlement);
    let (mature, payout) = state.redeemed_metadata(&resolved).unwrap();
    assert_eq!(payout, 0);
    assert_eq!(mature.units, Units::ZERO);
    assert!(mature.class == Class::Mature);
    let terminal = statement(
        &state,
        Action::Redeem,
        46,
        vec![resolved.clone()],
        vec![mature.clone()],
    );
    state.check(&terminal).unwrap();
    let blocks_before = state.completion_block_reserve().unwrap();
    let slots_before = state.native_completion_reserve();
    let debit = EconomicDebit {
        height: 4,
        operation_index: 1,
        statement: digest(b"CEC/DPoS/owner-request/v1", &[&terminal.encode().unwrap()]),
        nullifier: terminal.nullifiers[0].bytes(),
        second_nullifier: None,
        pool: old.pool,
        role: old.role,
        kind: EconomicDebitKind::Redeem {
            domain: exit_pending.reservation,
        },
        input_units: Units::ZERO,
        payout_atoms: 0,
        carry: Units::ZERO,
    };
    state.monetary_debits.push(debit.clone());
    let before = state.clone();
    state
        .update_economic(|current, book| current.economic_apply_debit(book, &debit))
        .unwrap();
    apply_claim_data(&mut state, &before, &terminal);
    // The older generic DATA helper uses the common Metadata slot count.
    // Apply the maintained S07 terminal-zero rule to this exact callback.
    state.reserved_slots = before.reserved_slots - state.claim_reserved_slots(&resolved)
        + state.claim_reserved_slots(&mature);
    state.validate().unwrap();
    assert_eq!(state.claim_reserved_slots(&mature), 0);
    assert_eq!(blocks_before, 1);
    assert_eq!(state.completion_block_reserve(), Ok(0));
    assert_eq!(slots_before - state.native_completion_reserve(), 2);
    assert_eq!(state.monetary.as_ref().unwrap().reserved_branches, 0);
    assert!(
        state
            .monetary
            .as_ref()
            .unwrap()
            .branches
            .values()
            .any(|branch| {
                branch.origin == origin
                    && branch.domain == exit_pending.reservation
                    && branch.kind == monetary::BranchKind::Terminal
            })
    );
    finish(&mut state, 0);
    // No archive equivalence is claimed for the intentionally unverified
    // pathological basis. The other State tests cover canonical replay.
}

/// The full remaining-reward bound refuses this tiny move before emission.
/// This is not a reachable emitted-move extinction counterexample.
#[test]
fn s07_tiny_move_refuses_emission_and_retains_completion_after_evidence() {
    let mut state = initial();
    let old = state
        .initial_metadata(monetary_fixture().delegator)
        .unwrap();
    let destination = state
        .pool_ids()
        .into_iter()
        .find(|p| *p != old.pool)
        .unwrap();
    begin(&mut state, 1, 1);
    let move_id = scalar(43).bytes();
    let outputs = state
        .requested_move_metadata(&old, u(1), destination, move_id)
        .unwrap();
    let pending = outputs.last().unwrap().clone();
    let mut claim = statement(&state, Action::RequestMove, 43, vec![old.clone()], outputs);
    claim.move_destination = Some(destination);
    state.check(&claim).unwrap();
    let before = state.clone();
    state.requests.insert(
        move_id,
        Request {
            mode: RequestMode::Move(redelegation::MoveRecord {
                destination,
                projection: None,
                result: None,
            }),
            statement: digest(b"CEC/DPoS/owner-request/v1", &[&claim.encode().unwrap()]),
            pending: pending.clone(),
            requested_height: 1,
            requested_seconds: 1,
            effective_height: None,
            result: None,
            realized: false,
        },
    );
    reserve_for_statement(&mut state, &claim, 0);
    apply_claim_data(&mut state, &before, &claim);
    finish(&mut state, 0);
    for height in 2..=5 {
        begin(&mut state, height, height);
        finish(&mut state, 0);
    }
    let RequestMode::Move(record) = &state.requests[&move_id].mode else {
        unreachable!()
    };
    assert!(record.projection.is_none());
    assert!(record.result.as_ref().unwrap().quote.is_none());
    assert_eq!(state.requests[&move_id].effective_height, Some(5));
    reopen(&state);
    // Test-only checked token, with the actual genesis H1 basis and ordinary
    // single lifetime 5% event. No injected balance or enlarged basis.
    evidence_at_next_block(&mut state, old.pool, 89);
    assert!(state.is_tombstoned(old.pool));
    assert!(state.pool_for(old.pool).unwrap().backing > Units::ZERO);
    assert!(state.pool_for(destination).unwrap().backing > Units::ZERO);
    assert_eq!(state.owned_assets(&pending), Ok(Units::ZERO));
    reopen(&state);
    begin(&mut state, 7, 7);
    finish(&mut state, 0);
    let returned = state.realized_move_metadata(&pending).unwrap();
    assert_eq!(returned.len(), 1);
    assert_eq!(returned[0].pool, old.pool);
    assert_eq!(returned[0].units, u(1));
    reopen(&state);
}

fn stage_move_data(
    state: &mut State,
    input: &Metadata,
    units: Units,
    destination: Id,
    tag: u8,
) -> Vec<Metadata> {
    let id = scalar(tag).bytes();
    let outputs = state
        .requested_move_metadata(input, units, destination, id)
        .unwrap();
    let pending = outputs.last().unwrap().clone();
    let mut claim = statement(
        state,
        Action::RequestMove,
        tag,
        vec![input.clone()],
        outputs.clone(),
    );
    claim.move_destination = Some(destination);
    state.check(&claim).unwrap();
    let before = state.clone();
    state.requests.insert(
        id,
        Request {
            mode: RequestMode::Move(redelegation::MoveRecord {
                destination,
                projection: None,
                result: None,
            }),
            statement: digest(b"CEC/DPoS/owner-request/v1", &[&claim.encode().unwrap()]),
            pending,
            requested_height: state.height,
            requested_seconds: state.seconds,
            effective_height: None,
            result: None,
            realized: false,
        },
    );
    reserve_for_statement(state, &claim, 0);
    apply_claim_data(state, &before, &claim);
    outputs
}

/// COMPONENT DATA only. P5 separately exercises H+1 through genuine owner and
/// evidence ingress. New admission exclusion must not rewrite an emitted move.
#[test]
fn s07_p5_destination_exclusion_preserves_emitted_move_order() {
    const REWARD: u64 = 4_000_000;
    for evidence_height in [4, 6, 7] {
        let mut state = initial();
        let old = state
            .initial_metadata(monetary_fixture().delegator)
            .unwrap();
        let destination = state
            .pool_ids()
            .into_iter()
            .find(|p| *p != old.pool && state.commission_rate(*p).unwrap() == 0)
            .unwrap();
        begin(&mut state, 1, 1);
        let pending = stage_move_data(
            &mut state,
            &old,
            old.units.units().unwrap(),
            destination,
            46,
        )
        .pop()
        .unwrap();
        finish(&mut state, REWARD);
        let mut promised = None;
        let mut execution_assets = None;
        for height in 2..=9 {
            if height == 7 && evidence_height != 4 {
                execution_assets = Some(state.owned_assets(&pending).unwrap());
            }
            if height == evidence_height {
                evidence_with_reward(&mut state, destination, 89, REWARD);
                assert!(state.is_tombstoned(destination));
                assert!(
                    state.consensus_key_tombstoned(state.account(destination).unwrap().consensus)
                );
                assert!(matches!(
                    state.requested_move_metadata(&old, old.units, destination, scalar(47).bytes()),
                    Err(Reject::Authorization)
                ));
            } else {
                begin(&mut state, height, height);
                finish(&mut state, REWARD);
            }
            if height == 5 {
                if evidence_height == 4 {
                    let result = state.move_result(pending.reservation).unwrap();
                    assert!(result.quote.is_none());
                    assert_eq!(result.effective_height, 5); // Before emission.
                } else {
                    let RequestMode::Move(record) = &state.requests[&pending.reservation].mode
                    else {
                        unreachable!()
                    };
                    assert!(record.projection.is_some() && record.result.is_none());
                    assert_eq!(
                        state.requests[&pending.reservation].effective_height,
                        Some(7)
                    );
                    promised = Some(state.authority_at(7).unwrap());
                }
            }
            if height == 7 && evidence_height != 4 {
                let result = state.move_result(pending.reservation).unwrap();
                let quote = result.quote.as_ref().unwrap();
                assert_eq!(quote.assets, execution_assets.unwrap());
                assert!(quote.destination_units > Units::ZERO);
                assert_eq!(
                    quote.cost.checked_add(quote.residual).unwrap(),
                    quote.assets
                );
                assert!(state.authority_at(7).unwrap() == *promised.as_ref().unwrap());
                let outputs = state.realized_move_metadata(&pending).unwrap();
                assert_eq!(outputs[0].pool, destination);
                assert_eq!(outputs[0].units, quote.destination_units);
                assert!(state.owned_assets(&outputs[0]).unwrap() > Units::ZERO);
                assert!(state.blocks[&7].allocations.contains_key(&destination));
            }
            if height >= evidence_height + 2 {
                assert!(
                    !state
                        .authority_at(height)
                        .unwrap()
                        .iter()
                        .any(|p| p.pool == destination)
                );
                assert!(!state.blocks[&height].allocations.contains_key(&destination));
            }
            assert!(state.terminal_halt().is_none());
            reopen(&state);
        }
        eprintln!(
            "S07_P5 eligibility COMPONENT_DATA event={evidence_height} H=5 E=7 removal={} quoted={}",
            evidence_height + 2,
            state
                .move_result(pending.reservation)
                .unwrap()
                .quote
                .is_some()
        );
    }
}

/// P6 COMPONENT DATA. Intersect the exact last-quantum interval with the ACTUAL
/// production emission guard in one fixed, initialized, debt-free prefix. This
/// is a whole-private-interval argument for this prefix, not general exclusion
/// or genuine owner/evidence ingress. No monetary book is overwritten.
#[test]
fn s07_p6_exact_last_quantum_emission_interval_data() {
    const REWARD: u64 = 4_000_000;
    let mut prefix = initial();
    assert_eq!(prefix.config.epoch_blocks(), 5);
    let old = prefix
        .initial_metadata(monetary_fixture().delegator)
        .unwrap();
    let destination = prefix
        .pool_ids()
        .into_iter()
        .find(|p| *p != old.pool && prefix.commission_rate(*p).unwrap() == 0)
        .unwrap();
    for height in 1..=4 {
        begin(&mut prefix, height, height);
        finish(&mut prefix, REWARD);
    }
    begin(&mut prefix, 5, 5);
    let mut forecast = prefix.clone();
    finish(&mut forecast, REWARD);
    let book = forecast.monetary.as_ref().unwrap();
    let portions = forecast.economic_portions(&old).unwrap();
    assert_eq!(portions.len(), 1);
    let (_, branch) = forecast
        .economic_branch(book, &portions[0], old.pool, old.role)
        .unwrap();
    let private_total = branch.shares.get();
    let assets_h = branch.assets.get();
    let economic_origin: u128 = book
        .branches
        .values()
        .filter(|b| {
            b.origin == portions[0].origin
                && b.pool == old.pool
                && matches!(b.kind, monetary::BranchKind::Bonded(_))
        })
        .map(|b| u128::from(b.economic_shares.get()))
        .sum();
    let origin_floor = u128::from(book.pool_assets(old.pool, None).unwrap().get())
        * economic_origin
        / u128::from(book.pool_economic_shares(old.pool).unwrap().get());
    let branch_floor = origin_floor * u128::from(branch.economic_shares.get()) / economic_origin;
    assert!(branch_floor <= u128::from(assets_h));
    let stock: u128 = forecast
        .pools
        .values()
        .map(|p| {
            [p.pool.backing, p.commission.reserve, p.held, p.unbonded]
                .into_iter()
                .map(|v| u128::from(v.get()))
                .sum::<u128>()
        })
        .sum::<u128>()
        + u128::from(book.treasury.get());
    let gross = (u128::from(cec_nam::dpos::MAX) - stock) / u128::from(Q);
    let reward_powers = forecast
        .schedules
        .range(..=6)
        .next_back()
        .map_or(forecast.current.as_slice(), |(_, s)| s.powers.as_slice());
    let total_power: u128 = reward_powers.iter().map(|p| u128::from(p.power)).sum();
    let power = reward_powers
        .iter()
        .find(|p| p.pool == destination)
        .unwrap()
        .power;
    let target = forecast.pool_for(destination).unwrap();
    let ceiling_allocation = (gross * u128::from(power)).div_ceil(total_power);
    let k = (u128::from(target.backing.get()) + ceiling_allocation * u128::from(Q))
        .div_ceil(u128::from(target.supply.get()));
    let minimum = (k * u128::from(private_total)).div_ceil(branch_floor);
    assert!(minimum > 1 && minimum < u128::from(private_total));

    // Changing u only changes the private reservation. Before E there is no
    // public monetary split, fee difference, prior request, entry or u-dependent
    // allocation; the owner/evidence seams remain explicitly synthetic DATA.
    let run_h = |amount: u128| {
        let mut state = prefix.clone();
        stage_move_data(&mut state, &old, u(amount), destination, 46);
        finish(&mut state, REWARD);
        state
    };
    let refused = run_h(minimum - 1);
    assert!(
        refused
            .move_result(scalar(46).bytes())
            .unwrap()
            .quote
            .is_none()
    );
    assert_eq!(
        refused
            .move_result(scalar(46).bytes())
            .unwrap()
            .effective_height,
        5
    );
    let mut state = run_h(minimum);
    let pending = state.requests[&scalar(46).bytes()].pending.clone();
    let RequestMode::Move(record) = &state.requests[&scalar(46).bytes()].mode else {
        unreachable!()
    };
    assert!(record.projection.is_some() && record.result.is_none());
    assert_eq!(
        state.requests[&scalar(46).bytes()].effective_height,
        Some(7)
    );
    assert_eq!(
        state
            .economic_lower_assets(state.monetary.as_ref().unwrap(), &pending)
            .unwrap()
            .get(),
        u64::try_from(branch_floor * minimum / u128::from(private_total)).unwrap()
    );
    assert!(
        u128::from(
            state
                .economic_lower_assets(state.monetary.as_ref().unwrap(), &pending)
                .unwrap()
                .get()
        ) >= k
    );
    let promised = state.authority_at(7).unwrap();
    reopen(&state);

    evidence_with_reward(&mut state, old.pool, 89, REWARD); // H+1, actual ref-1 population DATA
    assert!(state.terminal_halt().is_none());
    let event = state
        .monetary
        .as_ref()
        .unwrap()
        .events
        .values()
        .next()
        .unwrap();
    let liability = &event.groups[&portions[0].origin];
    assert_eq!(liability.roots, [portions[0].origin].into_iter().collect());
    let origin_branches: Vec<_> = state
        .monetary
        .as_ref()
        .unwrap()
        .branches
        .values()
        .filter(|b| b.origin == portions[0].origin)
        .collect();
    assert_eq!(origin_branches.len(), 1); // this fixed prefix has no public split or prior move
    let covered_cash = origin_branches[0].assets.get();
    assert_eq!(event.collected(), Ok(event.nominal));
    assert_eq!(liability.shortfall(), Ok(Units::ZERO));
    let (_, after) = state
        .economic_branch(
            state.monetary.as_ref().unwrap(),
            &portions[0],
            old.pool,
            old.role,
        )
        .unwrap();
    let assets_e = after.assets.get();
    assert_eq!(after.shares.get(), private_total);
    assert!(assets_e > 0);
    let zero_maximum = (u128::from(private_total) - 1) / u128::from(assets_e);
    assert!(minimum > zero_maximum); // ALL smaller zero portions fail H's necessary guard.
    let x = state.owned_assets(&pending).unwrap();
    assert_eq!(
        u128::from(x.get()),
        u128::from(assets_e) * minimum / u128::from(private_total)
    );
    assert!(x > Units::ZERO);
    eprintln!(
        "S07_P6 COMPONENT_DATA H=5 E=7 A_H={assets_h} U={private_total} branch_floor={branch_floor} K={k} admitted_min={minimum} basis={} assessed={} collected={} covered_cash_after={} debt={} A_E={assets_e} zero_max={zero_maximum} X_E={}",
        liability.basis.get(),
        liability.assessed.get(),
        liability.collected.get(),
        covered_cash,
        liability.shortfall().unwrap().get(),
        x.get()
    );
    begin(&mut state, 7, 7);
    assert_eq!(
        state
            .move_result(scalar(46).bytes())
            .unwrap()
            .quote
            .as_ref()
            .unwrap()
            .assets,
        x
    );
    assert!(state.authority_at(7).unwrap() == promised);
    finish(&mut state, REWARD);
    assert!(state.terminal_halt().is_none());
    reopen(&state);
}

/// Reducer-only, ordinary-subsidy composition. The first move is actual due
/// work, not an injected destination price; evidence uses its actual historical
/// population. No owner proof or signed-consensus acceptance is claimed here.
#[test]
fn s07_p4_prior_inflow_then_first_source_event() {
    const REWARD: u64 = 4_000_000;
    let small_fixture = build_fixture_count(0, true, 4);
    for funded in [false, true] {
        let fixture = if funded {
            &small_fixture
        } else {
            monetary_fixture()
        };
        let mut state =
            State::initialize(&fixture.state.genesis, &fixture.trust, initial().config).unwrap();
        let mut old = state.initial_metadata(fixture.delegator).unwrap();
        let h = if funded { 15 } else { 10 };
        let destination = state
            .pool_ids()
            .into_iter()
            .find(|p| state.commission_rate(*p).unwrap() == 100_000)
            .unwrap();
        begin(&mut state, 1, 1);
        if funded {
            // The original delegation owner has a 50T genesis allocation and only
            // one atom initially bonded. 49T is funded from that existing liquid
            // allotment, not minted or injected into a bonded book. Funding/proof
            // ingress remains COMPONENT DATA at this existing reducer seam.
            let mut terms = old.clone();
            terms.units = Units::from_atoms(49_000_000_000_000).unwrap().into();
            let pending = accept_later_entry(&mut state, &terms);
            finish(&mut state, REWARD);
            for height in 2..=7 {
                begin(&mut state, height, height);
                finish(&mut state, REWARD);
            }
            begin(&mut state, 8, 8);
            let outputs = state.realized_entry_metadata(&pending).unwrap();
            let claim = statement(
                &state,
                Action::RealizeEntry,
                44,
                vec![pending.clone()],
                outputs.clone(),
            );
            state.check(&claim).unwrap();
            let before = state.clone();
            state
                .entries
                .get_mut(&pending.reservation)
                .unwrap()
                .realized_height = Some(8);
            apply_claim_data(&mut state, &before, &claim);
            old = outputs
                .into_iter()
                .find(|m| m.class == Class::Active)
                .unwrap();
        }
        let first = stage_move_data(
            &mut state,
            &old,
            u(old.units.get() / 2 + 17),
            destination,
            45,
        );
        let active = first[0].clone();
        finish(&mut state, REWARD);
        for height in state.height + 1..=h - 3 {
            begin(&mut state, height, height);
            finish(&mut state, REWARD);
        }
        let first_result = state.move_result(scalar(45).bytes()).unwrap().clone();
        assert!(first_result.quote.is_some());
        assert_eq!(first_result.effective_height, h - 3);
        reopen_with_trust(&state, &fixture.trust);
        begin(&mut state, h - 2, h - 2);
        // Exploration found these boundary amounts. Keep just the real
        // predecessor refusal and emission, not an integer search in the test.
        let amount = if funded { 16 } else { 1000 };
        let prefix = state;
        let candidate = |amount: u64| {
            let mut candidate = prefix.clone();
            stage_move_data(&mut candidate, &active, u(amount), destination, 46);
            finish(&mut candidate, REWARD);
            for height in h - 1..=h {
                begin(&mut candidate, height, height);
                finish(&mut candidate, REWARD);
            }
            candidate
        };
        let refused = candidate(amount - 1);
        let refusal = refused.move_result(scalar(46).bytes()).unwrap();
        assert!(refusal.quote.is_none());
        assert_eq!(refusal.effective_height, h);
        let state = candidate(amount);
        let pending = &state.requests[&scalar(46).bytes()].pending.clone();
        let RequestMode::Move(record) = &state.requests[&scalar(46).bytes()].mode else {
            unreachable!()
        };
        assert!(record.projection.is_some());
        assert_eq!(
            state.requests[&scalar(46).bytes()].effective_height,
            Some(h + 2)
        );
        let at_h = state.owned_assets(pending).unwrap();
        let lower = state
            .economic_lower_assets(state.monetary.as_ref().unwrap(), pending)
            .unwrap();
        let target_h = state.pool_for(destination).unwrap();
        // Necessary admission condition from projection's exact current stock
        // and chronological H+1 powers. With one fixed origin/branch, its nested
        // floors are monotone in u; this proves all smaller u fail the guard,
        // without assuming every scheduler predicate is monotone.
        let stock = state
            .pools
            .values()
            .map(|p| {
                [p.pool.backing, p.commission.reserve, p.held, p.unbonded]
                    .into_iter()
                    .map(|v| u128::from(v.get()))
                    .sum::<u128>()
            })
            .sum::<u128>()
            + u128::from(state.locked_treasury().get());
        let gross = (u128::from(cec_nam::dpos::MAX) - stock) / u128::from(Q);
        let powers = state
            .schedules
            .range(..=h + 1)
            .next_back()
            .map_or(state.current.as_slice(), |(_, s)| s.powers.as_slice());
        let power_sum: u128 = powers.iter().map(|p| u128::from(p.power)).sum();
        let power = u128::from(powers.iter().find(|p| p.pool == destination).unwrap().power);
        let ceiling = (u128::from(target_h.backing.get())
            + (gross * power).div_ceil(power_sum) * u128::from(Q))
        .div_ceil(u128::from(target_h.supply.get()));
        let predecessor = refused
            .economic_lower_assets(
                refused.monetary.as_ref().unwrap(),
                &refused.requests[&scalar(46).bytes()].pending,
            )
            .unwrap();
        assert!(u128::from(predecessor.get()) < ceiling);
        assert!(ceiling <= u128::from(lower.get()));
        assert_eq!(at_h.get(), if funded { 20_210_550 } else { 1000 });
        eprintln!(
            "P4_BOUNDARY funded={funded} H={h} u={amount} predecessor_lower={} K={ceiling} lower={}",
            predecessor.get(),
            lower.get()
        );
        let projected = record.projection.clone().unwrap();
        let promised = state.authority_at(h + 2).unwrap();
        reopen_with_trust(&state, &fixture.trust);
        let emitted = state;
        for reference in 1..=h {
            let mut state = emitted.clone();
            evidence_with_reference(&mut state, old.pool, 89, REWARD, reference); // first source event at H+1
            let assessment = state.monetary_assessment(old.pool).unwrap();
            let at_e = state.owned_assets(pending).unwrap();
            let target_e = state.pool_for(destination).unwrap();
            let book = state.monetary.as_ref().unwrap();
            assert_eq!(book.events.len(), 1);
            assert_eq!(assessment.nominal, assessment.collected);
            assert_eq!(assessment.debt, Units::ZERO);
            assert_eq!(state.locked_treasury(), assessment.collected);
            let portions = state.economic_portions(pending).unwrap();
            assert_eq!(portions.len(), 1);
            assert_eq!(portions[0].shares, u(amount));
            let (_, branch) = state
                .economic_branch(book, &portions[0], pending.pool, pending.role)
                .unwrap();
            assert_eq!(branch.shares, active.units);
            let assets = branch.assets.get();
            let shares = branch.shares.get();
            assert_eq!(
                u128::from(at_e.get()),
                u128::from(assets) * u128::from(amount) / u128::from(shares)
            );
            // For this fixed prefix/ref, RequestMove reserves capacity but does
            // not split money before E. A, U, B and S do not depend on u. Thus
            // X(u)=floor(A*u/U) and floor(X(u)*S/B) are monotone. The maximum
            // source value A also fits with B; with B>=S, v<=X and C<=X.
            assert!(target_e.supply > Units::ZERO && target_e.backing >= target_e.supply);
            assert!(
                u128::from(target_e.backing.get()) + u128::from(assets)
                    <= u128::from(cec_nam::dpos::MAX)
            );
            let v = u128::from(at_e.get()) * u128::from(target_e.supply.get())
                / u128::from(target_e.backing.get());
            eprintln!(
                "P4_FOLLOW_ON funded={funded} H={h} reference={reference} amount={amount} H_X={} H_lower={} H_B={} H_S={} projected_v={} basis={} nominal={} collected={} debt={} E_A={assets} E_U={shares} E_X={} E_B={} E_S={} E_v={v}",
                at_h.get(),
                lower.get(),
                target_h.backing.get(),
                target_h.supply.get(),
                projected.destination_units.get(),
                assessment.basis.get(),
                assessment.nominal.get(),
                assessment.collected.get(),
                assessment.debt.get(),
                at_e.get(),
                target_e.backing.get(),
                target_e.supply.get()
            );
            let (expected_x, expected_v) = match (funded, reference) {
                (false, _) => (950, 949),
                (true, 1..=6) => (20_210_552, 20),
                (true, 7..=11) => (19_200_025, 19_200_023),
                (true, _) => (19_200_025, 19),
            };
            assert_eq!(at_e.get(), expected_x);
            assert_eq!(v, expected_v);
            assert!(state.authority_at(h + 2).unwrap() == promised);
            begin(&mut state, h + 2, h + 2);
            let result = state.move_result(scalar(46).bytes()).unwrap();
            let q = result.quote.as_ref().unwrap();
            assert_eq!(result.effective_height, h + 2);
            assert_eq!(
                result.maturity_seconds,
                u128::from(h + 2 + UNBONDING_SECONDS)
            );
            assert!(&result.source == pending);
            assert_eq!(q.assets, at_e);
            assert_eq!(q.destination_backing, target_e.backing);
            assert_eq!(q.destination_supply, target_e.supply);
            assert_eq!(u128::from(q.destination_units.get()), v);
            assert_eq!(q.cost.checked_add(q.residual).unwrap(), q.assets);
            let treasury = state.locked_treasury();
            finish(&mut state, REWARD);
            assert_eq!(state.locked_treasury(), treasury);
            assert!(state.terminal_halt().is_none());
            reopen_with_trust(&state, &fixture.trust);
        }
    }
}

/// COMPONENT DATA hypothesis: funded H6 fees before an H5 entry's E7 activation
/// can separate current destination price from the still-emitted authority.
/// Does the unmodified H10 guard survive one valid H11 source assessment?
#[test]
#[ignore = "Historical pre-QN01 failure assertion; current completion is qn01_emitted_move_chronological_preflight"]
fn s07_p4_fee_repricing_post_emission_diagnostic() {
    const REWARD: u64 = 4_000_000;
    const FEE: u64 = 100_000_000_000_000;
    let fixture = build_fixture_count(0, true, 4);
    let mut state =
        State::initialize(&fixture.state.genesis, &fixture.trust, initial().config).unwrap();
    assert_eq!(state.config.epoch_blocks(), 5);
    let original = state.initial_metadata(fixture.delegator).unwrap();
    let source = state
        .pool_ids()
        .into_iter()
        .find(|p| state.commission_rate(*p).unwrap() == 1_000_000)
        .unwrap();
    let destination = state
        .pool_ids()
        .into_iter()
        .find(|p| *p != original.pool && state.commission_rate(*p).unwrap() == 0)
        .unwrap();
    begin(&mut state, 1, 1);
    // Funding DATA only: this fixture's PeerLync owner cannot fund 49T from
    // its initial liquid note. The separate signed test uses an actually liquid
    // PublicRecipient allocation and proves both spends; no subsidy is enlarged.
    let mut terms = original;
    terms.pool = source;
    terms.units = Units::from_atoms(49_000_000_000_000).unwrap().into();
    let entry = accept_later_entry(&mut state, &terms);
    finish(&mut state, REWARD);
    for height in 2..=7 {
        begin(&mut state, height, height);
        state
            .finish_finalized(REWARD, if height == 6 { FEE } else { 0 })
            .unwrap();
    }
    reopen_with_trust(&state, &fixture.trust);
    begin(&mut state, 8, 8);
    let outputs = state.realized_entry_metadata(&entry).unwrap();
    let claim = statement(
        &state,
        Action::RealizeEntry,
        44,
        vec![entry.clone()],
        outputs.clone(),
    );
    state.check(&claim).unwrap();
    let before = state.clone();
    state
        .entries
        .get_mut(&entry.reservation)
        .unwrap()
        .realized_height = Some(8);
    apply_claim_data(&mut state, &before, &claim);
    let input = outputs
        .into_iter()
        .find(|m| m.class == Class::Active)
        .unwrap();
    let mut pricing = state.clone();
    finish(&mut pricing, REWARD);
    for height in 9..=10 {
        begin(&mut pricing, height, height);
        finish(&mut pricing, REWARD);
    }
    let target = pricing.pool_for(destination).unwrap();
    let stock = pricing
        .pools
        .values()
        .map(|p| {
            [p.pool.backing, p.commission.reserve, p.held, p.unbonded]
                .into_iter()
                .map(|u| u128::from(u.get()))
                .sum::<u128>()
        })
        .sum::<u128>()
        + u128::from(pricing.locked_treasury().get());
    let gross = (u128::from(cec_nam::dpos::MAX) - stock) / u128::from(Q);
    let powers = pricing
        .schedules
        .range(..=11)
        .next_back()
        .map_or(pricing.current.as_slice(), |(_, s)| s.powers.as_slice());
    let p_sum: u128 = powers.iter().map(|p| u128::from(p.power)).sum();
    let p_dest = u128::from(powers.iter().find(|p| p.pool == destination).unwrap().power);
    let k = (u128::from(target.backing.get()) + (gross * p_dest).div_ceil(p_sum) * u128::from(Q))
        .div_ceil(u128::from(target.supply.get()));
    let amount = u(k);
    let pending = stage_move_data(&mut state, &input, amount, destination, 46)
        .pop()
        .unwrap();
    finish(&mut state, REWARD);
    for height in 9..=10 {
        begin(&mut state, height, height);
        finish(&mut state, REWARD);
    }
    let RequestMode::Move(record) = &state.requests[&scalar(46).bytes()].mode else {
        unreachable!()
    };
    eprintln!(
        "P4_F02 H=10 u={} K={k} X_H={} B_H={} S_H={} projection={:?}",
        amount.get(),
        state.owned_assets(&pending).unwrap().get(),
        target.backing.get(),
        target.supply.get(),
        record.projection
    );
    assert!(record.projection.is_some());
    let promised = state.authority_at(12).unwrap();
    reopen_with_trust(&state, &fixture.trust);
    evidence_with_reference(&mut state, source, 89, REWARD, 8);
    let x = state.owned_assets(&pending).unwrap();
    let target = state.pool_for(destination).unwrap();
    let v =
        u128::from(x.get()) * u128::from(target.supply.get()) / u128::from(target.backing.get());
    let assessment = state.monetary_assessment(source).unwrap();
    eprintln!(
        "P4_F02 E_X={} E_B={} E_S={} E_v={v} basis={} nominal={} collected={} debt={}",
        x.get(),
        target.backing.get(),
        target.supply.get(),
        assessment.basis.get(),
        assessment.nominal.get(),
        assessment.collected.get(),
        assessment.debt.get()
    );
    assert!(state.authority_at(12).unwrap() == promised);
    assert_eq!(
        v, 0,
        "hypothesis: first post-emission source event consumes guard margin"
    );
    begin(&mut state, 12, 12);
    finish(&mut state, REWARD);
    assert!(
        state
            .move_result(scalar(46).bytes())
            .unwrap()
            .quote
            .is_none()
    );
    assert_eq!(state.encode().err(), Some(Reject::State));
}

/// QN01 DATA preflight: the accepted chronology must still reach the positive
/// zero-unit trigger, then reprice once and survive canonical replay.
#[test]
fn qn01_emitted_move_chronological_preflight() {
    const REWARD: u64 = 4_000_000;
    const FEE: u64 = 100_000_000_000_000;
    let fixture = build_fixture_count(0, true, 4);
    let mut state =
        State::initialize(&fixture.state.genesis, &fixture.trust, initial().config).unwrap();
    assert_eq!(state.config.epoch_blocks(), 5);
    let original = state.initial_metadata(fixture.delegator).unwrap();
    let source = state
        .pool_ids()
        .into_iter()
        .find(|p| state.commission_rate(*p).unwrap() == 1_000_000)
        .unwrap();
    let destination = state
        .pool_ids()
        .into_iter()
        .find(|p| *p != original.pool && state.commission_rate(*p).unwrap() == 0)
        .unwrap();
    begin(&mut state, 1, 1);
    // Funding DATA only: this fixture's PeerLync owner cannot fund 49T from
    // its initial liquid note. The separate signed test uses an actually liquid
    // PublicRecipient allocation and proves both spends; no subsidy is enlarged.
    let mut terms = original;
    terms.pool = source;
    terms.units = Units::from_atoms(49_000_000_000_000).unwrap().into();
    let entry = accept_later_entry(&mut state, &terms);
    finish(&mut state, REWARD);
    for height in 2..=7 {
        begin(&mut state, height, height);
        state
            .finish_finalized(REWARD, if height == 6 { FEE } else { 0 })
            .unwrap();
    }
    reopen_with_trust(&state, &fixture.trust);
    begin(&mut state, 8, 8);
    let outputs = state.realized_entry_metadata(&entry).unwrap();
    let claim = statement(
        &state,
        Action::RealizeEntry,
        44,
        vec![entry.clone()],
        outputs.clone(),
    );
    state.check(&claim).unwrap();
    let before = state.clone();
    state
        .entries
        .get_mut(&entry.reservation)
        .unwrap()
        .realized_height = Some(8);
    apply_claim_data(&mut state, &before, &claim);
    let input = outputs
        .into_iter()
        .find(|m| m.class == Class::Active)
        .unwrap();
    let mut pricing = state.clone();
    finish(&mut pricing, REWARD);
    for height in 9..=10 {
        begin(&mut pricing, height, height);
        finish(&mut pricing, REWARD);
    }
    let target = pricing.pool_for(destination).unwrap();
    let stock = pricing
        .pools
        .values()
        .map(|p| {
            [p.pool.backing, p.commission.reserve, p.held, p.unbonded]
                .into_iter()
                .map(|u| u128::from(u.get()))
                .sum::<u128>()
        })
        .sum::<u128>()
        + u128::from(pricing.locked_treasury().get());
    let gross = (u128::from(cec_nam::dpos::MAX) - stock) / u128::from(Q);
    let powers = pricing
        .schedules
        .range(..=11)
        .next_back()
        .map_or(pricing.current.as_slice(), |(_, s)| s.powers.as_slice());
    let p_sum: u128 = powers.iter().map(|p| u128::from(p.power)).sum();
    let p_dest = u128::from(powers.iter().find(|p| p.pool == destination).unwrap().power);
    let k = (u128::from(target.backing.get()) + (gross * p_dest).div_ceil(p_sum) * u128::from(Q))
        .div_ceil(u128::from(target.supply.get()));
    let amount = u(k);
    let pending = stage_move_data(&mut state, &input, amount, destination, 46)
        .pop()
        .unwrap();
    finish(&mut state, REWARD);
    for height in 9..=10 {
        begin(&mut state, height, height);
        finish(&mut state, REWARD);
    }
    let RequestMode::Move(record) = &state.requests[&scalar(46).bytes()].mode else {
        unreachable!()
    };
    eprintln!(
        "QN01_PREFLIGHT H=10 u={} K={k} X_H={} B_H={} S_H={} projection={:?}",
        amount.get(),
        state.owned_assets(&pending).unwrap().get(),
        target.backing.get(),
        target.supply.get(),
        record.projection
    );
    assert!(record.projection.is_some());
    let promised = state.authority_at(12).unwrap();
    reopen_with_trust(&state, &fixture.trust);
    evidence_with_reference(&mut state, source, 89, REWARD, 8);
    let x = state.owned_assets(&pending).unwrap();
    let target = state.pool_for(destination).unwrap();
    let v =
        u128::from(x.get()) * u128::from(target.supply.get()) / u128::from(target.backing.get());
    let assessment = state.monetary_assessment(source).unwrap();
    eprintln!(
        "QN01_PREFLIGHT E_X={} E_B={} E_S={} E_v={v} basis={} nominal={} collected={} debt={}",
        x.get(),
        target.backing.get(),
        target.supply.get(),
        assessment.basis.get(),
        assessment.nominal.get(),
        assessment.collected.get(),
        assessment.debt.get()
    );
    assert!(state.authority_at(12).unwrap() == promised);
    assert_eq!(
        v, 0,
        "hypothesis: first post-emission source event consumes guard margin"
    );
    begin(&mut state, 12, 12);
    finish(&mut state, REWARD);
    let result = state.move_result(scalar(46).bytes()).unwrap();
    let q = result.quote.as_ref().unwrap();
    assert_eq!(
        (q.assets, q.destination_units, q.cost, q.residual),
        (x, x, x, Units::ZERO)
    );
    assert_eq!(q.destination_supply, q.destination_backing);
    assert!(state.authority_at(12).unwrap() == promised);
    reopen_with_trust(&state, &fixture.trust);
    assert!(state.terminal_halt().is_none());
}
