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
    initial_profile(s07_profile())
}

fn initial_profile(local_profile: Id) -> State {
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
            local_profile,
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
    if count == 0
        && !(state.config.retained_history()
            && matches!(
                statement.action,
                Action::RequestExit | Action::RequestMove | Action::RequestTarget
            ))
    {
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

#[test]
fn a1_component_full_commission_request_reserves_origins_and_replays_at_effective_height() {
    // COMPONENT DATA through the owning reducer: no owner-proof verification,
    // native signatures, custody or financial primary is created by this test.
    // This fixture has one very large zero-rate pool and three tiny pools.
    // DATA rewards must give the small positive-rate pools actual integer quotas.
    let fixture = build_fixture_schedule(
        100_000,
        false,
        4,
        false,
        1,
        gp::Schedule {
            origin_height: 0,
            interval_blocks: 1,
        },
    );
    let config = Config {
        local_profile: cec_core::pndr_dpos_b10_a1_binding::profile(),
        trust_seconds: TRUST_SECONDS,
        evidence_seconds: EVIDENCE_SECONDS,
        unbonding_seconds: UNBONDING_SECONDS,
        ..fixture.state.config
    };
    let directory =
        std::env::temp_dir().join(format!("cec-a1-request-data-{}", std::process::id()));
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
    for height in 1..=7 {
        begin(&mut state, height, height * 12);
        finish(&mut state, 4_000_000_000_000);
    }
    let pool = state
        .pool_ids()
        .into_iter()
        .find(|pool| state.account(*pool).unwrap().commission.minted != Units::ZERO)
        .unwrap();
    begin(&mut state, 8, 96);
    let credit = state.commission_credit_through(pool, 7).unwrap();
    let mut adoption = statement(
        &state,
        Action::Adopt,
        40,
        vec![],
        vec![credit.metadata.clone()],
    );
    adoption.entitlement = credit.identity;
    adoption.commission_selection = Some(credit.selection());
    adoption.genesis_owner = state.financial_owner(pool).unwrap();
    // Owner association uses the canonical zero root (and zero inputs/NFs),
    // unlike the ordinary private-claim statement helper above.
    adoption.root = scalar(0);
    assert!(!credit.after_reward);
    assert_eq!(state.check(&adoption), Ok(()));
    let refuse = |current: &State, changed: &Statement, expected: Reject| {
        let before = current.clone();
        let root = current.retained_history_root();
        let generation = current.retained_page_generation();
        assert_eq!(current.check(changed), Err(expected));
        assert!(*current == before);
        assert_eq!(current.retained_history_root(), root);
        assert_eq!(current.retained_page_generation(), generation);
    };
    // This ordinary historical cutoff was never pinned by the owner. A wrong
    // predecessor, identity, context or uncompleted cutoff creates no effect.
    let mut conflicting = adoption.clone();
    conflicting
        .commission_selection
        .as_mut()
        .unwrap()
        .predecessor += 1;
    refuse(&state, &conflicting, Reject::Conflict);
    let mut wrong_identity = adoption.clone();
    wrong_identity.entitlement[0] ^= 1;
    refuse(&state, &wrong_identity, Reject::Authorization);
    let mut wrong_context = adoption.clone();
    wrong_context.nam_context[0] ^= 1;
    refuse(&state, &wrong_context, Reject::Context);
    let mut future = adoption.clone();
    future.commission_selection.as_mut().unwrap().through_height = 8;
    refuse(&state, &future, Reject::Authorization);
    let before = state.clone();
    state.materialize_credit(credit.clone()).unwrap();
    state.consumed.insert(credit.identity);
    apply_claim_data(&mut state, &before, &adoption);
    refuse(&state, &adoption, Reject::Conflict);
    // A fresh current anchor and unused candidate identity cannot rewind the
    // already materialized cutoff or claim its prefix a second time.
    let mut rewind = statement(
        &state,
        Action::Adopt,
        42,
        vec![],
        vec![credit.metadata.clone()],
    );
    rewind.entitlement = [74; 32];
    rewind.genesis_owner = state.financial_owner(pool).unwrap();
    rewind.root = scalar(0);
    rewind.commission_selection = Some(credit.selection());
    for cutoff in [7, 6] {
        rewind.commission_selection.as_mut().unwrap().through_height = cutoff;
        refuse(&state, &rewind, Reject::Conflict);
        let before = state.clone();
        let root = state.retained_history_root();
        assert!(matches!(
            state.commission_credit_through(pool, cutoff),
            Err(Reject::Conflict)
        ));
        assert!(state == before);
        assert_eq!(state.retained_history_root(), root);
    }
    rewind.nam_context[0] ^= 1;
    refuse(&state, &rewind, Reject::Context);
    finish(&mut state, 4_000_000_000_000);
    begin(&mut state, 9, 108);
    let prior = state.monetary.as_ref().unwrap().origins.len();
    let count = state.economic_portion_count(&credit.metadata).unwrap();
    let pending = stage_exit(&mut state, &credit.metadata, credit.metadata.units, 41, 0);
    assert_eq!(
        state.monetary.as_ref().unwrap().origins.len(),
        prior + count
    );
    assert_eq!(state.monetary.as_ref().unwrap().reserved_branches, 0);
    assert!(matches!(
        state.monetary_debits.last().unwrap().kind,
        EconomicDebitKind::ReserveBranches { count: 0 }
    ));
    finish(&mut state, 4_000_000_000_000);
    for height in 10..=12 {
        begin(&mut state, height, height * 12);
        finish(&mut state, 4_000_000_000_000);
    }
    let result = state.result(pending.reservation).unwrap();
    assert_eq!(result.effective_height, 12);
    let raw = state.encode().unwrap();
    let reopened = State::decode_retained(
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
    drop(reopened);
    drop(state);
    std::fs::remove_dir_all(directory).unwrap();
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
fn pr01_h_partial_and_full_settlement_replay_and_bridge() {
    for partial in [false, true] {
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
        let units = if partial {
            u(old.units.get() / 2 + 1)
        } else {
            old.units.units().unwrap()
        };
        let pending = stage_move_data(&mut state, &old, units, destination, 41)
            .pop()
            .unwrap();
        finish(&mut state, 1_000_000);
        for h in 2..=5 {
            begin(&mut state, h, h);
            finish(&mut state, 1_000_000);
        }
        let result = state.move_result(pending.reservation).unwrap().clone();
        let q = result.quote.as_ref().unwrap();
        assert_eq!((result.settled_height, result.effective_height), (5, 7));
        assert_eq!(q.cost.checked_add(q.residual).unwrap(), q.assets);
        assert!(q.destination_units > Units::ZERO);
        assert!(state.realized_move_metadata(&pending).is_err());
        assert!(
            state
                .move_activation(pending.reservation)
                .unwrap()
                .is_none()
        );
        let vector = state.schedules[&7].powers.clone();
        let body = result.body_identity().unwrap();
        let bytes = state.encode().unwrap();
        assert!(state.finish_finalized(1_000_000, 0).is_err());
        assert_eq!(state.encode().unwrap(), bytes);
        reopen(&state);
        begin(&mut state, 6, 6);
        let book = state.monetary.as_ref().unwrap();
        let normal = book.snapshot(old.pool).unwrap();
        let bridge = state
            .economic_snapshot(book, old.pool, 6, &state.current)
            .unwrap();
        let origin = old.exposures[0].history;
        assert_eq!(
            bridge.basis[&origin],
            normal
                .basis
                .get(&origin)
                .copied()
                .unwrap_or(Units::ZERO)
                .checked_add(q.assets)
                .unwrap()
        );
        let dest = book.snapshot(destination).unwrap();
        assert_eq!(dest.basis[&origin], q.cost);
        assert_eq!(
            bridge.scopes[&origin].len(),
            usize::from(partial) + 1 + usize::from(q.residual != Units::ZERO)
        );
        assert_eq!(
            book.stock().unwrap(),
            state.monetary.as_ref().unwrap().stock().unwrap()
        );
        finish(&mut state, 0);
        reopen(&state);
        let before_e = state.monetary.clone().unwrap();
        begin(&mut state, 7, 7);
        assert!(state.monetary.as_ref().unwrap() == &before_e); // no E move debit/issue
        assert_eq!(state.current, vector);
        assert_eq!(
            state
                .move_result(pending.reservation)
                .unwrap()
                .body_identity()
                .unwrap(),
            body
        );
        let activated = state.move_activation(pending.reservation).unwrap().unwrap();
        assert_eq!(
            activated.maturity_seconds,
            7 + u128::from(UNBONDING_SECONDS)
        );
        let outputs = state.realized_move_metadata(&pending).unwrap();
        assert_eq!(outputs[0].units, q.destination_units);
        let cut = state
            .economic_snapshot(
                state.monetary.as_ref().unwrap(),
                old.pool,
                7,
                &state.current,
            )
            .unwrap();
        assert_eq!(
            cut,
            state.monetary.as_ref().unwrap().snapshot(old.pool).unwrap()
        );
        finish(&mut state, 0);
        reopen(&state);
        // Retention is the normal evidence window, not the one-height attribution window.
        evidence_with_reference(&mut state, old.pool, 87, 0, 6);
        assert_eq!(
            state.monetary_assessment(old.pool).unwrap().basis,
            bridge
                .basis
                .values()
                .try_fold(Units::ZERO, |s, v| s.checked_add(*v))
                .unwrap()
        );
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
fn s07_durable_projection_preserves_monetary_overlay_and_checks_early_rows() {
    let mut state = initial();
    for height in 1..=12 {
        begin(&mut state, height, height);
        finish(&mut state, height * 100);
    }
    assert!(state.monetary.is_some());
    let before = state.clone();
    let (bytes, hash) = state.encode_with_hash().unwrap();
    assert_eq!(hash, state.state_hash().unwrap());
    assert!(state == before);
    let restored = State::decode(
        &state.genesis,
        &monetary_fixture().trust,
        state.config,
        &bytes,
    )
    .unwrap();
    assert_eq!(restored.encode().unwrap(), bytes);
    let mut corrupt = restored;
    corrupt.blocks.get_mut(&1).unwrap().reward_atoms += 1;
    assert!(corrupt.encode().is_err());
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
    assert_eq!(state.economic_portion_count(&credit.metadata), Ok(2));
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
    assert_eq!(
        state.economic_portion_count(&split.outputs[0].1),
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
                accepted_operation: 0,
                destination,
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
                paged: None,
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
    assert!(state.realized_move_metadata(&pending).is_err());
    // DATA isolates the later-block rule; this callback case is not durable history.
    state.height = 3;
    let returned = state.realized_move_metadata(&pending).unwrap().remove(0);
    state.height = 2;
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

/// Reducer DATA request staging; no proof authorization is asserted.

pub(super) fn stage_move_data(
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
                accepted_operation: 0,
                destination,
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
    let operation = state
        .monetary_debits
        .iter()
        .filter(|d| d.height == state.height)
        .count() as u32;
    reserve_for_statement(state, &claim, operation);
    apply_claim_data(state, &before, &claim);
    outputs
}

#[test]
fn pr01_h_multiple_incoming_bridge_and_two_first_events_data() {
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
    let first = stage_move_data(
        &mut state,
        &old,
        u(old.units.get() / 2 + 1),
        destination,
        41,
    );
    let remaining = first[0].clone();
    let first = first[1].clone();
    let second = stage_move_data(
        &mut state,
        &remaining,
        remaining.units.units().unwrap(),
        destination,
        42,
    )
    .pop()
    .unwrap();
    finish(&mut state, 12345);
    for h in 2..=5 {
        begin(&mut state, h, h);
        finish(&mut state, 12345 + h);
    }
    let one = state.move_result(first.reservation).unwrap();
    let two = state.move_result(second.reservation).unwrap();
    let x = one
        .quote
        .as_ref()
        .unwrap()
        .assets
        .checked_add(two.quote.as_ref().unwrap().assets)
        .unwrap();
    let origin = old.exposures[0].history;
    let book = state.monetary.as_ref().unwrap();
    let source_cut = state
        .economic_snapshot(book, old.pool, 6, &state.current)
        .unwrap();
    let destination_cut = state
        .economic_snapshot(book, destination, 6, &state.current)
        .unwrap();
    assert_eq!(source_cut.basis[&origin], x);
    assert_eq!(
        source_cut.scopes[&origin].len(),
        2 + usize::from(one.quote.as_ref().unwrap().residual != Units::ZERO)
            + usize::from(two.quote.as_ref().unwrap().residual != Units::ZERO)
    );
    // Deliberately constrained collateral DATA: retain these exact authenticated
    // cut roots but reduce this origin's current cash to one quantum. This is
    // collection accounting, not a lawful emitted-zero reachability claim.
    let mut constrained = book.clone();
    let mut available = u(1);
    let private: BTreeMap<_, _> = constrained
        .branches
        .iter()
        .filter(|(_, b)| b.origin == origin)
        .map(|(id, b)| (*id, b.shares))
        .collect();
    for branch in constrained
        .branches
        .values_mut()
        .filter(|b| b.origin == origin && !matches!(b.kind, monetary::BranchKind::Terminal))
    {
        branch.assets = available;
        available = Units::ZERO;
    }
    constrained.rebase(old.pool).unwrap();
    constrained.rebase(destination).unwrap();
    let stock = constrained.stock().unwrap();
    let treasury = constrained.treasury;
    let inputs: Vec<_> = [
        (old.pool, &source_cut, 81),
        (destination, &destination_cut, 82),
    ]
    .into_iter()
    .map(|(pool, cut, tag)| monetary::AssessmentInput {
        paged: None,
        order: monetary::EventOrder {
            finalized_height: 9,
            identity: [tag; 32],
        },
        validator: pool,
        reference_height: 6,
        basis: BTreeMap::from([(origin, cut.basis[&origin])]),
        scopes: BTreeMap::from([(origin, cut.scopes[&origin].clone())]),
    })
    .collect();
    assert_eq!(
        constrained
            .assess_batch_with_lag(
                inputs.clone(),
                &state.current.iter().map(|p| p.pool).collect()
            )
            .unwrap(),
        u(1)
    );
    let events: Vec<_> = constrained.events.values().collect();
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|e| e.nominal > Units::ZERO));
    assert_eq!(events[0].collected().unwrap(), u(1));
    assert_eq!(events[1].collected().unwrap(), Units::ZERO);
    assert!(
        events
            .iter()
            .all(|e| e.groups[&origin].shortfall().unwrap() > Units::ZERO)
    );
    assert_eq!(constrained.treasury, treasury.checked_add(u(1)).unwrap());
    assert_eq!(constrained.stock().unwrap(), stock);
    assert_eq!(constrained.assess_batch(inputs).unwrap(), Units::ZERO);
    for (id, shares) in private {
        assert_eq!(constrained.branches[&id].shares, shares);
    }
    assert!(
        constrained
            .branches
            .values()
            .filter(|b| b.origin == origin)
            .all(|b| b.assets == Units::ZERO)
    );
    reopen(&state);
    begin(&mut state, 6, 6);
    finish(&mut state, 0);
    reopen(&state);
}

#[test]
fn pr01_h01_at_h_discards_after_h_retains_settlement_and_e_lock() {
    for terminal in [5u64, 6] {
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
        let pending = stage_move_data(
            &mut state,
            &old,
            old.units.units().unwrap(),
            destination,
            41,
        )
        .pop()
        .unwrap();
        finish(&mut state, 0);
        for h in 2..terminal {
            begin(&mut state, h, h);
            finish(&mut state, 0);
        }
        let prior = state.move_result(pending.reservation).cloned();
        let reserved = state.monetary.as_ref().unwrap().reserved_branches;
        let powers = state.authority_at(1).unwrap();
        let mut evidence = Vec::new();
        let mut verdicts = Vec::new();
        for (i, power) in powers.iter().enumerate() {
            let observed = ObservedEvidence {
                identity: [150 + i as u8; 32],
                validator: Some(power.pool),
                offense_height: 1,
                offense_seconds: 1,
                offense_nanos: 0,
                finalized_height: terminal,
                finalized_seconds: terminal,
                finalized_nanos: 0,
                kind: 0,
            };
            verdicts.push(EvidenceVerdict {
                identity: observed.identity,
                category: Some(EvidenceCategory::DuplicateVote),
                disposition: EvidenceDisposition::VerifiedTimely,
                engine_expired: false,
                reference_height: 1,
                reference_seconds: 1,
                reference_nanos: 0,
                conflicting_height: None,
                trusted_height: 1,
                trusted_header: [92; 32],
                history_digest: [93; 32],
                offenders: vec![EvidenceOffender {
                    consensus: power.consensus,
                    power: power.power,
                    attribution_height: 1,
                }],
            });
            evidence.push(observed);
        }
        let block = [terminal as u8 | 1; 32];
        let token = CheckedEvidenceBatch::from_test_records(
            terminal, terminal, 0, block, [99; 32], &evidence, verdicts,
        );
        state
            .begin_finalized_checked(
                terminal,
                terminal,
                0,
                block,
                [99; 32],
                &evidence,
                Some(&token),
            )
            .unwrap();
        let stock = state.monetary.as_ref().unwrap().stock().unwrap();
        finish(&mut state, 0);
        assert!(state.terminal_halt().is_some());
        assert!(state.move_result(pending.reservation) == prior.as_ref());
        assert_eq!(state.monetary.as_ref().unwrap().reserved_branches, reserved);
        assert_eq!(state.monetary.as_ref().unwrap().stock().unwrap(), stock);
        assert!(
            state
                .move_activation(pending.reservation)
                .unwrap()
                .is_none()
        );
        assert!(state.realized_move_metadata(&pending).is_err());
        assert!(state.completion_block_reserve().unwrap() > 0);
        if terminal == 5 {
            assert!(prior.is_none());
        } else {
            let lot = prior.unwrap();
            assert!(
                state
                    .owned_assets(&lot.destination_metadata().unwrap().unwrap())
                    .unwrap()
                    > Units::ZERO
            );
            assert!(state.schedules.contains_key(&7));
        }
        reopen(&state);
        assert!(
            state
                .begin_finalized(terminal + 1, terminal + 1, 0, [250; 32], [99; 32], &[])
                .is_err()
        );
    }
}

/// Existing reducer fixture only: real authenticated genesis, component request
/// appends and economic aging. This is not owner-proof or native acceptance.
fn b03_ready_redeem_data() -> (State, State, EconomicDebit) {
    let mut state = initial_profile(authority_continuity_profile());
    let old = state
        .initial_metadata(monetary_fixture().delegator)
        .unwrap();
    begin(&mut state, 1, 1);
    let pending = stage_exit(&mut state, &old, old.units, 31, 0);
    finish(&mut state, 0);
    for height in 2..=7 {
        begin(&mut state, height, height);
        finish(&mut state, 0);
    }
    begin(&mut state, 8, 8);
    let exit = realize_exit_data(&mut state, &pending, 32);
    finish(&mut state, 0);
    let immature = state.clone();
    begin(&mut state, 9, 9 + UNBONDING_SECONDS);
    let resolved = state.closure_metadata(&exit).unwrap();
    let settlement = statement(
        &state,
        Action::Settle,
        33,
        vec![exit],
        vec![resolved.clone()],
    );
    let before = state.clone();
    apply_claim_data(&mut state, &before, &settlement);
    finish(&mut state, 0);
    let (carry, payout) = state.redeemed_metadata(&resolved).unwrap();
    assert!(payout > 0);
    let debit = EconomicDebit {
        height: 10,
        operation_index: 0,
        statement: [91; 32],
        nullifier: scalar(34).bytes(),
        second_nullifier: None,
        pool: resolved.pool,
        role: resolved.role,
        kind: EconomicDebitKind::Redeem {
            domain: pending.reservation,
        },
        input_units: resolved.units.units().unwrap(),
        payout_atoms: payout,
        carry: carry.units.units().unwrap(),
    };
    (state, immature, debit)
}

#[test]
fn b03_incomplete_redeem_preview_uses_observed_maturity_and_conserves() {
    let (ready, immature, debit) = b03_ready_redeem_data();
    let original = ready.clone();
    let mut preview = ready.clone();
    preview.begin_commission_proposal(10).unwrap();
    let history = preview.monetary_debits.clone();
    let blocks = preview.blocks.clone();
    let book = preview.monetary.clone().unwrap();
    let stock = book.stock().unwrap();
    let mut projected = book.clone();
    // Strict finalization continues to refuse a missing physical block.
    assert!(
        preview
            .economic_apply_debit(&mut projected, &debit)
            .is_err()
    );
    projected = book.clone();
    preview
        .economic_preview_debit(&mut projected, &debit)
        .unwrap();
    assert_eq!(
        projected
            .stock()
            .unwrap()
            .checked_add(Units::from_atoms(debit.payout_atoms).unwrap())
            .unwrap(),
        stock
    );
    assert!(preview.monetary_debits == history && preview.blocks == blocks);
    assert!(!preview.blocks.contains_key(&10));
    assert!(preview.encode().is_err());
    assert!(ready == original);
    // The same exact reducer and real finalized time produce the same book.
    let mut finalized = ready.clone();
    begin(&mut finalized, 10, ready.seconds + 1);
    let mut strict = book.clone();
    finalized.economic_apply_debit(&mut strict, &debit).unwrap();
    assert!(strict == projected);
    assert!(
        finalized
            .economic_preview_debit(&mut book.clone(), &debit)
            .is_err()
    );
    let mut bad = debit.clone();
    bad.payout_atoms += 1;
    assert!(
        preview
            .economic_preview_debit(&mut book.clone(), &bad)
            .is_err()
    );
    bad = debit.clone();
    bad.pool = [92; 32];
    assert!(
        preview
            .economic_preview_debit(&mut book.clone(), &bad)
            .is_err()
    );
    bad = debit.clone();
    bad.kind = EconomicDebitKind::Redeem { domain: [93; 32] };
    assert!(
        preview
            .economic_preview_debit(&mut book.clone(), &bad)
            .is_err()
    );
    let mut early = immature;
    early.begin_commission_proposal(9).unwrap();
    let mut premature = debit.clone();
    premature.height = 9;
    assert!(
        early
            .economic_preview_debit(&mut early.monetary.clone().unwrap(), &premature)
            .is_err()
    );
    // Neither a proposed/host time nor an old component profile can open it.
    let mut invented = preview.clone();
    invented.seconds += UNBONDING_SECONDS;
    assert!(
        invented
            .economic_preview_debit(&mut book.clone(), &debit)
            .is_err()
    );
    let mut wrong_profile = preview;
    wrong_profile.config.local_profile = s07_profile();
    assert!(
        wrong_profile
            .economic_preview_debit(&mut book.clone(), &debit)
            .is_err()
    );
}

#[test]
fn b03_incomplete_refund_and_merge_preview_preserve_exact_bookkeeping() {
    let mut state = initial_profile(authority_continuity_profile());
    let old = state
        .initial_metadata(monetary_fixture().delegator)
        .unwrap();
    // The prior 19-atom reward was negligible against trillion-atom genesis
    // backing and produced an exact, zero-residual entry. Fund a deterministic
    // threefold price through the maintained reward reducer instead: two atoms
    // per current power, with this source's zero commission. No pool/result is
    // patched. The entry reducer itself must produce the nonzero residual.
    assert_eq!(state.commission_rate(old.pool), Ok(0));
    let reward = state
        .current
        .iter()
        .try_fold(0u64, |sum, power| sum.checked_add(power.power))
        .unwrap()
        .checked_mul(2)
        .unwrap();
    begin(&mut state, 1, 1);
    let pending = accept_later_entry(&mut state, &old);
    finish(&mut state, reward);
    for height in 2..=6 {
        begin(&mut state, height, height);
        finish(&mut state, 0);
    }
    begin(&mut state, 7, 7);
    finish(&mut state, 0);
    begin(&mut state, 8, 8);
    let quote = state
        .entry_result(pending.reservation)
        .unwrap()
        .quote
        .as_ref()
        .unwrap();
    assert!(quote.residual > Units::ZERO);
    assert_eq!(
        quote.cost.checked_add(quote.residual).unwrap(),
        pending.units.units().unwrap()
    );
    let outputs = state.realized_entry_metadata(&pending).unwrap();
    let realization = statement(
        &state,
        Action::RealizeEntry,
        71,
        vec![pending.clone()],
        outputs.clone(),
    );
    let before = state.clone();
    state
        .entries
        .get_mut(&pending.reservation)
        .unwrap()
        .realized_height = Some(8);
    apply_claim_data(&mut state, &before, &realization);
    finish(&mut state, 0);
    let residual = outputs
        .iter()
        .find(|m| m.class == Class::EntryResidual)
        .expect("fixed funded component has residual");
    let (carry, payout) = state.entry_refund_metadata(residual).unwrap();
    let debit = EconomicDebit {
        height: 9,
        operation_index: 0,
        statement: [94; 32],
        nullifier: scalar(72).bytes(),
        second_nullifier: None,
        pool: residual.pool,
        role: residual.role,
        kind: EconomicDebitKind::RefundEntry {
            source: pending.reservation,
        },
        input_units: residual.units.units().unwrap(),
        payout_atoms: payout,
        carry: carry.units.units().unwrap(),
    };
    let original = state.clone();
    let mut preview = state.clone();
    preview.begin_commission_proposal(9).unwrap();
    preview
        .entries
        .get_mut(&pending.reservation)
        .unwrap()
        .refunded_height = Some(9);
    let book = preview.monetary.clone().unwrap();
    let mut projected = book.clone();
    let stock = book.stock().unwrap();
    preview
        .economic_preview_debit(&mut projected, &debit)
        .unwrap();
    assert_eq!(
        projected
            .stock()
            .unwrap()
            .checked_add(Units::from_atoms(payout).unwrap())
            .unwrap(),
        stock
    );
    let mut finalized = state.clone();
    begin(&mut finalized, 9, 9);
    finalized
        .entries
        .get_mut(&pending.reservation)
        .unwrap()
        .refunded_height = Some(9);
    let mut strict = book.clone();
    finalized.economic_apply_debit(&mut strict, &debit).unwrap();
    assert!(strict == projected);
    let mut wrong = debit.clone();
    wrong.payout_atoms += 1;
    assert!(
        preview
            .economic_preview_debit(&mut book.clone(), &wrong)
            .is_err()
    );
    wrong = debit.clone();
    wrong.kind = EconomicDebitKind::RefundEntry { source: [95; 32] };
    assert!(
        preview
            .economic_preview_debit(&mut book.clone(), &wrong)
            .is_err()
    );
    assert!(preview.encode().is_err());
    assert!(state == original);
    // Carry-aggregation arithmetic DATA, not a claim of funding or owner proof.
    // Both wrappers use this same carry primitive and exact value equation.
    let mut carry_book = book.clone();
    carry_book
        .credit_carry(debit.pool, debit.role, Units::from_atoms(1).unwrap())
        .unwrap();
    let merge = EconomicDebit {
        kind: EconomicDebitKind::Merge,
        input_units: Units::from_atoms(1).unwrap(),
        payout_atoms: 1,
        carry: Units::ZERO,
        second_nullifier: Some(scalar(73).bytes()),
        ..debit
    };
    let stock = carry_book.stock().unwrap();
    let mut projected = carry_book.clone();
    preview
        .economic_preview_debit(&mut projected, &merge)
        .unwrap();
    assert_eq!(
        projected
            .stock()
            .unwrap()
            .checked_add(Units::from_atoms(1).unwrap())
            .unwrap(),
        stock
    );
    let mut strict = carry_book.clone();
    finalized.economic_apply_debit(&mut strict, &merge).unwrap();
    assert!(strict == projected);
    let mut wrong = merge;
    wrong.payout_atoms = 2;
    assert!(
        preview
            .economic_preview_debit(&mut carry_book, &wrong)
            .is_err()
    );
}
