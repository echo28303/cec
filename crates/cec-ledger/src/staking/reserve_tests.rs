use super::*;

#[test]
fn a2_checked_capture_preview_preserves_assets_without_a_finalized_result() {
    // A genuine owner proof enters the same checked operation path used by the
    // ordered proposal and finalized evaluator. Headers remain COMPONENT DATA.
    let fixture = build_fixture_count(100_000, true, 4);
    let config = Config {
        local_profile: cec_core::pndr_dpos_b10_a1_binding::profile(),
        trust_seconds: TRUST_SECONDS,
        evidence_seconds: EVIDENCE_SECONDS,
        unbonding_seconds: UNBONDING_SECONDS,
        ..fixture.state.config
    };
    let directory = std::env::temp_dir().join(format!(
        "cec-a2-checked-capture-preview-{}",
        std::process::id()
    ));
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
    block(&mut state, 1, 4_000_000);
    block(&mut state, 2, 4_000_000);
    let pool = state
        .pool_ids()
        .into_iter()
        .find(|pool| state.commission_rate(*pool).unwrap() == 100_000)
        .unwrap();
    let before = state.diagnostics_for(pool).unwrap();
    assert!(before.commission_reserve > Units::ZERO);
    let witness = capture_witness(&state, pool);
    let artifacts = Artifacts::derive().unwrap();
    let checked = artifacts
        .verify(&artifacts.prove(&witness).unwrap())
        .unwrap();
    let source = witness.statement.entitlement;

    let mut preview = state.clone();
    preview.begin_commission_proposal(3).unwrap();
    preview.apply_checked_at_operation(&checked, 0).unwrap();
    assert!(preview.history_record(3).unwrap().is_none());
    assert!(preview.reserve_results(pool).unwrap().is_empty());
    assert!(preview.reserve_result(pool, source).is_err());
    assert_eq!(
        preview.transient_reserve_captures[&source],
        (pool, 0, before.commission_reserve)
    );
    let projected = preview.diagnostics_for(pool).unwrap();
    assert_eq!(projected.backing, before.backing);
    assert_eq!(projected.operator_units, before.operator_units);
    assert_eq!(projected.commission_reserve, Units::ZERO);
    assert_eq!(
        projected.held_reserve,
        before
            .held_reserve
            .checked_add(before.commission_reserve)
            .unwrap()
    );
    let branch = &preview.monetary.as_ref().unwrap().branches[&source];
    assert_eq!(branch.kind, monetary::BranchKind::Reserve);
    assert_eq!(branch.assets, before.commission_reserve);
    assert_eq!(branch.economic_shares, Units::ZERO);
    preview.validate().unwrap();
    assert!(preview.encode().is_err());
    let unchanged = preview.clone();
    assert!(preview.apply_checked_at_operation(&checked, 1).is_err());
    assert!(preview == unchanged);

    // Finalization starts from the original committed state, never the preview.
    state
        .begin_finalized(3, 36, 123, [83; 32], [99; 32], &[])
        .unwrap();
    state.apply_checked_at_operation(&checked, 0).unwrap();
    let result = state.reserve_result(pool, source).unwrap().clone();
    assert_eq!(result.amount, before.commission_reserve);
    assert_eq!(result.applied_height, 3);
    assert_eq!((result.applied_seconds, result.applied_nanos), (36, 123));
    assert_eq!(result.block, [83; 32]);
    assert_eq!(result.origin, state.reserve_origin(pool, 0, 2).unwrap());
    assert!(state.transient_reserve_captures.is_empty());
    assert!(
        !state
            .monetary
            .as_ref()
            .unwrap()
            .branches
            .contains_key(&source)
    );
    assert_eq!(
        state.monetary.as_ref().unwrap().branches[&result.identity].assets,
        result.amount
    );
    state.finish_finalized(4_000_000, 0).unwrap();
    assert_eq!(
        state.diagnostics_for(pool).unwrap().held_reserve,
        result.amount
    );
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
    assert_eq!(reopened.reserve_result(pool, source).unwrap(), &result);
    assert!(reopened.reserve_realization_metadata(source).is_err());
    drop(reopened);
    drop(unchanged);
    drop(preview);
    drop(state);
    std::fs::remove_dir_all(directory).unwrap();
}

pub(super) fn reserve_fixture() -> (State, Trust) {
    let f = build_fixture_count(100_000, true, 4);
    let mut config = f.state.config;
    config.local_profile = reserve_core_profile();
    (
        State::initialize(&f.state.genesis, &f.trust, config).unwrap(),
        f.trust,
    )
}
fn capture_witness(s: &State, pool: Id) -> Witness {
    Witness::reserve_capture(
        s.binding(),
        s.checkpoint(),
        s.reserve_selection(pool).unwrap(),
        scalar(77).field(),
        s.genesis.context().identity(),
        s.genesis.root(),
    )
    .unwrap()
}
// Accountant-only seam: genuine cryptography is exercised by the common-store
// integration. This helper grants no production setter or opaque checked effect.
pub(super) fn apply_component(s: &mut State, witness: &Witness) {
    s.check(&witness.statement).unwrap();
    let (freed, added) = s.reserve_freed_added(&witness.statement).unwrap();
    s.reserved_slots = s.reserved_slots - freed + added;
    s.commitments
        .extend(witness.statement.outputs.iter().map(|(cm, _)| *cm));
    s.apply_reserve_statement(&witness.statement).unwrap();
    s.validate().unwrap();
}
#[test]
fn s05_p8_capture_preserves_held_assets_origin_and_empty_source() {
    let (mut s, trust) = reserve_fixture();
    let pool = s
        .pool_ids()
        .into_iter()
        .find(|id| s.commission_rate(*id).unwrap() == 100_000)
        .unwrap();
    let zero = s
        .pool_ids()
        .into_iter()
        .find(|id| s.commission_rate(*id).unwrap() == 0)
        .unwrap();
    let prepared = capture_witness(&s, pool);
    let empty_prepared = capture_witness(&s, zero);
    // Authenticated maintained genesis; public finalized inputs are synthetic.
    block(&mut s, 1, 4_000_000);
    block(&mut s, 2, 4_000_000);
    let before = s.diagnostics_for(pool).unwrap();
    assert!(before.commission_reserve > Units::ZERO);
    assert!(s.check(&prepared.statement).is_ok());
    s.begin_finalized(3, 3, 0, [3; 32], [99; 32], &[]).unwrap();
    apply_component(&mut s, &prepared);
    let result = s
        .reserve_result(pool, prepared.statement.entitlement)
        .unwrap()
        .clone();
    assert_eq!(result.amount, before.commission_reserve);
    let after = s.diagnostics_for(pool).unwrap();
    assert_eq!(after.backing, before.backing);
    assert_eq!(after.operator_units, before.operator_units);
    assert_eq!(after.commission_units, before.commission_units);
    assert_eq!(
        after.held_reserve,
        before.held_reserve.checked_add(result.amount).unwrap()
    );
    assert_eq!(after.commission_pending_reserve, result.amount);
    assert_eq!(after.commission_materialized_reserve, Units::ZERO);
    assert_eq!(after.commission_reserve, Units::ZERO);
    assert!(s.check(&prepared.statement).is_err());
    // Build EMPTY against the changed claim anchor, retaining its original source.
    let empty = capture_witness(&s, zero);
    assert_eq!(
        empty.statement.entitlement,
        empty_prepared.statement.entitlement
    );
    apply_component(&mut s, &empty);
    assert_eq!(
        s.reserve_result(zero, empty.statement.entitlement)
            .unwrap()
            .amount,
        Units::ZERO
    );
    s.finish_finalized(0, 0).unwrap();
    let bytes = s.encode().unwrap();
    assert_eq!(
        State::decode(&s.genesis, &trust, s.config, &bytes)
            .unwrap()
            .encode()
            .unwrap(),
        bytes
    );
    block(&mut s, 4, 4_000_000);
    assert_eq!(
        s.reserve_result_by_identity(result.identity)
            .unwrap()
            .amount,
        result.amount
    );
    assert!(s.check(&capture_witness(&s, pool).statement).is_err());
    assert!(s.check(&empty.statement).is_err());
    assert!(
        s.reserve_realization_metadata(
            s.reserve_result(zero, empty.statement.entitlement)
                .unwrap()
                .identity
        )
        .is_err()
    );
    let realized = Witness::reserve_realization(
        s.binding(),
        s.checkpoint(),
        result.identity,
        scalar(77).field(),
        result.metadata().unwrap(),
        s.genesis.context().identity(),
        s.genesis.root(),
    )
    .unwrap();
    let held = s.diagnostics_for(pool).unwrap().held_reserve;
    s.begin_finalized(5, 5, 0, [5; 32], [99; 32], &[]).unwrap();
    apply_component(&mut s, &realized);
    assert_eq!(s.diagnostics_for(pool).unwrap().held_reserve, held);
    assert_eq!(
        s.diagnostics_for(pool)
            .unwrap()
            .commission_materialized_reserve,
        result.amount
    );
    assert_eq!(
        s.diagnostics_for(pool).unwrap().commission_pending_reserve,
        Units::ZERO
    );
    assert!(s.reserve_realization_metadata(result.identity).is_err());
    s.finish_finalized(0, 0).unwrap();
    let second = capture_witness(&s, pool);
    assert_ne!(second.statement.entitlement, prepared.statement.entitlement);
    s.begin_finalized(6, 6, 0, [6; 32], [99; 32], &[]).unwrap();
    apply_component(&mut s, &second);
    s.finish_finalized(0, 0).unwrap();
    let bytes = s.encode().unwrap();
    assert_eq!(
        State::decode(&s.genesis, &trust, s.config, &bytes)
            .unwrap()
            .encode()
            .unwrap(),
        bytes
    );
    let mut bad = s.clone();
    bad.account_mut(pool)
        .unwrap()
        .commission
        .reserve_results
        .get_mut(&second.statement.entitlement)
        .unwrap()
        .amount = Units::ZERO;
    assert!(bad.encode().is_err());
    println!(
        "S05-P8 accountant PASS: two authenticated genesis-owner setup proofs reused; synthetic finalized block inputs; no claim proof construction; immutable positive result, EMPTY, delayed realization, second generation, held conservation and durable replay"
    );
}
#[test]
fn s05_p8_optional_capture_keeps_terminal_history_capacity_and_final_boundary() {
    let (mut s, _) = reserve_fixture();
    let pool = s
        .pool_ids()
        .into_iter()
        .find(|id| s.commission_rate(*id).unwrap() == 100_000)
        .unwrap();
    block(&mut s, 1, 4_000_000);
    let leaf = |n: u64| {
        let mut b = [0; 32];
        b[..8].copy_from_slice(&n.to_le_bytes());
        FieldBytes::new(b).unwrap()
    };
    let available = MAX_CLAIMS - s.reserved_slots as usize - 7;
    s.commitments = (0..available).map(|i| leaf(20_000 + i as u64)).collect();
    assert!(s.check(&capture_witness(&s, pool).statement).is_ok());
    s.commitments.push(leaf(20_000 + available as u64));
    assert_eq!(
        s.check(&capture_witness(&s, pool).statement),
        Err(Reject::Bounds)
    );
    s.commitments.clear();
    // Constructed finite-boundary counter, not thousands of replayed blocks.
    s.height = s.config.initial_height + MAX_BLOCKS as u64 - 2;
    assert_eq!(
        s.check(&capture_witness(&s, pool).statement),
        Err(Reject::Bounds)
    );
    s.height = 1;
    let zero = s
        .pool_ids()
        .into_iter()
        .find(|id| s.commission_rate(*id).unwrap() == 0)
        .unwrap();
    s.account_mut(zero).unwrap().commission.reserve_predecessor = u64::MAX;
    assert!(
        Witness::reserve_capture(
            s.binding(),
            s.checkpoint(),
            s.reserve_selection(zero).unwrap(),
            scalar(77).field(),
            s.genesis.context().identity(),
            s.genesis.root(),
        )
        .is_err()
    );
    assert!(codec::capacity_bytes(32, 32, 32, EPOCH).unwrap() <= MAX_STATE_BYTES);
    println!(
        "S05-P8 capacity component PASS: positive result prepays entire Reserve completion chain and separate bounded history, optional overflow refused, final-block positive refused, generation overflow refused; constructed counters explicitly synthetic"
    );
}

#[test]
fn s06_p7_captured_asset_request_time_clearance_and_last_share_isolation() {
    // Accountant seam only: real initialized balances and production funded
    // accrual/capture/realization; synthetic block headers and private leaves.
    // The joined common-store trace supplies genuine owner continuation proofs.
    let (initial, trust) = reserve_fixture();
    let mut config = initial.config;
    config.trust_seconds = TRUST_SECONDS;
    config.evidence_seconds = EVIDENCE_SECONDS;
    config.unbonding_seconds = UNBONDING_SECONDS;
    let mut s = State::initialize(&initial.genesis, &trust, config).unwrap();
    let pool = s
        .pool_ids()
        .into_iter()
        .find(|id| s.commission_rate(*id).unwrap() == 100_000)
        .unwrap();
    block(&mut s, 1, 4_000_000);
    let capture = capture_witness(&s, pool);
    s.begin_finalized(2, 2, 0, [2; 32], [99; 32], &[]).unwrap();
    apply_component(&mut s, &capture);
    s.finish_finalized(0, 0).unwrap();
    let frozen = s
        .reserve_result(pool, capture.statement.entitlement)
        .unwrap()
        .clone();
    let original = frozen.metadata().unwrap();
    assert!(s.requested_reserve_metadata(&original, [61; 32]).is_err());
    let realize = Witness::reserve_realization(
        s.binding(),
        s.checkpoint(),
        frozen.identity,
        scalar(77).field(),
        original.clone(),
        s.genesis.context().identity(),
        s.genesis.root(),
    )
    .unwrap();
    s.begin_finalized(3, 3, 0, [3; 32], [99; 32], &[]).unwrap();
    apply_component(&mut s, &realize);
    s.finish_finalized(0, 0).unwrap();
    block(&mut s, 4, 4_000_000);
    let id = [61; 32];
    let lock = s.requested_reserve_metadata(&original, id).unwrap();
    assert_eq!(lock.class, Class::ReserveReserved);
    assert_eq!(original.reserved_slots(), 1 + lock.reserved_slots());
    assert!(s.requested_metadata(&original, original.units, id).is_err());
    assert!(s.requested_target_metadata(&original, 0, id).is_err());
    for n in 0..6 {
        let mut bad = original.clone();
        match n {
            0 => bad.units = bad.units.checked_sub(Units::new(1).unwrap()).unwrap(),
            1 => bad.role = Role::Delegation,
            2 => bad.exposures[0].history = s.account(pool).unwrap().cohort,
            3 => bad.exposures[0].basis = Units::new(1).unwrap().into(),
            4 => bad.effective_height += 1,
            _ => bad.target_lineage = [7; 32],
        }
        assert!(s.requested_reserve_metadata(&bad, id).is_err());
    }
    let mut reward_only = s.clone();
    let request_seconds = 700_000;
    s.begin_finalized(5, request_seconds, 1, [5; 32], [99; 32], &[])
        .unwrap();
    reward_only
        .begin_finalized(5, request_seconds, 1, [5; 32], [99; 32], &[])
        .unwrap();
    let mut before = s.diagnostics_for(pool).unwrap();
    s.requests.insert(
        id,
        scheduler::Request {
            mode: scheduler::RequestMode::Reserve {
                result: frozen.identity,
            },
            statement: [62; 32],
            pending: lock.clone(),
            requested_height: 5,
            requested_seconds: request_seconds,
            effective_height: None,
            result: None,
            realized: false,
        },
    );
    s.spent.insert(id);
    s.commitments.push(scalar(220)); // DATA: exact request output leaf.
    s.reserved_slots -= 1;
    s.settle_request(id).unwrap();
    let result = s.result(id).unwrap().clone();
    assert_eq!(
        result.dimension,
        ExitDimension::Reserve {
            result: frozen.identity
        }
    );
    assert_eq!(
        (result.quote_backing, result.quote_supply),
        (Units::ZERO, Shares::ZERO)
    );
    assert_eq!(result.metadata.units, frozen.amount);
    assert_eq!(result.effective_height, 5);
    assert_eq!(
        (result.effective_seconds, result.effective_nanos),
        (request_seconds, 1)
    );
    assert_eq!(
        result.metadata.maturity_seconds,
        u128::from(request_seconds + UNBONDING_SECONDS + 1)
    );
    assert_eq!(result.block, [5; 32]);
    before.claim_count += 1;
    before.reserved_slots -= 1;
    assert_eq!(s.diagnostics_for(pool).unwrap(), before);
    s.finish_finalized(4_000_000, 0).unwrap();
    reward_only.finish_finalized(4_000_000, 0).unwrap();
    let after = s.diagnostics_for(pool).unwrap();
    let expected = reward_only.diagnostics_for(pool).unwrap();
    assert_eq!(after.backing, expected.backing);
    assert_eq!(
        s.pool_for(pool).unwrap().supply,
        reward_only.pool_for(pool).unwrap().supply
    );
    assert_eq!(after.operator_units, expected.operator_units);
    assert_eq!(after.delegator_units, expected.delegator_units);
    assert_eq!(after.held_reserve, expected.held_reserve);
    assert_eq!(s.current(), reward_only.current());
    assert!(s.current().iter().any(|p| p.pool == pool));
    assert!(s.historical_reserve_request(id).unwrap() == ([62; 32], 5, original));
    let encoded = s.encode().unwrap();
    let reopened = State::decode(&s.genesis, &trust, s.config, &encoded).unwrap();
    assert_eq!(
        reopened.result(id).unwrap().identity().unwrap(),
        result.identity().unwrap()
    );
    assert!(s.realized_metadata(&lock).unwrap() == result.metadata);
    s.requests.get_mut(&id).unwrap().realized = true;
    assert!(s.closure_metadata(&result.metadata).is_err());
    s.begin_finalized(
        6,
        request_seconds + UNBONDING_SECONDS,
        999_999_999,
        [6; 32],
        [99; 32],
        &[],
    )
    .unwrap();
    s.finish_finalized(0, 0).unwrap();
    assert!(s.closure_metadata(&result.metadata).is_err());
    s.begin_finalized(
        7,
        request_seconds + UNBONDING_SECONDS + 1,
        0,
        [7; 32],
        [99; 32],
        &[],
    )
    .unwrap();
    s.finish_finalized(0, 0).unwrap();
    let resolved = s.closure_metadata(&result.metadata).unwrap();
    let (carry, atoms) = s.redeemed_metadata(&resolved).unwrap();
    assert_eq!(
        Units::from_atoms(atoms)
            .unwrap()
            .checked_add(carry.units)
            .unwrap(),
        frozen.amount
    );
    assert_eq!(
        s.result(id).unwrap().identity().unwrap(),
        result.identity().unwrap()
    );
    let p = s.account(pool).unwrap();
    let (_, last_share_assets) = p.pool.exit(p.pool.supply).unwrap();
    assert_eq!(last_share_assets, p.pool.backing);
    assert!(p.held >= frozen.amount);
    assert_eq!(p.commission.claimed_reserve, frozen.amount);
    // Current evidence blocks new clearance, while accepted historical closure
    // is retained and never reinterpreted as erasing that history.
    let observation = ObservedEvidence {
        identity: [63; 32],
        validator: None,
        offense_height: 1,
        offense_seconds: 1,
        offense_nanos: 0,
        finalized_height: 8,
        finalized_seconds: request_seconds + UNBONDING_SECONDS + 2,
        finalized_nanos: 0,
        kind: 0,
    };
    s.begin_finalized(
        8,
        observation.finalized_seconds,
        0,
        [8; 32],
        [99; 32],
        &[observation],
    )
    .unwrap();
    s.finish_finalized(0, 0).unwrap();
    assert!(s.redeemed_metadata(&resolved).is_err());
    assert!(s.historical_closure_metadata(&result.metadata, 7).unwrap() == resolved);
    assert!(s.historical_redeemed_metadata(&resolved, 7).unwrap() == (carry, atoms));
    assert!(codec::capacity_bytes(32, 32, 32, EPOCH).unwrap() <= MAX_STATE_BYTES);
}

#[test]
fn a2_retained_reserve_origin_keeps_prior_generation_and_refuses_changed_sources() {
    // Genuine authenticated existing genesis; block/claim application is COMPONENT
    // DATA through the exact State/economic reducers, not native or owner proofs.
    let fixture = build_fixture_count(100_000, true, 4);
    let config = Config {
        local_profile: cec_core::pndr_dpos_b10_a1_binding::profile(),
        trust_seconds: TRUST_SECONDS,
        evidence_seconds: EVIDENCE_SECONDS,
        unbonding_seconds: UNBONDING_SECONDS,
        ..fixture.state.config
    };
    let directory =
        std::env::temp_dir().join(format!("cec-a2-reserve-generations-{}", std::process::id()));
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
    let pool = state
        .pool_ids()
        .into_iter()
        .find(|p| state.commission_rate(*p).unwrap() == 100_000)
        .unwrap();
    let mut first = None;
    let mut second = None;
    for height in 1..=24 {
        let selection = if height == 19 {
            Some(crate::retained_lifetime::Transition {
                context: crate::Context {
                    network: context.network,
                    config: context.config,
                    profile: state.genesis.context().proof,
                },
                genesis: state.genesis.context().genesis,
                engine_genesis: [71; 32],
                generation: 1,
                predecessor: [0; 32],
                predecessor_end: 20,
                cut_height: 18,
                cut_state: [72; 32],
                cut_block: state.history_record(18).unwrap().unwrap().block,
                history_root: state.retained_history_root().unwrap(),
                native_input: [73; 32],
            })
        } else {
            None
        };
        state
            .begin_finalized(height, height * 12, 0, [height as u8; 32], [99; 32], &[])
            .unwrap();
        if let Some(transition) = selection {
            state
                .select_retained_segment(crate::retained_lifetime::SelectedSegment {
                    transition,
                    selecting_block: [height as u8; 32],
                })
                .unwrap();
        }
        if height == 3 || height == 23 {
            let witness = capture_witness(&state, pool);
            let before = state.clone();
            let amount = state.diagnostics_for(pool).unwrap().commission_reserve;
            assert!(amount > Units::ZERO);
            state.check(&witness.statement).unwrap();
            let (freed, added) = state.reserve_freed_added(&witness.statement).unwrap();
            state.reserved_slots = state.reserved_slots - freed + added;
            state.apply_reserve_statement(&witness.statement).unwrap();
            let result = state
                .reserve_result(pool, witness.statement.entitlement)
                .unwrap()
                .clone();
            state
                .update_economic(|current, book| current.economic_capture(book, &result))
                .unwrap();
            assert_eq!(result.amount, amount);
            assert!(state.check(&witness.statement).is_err());
            if height == 3 {
                first = Some(result);
            } else {
                assert_eq!(result.predecessor, 1);
                assert_eq!(result.origin, before.reserve_origin(pool, 1, 22).unwrap());
                assert_ne!(result.origin, before.reserve_origin(pool, 0, 22).unwrap());
                let unchanged = before.clone();
                assert_eq!(before.check(&witness.statement), Ok(()));
                let mut stale = witness.statement.clone();
                stale.reserve_selection.as_mut().unwrap().predecessor = 0;
                stale.entitlement = stale.reserve_selection.unwrap().source(before.binding());
                assert_eq!(before.check(&stale), Err(Reject::Conflict));
                let mut wrong_source = witness.statement.clone();
                wrong_source.entitlement[0] ^= 1;
                assert_eq!(before.check(&wrong_source), Err(Reject::Encoding));
                let mut wrong_owner = witness.statement.clone();
                wrong_owner.genesis_owner = scalar(99);
                assert_eq!(before.check(&wrong_owner), Err(Reject::Authorization));
                assert!(before == unchanged);
                let premature = Witness::reserve_realization(
                    state.binding(),
                    state.checkpoint(),
                    result.identity,
                    scalar(77).field(),
                    result.metadata().unwrap(),
                    state.genesis.context().identity(),
                    state.genesis.root(),
                )
                .unwrap();
                let unchanged = state.clone();
                assert_eq!(
                    state.check(&premature.statement),
                    Err(Reject::Authorization)
                );
                assert!(state == unchanged);
                second = Some(result);
            }
        }
        if height == 5 {
            let source = first.as_ref().unwrap();
            let witness = Witness::reserve_realization(
                state.binding(),
                state.checkpoint(),
                source.identity,
                scalar(77).field(),
                source.metadata().unwrap(),
                state.genesis.context().identity(),
                state.genesis.root(),
            )
            .unwrap();
            apply_component(&mut state, &witness);
            assert!(state.reserve_realization_metadata(source.identity).is_err());
        }
        state.finish_finalized(4_000_000, 0).unwrap();
    }
    let first = first.unwrap();
    let second = second.unwrap();
    state.audit_reserve_history(pool).unwrap();
    assert_eq!(state.reserve_selection(pool).unwrap().predecessor, 2);
    let raw = state.encode().unwrap();
    let reopen = |path: &std::path::Path, ctx| {
        State::decode_retained(&state.genesis, &fixture.trust, config, &raw, path, ctx)
    };
    let reopened = reopen(&directory, context).unwrap();
    assert!(reopened == state);
    let mut missing_prior = state.clone();
    missing_prior
        .account_mut(pool)
        .unwrap()
        .commission
        .reserve_results
        .remove(&first.source);
    assert!(missing_prior.audit_reserve_history(pool).is_err());
    assert_ne!(
        missing_prior.reserve_origin(pool, 1, 22).unwrap(),
        second.origin
    );
    let mut tampered = state.clone();
    tampered
        .account_mut(pool)
        .unwrap()
        .commission
        .reserve_results
        .get_mut(&second.source)
        .unwrap()
        .origin[0] ^= 1;
    assert!(tampered.audit_reserve_history(pool).is_err());
    let mut crossed = context;
    crossed.genesis[0] ^= 1;
    assert!(reopen(&directory, crossed).is_err());
    // A fresh decoder must own the original retained public objects. Empty
    // replacement storage cannot authenticate the saved generation/root.
    let absent = directory.with_extension("missing");
    assert!(reopen(&absent, context).is_err());
    drop(reopened);
    drop(state);
    std::fs::remove_dir_all(directory).unwrap();
    if absent.exists() {
        std::fs::remove_dir_all(absent).unwrap();
    }
}
