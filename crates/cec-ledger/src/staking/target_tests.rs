//! Focused arithmetic and reducer seams; joined tests own actual owner proofs.
use super::*;
use scheduler::{Request, RequestMode};
fn u(n: u64) -> Units {
    Units::new(n).unwrap()
}
fn target_fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| build_fixture_count(0, false, 4))
}
fn stage_target(s: &mut State, original: Metadata, target: u64, id: Id) -> Metadata {
    let t = s.select_target(&original, target, id, 3).unwrap();
    let lock = t.owner_lock();
    s.requests.insert(
        id,
        Request {
            pending: t.pending().unwrap(),
            mode: RequestMode::Target(t),
            statement: [82; 32],
            requested_height: s.height,
            requested_seconds: s.seconds,
            effective_height: None,
            result: None,
            realized: false,
        },
    );
    s.spent.insert(id);
    s.commitments.push(scalar(200)); // DATA: distinct SHARE source append.
    s.commitments.push(scalar(201));
    lock
}
#[test]
fn s06_p6_target_checked_selector_minimum_rounding_and_bounds() {
    let p = |b, s| Pool::new(u(b), u(s)).unwrap();
    assert_eq!(
        select_target_units(p(3 * Q, 2 * Q), u(Q), 0).unwrap(),
        (u(0), u(Q))
    );
    for t in [1, 2, u64::MAX / Q] {
        let actual = select_target_units(p(Q, Q), u(Q), t);
        if t <= cec_nam::supply::TOTAL_CEC as u64 {
            assert_eq!(actual.unwrap(), (u(Q), u(0)));
        } else {
            assert!(actual.is_err());
        }
    }
    assert_eq!(
        select_target_units(p(0, 100), u(50), 1).unwrap(),
        (u(50), u(0))
    );
    // Positive asset excess, but no supported nonzero integer-share remainder.
    assert_eq!(
        select_target_units(p(10_000, 2), u(1), 1).unwrap(),
        (u(1), u(0))
    );
    assert!(select_target_units(p(Q, Q), u(Q), u64::MAX).is_err());
    assert!(select_target_units(p(0, 0), u(0), 0).is_err());
    assert!(select_target_units(p(Q, Q), u(Q + 1), 0).is_err());
    for backing in 1..=12_u64 {
        for supply in 1..=12_u64 {
            for owned in 1..=supply {
                for target in 1..=12_u64 {
                    let (k, x) =
                        select_target_units(p(backing * Q, supply), u(owned), target).unwrap();
                    assert_eq!(k.checked_add(x).unwrap(), u(owned));
                    if x != Units::ZERO {
                        let q = u128::from(target * Q);
                        assert!(
                            u128::from(backing * Q) * u128::from(k.get()) / u128::from(supply) >= q
                        );
                        assert!(
                            u128::from(backing * Q) * u128::from(k.get() - 1) / u128::from(supply)
                                < q
                        );
                    }
                }
            }
        }
    }
    let max = u(cec_nam::dpos::MAX);
    let (k, x) = select_target_units(Pool::new(max, max).unwrap(), max, 1).unwrap();
    assert_eq!(k, u(Q));
    assert_eq!(k.checked_add(x).unwrap(), max);
}

#[cfg(feature = "local-fault-tests")]
#[test]
fn a6_target_completion_crosses_provisioning_boundary_without_expiring_rights() {
    let f = retained_partial_exit_tests::genesis_fixture();
    let config = Config {
        local_profile: cec_core::pndr_dpos_b10_a1_binding::profile(),
        trust_seconds: TRUST_SECONDS,
        evidence_seconds: EVIDENCE_SECONDS,
        unbonding_seconds: UNBONDING_SECONDS,
        ..f.state.config
    };
    let directory =
        std::env::temp_dir().join(format!("cec-a6-target-horizon-{}", std::process::id()));
    assert!(!directory.exists());
    let context = State::retained_page_context(&f.state.genesis, config);
    let mut state =
        State::initialize_retained(&f.state.genesis, &f.trust, config, &directory, context)
            .unwrap();
    for height in 1..=17 {
        retained_partial_exit_tests::begin(&mut state, height, 0);
        retained_partial_exit_tests::finish(&mut state);
    }
    retained_partial_exit_tests::begin(&mut state, 18, 0);
    assert_eq!(state.retained_selected_end(), Some(20));
    let original = state.initial_metadata(f.delegator).unwrap();
    let selected = state.select_target(&original, 1, [211; 32], 0).unwrap();
    assert!(selected.retained_units > Shares::ZERO);
    assert!(selected.withdrawn_units > Shares::ZERO);
    // Full withdrawal and no-excess ownership return also retain a continuation.
    assert!(state.select_target(&original, 0, [212; 32], 0).is_ok());
    assert!(
        state
            .select_target(&original, 100_000_000, [213; 32], 0)
            .is_ok()
    );
    // Removing an economic terminal does not permit coordinate wraparound.
    for (kept, withdrawn) in [(u(1), u(1)), (u(0), u(1)), (u(1), u(0))] {
        assert!(
            state
                .check_target_horizon_at(u64::MAX, kept, withdrawn)
                .is_err()
        );
    }
    let mut historical = state.clone();
    historical.config.local_profile = commission_core_profile();
    assert!(
        historical
            .check_target_horizon_at(MAX_BLOCKS as u64 - 1, u(1), u(1))
            .is_err()
    );
    // This check never selects a successor or grants the next block authority.
    assert_eq!(state.retained_selected_end(), Some(20));
    drop(state);
    drop(historical);
    std::fs::remove_dir_all(directory).unwrap();
}
#[test]
fn s06_p6_target_offline_retained_branch_and_archived_selection() {
    let f = target_fixture();
    let mut s = f.state.clone();
    let original = s.initial_metadata(f.delegator).unwrap();
    let pool = original.pool;
    let before = s.diagnostics_for(pool).unwrap();
    let id = [91; 32];
    s.begin_finalized(1, 1, 0, [1; 32], [99; 32], &[]).unwrap();
    let lock = stage_target(
        &mut s,
        original.clone(),
        original.units.units().unwrap().atoms_and_carry().0 / 2,
        id,
    );
    let selection = s.target_selection(id).unwrap().clone();
    assert!(selection.retained_units > Units::ZERO && selection.withdrawn_units > Units::ZERO);
    s.finish_finalized(4_000_000, 0).unwrap();
    assert!(s.realized_target_metadata(&lock).is_err());
    let mut missing_source = s.clone();
    missing_source.commitments.remove(0);
    assert!(missing_source.encode().is_err());
    let pending = s.encode().unwrap();
    let reopened = State::decode(&s.genesis, &f.trust, s.config, &pending).unwrap();
    assert!(reopened.historical_target_selection(id).unwrap() == selection);
    for h in 2..=241 {
        block(&mut s, h, 4_000_000);
    }
    let mut proposal = s.clone();
    proposal.begin_commission_proposal(242).unwrap();
    let projected = proposal.pool_for(pool).unwrap();
    assert!(proposal.result(id).is_none());
    assert!(proposal.encode().is_err());
    s.begin_finalized(242, 242, 0, [242; 32], [99; 32], &[])
        .unwrap();
    assert_eq!(s.pool_for(pool).unwrap(), projected);
    s.finish_finalized(4_000_000, 0).unwrap();
    assert_eq!(
        s.diagnostics_for(pool).unwrap().delegator_units,
        before
            .delegator_units
            .checked_sub(selection.withdrawn_units)
            .unwrap()
    );
    assert_eq!(
        s.diagnostics_for(pool).unwrap().operator_units,
        before.operator_units
    );
    let result = s.result(id).unwrap().clone();
    let held = s.diagnostics_for(pool).unwrap().held_reserve;
    let effective = s.pool_for(pool).unwrap();
    block(&mut s, 243, 4_000_000);
    assert!(s.pool_for(pool).unwrap().backing > effective.backing);
    let outputs = s.realized_target_metadata(&lock).unwrap();
    assert_eq!(outputs.len(), 2);
    assert_eq!(outputs[0].class, Class::Active);
    assert_eq!(outputs[0].units, selection.retained_units);
    assert_eq!(outputs[0].effective_height, original.effective_height);
    assert!(outputs[1] == result.metadata);
    assert_eq!(
        outputs[0].exposures[0]
            .basis
            .checked_add(outputs[1].exposures[0].basis)
            .unwrap(),
        original.units
    );
    s.requests.get_mut(&id).unwrap().realized = true; // Reducer seam only.
    assert_eq!(s.diagnostics_for(pool).unwrap().held_reserve, held);
    assert!(s.realized_target_metadata(&lock).is_err());
    assert!(s.historical_realized_target_metadata(&lock, 243).unwrap() == outputs);
    let encoded = s.encode().unwrap();
    assert_eq!(
        State::decode(&s.genesis, &f.trust, s.config, &encoded)
            .unwrap()
            .encode()
            .unwrap(),
        encoded
    );
    if let RequestMode::Target(t) = &mut s.requests.get_mut(&id).unwrap().mode {
        t.quote_backing = t.quote_backing.checked_add(u(1)).unwrap();
    }
    assert!(s.encode().is_err());
}
#[test]
fn s06_p6_target_no_excess_return_horizon_and_role_gates() {
    let f = target_fixture();
    let mut s = f.state.clone();
    let original = s.initial_metadata(f.delegator).unwrap();
    s.begin_finalized(1, 1, 0, [1; 32], [99; 32], &[]).unwrap();
    let id = [92; 32];
    let before = s.pool_for(original.pool).unwrap();
    let lock = stage_target(
        &mut s,
        original.clone(),
        original.units.units().unwrap().atoms_and_carry().0,
        id,
    );
    s.finish_finalized(0, 0).unwrap();
    assert!(s.realized_target_metadata(&lock).is_err());
    block(&mut s, 2, 4_000_000);
    let out = s.realized_target_metadata(&lock).unwrap();
    let mut returned = original.clone();
    returned.target_lineage = id;
    assert!(out == vec![returned]);
    assert!(s.result(id).is_none());
    assert_eq!(
        s.diagnostics_for(original.pool).unwrap().held_reserve,
        Units::ZERO
    );
    for h in 3..=242 {
        block(&mut s, h, 0);
    }
    assert!(s.result(id).is_none());
    assert_eq!(s.pool_for(original.pool).unwrap().supply, before.supply);
    assert!(s.encode().is_ok());
    for profile in [
        cec_core::pndr_s28_capacity::DposI5Local::identity(),
        cec_core::pndr_s28_capacity::DposP5Local::identity(),
        cec_core::pndr_s28_capacity::DposP11Local::identity(),
    ] {
        let mut live = s.clone();
        live.config.local_profile = profile;
        assert!(
            live.requested_target_metadata(&original, 0, [93; 32])
                .is_err()
        );
    }
    let self_id = s
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.role == Role::SelfBond)
        .unwrap()
        .identity;
    let operator = s.initial_metadata(self_id).unwrap();
    assert!(
        s.requested_target_metadata(
            &operator,
            operator.units.units().unwrap().atoms_and_carry().0,
            [94; 32]
        )
        .is_ok()
    );
    let mut wrong = operator.clone();
    wrong.role = Role::Delegation;
    wrong.exposures[0].history = [8; 32];
    assert!(s.requested_target_metadata(&wrong, 0, [94; 32]).is_err());
    let mut terminal = s.clone();
    terminal.height = terminal.config.initial_height + MAX_BLOCKS as u64 - 1;
    assert!(
        terminal
            .requested_target_metadata(&original, 1, [95; 32])
            .is_err()
    );
    assert!(
        terminal
            .requested_target_metadata(&original, u64::MAX, [95; 32])
            .is_err()
    );
    assert!(
        terminal
            .requested_target_metadata(&original, cec_nam::supply::TOTAL_CEC as u64, [95; 32])
            .is_err()
    );
}
#[test]
fn s06_p6_target_optional_capacity_exact_fit_and_overflow() {
    let f = target_fixture();
    let mut s = f.state.clone();
    let input = s.initial_metadata(f.delegator).unwrap();
    let target = input.units.units().unwrap().atoms_and_carry().0 / 2;
    let id = scalar(91).bytes();
    let output = s
        .requested_target_metadata(&input, target, id)
        .unwrap()
        .remove(0);
    let delta = output.reserved_slots() - input.reserved_slots();
    let exact = MAX_CLAIMS - s.reserved_slots as usize - delta as usize - 1;
    let leaf = |n: u64| {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&n.to_le_bytes());
        FieldBytes::new(bytes).unwrap()
    };
    s.commitments = (0..exact).map(|i| leaf(10000 + i as u64)).collect();
    let mut statement = cec_nam::dpos::Statement {
        nam_context: s.genesis.context().identity(),
        native_root: s.genesis.root(),
        binding: s.binding(),
        profile: Artifacts::profile(),
        checkpoint: s.checkpoint(),
        action: Action::RequestTarget,
        entitlement: [0; 32],
        commission_selection: None,
        reserve_selection: None,
        target_atoms: Some(target),
        move_destination: None,
        genesis_owner: FieldBytes::new([0; 32]).unwrap(),
        root: s.root().unwrap(),
        nullifiers: vec![scalar(91)],
        inputs: vec![input],
        outputs: vec![(scalar(92), output)],
        payout_atoms: 0,
        payout_commitment: None,
    };
    assert!(s.check(&statement).is_ok());
    let locks = s.spent.clone();
    s.commitments.push(leaf(10000 + exact as u64));
    statement.checkpoint = s.checkpoint();
    statement.root = s.root().unwrap();
    assert_eq!(s.check(&statement), Err(Reject::Bounds));
    assert_eq!(s.spent, locks);
}

#[test]
fn s06_p6_target_accepted_commission_source_preserves_historical_prefix() {
    let f = build_fixture_count(100_000, true, 4);
    let mut s = f.state.clone();
    block(&mut s, 1, 4_000_000);
    let pool = s
        .pool_ids()
        .into_iter()
        .find(|id| s.commission_rate(*id).unwrap() > 0)
        .unwrap();
    let mut credit = s.commission_credit_through(pool, 1).unwrap();
    assert!(
        s.requested_target_metadata(&credit.metadata, 0, [91; 32])
            .is_err()
    );
    block(&mut s, 2, 0);
    credit.applied_height = 2;
    // Accepted-credit seam: the existing genuine P5 adoption test owns proof
    // authority; this checks the target reducer's immutable source boundary.
    s.consumed.insert(credit.identity);
    s.materialize_credit(credit.clone()).unwrap();
    let before = s.diagnostics_for(pool).unwrap();
    let selected = s.select_target(&credit.metadata, 0, [91; 32], 0).unwrap();
    assert_eq!(selected.withdrawn_units, credit.metadata.units);
    assert_eq!(
        selected.pending().unwrap().exposures[0].history,
        credit.identity
    );
    for variant in 0..5 {
        let mut bad = credit.metadata.clone();
        match variant {
            0 => bad.role = Role::Delegation,
            1 => bad.exposures[0].history = [9; 32],
            2 => bad.effective_height += 1,
            3 => bad.exposures[0].basis = bad.exposures[0].basis.checked_add(u(1)).unwrap(),
            _ => bad.class = Class::BondedReserve,
        }
        assert!(s.requested_target_metadata(&bad, 0, [91; 32]).is_err());
    }
    let after = s.diagnostics_for(pool).unwrap();
    assert_eq!(before.commission_units, after.commission_units);
    assert_eq!(
        before.commission_materialized_units,
        after.commission_materialized_units
    );
    assert_eq!(before.operator_units, after.operator_units);
}

// This checks a private-prefix selector with an intermediate above u128, not
// an authenticated entitlement or permission to bypass per-origin exact splits.
#[test]
fn qn01_private_target_prefix_ceil_without_wide_product() {
    let wide = cec_nam::dpos::MAX_CLAIM_SHARES;
    let units = Shares::new(wide);
    let (retained, withdrawn) =
        target::select_private_target(Units::from_atoms(3).unwrap(), units, units, 1).unwrap();
    assert_eq!(retained.get(), wide.div_ceil(3));
    assert_eq!(retained.checked_add(withdrawn).unwrap(), units);
    assert_eq!(
        target::select_private_target(Units::ZERO, units, units, 1).unwrap(),
        (units, Shares::ZERO)
    );
    assert_eq!(
        target::select_private_target(Units::from_atoms(3).unwrap(), units, units, 0).unwrap(),
        (Shares::ZERO, units)
    );
}
