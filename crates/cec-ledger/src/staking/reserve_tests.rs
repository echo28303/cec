use super::*;

fn reserve_fixture() -> (State, Trust) {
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
fn apply_component(s: &mut State, witness: &Witness) {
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
    let available = MAX_CLAIMS - s.reserved_slots as usize - 3;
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
    assert!(codec::capacity_bytes(32, 32).unwrap() <= MAX_STATE_BYTES);
    println!(
        "S05-P8 capacity component PASS: positive result prepays append+future slot and separate bounded history, optional overflow refused, final-block positive refused, generation overflow refused; constructed counters explicitly synthetic"
    );
}
