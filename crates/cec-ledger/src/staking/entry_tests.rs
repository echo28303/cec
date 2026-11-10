//! COMPONENT DATA: real authenticated genesis; supplied block and claim effects
//! exercise the accountant/scheduler codec, not native finality or proof validity.
use super::*;
use crate::staking::entry;
use cec_nam::dpos::Statement;

fn fixture_entry(inactive: bool) -> (State, Trust) {
    let f = if inactive {
        build_fixture_count_mode(100_000, true, 5, true)
    } else {
        build_fixture_count(100_000, true, 4)
    };
    let mut config = f.state.config;
    config.local_profile = funded_entry_core_profile();
    (
        State::initialize(&f.state.genesis, &f.trust, config).unwrap(),
        f.trust,
    )
}
fn statement(s: &State, action: Action, input: Vec<Metadata>, output: Vec<Metadata>) -> Statement {
    Statement {
        nam_context: s.genesis.context().identity(),
        native_root: s.genesis.root(),
        binding: s.binding,
        profile: Artifacts::profile(),
        checkpoint: s.checkpoint(),
        action,
        entitlement: [0; 32],
        commission_selection: None,
        reserve_selection: None,
        target_atoms: None,
        move_destination: None,
        genesis_owner: scalar(0),
        root: s.root().unwrap(),
        nullifiers: input
            .iter()
            .enumerate()
            .map(|(i, _)| scalar(80 + i as u8))
            .collect(),
        inputs: input,
        outputs: output.into_iter().map(|m| (scalar(120), m)).collect(),
        payout_atoms: 0,
        payout_commitment: None,
    }
}
pub(super) fn accept(s: &mut State, pool: Id, principal: u64, tag: u8) -> Metadata {
    let source = [tag; 32];
    let pending = s
        .pending_entry_metadata(
            pool,
            Role::Delegation,
            Units::from_atoms(principal).unwrap(),
            source,
        )
        .unwrap();
    let mut st = statement(s, Action::Deposit, vec![], vec![pending.clone()]);
    st.entitlement = source;
    let before = s.clone();
    s.accept_entry(source, [tag + 1; 32], pending.clone())
        .unwrap();
    s.commitments.push(scalar(tag));
    s.reserved_slots += pending.reserved_slots();
    s.apply_completion_transition(&before, &st, false).unwrap();
    s.validate().unwrap();
    pending
}
fn realize(s: &mut State, pending: &Metadata) -> Vec<Metadata> {
    let out = s.realized_entry_metadata(pending).unwrap();
    let st = statement(s, Action::RealizeEntry, vec![pending.clone()], out.clone());
    let before = s.clone();
    s.entries
        .get_mut(&pending.reservation)
        .unwrap()
        .realized_height = Some(s.height);
    s.reserved_slots = s.reserved_slots - pending.reserved_slots()
        + out.iter().map(Metadata::reserved_slots).sum::<u32>();
    let start = s.commitments.len();
    s.commitments.extend(
        out.iter()
            .enumerate()
            .map(|(i, _)| scalar(150 + start as u8 + i as u8)),
    );
    s.apply_completion_transition(&before, &st, false).unwrap();
    s.validate().unwrap();
    out
}
fn refund(s: &mut State, residual: &Metadata) {
    let (carry, atoms) = s.entry_refund_metadata(residual).unwrap();
    let st = statement(
        s,
        Action::RefundEntry,
        vec![residual.clone()],
        vec![carry.clone()],
    );
    let before = s.clone();
    let source = s
        .entry_by_identity(residual.exposures[0].history)
        .unwrap()
        .pending
        .reservation;
    s.entries.get_mut(&source).unwrap().refunded_height = Some(s.height);
    let height = s.height;
    let p = s.account_mut(residual.pool).unwrap();
    p.unbonded = p.unbonded.checked_sub(residual.units).unwrap();
    p.held = p.held.checked_add(carry.units).unwrap();
    let amount = u128::from(atoms) * u128::from(Q);
    p.paid_native += amount;
    if amount > 0 {
        *p.paid_by_height.entry(height).or_default() += amount;
    }
    s.reserved_slots = s.reserved_slots - residual.reserved_slots() + carry.reserved_slots();
    s.commitments.push(scalar(150 + s.commitments.len() as u8));
    s.apply_completion_transition(&before, &st, false).unwrap();
    s.validate().unwrap();
}
fn reopen(s: &State, trust: &Trust) {
    let encoded = s.encode().unwrap();
    let restored = State::decode(&s.genesis, trust, s.config, &encoded).unwrap();
    assert_eq!(restored.encode().unwrap(), encoded);
}
#[test]
fn s06_p10_pending_e_quote_offline_rewards_and_entry_history_replay() {
    let (mut s, trust) = fixture_entry(false);
    let pool = s
        .pool_ids()
        .into_iter()
        .find(|id| s.commission_rate(*id).unwrap() == 0)
        .unwrap();
    for h in 1..239 {
        block(&mut s, h, 0);
    }
    s.begin_finalized(239, 239, 0, [31; 32], [99; 32], &[])
        .unwrap();
    let original = s.pool_for(pool).unwrap();
    let pending = accept(&mut s, pool, 100_000_000_000, 61);
    assert_eq!(s.pool_for(pool).unwrap(), original);
    assert_eq!(
        s.diagnostics_for(pool).unwrap().pending_principal,
        pending.units
    );
    s.finish_finalized(0, 0).unwrap();
    reopen(&s, &trust);
    block(&mut s, 240, 4);
    assert_eq!(
        s.entry_record(pending.reservation)
            .unwrap()
            .effective_height,
        Some(242)
    );
    let h_quote = entry::quote(s.pool_for(pool).unwrap(), pending.units.units().unwrap())
        .unwrap()
        .1;
    reopen(&s, &trust);
    block(&mut s, 241, 4);
    let pre_e = s.pool_for(pool).unwrap();
    assert_ne!(pre_e.backing, h_quote.backing);
    assert!(s.entry_result(pending.reservation).is_none());
    s.begin_finalized(242, 242, 1, [33; 32], [99; 32], &[])
        .unwrap();
    let result = s.entry_result(pending.reservation).unwrap().clone();
    let q = result.quote.as_ref().unwrap();
    assert_eq!((q.backing, q.supply), (pre_e.backing, pre_e.supply));
    assert_ne!(q.units, h_quote.units);
    assert_eq!(
        q.cost.checked_add(q.residual),
        Ok(pending.units.units().unwrap())
    );
    assert_eq!(
        s.pool_for(pool).unwrap().backing,
        pre_e.backing.checked_add(q.cost).unwrap()
    );
    s.finish_finalized(4, 0).unwrap();
    assert!(s.pool_for(pool).unwrap().backing > pre_e.backing.checked_add(q.cost).unwrap());
    reopen(&s, &trust);
    block(&mut s, 243, 4);
    s.begin_finalized(244, 244, 0, [35; 32], [99; 32], &[])
        .unwrap();
    let outputs = realize(&mut s, &pending);
    let active = &outputs[0];
    assert_eq!(active.effective_height, 242);
    assert_ne!(active.exposures[0].history, s.pools[&pool].cohort);
    s.check_cohort(active).unwrap();
    let mut forged = active.clone();
    forged.effective_height = 1;
    assert!(s.check_cohort(&forged).is_err());
    if let Some(residual) = outputs.get(1) {
        refund(&mut s, residual);
    }
    s.finish_finalized(0, 0).unwrap();
    reopen(&s, &trust);
    assert!(s.realized_entry_metadata(&pending).is_err());
}
#[test]
fn s06_p10_no_entry_refund_recycling_exceeds_lifetime_cap_but_not_stock() {
    let (mut s, trust) = fixture_entry(true);
    let inactive = s
        .pool_ids()
        .into_iter()
        .find(|id| !s.current.iter().any(|p| p.pool == *id))
        .unwrap();
    let initial = s.diagnostics().backing.get();
    let principal = (cec_nam::dpos::MAX - initial) / Q;
    for h in 1..239 {
        block(&mut s, h, 0);
    }
    s.begin_finalized(239, 239, 0, [41; 32], [99; 32], &[])
        .unwrap();
    let first = accept(&mut s, inactive, principal, 63);
    s.finish_finalized(0, 0).unwrap();
    block(&mut s, 240, 0);
    assert!(s.entry_result(first.reservation).unwrap().quote.is_none());
    s.begin_finalized(241, 241, 0, [43; 32], [99; 32], &[])
        .unwrap();
    let out = realize(&mut s, &first);
    refund(&mut s, &out[0]);
    s.finish_finalized(0, 0).unwrap();
    reopen(&s, &trust);
    s.begin_finalized(242, 242, 0, [45; 32], [99; 32], &[])
        .unwrap();
    let second = accept(&mut s, inactive, principal, 65);
    s.finish_finalized(0, 0).unwrap();
    assert!(s.diagnostics_for(inactive).unwrap().funded_deposits > u128::from(cec_nam::dpos::MAX));
    for h in 243..=480 {
        block(&mut s, h, 0);
    }
    s.begin_finalized(481, 481, 0, [47; 32], [99; 32], &[])
        .unwrap();
    let out = realize(&mut s, &second);
    refund(&mut s, &out[0]);
    s.finish_finalized(0, 0).unwrap();
    assert!(s.diagnostics_for(inactive).unwrap().paid_native > u128::from(cec_nam::dpos::MAX));
    assert_eq!(s.diagnostics_for(inactive).unwrap().unbonded, Units::ZERO);
    reopen(&s, &trust);
}
#[test]
fn s06_p10_empty_book_new_history_keeps_old_held_and_depleted_refuses() {
    let (mut s, _) = fixture_entry(false);
    let pool = s.pool_ids()[0];
    let old_cohort = s.pools[&pool].cohort;
    let held = Units::from_atoms(9).unwrap();
    let p = s.pools.get_mut(&pool).unwrap();
    p.pool = Pool::new(Units::ZERO, Units::ZERO).unwrap();
    p.operator = Units::ZERO.into();
    p.delegation = Units::ZERO.into();
    p.held = held;
    let pending = s
        .pending_entry_metadata(
            pool,
            Role::SelfBond,
            Units::from_atoms(4).unwrap(),
            [71; 32],
        )
        .unwrap();
    s.pools.get_mut(&pool).unwrap().unbonded = pending.units.units().unwrap();
    let q = entry::apply_entry(&mut s.pools, &pending, None).unwrap();
    assert_eq!(q.cost, pending.units);
    assert_eq!(q.residual, Units::ZERO);
    assert_eq!(s.pools[&pool].held, held);
    assert_eq!(s.pools[&pool].cohort, old_cohort);
    let r = entry::EntryRecord {
        statement: [72; 32],
        pending: pending.clone(),
        accepted_operation: 0,
        accepted_height: 239,
        effective_height: Some(242),
        result: None,
        realized_height: None,
        refunded_height: None,
    };
    let result = entry::make_result([71; 32], &r, 242, 242, 0, [73; 32], Some(q));
    let active = result.active_metadata().unwrap().unwrap();
    assert_ne!(active.exposures[0].history, old_cohort);
    assert_eq!(active.effective_height, 242);
    s.pools.get_mut(&pool).unwrap().pool = Pool::new(Units::ZERO, Units::new(1).unwrap()).unwrap();
    let before = s.clone();
    assert!(
        s.pending_entry_metadata(
            pool,
            Role::Delegation,
            Units::from_atoms(1).unwrap(),
            [74; 32]
        )
        .is_err()
    );
    assert!(s == before);
}
#[test]
fn s06_p10_native_clock_completion_debt_cannot_stop_blocks() {
    let (mut s, _) = fixture_entry(false);
    s.config.local_profile = cec_core::pndr_s28_capacity::DposS06Local::identity();
    s.height = MAX_BLOCKS as u64;
    s.completion_steps = 100;
    assert_eq!(s.check_completion_horizon(0), Ok(()));
    assert_eq!(
        s.check_completion_horizon_at_time(s.height, 999999, 0, 99999),
        Ok(())
    );
    s.config.local_profile = funded_entry_core_profile();
    assert_eq!(s.check_completion_horizon(0), Err(Reject::Bounds));
}

#[test]
fn s06_p10_historical_entry_and_exit_units_net_wide_before_current_bounds() {
    let (mut s, _) = fixture_entry(false);
    let pool = s.pool_ids()[0];
    let maximum = Units::new(cec_nam::dpos::MAX).unwrap();
    for tag in [91u8, 93] {
        let mut pending = s
            .pending_entry_metadata(pool, Role::SelfBond, maximum, [tag; 32])
            .unwrap();
        let mut record = entry::EntryRecord {
            statement: [tag + 1; 32],
            pending: pending.clone(),
            accepted_operation: 0,
            accepted_height: 1,
            effective_height: Some(2),
            result: None,
            realized_height: Some(2),
            refunded_height: None,
        };
        record.result = Some(entry::make_result(
            [tag; 32],
            &record,
            2,
            2,
            0,
            [81; 32],
            Some(EntryQuote {
                backing: maximum,
                supply: maximum,
                units: maximum,
                cost: maximum,
                residual: Units::ZERO,
            }),
        ));
        s.entries.insert([tag; 32], record);
        pending.class = Class::Reserved;
        pending.reservation = [tag + 4; 32];
        s.requests.insert(
            [tag + 4; 32],
            scheduler::Request {
                mode: scheduler::RequestMode::Fixed,
                statement: [tag + 5; 32],
                pending: pending.clone(),
                requested_height: 2,
                requested_seconds: 2,
                effective_height: Some(3),
                result: Some(ExitResult {
                    request: [tag + 4; 32],
                    statement: [tag + 5; 32],
                    effective_height: 3,
                    effective_seconds: 3,
                    effective_nanos: 0,
                    block: [82; 32],
                    dimension: ExitDimension::Shares,
                    quote_backing: maximum,
                    quote_supply: maximum.into(),
                    requested_units: maximum.into(),
                    metadata: pending,
                    liability_deadline: 9,
                }),
                realized: false,
            },
        );
    }
    // Synthetic historical flow records isolate the arithmetic regression;
    // these do not purport to be authorized claim or durable replay evidence.
    let twice = 2 * u128::from(maximum.get());
    assert_eq!(
        s.effective_entry_units(pool, Role::SelfBond).unwrap(),
        twice
    );
    assert_eq!(s.effective_operator_exits(pool).unwrap(), twice);
    let d = s.diagnostics_for(pool).unwrap();
    assert_eq!(d.effective_deposits, twice);
    assert_eq!(d.effective_operator_exited_units, twice);
    assert_eq!(d.operator_units, s.pools[&pool].operator);
}

#[test]
fn s06_p10_subset_removal_refuses_combined_second_exit_and_removed_entry() {
    let (mut s, _) = fixture_entry(false);
    let operators = s
        .genesis
        .partition()
        .entitlements()
        .iter()
        .filter(|e| e.role == Role::SelfBond)
        .map(|e| s.initial_metadata(e.identity).unwrap())
        .collect::<Vec<_>>();
    let first = &operators[0];
    let first_id = [101; 32];
    let pending = s
        .requested_metadata(first, first.units, first_id)
        .unwrap()
        .pop()
        .unwrap();
    s.requests.insert(
        first_id,
        scheduler::Request {
            mode: scheduler::RequestMode::Fixed,
            statement: [102; 32],
            pending,
            requested_height: 1,
            requested_seconds: 1,
            effective_height: None,
            result: None,
            realized: false,
        },
    );
    let second = operators.iter().find(|m| m.pool != first.pool).unwrap();
    // Both requests are considered together before a second claim is consumed.
    assert!(
        s.requested_metadata(second, second.units, [103; 32])
            .is_err()
    );
    s.current.retain(|p| p.pool != first.pool);
    s.history.insert(2, s.current.clone());
    let removed = s
        .pending_entry_metadata(
            first.pool,
            Role::SelfBond,
            Units::from_atoms(100_000_000_000).unwrap(),
            [104; 32],
        )
        .unwrap();
    s.accept_entry([104; 32], [105; 32], removed).unwrap();
    let p = entry::projection(&s, &s.pools, &s.current, &[[104; 32]], &[], 2).unwrap();
    assert_eq!(p.refused, vec![[104; 32]]);
    assert!(p.scheduled.is_empty());
    s.entries.clear();
    s.consumed.clear();
    let account = s.pools.get_mut(&first.pool).unwrap();
    account.unbonded = Units::ZERO;
    account.funded_deposits = 0;
    // A forged same-size roster cannot replace one of the already retained three.
    let mut changed = s.current.clone();
    changed.pop();
    changed.push(
        s.history[&1]
            .iter()
            .find(|p| p.pool == first.pool)
            .unwrap()
            .clone(),
    );
    changed.sort_by_key(|p| p.pool);
    s.history.insert(3, changed);
    assert_eq!(s.validate(), Err(Reject::Authorization));
}
