//! Resource-only frontier and synthetic tail occupancy. These tests do not
//! assert monetary acceptance; genuine owner proofs are exercised by the joined
//! common-ledger journey and the funded Reserve accountant tests.
use super::*;
use cec_nam::dpos::Statement;
use scheduler::{Request, RequestMode};

fn statement(
    s: &State,
    action: Action,
    inputs: Vec<Metadata>,
    outputs: Vec<Metadata>,
) -> Statement {
    Statement {
        nam_context: s.genesis.context().identity(),
        native_root: s.genesis.root(),
        binding: s.binding(),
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
fn trade(s: &mut State, transition: &Statement) {
    let before = s.clone();
    s.apply_completion_transition(&before, transition, false)
        .unwrap();
}
fn request(mode: RequestMode, pending: Metadata, height: u64) -> Request {
    Request {
        mode,
        statement: [91; 32],
        pending,
        requested_height: height,
        requested_seconds: 1,
        effective_height: None,
        result: None,
        realized: false,
    }
}

#[test]
fn s06_p8_empty_book_preserves_both_owners_completion_and_clock_debt() {
    let f = super::p8_tests::fixture_p8();
    let mut s = f.state.clone();
    let pool = s
        .genesis
        .partition()
        .pools()
        .iter()
        .find(|p| p.registration.paused)
        .unwrap()
        .registration
        .pool;
    let initial = s.account(pool).unwrap().pool.backing;
    let mut exits = Vec::new();
    // RESOURCE DATA: stage the two genuine entitlement metadata rows through
    // the accountant/resource seams, without claiming proof or monetary
    // acceptance. The guarded wallet journey supplies genuine authorization.
    for (index, role) in [Role::Delegation, Role::SelfBond].into_iter().enumerate() {
        let entitlement = s
            .genesis
            .partition()
            .entitlements()
            .iter()
            .find(|e| e.pool == pool && e.role == role)
            .unwrap()
            .identity;
        let active = s.initial_metadata(entitlement).unwrap();
        let id = [180 + index as u8; 32];
        let pending = s
            .requested_metadata(&active, active.units, id)
            .unwrap()
            .pop()
            .unwrap();
        let transition = statement(&s, Action::RequestExit, vec![active], vec![pending.clone()]);
        let height = s.height + 1;
        s.begin_finalized(height, height, 0, [30 + index as u8; 32], [99; 32], &[])
            .unwrap();
        s.requests
            .insert(id, request(RequestMode::Fixed, pending.clone(), height));
        s.requests.get_mut(&id).unwrap().requested_seconds = s.seconds;
        s.spent.insert(id);
        s.settle_request(id).unwrap();
        trade(&mut s, &transition);
        s.finish_finalized(0, 0).unwrap();
        let exit = s.realized_metadata(&pending).unwrap();
        exits.push((id, pending.clone(), exit.clone()));
        if index == 0 {
            let transition = statement(&s, Action::RealizeExit, vec![pending], vec![exit]);
            s.begin_finalized(2, 2, 0, [33; 32], [99; 32], &[]).unwrap();
            trade(&mut s, &transition);
            s.requests.get_mut(&id).unwrap().realized = true;
            s.finish_finalized(0, 0).unwrap();
        }
    }
    assert_eq!(s.height, 3);
    assert_eq!(s.account(pool).unwrap().pool.backing, Units::ZERO);
    assert_eq!(s.account(pool).unwrap().pool.supply, Units::ZERO);
    assert_eq!(s.account(pool).unwrap().held, initial);
    assert_eq!(s.pool_ids().len(), 5);
    assert_eq!(s.current().len(), 4);
    assert_eq!(s.completion_steps, 5);
    assert_eq!(s.account(pool).unwrap().completion_carries, [1, 1]);
    assert_eq!(s.completion_block_reserve().unwrap(), 7);
    let older_maturity = u64::try_from(exits[0].2.maturity_seconds).unwrap();
    let final_maturity = u64::try_from(exits[1].2.maturity_seconds).unwrap();
    assert!(older_maturity < final_maturity);

    // Synthetic finite-tail occupancy, not a 4096-block campaign or a forged
    // monetary replay. Empty shares/power cannot release either owner's debt.
    let terminal = s.config.initial_height + MAX_BLOCKS as u64 - 1;
    s.height = terminal - 7;
    assert!(s.check_completion_horizon(0).is_ok());
    assert!(s.check_completion_horizon(1).is_err());
    let mut unrelated = s.clone();
    unrelated
        .begin_finalized(s.height + 1, 4, 0, [34; 32], [99; 32], &[])
        .unwrap();
    assert_eq!(unrelated.finish_finalized(0, 0), Err(Reject::Bounds));
    assert!(s.closure_metadata(&exits[0].2).is_err());

    let transition = statement(
        &s,
        Action::RealizeExit,
        vec![exits[1].1.clone()],
        vec![exits[1].2.clone()],
    );
    s.begin_finalized(s.height + 1, 4, 0, [35; 32], [99; 32], &[])
        .unwrap();
    trade(&mut s, &transition);
    s.requests.get_mut(&exits[1].0).unwrap().realized = true;
    s.finish_finalized(0, 0).unwrap();
    assert_eq!(s.completion_block_reserve().unwrap(), 6);

    let mut resolved = Vec::new();
    for (index, maturity) in [older_maturity, final_maturity].into_iter().enumerate() {
        assert!(s.check_completion_horizon_at(s.height + 1, 0).is_err());
        assert!(
            s.check_completion_horizon_at_time(s.height + 1, maturity, 0, 0)
                .is_ok()
        );
        s.begin_finalized(
            s.height + 1,
            maturity,
            0,
            [36 + index as u8; 32],
            [99; 32],
            &[],
        )
        .unwrap();
        s.finish_finalized(0, 0).unwrap();
        let output = s.closure_metadata(&exits[index].2).unwrap();
        if index == 0 {
            assert!(s.closure_metadata(&exits[1].2).is_err());
        }
        let transition = statement(
            &s,
            Action::Settle,
            vec![exits[index].2.clone()],
            vec![output.clone()],
        );
        s.begin_finalized(
            s.height + 1,
            maturity,
            0,
            [38 + index as u8; 32],
            [99; 32],
            &[],
        )
        .unwrap();
        trade(&mut s, &transition);
        s.finish_finalized(0, 0).unwrap();
        resolved.push(output);
    }
    assert_eq!(s.completion_block_reserve().unwrap(), 2);
    for (index, input) in resolved.into_iter().enumerate() {
        let (carry, atoms) = s.redeemed_metadata(&input).unwrap();
        assert_eq!(carry.units, Units::ZERO);
        let transition = statement(&s, Action::Redeem, vec![input], vec![carry]);
        s.begin_finalized(
            s.height + 1,
            final_maturity,
            0,
            [40 + index as u8; 32],
            [99; 32],
            &[],
        )
        .unwrap();
        trade(&mut s, &transition);
        let account = s.account_mut(pool).unwrap();
        let paid = Units::from_atoms(atoms).unwrap();
        account.held = account.held.checked_sub(paid).unwrap();
        account.paid_native += u128::from(paid.get());
        s.finish_finalized(0, 0).unwrap();
    }
    assert_eq!(s.height, terminal);
    assert_eq!(s.completion_block_reserve().unwrap(), 0);
    assert_eq!(s.account(pool).unwrap().held, Units::ZERO);
    assert_eq!(
        s.account(pool).unwrap().paid_native,
        u128::from(initial.get())
    );
    assert_eq!(s.requests.len(), 2);
    assert_eq!(s.pool_ids().len(), 5);
}
#[test]
fn s06_p7_horizon_reserve_exact_fit_and_merge_resource_frontier() {
    let (mut s, _) = super::reserve_tests::reserve_fixture();
    let pool = s
        .pool_ids()
        .into_iter()
        .find(|id| s.commission_rate(*id).unwrap() == 100_000)
        .unwrap();
    block(&mut s, 1, 4_000_000);
    let capture = Witness::reserve_capture(
        s.binding(),
        s.checkpoint(),
        s.reserve_selection(pool).unwrap(),
        scalar(77).field(),
        s.genesis.context().identity(),
        s.genesis.root(),
    )
    .unwrap();
    s.begin_finalized(2, 2, 0, [2; 32], [99; 32], &[]).unwrap();
    super::reserve_tests::apply_component(&mut s, &capture);
    s.finish_finalized(0, 0).unwrap();
    let result = s
        .reserve_result(pool, capture.statement.entitlement)
        .unwrap()
        .clone();
    let realize = Witness::reserve_realization(
        s.binding(),
        s.checkpoint(),
        result.identity,
        scalar(77).field(),
        result.metadata().unwrap(),
        s.genesis.context().identity(),
        s.genesis.root(),
    )
    .unwrap();
    s.begin_finalized(3, 3, 0, [3; 32], [99; 32], &[]).unwrap();
    super::reserve_tests::apply_component(&mut s, &realize);
    s.finish_finalized(0, 0).unwrap();
    let metadata = result.metadata().unwrap();
    assert_eq!(s.completion_steps, 4);
    assert_eq!(s.completion_unrequested, 1);
    assert_eq!(s.account(pool).unwrap().completion_carries[0], 1);
    let terminal = s.config.initial_height + MAX_BLOCKS as u64 - 1;
    s.height = terminal - 5;
    assert_eq!(s.completion_block_reserve().unwrap(), 5);
    assert!(s.check_completion_horizon(0).is_ok());
    assert!(s.check_completion_horizon_at(s.height + 1, 0).is_err());
    assert!(s.check_completion_horizon(1).is_err());
    let mut empty = s.clone();
    empty
        .begin_finalized(s.height + 1, s.seconds + 1, 0, [93; 32], [99; 32], &[])
        .unwrap();
    assert_eq!(empty.finish_finalized(0, 0), Err(Reject::Bounds));
    // Synthetic tail occupancy starts only after a genuine funded captured
    // source exists. The following transitions exercise the resource seam;
    // the joined test supplies their owner proofs and common ledger inclusion.
    let id = [90; 32];
    let lock = s.requested_reserve_metadata(&metadata, id).unwrap();
    let transition = statement(
        &s,
        Action::RequestReserve,
        vec![metadata],
        vec![lock.clone()],
    );
    s.begin_finalized(s.height + 1, s.seconds + 1, 0, [94; 32], [99; 32], &[])
        .unwrap();
    s.requests.insert(
        id,
        request(
            RequestMode::Reserve {
                result: result.identity,
            },
            lock.clone(),
            s.height,
        ),
    );
    s.requests.get_mut(&id).unwrap().requested_seconds = s.seconds;
    s.spent.insert(id);
    s.settle_request(id).unwrap();
    trade(&mut s, &transition);
    s.finish_finalized(0, 0).unwrap();
    assert_eq!(s.completion_unrequested, 0);
    assert_eq!(s.completion_block_reserve().unwrap(), 4);
    let exit = s.realized_metadata(&lock).unwrap();
    let transition = statement(&s, Action::RealizeExit, vec![lock], vec![exit.clone()]);
    s.begin_finalized(s.height + 1, s.seconds + 1, 0, [95; 32], [99; 32], &[])
        .unwrap();
    trade(&mut s, &transition);
    s.requests.get_mut(&id).unwrap().realized = true;
    s.finish_finalized(0, 0).unwrap();
    assert_eq!(s.completion_block_reserve().unwrap(), 3);
    // A containing future timestamp does not make a current Settle proof ready.
    assert!(s.closure_metadata(&exit).is_err());
    let mut early_clock = s.clone();
    early_clock
        .begin_finalized(s.height + 1, s.seconds, s.nanos, [92; 32], [99; 32], &[])
        .unwrap();
    assert_eq!(early_clock.finish_finalized(0, 0), Err(Reject::Bounds));
    let maturity = u64::try_from(exit.maturity_seconds).unwrap();
    assert!(s.check_completion_horizon_at(s.height + 1, 0).is_err());
    assert!(
        s.check_completion_horizon_at_time(s.height + 1, maturity, 0, 0)
            .is_ok()
    );
    assert!(
        s.check_completion_horizon_at_time(s.height + 1, s.seconds - 1, 0, 0)
            .is_err()
    );
    s.begin_finalized(s.height + 1, maturity, 0, [96; 32], [99; 32], &[])
        .unwrap();
    s.finish_finalized(0, 0).unwrap();
    assert_eq!(s.completion_block_reserve().unwrap(), 2);
    let resolved = s.closure_metadata(&exit).unwrap();
    let transition = statement(&s, Action::Settle, vec![exit], vec![resolved.clone()]);
    s.begin_finalized(s.height + 1, s.seconds + 1, 0, [97; 32], [99; 32], &[])
        .unwrap();
    trade(&mut s, &transition);
    s.finish_finalized(0, 0).unwrap();
    assert_eq!(s.completion_block_reserve().unwrap(), 1);
    let (mature, _) = s.redeemed_metadata(&resolved).unwrap();
    let transition = statement(&s, Action::Redeem, vec![resolved], vec![mature.clone()]);
    s.begin_finalized(s.height + 1, s.seconds + 1, 0, [98; 32], [99; 32], &[])
        .unwrap();
    trade(&mut s, &transition);
    s.finish_finalized(0, 0).unwrap();
    assert_eq!(s.height, terminal);
    assert_eq!(s.completion_block_reserve().unwrap(), 0);
    // Two carries need precisely one protected Merge block. Its two-input
    // same-role accounting discharges one carry; a generic transfer cannot.
    s.height = terminal - 1;
    s.account_mut(pool).unwrap().completion_carries[0] = 2;
    assert_eq!(s.completion_block_reserve().unwrap(), 1);
    assert!(s.check_completion_horizon_at(terminal, 0).is_err());
    let (merged, _) = s.merged_metadata(&mature, &mature).unwrap();
    let transition = statement(
        &s,
        Action::Merge,
        vec![mature.clone(), mature],
        vec![merged],
    );
    s.height += 1;
    trade(&mut s, &transition);
    assert!(s.check_completion_horizon(0).is_ok());
    assert_eq!(s.completion_block_reserve().unwrap(), 0);
}
#[test]
fn s06_p7_horizon_share_wait_and_retained_active_rank() {
    let f = build_fixture_count(100_000, false, 4);
    let mut config = f.state.config;
    config.local_profile = reserve_core_profile();
    let mut s = State::initialize(&f.state.genesis, &f.trust, config).unwrap();
    let mut active = s.initial_metadata(f.delegator).unwrap();
    active.class = Class::Active;
    let terminal = s.config.initial_height + MAX_BLOCKS as u64 - 1;
    s.height = terminal - 29;
    let id = [94; 32];
    let pending = s
        .requested_metadata(&active, active.units, id)
        .unwrap()
        .pop()
        .unwrap();
    // Synthetic occupancy contains ten other already-protected steps.
    s.completion_steps = 13;
    s.account_mut(active.pool).unwrap().completion_carries[1] = 1;
    let requested = 4_000 + s.config.initial_height - 1;
    s.requests
        .insert(id, request(RequestMode::Fixed, pending, requested));
    let before = s.completion_block_reserve().unwrap();
    assert_eq!(before, 29);
    assert!(s.check_completion_horizon(0).is_ok());
    // Unlike an unrelated empty Reserve block, this block advances an immutable
    // accepted SHARE wait and therefore consumes its reserved waiting allowance.
    assert!(s.check_completion_horizon_at(s.height + 1, 0).is_ok());
    s.height += 1;
    assert_eq!(s.completion_block_reserve().unwrap(), before - 1);
    assert_eq!(s.requests[&id].requested_height, requested);
    // A protected target-retained Active owns one future full request and its
    // continuations plus the conservative EPOCH+2 wait and one future maturity clock block.
    s.requests.clear();
    s.completion_steps = 4;
    s.completion_active = 1;
    active.target_lineage = [95; 32];
    s.height = terminal - (EPOCH + 7);
    assert_eq!(s.completion_block_reserve().unwrap(), (EPOCH + 7) as usize);
    let pending = s
        .requested_metadata(&active, active.units, id)
        .unwrap()
        .pop()
        .unwrap();
    let transition = statement(&s, Action::RequestExit, vec![active], vec![pending.clone()]);
    s.height += 1;
    s.requests
        .insert(id, request(RequestMode::Fixed, pending, s.height));
    trade(&mut s, &transition);
    assert_eq!(s.completion_active, 0);
    assert_eq!(s.completion_steps, 3);
    assert!(s.check_completion_horizon(0).is_ok());
    // A canonical target lock accounts for its exact retained and exit branches.
    s.requests.clear();
    s.height = 1;
    s.completion_steps = 0;
    s.completion_active = 0;
    s.account_mut(transition.inputs[0].pool)
        .unwrap()
        .completion_carries[1] = 0;
    let mut original = transition.inputs[0].clone();
    original.target_lineage = [0; 32];
    let source_atoms = s
        .pool_for(original.pool)
        .unwrap()
        .exit(original.units)
        .unwrap()
        .1
        .atoms_and_carry()
        .0;
    assert!(source_atoms >= 2);
    let target_atoms = source_atoms / 2;
    let selected = s.select_target(&original, target_atoms, id, 0).unwrap();
    assert!(selected.retained_units != Units::ZERO && selected.withdrawn_units != Units::ZERO);
    let lock = selected.owner_lock();
    s.requests.insert(
        id,
        request(
            RequestMode::Target(selected.clone()),
            selected.pending().unwrap(),
            1,
        ),
    );
    let target = statement(
        &s,
        Action::RequestTarget,
        vec![original.clone()],
        vec![lock],
    );
    trade(&mut s, &target);
    assert_eq!((s.completion_steps, s.completion_active), (7, 1));
    assert_eq!(s.account(original.pool).unwrap().completion_carries[1], 2);
    assert_eq!(
        s.completion_block_reserve().unwrap(),
        (7 + 1 + EPOCH + 3 + 241 + 1) as usize
    );
    // A currently empty target quote cannot become a free prepared promise.
    s.requests.clear();
    s.completion_steps = 0;
    s.completion_active = 0;
    s.account_mut(original.pool).unwrap().completion_carries[1] = 0;
    s.height = terminal - 255;
    let no_excess = s.select_target(&original, source_atoms + 1, id, 0).unwrap();
    assert_eq!(no_excess.withdrawn_units, Units::ZERO);
    let mut prepared = statement(
        &s,
        Action::RequestTarget,
        vec![original],
        vec![no_excess.owner_lock()],
    );
    prepared.target_atoms = Some(no_excess.target_atoms);
    assert_eq!(s.check_completion_statement(&prepared), Err(Reject::Bounds));
    // Existing native descriptors acquire no CORE horizon permission.
    s.completion_steps = 4;
    s.config.local_profile = cec_core::pndr_s28_capacity::DposP9Local::identity();
    assert_eq!(s.completion_block_reserve().unwrap(), 0);
    assert!(s.check_completion_horizon(usize::MAX).is_ok());
    assert!(s.validate_completion_counters().is_err());
}
#[test]
fn s06_p7_horizon_counter_codec_bounds_and_current_format() {
    let f = build_fixture_count(100_000, true, 4);
    let mut config = f.state.config;
    config.local_profile = reserve_core_profile();
    let mut s = State::initialize(&f.state.genesis, &f.trust, config).unwrap();
    let pool = s.pool_ids()[0];
    // Counter framing is checked independently from synthetic tail occupancy.
    // Authentic statehash/common replay binds exact accepted counter transitions.
    // A legacy/non-capture class label creates no captured withdrawal promise.
    let mut legacy = s.initial_metadata(f.delegator).unwrap();
    legacy.pool = pool;
    legacy.role = Role::SelfBond;
    legacy.class = Class::BondedReserve;
    let adopt = statement(&s, Action::Adopt, vec![], vec![legacy]);
    trade(&mut s, &adopt);
    assert_eq!(s.completion_block_reserve().unwrap(), 0);
    s.completion_steps = 4;
    s.completion_unrequested = 1;
    s.account_mut(pool).unwrap().completion_carries[0] = 1;
    let bytes = s.encode().unwrap();
    assert_eq!(&bytes[..8], b"CECSTK\x0a\x00");
    let reopened = State::decode(&s.genesis, &f.trust, s.config, &bytes).unwrap();
    assert_eq!(reopened.completion_steps, 4);
    assert_eq!(reopened.completion_unrequested, 1);
    assert_eq!(reopened.account(pool).unwrap().completion_carries, [1, 0]);
    let mut old = bytes;
    old[6] = 9;
    assert!(State::decode(&s.genesis, &f.trust, s.config, &old).is_err());
    let mut bad = s.clone();
    bad.completion_unrequested = 5;
    assert!(bad.encode().is_err());
    let mut bad = s.clone();
    bad.completion_active = 2;
    assert!(bad.encode().is_err());
    let mut bad = s.clone();
    bad.completion_steps = bad.reserved_slots;
    assert!(bad.encode().is_err());
    let mut bad = s;
    bad.account_mut(pool).unwrap().completion_carries[0] = MAX_CLAIMS as u32 + 1;
    assert!(bad.encode().is_err());
    assert!(codec::capacity_bytes(32, 32, 32, EPOCH).unwrap() <= MAX_STATE_BYTES);
}
