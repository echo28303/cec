//! Production reducer/codec boundaries over authenticated fixture genesis.
//! Block hashes, times and transition context coordinates here are DATA, not
//! signed native evidence, financial settlement, or elapsed-time qualification.
use super::*;
use crate::lifetime::Transition;
use cec_core::pndr_dpos_b10_p7_binding as p7;

fn origin() -> (State, Trust) {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    let fixture = FIXTURE.get_or_init(|| build_fixture_count(0, false, p7::MEMBERS));
    let state = State::initialize(
        &fixture.state.genesis,
        &fixture.trust,
        Config {
            initial_height: p7::INITIAL_HEIGHT,
            protocol_minimum: 2,
            trust_seconds: TRUST_SECONDS,
            evidence_seconds: EVIDENCE_SECONDS,
            unbonding_seconds: UNBONDING_SECONDS,
            local_profile: p7::profile(),
        },
    )
    .unwrap();
    (state, fixture.trust.clone())
}
fn begin(state: &mut State) {
    let height = state.height() + 1;
    state
        .begin_finalized(height, height * 12, 0, [height as u8; 32], [99; 32], &[])
        .unwrap();
    // A permanent permission exercises occupied retained history across the cut.
    // The monetary proof/evaluator that authorizes this reducer call is outside
    // this DATA test; this row creates no financial duty or money.
    if height == 11 {
        state.record_admission_permission([71; 32], height).unwrap();
    }
}
fn finish(state: &mut State, trust: &Trust) {
    state.finish_finalized(0, 0).unwrap();
    let bytes = state.encode().unwrap();
    assert_eq!(&bytes[..8], b"CECSTK\x1d\x00");
    let reopened = State::decode(&state.genesis, trust, state.config(), &bytes).unwrap();
    assert_eq!(reopened.encode().unwrap(), bytes);
    assert!(reopened == *state);
    *state = reopened;
}
fn advance(state: &mut State, trust: &Trust, height: u64) {
    while state.height() < height {
        begin(state);
        finish(state, trust);
    }
}
fn select(state: &mut State, trust: &Trust) -> Transition {
    assert_eq!(state.height(), p7::STATE_CUT_HEIGHT);
    let native = crate::NativeBlockInput {
        current: scheduler::native_powers(state.authority_at(p7::TRANSITION_ENTRY_HEIGHT).unwrap()),
        next: scheduler::native_powers(state.authority_at(p7::SELECTION_ANCHOR_HEIGHT).unwrap()),
        evidence_hash: [99; 32],
        evidence: vec![],
    };
    let transition = Transition {
        context: crate::Context {
            network: state.genesis.allocations().bootstrap().network,
            config: [52; 32],
            profile: state.genesis.context().proof,
        },
        genesis: state.genesis.context().genesis,
        engine_genesis: [54; 32],
        cut_height: state.height(),
        cut_state: state.state_hash().unwrap(),
        cut_block: state
            .committed_native_context(state.height())
            .unwrap()
            .engine_hash
            .unwrap(),
        schedule: p7::profile(),
        native_input: native.identity().unwrap(),
    };
    begin(state);
    let block = [p7::TRANSITION_ENTRY_HEIGHT as u8; 32];
    let unchanged = state.clone();
    let mut changed = native.clone();
    changed.evidence_hash = [98; 32];
    assert!(
        state
            .select_lifetime_continuation(&transition, &changed, block)
            .is_err()
    );
    assert!(*state == unchanged);
    let before_selection_bytes = state.maximum_encoded_bytes().unwrap();
    state
        .select_lifetime_continuation(&transition, &native, block)
        .unwrap();
    assert_eq!(
        state.maximum_encoded_bytes().unwrap(),
        before_selection_bytes
    );
    // An entry retry cannot create another selection or quota allocation.
    let selected = state.clone();
    assert!(
        state
            .select_lifetime_continuation(&transition, &native, block)
            .is_err()
    );
    assert!(*state == selected);
    finish(state, trust);
    transition
}

#[test]
fn p7_production_window_entry_and_aggregate_terminal_preserve_dormant_rights() {
    let (mut state, trust) = origin();
    let locked = state.locked_allocation().unwrap().clone();
    let claims = state.native_completion_reserve();
    assert!(claims > 0);
    assert_eq!(state.vesting_locked_atoms(), 45 * u128::from(gp::TRILLION));
    assert_eq!(state.vesting_consumed_bitmap(), 0);
    assert_eq!(state.max_native_height(), p7::FIRST_WINDOW_MAX_HEIGHT);
    assert_eq!(state.lifetime_native_height(), p7::MAX_NATIVE_HEIGHT);
    let whole_lifetime_bytes = state.maximum_encoded_bytes().unwrap();
    assert!(state.lifetime_fresh_work_allowed());
    advance(&mut state, &trust, 11);
    assert!(state.lifetime_fresh_work_allowed());
    advance(&mut state, &trust, 12);
    assert!(!state.lifetime_fresh_work_allowed());
    advance(&mut state, &trust, p7::STATE_CUT_HEIGHT);
    assert_eq!(state.admission_permission(&[71; 32]).unwrap(), Some(11));

    let mut missing = state.clone();
    advance(&mut missing, &trust, p7::FIRST_WINDOW_MAX_HEIGHT);
    let before = missing.encode().unwrap();
    assert!(
        missing
            .begin_finalized(17, 17 * 12, 0, [17; 32], [99; 32], &[])
            .is_err()
    );
    assert_eq!(missing.encode().unwrap(), before);

    let transition = select(&mut state, &trust);
    assert!(!state.lifetime_fresh_work_allowed());
    assert_eq!(state.max_native_height(), p7::MAX_NATIVE_HEIGHT);
    assert!(state.maximum_encoded_bytes().unwrap() <= whole_lifetime_bytes);
    advance(&mut state, &trust, 16);
    assert!(!state.lifetime_fresh_work_allowed());
    advance(&mut state, &trust, 17);
    assert!(state.lifetime_fresh_work_allowed());
    advance(&mut state, &trust, 27);
    assert!(state.lifetime_fresh_work_allowed());
    advance(&mut state, &trust, 28);
    assert!(!state.lifetime_fresh_work_allowed());
    advance(&mut state, &trust, p7::MAX_NATIVE_HEIGHT);
    assert_eq!(state.admission_permission_count(), 1);
    assert_eq!(state.admission_permission(&[71; 32]).unwrap(), Some(11));
    assert_eq!(state.lifetime_selection().unwrap().transition, transition);
    assert_eq!(state.lifetime_native_height(), p7::MAX_NATIVE_HEIGHT);
    assert_eq!(state.native_completion_reserve(), claims);
    assert!(state.locked_allocation().unwrap() == &locked);
    assert_eq!(state.vesting_locked_atoms(), 45 * u128::from(gp::TRILLION));
    assert_eq!(state.vesting_eligible_tranches(), 0);
    assert_eq!(state.vesting_consumed_bitmap(), 0);
    assert_eq!(state.vesting_delivered_atoms(), 0);
    // Preserved ownership is not a completed payout or a supported route past32.
    let before = state.encode().unwrap();
    assert!(
        state
            .begin_finalized(33, 33 * 12, 0, [33; 32], [99; 32], &[])
            .is_err()
    );
    assert_eq!(state.encode().unwrap(), before);
}

#[test]
fn p7_codec_refuses_crossed_selected_native_and_reconstructable_context() {
    let (mut state, trust) = origin();
    advance(&mut state, &trust, p7::STATE_CUT_HEIGHT);
    let transition = select(&mut state, &trust);
    let bytes = state.encode().unwrap();
    let body = transition.body().unwrap();
    let offset = bytes
        .windows(body.len())
        .position(|row| row == body)
        .unwrap();
    // Nonzero crossed values pass the Transition shape grammar; the production
    // state codec must reject them against its retained authenticated domain.
    for field in [8, 72, 104, 272] {
        let mut crossed = bytes.clone();
        crossed[offset + field] ^= 1;
        assert!(
            State::decode(&state.genesis, &trust, state.config(), &crossed).is_err(),
            "field {field}"
        );
    }
    let mut old_config = state.config();
    old_config.local_profile = cec_core::pndr_dpos_b10_p6_binding::profile();
    assert!(State::decode(&state.genesis, &trust, old_config, &bytes).is_err());
    assert_eq!(state.encode().unwrap(), bytes);
}
