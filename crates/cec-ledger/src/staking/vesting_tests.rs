//! Component DATA: an authenticated synthetic genesis and supplied native
//! coordinates exercise the owning state. This is no live native-height claim.
use super::*;

#[test]
fn nondefault_initial_height_keeps_vesting_origin_and_subsidy_index_separate() {
    let schedule = gp::Schedule {
        origin_height: 0,
        interval_blocks: 1,
    };
    let fixture = build_fixture_schedule(0, false, 4, false, 10, schedule);
    let config = Config {
        initial_height: 7,
        protocol_minimum: 10,
        trust_seconds: TRUST_SECONDS,
        evidence_seconds: EVIDENCE_SECONDS,
        unbonding_seconds: UNBONDING_SECONDS,
        local_profile: cec_core::pndr_dpos_b08_binding::profile(),
    };
    let mut state = State::initialize(&fixture.state.genesis, &fixture.trust, config).unwrap();
    assert_eq!(state.height(), 6);
    let locked = state.locked_allocation().unwrap().clone();
    assert!(locked.schedule == schedule);
    assert_eq!(locked.schedule.height(1), Ok(1));
    assert_eq!(locked.schedule.height(45), Ok(45));
    assert_eq!(state.vesting_consumed_bitmap(), 0);
    let mut registry = state
        .genesis
        .allocations()
        .registry(state.genesis.context().clone())
        .unwrap();
    assert_eq!(registry.native().eligible_rewards, 0);
    for height in [7, 8] {
        let subsidy = registry.finalize_native_subsidy().unwrap();
        state
            .begin_finalized(height, height * 12, 0, [height as u8; 32], [99; 32], &[])
            .unwrap();
        state.finish_finalized(subsidy, 0).unwrap();
        assert_eq!(
            registry.native().eligible_rewards,
            height - config.initial_height + 1
        );
        assert_eq!(state.vesting_eligible_tranches(), height as u8);
        assert_eq!(state.vesting_consumed_bitmap(), 0);
        assert_eq!(state.vesting_locked_atoms(), u128::from(45 * gp::TRILLION));
    }
    let bytes = state.encode().unwrap();
    let reopened = State::decode(&state.genesis, &fixture.trust, config, &bytes).unwrap();
    assert!(reopened.locked_allocation().unwrap().schedule == schedule);
    assert_eq!(reopened.vesting_consumed_bitmap(), 0);
    assert_eq!(
        reopened.funded_subsidy_atoms(),
        u128::from(2 * supply::REWARD_CEC as u64)
    );
    let mut wrong_origin = locked.schedule;
    wrong_origin.origin_height = u64::MAX - 44;
    assert!(wrong_origin.validate().is_err());
    let mut overflowing = config;
    overflowing.initial_height = u64::MAX;
    assert!(State::initialize(&state.genesis, &fixture.trust, overflowing).is_err());
    assert_eq!(state.encode().unwrap(), bytes);
}
