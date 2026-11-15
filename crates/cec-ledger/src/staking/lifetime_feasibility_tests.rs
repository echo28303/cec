//! Bounded DATA/component feasibility evidence only. The existing authenticated
//! genesis fixture and production supply/scheduler reducers are reused unchanged.
//! Synthetic finalized block coordinates establish no native/signing acceptance.
use super::*;

#[test]
fn empty_explicit_completion_work_does_not_close_unexhausted_reward_rights() {
    let mut state = super::redelegation_fixture();
    let original_genesis = state.genesis.artifact_identity();
    let original_partition = state.genesis.partition().state_digest();
    let original_config = state.config;
    let mut emission = state.genesis.registry().clone();
    assert_eq!(emission.native().eligible_rewards, 0);
    assert_eq!(emission.native().future_issued, 0);
    let pool = state
        .pool_ids()
        .into_iter()
        .find(|pool| state.commission_rate(*pool).unwrap() > 0)
        .unwrap();
    assert!(state.current.iter().any(|power| power.pool == pool));
    assert_eq!(state.completion_block_reserve().unwrap(), 0);

    // No owner request, optional financial original, fee, new pool or claim is
    // introduced. Funding comes from the real finite NativeSupply reducer.
    let first_reward = emission.finalize_native_subsidy().unwrap();
    assert_eq!(
        u128::from(first_reward),
        cec_nam::supply::atoms(cec_nam::supply::REWARD_CEC, emission.native().precision).unwrap()
    );
    state
        .begin_finalized(1, 1, 0, [1; 32], [99; 32], &[])
        .unwrap();
    state.finish_finalized(first_reward, 0).unwrap();
    let first = state
        .commission_credit_after_reward(pool, CommissionKind::Shares)
        .unwrap();
    assert_eq!(first.metadata.class, Class::Active);
    assert!(first.metadata.units > Units::ZERO);
    assert_eq!(first.through_height, 1);
    assert_eq!(first.metadata.maturity_seconds, 0);
    assert_eq!(state.completion_block_reserve().unwrap(), 0);

    let second_reward = emission.finalize_native_subsidy().unwrap();
    assert_eq!(second_reward, first_reward);
    state
        .begin_finalized(2, 2, 0, [2; 32], [99; 32], &[])
        .unwrap();
    state.finish_finalized(second_reward, 0).unwrap();
    let second = state
        .commission_credit_after_reward(pool, CommissionKind::Shares)
        .unwrap();
    assert_eq!(second.metadata.class, Class::Active);
    assert_eq!(second.through_height, 2);
    assert!(second.metadata.units > first.metadata.units);
    assert_ne!(second.identity, first.identity);
    assert_eq!(state.completion_block_reserve().unwrap(), 0);
    assert!(state.requests.is_empty());
    assert!(state.commitments().is_empty());
    assert_eq!(state.funded_fee_atoms(), 0);
    assert_eq!(
        state.funded_subsidy_atoms(),
        emission.native().future_issued
    );
    assert_eq!(emission.native().eligible_rewards, 2);
    assert_eq!(
        cec_nam::supply::ELIGIBLE_BLOCKS - emission.native().eligible_rewards,
        199_999_998
    );
    // No artificial subsidy exhaustion, reprofiled state or changed genesis
    // was used to expose the missing terminal-debt predicate.
    assert_eq!(state.genesis.artifact_identity(), original_genesis);
    assert_eq!(state.genesis.partition().state_digest(), original_partition);
    assert_eq!(state.config, original_config);
    assert!(state.encode().is_ok());
}
