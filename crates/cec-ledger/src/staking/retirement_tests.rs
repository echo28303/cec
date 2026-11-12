//! Reducer checks, with genuine admin signatures. Native observations here are
//! component DATA; the signed common-evaluator journey is a separate check.
use super::*;
use cec_nam::dpos::admin::{Context, Retire};

fn initial() -> (State, Trust) {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    let f = FIXTURE.get_or_init(|| build_fixture_count(0, false, 4));
    let config = Config {
        initial_height: 1,
        protocol_minimum: 2,
        trust_seconds: TRUST_SECONDS,
        evidence_seconds: EVIDENCE_SECONDS,
        unbonding_seconds: UNBONDING_SECONDS,
        local_profile: s08_profile(),
    };
    (
        State::initialize(&f.state.genesis, &f.trust, config).unwrap(),
        f.trust.clone(),
    )
}
pub(super) fn request(state: &State, pool: Id) -> Retire {
    let r = &state
        .genesis
        .partition()
        .pools()
        .iter()
        .find(|p| p.registration.pool == pool)
        .unwrap()
        .registration;
    let key = (0..4)
        .map(|i| SigningKey::from_bytes(&[52 + i * 2; 32]))
        .find(|k| k.verifying_key().to_bytes() == r.operator)
        .unwrap();
    let mut request = Retire {
        context: Context {
            network: state.genesis.allocations().bootstrap().network,
            genesis: state.genesis.artifact_identity(),
            configuration: [9; 32],
            profile: state.genesis.context().proof,
            state_binding: state.binding(),
        },
        pool,
        consensus: r.consensus,
        request_id: [8; 32],
        sequence: 1,
        signature: [0; 64],
    };
    request.signature = key.sign(&request.message().unwrap()).to_bytes();
    request
}
fn begin(state: &mut State) {
    let h = state.height + 1;
    state
        .begin_finalized(h, h, 0, [h as u8; 32], [99; 32], &[])
        .unwrap();
}
fn finish(state: &mut State, trust: &Trust) {
    state.finish_finalized(0, 0).unwrap();
    let bytes = state.encode().unwrap();
    let replay = State::decode(&state.genesis, trust, state.config, &bytes).unwrap();
    assert!(replay == *state);
}
#[test]
fn retirement_receipt_routine_effectiveness_replay_retry_and_second_refusal() {
    let (mut state, trust) = initial();
    assert_eq!(state.config.epoch_blocks(), 5);
    assert!(
        state.config.funded_entry()
            && state.config.financial_handover()
            && state.monetary.is_some()
    );
    let pool = state.current[0].pool;
    for _ in 1..5 {
        begin(&mut state);
        finish(&mut state, &trust);
    }
    begin(&mut state);
    let promised = state.authority_at(6).unwrap();
    let r = request(&state, pool);
    let checked = state.check_retirement(&r, r.context).unwrap();
    state.accept_retirement(&checked, 0).unwrap();
    assert!(state.retirement_receipt().unwrap().emitted_height.is_none());
    assert!(
        state
            .pending_entry_metadata(
                pool,
                Role::Delegation,
                Units::from_atoms(2).unwrap(),
                [81; 32]
            )
            .is_err()
    );
    let second = request(&state, state.current[1].pool);
    let checked_second = state.check_retirement(&second, second.context).unwrap();
    let before = state.clone();
    assert_eq!(
        state.accept_retirement(&checked_second, 1),
        Err(Reject::Conflict)
    );
    assert!(before == state);
    finish(&mut state, &trust);
    assert_eq!(state.retirement_receipt().unwrap().emitted_height, Some(5));
    assert_eq!(state.authority_at(6).unwrap(), promised);
    assert_eq!(state.authority_at(7).unwrap().len(), 3);
    assert!(
        state
            .retirement_receipt()
            .unwrap()
            .effective_height
            .is_none()
    );
    begin(&mut state);
    finish(&mut state, &trust);
    begin(&mut state);
    finish(&mut state, &trust);
    assert_eq!(
        state.retirement_receipt().unwrap().effective_height,
        Some(7)
    );
    assert!(!state.current.iter().any(|p| p.pool == pool));
    let receipt = state.retirement_receipt().unwrap().clone();
    begin(&mut state);
    state.accept_retirement(&checked, 0).unwrap();
    finish(&mut state, &trust);
    assert_eq!(state.retirement_receipt(), Some(&receipt));
    assert_eq!(state.monetary.as_ref().unwrap().treasury, Units::ZERO);
}
#[test]
fn retirement_entry_order_retains_earlier_entry_and_refuses_later_admission() {
    let (mut state, trust) = initial();
    begin(&mut state);
    let pool = state.current[0].pool;
    let source = [81; 32];
    let _pending = super::entry_tests::accept(&mut state, pool, 2, 81);
    let r = request(&state, pool);
    let checked = state.check_retirement(&r, r.context).unwrap();
    state.accept_retirement(&checked, 1).unwrap();
    finish(&mut state, &trust);
    assert!(state.entry_record(source).is_some());
    let mut crossed = state.clone();
    crossed.entries.get_mut(&source).unwrap().accepted_operation = 2;
    assert!(crossed.encode().is_err());
    for _ in 2..=7 {
        begin(&mut state);
        finish(&mut state, &trust);
    }
    assert!(state.entry_record(source).is_some());
    assert!(state.retirement_receipt().is_some());
}

#[test]
fn retirement_format_capacity_and_valid_conflicting_request() {
    let (mut state, trust) = initial();
    let bound = state.maximum_encoded_bytes().unwrap();
    assert!(bound <= MAX_STATE_BYTES);
    begin(&mut state);
    let pool = state.current[0].pool;
    let r = request(&state, pool);
    let checked = state.check_retirement(&r, r.context).unwrap();
    state.accept_retirement(&checked, 0).unwrap();
    let mut conflicting = r.clone();
    conflicting.request_id = [9; 32];
    let admin = state
        .genesis
        .partition()
        .pools()
        .iter()
        .find(|p| p.registration.pool == pool)
        .unwrap()
        .registration
        .operator;
    let key = (0..4)
        .map(|i| SigningKey::from_bytes(&[52 + i * 2; 32]))
        .find(|k| k.verifying_key().to_bytes() == admin)
        .unwrap();
    conflicting.signature = key.sign(&conflicting.message().unwrap()).to_bytes();
    let conflicting = state.check_retirement(&conflicting, r.context).unwrap();
    let before = state.clone();
    assert_eq!(
        state.accept_retirement(&conflicting, 1),
        Err(Reject::Conflict)
    );
    assert!(state == before);
    finish(&mut state, &trust);
    // Existing completion reservations can shrink as native history advances;
    // accepting retirement must remain within the prepaid lifetime envelope.
    assert!(state.maximum_encoded_bytes().unwrap() <= bound);
    let bytes = state.encode().unwrap();
    assert!(bytes.len() <= bound);
    assert_eq!(&bytes[..8], b"CECSTK\x13\x00");
    let mut old = bytes.clone();
    old[..8].copy_from_slice(b"CECSTK\x11\x00");
    assert!(State::decode(&state.genesis, &trust, state.config, &old).is_err());
    let crossed = Config {
        local_profile: s07_profile(),
        ..state.config
    };
    assert!(State::decode(&state.genesis, &trust, crossed, &bytes).is_err());
}
