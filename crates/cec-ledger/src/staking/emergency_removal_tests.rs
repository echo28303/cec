//! Reducer checks, with genuine admin signatures. Native observations here are
//! component DATA; the signed common-evaluator journey is a separate check.
use super::*;
use cec_nam::dpos::admin::{Context, EmergencyRemove};

fn initial() -> (State, Trust) {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    let f = FIXTURE.get_or_init(|| build_fixture_count(0, false, 4));
    let config = Config {
        initial_height: 1,
        protocol_minimum: 2,
        trust_seconds: TRUST_SECONDS,
        evidence_seconds: EVIDENCE_SECONDS,
        unbonding_seconds: UNBONDING_SECONDS,
        local_profile: emergency_removal_profile(),
    };
    (
        State::initialize(&f.state.genesis, &f.trust, config).unwrap(),
        f.trust.clone(),
    )
}
pub(super) fn request(state: &State, pool: Id) -> EmergencyRemove {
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
    let mut request = EmergencyRemove {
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
fn accept(
    state: &mut State,
    pool: Id,
    operation: u32,
) -> cec_nam::dpos::admin::CheckedEmergencyRemove {
    let r = request(state, pool);
    let checked = state.check_emergency_removal(&r, r.context).unwrap();
    state.accept_emergency_removal(&checked, operation).unwrap();
    checked
}
#[test]
fn emergency_removal_off_epoch_r3_e5_truthful_effectiveness_and_retry() {
    let (mut state, trust) = initial();
    assert_eq!(
        hex::encode(emergency_removal_profile()),
        "5e743d29f53ea1cb7e805221db1cd6ea27c555faefeed9811511b629c74a34ec"
    );
    let pool = state.current[0].pool;
    for _ in 1..3 {
        begin(&mut state);
        finish(&mut state, &trust);
    }
    begin(&mut state);
    let prior = state.current.clone();
    let checked = accept(&mut state, pool, 1);
    assert!(state.is_disabled(pool));
    assert!(!state.is_retired(pool) && !state.is_tombstoned(pool));
    assert!(state.serious_events.is_empty());
    finish(&mut state, &trust);
    let receipt = state.emergency_removal_receipt().unwrap();
    assert_eq!(
        (
            receipt.accepted_height,
            receipt.accepted_operation,
            receipt.emitted_height,
            receipt.effective_height
        ),
        (3, 1, Some(3), None)
    );
    assert_eq!(state.authority_at(4).unwrap(), prior);
    assert_eq!(state.authority_at(5).unwrap().len(), 3);
    let mut forged = state.clone();
    forged.emergency_removal.as_mut().unwrap().effective_height = Some(5);
    assert!(forged.encode().is_err());
    begin(&mut state);
    finish(&mut state, &trust);
    assert!(
        state
            .emergency_removal_receipt()
            .unwrap()
            .effective_height
            .is_none()
    );
    begin(&mut state);
    finish(&mut state, &trust);
    assert_eq!(
        state.emergency_removal_receipt().unwrap().effective_height,
        Some(5)
    );
    let receipt = state.emergency_removal_receipt().unwrap().clone();
    begin(&mut state);
    state.accept_emergency_removal(&checked, 3).unwrap();
    finish(&mut state, &trust);
    assert_eq!(state.emergency_removal_receipt(), Some(&receipt));
    assert_eq!(state.monetary.as_ref().unwrap().treasury, Units::ZERO);
    assert!(state.serious_events.is_empty());
    assert!(
        state
            .genesis
            .partition()
            .pools()
            .iter()
            .all(|p| !p.registration.retired)
    );
    let mut missing = state.clone();
    missing.history.remove(&5);
    assert!(missing.encode().is_err());
    let mut wrong_vector = state.clone();
    wrong_vector.history.get_mut(&5).unwrap()[0].power += 1;
    assert!(wrong_vector.encode().is_err());
    let mut unrelated = state.clone();
    let powers = unrelated.history.remove(&5).unwrap();
    unrelated.history.insert(6, powers);
    assert!(unrelated.encode().is_err());
}
#[test]
fn emergency_removal_r6_e8_preserves_h5_e7_promise_and_routine_composes_once() {
    for r in [5, 6] {
        let (mut state, trust) = initial();
        let pool = state.current[0].pool;
        for _ in 1..r {
            begin(&mut state);
            if state.height == 4 {
                super::entry_tests::accept(&mut state, pool, 2, 81);
            }
            finish(&mut state, &trust);
        }
        begin(&mut state);
        let old = state.schedules.get(&7).cloned();
        let admitted_entry = state.entries.get(&[81; 32]).cloned();
        accept(&mut state, pool, 0);
        finish(&mut state, &trust);
        if r == 6 {
            let preserved = state.schedules.get(&7).unwrap();
            assert!(old.as_ref().is_some_and(|o| o == preserved));
            assert_eq!(state.authority_at(7).unwrap().len(), 4);
            assert!(
                admitted_entry
                    .as_ref()
                    .is_some_and(|entry| Some(entry) == state.entries.get(&[81; 32]))
            );
        }
        assert_eq!(state.schedules.get(&(r + 2)).unwrap().powers.len(), 3);
        assert_eq!(state.schedules.get(&(r + 2)).unwrap().emitted_height, r);
        assert_eq!(state.schedules.len(), if r == 5 { 1 } else { 2 });
        for _ in r + 1..=r + 2 {
            begin(&mut state);
            finish(&mut state, &trust);
        }
        assert_eq!(
            state.emergency_removal_receipt().unwrap().effective_height,
            Some(r + 2)
        );
    }
}
#[test]
fn emergency_removal_ordered_entry_and_move_admission_preserves_earlier_rights() {
    let (mut state, trust) = initial();
    begin(&mut state);
    let delegation = state
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.role == Role::Delegation)
        .unwrap()
        .identity;
    let input = state.initial_metadata(delegation).unwrap();
    let pool = state
        .current
        .iter()
        .find(|p| p.pool != input.pool)
        .unwrap()
        .pool;
    let owner = state
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.pool == pool && e.role == Role::SelfBond)
        .unwrap()
        .identity;
    let owner = state.initial_metadata(owner).unwrap();
    let exit_before = state
        .requested_metadata(&owner, Units::from_atoms(1).unwrap(), [84; 32])
        .unwrap();
    let source = [81; 32];
    let _pending = super::entry_tests::accept(&mut state, pool, 2, 81);
    accept(&mut state, pool, 1);
    assert!(
        state
            .pending_entry_metadata(
                pool,
                Role::Delegation,
                Units::from_atoms(2).unwrap(),
                [82; 32]
            )
            .is_err()
    );
    assert!(
        state
            .requested_move_metadata(&input, Units::from_atoms(1).unwrap(), pool, [83; 32])
            .is_err()
    );
    let exit_after = state
        .requested_metadata(&owner, Units::from_atoms(1).unwrap(), [84; 32])
        .unwrap();
    assert!(exit_before == exit_after);
    finish(&mut state, &trust);
    assert!(state.entry_record(source).is_some());
    let mut forged = state.clone();
    forged.entries.get_mut(&source).unwrap().accepted_operation = 2;
    assert!(forged.encode().is_err());
    for _ in 2..=7 {
        begin(&mut state);
        finish(&mut state, &trust);
    }
    assert!(state.entry_record(source).unwrap().result.is_some());
}
#[test]
fn emergency_removal_capacity_current_format_and_conflicting_request_are_bounded() {
    let (mut state, trust) = initial();
    let bound = state.maximum_encoded_bytes().unwrap();
    assert!(bound <= MAX_STATE_BYTES);
    begin(&mut state);
    let pool = state.current[0].pool;
    accept(&mut state, pool, 0);
    let other = request(&state, state.current[1].pool);
    let checked = state
        .check_emergency_removal(&other, other.context)
        .unwrap();
    let before = state.clone();
    assert_eq!(
        state.accept_emergency_removal(&checked, 1),
        Err(Reject::Conflict)
    );
    assert!(state == before);
    finish(&mut state, &trust);
    let b = state.encode().unwrap();
    assert!(b.len() <= bound);
    assert_eq!(&b[..8], b"CECSTK\x15\x00");
    for magic in [b"CECSTK\x11\x00", b"CECSTK\x13\x00", b"CECSTK\x14\x00"] {
        let mut bad = b.clone();
        bad[..8].copy_from_slice(magic);
        assert!(State::decode(&state.genesis, &trust, state.config, &bad).is_err());
    }
    assert!(
        State::decode(
            &state.genesis,
            &trust,
            Config {
                local_profile: s07_profile(),
                ..state.config
            },
            &b
        )
        .is_err()
    );
}
// Injected evidence observations/verdicts are DATA; the joined signed fixture
// separately establishes ingress. This helper always attributes the old key at
// its authentic historical height, even after its pool leaves current authority.
pub(super) fn event(state: &mut State, pool: Id, identity: u8, reference: u64) {
    let h = state.height + 1;
    let mut observed = super::s07_evidence_tests::observation(identity, h, h, 0);
    observed.offense_height = reference;
    observed.offense_seconds = reference;
    observed.offense_nanos = 0;
    let mut verdict = super::s07_evidence_tests::verdict(state, &observed, 0);
    let power = state
        .authority_at(reference)
        .unwrap()
        .into_iter()
        .find(|p| p.pool == pool)
        .unwrap();
    verdict.reference_height = reference;
    verdict.trusted_height = reference;
    verdict.offenders = vec![EvidenceOffender {
        consensus: power.consensus,
        power: power.power,
        attribution_height: reference,
    }];
    super::s07_evidence_tests::apply(state, h, 0, &[observed], vec![verdict]).unwrap();
}
#[test]
fn emergency_removal_later_historical_liability_and_two_member_security_preserve_receipt() {
    let (mut state, trust) = initial();
    let pool = state.current[0].pool;
    let other = state.current[1].pool;
    for _ in 1..3 {
        begin(&mut state);
        finish(&mut state, &trust);
    }
    begin(&mut state);
    let checked = accept(&mut state, pool, 0);
    finish(&mut state, &trust);
    for _ in 4..=5 {
        begin(&mut state);
        finish(&mut state, &trust);
    }
    let receipt = state.emergency_removal_receipt().unwrap().clone();
    assert_eq!(state.monetary.as_ref().unwrap().treasury, Units::ZERO);
    event(&mut state, pool, 201, 1);
    assert!(state.is_tombstoned(pool));
    assert_eq!(state.serious_events.len(), 1);
    let assessment = state.monetary_assessment(pool).unwrap();
    assert_eq!(
        assessment.nominal,
        assessment.collected.checked_add(assessment.debt).unwrap()
    );
    assert_eq!(state.emergency_removal_receipt(), Some(&receipt));
    let assessment_before = state.monetary_assessment(pool).unwrap();
    event(&mut state, pool, 202, 1);
    assert_eq!(state.serious_events.len(), 1);
    assert_eq!(state.monetary_assessment(pool).unwrap(), assessment_before);
    begin(&mut state);
    state.accept_emergency_removal(&checked, 0).unwrap();
    finish(&mut state, &trust);
    event(&mut state, other, 203, 1);
    assert_eq!(state.authority_at(state.height + 2).unwrap().len(), 2);
    assert_eq!(state.serious_events.len(), 2);
    assert_eq!(state.emergency_removal_receipt(), Some(&receipt));
    let b = state.encode().unwrap();
    State::decode(&state.genesis, &trust, state.config, &b).unwrap();
}
#[test]
fn emergency_removal_same_block_evidence_refuses_fresh_administration_without_reclassifying() {
    let (mut state, trust) = initial();
    begin(&mut state);
    finish(&mut state, &trust);
    let pool = state.current[0].pool;
    let h = 2;
    let mut observed = super::s07_evidence_tests::observation(204, h, h, 0);
    observed.offense_nanos = 0;
    let verdict = super::s07_evidence_tests::verdict(&state, &observed, 0);
    let token = crate::evidence_verifier::CheckedEvidenceBatch::from_test_records(
        h,
        h,
        0,
        [2; 32],
        [99; 32],
        &[observed.clone()],
        vec![verdict],
    );
    state
        .begin_finalized_checked(h, h, 0, [2; 32], [99; 32], &[observed], Some(&token))
        .unwrap();
    let request = request(&state, pool);
    let checked = state
        .check_emergency_removal(&request, request.context)
        .unwrap();
    let before = state.clone();
    assert_eq!(
        state.accept_emergency_removal(&checked, 1),
        Err(Reject::Authorization)
    );
    assert!(before == state);
    finish(&mut state, &trust);
    assert_eq!(state.serious_events.len(), 1);
    assert!(state.emergency_removal_receipt().is_none());
}

#[test]
fn emergency_removal_prior_move_target_keeps_order_and_rejects_reordered_history() {
    let (mut state, trust) = initial();
    begin(&mut state);
    let entitlement = state
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.role == Role::Delegation)
        .unwrap()
        .identity;
    let input = state.initial_metadata(entitlement).unwrap();
    let destination = state
        .current
        .iter()
        .find(|p| p.pool != input.pool)
        .unwrap()
        .pool;
    let outputs = super::monetary_state_tests::stage_move_data(
        &mut state,
        &input,
        Units::from_atoms(1).unwrap(),
        destination,
        41,
    );
    let pending = outputs.last().unwrap();
    let retained = state.requests[&pending.reservation].clone();
    accept(&mut state, destination, 1);
    finish(&mut state, &trust);
    assert!(state.requests[&pending.reservation] == retained);
    let mut forged = state.clone();
    let scheduler::RequestMode::Move(m) =
        &mut forged.requests.get_mut(&pending.reservation).unwrap().mode
    else {
        panic!("move")
    };
    m.accepted_operation = 2;
    assert!(forged.encode().is_err());
}
