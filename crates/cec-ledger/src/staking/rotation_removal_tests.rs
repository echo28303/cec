//! COMPONENT DATA: authenticated genesis and genuine admin/PoP; supplied native
//! observations and evidence verdicts exercise bounded composition/reconstruction.
use super::*;
use cec_nam::dpos::admin::{RemoveAfterRotation, Rotate};
fn initial() -> (State, Trust) {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    let f = FIXTURE.get_or_init(|| build_fixture_count(0, false, 4));
    (
        State::initialize(
            &f.state.genesis,
            &f.trust,
            Config {
                initial_height: 1,
                protocol_minimum: 2,
                trust_seconds: TRUST_SECONDS,
                evidence_seconds: EVIDENCE_SECONDS,
                unbonding_seconds: UNBONDING_SECONDS,
                local_profile: rotation_removal_profile(),
            },
        )
        .unwrap(),
        f.trust.clone(),
    )
}
fn begin(s: &mut State) {
    let h = s.height + 1;
    s.begin_finalized(h, h, 0, [h as u8; 32], [99; 32], &[])
        .unwrap();
}
fn finish(s: &mut State, t: &Trust) {
    s.finish_finalized(0, 0).unwrap();
    let bytes = s.encode().unwrap();
    assert!(State::decode(&s.genesis, t, s.config, &bytes).unwrap() == *s);
}
fn advance(s: &mut State, t: &Trust, h: u64) {
    while s.height < h {
        begin(s);
        finish(s, t);
    }
}
fn rotate(s: &mut State, pool: Id, op: u32) -> Rotate {
    let r = super::rotation_tests::request(s, pool, &SigningKey::from_bytes(&[61; 32]));
    let c = s.check_rotation(&r, r.context, &[]).unwrap();
    s.accept_rotation(&c, op).unwrap();
    r
}
pub(super) fn request(s: &State, pool: Id, consensus: Id) -> RemoveAfterRotation {
    let registration = &s
        .genesis
        .partition()
        .pools()
        .iter()
        .find(|p| p.registration.pool == pool)
        .unwrap()
        .registration;
    let key = (0..4)
        .map(|i| SigningKey::from_bytes(&[52 + i * 2; 32]))
        .find(|k| k.verifying_key().to_bytes() == registration.operator)
        .unwrap();
    let mut r = RemoveAfterRotation {
        context: cec_nam::dpos::admin::Context {
            network: s.genesis.allocations().bootstrap().network,
            genesis: s.genesis.artifact_identity(),
            configuration: [9; 32],
            profile: s.genesis.context().proof,
            state_binding: s.binding(),
        },
        pool,
        consensus,
        request_id: [71; 32],
        sequence: 2,
        signature: [0; 64],
    };
    r.signature = key.sign(&r.message().unwrap()).to_bytes();
    r
}
fn remove(s: &mut State, pool: Id, op: u32) -> RemoveAfterRotation {
    let r = request(
        s,
        pool,
        s.current.iter().find(|p| p.pool == pool).unwrap().consensus,
    );
    let c = s.check_remove_after_rotation(&r, r.context).unwrap();
    s.accept_remove_after_rotation(&c, op).unwrap();
    r
}
#[test]
fn rotation_removal_preemission_and_same_h_compose_once_without_invented_rotation_e() {
    for height in [2, 5] {
        let (mut s, t) = initial();
        let pool = s.current[0].pool;
        advance(&mut s, &t, height - 1);
        begin(&mut s);
        rotate(&mut s, pool, 0);
        remove(&mut s, pool, 1);
        finish(&mut s, &t);
        assert_eq!(s.schedules.len(), 1);
        assert_eq!(s.schedules.get(&(height + 2)).unwrap().powers.len(), 3);
        assert!(s.is_disabled(pool));
        assert!(s.rotation_receipt().unwrap().emitted_height.is_none());
        advance(&mut s, &t, 10);
        assert!(s.rotation_receipt().unwrap().effective_height.is_none());
        assert_eq!(s.used_consensus_keys().len(), 5);
        assert_eq!(
            s.removal_after_rotation_receipt().unwrap().effective_height,
            Some(height + 2)
        );
        assert!(s.serious_events.is_empty());
        assert_eq!(s.monetary.as_ref().unwrap().treasury, Units::ZERO);
    }
}
#[test]
fn rotation_removal_preserves_h5_e7_and_r6_e8_actual_effectiveness() {
    let (mut s, t) = initial();
    let pool = s.current[0].pool;
    let old = s.current[0].consensus;
    advance(&mut s, &t, 4);
    begin(&mut s);
    let rotation = rotate(&mut s, pool, 0);
    finish(&mut s, &t);
    let promised = s.schedules.get(&7).unwrap().clone();
    begin(&mut s);
    let removal = remove(&mut s, pool, 0);
    assert_eq!(removal.consensus, old);
    finish(&mut s, &t);
    assert!(s.schedules.get(&7).is_some_and(|p| *p == promised));
    assert_eq!(s.consensus_at(pool, 7).unwrap(), Some(rotation.new_key));
    assert_eq!(s.consensus_at(pool, 8).unwrap(), None);
    advance(&mut s, &t, 7);
    assert_eq!(s.rotation_receipt().unwrap().effective_height, Some(7));
    advance(&mut s, &t, 8);
    assert_eq!(
        s.removal_after_rotation_receipt().unwrap().effective_height,
        Some(8)
    );
    assert_eq!(s.rotation_receipt().unwrap().effective_height, Some(7));
    let rotation_receipt = s.rotation.clone();
    let removal_receipt = s.removal_after_rotation.clone();
    begin(&mut s);
    let c = s.check_rotation(&rotation, rotation.context, &[]).unwrap();
    s.accept_rotation(&c, 0).unwrap();
    let c = s
        .check_remove_after_rotation(&removal, removal.context)
        .unwrap();
    s.accept_remove_after_rotation(&c, 1).unwrap();
    finish(&mut s, &t);
    assert_eq!(s.rotation, rotation_receipt);
    assert_eq!(s.removal_after_rotation, removal_receipt);
}
#[test]
fn rotation_removal_mutable_current_key_original_operator_and_order_refusals() {
    let (mut s, t) = initial();
    let pool = s.current[0].pool;
    let old = s.current[0].consensus;
    let stale = request(&s, pool, old);
    begin(&mut s);
    let c = s
        .check_remove_after_rotation(&stale, stale.context)
        .unwrap();
    assert_eq!(
        s.accept_remove_after_rotation(&c, 0),
        Err(Reject::Authorization)
    );
    let rotation = rotate(&mut s, pool, 1);
    assert_eq!(
        s.accept_remove_after_rotation(&c, 0),
        Err(Reject::Authorization)
    );
    let premature = request(&s, pool, rotation.new_key);
    let c = s
        .check_remove_after_rotation(&premature, premature.context)
        .unwrap();
    assert_eq!(
        s.accept_remove_after_rotation(&c, 2),
        Err(Reject::Authorization)
    );
    finish(&mut s, &t);
    advance(&mut s, &t, 7);
    begin(&mut s);
    // This is genuinely signed by the original operator: only fresh current-key
    // eligibility rejects its obsolete key. Verification cannot use synthetic Registration.
    let c = s
        .check_remove_after_rotation(&stale, stale.context)
        .unwrap();
    assert_eq!(
        s.accept_remove_after_rotation(&c, 0),
        Err(Reject::Authorization)
    );
    let other = request(&s, s.current[1].pool, s.current[1].consensus);
    let c = s
        .check_remove_after_rotation(&other, other.context)
        .unwrap();
    assert_eq!(
        s.accept_remove_after_rotation(&c, 0),
        Err(Reject::Authorization)
    );
    let removal = remove(&mut s, pool, 0);
    assert_eq!(removal.consensus, rotation.new_key);
    // Another genuinely authorized request at the consumed sequence conflicts.
    let conflicting = request(&s, pool, old);
    let c = s
        .check_remove_after_rotation(&conflicting, conflicting.context)
        .unwrap();
    assert_eq!(s.accept_remove_after_rotation(&c, 1), Err(Reject::Conflict));
    finish(&mut s, &t);
    let mut gap = removal.clone();
    gap.sequence = 3;
    assert!(gap.encode().is_err());
    let mut wrong = removal.clone();
    wrong.signature = SigningKey::from_bytes(&[61; 32])
        .sign(&wrong.message().unwrap())
        .to_bytes();
    assert!(
        s.check_remove_after_rotation(&wrong, wrong.context)
            .is_err()
    );
}
#[test]
fn rotation_removal_capacity_formats_and_independent_order_reconstruction() {
    let (mut s, t) = initial();
    let pool = s.current[0].pool;
    assert_eq!(
        hex::encode(rotation_removal_profile()),
        "f9fccc8600a9d6c7cf08527e833b385c4eaaca3e4fcdc178265473cd4ff9c4db"
    );
    assert!(s.config.rotation_removal() && s.config.rotation_history() && !s.config.rotation());
    assert!(s.config.pr01_h() && s.config.funded_entry() && s.config.financial_handover());
    assert_eq!(s.config.epoch_blocks(), 5);
    let bound = s.maximum_encoded_bytes().unwrap();
    assert!(bound <= MAX_STATE_BYTES);
    begin(&mut s);
    rotate(&mut s, pool, 0);
    remove(&mut s, pool, 1);
    finish(&mut s, &t);
    let bytes = s.encode().unwrap();
    assert!(bytes.len() <= bound);
    assert_eq!(&bytes[..8], b"CECSTK\x16\x00");
    // The S08 extension reader must leave the independent rotation/removal
    // format to its authenticated decoder, before looking at NAM bytes.
    assert!(
        State::decode_operational_data(&[], &bytes)
            .unwrap()
            .is_none()
    );
    for magic in [
        b"CECSTK\x13\x00",
        b"CECSTK\x14\x00",
        b"CECSTK\x15\x00",
        b"CECSTK\x17\x00",
    ] {
        let mut bad = bytes.clone();
        bad[..8].copy_from_slice(magic);
        assert!(State::decode(&s.genesis, &t, s.config, &bad).is_err());
    }
    for profile in [
        s08_profile(),
        rotation_profile(),
        emergency_removal_profile(),
    ] {
        assert!(
            State::decode(
                &s.genesis,
                &t,
                Config {
                    local_profile: profile,
                    ..s.config
                },
                &bytes
            )
            .is_err()
        );
    }
    let mut bad = s.clone();
    bad.rotation = None;
    assert!(bad.encode().is_err());
    let mut bad = s.clone();
    bad.removal_after_rotation
        .as_mut()
        .unwrap()
        .accepted_operation = 0;
    assert!(bad.encode().is_err());
    let mut bad = s.clone();
    bad.removal_after_rotation
        .as_mut()
        .unwrap()
        .effective_height = Some(3);
    assert!(bad.encode().is_err());
}
#[test]
fn rotation_removal_prior_entries_owner_exit_and_stable_lifetime_security() {
    let (mut s, t) = initial();
    let pool = s.current[0].pool;
    let other = s.current[1].pool;
    let owner = s
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.pool == pool && e.role == Role::SelfBond)
        .unwrap()
        .identity;
    let owner = s.initial_metadata(owner).unwrap();
    begin(&mut s);
    rotate(&mut s, pool, 0);
    let input = s
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.role == Role::Delegation && e.pool != pool)
        .unwrap()
        .identity;
    let input = s.initial_metadata(input).unwrap();
    let outputs = super::monetary_state_tests::stage_move_data(
        &mut s,
        &input,
        Units::from_atoms(1).unwrap(),
        pool,
        83,
    );
    let move_id = outputs.last().unwrap().reservation;
    let scheduler::RequestMode::Move(movement) = &mut s.requests.get_mut(&move_id).unwrap().mode
    else {
        unreachable!()
    };
    movement.accepted_operation = 1;
    for debit in s
        .monetary_debits
        .iter_mut()
        .filter(|d| d.nullifier == move_id)
    {
        debit.operation_index = 1;
    }
    super::entry_tests::accept(&mut s, pool, 2, 81);
    // Explicit operation positions are DATA in these reducer helpers.
    s.entries.get_mut(&[81; 32]).unwrap().accepted_operation = 2;
    let exit_before = s
        .requested_metadata(&owner, Units::from_atoms(1).unwrap(), [84; 32])
        .unwrap();
    let removal = remove(&mut s, pool, 3);
    assert!(
        s.pending_entry_metadata(
            pool,
            Role::Delegation,
            Units::from_atoms(1).unwrap(),
            [82; 32]
        )
        .is_err()
    );
    assert!(
        s.requested_move_metadata(&input, Units::from_atoms(1).unwrap(), pool, [83; 32])
            .is_err()
    );
    assert!(
        exit_before
            == s.requested_metadata(&owner, Units::from_atoms(1).unwrap(), [84; 32])
                .unwrap()
    );
    finish(&mut s, &t);
    let mut bad = s.clone();
    bad.entries.get_mut(&[81; 32]).unwrap().accepted_operation = 4;
    assert!(bad.encode().is_err());
    advance(&mut s, &t, 7);
    assert!(s.entry_record([81; 32]).unwrap().result.is_some());
    assert!(s.move_result(move_id).is_some());
    let rot = s.rotation.clone();
    let rem = s.removal_after_rotation.clone();
    super::emergency_removal_tests::event(&mut s, pool, 211, 1);
    assert!(s.is_tombstoned(pool));
    let assessed = s.monetary_assessment(pool).unwrap();
    assert_eq!(
        assessed.nominal,
        assessed.collected.checked_add(assessed.debt).unwrap()
    );
    super::emergency_removal_tests::event(&mut s, pool, 212, 1);
    assert_eq!(s.monetary_assessment(pool).unwrap(), assessed);
    assert_eq!(s.serious_events.len(), 1);
    begin(&mut s);
    let r = rot.as_ref().unwrap();
    let c = s
        .check_rotation(&r.request, r.request.context, &[])
        .unwrap();
    s.accept_rotation(&c, 0).unwrap();
    let c = s
        .check_remove_after_rotation(&removal, removal.context)
        .unwrap();
    s.accept_remove_after_rotation(&c, 1).unwrap();
    finish(&mut s, &t);
    super::emergency_removal_tests::event(&mut s, other, 213, 1);
    assert_eq!(s.authority_at(s.height + 2).unwrap().len(), 2);
    assert_eq!(s.rotation, rot);
    assert_eq!(s.removal_after_rotation, rem);
    let fresh = request(&s, other, s.account(other).unwrap().consensus);
    let c = s
        .check_remove_after_rotation(&fresh, fresh.context)
        .unwrap();
    begin(&mut s);
    assert!(s.accept_remove_after_rotation(&c, 0).is_err());
    finish(&mut s, &t);
}
