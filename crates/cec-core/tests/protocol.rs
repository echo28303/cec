use cec_core::{
    Error,
    certificate::{Certificate, Roster, VerifiedCertificate, Vote},
    protocol::{
        CheckpointOutcome, LocalState, NATIVE_TREE_CAPACITY, Outcome, PaymentFacts, reserve_budget,
    },
    wire::{Context, Phase},
};
use ed25519_dalek::{Signer, SigningKey};
use proptest::prelude::*;

fn context() -> Context {
    Context {
        network: [1; 32],
        config: [2; 32],
        profile: [3; 32],
    }
}
fn payment(tx: u8, a: u8, b: u8) -> PaymentFacts {
    PaymentFacts {
        tx: [tx; 32],
        nullifiers: vec![[a; 32], [b; 32]],
        output_count: 2,
    }
}
fn roster() -> Roster {
    Roster::from_keys(
        &(1..=4)
            .map(|i| SigningKey::from_bytes(&[i; 32]).verifying_key().to_bytes())
            .collect::<Vec<_>>(),
    )
    .unwrap()
}
fn rc(p: &PaymentFacts, subset: &[u8]) -> VerifiedCertificate {
    let keys = (0..4)
        .map(|i| SigningKey::from_bytes(&[i + 1; 32]))
        .collect::<Vec<_>>();
    let roster = Roster::from_keys(
        &keys
            .iter()
            .map(|k| k.verifying_key().to_bytes())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let c = context();
    let votes = subset
        .iter()
        .map(|&i| Vote {
            phase: Phase::Reserve,
            tx: p.tx,
            signer: i as u32,
            signature: keys[i as usize]
                .sign(&c.statement(Phase::Reserve, p.tx))
                .to_bytes(),
        })
        .collect::<Vec<_>>();
    Certificate::collect(&c, &roster, Phase::Reserve, p.tx, &votes)
        .unwrap()
        .verify(&c, &roster)
        .unwrap()
}

#[test]
fn supersession_preserves_losing_multi_input_history_and_never_unlocks() {
    let mut state = LocalState::new(context(), 0, &roster()).unwrap();
    let losing = payment(10, 1, 2);
    let winner = payment(11, 1, 3);
    assert_eq!(state.reserve(&losing), Ok(Outcome::NewIntent));
    let old = state.reserve_history().clone();
    assert_eq!(
        state.publish(&winner, &rc(&winner, &[1, 2, 3])),
        Ok(Outcome::NewIntent)
    );
    assert_eq!(state.reserve_history(), &old);
    assert_eq!(
        state.reserve(&payment(12, 2, 4)),
        Err(Error::ReservationConflict)
    );
    state.checkpoint(&[winner.clone()]).unwrap();
    assert_eq!(state.reserve_history(), &old);
    let mut restarted = state.clone();
    assert_eq!(
        restarted.reserve(&payment(12, 2, 4)),
        Err(Error::ReservationConflict)
    );
    assert_eq!(restarted.reserve(&winner), Ok(Outcome::AlreadyCheckpointed));
}

#[test]
fn conflicting_input_is_atomic_and_retries_cost_one_vote() {
    let mut state = LocalState::new(context(), 0, &roster()).unwrap();
    let first = payment(10, 1, 2);
    state.reserve(&first).unwrap();
    let before = state.clone();
    assert_eq!(
        state.reserve(&payment(11, 3, 2)),
        Err(Error::ReservationConflict)
    );
    assert_eq!(state, before);
    assert_eq!(state.reserve(&first), Ok(Outcome::ExistingIntent));
    assert_eq!(state.reserve_count(), 1);
    let before = state.clone();
    assert_eq!(
        state.reserve(&payment(12, 4, 4)),
        Err(Error::DuplicateNullifier)
    );
    assert_eq!(state, before);
}

#[test]
fn reserve_budget_rejects_overfull_genesis_and_empty_roster() {
    assert_eq!(reserve_budget(NATIVE_TREE_CAPACITY, 4), Ok(0));
    assert_eq!(
        reserve_budget(NATIVE_TREE_CAPACITY + 1, 4),
        Err(Error::CapacityExhausted)
    );
    assert_eq!(reserve_budget(u64::MAX, 4), Err(Error::CapacityExhausted));
    assert_eq!(reserve_budget(0, 0), Err(Error::InvalidRoster));
    assert_eq!(
        reserve_budget(NATIVE_TREE_CAPACITY, 0),
        Err(Error::InvalidRoster)
    );
}

#[test]
fn capacity_is_lifetime_and_publication_survives_exhaustion() {
    let mut state = LocalState::new(context(), NATIVE_TREE_CAPACITY - 8, &roster()).unwrap();
    assert_eq!(state.budget(), 2);
    state.reserve(&payment(10, 1, 2)).unwrap();
    let history = state.reserve_history().clone();
    assert_eq!(
        state.reserve(&payment(11, 3, 4)),
        Err(Error::CapacityExhausted)
    );
    let second = payment(11, 3, 4);
    state.publish(&second, &rc(&second, &[1, 2, 3])).unwrap();
    assert_eq!(state.reserve_count(), 1);
    assert_eq!(state.reserve_history(), &history);
    // Pure checkpoint effects remain applicable after exhaustion. This does
    // not exercise native proof validation, receipt serving or disk recovery.
    assert_eq!(
        state.checkpoint(&[second.clone()]),
        Ok(CheckpointOutcome::Applied)
    );
    for nf in second.nullifiers.iter().copied() {
        assert_eq!(state.checkpoint_spends().get(&nf), Some(&second.tx));
    }
    assert!(!state.halted());
    assert_eq!(state.budget(), 2);
    assert_eq!(state.reserve_count(), 1);
    assert_eq!(state.reserve_history(), &history);
    assert_eq!(state.reserve(&second), Ok(Outcome::AlreadyCheckpointed));
    assert_eq!(
        state.reserve(&payment(10, 1, 2)),
        Ok(Outcome::ExistingIntent)
    );
    assert_eq!(state.budget(), 2);
    assert_eq!(state.reserve_count(), 1);
    assert_eq!(state.reserve_history(), &history);
    let after = state.clone();
    assert_eq!(
        state.reserve(&payment(12, 5, 6)),
        Err(Error::CapacityExhausted)
    );
    assert_eq!(state, after);
    assert_eq!(
        state.checkpoint(&[second.clone()]),
        Err(Error::AlreadyCheckpointed)
    );
    assert_eq!(state, after);
    let mut restarted = state.clone();
    assert_eq!(
        restarted.reserve(&payment(12, 5, 6)),
        Err(Error::CapacityExhausted)
    );
    assert_eq!(restarted, after);
}

#[test]
fn certificate_variants_share_publication_and_contradiction_halts() {
    let mut state = LocalState::new(context(), 0, &roster()).unwrap();
    let p = payment(10, 1, 2);
    state.publish(&p, &rc(&p, &[0, 1, 2])).unwrap();
    let before = state.clone();
    assert_eq!(
        state.publish(&p, &rc(&p, &[1, 2, 3])),
        Ok(Outcome::ExistingIntent)
    );
    assert_eq!(state, before);
    // Dedicated test signers deliberately violate the honest signing rule.
    let bad = payment(11, 2, 3);
    assert_eq!(
        state.publish(&bad, &rc(&bad, &[0, 1, 3])),
        Ok(Outcome::SafetyHalt)
    );
    assert!(state.halted());
    assert_eq!(state.reserve(&payment(12, 5, 6)), Err(Error::SafetyHalt));
    assert_eq!(state.certified_owner(), before.certified_owner());
}

#[test]
fn rejects_a_certificate_verified_under_a_different_roster_with_same_context() {
    let mut state = LocalState::new(context(), 0, &roster()).unwrap();
    let before = state.clone();
    let p = payment(10, 1, 2);
    // Different size, equal size with different identities, and identical keys
    // in a different order are each a distinct authenticated roster.
    for seeds in [vec![98], vec![94, 95, 96, 97], vec![4, 3, 2, 1]] {
        let keys = seeds
            .iter()
            .map(|s| SigningKey::from_bytes(&[*s; 32]))
            .collect::<Vec<_>>();
        let foreign = Roster::from_keys(
            &keys
                .iter()
                .map(|k| k.verifying_key().to_bytes())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let votes = keys
            .iter()
            .enumerate()
            .map(|(i, key)| Vote {
                phase: Phase::Reserve,
                tx: p.tx,
                signer: i as u32,
                signature: key
                    .sign(&context().statement(Phase::Reserve, p.tx))
                    .to_bytes(),
            })
            .collect::<Vec<_>>();
        let rc = Certificate::collect(&context(), &foreign, Phase::Reserve, p.tx, &votes)
            .unwrap()
            .verify(&context(), &foreign)
            .unwrap();
        assert_eq!(state.publish(&p, &rc), Err(Error::InvalidCertificate));
        assert_eq!(state, before);
    }
}

#[test]
fn invalid_checkpoint_batch_never_applies_a_valid_prefix() {
    let mut state = LocalState::new(context(), 0, &roster()).unwrap();
    let committed = payment(9, 8, 9);
    state.checkpoint(&[committed.clone()]).unwrap();
    let before = state.clone();
    let first = payment(10, 1, 2);
    for invalid in [
        first.clone(),
        payment(11, 2, 3),
        payment(12, 4, 4),
        committed,
        payment(13, 9, 5),
    ] {
        assert!(state.checkpoint(&[first.clone(), invalid]).is_err());
        assert_eq!(state, before);
    }
}

#[test]
fn checkpoint_reconciliation_applies_committed_effects_and_preserves_conflict_evidence() {
    let mut state = LocalState::new(context(), 0, &roster()).unwrap();
    let old = payment(10, 1, 2);
    let committed = payment(11, 1, 3);
    state.reserve(&old).unwrap();
    state.publish(&old, &rc(&old, &[0, 1, 2])).unwrap();
    let history = state.reserve_history().clone();
    // This explicitly tests evidence beyond the <=f fault assumption. The
    // independent checkpoint validator's accepted effects must remain applied.
    assert_eq!(
        state.checkpoint(&[committed.clone()]),
        Ok(CheckpointOutcome::AppliedSigningHalted)
    );
    assert_eq!(state.checkpoint_spends().get(&[1; 32]), Some(&committed.tx));
    assert_eq!(state.certified_owner().get(&[1; 32]), Some(&old.tx));
    assert_eq!(state.reserve_history(), &history);
    assert!(state.halted());
    assert_eq!(state.reserve(&payment(12, 4, 5)), Err(Error::SafetyHalt));
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(proptest::test_runner::FileFailurePersistence::Direct(
            concat!(env!("CARGO_MANIFEST_DIR"), "/proptest-regressions/protocol.txt")
        ))),
        ..ProptestConfig::with_cases(256)
    })]
    #[test]
    fn reserve_interleavings_are_atomic_monotonic_and_idempotent(schedule in proptest::collection::vec((0u8..16,0u8..8,0u8..8),0..100)) {
        let mut state=LocalState::new(context(),0,&roster()).unwrap();
        for (tx,a,b) in schedule {
            let before=state.clone(); let p=payment(tx,a,b); let result=state.reserve(&p);
            for (nf,old) in before.reserve_history() { prop_assert_eq!(state.reserve_history().get(nf),Some(old)); }
            if result.is_err() { prop_assert_eq!(&state,&before); }
            else { prop_assert_eq!(state.reserve_history().get(&[a;32]),Some(&p.tx)); prop_assert_eq!(state.reserve_history().get(&[b;32]),Some(&p.tx)); }
        }
    }
}

#[test]
fn complete_third_input_scope_and_exact_leaf_obligations_are_atomic() {
    let roster = roster();
    let mut state = LocalState::new(context(), NATIVE_TREE_CAPACITY - 28, &roster).unwrap();
    assert_eq!(state.budget(), 7);
    let occupied = PaymentFacts {
        tx: [20; 32],
        nullifiers: vec![[1; 32], [2; 32], [3; 32]],
        output_count: 1,
    };
    state.reserve(&occupied).unwrap();
    let before = state.clone();
    let mut later = PaymentFacts {
        tx: [21; 32],
        nullifiers: vec![[4; 32], [5; 32], [3; 32]],
        output_count: 6,
    };
    assert_eq!(state.reserve(&later), Err(Error::ReservationConflict));
    assert_eq!(state, before);
    assert!(!state.signing_permitted(Phase::Reserve, later.tx));
    later.nullifiers[2] = [6; 32];
    assert_eq!(state.reserve(&later), Ok(Outcome::NewIntent));
    assert_eq!(state.obligated_leaves(), 7);
    assert_eq!(state.reserve(&later), Ok(Outcome::ExistingIntent));
    assert_eq!(state.obligated_leaves(), 7);
    let full = state.clone();
    let one_more = PaymentFacts {
        tx: [22; 32],
        nullifiers: vec![[7; 32]],
        output_count: 1,
    };
    assert_eq!(state.reserve(&one_more), Err(Error::CapacityExhausted));
    assert_eq!(state, full);
    later.output_count = 5;
    assert_eq!(state.reserve(&later), Err(Error::InvalidState));
    assert_eq!(state, full);
}

#[test]
fn malformed_complete_scopes_and_output_bounds_never_leave_intents() {
    let mut state = LocalState::new(context(), 0, &roster()).unwrap();
    for (scope, outputs, error) in [
        (vec![], 1, Error::LimitExceeded),
        (
            vec![[1; 32], [2; 32], [3; 32], [4; 32]],
            1,
            Error::LimitExceeded,
        ),
        (
            vec![[1; 32], [2; 32], [1; 32]],
            7,
            Error::DuplicateNullifier,
        ),
        (vec![[1; 32]], 8, Error::LimitExceeded),
        (vec![[1; 32]], 0, Error::InvalidState),
    ] {
        let payment = PaymentFacts {
            tx: [30; 32],
            nullifiers: scope,
            output_count: outputs,
        };
        let before = state.clone();
        assert_eq!(state.reserve(&payment), Err(error));
        assert_eq!(state, before);
    }
    let allowed = PaymentFacts {
        tx: [31; 32],
        nullifiers: vec![[1; 32], [2; 32], [3; 32]],
        output_count: 7,
    };
    state.reserve(&allowed).unwrap();
    state.publish(&allowed, &rc(&allowed, &[0, 1, 2])).unwrap();
    assert_eq!(state.certified_owner().get(&[3; 32]), Some(&allowed.tx));
    let third_only = PaymentFacts {
        tx: [32; 32],
        nullifiers: vec![[3; 32]],
        output_count: 1,
    };
    let before = state.clone();
    assert_eq!(state.reserve(&third_only), Err(Error::CertifiedConflict));
    assert_eq!(state, before);
    state.checkpoint(&[allowed]).unwrap();
    let before = state.clone();
    assert_eq!(
        state.checkpoint(&[third_only]),
        Err(Error::AlreadyCheckpointed)
    );
    assert_eq!(state, before);
}
