use cec_core::{
    Error,
    certificate::{Certificate, Roster, VerifiedCertificate, Vote},
    protocol::{
        AuthorityClaim, CheckpointOutcome, LocalState, NATIVE_TREE_CAPACITY, Outcome, PaymentFacts,
        reserve_budget,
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
        authority: None,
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
    certificate(Phase::Reserve, p, subset)
}
fn certificate(phase: Phase, p: &PaymentFacts, subset: &[u8]) -> VerifiedCertificate {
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
            phase,
            tx: p.tx,
            signer: i as u32,
            signature: keys[i as usize].sign(&c.statement(phase, p.tx)).to_bytes(),
        })
        .collect::<Vec<_>>();
    Certificate::collect(&c, &roster, phase, p.tx, &votes)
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
        authority: None,
    };
    state.reserve(&occupied).unwrap();
    let before = state.clone();
    let mut later = PaymentFacts {
        tx: [21; 32],
        nullifiers: vec![[4; 32], [5; 32], [3; 32]],
        output_count: 6,
        authority: None,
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
        authority: None,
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
            authority: None,
        };
        let before = state.clone();
        assert_eq!(state.reserve(&payment), Err(error));
        assert_eq!(state, before);
    }
    let allowed = PaymentFacts {
        tx: [31; 32],
        nullifiers: vec![[1; 32], [2; 32], [3; 32]],
        output_count: 7,
        authority: None,
    };
    state.reserve(&allowed).unwrap();
    state.publish(&allowed, &rc(&allowed, &[0, 1, 2])).unwrap();
    assert_eq!(state.certified_owner().get(&[3; 32]), Some(&allowed.tx));
    let third_only = PaymentFacts {
        tx: [32; 32],
        nullifiers: vec![[3; 32]],
        output_count: 1,
        authority: None,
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

// Synthetic facts exercise strict core exclusion, never monetary proof validity.
// Certificates use the actual Ed25519 signing and verified-certificate path.
fn authority_payment(tx: u8, claim: AuthorityClaim, inputs: &[u8], outputs: u8) -> PaymentFacts {
    PaymentFacts {
        tx: [tx; 32],
        nullifiers: inputs.iter().map(|nf| [*nf; 32]).collect(),
        authority: Some(claim),
        output_count: outputs,
    }
}
fn issuer(nonce: u64) -> AuthorityClaim {
    AuthorityClaim::Issuer {
        asset: [90; 32],
        nonce,
    }
}

#[test]
fn authority_shapes_use_real_claims_without_fabricated_nullifiers() {
    let mut state = LocalState::new(context(), 0, &roster()).unwrap();
    let admission = authority_payment(10, AuthorityClaim::Admission { asset: [91; 32] }, &[], 0);
    let mint = authority_payment(11, issuer(0), &[], 2);
    let burn = authority_payment(
        12,
        AuthorityClaim::Issuer {
            asset: [92; 32],
            nonce: 0,
        },
        &[1],
        0,
    );
    let rotation = authority_payment(
        13,
        AuthorityClaim::Issuer {
            asset: [93; 32],
            nonce: 0,
        },
        &[],
        0,
    );
    for p in [&admission, &mint, &burn, &rotation] {
        assert_eq!(state.reserve(p), Ok(Outcome::NewIntent));
        assert_eq!(state.publish(p, &rc(p, &[0, 1, 2])), Ok(Outcome::NewIntent));
        assert!(state.signing_permitted(Phase::Publish, p.tx));
    }
    assert_eq!(state.reserve_history().len(), 1);
    assert_eq!(state.reserve_history().get(&[1; 32]), Some(&burn.tx));
    assert_eq!(state.authority_reserve_history().len(), 4);
    assert_eq!(state.obligated_leaves(), 2);
    let before = state.clone();
    let mut unauthenticated = mint.clone();
    unauthenticated.tx = [20; 32];
    unauthenticated.authority = None;
    assert_eq!(state.reserve(&unauthenticated), Err(Error::LimitExceeded));
    let mut ordinary_input_only = payment(21, 2, 3);
    ordinary_input_only.output_count = 0;
    assert_eq!(
        state.reserve(&ordinary_input_only),
        Err(Error::InvalidState)
    );
    let mut malformed_admission = admission.clone();
    malformed_admission.tx = [22; 32];
    malformed_admission.output_count = 1;
    assert_eq!(
        state.reserve(&malformed_admission),
        Err(Error::InvalidState)
    );
    assert_eq!(state, before);
}

#[test]
fn same_nonce_and_unfinished_asset_sequence_refuse_before_mutation_then_replay() {
    let first = authority_payment(10, issuer(0), &[], 1);
    let conflicting_mint = authority_payment(11, issuer(0), &[], 2);
    let rotation = authority_payment(12, issuer(1), &[], 0);
    let mut state = LocalState::new(context(), 0, &roster()).unwrap();
    state.reserve(&first).unwrap();
    let before = state.clone();
    assert_eq!(
        state.reserve(&conflicting_mint),
        Err(Error::ReservationConflict)
    );
    assert_eq!(state.reserve(&rotation), Err(Error::CertifiedConflict));
    assert_eq!(
        state.publish(&rotation, &rc(&rotation, &[0, 1, 2])),
        Err(Error::CertifiedConflict)
    );
    assert_eq!(state, before);
    state.publish(&first, &rc(&first, &[0, 1, 2])).unwrap();
    assert_eq!(state.reserve(&rotation), Err(Error::CertifiedConflict));
    state
        .learn_final(&first, &certificate(Phase::Publish, &first, &[0, 1, 2]))
        .unwrap();
    state.checkpoint(&[first.clone()]).unwrap();
    assert!(!state.signing_permitted(Phase::Reserve, first.tx));
    assert!(!state.signing_permitted(Phase::Publish, first.tx));
    assert_eq!(state.reserve(&rotation), Ok(Outcome::NewIntent));
    // Learning old final evidence must not erase the newer unresolved rotation.
    assert_eq!(
        state.learn_final(&first, &certificate(Phase::Publish, &first, &[0, 1, 2])),
        Ok(Outcome::AlreadyCheckpointed)
    );
    let next = authority_payment(13, issuer(2), &[], 1);
    assert_eq!(state.reserve(&next), Err(Error::CertifiedConflict));
    let before_retry = state.clone();
    assert_eq!(state.reserve(&rotation), Ok(Outcome::ExistingIntent));
    assert_eq!(state.reserve(&first), Ok(Outcome::AlreadyCheckpointed));
    assert_eq!(state, before_retry);
    let mut replay = LocalState::new(context(), 0, &roster()).unwrap();
    replay.reserve(&first).unwrap();
    replay.publish(&first, &rc(&first, &[0, 1, 2])).unwrap();
    replay
        .learn_final(&first, &certificate(Phase::Publish, &first, &[0, 1, 2]))
        .unwrap();
    replay.checkpoint(&[first.clone()]).unwrap();
    replay.reserve(&rotation).unwrap();
    assert_eq!(replay, state);
    assert_eq!(
        replay.authority_reserve_history().get(&issuer(0)),
        Some(&first.tx)
    );
    assert!(replay.checkpoint_spends().is_empty());
}

#[test]
fn authority_rc_supersession_preserves_history_but_contradictory_certificates_halt() {
    let first = authority_payment(10, issuer(0), &[], 1);
    let winner = authority_payment(11, issuer(0), &[], 2);
    for reverse in [false, true] {
        let (a, b) = if reverse {
            (&winner, &first)
        } else {
            (&first, &winner)
        };
        let mut state = LocalState::new(context(), 0, &roster()).unwrap();
        state.reserve(a).unwrap();
        state.publish(b, &rc(b, &[0, 1, 2])).unwrap();
        assert!(!state.signing_permitted(Phase::Reserve, a.tx));
        assert_eq!(
            state.authority_reserve_history().get(&issuer(0)),
            Some(&a.tx)
        );
        let before = state.clone();
        assert_eq!(
            state.publish(b, &rc(b, &[1, 2, 3])),
            Ok(Outcome::ExistingIntent)
        );
        assert_eq!(state, before);
        assert_eq!(
            state.publish(a, &rc(a, &[0, 1, 3])),
            Ok(Outcome::SafetyHalt)
        );
        assert!(state.halted());
        let mut final_conflict = before;
        assert_eq!(
            final_conflict.learn_final(a, &certificate(Phase::Publish, a, &[0, 1, 3])),
            Ok(Outcome::SafetyHalt)
        );
    }
}

#[test]
fn admission_and_same_nonce_checkpoint_conflicts_are_atomic() {
    for claim in [AuthorityClaim::Admission { asset: [90; 32] }, issuer(0)] {
        let first = authority_payment(10, claim, &[], 0);
        let second = authority_payment(11, claim, &[], 0);
        let mut state = LocalState::new(context(), 0, &roster()).unwrap();
        let before = state.clone();
        assert_eq!(
            state.checkpoint(&[first.clone(), second.clone()]),
            Err(Error::AlreadyCheckpointed)
        );
        assert_eq!(state, before);
        state.publish(&first, &rc(&first, &[0, 1, 2])).unwrap();
        assert_eq!(
            state.checkpoint(&[second.clone()]),
            Ok(CheckpointOutcome::AppliedSigningHalted)
        );
        assert_eq!(
            state.authority_checkpoint_owner().get(&claim),
            Some(&second.tx)
        );
        assert!(state.halted());
    }
    // An externally validated evolving registry can commit dependent sequences
    // together; distinct typed claims remain distinct from note nullifiers.
    let mut state = LocalState::new(context(), 0, &roster()).unwrap();
    let first = authority_payment(12, issuer(0), &[], 1);
    let second = authority_payment(13, issuer(1), &[], 0);
    assert_eq!(
        state.checkpoint(&[first, second]),
        Ok(CheckpointOutcome::Applied)
    );
    assert_eq!(state.authority_checkpoint_owner().len(), 2);
}

#[test]
fn recovery_retires_burn_authority_only_after_authenticated_committed_input_conflict() {
    let mut state = LocalState::new(context(), 0, &roster()).unwrap();
    state.enable_recovery(8).unwrap();
    let burn = authority_payment(10, issuer(0), &[1], 0);
    let later_rotation = authority_payment(11, issuer(1), &[], 0);
    let replacement = authority_payment(12, issuer(0), &[], 1);
    let recovery = payment(13, 1, 2);
    state.reserve(&burn).unwrap();
    assert_eq!(state.recover(&burn), Err(Error::InvalidState));
    state.recover(&recovery).unwrap();
    assert_eq!(
        state.reserve(&later_rotation),
        Err(Error::CertifiedConflict)
    );
    assert_eq!(state.reserve(&replacement), Err(Error::ReservationConflict));
    // This entry point requires independent authenticated committed validation;
    // selecting a recovery or learning its certificate alone never frees claims.
    state
        .checkpoint_with_recovery(&[recovery.clone()], &[recovery.tx])
        .unwrap();
    assert_eq!(state.reserve(&replacement), Ok(Outcome::NewIntent));
    assert_eq!(
        state.authority_reserve_history().get(&issuer(0)),
        Some(&burn.tx)
    );
    assert!(!state.signing_permitted(Phase::Reserve, burn.tx));
    assert_eq!(
        state.learn_final(&burn, &certificate(Phase::Publish, &burn, &[0, 1, 2])),
        Ok(Outcome::SafetyHalt)
    );
}
