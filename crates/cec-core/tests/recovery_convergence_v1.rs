//! Historical recovery-v1 C01 counterexample at the production transition layer.
//!
//! PaymentFacts are component fixtures, not natively verified monetary payments.
//! LocalState models durable admission before signing; retaining/cloning it models
//! an original-state reopen. This test performs no disk I/O, native message
//! partition, checkpoint-engine execution, or monetary-successor verification.
//! All votes, including the predecessor Reserve certificate, use genuine strict
//! Ed25519 signatures generated only after the corresponding admitted intent.

use cec_core::{
    Error, Id,
    certificate::{Certificate, Roster, Vote},
    protocol::{LocalState, Outcome, PaymentFacts},
    wire::{Context, Phase},
};
use ed25519_dalek::{Signer, SigningKey};

fn admitted_vote(
    context: &Context,
    roster: &Roster,
    state: &LocalState,
    key: &SigningKey,
    signer: usize,
    phase: Phase,
    tx: Id,
) -> Vote {
    assert!(state.signing_permitted(phase, tx));
    let vote = Vote {
        phase,
        tx,
        signer: signer as u32,
        signature: key.sign(&context.statement(phase, tx)).to_bytes(),
    };
    roster.verify_vote(context, &vote).unwrap();
    vote
}

#[test]
fn reachable_v1_two_publish_two_recover_split_stays_stalled_after_healing_and_retention() {
    let context = Context {
        network: [71; 32],
        config: [72; 32],
        profile: [73; 32],
    };
    // Disposable fixture keys; every participant follows the honest v1 rules.
    let keys = (81..85)
        .map(|byte| SigningKey::from_bytes(&[byte; 32]))
        .collect::<Vec<_>>();
    let roster = Roster::from_keys(
        &keys
            .iter()
            .map(|key| key.verifying_key().to_bytes())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert_eq!(roster.len(), 4);
    assert_eq!(roster.quorum(), 3);
    assert_eq!(roster.faults(), 1);
    let original = PaymentFacts {
        tx: [91; 32],
        nullifiers: vec![[101; 32], [102; 32]],
        output_count: 2,
        authority: None,
    };
    let recovery = PaymentFacts {
        tx: [92; 32],
        nullifiers: original.nullifiers.clone(),
        output_count: 2,
        authority: None,
    };
    let mut states = (0..roster.len())
        .map(|_| {
            let mut state = LocalState::new(context, 0, &roster).unwrap();
            state.enable_recovery(16).unwrap();
            state
        })
        .collect::<Vec<_>>();

    // Reach the predecessor through actual Reserve admission at a quorum.
    // In particular validator 2 reserves P before choosing overlapping R.
    let mut reserve_votes = Vec::new();
    for signer in 0..roster.quorum() {
        assert_eq!(states[signer].reserve(&original), Ok(Outcome::NewIntent));
        reserve_votes.push(admitted_vote(
            &context,
            &roster,
            &states[signer],
            &keys[signer],
            signer,
            Phase::Reserve,
            original.tx,
        ));
    }
    let reserve_certificate = Certificate::collect(
        &context,
        &roster,
        Phase::Reserve,
        original.tx,
        &reserve_votes,
    )
    .unwrap()
    .verify(&context, &roster)
    .unwrap();

    // Disrupted delivery: only 0 and 1 admit Publish, while 2 and 3 admit
    // Recover. Each transition records its exclusion before its vote is made.
    let mut publish_votes = Vec::new();
    let mut recover_votes = Vec::new();
    for signer in 0..roster.len() {
        let phase = if signer < 2 {
            assert_eq!(
                states[signer].publish(&original, &reserve_certificate),
                Ok(Outcome::NewIntent)
            );
            Phase::Publish
        } else {
            assert_eq!(states[signer].recover(&recovery), Ok(Outcome::NewIntent));
            Phase::Recover
        };
        let vote = admitted_vote(
            &context,
            &roster,
            &states[signer],
            &keys[signer],
            signer,
            phase,
            if signer < 2 { original.tx } else { recovery.tx },
        );
        if signer < 2 {
            publish_votes.push(vote);
        } else {
            recover_votes.push(vote);
        }
    }
    let retained_split = states.clone();
    let reserve_histories = states
        .iter()
        .map(|state| state.reserve_history().clone())
        .collect::<Vec<_>>();

    // Healing gives every intact honest signer every candidate and the genuine
    // Reserve certificate. Alternate delivery order, then repeat after a full
    // retained-state clone. Exact retries contribute no additional signer.
    for reopen in [false, true] {
        if reopen {
            states = states.clone();
        }
        for round in 0..8 {
            let delivery_order = if round % 2 == 0 {
                vec![0, 1, 2, 3]
            } else {
                vec![3, 2, 1, 0]
            };
            for signer in delivery_order {
                let before = states[signer].clone();
                if signer < 2 {
                    assert_eq!(
                        states[signer].publish(&original, &reserve_certificate),
                        Ok(Outcome::ExistingIntent)
                    );
                    assert_eq!(
                        states[signer].recover(&recovery),
                        Err(Error::RecoveryGuarded)
                    );
                    assert!(!states[signer].signing_permitted(Phase::Recover, recovery.tx));
                    assert_eq!(
                        admitted_vote(
                            &context,
                            &roster,
                            &states[signer],
                            &keys[signer],
                            signer,
                            Phase::Publish,
                            original.tx,
                        ),
                        publish_votes[signer]
                    );
                } else {
                    assert_eq!(
                        states[signer].recover(&recovery),
                        Ok(Outcome::ExistingIntent)
                    );
                    assert_eq!(
                        states[signer].publish(&original, &reserve_certificate),
                        Err(Error::CertifiedConflict)
                    );
                    assert!(!states[signer].signing_permitted(Phase::Publish, original.tx));
                    assert_eq!(
                        states[signer].reserve(&original),
                        Err(Error::CertifiedConflict)
                    );
                    assert_eq!(
                        admitted_vote(
                            &context,
                            &roster,
                            &states[signer],
                            &keys[signer],
                            signer,
                            Phase::Recover,
                            recovery.tx,
                        ),
                        recover_votes[signer - 2]
                    );
                }
                assert_eq!(states[signer], before);
                assert_eq!(states[signer].reserve_history(), &reserve_histories[signer]);
                assert!(states[signer].checkpoint_spends().is_empty());
                assert!(!states[signer].halted());
            }
            assert_eq!(publish_votes.len(), 2);
            assert_eq!(recover_votes.len(), 2);
            assert!(publish_votes.len() < roster.quorum());
            assert!(recover_votes.len() < roster.quorum());
            assert_eq!(
                Certificate::collect(
                    &context,
                    &roster,
                    Phase::Publish,
                    original.tx,
                    &publish_votes,
                ),
                Err(Error::InvalidCertificate)
            );
            assert_eq!(
                Certificate::collect(
                    &context,
                    &roster,
                    Phase::Recover,
                    recovery.tx,
                    &recover_votes,
                ),
                Err(Error::InvalidCertificate)
            );
            assert_eq!(states, retained_split);
        }
    }
    // Reserve history is evidence, not a permanent ban on admitting recovery.
    // Its signatures still authenticate the real predecessor after the split.
    reserve_certificate
        .certificate()
        .verify(&context, &roster)
        .unwrap();
    assert_eq!(states[2].reserve_count(), 1);
    assert_eq!(states[2].recovery_count(), 1);
    assert_eq!(states[3].reserve_count(), 0);
    assert_eq!(states[3].recovery_count(), 1);
}
