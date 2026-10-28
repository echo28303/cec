use cec_core::{
    Error, Id,
    certificate::{Certificate, Receipt, Roster, VerifiedCertificate, Vote},
    protocol::{CheckpointOutcome, LocalState, NATIVE_TREE_CAPACITY, Outcome, PaymentFacts},
    wire::{Context, Frame, Phase, Reader, hash, put_bytes},
};
use ed25519_dalek::{Signer, SigningKey};

fn context() -> Context {
    Context {
        network: [1; 32],
        config: [2; 32],
        profile: [3; 32],
    }
}
fn keys(n: usize) -> Vec<SigningKey> {
    (1..=n)
        .map(|i| SigningKey::from_bytes(&[i as u8; 32]))
        .collect()
}
fn roster(n: usize) -> Roster {
    Roster::from_keys(
        &keys(n)
            .iter()
            .map(|key| key.verifying_key().to_bytes())
            .collect::<Vec<_>>(),
    )
    .unwrap()
}
fn payment(tx: u8, a: u8, b: u8) -> PaymentFacts {
    PaymentFacts {
        tx: [tx; 32],
        nullifiers: vec![[a; 32], [b; 32]],
        output_count: 2,
        authority: None,
    }
}
fn signed_votes(phase: Phase, tx: Id, subset: &[usize]) -> Vec<Vote> {
    let c = context();
    let keys = keys(4);
    subset
        .iter()
        .map(|&i| Vote {
            phase,
            tx,
            signer: i as u32,
            signature: keys[i].sign(&c.statement(phase, tx)).to_bytes(),
        })
        .collect()
}
fn certificate(phase: Phase, tx: Id, subset: &[usize]) -> Certificate {
    Certificate::collect(
        &context(),
        &roster(4),
        phase,
        tx,
        &signed_votes(phase, tx, subset),
    )
    .unwrap()
}
fn cert(phase: Phase, p: &PaymentFacts) -> VerifiedCertificate {
    certificate(phase, p.tx, &[0, 1, 2])
        .verify(&context(), &roster(4))
        .unwrap()
}
fn state() -> LocalState {
    let mut state = LocalState::new(context(), 0, &roster(4)).unwrap();
    state.enable_recovery(16).unwrap();
    state
}

#[test]
fn legacy_mode_and_enablement_cannot_silently_change_authority() {
    let mut legacy = LocalState::new(context(), 0, &roster(4)).unwrap();
    assert_eq!(
        legacy.recover(&payment(10, 1, 2)),
        Err(Error::RecoveryGuarded)
    );
    assert_eq!(legacy.enable_recovery(0), Err(Error::InvalidState));
    legacy.reserve(&payment(10, 1, 2)).unwrap();
    assert_eq!(legacy.enable_recovery(16), Err(Error::InvalidState));
    let mut enabled = state();
    enabled.enable_recovery(16).unwrap();
    assert_eq!(enabled.enable_recovery(17), Err(Error::InvalidState));
}

#[test]
fn complete_reserve_without_publish_can_be_fenced_with_no_history_erasure() {
    let mut s = state();
    let old = payment(10, 1, 2);
    let recovery = payment(11, 1, 2);
    s.reserve(&old).unwrap();
    let history = s.reserve_history().clone();
    let rc = cert(Phase::Reserve, &old);
    assert_eq!(s.recover(&recovery), Ok(Outcome::NewIntent));
    assert_eq!(s.recover(&recovery), Ok(Outcome::ExistingIntent));
    assert_eq!(s.recovery_count(), 1);
    assert_eq!(s.reserve_count(), 1);
    assert_eq!(s.reserve_history(), &history);
    assert_eq!(s.reserve(&old), Err(Error::CertifiedConflict));
    assert_eq!(s.publish(&old, &rc), Err(Error::CertifiedConflict));
    assert!(!s.signing_permitted(Phase::Reserve, old.tx));
    assert!(s.signing_permitted(Phase::Recover, recovery.tx));
    let mut restarted = s.clone();
    assert_eq!(restarted.publish(&old, &rc), Err(Error::CertifiedConflict));
    assert_eq!(restarted.recover(&recovery), Ok(Outcome::ExistingIntent));
}

#[test]
fn any_publication_intent_blocks_atomic_recovery_even_without_an_emitted_vote() {
    for second in [false, true] {
        let mut s = state();
        let published = payment(10, 1, 2);
        // publish() models intent persistence, before the adapter signs.
        s.publish(&published, &cert(Phase::Reserve, &published))
            .unwrap();
        let recovery = if second {
            payment(11, 3, 2)
        } else {
            payment(11, 1, 3)
        };
        let before = s.clone();
        assert_eq!(s.recover(&recovery), Err(Error::RecoveryGuarded));
        assert_eq!(s, before);
        assert_eq!(s.recovery_owner().get(&[3; 32]), None);
        assert!(s.clone().recover(&recovery).is_err());
    }
}

#[test]
fn quorum_recovery_supersedes_nonsigner_partial_publish_but_not_a_final_receipt() {
    let old = payment(10, 1, 2);
    let recovery = payment(11, 1, 2);
    let mut nonsigner = state();
    nonsigner
        .publish(&old, &cert(Phase::Reserve, &old))
        .unwrap();
    let owners = nonsigner.certified_owner().clone();
    assert_eq!(
        nonsigner.learn_recovery(&recovery, &cert(Phase::Recover, &recovery)),
        Ok(Outcome::NewIntent)
    );
    assert_eq!(
        nonsigner.learn_recovery(&recovery, &cert(Phase::Recover, &recovery)),
        Ok(Outcome::ExistingIntent)
    );
    assert_eq!(nonsigner.recovery_count(), 0);
    assert!(!nonsigner.signing_permitted(Phase::Publish, old.tx));
    assert_eq!(nonsigner.certified_owner(), &owners);
    assert_eq!(
        nonsigner.checkpoint_with_recovery(&[recovery.clone()], &[recovery.tx]),
        Ok(CheckpointOutcome::Applied)
    );
    assert_eq!(
        nonsigner.publish(&old, &cert(Phase::Reserve, &old)),
        Err(Error::AlreadyCheckpointed)
    );
    assert_eq!(nonsigner.certified_owner(), &owners);
    assert!(!nonsigner.signing_permitted(Phase::Recover, recovery.tx));

    let mut final_known = state();
    final_known
        .learn_final(&old, &cert(Phase::Publish, &old))
        .unwrap();
    assert_eq!(final_known.recover(&recovery), Err(Error::RecoveryGuarded));
    assert_eq!(
        final_known.learn_recovery(&recovery, &cert(Phase::Recover, &recovery)),
        Ok(Outcome::SafetyHalt)
    );
    assert!(final_known.halted());
}

#[test]
fn learned_final_supersedes_only_partial_local_recovery_and_never_certified_recovery() {
    let ordinary = payment(10, 1, 2);
    let recovery = payment(11, 1, 2);
    let mut partial = state();
    partial.recover(&recovery).unwrap();
    assert_eq!(
        partial.learn_final(&ordinary, &cert(Phase::Publish, &ordinary)),
        Ok(Outcome::NewIntent)
    );
    assert!(!partial.signing_permitted(Phase::Recover, recovery.tx));
    assert_eq!(
        partial.checkpoint(&[ordinary.clone()]),
        Ok(CheckpointOutcome::Applied)
    );
    assert!(!partial.signing_permitted(Phase::Recover, recovery.tx));
    let mut certified = state();
    certified
        .learn_recovery(&recovery, &cert(Phase::Recover, &recovery))
        .unwrap();
    assert_eq!(
        certified.learn_final(&ordinary, &cert(Phase::Publish, &ordinary)),
        Ok(Outcome::SafetyHalt)
    );
    assert!(certified.halted());
}

#[test]
fn checkpoint_conflict_retires_only_the_proven_invalid_active_reservation() {
    let mut s = state();
    let loser = payment(10, 1, 2);
    let winner = payment(11, 1, 3);
    let unknown = payment(12, 4, 5);
    s.reserve(&loser).unwrap();
    s.reserve(&unknown).unwrap();
    let history = s.reserve_history().clone();
    s.checkpoint(&[winner.clone()]).unwrap();
    assert_eq!(s.reserve_history(), &history);
    assert_eq!(s.active_reservations().get(&[2; 32]), None);
    assert_eq!(s.active_reservations().get(&[4; 32]), Some(&unknown.tx));
    assert_eq!(s.reserve(&loser), Err(Error::AlreadyCheckpointed));
    assert!(!s.signing_permitted(Phase::Reserve, loser.tx));
    let successor = payment(13, 2, 6);
    assert_eq!(s.reserve(&successor), Ok(Outcome::NewIntent));
    assert_eq!(s.reserve_history().get(&[2; 32]), Some(&loser.tx));
    assert_eq!(s.active_reservations().get(&[2; 32]), Some(&successor.tx));
    assert_eq!(
        s.reserve(&payment(14, 4, 7)),
        Err(Error::ReservationConflict)
    );
    // A second proven conflict retires the later exclusion without replacing
    // the first historical vote for this survivor.
    s.checkpoint(&[payment(15, 6, 8)]).unwrap();
    assert_eq!(s.reserve(&payment(16, 2, 9)), Ok(Outcome::NewIntent));
    assert_eq!(s.reserve_history().get(&[2; 32]), Some(&loser.tx));
    assert_eq!(s.reserve_count(), 4);
}

#[test]
fn accumulated_invalidated_partial_publish_owners_leave_survivor_quorum_eligible() {
    for recovery_successor in [false, true] {
        let mut nodes = (0..4).map(|_| state()).collect::<Vec<_>>();
        let p1 = payment(10, 1, 2); // {A,B}, partial publisher 0
        let r1 = payment(11, 1, 3); // quorum recovery {A,C}
        let p2 = payment(12, 2, 4); // {B,D}, partial publisher 1
        let r2 = payment(13, 4, 5); // quorum recovery {D,E}
        let successor = payment(14, 2, 6); // untouched survivor B

        for node in &mut nodes {
            node.reserve(&p1).unwrap();
        }
        nodes[0].publish(&p1, &cert(Phase::Reserve, &p1)).unwrap();
        assert_eq!(nodes[0].recover(&r1), Err(Error::RecoveryGuarded));
        for node in &mut nodes[1..] {
            node.recover(&r1).unwrap();
        }
        let q1 = certificate(Phase::Recover, r1.tx, &[1, 2, 3])
            .verify(&context(), &roster(4))
            .unwrap();
        for node in &mut nodes {
            node.learn_recovery(&r1, &q1).unwrap();
            assert_eq!(
                node.checkpoint_with_recovery(&[r1.clone()], &[r1.tx]),
                Ok(CheckpointOutcome::Applied)
            );
            // P1 remains in history, but is permanently invalid through A.
            assert!(!node.signing_permitted(Phase::Reserve, p1.tx));
            node.reserve(&p2).unwrap();
        }
        nodes[1].publish(&p2, &cert(Phase::Reserve, &p2)).unwrap();
        assert_eq!(nodes[1].recover(&r2), Err(Error::RecoveryGuarded));
        for index in [0, 2, 3] {
            nodes[index].recover(&r2).unwrap();
        }
        let q2 = certificate(Phase::Recover, r2.tx, &[0, 2, 3])
            .verify(&context(), &roster(4))
            .unwrap();
        for node in &mut nodes {
            node.learn_recovery(&r2, &q2).unwrap();
            assert_eq!(
                node.checkpoint_with_recovery(&[r2.clone()], &[r2.tx]),
                Ok(CheckpointOutcome::Applied)
            );
            assert_eq!(node.reserve_history().get(&[2; 32]), Some(&p1.tx));
            assert_eq!(node.reserve_count(), 2);
            assert_eq!(
                node.publish(&p1, &cert(Phase::Reserve, &p1)),
                Err(Error::AlreadyCheckpointed)
            );
            assert_eq!(
                node.publish(&p2, &cert(Phase::Reserve, &p2)),
                Err(Error::AlreadyCheckpointed)
            );
            assert!(!node.signing_permitted(Phase::Publish, p1.tx));
            assert!(!node.signing_permitted(Phase::Publish, p2.tx));
            assert!(!node.halted());
        }
        if recovery_successor {
            for node in &mut nodes {
                assert_eq!(node.recover(&successor), Ok(Outcome::NewIntent));
                assert!(node.signing_permitted(Phase::Recover, successor.tx));
            }
            let q3 = cert(Phase::Recover, &successor);
            for node in &mut nodes {
                node.learn_recovery(&successor, &q3).unwrap();
                assert_eq!(
                    node.checkpoint_with_recovery(&[successor.clone()], &[successor.tx]),
                    Ok(CheckpointOutcome::Applied)
                );
            }
        } else {
            for node in &mut nodes {
                assert_eq!(node.reserve(&successor), Ok(Outcome::NewIntent));
                assert_eq!(
                    node.publish(&successor, &cert(Phase::Reserve, &successor)),
                    Ok(Outcome::NewIntent)
                );
                assert_eq!(
                    node.learn_final(&successor, &cert(Phase::Publish, &successor)),
                    Ok(Outcome::NewIntent)
                );
                assert_eq!(
                    node.checkpoint(&[successor.clone()]),
                    Ok(CheckpointOutcome::Applied)
                );
                assert_eq!(node.reserve_count(), 3);
            }
        }
        // Full old final evidence is still a contradiction, independently of
        // the retired partial-owner indexes and any newer owner on survivor B.
        for node in &nodes {
            let mut contradictory = node.clone();
            assert_eq!(
                contradictory.learn_final(&p1, &cert(Phase::Publish, &p1)),
                Ok(Outcome::SafetyHalt)
            );
            assert!(contradictory.halted());
        }
    }
}

#[test]
fn accumulated_invalidated_partial_recover_fences_can_reindex_only_after_checkpoint() {
    let mut nodes = (0..4).map(|_| state()).collect::<Vec<_>>();
    let partial1 = payment(10, 1, 2);
    let winner1 = payment(11, 1, 3);
    let partial2 = payment(12, 2, 4);
    let winner2 = payment(13, 4, 5);
    let successor = payment(14, 2, 6);
    nodes[0].recover(&partial1).unwrap();
    for node in &mut nodes[1..] {
        node.recover(&winner1).unwrap();
    }
    let q1 = certificate(Phase::Recover, winner1.tx, &[1, 2, 3])
        .verify(&context(), &roster(4))
        .unwrap();
    for node in &mut nodes {
        node.learn_recovery(&winner1, &q1).unwrap();
    }
    assert_eq!(nodes[0].recover(&partial2), Err(Error::RecoveryGuarded));
    assert_eq!(nodes[0].recover(&winner1), Err(Error::RecoveryGuarded));
    for node in &mut nodes {
        node.checkpoint_with_recovery(&[winner1.clone()], &[winner1.tx])
            .unwrap();
    }
    nodes[1].recover(&partial2).unwrap();
    for index in [0, 2, 3] {
        nodes[index].recover(&winner2).unwrap();
    }
    let q2 = certificate(Phase::Recover, winner2.tx, &[0, 2, 3])
        .verify(&context(), &roster(4))
        .unwrap();
    for node in &mut nodes {
        node.learn_recovery(&winner2, &q2).unwrap();
        node.checkpoint_with_recovery(&[winner2.clone()], &[winner2.tx])
            .unwrap();
    }
    for node in &mut nodes {
        let count = node.recovery_count();
        assert_eq!(node.recover(&successor), Ok(Outcome::NewIntent));
        assert_eq!(node.recovery_count(), count + 1);
        assert!(node.signing_permitted(Phase::Recover, successor.tx));
        assert!(!node.signing_permitted(Phase::Recover, partial1.tx));
        assert!(!node.signing_permitted(Phase::Recover, partial2.tx));
        assert_eq!(node.recover(&partial1), Err(Error::AlreadyCheckpointed));
        assert_eq!(node.recover(&partial2), Err(Error::AlreadyCheckpointed));
    }
    let q3 = cert(Phase::Recover, &successor);
    for node in &mut nodes {
        node.learn_recovery(&successor, &q3).unwrap();
        assert_eq!(
            node.checkpoint_with_recovery(&[successor.clone()], &[successor.tx]),
            Ok(CheckpointOutcome::Applied)
        );
        assert!(!node.halted());
    }
}

#[test]
fn partitioned_recovery_requires_quorum_then_exact_candidate_converges_after_rejoin() {
    let mut bytes = context().header(1).to_vec();
    bytes[114] = 2;
    bytes.extend_from_slice(b"synthetic monetary body; certificate/model test only");
    let candidate = PaymentFacts {
        tx: hash("TX-ID", &[&bytes]).unwrap(),
        nullifiers: vec![[1; 32], [2; 32]],
        output_count: 2,
        authority: None,
    };
    let mut nodes = (0..4).map(|_| state()).collect::<Vec<_>>();
    for node in &mut nodes[..2] {
        node.recover(&candidate).unwrap();
    }
    let before = nodes.clone();
    let minority = signed_votes(Phase::Recover, candidate.tx, &[0, 1]);
    assert!(
        Certificate::collect(
            &context(),
            &roster(4),
            Phase::Recover,
            candidate.tx,
            &minority
        )
        .is_err()
    );
    // No elapsed-time operation exists in this model. Retained restart state
    // and exact retries preserve the same fences and counters without quorum.
    for node in &mut nodes[..2] {
        assert_eq!(node.recover(&candidate), Ok(Outcome::ExistingIntent));
        assert_eq!(
            node.reserve(&payment(20, 1, 3)),
            Err(Error::CertifiedConflict)
        );
    }
    assert_eq!(nodes, before);
    nodes[2].recover(&candidate).unwrap();
    let quorum = certificate(Phase::Recover, candidate.tx, &[0, 1, 2]);
    let receipt = Receipt::encode_recovery(&bytes, &quorum).unwrap();
    let finality = Receipt::decode(&receipt, &context(), &roster(4), 1024).unwrap();
    assert!(finality.is_recovery());
    for node in &mut nodes {
        node.learn_recovery(&candidate, &finality.reserve).unwrap();
        assert_eq!(
            node.checkpoint_with_recovery(&[candidate.clone()], &[candidate.tx]),
            Ok(CheckpointOutcome::Applied)
        );
        assert_eq!(node.recover(&candidate), Ok(Outcome::AlreadyCheckpointed));
        assert_eq!(node.checkpoint_spends().get(&[1; 32]), Some(&candidate.tx));
        assert_eq!(node.checkpoint_spends().get(&[2; 32]), Some(&candidate.tx));
        assert!(!node.signing_permitted(Phase::Recover, candidate.tx));
    }
}

#[test]
fn recovery_candidate_selection_and_certificate_conflicts_are_atomic() {
    let mut s = state();
    let first = payment(10, 1, 2);
    let second = payment(11, 3, 2);
    s.recover(&first).unwrap();
    let before = s.clone();
    assert_eq!(s.recover(&second), Err(Error::RecoveryGuarded));
    assert_eq!(s, before);
    assert_eq!(s.recovery_owner().get(&[3; 32]), None);
    // A nonsigner's partial candidate does not constitute finality.
    assert_eq!(
        s.learn_recovery(&second, &cert(Phase::Recover, &second)),
        Ok(Outcome::NewIntent)
    );
    assert!(!s.signing_permitted(Phase::Recover, first.tx));
    let after_learning = s.clone();
    assert_eq!(s.recover(&second), Err(Error::RecoveryGuarded));
    assert_eq!(s, after_learning);
    assert!(!s.signing_permitted(Phase::Recover, second.tx));
    let mut committed = s.clone();
    assert_eq!(
        committed.checkpoint_with_recovery(&[second.clone()], &[second.tx]),
        Ok(CheckpointOutcome::Applied)
    );
    assert_eq!(
        s.learn_recovery(&first, &cert(Phase::Recover, &first)),
        Ok(Outcome::SafetyHalt)
    );
}

#[test]
fn capacity_and_recovery_quotas_are_lifetime_but_replay_is_free() {
    let mut s = LocalState::new(context(), NATIVE_TREE_CAPACITY - 8, &roster(4)).unwrap();
    s.enable_recovery(8).unwrap();
    assert_eq!(s.budget(), 2);
    let r = payment(10, 1, 2);
    s.recover(&r).unwrap();
    assert_eq!(s.recover(&r), Ok(Outcome::ExistingIntent));
    assert_eq!(s.reserve(&payment(11, 3, 4)), Err(Error::CapacityExhausted));
    assert_eq!(s.recover(&payment(12, 5, 6)), Err(Error::CapacityExhausted));
    s.checkpoint_with_recovery(&[r.clone()], &[r.tx]).unwrap();
    assert_eq!(s.recovery_count(), 1);
    assert_eq!(s.recover(&payment(12, 5, 6)), Err(Error::CapacityExhausted));
    let mut quota = LocalState::new(context(), 0, &roster(4)).unwrap();
    quota.enable_recovery(1).unwrap();
    quota.recover(&r).unwrap();
    assert_eq!(
        quota.recover(&payment(12, 5, 6)),
        Err(Error::CapacityExhausted)
    );
    assert_eq!(quota.reserve(&payment(11, 3, 4)), Ok(Outcome::NewIntent));
}

#[test]
fn configured_2048_recovery_limit_survives_retained_state_and_refuses_the_next_intent() {
    fn indexed(role: u8, index: u32) -> Id {
        let mut id = [0; 32];
        id[0] = role;
        id[1..5].copy_from_slice(&index.to_le_bytes());
        id
    }
    fn request(index: u32) -> PaymentFacts {
        PaymentFacts {
            tx: indexed(1, index),
            nullifiers: vec![indexed(2, index * 2), indexed(2, index * 2 + 1)],
            output_count: 2,
            authority: None,
        }
    }
    let mut s = LocalState::new(context(), 0, &roster(4)).unwrap();
    s.enable_recovery(2048).unwrap();
    for index in 0..2048 {
        assert_eq!(s.recover(&request(index)), Ok(Outcome::NewIntent));
    }
    assert_eq!(s.recovery_count(), 2048);
    let mut retained = s.clone();
    assert_eq!(retained.recover(&request(0)), Ok(Outcome::ExistingIntent));
    assert_eq!(
        retained.recover(&request(2048)),
        Err(Error::CapacityExhausted)
    );
    assert_eq!(retained, s);
    retained
        .checkpoint_with_recovery(&[request(0)], &[request(0).tx])
        .unwrap();
    assert_eq!(
        retained.recover(&request(2048)),
        Err(Error::CapacityExhausted)
    );
    assert_eq!(retained.recovery_count(), 2048);
}

#[test]
fn malformed_context_phase_and_checkpoint_labels_cannot_change_state() {
    let mut s = state();
    s.reserve(&payment(20, 5, 6)).unwrap();
    let r = payment(10, 1, 2);
    let before = s.clone();
    assert_eq!(
        s.learn_recovery(&r, &cert(Phase::Reserve, &r)),
        Err(Error::InvalidCertificate)
    );
    assert_eq!(
        s.learn_final(&r, &cert(Phase::Recover, &r)),
        Err(Error::InvalidCertificate)
    );
    assert_eq!(
        s.learn_recovery(&r, &cert(Phase::Recover, &payment(11, 1, 2))),
        Err(Error::InvalidCertificate)
    );
    for field in 0..3 {
        let mut wrong = context();
        match field {
            0 => wrong.network = [9; 32],
            1 => wrong.config = [9; 32],
            _ => wrong.profile = [9; 32],
        }
        let mut other = LocalState::new(wrong, 0, &roster(4)).unwrap();
        other.enable_recovery(16).unwrap();
        other.reserve(&payment(20, 5, 6)).unwrap();
        let retained = other.clone();
        assert_eq!(
            other.learn_recovery(&r, &cert(Phase::Recover, &r)),
            Err(Error::InvalidCertificate)
        );
        assert_eq!(other, retained);
    }
    assert_eq!(
        s.checkpoint_with_recovery(&[r.clone()], &[[11; 32]]),
        Err(Error::InvalidState)
    );
    assert_eq!(
        s.checkpoint_with_recovery(&[r.clone()], &[r.tx, r.tx]),
        Err(Error::InvalidState)
    );
    assert_eq!(s, before);
}

#[test]
fn every_honest_signer_order_excludes_coexisting_publish_and_recover_quorums() {
    let old = payment(10, 1, 2);
    let recovered = payment(11, 1, 3);
    let rc = cert(Phase::Reserve, &old);
    for first_orders in 0..8 {
        // One Byzantine participant may sign both. Exhaust every honest order.
        let mut published = 1;
        let mut recoveries = 1;
        for signer in 0..3 {
            let mut s = state();
            if first_orders & (1 << signer) == 0 {
                s.publish(&old, &rc).unwrap();
                assert_eq!(s.clone().recover(&recovered), Err(Error::RecoveryGuarded));
                published += 1;
            } else {
                s.recover(&recovered).unwrap();
                assert_eq!(s.clone().publish(&old, &rc), Err(Error::CertifiedConflict));
                recoveries += 1;
            }
        }
        assert!(published < 3 || recoveries < 3);
    }
    for n in [4, 7, 9] {
        let r = roster(n);
        for a in 0usize..1usize << n {
            if (a.count_ones() as usize) < r.quorum() {
                continue;
            }
            for b in 0usize..1usize << n {
                if (b.count_ones() as usize) >= r.quorum() {
                    assert!(((a & b).count_ones() as usize) > r.faults());
                }
            }
        }
    }
}

#[test]
fn recovery_receipt_has_one_identical_certificate_and_strict_kind_domain() {
    let c = context();
    let roster = roster(4);
    let mut payment = c.header(1).to_vec();
    payment[114] = 2;
    payment.extend_from_slice(b"explicit synthetic native body; framing only");
    let tx = hash("TX-ID", &[&payment]).unwrap();
    let recovery = certificate(Phase::Recover, tx, &[0, 1, 2]);
    let raw = Receipt::encode_recovery(&payment, &recovery).unwrap();
    let parsed = Receipt::decode(&raw, &c, &roster, 1024).unwrap();
    assert!(parsed.is_recovery());
    let variant = certificate(Phase::Recover, tx, &[1, 2, 3]);
    let mixed = Receipt::encode(&payment, &recovery, &variant).unwrap();
    assert!(Receipt::decode(&mixed, &c, &roster, 1024).is_err());
    let reserve = certificate(Phase::Reserve, tx, &[0, 1, 2]);
    let publish = certificate(Phase::Publish, tx, &[0, 1, 2]);
    assert!(
        Receipt::decode(
            &Receipt::encode(&payment, &reserve, &publish).unwrap(),
            &c,
            &roster,
            1024
        )
        .is_err()
    );
    for invalid_kind in [0, 1, 3, 255] {
        let mut wrong = payment.clone();
        wrong[114] = invalid_kind;
        let id = hash("TX-ID", &[&wrong]).unwrap();
        let cert = certificate(Phase::Recover, id, &[0, 1, 2]);
        let raw = Receipt::encode(&wrong, &cert, &cert).unwrap();
        assert!(Receipt::decode(&raw, &c, &roster, 1024).is_err());
    }
    for end in 0..raw.len() {
        assert!(Receipt::decode(&raw[..end], &c, &roster, 1024).is_err());
    }
}

#[test]
fn recovery_peer_frames_and_headers_are_exactly_bounded() {
    let c = context();
    let mut header = c.header(1);
    header[114] = 2;
    assert!(
        c.check_header_for(&mut Reader::new(&header, header.len()).unwrap(), 1, 2)
            .is_ok()
    );
    assert!(
        c.check_header(&mut Reader::new(&header, header.len()).unwrap(), 1)
            .is_err()
    );
    let original = header;
    for (offset, error) in [
        (2, Error::WrongNetwork),
        (34, Error::WrongNetwork),
        (66, Error::WrongProfile),
        (98, Error::WrongEpoch),
    ] {
        let mut wrong = original;
        wrong[offset] ^= 1;
        assert_eq!(
            c.check_header_for(&mut Reader::new(&wrong, wrong.len()).unwrap(), 1, 2),
            Err(error)
        );
        assert_eq!(header, original);
    }
    for kind in [0, 3, 255] {
        assert!(
            c.check_header_for(&mut Reader::new(&header, header.len()).unwrap(), 1, kind)
                .is_err()
        );
    }
    // The current acknowledgement/reference frames (13/14) are accepted along
    // with recovery frames; the next unassigned type remains refused.
    for ty in [11, 12, 13, 14, 15] {
        let mut body = vec![0, 0, ty];
        body.extend(c.network);
        body.extend(c.config);
        body.extend([0; 16]);
        let mut raw = vec![];
        put_bytes(&mut raw, &body).unwrap();
        assert_eq!(Frame::decode(&raw, &c, 1024).is_ok(), ty <= 14);
    }
    assert_eq!(Phase::try_from(3), Ok(Phase::Recover));
    assert_eq!(Phase::try_from(4), Err(Error::Malformed));
}
