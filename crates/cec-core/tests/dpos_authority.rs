//! Real signatures over protocol fixtures; no monetary/native acceptance claim.
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Roster, Vote},
    protocol::{LocalState, Outcome, PaymentFacts},
    recovery_v2::{Control, Report, Seal},
    wire::{Context, Phase, hash},
};
use ed25519_dalek::{Signer, SigningKey};

fn context() -> Context {
    Context {
        network: [1; 32],
        config: [2; 32],
        profile: [3; 32],
    }
}
fn signing_keys() -> Vec<SigningKey> {
    (11..15)
        .map(|seed| SigningKey::from_bytes(&[seed; 32]))
        .collect()
}
fn roster(keys: &[SigningKey], powers: &[u64], height: u64, snapshot: u8) -> Roster {
    Roster::from_weighted_keys(
        &keys
            .iter()
            .zip(powers)
            .map(|(key, power)| (key.verifying_key().to_bytes(), *power))
            .collect::<Vec<_>>(),
        height,
        [snapshot; 32],
    )
    .unwrap()
}
fn vote(roster: &Roster, key: &SigningKey, signer: u32, phase: Phase, tx: [u8; 32]) -> Vote {
    Vote {
        phase,
        tx,
        signer,
        signature: key
            .sign(&roster.statement(&context(), phase, tx))
            .to_bytes(),
    }
}
fn certificate(roster: &Roster, key: &SigningKey, phase: Phase, tx: [u8; 32]) -> Certificate {
    Certificate::collect(
        &context(),
        roster,
        phase,
        tx,
        &[vote(roster, key, 0, phase, tx)],
    )
    .unwrap()
}

#[test]
fn weighted_quorum_is_strict_and_binds_same_keys_to_original_snapshot() {
    let keys = signing_keys();
    let first = roster(&keys, &[7, 2, 1, 0], 1, 4);
    let next = roster(&keys, &[8, 2, 1, 0], 242, 5);
    let tx = [9; 32];
    let cert = certificate(&first, &keys[0], Phase::Reserve, tx);
    let raw = cert.encode().unwrap();
    assert_eq!(
        Certificate::authority_tag_from_bytes(&raw).unwrap(),
        first.authority_tag()
    );
    cert.verify(&context(), &first).unwrap();
    cert.verify(&context(), &first).unwrap(); // Actual positive-cache reuse.
    assert!(cert.verify(&context(), &next).is_err());
    assert!(Certificate::decode(&raw, &next).is_err());
    assert!(
        next.verify_vote(&context(), &vote(&first, &keys[0], 0, Phase::Reserve, tx))
            .is_err()
    );
    assert!(
        first
            .verify_vote(&context(), &vote(&first, &keys[3], 3, Phase::Reserve, tx))
            .is_err()
    );
    assert!(
        Certificate::collect(
            &context(),
            &first,
            Phase::Reserve,
            tx,
            &[
                vote(&first, &keys[1], 1, Phase::Reserve, tx),
                vote(&first, &keys[2], 2, Phase::Reserve, tx),
            ]
        )
        .is_err()
    );
    let exact_two_thirds = roster(&keys, &[6, 2, 1, 0], 1, 6);
    assert!(
        Certificate::collect(
            &context(),
            &exact_two_thirds,
            Phase::Reserve,
            tx,
            &[vote(&exact_two_thirds, &keys[0], 0, Phase::Reserve, tx)]
        )
        .is_err()
    );
}

#[test]
fn transition_preserves_private_signing_history_halt_and_obligations() {
    let keys = signing_keys();
    let first = roster(&keys, &[7, 0, 0, 0], 1, 4);
    let next = roster(&keys, &[8, 0, 0, 0], 242, 5);
    let mut state = LocalState::new(context(), 0, &first).unwrap();
    let payment = PaymentFacts {
        tx: [9; 32],
        nullifiers: vec![[10; 32]],
        authority: None,
        output_count: 1,
    };
    assert_eq!(state.reserve(&payment).unwrap(), Outcome::NewIntent);
    let rc = certificate(&first, &keys[0], Phase::Reserve, payment.tx)
        .verify(&context(), &first)
        .unwrap();
    state.publish(&payment, &rc).unwrap();
    let conflict = PaymentFacts {
        tx: [20; 32],
        ..payment.clone()
    };
    let conflict_pc = certificate(&first, &keys[0], Phase::Publish, conflict.tx)
        .verify(&context(), &first)
        .unwrap();
    assert_eq!(
        state.learn_final(&conflict, &conflict_pc).unwrap(),
        Outcome::SafetyHalt
    );
    let obligations = (
        state.reserve_count(),
        state.obligated_leaves(),
        state.budget(),
        state.reserve_history().clone(),
        state.active_reservations().clone(),
    );
    state.transition_authority(&next).unwrap();
    assert!(state.halted());
    assert_eq!(
        obligations,
        (
            state.reserve_count(),
            state.obligated_leaves(),
            state.budget(),
            state.reserve_history().clone(),
            state.active_reservations().clone()
        )
    );
    assert_eq!(
        state.signing_authority(Phase::Reserve, payment.tx).unwrap(),
        first.authority_tag()
    );
    assert_eq!(
        state.signing_authority(Phase::Publish, payment.tx).unwrap(),
        first.authority_tag()
    );
    assert!(state.transition_authority(&first).is_err());
    let mut changed = signing_keys();
    changed[0] = SigningKey::from_bytes(&[99; 32]);
    assert!(
        state
            .transition_authority(&roster(&changed, &[9, 0, 0, 0], 243, 6))
            .is_err()
    );
}

#[test]
fn receipt_resolves_both_original_snapshots_and_ordinary_bytes_remain_untagged() {
    let keys = signing_keys();
    let first = roster(&keys, &[7, 0, 0, 0], 1, 4);
    let next = roster(&keys, &[8, 0, 0, 0], 242, 5);
    let payment = context().header(0).to_vec();
    let tx = hash("TX-ID", &[&payment]).unwrap();
    let rc = certificate(&first, &keys[0], Phase::Reserve, tx);
    let pc = certificate(&next, &keys[0], Phase::Publish, tx);
    let raw = Receipt::encode(&payment, &rc, &pc).unwrap();
    assert!(
        Receipt::decode_selected(&raw, &context(), &next, 1024, ReceiptProfile::Legacy).is_err()
    );
    Receipt::decode_selected_resolved(
        &raw,
        &context(),
        &next,
        1024,
        ReceiptProfile::Legacy,
        |tag| {
            if first.authority_tag() == Some(tag) {
                Ok(first.clone())
            } else if next.authority_tag() == Some(tag) {
                Ok(next.clone())
            } else {
                Err(cec_core::Error::InvalidRoster)
            }
        },
    )
    .unwrap();
    let legacy = Roster::from_keys(&[keys[0].verifying_key().to_bytes()]).unwrap();
    let old = certificate(&legacy, &keys[0], Phase::Reserve, tx);
    assert_eq!(old.encode().unwrap()[0], Phase::Reserve as u8);
    assert!(old.authority_tag().is_none());
    assert!(old.verify(&context(), &first).is_err());
}

#[test]
fn authenticated_input_only_effects_reserve_real_nullifiers_and_zero_leaves() {
    let keys = signing_keys();
    let selected = roster(&keys, &[7, 0, 0, 0], 1, 4);
    let mut state = LocalState::new(context(), 0, &selected).unwrap();
    let payment = PaymentFacts {
        tx: [9; 32],
        nullifiers: vec![[10; 32]],
        authority: None,
        output_count: 0,
    };
    assert_eq!(state.reserve(&payment).unwrap(), Outcome::NewIntent);
    assert_eq!(state.obligated_leaves(), 0);
    assert_eq!(
        state.active_reservations().get(&payment.nullifiers[0]),
        Some(&payment.tx)
    );
    let rc = certificate(&selected, &keys[0], Phase::Reserve, payment.tx)
        .verify(&context(), &selected)
        .unwrap();
    assert_eq!(state.publish(&payment, &rc).unwrap(), Outcome::NewIntent);
    assert_eq!(state.obligated_leaves(), 0);
    assert!(
        state
            .reserve(&PaymentFacts {
                tx: [11; 32],
                ..payment.clone()
            })
            .is_err()
    );
    assert!(
        state
            .reserve(&PaymentFacts {
                tx: [12; 32],
                nullifiers: vec![],
                ..payment
            })
            .is_err()
    );
}

#[test]
fn untagged_recovery_reports_and_controls_are_not_i5_authority() {
    let keys = signing_keys();
    let weighted = roster(&keys, &[7, 0, 0, 0], 1, 4);
    let mut report = Report {
        context: context(),
        seal_id: [8; 32],
        seal_height: 1,
        scope: vec![[9; 32]],
        signer: 0,
        candidates: vec![],
        signature: [0; 64],
    };
    report.signature = keys[0].sign(&report.statement().unwrap()).to_bytes();
    let ordinary = Roster::from_keys(
        &keys
            .iter()
            .map(|key| key.verifying_key().to_bytes())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    report.verify(&context(), &ordinary).unwrap();
    assert!(report.verify(&context(), &weighted).is_err());
    let mut recovery_payment = context().header(0).to_vec();
    recovery_payment[114] = 2;
    let seal = Seal {
        context: context(),
        payment: recovery_payment,
    };
    let raw = seal.encode_entry().unwrap();
    assert!(Control::decode_entry(&raw, &context(), &weighted, 1024, 4096).is_err());
}

fn subset_certificate(
    roster: &Roster,
    keys: &[SigningKey],
    signers: &[u32],
    phase: Phase,
    tx: [u8; 32],
) -> cec_core::Result<Certificate> {
    Certificate::collect(
        &context(),
        roster,
        phase,
        tx,
        &signers
            .iter()
            .map(|&index| vote(roster, &keys[index as usize], index, phase, tx))
            .collect::<Vec<_>>(),
    )
}

#[test]
fn p3_genuine_weighted_quorums_and_full_authority_vector_refusals() {
    let keys = signing_keys();
    let tx = [49; 32];
    let selected = roster(&keys, &[40, 30, 20, 10], 1, 41);
    let cert = subset_certificate(&selected, &keys, &[0, 1], Phase::Reserve, tx).unwrap();
    let raw = cert.encode().unwrap();
    Certificate::decode(&raw, &selected)
        .unwrap()
        .verify(&context(), &selected)
        .unwrap();
    assert!(subset_certificate(&selected, &keys, &[1, 2, 3], Phase::Reserve, tx).is_err());
    assert!(subset_certificate(&selected, &keys, &[0, 0], Phase::Reserve, tx).is_err());
    let mut unknown = vote(&selected, &keys[0], 0, Phase::Reserve, tx);
    unknown.signer = 4;
    assert!(selected.verify_vote(&context(), &unknown).is_err());
    let zero = roster(&keys, &[40, 30, 30, 0], 1, 41);
    assert!(subset_certificate(&zero, &keys, &[0, 1, 3], Phase::Reserve, tx).is_err());

    let exact = roster(&keys, &[2, 1, 0, 0], 1, 41);
    assert!(subset_certificate(&exact, &keys, &[0], Phase::Reserve, tx).is_err());
    subset_certificate(&exact, &keys, &[0, 1], Phase::Reserve, tx)
        .unwrap()
        .verify(&context(), &exact)
        .unwrap();

    // Even members absent from the certificate bind the complete authority.
    let mut changed_keys = signing_keys();
    changed_keys[3] = SigningKey::from_bytes(&[99; 32]);
    let mut reordered = signing_keys();
    reordered.swap(2, 3);
    let mut extended = signing_keys();
    extended.push(SigningKey::from_bytes(&[98; 32]));
    for changed in [
        roster(&keys, &[40, 30, 20, 11], 1, 41),
        roster(&changed_keys, &[40, 30, 20, 10], 1, 41),
        roster(&reordered, &[40, 30, 20, 10], 1, 41),
        roster(&keys[..3], &[40, 30, 20], 1, 41),
        roster(&extended, &[40, 30, 20, 10, 1], 1, 41),
        roster(&keys, &[40, 30, 20, 10], 2, 41),
        roster(&keys, &[40, 30, 20, 10], 1, 42),
    ] {
        assert_ne!(selected.authority_tag(), changed.authority_tag());
        assert!(cert.verify(&context(), &changed).is_err());
        assert!(Certificate::decode(&raw, &changed).is_err());
    }
    let duplicate_keys = vec![keys[0].verifying_key().to_bytes(); 4];
    assert!(
        Roster::from_weighted_keys(
            &duplicate_keys
                .into_iter()
                .map(|key| (key, 25))
                .collect::<Vec<_>>(),
            1,
            [41; 32]
        )
        .is_err()
    );
}

#[test]
fn p3_warm_weighted_cache_refuses_retagging_phase_message_and_context_changes() {
    let keys = signing_keys();
    let selected = roster(&keys, &[40, 30, 20, 10], 1, 41);
    let tx = [49; 32];
    let cert = subset_certificate(&selected, &keys, &[0, 1], Phase::Reserve, tx).unwrap();
    cert.verify(&context(), &selected).unwrap();
    let before = selected.verification_metrics();
    cert.verify(&context(), &selected.clone()).unwrap();
    let warm = selected.verification_metrics();
    assert_eq!(
        warm["positive_hits"].as_u64().unwrap(),
        before["positive_hits"].as_u64().unwrap() + 1
    );
    assert_eq!(
        warm["strict_signature_calls"],
        before["strict_signature_calls"]
    );
    for changed in [
        Context {
            network: [91; 32],
            ..context()
        },
        Context {
            config: [92; 32],
            ..context()
        },
        Context {
            profile: [93; 32],
            ..context()
        },
    ] {
        assert!(cert.verify(&changed, &selected).is_err());
    }
    let original = cert.encode().unwrap();
    let mut wrong_phase = original.clone();
    wrong_phase[0] = (Phase::Publish as u8) | 0x80;
    let mut wrong_tx = original.clone();
    wrong_tx[1 + cec_core::certificate::AuthorityTag::SIZE] ^= 1;
    for changed in [wrong_phase, wrong_tx] {
        assert!(
            Certificate::decode(&changed, &selected)
                .unwrap()
                .verify(&context(), &selected)
                .is_err()
        );
    }
    // Matching keys and powers at a later snapshot cannot reuse old signatures,
    // including when the wire tag is deliberately replaced with the new tag.
    let next = roster(&keys, &[40, 30, 20, 10], 242, 42);
    let mut retagged = original;
    retagged[1..1 + cec_core::certificate::AuthorityTag::SIZE]
        .copy_from_slice(&next.authority_tag().unwrap().encode());
    assert!(
        Certificate::decode(&retagged, &next)
            .unwrap()
            .verify(&context(), &next)
            .is_err()
    );
    assert_eq!(
        next.verification_metrics()["positive_hits"].as_u64(),
        Some(0)
    );
    assert_eq!(
        selected.verification_metrics()["positive_hits"],
        warm["positive_hits"]
    );
}

#[test]
fn p3_disjoint_weighted_quorums_preserve_local_obligations_without_handover_claim() {
    let keys = signing_keys();
    let old = roster(&keys, &[70, 10, 10, 10], 1, 41);
    let next = roster(&keys, &[10, 70, 10, 10], 242, 42);
    let payment = PaymentFacts {
        tx: [49; 32],
        nullifiers: vec![[50; 32]],
        authority: None,
        output_count: 1,
    };
    let reserve = subset_certificate(&old, &keys, &[0], Phase::Reserve, payment.tx).unwrap();
    let publish = subset_certificate(&old, &keys, &[0], Phase::Publish, payment.tx).unwrap();
    assert!(subset_certificate(&old, &keys, &[1, 2, 3], Phase::Reserve, payment.tx).is_err());
    let mut retained = LocalState::new(context(), 0, &old).unwrap();
    retained.reserve(&payment).unwrap();
    retained
        .publish(&payment, &reserve.verify(&context(), &old).unwrap())
        .unwrap();
    let history = (
        retained.reserve_count(),
        retained.obligated_leaves(),
        retained.reserve_history().clone(),
        retained.active_reservations().clone(),
    );
    retained.transition_authority(&next).unwrap();
    assert_eq!(retained.reserve(&payment).unwrap(), Outcome::ExistingIntent);
    assert_eq!(
        retained
            .publish(&payment, &reserve.verify(&context(), &old).unwrap())
            .unwrap(),
        Outcome::ExistingIntent
    );
    for phase in [Phase::Reserve, Phase::Publish] {
        assert_eq!(
            retained.signing_authority(phase, payment.tx).unwrap(),
            old.authority_tag()
        );
        assert!(retained.signing_permitted(phase, payment.tx));
    }
    assert_eq!(
        history,
        (
            retained.reserve_count(),
            retained.obligated_leaves(),
            retained.reserve_history().clone(),
            retained.active_reservations().clone()
        )
    );
    assert!(retained.transition_authority(&old).is_err());
    publish.verify(&context(), &old).unwrap();
    assert!(publish.verify(&context(), &next).is_err());
    let conflict = PaymentFacts {
        tx: [51; 32],
        ..payment.clone()
    };
    assert!(retained.reserve(&conflict).is_err());

    // This second signer has no copy of the original private obligation. A
    // different singleton can satisfy the new weighted quorum. Local retention
    // alone therefore cannot establish safe cross-authority financial handover.
    let new_reserve = subset_certificate(&next, &keys, &[1], Phase::Reserve, conflict.tx).unwrap();
    new_reserve.verify(&context(), &next).unwrap();
    assert!(subset_certificate(&next, &keys, &[0, 2, 3], Phase::Reserve, conflict.tx).is_err());
    let mut uninformed = LocalState::new(context(), 0, &next).unwrap();
    assert_eq!(uninformed.reserve(&conflict).unwrap(), Outcome::NewIntent);
    assert!(!uninformed.signing_permitted(Phase::Reserve, payment.tx));
    assert!(
        uninformed
            .signing_authority(Phase::Reserve, payment.tx)
            .is_err()
    );
}
