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
