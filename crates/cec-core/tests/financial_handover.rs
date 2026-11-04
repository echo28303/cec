//! Protocol fixtures with real Ed25519 signatures. PaymentFacts here are public
//! synthetic effects; the store integration supplies the genuine monetary join.
use cec_core::{
    certificate::{Certificate, Roster, Vote},
    handover::{Completion, InstallAck, MAX_LOCAL_PAYMENTS, Manifest, Report, Transition},
    protocol::{LocalState, Outcome, PaymentFacts},
    wire::{Context, Phase},
};
use ed25519_dalek::{Signer, SigningKey};
fn context() -> Context {
    Context {
        network: [1; 32],
        config: [2; 32],
        profile: [3; 32],
    }
}
fn keys() -> Vec<SigningKey> {
    (11..15).map(|n| SigningKey::from_bytes(&[n; 32])).collect()
}
fn roster(keys: &[SigningKey], powers: [u64; 4], height: u64) -> Roster {
    Roster::from_weighted_keys(
        &keys
            .iter()
            .zip(powers)
            .map(|(k, p)| (k.verifying_key().to_bytes(), p))
            .collect::<Vec<_>>(),
        height,
        [height as u8; 32],
    )
    .unwrap()
}
fn payment(n: u8) -> PaymentFacts {
    PaymentFacts {
        tx: [n; 32],
        nullifiers: vec![[100; 32]],
        authority: None,
        output_count: 2,
    }
}
fn cert(
    keys: &[SigningKey],
    r: &Roster,
    signers: &[usize],
    phase: Phase,
    p: &PaymentFacts,
) -> cec_core::Result<Certificate> {
    let votes = signers
        .iter()
        .map(|&i| Vote {
            phase,
            tx: p.tx,
            signer: i as u32,
            signature: keys[i]
                .sign(&r.statement(&context(), phase, p.tx))
                .to_bytes(),
        })
        .collect::<Vec<_>>();
    Certificate::collect(&context(), r, phase, p.tx, &votes)
}
fn reports(
    states: &mut [LocalState],
    keys: &[SigningKey],
    transition: &Transition,
    cut: u64,
) -> Vec<Report> {
    states
        .iter_mut()
        .enumerate()
        .map(|(i, s)| {
            let mut r = Report {
                transition: transition.clone(),
                signer: i as u32,
                cut,
                projection: s.seal_handover(transition, i as u32, cut).unwrap(),
                dependencies: vec![],
                signature: [0; 64],
            };
            r.signature = keys[i].sign(&r.statement().unwrap()).to_bytes();
            r
        })
        .collect()
}
fn completion(manifest: Manifest, keys: &[SigningKey]) -> Completion {
    let acks = (0..4)
        .map(|i| {
            let mut a = InstallAck {
                transition: manifest.transition().unwrap().clone(),
                manifest_root: manifest.root().unwrap(),
                signer: i,
                signature: [0; 64],
            };
            a.signature = keys[i as usize].sign(&a.statement().unwrap()).to_bytes();
            a
        })
        .collect();
    Completion { manifest, acks }
}
#[test]
fn four_signer_complete_cut_and_epoch_continuation_preserve_old_evidence() {
    let keys = keys();
    let old = roster(&keys, [70, 10, 10, 10], 1);
    let new = roster(&keys, [10, 70, 10, 10], 2);
    let p = payment(9);
    let u = payment(10);
    let rc = cert(&keys, &old, &[0], Phase::Reserve, &p).unwrap();
    assert!(cert(&keys, &old, &[1, 2, 3], Phase::Reserve, &p).is_err());
    assert!(cert(&keys, &new, &[0, 2, 3], Phase::Reserve, &p).is_err());
    cert(&keys, &new, &[1], Phase::Reserve, &p).unwrap();
    let exact = roster(&keys, [6, 1, 1, 1], 1);
    assert!(cert(&keys, &exact, &[0], Phase::Reserve, &p).is_err());
    let mut states = (0..4)
        .map(|_| {
            let mut s = LocalState::new(context(), 0, &old).unwrap();
            s.enable_handover().unwrap();
            s
        })
        .collect::<Vec<_>>();
    states[0].reserve(&p).unwrap();
    let verified = rc.verify(&context(), &old).unwrap();
    states[1].publish(&p, &verified).unwrap();
    let original = states[1].signing_authority(Phase::Publish, p.tx).unwrap();
    let counts = (states[1].reserve_count(), states[1].obligated_leaves());
    for s in &mut states {
        s.transition_authority(&new).unwrap();
        assert!(!s.financial_ready());
        assert!(s.reserve(&u).is_err());
    }
    let transition = Transition::new(context(), &old, &new, [7; 32]).unwrap();
    let reports = reports(&mut states, &keys, &transition, 17);
    // Current projection layout carries every conditional/authority restriction;
    // predecessor recovery/seal layouts cannot be interpreted as current state.
    let projection = reports[0].projection.encode().unwrap();
    assert_eq!(
        cec_core::handover::SafetyProjection::decode(&projection).unwrap(),
        reports[0].projection
    );
    let mut old_projection = projection.clone();
    old_projection[b"CEC-HANDOVER-SAFETY-v".len()] = b'2';
    assert!(cec_core::handover::SafetyProjection::decode(&old_projection).is_err());

    assert!(states[0].reserve(&p).is_err());
    assert!(!states[0].signing_permitted(Phase::Reserve, p.tx));
    let mut bad = reports.clone();
    bad[3].cut += 1;
    assert!(Manifest::new(bad, &old, &new).is_err());
    let manifest = Manifest::new(reports.clone(), &old, &new).unwrap();
    assert_eq!(
        Manifest::decode(&manifest.encode().unwrap()).unwrap(),
        manifest
    );
    let mut omit = reports;
    omit[1].projection.facts.clear();
    omit[1].projection.restrictions.clear();
    omit[1].projection.intents.clear();
    omit[1].signature = keys[1].sign(&omit[1].statement().unwrap()).to_bytes();
    let omitted = Manifest::new(omit, &old, &new).unwrap();
    assert!(states[1].install_handover(&omitted, 1).is_err());
    for (i, s) in states.iter_mut().enumerate() {
        s.install_handover(&manifest, i as u32).unwrap();
        assert!(!s.financial_ready());
    }
    let complete = completion(manifest, &keys);
    let mut missing = complete.clone();
    missing.acks.pop();
    assert!(states[1].release_handover(&missing).is_err());
    let mut duplicate = complete.clone();
    duplicate.acks[3] = duplicate.acks[2].clone();
    assert!(states[1].release_handover(&duplicate).is_err());
    let mut wrong = complete.clone();
    wrong.acks[3].manifest_root[0] ^= 1;
    assert!(states[1].release_handover(&wrong).is_err());
    for s in &mut states {
        s.release_handover(&complete).unwrap();
        assert!(s.financial_ready());
        assert!(s.reserve(&u).is_err());
    }
    assert_eq!(
        states[1].continue_publish(&p, &verified).unwrap(),
        Outcome::ExistingIntent
    );
    assert_eq!(
        states[1].signing_authority(Phase::Publish, p.tx).unwrap(),
        original
    );
    assert_eq!(
        (states[1].reserve_count(), states[1].obligated_leaves()),
        counts
    );
    assert!(states[1].continuation_permitted(Phase::Publish, p.tx, new.authority_tag().unwrap()));
    assert!(!states[1].signing_permitted(Phase::Publish, p.tx));
    assert_eq!(
        states[1].continue_publish(&p, &verified).unwrap(),
        Outcome::ExistingIntent
    );
    let next_pc = cert(&keys, &new, &[1], Phase::Publish, &p).unwrap();
    assert!(next_pc.verify(&context(), &old).is_err());
    next_pc.verify(&context(), &new).unwrap();
    assert!(states[1].continue_publish(&u, &verified).is_err());
    assert_eq!(
        rc.encode().unwrap(),
        verified.certificate().encode().unwrap()
    );
    println!(
        "P4_COMPONENT genuine_ed25519=true old70_to_new70=PASS complete_cut=PASS original_intent_immutable=PASS explicit_continuation=PASS"
    );
}
#[test]
fn overtaken_transition_finishes_closed_then_requires_second_complete_handover() {
    let keys = keys();
    let old = roster(&keys, [70, 10, 10, 10], 1);
    let next = roster(&keys, [10, 70, 10, 10], 2);
    let newest = roster(&keys, [10, 10, 70, 10], 3);
    let mut states = (0..4)
        .map(|_| {
            let mut s = LocalState::new(context(), 0, &old).unwrap();
            s.enable_handover().unwrap();
            s
        })
        .collect::<Vec<_>>();
    let p = payment(9);
    states[0].reserve(&p).unwrap();
    for s in &mut states {
        s.transition_authority(&next).unwrap();
    }
    let t = Transition::new(context(), &old, &next, [7; 32]).unwrap();
    let manifest = Manifest::new(reports(&mut states, &keys, &t, 17), &old, &next).unwrap();
    for (i, s) in states.iter_mut().enumerate() {
        s.install_handover(&manifest, i as u32).unwrap();
        s.transition_authority(&newest).unwrap();
    }
    let complete = completion(manifest, &keys);
    for s in &mut states {
        s.release_handover(&complete).unwrap();
        assert!(!s.financial_ready());
        assert!(s.reserve(&p).is_err());
    }
    let second = Transition::new(context(), &next, &newest, [8; 32]).unwrap();
    let manifest = Manifest::new(reports(&mut states, &keys, &second, 22), &next, &newest).unwrap();
    for (i, s) in states.iter_mut().enumerate() {
        assert!(s.release_handover(&complete).is_err());
        s.install_handover(&manifest, i as u32).unwrap();
    }
    let done = completion(manifest, &keys);
    for s in &mut states {
        s.release_handover(&done).unwrap();
        assert!(s.financial_ready());
        assert!(s.reserve(&payment(10)).is_err());
    }
}
#[test]
fn conflicting_partials_are_quarantined_but_verified_old_reserve_can_complete() {
    let keys = keys();
    let old = roster(&keys, [70, 10, 10, 10], 1);
    let new = roster(&keys, [10, 70, 10, 10], 2);
    let mut states = (0..4)
        .map(|_| {
            let mut s = LocalState::new(context(), 0, &old).unwrap();
            s.enable_handover().unwrap();
            s
        })
        .collect::<Vec<_>>();
    let p = payment(9);
    let u = payment(10);
    states[0].reserve(&p).unwrap();
    states[1].reserve(&u).unwrap();
    for s in &mut states {
        s.transition_authority(&new).unwrap();
    }
    let t = Transition::new(context(), &old, &new, [7; 32]).unwrap();
    let manifest = Manifest::new(reports(&mut states, &keys, &t, 17), &old, &new).unwrap();
    for (i, s) in states.iter_mut().enumerate() {
        s.install_handover(&manifest, i as u32).unwrap();
    }
    let complete = completion(manifest, &keys);
    for s in &mut states {
        s.release_handover(&complete).unwrap();
        assert!(s.reserve(&p).is_err());
        assert!(s.reserve(&u).is_err());
    }
    let rc = cert(&keys, &old, &[0], Phase::Reserve, &p)
        .unwrap()
        .verify(&context(), &old)
        .unwrap();
    states[1].continue_publish(&p, &rc).unwrap();
    assert!(states[1].continuation_permitted(Phase::Publish, p.tx, new.authority_tag().unwrap()));
    assert_eq!(
        states[1].signing_authority(Phase::Reserve, u.tx).unwrap(),
        old.authority_tag()
    );
}
#[test]
fn finite_local_admission_preserves_space_for_complete_union() {
    let keys = keys();
    let old = roster(&keys, [70, 10, 10, 10], 1);
    let new = roster(&keys, [10, 70, 10, 10], 2);
    let mut states = (0..4)
        .map(|_| {
            let mut s = LocalState::new(context(), 0, &old).unwrap();
            s.enable_handover().unwrap();
            s
        })
        .collect::<Vec<_>>();
    for (i, s) in states.iter_mut().enumerate() {
        for j in 0..MAX_LOCAL_PAYMENTS {
            let n = (i * MAX_LOCAL_PAYMENTS + j) as u8;
            let mut p = payment(n);
            p.nullifiers = vec![[n; 32]];
            s.reserve(&p).unwrap();
        }
        let mut excess = payment(250);
        excess.tx[1] = 1;
        excess.nullifiers = vec![[251; 32]];
        assert!(s.reserve(&excess).is_err());
        s.transition_authority(&new).unwrap();
    }
    let t = Transition::new(context(), &old, &new, [7; 32]).unwrap();
    let manifest = Manifest::new(reports(&mut states, &keys, &t, 17), &old, &new).unwrap();
    assert_eq!(
        manifest.projection().unwrap().facts.len(),
        4 * MAX_LOCAL_PAYMENTS
    );
    for (i, s) in states.iter_mut().enumerate() {
        s.install_handover(&manifest, i as u32).unwrap();
    }
    assert!(manifest.encode().unwrap().len() < cec_core::handover::MAX_MANIFEST_BYTES);
    let done = completion(manifest, &keys);
    for state in &mut states {
        state.release_handover(&done).unwrap();
    }
    // B already introduced its whole optional allowance. Completing A's carried
    // obligation remains possible and adds no global candidate or owner payment.
    let mut carried = payment(0);
    carried.nullifiers = vec![[0; 32]];
    let rc = cert(&keys, &old, &[0], Phase::Reserve, &carried)
        .unwrap()
        .verify(&context(), &old)
        .unwrap();
    states[1].continue_publish(&carried, &rc).unwrap();
    assert!(states[1].continuation_permitted(
        Phase::Publish,
        carried.tx,
        new.authority_tag().unwrap()
    ));
}

#[test]
fn transferred_certified_contradiction_halts_signing_but_not_checkpoint_execution() {
    let keys = keys();
    let old = roster(&keys, [70, 10, 10, 10], 1);
    let new = roster(&keys, [10, 70, 10, 10], 2);
    let mut states = (0..4)
        .map(|_| {
            let mut s = LocalState::new(context(), 0, &old).unwrap();
            s.enable_handover().unwrap();
            s
        })
        .collect::<Vec<_>>();
    let p = payment(9);
    let u = payment(10);
    states[0].reserve(&p).unwrap();
    let rc = cert(&keys, &old, &[0], Phase::Reserve, &p)
        .unwrap()
        .verify(&context(), &old)
        .unwrap();
    states[0].publish(&p, &rc).unwrap();
    for s in &mut states {
        s.transition_authority(&new).unwrap();
    }
    let transition = Transition::new(context(), &old, &new, [7; 32]).unwrap();
    let manifest = Manifest::new(reports(&mut states, &keys, &transition, 17), &old, &new).unwrap();
    for (i, s) in states.iter_mut().enumerate() {
        s.install_handover(&manifest, i as u32).unwrap();
    }
    let done = completion(manifest, &keys);
    for s in &mut states {
        s.release_handover(&done).unwrap();
    }
    // Deliberately contradictory genuine old certificate: this models the
    // existing safety-evidence contract, not an honest signer creating U.
    let bad_rc = cert(&keys, &old, &[0], Phase::Reserve, &u)
        .unwrap()
        .verify(&context(), &old)
        .unwrap();
    assert_eq!(states[1].publish(&u, &bad_rc).unwrap(), Outcome::SafetyHalt);
    assert!(states[1].halted());
    let bad_pc = cert(&keys, &old, &[0], Phase::Publish, &u)
        .unwrap()
        .verify(&context(), &old)
        .unwrap();
    assert_eq!(
        states[2].learn_final(&u, &bad_pc).unwrap(),
        Outcome::SafetyHalt
    );
    assert!(states[2].halted());
    assert_eq!(
        states[3].checkpoint(&[u]).unwrap(),
        cec_core::protocol::CheckpointOutcome::AppliedSigningHalted
    );
}

#[test]
fn finite_transition_domain_refuses_new_origins_without_losing_carried_completion() {
    let keys = keys();
    let initial = roster(&keys, [70, 10, 10, 10], 1);
    let p = payment(9);
    let rc = cert(&keys, &initial, &[0], Phase::Reserve, &p)
        .unwrap()
        .verify(&context(), &initial)
        .unwrap();
    let mut states = (0..4)
        .map(|_| {
            let mut s = LocalState::new(context(), 0, &initial).unwrap();
            s.enable_handover().unwrap();
            s
        })
        .collect::<Vec<_>>();
    states[0].reserve(&p).unwrap();
    let mut old = initial;
    for n in 1..=cec_core::handover::MAX_TRANSITIONS {
        let next = roster(&keys, [10, 70, 10, 10], u64::from(n) + 1);
        for state in &mut states {
            state.transition_authority(&next).unwrap();
        }
        let t = Transition::new(context(), &old, &next, [n; 32]).unwrap();
        let manifest =
            Manifest::new(reports(&mut states, &keys, &t, u64::from(n)), &old, &next).unwrap();
        for (i, state) in states.iter_mut().enumerate() {
            state.install_handover(&manifest, i as u32).unwrap();
        }
        let done = completion(manifest, &keys);
        for state in &mut states {
            state.release_handover(&done).unwrap();
        }
        old = next;
    }
    assert!(states[1].reserve(&payment(10)).is_err());
    states[1].continue_publish(&p, &rc).unwrap();
    assert!(states[1].continuation_permitted(Phase::Publish, p.tx, old.authority_tag().unwrap()));
    let beyond = roster(&keys, [10, 10, 70, 10], 10);
    for state in &mut states {
        state.transition_authority(&beyond).unwrap();
        assert!(!state.financial_ready());
    }
    let t = Transition::new(context(), &old, &beyond, [42; 32]).unwrap();
    assert!(states[1].seal_handover(&t, 1, 99).is_err());
}
