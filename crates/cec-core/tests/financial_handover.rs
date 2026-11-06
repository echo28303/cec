//! Protocol fixtures with real Ed25519 signatures. PaymentFacts here are public
//! synthetic effects; the store integration supplies the genuine monetary join.
use cec_core::{
    certificate::{Certificate, Roster, Vote},
    handover::{
        Capacity, Completion, InstallAck, MAX_LOCAL_PAYMENTS, Manifest, Report, Transition,
    },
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
    reports_with_capacity(states, keys, transition, cut, Capacity::Legacy)
}
fn reports_with_capacity(
    states: &mut [LocalState],
    keys: &[SigningKey],
    transition: &Transition,
    cut: u64,
    capacity: Capacity,
) -> Vec<Report> {
    states
        .iter_mut()
        .enumerate()
        .map(|(i, s)| {
            let mut r = Report {
                transition: transition.clone(),
                signer: i as u32,
                cut,
                projection: s
                    .seal_handover_with_capacity(transition, i as u32, cut, capacity)
                    .unwrap(),
                dependencies: vec![],
                signature: [0; 64],
            };
            r.signature = keys[i]
                .sign(&r.statement_with_capacity(capacity).unwrap())
                .to_bytes();
            r
        })
        .collect()
}
fn completion(manifest: Manifest, keys: &[SigningKey]) -> Completion {
    completion_with_capacity(manifest, keys, Capacity::Legacy)
}
fn completion_with_capacity(
    manifest: Manifest,
    keys: &[SigningKey],
    capacity: Capacity,
) -> Completion {
    let acks = manifest
        .transition()
        .unwrap()
        .target
        .active_signers()
        .map(|i| {
            let mut a = InstallAck {
                transition: manifest.transition().unwrap().clone(),
                manifest_root: manifest.root_with_capacity(capacity).unwrap(),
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

#[test]
fn subset_removal_preserves_sparse_signers_conditional_and_claim_obligations() {
    use cec_core::{conditional::ConditionalBinding, protocol::AuthorityClaim};
    let keys = keys();
    let old = roster(&keys, [70, 10, 10, 10], 1);
    // Removing the middle descriptor member must not relabel signers 2 and 3.
    let target = roster(&keys, [10, 0, 70, 10], 2);
    let later = roster(&keys, [70, 0, 10, 10], 3);
    let mut states = (0..4)
        .map(|_| {
            let mut state = LocalState::new(context(), 0, &old).unwrap();
            state.enable_handover().unwrap();
            state
        })
        .collect::<Vec<_>>();
    let p = payment(42);
    let mut funding = payment(43);
    funding.nullifiers = vec![[101; 32]];
    let binding = ConditionalBinding {
        context: [4; 32],
        target: p.tx,
        contribution: funding.tx,
        exclusion: [5; 32],
        slot: 0,
    };
    let statement = binding.statement_id().unwrap();
    let reserve = cert(&keys, &old, &[0], Phase::Reserve, &p).unwrap();
    let checked = reserve.verify(&context(), &old).unwrap();
    let claim = PaymentFacts {
        tx: [44; 32],
        nullifiers: vec![],
        output_count: 1,
        authority: Some(AuthorityClaim::Entitlement { identity: [45; 32] }),
    };
    for state in &mut states {
        state.reserve(&p).unwrap();
        state
            .conditional_publish(&p, &funding, binding, &checked)
            .unwrap();
    }
    // An obligation known only to the removed signer must still be imported.
    states[1].reserve(&claim).unwrap();
    let original_tag = states[0]
        .signing_authority(Phase::ConditionalPublish, statement)
        .unwrap();
    let counts = (states[2].reserve_count(), states[2].obligated_leaves());
    for state in &mut states {
        state.transition_authority(&target).unwrap();
    }
    let transition = Transition::new(context(), &old, &target, [6; 32]).unwrap();
    assert_eq!(
        transition.target.active_signers().collect::<Vec<_>>(),
        [0, 2, 3]
    );
    let reports = reports(&mut states, &keys, &transition, 10);
    assert!(Manifest::new(reports[..3].to_vec(), &old, &target).is_err());
    let mut forged = reports.clone();
    forged[1].signature[0] ^= 1;
    assert!(Manifest::new(forged, &old, &target).is_err());
    let manifest = Manifest::new(reports, &old, &target).unwrap();
    assert!(
        manifest
            .projection()
            .unwrap()
            .conditional
            .contains(&binding)
    );
    assert!(manifest.projection().unwrap().facts.contains(&claim));
    assert!(states[1].install_handover(&manifest, 1).is_err());
    for signer in [0, 2, 3] {
        states[signer]
            .install_handover(&manifest, signer as u32)
            .unwrap();
        assert!(!states[signer].financial_ready());
        assert!(states[signer].reserve(&payment(46)).is_err());
    }
    let done = completion(manifest.clone(), &keys);
    let mut absent = done.clone();
    absent.acks.pop();
    assert!(absent.verify(&old, &target).is_err());
    let mut alias = done.clone();
    alias.acks[1].signer = 1;
    assert!(alias.verify(&old, &target).is_err());
    let mut wrong = done.clone();
    wrong.acks[1].manifest_root[0] ^= 1;
    assert!(wrong.verify(&old, &target).is_err());
    done.verify(&old, &target).unwrap();
    assert_eq!(Completion::decode(&done.encode().unwrap()).unwrap(), done);
    // Retirement does not gain target authority merely by knowing the completion.
    assert!(states[1].release_handover(&done).is_err());
    for signer in [0, 2, 3] {
        let state = &mut states[signer];
        state.release_handover(&done).unwrap();
        state.release_handover(&done).unwrap();
        assert!(state.financial_ready());
        state
            .continue_conditional_publish(&p, &funding, binding, &checked)
            .unwrap();
        assert_eq!(
            state
                .signing_authority(Phase::ConditionalPublish, statement)
                .unwrap(),
            original_tag
        );
        assert!(state.continuation_permitted(
            Phase::ConditionalPublish,
            statement,
            target.authority_tag().unwrap()
        ));
        let mut conflict = funding.clone();
        conflict.tx = [47; 32];
        assert!(state.reserve(&conflict).is_err());
        let mut claim_conflict = claim.clone();
        claim_conflict.tx = [48; 32];
        assert!(state.reserve(&claim_conflict).is_err());
    }
    assert_eq!(
        (states[2].reserve_count(), states[2].obligated_leaves()),
        counts
    );
    assert!(cert(&keys, &target, &[1], Phase::Reserve, &p).is_err());
    let target_rc = cert(&keys, &target, &[2], Phase::Reserve, &p).unwrap();
    assert_eq!(target_rc.verify(&context(), &target).unwrap().tx_id(), p.tx);
    // Later reweights still need only the three retained original indices.
    for state in &mut states {
        state.transition_authority(&later).unwrap();
    }
    let next = Transition::new(context(), &target, &later, [7; 32]).unwrap();
    let mut next_reports = vec![];
    for signer in next.old.active_signers() {
        let mut report = Report {
            transition: next.clone(),
            signer,
            cut: 11,
            projection: states[signer as usize]
                .seal_handover(&next, signer, 11)
                .unwrap(),
            dependencies: vec![],
            signature: [0; 64],
        };
        report.signature = keys[signer as usize]
            .sign(&report.statement().unwrap())
            .to_bytes();
        next_reports.push(report);
    }
    let next_manifest = Manifest::new(next_reports, &target, &later).unwrap();
    assert_eq!(
        Manifest::decode(&next_manifest.encode().unwrap()).unwrap(),
        next_manifest
    );
    let next_done = completion(next_manifest.clone(), &keys);
    for signer in [0, 2, 3] {
        states[signer]
            .install_handover(&next_manifest, signer as u32)
            .unwrap();
        states[signer].release_handover(&next_done).unwrap();
        assert!(states[signer].financial_ready());
    }
}

#[test]
fn subset_selection_refuses_expansion_second_removal_reindex_and_old_wire() {
    let keys = keys();
    let old = roster(&keys, [1, 1, 1, 1], 1);
    let subset = roster(&keys, [1, 0, 1, 1], 2);
    let further = roster(&keys, [1, 0, 0, 1], 3);
    let revived = roster(&keys, [1, 1, 1, 1], 3);
    let swapped = roster(&keys, [1, 1, 0, 1], 3);
    assert!(Transition::new(context(), &old, &further, [1; 32]).is_err());
    assert!(Transition::new(context(), &subset, &further, [1; 32]).is_err());
    assert!(Transition::new(context(), &subset, &revived, [1; 32]).is_err());
    assert!(Transition::new(context(), &subset, &swapped, [1; 32]).is_err());
    let mut reordered = keys
        .iter()
        .map(|k| (k.verifying_key().to_bytes(), 1))
        .collect::<Vec<_>>();
    reordered.swap(1, 2);
    let reordered = Roster::from_weighted_keys(&reordered, 2, [2; 32]).unwrap();
    assert!(Transition::new(context(), &old, &reordered, [1; 32]).is_err());
    let transition = Transition::new(context(), &old, &subset, [1; 32]).unwrap();
    let mut raw = transition.encode().unwrap();
    raw[b"CEC-HANDOVER-TRANSITION-v".len()] = b'1';
    assert!(Transition::decode(&raw).is_err());
}

#[test]
fn selected_s06_signed_ninth_through_eighteenth_cut_preserves_original_continuations() {
    use cec_core::conditional::ConditionalBinding;
    let capacity = Capacity::DposS06Local;
    let keys = keys();
    let initial = roster(&keys, [70, 10, 10, 10], 1);
    let mut states = (0..4)
        .map(|_| {
            let mut state = LocalState::new(context(), 0, &initial).unwrap();
            state.enable_handover_with_capacity(capacity).unwrap();
            state
        })
        .collect::<Vec<_>>();
    let ordinary = payment(60);
    let mut funding = payment(61);
    funding.nullifiers = vec![[101; 32]];
    let binding = ConditionalBinding {
        context: [4; 32],
        target: ordinary.tx,
        contribution: funding.tx,
        exclusion: [5; 32],
        slot: 0,
    };
    let statement = binding.statement_id().unwrap();
    let rc = cert(&keys, &initial, &[0], Phase::Reserve, &ordinary).unwrap();
    let checked = rc.verify(&context(), &initial).unwrap();
    for state in &mut states {
        state.reserve(&ordinary).unwrap();
        state
            .conditional_publish(&ordinary, &funding, binding, &checked)
            .unwrap();
    }
    let original = states[0]
        .signing_authority(Phase::ConditionalPublish, statement)
        .unwrap();
    let before = (states[0].reserve_count(), states[0].obligated_leaves());
    let mut old = initial;
    for cut in 1..=capacity.max_transitions() {
        let next = roster(&keys, [10, 70, 10, 10], u64::from(cut) + 1);
        for state in &mut states {
            state.transition_authority(&next).unwrap();
        }
        let transition = Transition::new(context(), &old, &next, [cut; 32]).unwrap();
        // Wrong-envelope calls cannot create even a durable seal.
        assert!(
            states[0]
                .seal_handover(&transition, 0, u64::from(cut))
                .is_err()
        );
        let reports =
            reports_with_capacity(&mut states, &keys, &transition, u64::from(cut), capacity);
        let manifest = Manifest::new_with_capacity(reports, &old, &next, capacity).unwrap();
        if cut == 9 {
            let mut alien = manifest.clone();
            for report in &mut alien.reports {
                report.transition.context.profile = [250; 32];
                report.signature = keys[report.signer as usize]
                    .sign(&report.statement_with_capacity(capacity).unwrap())
                    .to_bytes();
            }
            alien.verify_with_capacity(&old, &next, capacity).unwrap();
            assert!(
                states[0]
                    .install_handover_with_capacity(&alien, 0, capacity)
                    .is_err()
            );
        }
        let done = completion_with_capacity(manifest.clone(), &keys, capacity);
        done.verify_with_capacity(&old, &next, capacity).unwrap();
        for (signer, state) in states.iter_mut().enumerate() {
            assert!(state.install_handover(&manifest, signer as u32).is_err());
            state
                .install_handover_with_capacity(&manifest, signer as u32, capacity)
                .unwrap();
            assert!(state.release_handover(&done).is_err());
            state
                .release_handover_with_capacity(&done, capacity)
                .unwrap();
            state
                .release_handover_with_capacity(&done, capacity)
                .unwrap();
            state.continue_publish(&ordinary, &checked).unwrap();
            state
                .continue_conditional_publish(&ordinary, &funding, binding, &checked)
                .unwrap();
            assert_eq!(
                state
                    .signing_authority(Phase::ConditionalPublish, statement)
                    .unwrap(),
                original
            );
            assert!(state.continuation_permitted(
                Phase::Publish,
                ordinary.tx,
                next.authority_tag().unwrap()
            ));
            assert!(state.continuation_permitted(
                Phase::ConditionalPublish,
                statement,
                next.authority_tag().unwrap()
            ));
        }
        if cut == 8 {
            let mut fresh = payment(62);
            fresh.nullifiers = vec![[102; 32]];
            assert_eq!(states[0].reserve(&fresh), Ok(Outcome::NewIntent));
        }
        old = next;
    }
    let mut fresh = payment(63);
    fresh.nullifiers = vec![[103; 32]];
    assert!(states[0].reserve(&fresh).is_err());
    assert_eq!(states[0].reserve_count(), before.0 + 1);
    assert_eq!(states[0].obligated_leaves(), before.1 + 2);
    let beyond = roster(&keys, [70, 10, 10, 10], 20);
    for state in &mut states {
        state.transition_authority(&beyond).unwrap();
    }
    let transition = Transition::new(context(), &old, &beyond, [99; 32]).unwrap();
    assert!(
        states[0]
            .seal_handover_with_capacity(&transition, 0, 19, capacity)
            .is_err()
    );
}
