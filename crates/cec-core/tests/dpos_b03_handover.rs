//! B03 DATA effects and chain coordinates, with genuine Ed25519 authority.
//! Monetary validity and durable custody remain the guarded store's obligations.
use cec_core::{
    Error,
    certificate::{Certificate, Roster, Vote},
    handover::{Capacity, Completion, InstallAck, Manifest, Report, Transition},
    protocol::{LocalState, Outcome, PaymentFacts},
    wire::{Context, Phase},
};
use ed25519_dalek::{Signer, SigningKey};
const CAP: Capacity = Capacity::DposB03Local;
fn context() -> Context {
    Context {
        network: [1; 32],
        config: [2; 32],
        profile: [3; 32],
    }
}
fn keys(n: usize) -> Vec<SigningKey> {
    (0..n)
        .map(|i| {
            let mut seed = [17; 32];
            seed[..8].copy_from_slice(&(i as u64).to_le_bytes());
            SigningKey::from_bytes(&seed)
        })
        .collect()
}
fn roster(keys: &[SigningKey], powers: &[u64], height: u64) -> Roster {
    Roster::from_weighted_keys(
        &keys
            .iter()
            .zip(powers)
            .map(|(k, p)| (k.verifying_key().to_bytes(), *p))
            .collect::<Vec<_>>(),
        height,
        [height as u8; 32],
    )
    .unwrap()
}
fn state(roster: &Roster) -> LocalState {
    let mut state = LocalState::new(context(), 0, roster).unwrap();
    state.enable_handover_with_capacity(CAP).unwrap();
    state
}
fn reports(states: &mut [LocalState], keys: &[SigningKey], t: &Transition) -> Vec<Report> {
    t.old
        .active_signers()
        .map(|i| {
            let mut r = Report {
                transition: t.clone(),
                signer: i,
                cut: 19,
                projection: states[i as usize]
                    .seal_handover_with_capacity(t, i, 19, CAP)
                    .unwrap(),
                dependencies: vec![],
                signature: [0; 64],
            };
            r.signature = keys[i as usize]
                .sign(&r.statement_with_capacity(CAP).unwrap())
                .to_bytes();
            r
        })
        .collect()
}
fn completion(manifest: Manifest, keys: &[SigningKey]) -> Completion {
    let root = manifest.root_with_capacity(CAP).unwrap();
    let acks = manifest
        .transition()
        .unwrap()
        .target
        .active_signers()
        .map(|i| {
            let mut ack = InstallAck {
                transition: manifest.transition().unwrap().clone(),
                manifest_root: root,
                signer: i,
                signature: [0; 64],
            };
            ack.signature = keys[i as usize]
                .sign(&ack.statement_with_capacity(CAP).unwrap())
                .to_bytes();
            ack
        })
        .collect();
    Completion { manifest, acks }
}
#[test]
fn b03_new_member_requires_every_report_and_ack_carries_original_certificate() {
    let keys = keys(5);
    let old = roster(&keys[..4], &[70, 10, 10, 10], 1);
    let target = roster(&keys, &[10, 10, 10, 10, 70], 7);
    let t = Transition::new_with_capacity(context(), &old, &target, [9; 32], CAP).unwrap();
    assert!(Transition::new(context(), &old, &target, [9; 32]).is_err());
    let raw = t.encode_with_capacity(CAP).unwrap();
    assert_eq!(Transition::decode_with_capacity(&raw, CAP).unwrap(), t);
    assert!(Transition::decode(&raw).is_err());
    assert!(Transition::decode_with_capacity(&t.encode().unwrap_or_default(), CAP).is_err());
    let p = PaymentFacts {
        tx: [45; 32],
        nullifiers: vec![[46; 32]],
        authority: None,
        output_count: 2,
    };
    let mut states = (0..4).map(|_| state(&old)).collect::<Vec<_>>();
    states[0].reserve(&p).unwrap();
    let vote = Vote {
        phase: Phase::Reserve,
        tx: p.tx,
        signer: 0,
        signature: keys[0]
            .sign(&old.statement(&context(), Phase::Reserve, p.tx))
            .to_bytes(),
    };
    let cert = Certificate::collect(&context(), &old, Phase::Reserve, p.tx, &[vote]).unwrap();
    let original = cert.encode().unwrap();
    let verified = cert.verify(&context(), &old).unwrap();
    states[1].publish(&p, &verified).unwrap();
    for s in &mut states {
        s.transition_authority(&target).unwrap();
        assert!(!s.financial_ready());
    }
    let reports = reports(&mut states, &keys, &t);
    assert!(Manifest::new_with_capacity(reports[..3].to_vec(), &old, &target, CAP).is_err());
    let manifest = Manifest::new_with_capacity(reports, &old, &target, CAP).unwrap();
    let mut join = state(&old);
    join.transition_authority(&target).unwrap();
    assert!(
        join.install_handover_with_capacity(&manifest, 4, CAP)
            .is_err()
    );
    assert!(
        join.admit_handover_target_with_capacity(&t, 0, CAP)
            .is_err()
    );
    join.admit_handover_target_with_capacity(&t, 4, CAP)
        .unwrap();
    assert!(!join.financial_ready());
    assert!(join.reserve(&p).is_err());
    join.install_handover_with_capacity(&manifest, 4, CAP)
        .unwrap();
    join.install_handover_with_capacity(&manifest, 4, CAP)
        .unwrap();
    assert!(!join.financial_ready());
    for (i, s) in states.iter_mut().enumerate() {
        s.install_handover_with_capacity(&manifest, i as u32, CAP)
            .unwrap();
    }
    let complete = completion(manifest, &keys);
    let mut missing = complete.clone();
    missing.acks.pop();
    assert!(join.release_handover_with_capacity(&missing, CAP).is_err());
    assert!(!join.financial_ready());
    let mut duplicate = complete.clone();
    duplicate.acks[4] = duplicate.acks[0].clone();
    assert!(
        join.release_handover_with_capacity(&duplicate, CAP)
            .is_err()
    );
    let encoded = complete.encode_with_capacity(CAP).unwrap();
    assert_eq!(
        Completion::decode_with_capacity(&encoded, CAP).unwrap(),
        complete
    );
    assert!(Completion::decode(&encoded).is_err());
    join.release_handover_with_capacity(&complete, CAP).unwrap();
    assert!(join.financial_ready());
    for s in &mut states {
        s.release_handover_with_capacity(&complete, CAP).unwrap();
    }
    assert_eq!(
        states[1].continue_publish(&p, &verified).unwrap(),
        Outcome::ExistingIntent
    );
    assert_eq!(cert.encode().unwrap(), original);
    assert!(cert.verify(&context(), &target).is_err());
    // The new signer learns an original certificate, never another private intent.
    assert!(join.signing_authority(Phase::Reserve, p.tx).is_err());
    assert!(!join.signing_permitted(Phase::Publish, p.tx));
    assert_eq!(
        join.continue_publish(&p, &verified).unwrap(),
        Outcome::NewIntent
    );
    assert!(join.continuation_permitted(Phase::Publish, p.tx, target.authority_tag().unwrap()));
}
#[test]
fn b03_membership_domain_and_exact_weighted_quorum() {
    let keys = keys(33);
    for active in [3, 4, 5, 32] {
        let mut powers = vec![0; CAP.max_slots()];
        for i in 0..active {
            powers[if active <= CAP.max_slots() / 2 {
                i * 2
            } else {
                i
            }] = 1;
        }
        let old = roster(&keys[..CAP.max_slots()], &powers, 1);
        let target = roster(&keys[..CAP.max_slots()], &powers, 7);
        let t = Transition::new_with_capacity(context(), &old, &target, [9; 32], CAP).unwrap();
        assert_eq!(t.old.active_signers().count(), active);
        let raw = t.encode_with_capacity(CAP).unwrap();
        assert!(raw.len() <= CAP.max_transition_bytes());
        assert_eq!(Transition::decode_with_capacity(&raw, CAP).unwrap(), t);
    }
    let three = roster(&keys[..3], &[6, 1, 2], 1);
    assert!(!three.has_quorum([0]));
    assert!(three.has_quorum([0, 1]));
    assert!(!three.has_quorum([0, 0, 1]));
    let old = roster(&keys[..33], &[1; 33], 1);
    let target = roster(&keys[..33], &[1; 33], 7);
    assert!(Transition::new_with_capacity(context(), &old, &target, [9; 32], CAP).is_err());
    let mut powers = vec![0; CAP.max_slots() + 1];
    powers[..3].fill(1);
    let old = roster(&keys, &powers, 1);
    let target = roster(&keys, &powers, 7);
    assert!(Transition::new_with_capacity(context(), &old, &target, [9; 32], CAP).is_err());
    assert!(
        2 * CAP.max_completion_bytes() + CAP.max_manifest_bytes() + 4 * 1024 * 1024
            < 64 * 1024 * 1024
    );
    assert_eq!(CAP.max_payments(), 512);
    assert_eq!(CAP.max_local_payments(), 16);
    assert!(CAP.max_origin_dependency_bytes() >= 322 * 1024);
    assert_eq!(
        CAP.global_dependency_bytes(),
        CAP.max_slots() * CAP.max_origin_dependency_bytes()
    );
    assert_eq!(
        state(&three).check_financial_completion_headroom(17, 0),
        Err(Error::CapacityExhausted)
    );
}
#[test]
fn b03_no_slot_reassignment_or_zero_power_report() {
    let keys = keys(5);
    let old = roster(&keys, &[1, 1, 1, 0, 0], 1);
    let target = roster(&keys, &[0, 1, 1, 1, 1], 7);
    let t = Transition::new_with_capacity(context(), &old, &target, [9; 32], CAP).unwrap();
    let mut swapped = keys.clone();
    swapped.swap(0, 4);
    let wrong = roster(&swapped, &[0, 1, 1, 1, 1], 7);
    assert!(Transition::new_with_capacity(context(), &old, &wrong, [9; 32], CAP).is_err());
    let mut states = (0..5).map(|_| state(&old)).collect::<Vec<_>>();
    for s in &mut states {
        s.transition_authority(&target).unwrap();
    }
    assert!(
        states[3]
            .seal_handover_with_capacity(&t, 3, 19, CAP)
            .is_err()
    );
    let manifest =
        Manifest::new_with_capacity(reports(&mut states, &keys, &t), &old, &target, CAP).unwrap();
    // Removed old member may report, but cannot acknowledge or emit target votes.
    assert!(
        states[0]
            .install_handover_with_capacity(&manifest, 0, CAP)
            .is_err()
    );
    let ack = InstallAck {
        transition: t,
        manifest_root: manifest.root_with_capacity(CAP).unwrap(),
        signer: 0,
        signature: [0; 64],
    };
    assert!(ack.statement_with_capacity(CAP).is_err());
}

#[test]
fn b03_maximum_lifetime_origin_dictionary_preserves_every_signed_report() {
    use cec_core::{
        certificate::AuthorityTag,
        handover::{IntentRecord, Restriction, SafetyProjection, Scope},
        protocol::AuthorityClaim,
    };
    let keys = keys(CAP.max_slots());
    let powers = (0..CAP.max_slots()).map(|_| 1u64).collect::<Vec<_>>();
    let old = roster(&keys, &powers, 1);
    let target = roster(&keys, &powers, 7);
    let t = Transition::new_with_capacity(context(), &old, &target, [9; 32], CAP).unwrap();
    let mut projection = SafetyProjection::default();
    let mut deps = vec![];
    for i in 0..CAP.max_payments() {
        let mut tx = [7; 32];
        tx[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let mut nf = tx;
        nf[31] = 8;
        let claim = AuthorityClaim::Issuer {
            asset: tx,
            nonce: 0,
        };
        projection.facts.push(PaymentFacts {
            tx,
            nullifiers: vec![nf],
            authority: Some(claim),
            output_count: 2,
        });
        for kind in 1..=6 {
            projection.restrictions.push(Restriction {
                kind,
                scope: Scope::Nullifier(nf),
                owner: tx,
            });
        }
        projection.restrictions.push(Restriction {
            kind: 10,
            scope: Scope::Authority(claim),
            owner: tx,
        });
        for height in 1..=9 {
            for phase in [Phase::Reserve, Phase::Publish] {
                projection.intents.push(IntentRecord {
                    phase,
                    tx,
                    authority: AuthorityTag {
                        effective_height: height,
                        identity: [height as u8; 32],
                    },
                });
            }
        }
        let mut d = vec![42; CAP.global_dependency_bytes() / CAP.max_payments()];
        d[..8].copy_from_slice(&(i as u64).to_be_bytes());
        deps.push(d);
    }
    projection.restrictions.sort();
    projection.intents.sort();
    let reports = t
        .old
        .active_signers()
        .map(|signer| {
            let mut report = Report {
                transition: t.clone(),
                signer,
                cut: 19,
                projection: projection.clone(),
                dependencies: deps.clone(),
                signature: [0; 64],
            };
            report.signature = keys[signer as usize]
                .sign(&report.statement_with_capacity(CAP).unwrap())
                .to_bytes();
            report
        })
        .collect::<Vec<_>>();
    let naive = reports
        .iter()
        .map(|r| r.encode_with_capacity(CAP).unwrap().len())
        .sum::<usize>();
    let manifest = Manifest::new_with_capacity(reports, &old, &target, CAP).unwrap();
    let raw = manifest.encode_with_capacity(CAP).unwrap();
    assert!(raw.len() < CAP.max_manifest_bytes());
    assert!(raw.len() * 8 < naive);
    let decoded = Manifest::decode_with_capacity(&raw, CAP).unwrap();
    assert_eq!(decoded, manifest);
    let complete = completion(manifest, &keys);
    let rawcomplete = complete.encode_with_capacity(CAP).unwrap();
    assert!(rawcomplete.len() < CAP.max_completion_bytes());
    assert!(
        2 * CAP.max_completion_bytes() + CAP.max_manifest_bytes() + 4 * 1024 * 1024
            < 64 * 1024 * 1024
    );
    assert_eq!(
        Completion::decode_with_capacity(&rawcomplete, CAP).unwrap(),
        complete
    );
    let mut bad = raw;
    *bad.last_mut().unwrap() ^= 0x80;
    assert!(Manifest::decode_with_capacity(&bad, CAP).is_err());
    println!(
        "B03_DATA32_SLOTS32_ACTIVE512_FACTS dictionary_bytes={} complete_bytes={} standalone_reports_bytes={} signatures_preserved=true",
        decoded.encode_with_capacity(CAP).unwrap().len(),
        rawcomplete.len(),
        naive
    );
}

#[test]
fn b03_paused_writer_observes_complete_cut_closed_then_returns_with_same_history() {
    let keys = keys(5);
    let old = roster(&keys, &[1, 1, 1, 1, 1], 1);
    let paused = roster(&keys, &[0, 1, 1, 1, 1], 7);
    let still_paused = roster(&keys, &[0, 2, 1, 1, 1], 12);
    let returned = roster(&keys, &[1, 2, 1, 1, 1], 17);
    let mut states = (0..5).map(|_| state(&old)).collect::<Vec<_>>();
    let p = PaymentFacts {
        tx: [51; 32],
        nullifiers: vec![[52; 32]],
        authority: None,
        output_count: 2,
    };
    states[0].reserve(&p).unwrap();
    let original = states[0].signing_authority(Phase::Reserve, p.tx).unwrap();
    let original_counts = (states[0].reserve_count(), states[0].obligated_leaves());
    let first = Transition::new_with_capacity(context(), &old, &paused, [21; 32], CAP).unwrap();
    let second =
        Transition::new_with_capacity(context(), &still_paused, &returned, [23; 32], CAP).unwrap();
    for s in &mut states {
        s.transition_authority(&paused).unwrap();
    }
    let manifest =
        Manifest::new_with_capacity(reports(&mut states, &keys, &first), &old, &paused, CAP)
            .unwrap();
    assert!(
        states[0]
            .admit_handover_target_with_capacity(&second, 0, CAP)
            .is_err()
    );
    assert!(
        states[0]
            .install_handover_with_capacity(&manifest, 0, CAP)
            .is_err()
    );
    for i in 1..5 {
        states[i]
            .install_handover_with_capacity(&manifest, i as u32, CAP)
            .unwrap();
    }
    let complete = completion(manifest, &keys);
    let mut missing = complete.clone();
    missing.acks.pop();
    assert!(
        states[0]
            .observe_excluded_handover_completion_with_capacity(&missing, 0, CAP)
            .is_err()
    );
    assert!(states[0].pending_handover_transition().is_some());
    assert!(!states[0].financial_ready());
    assert!(
        states[0]
            .observe_excluded_handover_completion_with_capacity(&complete, 1, CAP)
            .is_err()
    );
    let mut crossed = complete.clone();
    crossed.manifest.reports[0].cut += 1;
    crossed.manifest.reports[0].signature = keys[0]
        .sign(
            &crossed.manifest.reports[0]
                .statement_with_capacity(CAP)
                .unwrap(),
        )
        .to_bytes();
    // Exact own seal is checked even if an alternate report was genuinely signed.
    crossed = completion(crossed.manifest, &keys);
    assert!(
        states[0]
            .observe_excluded_handover_completion_with_capacity(&crossed, 0, CAP)
            .is_err()
    );
    states[0]
        .observe_excluded_handover_completion_with_capacity(&complete, 0, CAP)
        .unwrap();
    states[0]
        .observe_excluded_handover_completion_with_capacity(&complete, 0, CAP)
        .unwrap();
    assert_eq!(states[0].completed_handovers(), 1);
    assert!(states[0].pending_handover_transition().is_none());
    assert_eq!(states[0].financial_authority_tag(), paused.authority_tag());
    assert!(!states[0].financial_ready());
    assert!(!states[0].signing_permitted(Phase::Reserve, p.tx));
    assert!(states[0].continue_reserve(&p).is_err());
    assert_eq!(
        states[0].signing_authority(Phase::Reserve, p.tx).unwrap(),
        original
    );
    assert_eq!(
        (states[0].reserve_count(), states[0].obligated_leaves()),
        original_counts
    );
    for s in states.iter_mut().skip(1) {
        s.release_handover_with_capacity(&complete, CAP).unwrap();
    }
    // An unrelated authority change while continuously inactive also needs
    // complete observation, without fabricating a nonexistent own old report.
    let dormant =
        Transition::new_with_capacity(context(), &paused, &still_paused, [22; 32], CAP).unwrap();
    for s in &mut states {
        s.transition_authority(&still_paused).unwrap();
    }
    let manifest = Manifest::new_with_capacity(
        reports(&mut states, &keys, &dormant),
        &paused,
        &still_paused,
        CAP,
    )
    .unwrap();
    for (i, s) in states.iter_mut().enumerate().skip(1) {
        s.install_handover_with_capacity(&manifest, i as u32, CAP)
            .unwrap();
    }
    let complete_dormant = completion(manifest, &keys);
    let mut missing_dormant = complete_dormant.clone();
    missing_dormant.acks.pop();
    assert!(
        states[0]
            .observe_excluded_handover_completion_with_capacity(&missing_dormant, 0, CAP)
            .is_err()
    );
    states[0]
        .observe_excluded_handover_completion_with_capacity(&complete_dormant, 0, CAP)
        .unwrap();
    states[0]
        .observe_excluded_handover_completion_with_capacity(&complete_dormant, 0, CAP)
        .unwrap();
    assert!(!states[0].financial_ready());
    assert_eq!(states[0].completed_handovers(), 2);
    assert_eq!(
        states[0].signing_authority(Phase::Reserve, p.tx).unwrap(),
        original
    );
    for s in states.iter_mut().skip(1) {
        s.release_handover_with_capacity(&complete_dormant, CAP)
            .unwrap();
    }
    for s in &mut states {
        s.transition_authority(&returned).unwrap();
    }
    // Same USED writer/custody and original private intent enter a target-only cut.
    states[0]
        .admit_handover_target_with_capacity(&second, 0, CAP)
        .unwrap();
    assert!(!states[0].financial_ready());
    let manifest = Manifest::new_with_capacity(
        reports(&mut states, &keys, &second),
        &still_paused,
        &returned,
        CAP,
    )
    .unwrap();
    for (i, s) in states.iter_mut().enumerate() {
        s.install_handover_with_capacity(&manifest, i as u32, CAP)
            .unwrap();
    }
    let complete = completion(manifest, &keys);
    let mut missing = complete.clone();
    missing.acks.remove(0);
    assert!(
        states[0]
            .release_handover_with_capacity(&missing, CAP)
            .is_err()
    );
    assert!(!states[0].financial_ready());
    for s in &mut states {
        s.release_handover_with_capacity(&complete, CAP).unwrap();
    }
    assert!(states[0].financial_ready());
    assert_eq!(states[0].completed_handovers(), 3);
    assert_eq!(
        states[0].continue_reserve(&p).unwrap(),
        Outcome::ExistingIntent
    );
    assert_eq!(
        states[0].signing_authority(Phase::Reserve, p.tx).unwrap(),
        original
    );
    assert!(states[0].continuation_permitted(
        Phase::Reserve,
        p.tx,
        returned.authority_tag().unwrap()
    ));
    assert_eq!(
        (states[0].reserve_count(), states[0].obligated_leaves()),
        original_counts
    );
}

#[test]
fn b03_missing_mapping_suspends_finance_without_overwriting_pending_cut_or_history() {
    let keys = keys(4);
    let old = roster(&keys, &[1, 1, 1, 1], 1);
    let next = roster(&keys, &[2, 1, 1, 1], 7);
    let latest = roster(&keys, &[1, 2, 1, 1], 12);
    let mut states = (0..4).map(|_| state(&old)).collect::<Vec<_>>();
    let p = PaymentFacts {
        tx: [61; 32],
        nullifiers: vec![[62; 32]],
        authority: None,
        output_count: 2,
    };
    states[0].reserve(&p).unwrap();
    let original = states[0].signing_authority(Phase::Reserve, p.tx).unwrap();
    let counts = (states[0].reserve_count(), states[0].obligated_leaves());
    for s in &mut states {
        s.transition_authority(&next).unwrap();
    }
    let first = Transition::new_with_capacity(context(), &old, &next, [31; 32], CAP).unwrap();
    let manifest =
        Manifest::new_with_capacity(reports(&mut states, &keys, &first), &old, &next, CAP).unwrap();
    for s in &mut states {
        assert!(
            s.suspend_financial_authority_with_capacity(Capacity::Legacy)
                .is_err()
        );
        s.suspend_financial_authority_with_capacity(CAP).unwrap();
        s.suspend_financial_authority_with_capacity(CAP).unwrap();
        assert!(s.financial_authority_suspended());
        assert!(!s.financial_ready());
        assert!(s.reserve(&p).is_err());
        assert_eq!(s.pending_handover_transition(), Some(&first));
        assert_eq!(s.financial_authority_tag(), old.authority_tag());
    }
    assert_eq!(
        states[0].signing_authority(Phase::Reserve, p.tx).unwrap(),
        original
    );
    assert_eq!(
        (states[0].reserve_count(), states[0].obligated_leaves()),
        counts
    );
    // Authenticated native state advances again before the first exact cut is
    // complete. A newly available mapping removes only the explicit suspension.
    for s in &mut states {
        s.transition_authority(&latest).unwrap();
        assert!(!s.financial_authority_suspended());
        assert!(!s.financial_ready());
        assert_eq!(s.pending_handover_transition(), Some(&first));
    }
    let complete = completion(manifest, &keys);
    for (i, s) in states.iter_mut().enumerate() {
        s.install_handover_with_capacity(&complete.manifest, i as u32, CAP)
            .unwrap();
        s.release_handover_with_capacity(&complete, CAP).unwrap();
        assert!(!s.financial_ready());
        assert_eq!(s.financial_authority_tag(), next.authority_tag());
    }
    let second = Transition::new_with_capacity(context(), &next, &latest, [32; 32], CAP).unwrap();
    let manifest =
        Manifest::new_with_capacity(reports(&mut states, &keys, &second), &next, &latest, CAP)
            .unwrap();
    for (i, s) in states.iter_mut().enumerate() {
        s.install_handover_with_capacity(&manifest, i as u32, CAP)
            .unwrap();
    }
    let complete = completion(manifest, &keys);
    let mut missing = complete.clone();
    missing.acks.pop();
    assert!(
        states[0]
            .release_handover_with_capacity(&missing, CAP)
            .is_err()
    );
    assert!(!states[0].financial_ready());
    for s in &mut states {
        s.release_handover_with_capacity(&complete, CAP).unwrap();
        assert!(s.financial_ready());
    }
    assert_eq!(
        states[0].signing_authority(Phase::Reserve, p.tx).unwrap(),
        original
    );
    assert_eq!(
        states[0].continue_reserve(&p).unwrap(),
        Outcome::ExistingIntent
    );
    assert_eq!(
        (states[0].reserve_count(), states[0].obligated_leaves()),
        counts
    );
}
