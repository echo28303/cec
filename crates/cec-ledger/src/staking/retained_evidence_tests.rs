//! COMPONENT DATA through the actual protected State evidence reducer. The
//! cfg(test) verdict batch cannot create native verifier/signing authority.
use super::*;
use crate::evidence_verifier::CheckedEvidenceBatch;
fn identity(n: u64) -> Id {
    let mut id = [0; 32];
    id[24..].copy_from_slice(&n.to_be_bytes());
    id
}
fn observation(identity: Id, height: u64) -> ObservedEvidence {
    ObservedEvidence {
        identity,
        validator: None,
        offense_height: 1,
        offense_seconds: 12,
        offense_nanos: 0,
        finalized_height: height,
        finalized_seconds: height * 12,
        finalized_nanos: 0,
        kind: 0,
    }
}
fn verdict(observed: &ObservedEvidence) -> EvidenceVerdict {
    EvidenceVerdict {
        identity: observed.identity,
        category: Some(EvidenceCategory::AttributableLightClientAttack),
        disposition: EvidenceDisposition::VerifiedNonAttributable,
        engine_expired: false,
        reference_height: 1,
        reference_seconds: 12,
        reference_nanos: 0,
        conflicting_height: Some(1),
        trusted_height: 1,
        trusted_header: [91; 32],
        history_digest: [92; 32],
        offenders: vec![],
    }
}
fn selection(state: &State, height: u64) -> Option<crate::retained_lifetime::SelectedSegment> {
    if height % 20 != 19 {
        return None;
    }
    let context = State::retained_page_context(&state.genesis, state.config);
    Some(crate::retained_lifetime::SelectedSegment {
        transition: crate::retained_lifetime::Transition {
            context: crate::Context {
                network: context.network,
                config: context.config,
                profile: state.genesis.context().proof,
            },
            genesis: state.genesis.context().genesis,
            engine_genesis: [171; 32],
            generation: height / 20 + 1,
            predecessor: state
                .retained_selection()
                .map(|row| row.transition.identity().unwrap())
                .unwrap_or([0; 32]),
            predecessor_end: height + 1,
            cut_height: height - 1,
            cut_state: [172; 32],
            cut_block: state.history_record(height - 1).unwrap().unwrap().block,
            history_root: state.retained_history_root().unwrap(),
            native_input: [173; 32],
        },
        selecting_block: [height as u8; 32],
    })
}
fn apply(state: &mut State, height: u64, observed: &[ObservedEvidence]) -> Result<()> {
    let selected = selection(state, height);
    let block = [height as u8; 32];
    let token = CheckedEvidenceBatch::from_test_records(
        height,
        height * 12,
        0,
        block,
        [99; 32],
        observed,
        observed.iter().map(verdict).collect(),
    );
    state.begin_finalized_checked(
        height,
        height * 12,
        0,
        block,
        [99; 32],
        observed,
        Some(&token),
    )?;
    if let Some(selected) = selected {
        state.select_retained_segment(selected)?;
    }
    state.finish_finalized(0, 0)?;
    Ok(())
}
#[test]
fn a6_evidence_past4096_exact_duplicates_native_order_and_cold_replay() {
    let fixture = build_fixture_count(0, false, 4);
    let config = Config {
        local_profile: cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile(),
        trust_seconds: 5 * 86400,
        evidence_seconds: 6 * 86400,
        unbonding_seconds: 7 * 86400,
        ..fixture.state.config
    };
    let directory = std::env::temp_dir().join(format!("cec-evidence-v2-{}", std::process::id()));
    assert!(!directory.exists());
    let context = State::retained_page_context(&fixture.state.genesis, config);
    let mut state = State::initialize_retained(
        &fixture.state.genesis,
        &fixture.trust,
        config,
        &directory,
        context,
    )
    .unwrap();
    apply(&mut state, 1, &[]).unwrap();
    let mut first = Vec::new();
    for height in 2..=66 {
        // One normal bounded batch, one candidate Work, no budget reset inside
        // an inclusion. Reverse native order deliberately differs from ID order.
        let observations: Vec<_> = (0..64)
            .rev()
            .map(|n| observation(identity((height - 2) * 64 + n + 1), height))
            .collect();
        if height == 2 {
            first = observations.clone();
        }
        apply(&mut state, height, &observations).unwrap();
        assert_eq!(state.evidence.len(), 64);
        assert_eq!(state.evidence_verdicts.len(), 64);
        assert!(state.serious_events.is_empty());
    }
    assert_eq!(state.retained_evidence.as_ref().unwrap().records(), 4096);
    let scope = state.history_append_scope().unwrap();
    let archive = state.retained_evidence.as_ref().unwrap();
    assert!(archive.checked_candidates(scope).unwrap().is_some());
    let fork = archive.clone();
    fork.advance_checked_scope(identity(99999), identity(99998))
        .unwrap();
    assert!(fork.checked_candidates(scope).unwrap().is_none());
    assert!(archive.checked_candidates(scope).unwrap().is_some());
    let selected = archive.select(&archive.encode()).unwrap();
    assert!(selected.checked_candidates(scope).unwrap().is_none());
    assert_eq!(state.checked_observed_evidence_at(2).unwrap(), first);
    assert_eq!(state.finalized_native_input(2).unwrap().evidence, first);
    let duplicate = observation(first[0].identity, 67);
    apply(&mut state, 67, &[duplicate.clone()]).unwrap();
    assert_eq!(state.retained_evidence.as_ref().unwrap().records(), 4160);
    assert_eq!(
        state.evidence_verdicts[0].verdict.disposition,
        EvidenceDisposition::DuplicateAlreadyRecorded
    );
    assert_eq!(state.checked_evidence_verdicts_at(2).unwrap().len(), 64);
    assert_eq!(
        state.checked_observed_evidence_at(67).unwrap(),
        vec![duplicate]
    );
    assert_eq!(state.evidence_status(), EvidenceStatus::Complete);
    let encoded = state.encode().unwrap();
    let restored = State::decode_retained(
        &fixture.state.genesis,
        &fixture.trust,
        config,
        &encoded,
        &directory,
        context,
    )
    .unwrap();
    assert!(restored == state);
    assert_eq!(restored.finalized_native_input(2).unwrap().evidence, first);
    // Selected older descriptor cannot replace this latest root and still
    // reproduce the authenticated current state; external trust owns rollback.
    let mut crossed = context;
    crossed.genesis = [233; 32];
    assert!(
        State::decode_retained(
            &fixture.state.genesis,
            &fixture.trust,
            config,
            &encoded,
            &directory,
            crossed
        )
        .is_err()
    );
    drop(restored);
    drop(state);
    std::fs::remove_dir_all(directory).unwrap();
}
