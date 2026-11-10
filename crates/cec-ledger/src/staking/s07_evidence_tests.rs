//! Reducer UNIT DATA. Genuine cryptographic ingress is tested separately through
//! the pinned Go helper; this cfg(test) constructor cannot create runtime trust.
use super::*;
use crate::evidence_verifier::CheckedEvidenceBatch;

fn shared_fixture(count: usize) -> &'static Fixture {
    static FOUR: OnceLock<Fixture> = OnceLock::new();
    assert!(matches!(count, 1 | 3));
    // P2's solvent current-profile fixture retains the enrolled four identities.
    FOUR.get_or_init(|| build_fixture_count(0, false, 4))
}
fn initial(count: usize) -> State {
    let fixture = shared_fixture(count);
    State::initialize(
        &fixture.state.genesis,
        &fixture.trust,
        Config {
            initial_height: 1,
            protocol_minimum: 2,
            trust_seconds: TRUST_SECONDS,
            evidence_seconds: EVIDENCE_SECONDS,
            unbonding_seconds: UNBONDING_SECONDS,
            local_profile: s07_profile(),
        },
    )
    .unwrap()
}
fn first_block(state: &mut State) {
    state
        .begin_finalized(1, 1, 500, [1; 32], [99; 32], &[])
        .unwrap();
    state.finish_finalized(0, 0).unwrap();
}
pub(super) fn observation(identity: u8, h: u64, seconds: u64, nanos: u32) -> ObservedEvidence {
    ObservedEvidence {
        identity: [identity; 32],
        validator: None,
        offense_height: 1,
        offense_seconds: 1,
        offense_nanos: 500,
        finalized_height: h,
        finalized_seconds: seconds,
        finalized_nanos: nanos,
        kind: 0,
    }
}
pub(super) fn verdict(state: &State, observed: &ObservedEvidence, pool: usize) -> EvidenceVerdict {
    let power = &state.current[pool];
    EvidenceVerdict {
        identity: observed.identity,
        category: Some(EvidenceCategory::DuplicateVote),
        disposition: if state.evidence_assessment(observed).unwrap().timely {
            EvidenceDisposition::VerifiedTimely
        } else {
            EvidenceDisposition::VerifiedLate
        },
        engine_expired: false,
        reference_height: observed.offense_height,
        reference_seconds: observed.offense_seconds,
        reference_nanos: observed.offense_nanos,
        conflicting_height: None,
        trusted_height: 1,
        trusted_header: [92; 32],
        history_digest: [93; 32],
        offenders: vec![EvidenceOffender {
            consensus: power.consensus,
            power: power.power,
            attribution_height: 1,
        }],
    }
}
pub(super) fn apply(
    state: &mut State,
    seconds: u64,
    nanos: u32,
    evidence: &[ObservedEvidence],
    records: Vec<EvidenceVerdict>,
) -> Result<()> {
    let height = state.height + 1;
    let block = [height as u8 | 1; 32];
    let token = CheckedEvidenceBatch::from_test_records(
        height, seconds, nanos, block, [99; 32], evidence, records,
    );
    state.begin_finalized_checked(
        height,
        seconds,
        nanos,
        block,
        [99; 32],
        evidence,
        Some(&token),
    )?;
    state.finish_finalized(0, 0)?;
    Ok(())
}

// UNIT DATA for scheduler preservation. The native continuation supplies real
// signatures and the common evaluator/writer tests own financial authorization.
fn pending_terminal_exit(state: &mut State) -> Id {
    let source = state
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.role == Role::Delegation)
        .unwrap()
        .identity;
    let metadata = state.initial_metadata(source).unwrap();
    let id = [211; 32];
    let pending = state
        .requested_metadata(&metadata, metadata.units, id)
        .unwrap()
        .pop()
        .unwrap();
    state.commitments.extend([scalar(210), scalar(211)]);
    state.spent.insert(id);
    state.requests.insert(
        id,
        scheduler::Request {
            mode: scheduler::RequestMode::Fixed,
            statement: [212; 32],
            pending,
            requested_height: state.height,
            requested_seconds: state.seconds,
            effective_height: None,
            result: None,
            realized: false,
        },
    );
    id
}

#[test]
fn s07_h01_terminal_economics_pending_promises_and_restart_refusal() {
    // H2: ordinary security correction. H5: epoch composition. H6: preserve
    // H5's already-emitted H7 promise without a virtual activation after halt.
    for terminal_height in [2, 5, 6] {
        let mut state = initial(3);
        let mut pending = None;
        for height in 1..terminal_height {
            state
                .begin_finalized(height, height, 0, [height as u8; 32], [99; 32], &[])
                .unwrap();
            state.finish_finalized(0, 0).unwrap();
            if height == 4 {
                pending = Some(pending_terminal_exit(&mut state));
            }
        }
        let prior_blocks = state.blocks.clone();
        let prior_schedules = state.schedules.clone();
        let prior_request = pending.map(|id| state.requests[&id].clone());
        let prior_consumed = state.consumed.clone();
        let prior_spent = state.spent.clone();
        let powers = state.current();
        let mut evidence = Vec::new();
        let mut verdicts = Vec::new();
        for index in 0..powers.len() {
            let mut observed = observation(220 + index as u8, terminal_height, terminal_height, 0);
            observed.offense_nanos = 0;
            verdicts.push(verdict(&state, &observed, index));
            evidence.push(observed);
        }
        let block = [terminal_height as u8; 32];
        let token = CheckedEvidenceBatch::from_test_records(
            terminal_height,
            terminal_height,
            0,
            block,
            [99; 32],
            &evidence,
            verdicts,
        );
        state
            .begin_finalized_checked(
                terminal_height,
                terminal_height,
                0,
                block,
                [99; 32],
                &evidence,
                Some(&token),
            )
            .unwrap();
        let after_penalties = state.locked_treasury();
        let effects = state.finish_finalized(4_000_000, 7).unwrap();
        assert_eq!(effects.validator_update, None);
        assert_eq!(effects.effective, powers);
        assert_eq!(
            state.terminal_halt(),
            Some(TerminalHalt {
                height: terminal_height,
                block,
                reason: TerminalHaltReason::NoEligibleValidators,
            })
        );
        assert_eq!(
            TerminalHaltReason::NoEligibleValidators.as_str(),
            "HALTED_NO_ELIGIBLE_VALIDATORS"
        );
        assert_eq!(state.serious_events.len(), powers.len());
        let collected = powers
            .iter()
            .try_fold(Units::ZERO, |sum, power| {
                let assessment = state.monetary_assessment(power.pool).unwrap();
                assert_eq!(assessment.collected, assessment.nominal);
                assert_eq!(assessment.debt, Units::ZERO);
                assert!(state.is_tombstoned(power.pool));
                sum.checked_add(assessment.collected)
            })
            .unwrap();
        assert_eq!(state.locked_treasury(), collected);
        assert_eq!(state.locked_treasury(), after_penalties);
        assert_eq!(state.funded_subsidy_atoms(), 4_000_000);
        assert_eq!(state.funded_fee_atoms(), 7);
        let initial_assets = state
            .pools
            .values()
            .map(|p| u128::from(p.initial_assets.get()))
            .sum::<u128>();
        let remaining_assets = state
            .pools
            .values()
            .map(|p| {
                u128::from(p.pool.backing.get())
                    + u128::from(p.commission.reserve.get())
                    + u128::from(p.held.get())
                    + u128::from(p.unbonded.get())
                    + p.paid_native
            })
            .sum::<u128>();
        assert_eq!(
            remaining_assets + u128::from(state.locked_treasury().get()),
            initial_assets + u128::from(Units::from_atoms(4_000_007).unwrap().get())
        );
        assert_eq!(
            state
                .funding_record(terminal_height)
                .unwrap()
                .allocations
                .values()
                .map(|record| record.allocation_atoms)
                .sum::<u64>(),
            4_000_007
        );
        assert!(state.schedules == prior_schedules);
        assert!(
            prior_blocks
                .iter()
                .all(|(h, block)| state.blocks.get(h) == Some(block))
        );
        assert!(state.consumed == prior_consumed && state.spent == prior_spent);
        if let Some(id) = pending {
            assert!(Some(&state.requests[&id]) == prior_request.as_ref());
            assert_eq!(
                state.requests[&id].effective_height,
                (terminal_height == 6).then_some(7)
            );
            assert!(state.requests[&id].result.is_none());
        }
        let bytes = state.encode().unwrap();
        assert_eq!(&bytes[..8], b"CECSTK\x0e\x00");
        let mut reopened = State::decode(
            &state.genesis,
            &shared_fixture(3).trust,
            state.config,
            &bytes,
        )
        .unwrap();
        assert!(state == reopened);
        assert_eq!(
            reopened.begin_finalized(
                terminal_height + 1,
                terminal_height + 1,
                0,
                [250; 32],
                [99; 32],
                &[]
            ),
            Err(Reject::Authorization)
        );
        assert!(
            reopened
                .begin_commission_proposal(terminal_height + 1)
                .is_err()
        );
        assert_eq!(reopened.encode().unwrap(), bytes);
        // Removing or inventing the authenticated tag cannot silently restore
        // ordinary execution or fabricate finalized authority.
        reopened.halted_no_eligible = false;
        assert!(reopened.encode().is_err());
    }
    let mut ordinary = initial(3);
    first_block(&mut ordinary);
    ordinary.halted_no_eligible = true;
    assert!(ordinary.encode().is_err());
}

#[test]
fn s07_h01_online_absence_and_time_do_not_manufacture_halt() {
    let mut state = initial(3);
    first_block(&mut state);
    let bytes = state.encode().unwrap();
    // No finalized input means no state transition: absent online quorum and
    // a controller timeout cannot insert evidence or a terminal record.
    assert_eq!(state.terminal_halt(), None);
    assert_eq!(state.encode().unwrap(), bytes);
    state
        .begin_finalized(2, EVIDENCE_SECONDS + 10, 0, [2; 32], [99; 32], &[])
        .unwrap();
    state.finish_finalized(4, 0).unwrap();
    assert_eq!(state.terminal_halt(), None);
    assert!(state.serious_events.is_empty());
    assert_eq!(state.current.len(), 4);
    assert_eq!(state.funded_subsidy_atoms(), 4);
}

#[test]
fn s07_tombstone_preserves_emitted_h_plus_one_and_removes_at_h_plus_two() {
    let mut state = initial(3);
    for height in 1..=5 {
        state
            .begin_finalized(height, height, 0, [height as u8; 32], [99; 32], &[])
            .unwrap();
        state.finish_finalized(4, 0).unwrap();
    }
    let old = state.current.clone();
    let promise = state.schedules[&7].clone();
    let offender = old[0];
    let mut evidence = observation(71, 6, 6, 0);
    evidence.offense_nanos = 0;
    let checked = verdict(&state, &evidence, 0);
    apply(&mut state, 6, 0, &[evidence], vec![checked]).unwrap();
    assert!(state.validate_durable().is_ok(), "durable at H");
    assert!(state.is_tombstoned(offender.pool));
    assert!(state.consensus_key_tombstoned(offender.consensus));
    assert!(state.schedules[&7] == promise);
    assert_eq!(state.current, old);
    assert_eq!(state.schedules[&8].powers.len(), 3);
    assert!(
        !state.schedules[&8]
            .powers
            .iter()
            .any(|p| p.pool == offender.pool)
    );
    assert!(
        state
            .pending_entry_metadata(
                offender.pool,
                Role::SelfBond,
                Units::from_atoms(1).unwrap(),
                [72; 32]
            )
            .is_err()
    );
    let event = state.serious_event(offender.pool).unwrap().clone();
    let treasury = state.locked_treasury();
    for height in 7..=10 {
        state
            .begin_finalized(height, height, 0, [height as u8; 32], [99; 32], &[])
            .unwrap();
        let effects = state.finish_finalized(4, 0).unwrap();
        assert!(state.validate_durable().is_ok(), "durable at {height}");
        assert_eq!(
            effects.effective.iter().any(|p| p.pool == offender.pool),
            height == 7
        );
        assert_eq!(
            state.blocks[&height]
                .allocations
                .contains_key(&offender.pool),
            height == 7
        );
        if let Some(powers) = effects.validator_update {
            assert!(
                !powers
                    .iter()
                    .any(|p| p.pool == offender.pool || p.consensus == offender.consensus)
            );
        }
    }
    assert_eq!(state.serious_event(offender.pool), Some(&event));
    assert_eq!(state.locked_treasury(), treasury);
    let reopened = State::decode(
        &state.genesis,
        &shared_fixture(3).trust,
        state.config,
        &state.encode().unwrap(),
    )
    .unwrap();
    assert!(reopened == state);
    // New-key identity aliases and old-key aliases cannot bypass either filter.
    let mut aliases = vec![
        Power {
            consensus: [73; 32],
            ..offender
        },
        Power {
            pool: [74; 32],
            ..offender
        },
    ];
    state.exclude_tombstones(&mut aliases, state.height);
    assert!(aliases.is_empty());
}

#[test]
fn s07_epoch_security_composition_emits_one_vector_without_retroactive_removal() {
    let mut state = initial(3);
    for height in 1..=4 {
        state
            .begin_finalized(height, height, 0, [height as u8; 32], [99; 32], &[])
            .unwrap();
        state.finish_finalized(0, 0).unwrap();
    }
    let offender = state.current[0];
    let mut evidence = observation(75, 5, 5, 0);
    evidence.offense_nanos = 0;
    let checked = verdict(&state, &evidence, 0);
    apply(&mut state, 5, 0, &[evidence], vec![checked]).unwrap();
    assert_eq!(state.schedules.len(), 1);
    assert_eq!(state.schedules[&7].emitted_height, 5);
    assert_eq!(state.schedules[&7].powers.len(), 3);
    assert!(state.current.iter().any(|p| p.pool == offender.pool));
    assert!(
        state
            .authority_at(1)
            .unwrap()
            .iter()
            .any(|p| p.pool == offender.pool)
    );
    let reopened = State::decode(
        &state.genesis,
        &shared_fixture(3).trust,
        state.config,
        &state.encode().unwrap(),
    )
    .unwrap();
    assert!(reopened == state);
}
#[test]
fn s07_reducer_selection_permutations_duplicates_and_durable_codec() {
    let mut base = initial(3);
    first_block(&mut base);
    let a = observation(11, 2, 2, 0);
    let b = observation(10, 2, 2, 0);
    let c = observation(12, 2, 2, 0);
    let va = verdict(&base, &a, 0);
    let vb = verdict(&base, &b, 0);
    let mut vc = verdict(&base, &c, 1);
    vc.category = Some(EvidenceCategory::AttributableLightClientAttack);
    vc.conflicting_height = Some(1);
    vc.offenders.push(EvidenceOffender {
        consensus: base.current[2].consensus,
        power: base.current[2].power,
        attribution_height: 1,
    });
    vc.offenders.sort_by_key(|o| o.consensus);
    let money = base.pools.clone();
    let mut first = base.clone();
    let mut reversed = base.clone();
    apply(
        &mut first,
        2,
        0,
        &[a.clone(), b.clone(), c.clone()],
        vec![va.clone(), vb.clone(), vc.clone()],
    )
    .unwrap();
    apply(&mut reversed, 2, 0, &[c, b, a], vec![vc, vb, va]).unwrap();
    assert!(first.serious_events == reversed.serious_events);
    assert!(first.evidence_verdicts == reversed.evidence_verdicts);
    assert!(first.pools != money);
    assert_eq!(first.locked_treasury(), reversed.locked_treasury());
    assert!(first.locked_treasury() > Units::ZERO);
    assert_eq!(first.serious_events.len(), 3);
    let validator = first.current[0].pool;
    let selected = first.serious_event(validator).unwrap().clone();
    assert_eq!(selected.evidence, [10; 32]);
    assert_eq!(
        first.serious_assessment(selected.validator),
        Some(SeriousAssessment::FullyCollected)
    );
    assert_eq!(first.evidence_status(), EvidenceStatus::Complete);
    let repeated = observation(10, 3, 3, 0);
    let v = verdict(&first, &repeated, 0);
    apply(&mut first, 3, 0, &[repeated], vec![v]).unwrap();
    assert_eq!(first.serious_event(validator), Some(&selected));
    assert_eq!(
        first.evidence_verdicts.last().unwrap().verdict.disposition,
        EvidenceDisposition::DuplicateAlreadyRecorded
    );
    let bytes = first.encode().unwrap();
    let fixture = shared_fixture(3);
    let reopened = State::decode(&first.genesis, &fixture.trust, first.config, &bytes).unwrap();
    assert!(first == reopened);
    let mut wrong = bytes;
    wrong[6] = 10; // An old-format state must not be rebound into the S07 profile.
    assert!(State::decode(&first.genesis, &fixture.trust, first.config, &wrong).is_err());
}
#[test]
fn s07_reducer_cec_nanosecond_cutoff_engine_expiry_and_nonattribution() {
    let mut base = initial(3);
    first_block(&mut base);
    for (nanos, timely) in [(499, true), (500, true), (501, false)] {
        let mut state = base.clone();
        let e = observation(20, 2, 1 + EVIDENCE_SECONDS, nanos);
        let v = verdict(&state, &e, 0);
        assert_eq!(state.evidence_assessment(&e).unwrap().timely, timely);
        apply(&mut state, e.finalized_seconds, nanos, &[e], vec![v]).unwrap();
        assert_eq!(state.serious_events.len(), usize::from(timely));
        assert_eq!(state.evidence_status(), EvidenceStatus::Complete);
    }
    let mut state = base.clone();
    let e = observation(21, 2, 2, 0);
    let mut v = verdict(&state, &e, 0);
    v.engine_expired = true;
    v.disposition = EvidenceDisposition::VerifiedLate;
    apply(&mut state, 2, 0, &[e], vec![v]).unwrap();
    assert!(state.serious_events.is_empty());
    let e = observation(22, 3, 3, 0);
    let mut v = verdict(&state, &e, 0);
    v.category = Some(EvidenceCategory::AttributableLightClientAttack);
    v.disposition = EvidenceDisposition::VerifiedNonAttributable;
    v.conflicting_height = Some(2);
    v.offenders.clear();
    v.engine_expired = true;
    apply(&mut state, 3, 0, &[e], vec![v]).unwrap();
    assert!(state.serious_events.is_empty());
    assert_eq!(state.evidence_status(), EvidenceStatus::Complete);
}
#[test]
fn s07_reducer_withholding_and_later_categories_never_reselect() {
    let mut base = initial(1);
    first_block(&mut base);
    let first = observation(31, 2, 2, 0);
    let withheld = observation(30, 3, 3, 0);
    let vf = verdict(&base, &first, 0);
    let vw = verdict(&base, &withheld, 0);
    let mut visible = base.clone();
    apply(&mut visible, 2, 0, &[first], vec![vf]).unwrap();
    let selected = visible.serious_events.clone();
    apply(&mut visible, 3, 0, &[withheld.clone()], vec![vw.clone()]).unwrap();
    assert!(visible.serious_events == selected);
    // Withholding before first finalization can change the selected reference;
    // deterministic same-block ordering does not claim censorship resistance.
    let mut alternate = base;
    let mut earlier_inclusion = withheld;
    earlier_inclusion.finalized_height = 2;
    earlier_inclusion.finalized_seconds = 2;
    apply(&mut alternate, 2, 0, &[earlier_inclusion], vec![vw]).unwrap();
    assert_ne!(
        visible.serious_events.values().next().unwrap().evidence,
        alternate.serious_events.values().next().unwrap().evidence
    );
    let e = observation(29, 4, 4, 0);
    let mut v = verdict(&visible, &e, 0);
    v.category = Some(EvidenceCategory::AttributableLightClientAttack);
    v.conflicting_height = Some(2);
    apply(&mut visible, 4, 0, &[e], vec![v]).unwrap();
    assert!(visible.serious_events == selected);

    // An earlier offense presented in a later finalized block cannot replace
    // the already selected first-finalized event.
    let mut later = initial(1);
    first_block(&mut later);
    apply(&mut later, 2, 0, &[], vec![]).unwrap();
    let mut e = observation(61, 3, 3, 0);
    e.offense_height = 2;
    e.offense_seconds = 2;
    e.offense_nanos = 0;
    let v = verdict(&later, &e, 0);
    apply(&mut later, 3, 0, &[e], vec![v]).unwrap();
    let selected = later.serious_events.clone();
    let e = observation(60, 4, 4, 0);
    let v = verdict(&later, &e, 0);
    apply(&mut later, 4, 0, &[e], vec![v]).unwrap();
    assert!(later.serious_events == selected);
    assert_eq!(selected.values().next().unwrap().reference_height, 2);
}
#[test]
fn s07_reducer_refuses_unchecked_wrong_history_bounds_and_refuses_unsupported() {
    let mut state = initial(1);
    first_block(&mut state);
    let before = state.clone();
    let e = observation(40, 2, 2, 0);
    assert!(
        state
            .begin_finalized(2, 2, 0, [3; 32], [99; 32], &[e.clone()])
            .is_err()
    );
    assert!(state == before);
    let mut v = verdict(&state, &e, 0);
    v.offenders[0].power += 1;
    assert!(apply(&mut state, 2, 0, &[e.clone()], vec![v]).is_err());
    assert!(state == before);
    let mut v = verdict(&state, &e, 0);
    v.offenders = (0..=MAX_EVIDENCE_OFFENDERS)
        .map(|i| EvidenceOffender {
            consensus: [i as u8 + 1; 32],
            power: 1,
            attribution_height: 1,
        })
        .collect();
    assert!(apply(&mut state, 2, 0, &[e.clone()], vec![v]).is_err());
    assert!(state == before);
    let mut v = verdict(&state, &e, 0);
    v.category = None;
    v.disposition = EvidenceDisposition::VerifiedNonAttributable;
    v.offenders.clear();
    assert!(apply(&mut state, 2, 0, &[e], vec![v]).is_err());
    assert!(state == before);
    assert!(state.serious_events.is_empty());
    assert_eq!(state.evidence_status(), EvidenceStatus::Complete);
}
#[test]
fn s07_reducer_synthetic_historical_key_alias_keeps_stable_pool() {
    let mut state = initial(1);
    first_block(&mut state);
    let e = observation(50, 2, 2, 0);
    let v = verdict(&state, &e, 0);
    apply(&mut state, 2, 0, &[e], vec![v]).unwrap();
    let selected = state.serious_events.clone();
    // Synthetic authenticated-mapping UNIT DATA only. Production rotation and
    // durable key-history mutation remain unsupported and owned by S08.
    let mut alias = state.current.clone();
    alias[0].consensus = [201; 32];
    state.history.insert(2, alias.clone());
    state.current = alias;
    let mut e = observation(51, 3, 3, 0);
    e.offense_height = 2;
    e.offense_seconds = 2;
    e.offense_nanos = 0;
    let mut v = verdict(&state, &e, 0);
    v.offenders[0].attribution_height = 2;
    let before = state.clone();
    assert!(matches!(
        apply(&mut state, 3, 0, &[e.clone()], vec![v.clone()]),
        Err(Reject::Authorization)
    ));
    assert!(state == before);
    // The owning E01 selector can still be exercised on labelled mapping DATA.
    // This deliberately lacks authenticated rotation/scheduling authority and
    // must never be encoded or promoted into a complete monetary transition.
    let mut selection_data = before.clone();
    selection_data.height = 3;
    selection_data.seconds = 3;
    let mut block = selection_data.blocks[&2].clone();
    block.block = [3; 32];
    block.seconds = 3;
    selection_data.blocks.insert(3, block);
    selection_data.evidence.push(e.clone());
    selection_data
        .ingest_checked_evidence(3, [3; 32], &[e], &[v])
        .unwrap();
    assert!(selection_data.serious_events == selected);
    assert!(state.serious_events == selected);
}
