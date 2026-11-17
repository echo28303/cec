//! COMPONENT DATA: 65 genuinely accrued commission origins through ordinary
//! State ownership, completion and monetary reducers. Header/claim/output DATA
//! are not proof verification, native signatures or an ordinary-note spend.
use super::*;
use cec_nam::dpos::Statement;
use monetary_state::{EconomicDebit, EconomicDebitKind};
use std::path::Path;

#[derive(Clone)]
struct Step {
    height: u64,
    seconds: u64,
    selection: Option<crate::retained_lifetime::SelectedSegment>,
    claim: Option<Statement>,
    reward: u64,
}

fn seconds(height: u64, age: u64) -> u64 {
    100 + 12 * (height - 1) + age
}

fn begin(
    state: &mut State,
    height: u64,
    age: u64,
) -> Option<crate::retained_lifetime::SelectedSegment> {
    let selection = if height % 20 == 19 {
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
                    .map(|s| s.transition.identity().unwrap())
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
    } else {
        None
    };
    state
        .begin_finalized(
            height,
            seconds(height, age),
            0,
            [height as u8; 32],
            [199; 32],
            &[],
        )
        .unwrap();
    if let Some(selected) = &selection {
        state.select_retained_segment(selected.clone()).unwrap();
    }
    selection
}

fn statement(
    state: &State,
    action: Action,
    tag: u8,
    input: Option<Metadata>,
    outputs: Vec<Metadata>,
) -> Statement {
    Statement {
        nam_context: state.genesis.context().identity(),
        native_root: state.genesis.root(),
        binding: state.binding(),
        profile: Artifacts::profile(),
        checkpoint: state.checkpoint(),
        action,
        entitlement: [0; 32],
        commission_selection: None,
        reserve_selection: None,
        target_atoms: None,
        move_destination: None,
        genesis_owner: scalar(0),
        root: if input.is_some() {
            state.root().unwrap()
        } else {
            scalar(0)
        },
        nullifiers: input.iter().map(|_| scalar(tag)).collect(),
        inputs: input.into_iter().collect(),
        outputs: outputs
            .into_iter()
            .enumerate()
            .map(|(i, m)| (scalar(150 + 4 * tag + i as u8), m))
            .collect(),
        payout_atoms: 0,
        payout_commitment: None,
    }
}

fn refuse(state: &State, s: &Statement) {
    let before = state.clone();
    let root = state.retained_history_root();
    assert!(state.check(s).is_err());
    assert!(*state == before);
    assert_eq!(state.retained_history_root(), root);
}

// Same explicit public DATA seam as the existing A3 component tests. It uses
// the actual V2 append/spend/source owners and never constructs CheckedClaim.
fn apply_data(state: &mut State, s: &Statement) {
    state.check(s).unwrap();
    let before = state.clone();
    let mut next = state.clone();
    let freed = if s.action == Action::Adopt {
        next.commission_claim_budget(&before.statement_credit(s).unwrap())
    } else {
        s.inputs
            .iter()
            .map(|m| before.claim_reserved_slots(m))
            .sum()
    };
    let added = s
        .outputs
        .iter()
        .map(|(_, m)| before.claim_reserved_slots(m))
        .sum::<u32>();
    next.reserved_slots = next
        .reserved_slots
        .checked_sub(freed)
        .unwrap()
        .checked_add(added)
        .unwrap();
    next.append_claims(&s.outputs.iter().map(|(cm, _)| *cm).collect::<Vec<_>>())
        .unwrap();
    if s.action == Action::Adopt {
        next.materialize_credit(before.statement_credit(s).unwrap())
            .unwrap();
        next.consume_source(s.entitlement).unwrap();
    } else {
        for nf in &s.nullifiers {
            next.spend_claim(nf.bytes()).unwrap();
        }
    }
    if s.action == Action::RequestExit {
        next.requests.insert(
            s.nullifiers[0].bytes(),
            scheduler::Request {
                mode: scheduler::RequestMode::Fixed,
                statement: digest(b"CEC/DPoS/owner-request/v1", &[&s.encode().unwrap()]),
                pending: s.outputs.last().unwrap().1.clone(),
                requested_height: next.height,
                requested_seconds: next.seconds,
                effective_height: None,
                result: None,
                realized: false,
            },
        );
    }
    if s.action == Action::RealizeExit {
        next.update_request_record(s.inputs[0].reservation, |r| {
            r.realized = true;
            Ok(())
        })
        .unwrap();
    }
    if s.payout_atoms > 0 {
        let paid = Units::from_atoms(s.payout_atoms).unwrap();
        let height = next.height;
        let frontier = next.config.retained_frontier();
        let pool = next.account_mut(s.inputs[0].pool).unwrap();
        pool.held = pool.held.checked_sub(paid).unwrap();
        pool.paid_native += u128::from(paid.get());
        if !frontier {
            *pool.paid_by_height.entry(height).or_default() += u128::from(paid.get());
        }
    }
    next.apply_completion_transition(&before, s, false).unwrap();
    let kind = match s.action {
        Action::RequestExit => Some(EconomicDebitKind::ReserveBranches {
            count: before.economic_reservation_count(s).unwrap() as u32,
        }),
        Action::Redeem => Some(EconomicDebitKind::Redeem {
            domain: before.economic_exit_domain(&s.inputs[0]).unwrap(),
        }),
        _ => None,
    };
    if let Some(kind) = kind {
        let reservation = matches!(kind, EconomicDebitKind::ReserveBranches { .. });
        let debit = EconomicDebit {
            height: next.height,
            operation_index: 0,
            statement: digest(b"CEC/DPoS/owner-request/v1", &[&s.encode().unwrap()]),
            nullifier: s.nullifiers[0].bytes(),
            second_nullifier: None,
            pool: s.inputs[0].pool,
            role: s.inputs[0].role,
            kind,
            input_units: if reservation {
                Units::ZERO
            } else {
                s.inputs[0].units.units().unwrap()
            },
            payout_atoms: s.payout_atoms,
            carry: if reservation {
                Units::ZERO
            } else {
                s.outputs[0].1.units.units().unwrap()
            },
        };
        if !next.config.retained_frontier() {
            next.monetary_debits.push(debit.clone());
        }
        next.update_economic(|current, book| current.economic_apply_debit(book, &debit))
            .unwrap();
    }
    next.archive_completed_operations().unwrap();
    next.validate().unwrap();
    next.inherit_checked_reward_history(&before).unwrap();
    *state = next;
}

fn finish(
    state: &mut State,
    trace: &mut Vec<Step>,
    selection: Option<crate::retained_lifetime::SelectedSegment>,
    claim: Option<Statement>,
    reward: u64,
) {
    assert!(
        selection.is_none() || claim.is_none(),
        "selector DATA is a singleton"
    );
    if let Some(s) = &claim {
        apply_data(state, s);
    }
    let height = state.height;
    let seconds = state.seconds;
    state.finish_finalized(reward, 0).unwrap();
    trace.push(Step {
        height,
        seconds,
        selection,
        claim,
        reward,
    });
}

fn decode(state: &State, trust: &Trust, raw: &[u8], directory: &Path) -> Result<State> {
    State::decode_retained(
        &state.genesis,
        trust,
        state.config,
        raw,
        directory,
        State::retained_page_context(&state.genesis, state.config),
    )
}

#[test]
fn a6_wide_commission_whole_exit_payout_replay_and_page_refusals() {
    // The profile requires four genuine selected pools. Uniform 100% rates
    // keep the selected pool's 65 accruals in one genuine weight class, isolating
    // width from the separately bounded price-class envelope. Nontrivial
    // rounding remains covered by monetary tests.
    let f = build_fixture_schedule_policy_with_rates(
        1_000_000,
        false,
        4,
        false,
        2,
        gp::Schedule {
            origin_height: 0,
            interval_blocks: 1,
        },
        resource_policy(),
        Some(1_000_000),
    );
    let config = Config {
        local_profile: cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile(),
        trust_seconds: 5 * 86400,
        evidence_seconds: 6 * 86400,
        unbonding_seconds: 7 * 86400,
        ..f.state.config
    };
    assert!(config.retained_frontier());
    assert_eq!(config.epoch_blocks(), 5);
    let root = std::env::temp_dir().join(format!("cec-a6-wide-{}", std::process::id()));
    assert!(!root.exists());
    std::fs::create_dir(&root).unwrap();
    let directory = root.join("original");
    let replay_dir = root.join("independent-replay");
    let context = State::retained_page_context(&f.state.genesis, config);
    let mut state =
        State::initialize_retained(&f.state.genesis, &f.trust, config, &directory, context)
            .unwrap();
    assert_eq!(state.current().len(), 4);
    let initial = state.diagnostics();
    let mut trace = Vec::new();
    for height in 1..=65 {
        let selection = begin(&mut state, height, 0);
        finish(&mut state, &mut trace, selection, None, 4_000_000);
        if matches!(height, 1 | 5 | 10) {
            assert_eq!(state.height, height);
        }
    }
    let pool = state
        .pool_ids()
        .into_iter()
        .max_by_key(|pool| state.diagnostics_for(*pool).unwrap().commission_units)
        .unwrap();
    let credit = state.commission_credit_through(pool, 65).unwrap();
    assert_eq!(credit.kind, CommissionKind::Shares);
    assert_eq!(credit.through_height, 65);
    // A preview is DATA until the ordinary owning Adopt materializes it.
    assert!(state.economic_portion_count(&credit.metadata).is_err());
    assert_eq!(
        credit.metadata.units.get(),
        u128::from(65 * 4_000_000u64) * u128::from(Q)
    );
    let selection = begin(&mut state, 66, 0);
    let mut adopt = statement(
        &state,
        Action::Adopt,
        1,
        None,
        vec![credit.metadata.clone()],
    );
    adopt.entitlement = credit.identity;
    adopt.commission_selection = Some(credit.selection());
    adopt.genesis_owner = state.financial_owner(pool).unwrap();
    let mut crossed = adopt.clone();
    crossed.nam_context[0] ^= 1;
    refuse(&state, &crossed);
    let mut future = adopt.clone();
    future.commission_selection.as_mut().unwrap().through_height = 66;
    refuse(&state, &future);
    finish(&mut state, &mut trace, selection, Some(adopt.clone()), 0);
    refuse(&state, &adopt);
    assert!(state.source_consumed_checked(credit.identity).unwrap());
    assert_eq!(state.economic_portion_count(&credit.metadata), Ok(65));
    assert!(
        state
            .commission_credit_record(pool, credit.identity)
            .unwrap()
            .unwrap()
            .metadata
            == credit.metadata
    );
    let raw = state.encode().unwrap();
    state = decode(&state, &f.trust, &raw, &directory).unwrap();
    let selection = begin(&mut state, 67, 0);
    // A separate public DATA branch exercises actual owning partial
    // admission and E. The original main branch below still takes the WHOLE
    // right, preserving the existing payout/replay discriminator.
    let before = state.clone();
    let outputs = state
        .requested_metadata(
            &credit.metadata,
            Shares::new(credit.metadata.units.get() / 2),
            scalar(12).bytes(),
        )
        .unwrap();
    let partial_pending = outputs.last().unwrap().clone();
    assert_eq!(state.economic_portion_count(&partial_pending), Ok(65));
    let partial = statement(
        &state,
        Action::RequestExit,
        12,
        Some(credit.metadata.clone()),
        outputs,
    );
    let mut partial_state = state.clone();
    let mut partial_trace = trace.clone();
    finish(
        &mut partial_state,
        &mut partial_trace,
        selection.clone(),
        Some(partial),
        0,
    );
    while partial_state
        .result_checked(partial_pending.reservation)
        .unwrap()
        .is_none()
    {
        assert!(partial_state.height < 75, "partial E watchdog");
        let next = partial_state.height + 1;
        let selected = begin(&mut partial_state, next, 0);
        finish(&mut partial_state, &mut partial_trace, selected, None, 0);
    }
    let partial_result = partial_state
        .result_checked(partial_pending.reservation)
        .unwrap()
        .unwrap();
    assert!(partial_result.metadata.units > Units::ZERO);
    // The fixture has one SelfBond genesis entitlement per selected pool
    // plus its independent Delegation entitlement. A paged commission exit
    // must preserve that exact complex projection, regardless of pool count.
    assert_eq!(
        partial_state.monetary.as_ref().unwrap().origins,
        before.monetary.as_ref().unwrap().origins,
    );
    assert_eq!(
        partial_state.monetary.as_ref().unwrap().reserved_branches,
        0
    );
    assert!(state == before);
    let outputs = state
        .requested_metadata(&credit.metadata, credit.metadata.units, scalar(2).bytes())
        .unwrap();
    let pending = outputs.last().unwrap().clone();
    let request = statement(
        &state,
        Action::RequestExit,
        2,
        Some(credit.metadata.clone()),
        outputs,
    );
    let mut crossed = request.clone();
    crossed.inputs[0].pool = [77; 32];
    refuse(&state, &crossed);
    finish(&mut state, &mut trace, selection, Some(request.clone()), 0);
    refuse(&state, &request);
    while state.result_checked(pending.reservation).unwrap().is_none() {
        assert!(state.height < 75, "finite component scheduler watchdog");
        let next = state.height + 1;
        let selection = begin(&mut state, next, 0);
        finish(&mut state, &mut trace, selection, None, 0);
    }
    let result = state.result_checked(pending.reservation).unwrap().unwrap();
    assert!(result.effective_height > 67);
    assert_eq!(result.requested_units, credit.metadata.units);
    let held = result.metadata.units;
    assert_eq!(held.get(), u128::from(65 * 4_000_000u64) * u128::from(Q));
    assert!(state.closure_metadata(&result.metadata).is_err());
    let next = state.height + 1;
    let clear = u64::try_from(result.metadata.maturity_seconds)
        .unwrap()
        .max(result.liability_deadline + 1);
    let age = clear.saturating_sub(seconds(next, 0));
    let selection = begin(&mut state, next, age);
    let exit = state.realized_metadata(&pending).unwrap();
    let realize = statement(
        &state,
        Action::RealizeExit,
        3,
        Some(pending),
        vec![exit.clone()],
    );
    finish(&mut state, &mut trace, selection, Some(realize.clone()), 0);
    refuse(&state, &realize);
    let next = state.height + 1;
    let selection = begin(&mut state, next, age);
    let resolved = state.closure_metadata(&exit).unwrap();
    let close = statement(
        &state,
        Action::Settle,
        4,
        Some(exit),
        vec![resolved.clone()],
    );
    finish(&mut state, &mut trace, selection, Some(close.clone()), 0);
    refuse(&state, &close);
    let next = state.height + 1;
    let selection = begin(&mut state, next, age);
    let (carry, payout) = state.redeemed_metadata(&resolved).unwrap();
    assert!(payout > 0);
    assert_eq!(
        u128::from(payout) * u128::from(Q) + carry.units.get(),
        held.get()
    );
    let mut redeem = statement(
        &state,
        Action::Redeem,
        5,
        Some(resolved),
        vec![carry.clone()],
    );
    redeem.payout_atoms = payout;
    redeem.payout_commitment = Some(scalar(222));
    let mut overpaid = redeem.clone();
    overpaid.payout_atoms += 1;
    refuse(&state, &overpaid);
    finish(&mut state, &mut trace, selection, Some(redeem.clone()), 0);
    refuse(&state, &redeem);
    assert_eq!(state.claim_count(), 5);
    assert_eq!(state.monetary.as_ref().unwrap().reserved_branches, 0);
    assert_eq!(state.funded_subsidy_atoms(), 260_000_000);
    assert_eq!(state.funded_fee_atoms(), 0);
    let final_pool = state.diagnostics();
    assert_eq!(final_pool.paid_native, u128::from(payout) * u128::from(Q));
    assert_eq!(
        final_pool
            .backing
            .checked_add(final_pool.commission_reserve)
            .unwrap()
            .checked_add(final_pool.held_reserve)
            .unwrap()
            .get() as u128
            + final_pool.paid_native,
        initial
            .backing
            .checked_add(initial.commission_reserve)
            .unwrap()
            .get() as u128
            + 260_000_000u128 * u128::from(Q)
    );
    let encoded = state.encode().unwrap();
    let reopened = decode(&state, &f.trust, &encoded, &directory).unwrap();
    assert!(reopened == state);
    assert_eq!(reopened.encode().unwrap(), encoded);
    let mut replay =
        State::initialize_retained(&f.state.genesis, &f.trust, config, &replay_dir, context)
            .unwrap();
    for step in &trace {
        replay
            .begin_finalized(
                step.height,
                step.seconds,
                0,
                [step.height as u8; 32],
                [199; 32],
                &[],
            )
            .unwrap();
        if let Some(selected) = &step.selection {
            replay.select_retained_segment(selected.clone()).unwrap();
        }
        if let Some(s) = &step.claim {
            apply_data(&mut replay, s);
        }
        replay.finish_finalized(step.reward, 0).unwrap();
    }
    assert_eq!(replay.encode().unwrap(), encoded);
    let mut wrong = context;
    wrong.config[0] ^= 1;
    assert!(
        State::decode_retained(
            &state.genesis,
            &f.trust,
            config,
            &encoded,
            &directory,
            wrong
        )
        .is_err()
    );
    // Fault only this owned public component root object, restoring the valid
    // inode before assertions. No private state or historical run is accessed.
    let root_value: serde_json::Value =
        serde_json::from_slice(&state.retained_blocks.as_ref().unwrap().encoded_root()).unwrap();
    let page = directory
        .join("objects")
        .join(root_value["index"]["hash"].as_str().unwrap());
    let saved = root.join("valid-page-retained");
    std::fs::rename(&page, &saved).unwrap();
    let missing_refused = decode(&state, &f.trust, &encoded, &directory).is_err();
    std::fs::rename(&saved, &page).unwrap();
    assert!(missing_refused);
    std::fs::rename(&page, &saved).unwrap();
    std::fs::write(&page, b"owned corrupt component public page").unwrap();
    std::fs::set_permissions(&page, std::fs::metadata(&saved).unwrap().permissions()).unwrap();
    let corrupt_refused = decode(&state, &f.trust, &encoded, &directory).is_err();
    std::fs::rename(&page, root.join("corrupt-page-receipt")).unwrap();
    std::fs::rename(&saved, &page).unwrap();
    assert!(corrupt_refused);
    assert_eq!(
        decode(&state, &f.trust, &encoded, &directory)
            .unwrap()
            .encode()
            .unwrap(),
        encoded
    );
    println!(
        "A6 WIDE COMPONENT PASS origins65/claims5/subsidy260000000; E{} F{} payout{} carry{}; independentreplay/reopen/scope/missing/corrupt refusals; no native proof or signing claim",
        result.effective_height,
        state.height,
        payout,
        carry.units.get()
    );
    drop(replay);
    drop(reopened);
    drop(state);
    std::fs::remove_dir_all(root).unwrap();
}
