//! COMPONENT DATA across two provisioned intervals. Genuine existing genesis
//! authorization is reused; supplied headers, claim appends and output points
//! below establish reducer/storage behavior, not proof/signature/native payouts.
use super::retained_partial_exit_tests::{
    apply_data, begin, genesis_fixture, statement, unchanged_refusal,
};
use super::*;
use monetary_state::{EconomicDebit, EconomicDebitKind};

// The public DATA seam mirrors the existing component helpers. It invokes the
// owning checked metadata, completion and monetary reducers without fabricating
// an opaque CheckedClaim (only proof verification may create that type).
fn target_data(state: &mut State, s: &cec_nam::dpos::Statement) {
    assert!(matches!(
        s.action,
        Action::RequestTarget | Action::RealizeTarget
    ));
    state.check(s).unwrap();
    let before = state.clone();
    state.reserved_slots = state.reserved_slots
        - s.inputs
            .iter()
            .map(|m| state.claim_reserved_slots(m))
            .sum::<u32>()
        + s.outputs
            .iter()
            .map(|(_, m)| state.claim_reserved_slots(m))
            .sum::<u32>();
    state
        .commitments
        .extend(s.outputs.iter().map(|(cm, _)| *cm));
    state.spent.extend(s.nullifiers.iter().map(|nf| nf.bytes()));
    if s.action == Action::RequestTarget {
        let selected = before
            .select_target(
                &s.inputs[0],
                s.target_atoms.unwrap(),
                s.nullifiers[0].bytes(),
                0,
            )
            .unwrap();
        state.requests.insert(
            s.nullifiers[0].bytes(),
            scheduler::Request {
                pending: selected.pending().unwrap(),
                mode: scheduler::RequestMode::Target(selected),
                statement: digest(b"CEC/DPoS/owner-request/v1", &[&s.encode().unwrap()]),
                requested_height: state.height,
                requested_seconds: state.seconds,
                effective_height: None,
                result: None,
                realized: false,
            },
        );
    } else {
        state
            .requests
            .get_mut(&s.inputs[0].reservation)
            .unwrap()
            .realized = true;
    }
    state
        .apply_completion_transition(&before, s, false)
        .unwrap();
    if s.action == Action::RequestTarget {
        let debit = EconomicDebit {
            height: state.height,
            operation_index: 0,
            statement: digest(b"CEC/DPoS/owner-request/v1", &[&s.encode().unwrap()]),
            nullifier: s.nullifiers[0].bytes(),
            second_nullifier: None,
            pool: s.inputs[0].pool,
            role: s.inputs[0].role,
            kind: EconomicDebitKind::ReserveBranches {
                count: before.economic_reservation_count(s).unwrap() as u32,
            },
            input_units: Units::ZERO,
            payout_atoms: 0,
            carry: Units::ZERO,
        };
        state.monetary_debits.push(debit.clone());
        state
            .update_economic(|current, book| current.economic_apply_debit(book, &debit))
            .unwrap();
    }
    state.validate().unwrap();
}

fn select_interval(state: &mut State, context: crate::page_store::Context) {
    let cut = state.height();
    let end = state.retained_selected_end().unwrap();
    assert_eq!(cut + 2, end);
    let previous = state.retained_selection();
    let transition = crate::retained_lifetime::Transition {
        context: crate::Context {
            network: context.network,
            config: context.config,
            profile: state.genesis.context().proof,
        },
        genesis: state.genesis.context().genesis,
        engine_genesis: [171; 32],
        generation: end / 20,
        predecessor: previous
            .map(|s| s.transition.identity().unwrap())
            .unwrap_or([0; 32]),
        predecessor_end: end,
        cut_height: cut,
        cut_state: [172; 32],
        cut_block: state.history_record(cut).unwrap().unwrap().block,
        history_root: state.retained_history_root().unwrap(),
        native_input: [173; 32],
    };
    begin(state, cut + 1, 0);
    state
        .select_retained_segment(crate::retained_lifetime::SelectedSegment {
            transition,
            selecting_block: [(cut + 1) as u8; 32],
        })
        .unwrap();
}

fn reopen(state: &State, trust: &Trust, directory: &std::path::Path) -> State {
    let encoded = state.encode().unwrap();
    let reopened = State::decode_retained(
        &state.genesis,
        trust,
        state.config,
        &encoded,
        directory,
        State::retained_page_context(&state.genesis, state.config),
    )
    .unwrap();
    assert!(reopened == *state);
    assert_eq!(reopened.encode().unwrap(), encoded);
    reopened
}

#[test]
fn a6_retained_fee_only_latent_vesting_and_repeated_no_excess_target() {
    let f = genesis_fixture();
    let config = Config {
        local_profile: cec_core::pndr_dpos_b10_a1_binding::profile(),
        trust_seconds: 5 * 86400,
        evidence_seconds: 6 * 86400,
        unbonding_seconds: 7 * 86400,
        ..f.state.config
    };
    assert_eq!(config.epoch_blocks(), 5);
    let directory = std::env::temp_dir().join(format!("cec-a6-families-{}", std::process::id()));
    assert!(!directory.exists());
    let context = State::retained_page_context(&f.state.genesis, config);
    let mut state =
        State::initialize_retained(&f.state.genesis, &f.trust, config, &directory, context)
            .unwrap();
    let locked = state.locked_allocation().unwrap().clone();
    assert_eq!(locked.schedule.height(45), Ok(45));
    let vesting = cec_nam::vesting::Statement::for_locked(
        state.genesis.context(),
        state.binding(),
        config.local_profile,
        &locked,
        45,
        scalar(250),
    )
    .unwrap();
    let mut active = state.initial_metadata(f.delegator).unwrap();
    let original = active.clone();
    let pool = active.pool;
    let initial = state.diagnostics_for(pool).unwrap();
    let initial_totals = state.diagnostics();
    let initial_native = state.genesis.registry().native().clone();
    let mut requests = Vec::new();
    let mut total_fees = 0u128;
    let mut before_vesting = None;
    for height in 1..=45 {
        if matches!(height, 19 | 39) {
            select_interval(&mut state, context);
        } else {
            begin(&mut state, height, 0);
        }
        assert_eq!(state.vesting_consumed_bitmap(), 0);
        assert_eq!(state.vesting_locked_atoms(), 45 * u128::from(gp::TRILLION));
        if height == 1 {
            let mut adopt = statement(&state, Action::Adopt, 1, None, vec![active.clone()]);
            adopt.entitlement = f.delegator;
            adopt.genesis_owner = state.entitlement(f.delegator).unwrap().owner;
            apply_data(&mut state, &adopt);
        }
        if matches!(height, 11 | 41) {
            // A very high explicit target returns the whole ownership once. It
            // creates neither zero Exit, phantom payout nor a fresh asset lane.
            let id = scalar(if height == 11 { 2 } else { 4 }).bytes();
            let outputs = state
                .requested_target_metadata(&active, 1_000_000_000, id)
                .unwrap();
            let mut s = statement(
                &state,
                Action::RequestTarget,
                if height == 11 { 2 } else { 4 },
                Some(active.clone()),
                outputs,
            );
            s.target_atoms = Some(1_000_000_000);
            let economic = state.monetary.as_ref().unwrap().clone();
            let mut crossed = s.clone();
            crossed.inputs[0].exposures[0].history[0] ^= 1;
            unchanged_refusal(&state, &crossed);
            let mut crossed = s.clone();
            crossed.nam_context[0] ^= 1;
            unchanged_refusal(&state, &crossed);
            target_data(&mut state, &s);
            let pending = &state.requests[&id].pending;
            assert_eq!(pending.units, Shares::ZERO);
            assert!(pending.exposures.is_empty());
            assert_eq!(state.economic_reservation_count(&s), Ok(0));
            assert_eq!(
                state.monetary.as_ref().unwrap().reserved_branches,
                economic.reserved_branches
            );
            let selected = state.target_selection(id).unwrap();
            assert_eq!(selected.retained_units, original.units);
            assert_eq!(selected.withdrawn_units, Shares::ZERO);
            requests.push((id, s.outputs[0].1.clone()));
            unchanged_refusal(&state, &s);
        }
        if matches!(height, 12 | 42) {
            let (id, pending) = requests.last().unwrap();
            let outputs = state.realized_target_metadata(pending).unwrap();
            assert_eq!(outputs.len(), 1);
            assert!(outputs[0].class == Class::Active);
            assert_eq!(outputs[0].units, original.units);
            assert_eq!(outputs[0].target_lineage, *id);
            let s = statement(
                &state,
                Action::RealizeTarget,
                if height == 12 { 3 } else { 5 },
                Some(pending.clone()),
                outputs.clone(),
            );
            let held = state.diagnostics_for(pool).unwrap().held_reserve;
            target_data(&mut state, &s);
            active = outputs[0].clone();
            assert!(state.result(*id).is_none());
            assert_eq!(state.diagnostics_for(pool).unwrap().held_reserve, held);
            assert!(state.realized_target_metadata(pending).is_err());
            unchanged_refusal(&state, &s);
        }
        if height == 44 {
            assert!(state.check_vesting(&vesting, height).is_err());
        }
        if height == 45 {
            before_vesting = Some(state.diagnostics_for(pool).unwrap());
            state.check_vesting(&vesting, height).unwrap();
            let mut crossed = vesting.clone();
            crossed.profile[0] ^= 1;
            assert!(state.check_vesting(&crossed, height).is_err());
            state.apply_vesting(&vesting).unwrap();
            assert!(state.apply_vesting(&vesting).is_err());
        }
        let fees = if matches!(height, 1 | 20 | 40) { 7 } else { 0 };
        total_fees += u128::from(fees);
        state.finish_finalized(0, fees).unwrap();
        assert_eq!(state.funded_subsidy_atoms(), 0);
        assert_eq!(state.funded_fee_atoms(), total_fees);
        let row = state.history_record(height).unwrap().unwrap();
        assert_eq!(row.reward_atoms, 0);
        assert_eq!(row.fee_atoms, fees);
        assert_eq!(
            row.allocations
                .values()
                .map(|a| a.allocation_atoms)
                .sum::<u64>(),
            fees
        );
        if matches!(height, 20 | 40) {
            state = reopen(&state, &f.trust, &directory);
        }
    }
    assert_eq!(state.retained_selected_end(), Some(60));
    assert_eq!(state.retained_selection().unwrap().transition.generation, 2);
    assert_eq!(state.vesting_consumed_bitmap(), 1u64 << 44);
    assert_eq!(state.vesting_delivered_atoms(), u128::from(gp::TRILLION));
    assert_eq!(state.vesting_locked_atoms(), 44 * u128::from(gp::TRILLION));
    assert_eq!(state.genesis.registry().native(), &initial_native);
    let totals = state.diagnostics();
    assert_eq!(totals.funded_rewards, 21 * u128::from(Q));
    assert_eq!(
        totals
            .backing
            .checked_add(totals.commission_reserve)
            .unwrap(),
        initial_totals
            .backing
            .checked_add(initial_totals.commission_reserve)
            .unwrap()
            .checked_add(Units::from_atoms(21).unwrap())
            .unwrap()
    );
    assert!(totals.commission_units > Shares::ZERO);
    assert_eq!(totals.paid_native, 0);
    let final_pool = state.diagnostics_for(pool).unwrap();
    let before = before_vesting.unwrap();
    assert_eq!(final_pool.backing, before.backing);
    assert_eq!(final_pool.commission_reserve, before.commission_reserve);
    assert_eq!(final_pool.held_reserve, Units::ZERO);
    assert_eq!(final_pool.delegator_units, initial.delegator_units);
    assert_eq!(final_pool.paid_native, 0);
    assert_eq!(state.monetary.as_ref().unwrap().reserved_branches, 0);
    assert_eq!(state.commitments.len(), 5); // Adopt and two request/return pairs.
    assert!(state.commitments.len() < 16);
    let reopened = reopen(&state, &f.trust, &directory);
    assert!(reopened.check_vesting(&vesting, 45).is_err());
    assert!(
        reopened
            .check_vesting(
                &cec_nam::vesting::Statement::for_locked(
                    reopened.genesis.context(),
                    reopened.binding(),
                    config.local_profile,
                    &locked,
                    1,
                    scalar(249)
                )
                .unwrap(),
                45
            )
            .is_ok()
    );
    // Only this disposable public component directory is removed.
    std::fs::remove_dir_all(directory).unwrap();
    println!(
        "A6 COMPONENT retained two intervals: subsidy0/fees21; repeated no-excess ownership5 facts/no payout; independent latent tranche45 consumed once, tranche1 retained; exact reopen PASS"
    );
}

#[test]
fn a6_retained_activated_entry_keeps_archived_operator_units_and_reopens() {
    // Genuine existing genesis plus scheduler/accounting DATA, not a native
    // deposit proof. The exact retained F21->F22 replay covers native admission.
    let f = genesis_fixture();
    let config = Config {
        local_profile: cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile(),
        trust_seconds: 5 * 86400,
        evidence_seconds: 6 * 86400,
        unbonding_seconds: 7 * 86400,
        ..f.state.config
    };
    assert_eq!(config.epoch_blocks(), 5);
    let directory =
        std::env::temp_dir().join(format!("cec-a6-entry-aggregate-{}", std::process::id()));
    assert!(!directory.exists());
    let context = State::retained_page_context(&f.state.genesis, config);
    let mut state =
        State::initialize_retained(&f.state.genesis, &f.trust, config, &directory, context)
            .unwrap();
    let pool = state.current()[0].pool;
    let initial_operator = state.account(pool).unwrap().operator;
    let source = scalar(241).bytes();
    // Tiny genesis pools must cover the existing worst-H+1 issuance guard.
    // Ten atoms is lawfully refused; this available synthetic principal passes.
    let principal = Units::from_atoms(gp::TRILLION).unwrap();
    for height in 1..=7 {
        begin(&mut state, height, 0);
        if height == 1 {
            let pending = state
                .pending_entry_metadata(pool, Role::SelfBond, principal, source)
                .unwrap();
            let mut deposit = statement(&state, Action::Deposit, 5, None, vec![pending.clone()]);
            deposit.entitlement = source;
            deposit.genesis_owner = state.financial_owner(pool).unwrap();
            let before = state.clone();
            state.reserved_slots += pending.reserved_slots();
            state
                .append_claims(
                    &deposit
                        .outputs
                        .iter()
                        .map(|(cm, _)| *cm)
                        .collect::<Vec<_>>(),
                )
                .unwrap();
            state
                .accept_entry(
                    source,
                    digest(b"CEC/DPoS/owner-request/v1", &[&deposit.encode().unwrap()]),
                    pending,
                )
                .unwrap();
            state
                .apply_completion_transition(&before, &deposit, false)
                .unwrap();
            state.validate().unwrap();
        }
        if height == 7 {
            // This owning begin_finalized failed before the repair: the newly
            // effective record was archived before the operator equation ran.
            assert!(!state.entries.contains_key(&source));
            assert_eq!(state.entry_count().unwrap(), 1);
            assert_eq!(
                state
                    .entry_record_checked(source)
                    .unwrap()
                    .unwrap()
                    .effective_height,
                Some(7)
            );
            assert_eq!(
                state.effective_entry_units(pool, Role::SelfBond),
                Ok(u128::from(principal.get()))
            );
            assert_eq!(
                state.account(pool).unwrap().operator,
                initial_operator.checked_add(principal).unwrap()
            );
        }
        state.finish_finalized(0, 0).unwrap();
    }
    let bytes = state.encode().unwrap();
    let reopened = State::decode_retained(
        &state.genesis,
        &f.trust,
        config,
        &bytes,
        &directory,
        context,
    )
    .unwrap();
    assert!(reopened == state);
    assert_eq!(reopened.encode().unwrap(), bytes);
    assert_eq!(
        reopened.effective_entry_units(pool, Role::SelfBond),
        Ok(u128::from(principal.get()))
    );
    let mut wrong = reopened.clone();
    wrong.account_mut(pool).unwrap().operator = wrong
        .account(pool)
        .unwrap()
        .operator
        .checked_add(Units::new(1).unwrap())
        .unwrap();
    assert_eq!(wrong.validate(), Err(Reject::State));
    assert_eq!(state.encode().unwrap(), bytes);
    std::fs::remove_dir_all(directory).unwrap();
}
