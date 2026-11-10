//! S06-P6 joined target withdrawal. Block, time, evidence and delivery are COMPONENT DATA.
use super::*;
#[path = "dpos_redeem_spend.rs"]
mod spend;

fn refuse_private_change(
    root: &Path,
    label: &str,
    store: &mut WalletStore,
    core: &mut Core,
    removed: &[Vec<u8>],
    changed: &[(Vec<u8>, Vec<u8>)],
) {
    let genesis = core.initial.clone();
    let mut bad = from_engine(
        store
            .engine
            .component_changed_snapshot(
                &root.join(label),
                context(&genesis),
                removed,
                changed,
                None,
            )
            .unwrap(),
    );
    assert!(
        audit_commission_inventory(&mut bad, core, &genesis, InventoryCompletion::Complete,)
            .is_err(),
        "{label}"
    );
}

fn first_file(directory: &Path) -> Option<std::path::PathBuf> {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            return Some(path);
        }
        if path.is_dir() {
            if let Some(file) = first_file(&path) {
                return Some(file);
            }
        }
    }
    None
}

fn confirm(core: &mut Core, store: &mut WalletStore, plan: &PlanData, candidate: &Candidate) {
    let tx = candidate.identity().unwrap();
    store
        .dpos_confirm_rows(plan, tx, core.ledger.applied()[&tx], None, None)
        .unwrap();
    public_positions(store, core);
}

#[test]
#[ignore = "S06-P6 genuine stable target request, offline retained rewards, encrypted archives and exact payout spend"]
fn genuine_finalized_target_withdrawal_and_only_payout_spend() {
    let root = crate::tests::scratch();
    eprintln!("S06_P6_COMPONENT_SCRATCH {}", root.display());
    let mut seed = [0; 32];
    let mut operator_seed = [0; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    rand_core::OsRng.fill_bytes(&mut operator_seed);
    let secret = crate::nam_spending_secret(&seed).unwrap();
    let operator = crate::nam_spending_secret(&operator_seed).unwrap();
    let mut core = Core::new_delegation(&root, secret, operator);
    let genesis = core.initial.clone();
    assert!(!genesis.descriptor().network_admission_allowed());
    let owner = FieldBytes::from_field(cec_nam::note::owner(secret.field()).unwrap());
    assert!(
        owner
            != core
                .ledger
                .staking()
                .unwrap()
                .financial_owner(core.own_pool)
                .unwrap()
    );
    let entitlement = genesis
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.owner == owner && e.role == Role::Delegation)
        .unwrap()
        .identity;
    let state = core.ledger.staking().unwrap();
    let adoption = Witness::adoption(
        state.binding(),
        state.checkpoint(),
        entitlement,
        secret.field(),
        state.initial_metadata(entitlement).unwrap(),
        core.ledger.descriptor().nam_context().identity(),
        FieldBytes::new(core.ledger.root()).unwrap(),
    )
    .unwrap();
    let mut store = fresh(&root.join("wallet"), &genesis, seed);
    let (adopted, _) = settle(&mut core, &mut store, adoption);
    let original = claim(&mut store, &adopted, 0);
    let original_units = original.metadata.units;
    assert!(store.nam_notes(None, 128).unwrap().is_empty());

    // Focused source coverage shares the fresh core, before preparing the
    // retained delegator request. These genuine targets are proof/evaluator
    // checks only; they acquire no writer vote and schedule no second exit.
    let mut operator_store = fresh(&root.join("operator-wallet"), &genesis, operator_seed);
    let financial_owner = FieldBytes::from_field(cec_nam::note::owner(operator.field()).unwrap());
    let operator_entitlement = genesis
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.owner == financial_owner && e.role == Role::SelfBond && e.pool == core.own_pool)
        .unwrap()
        .identity;
    let state = core.ledger.staking().unwrap();
    let operator_adoption = Witness::adoption(
        state.binding(),
        state.checkpoint(),
        operator_entitlement,
        operator.field(),
        state.initial_metadata(operator_entitlement).unwrap(),
        core.ledger.descriptor().nam_context().identity(),
        FieldBytes::new(core.ledger.root()).unwrap(),
    )
    .unwrap();
    let (initial_plan, _) = settle(&mut core, &mut operator_store, operator_adoption);
    let initial_selfbond = claim(&mut operator_store, &initial_plan, 0);
    core.accrue(true);
    let commission = core.share(core.own_pool, operator);
    let (commission_plan, _) = settle(&mut core, &mut operator_store, commission);
    let accepted_commission = claim(&mut operator_store, &commission_plan, 0);
    assert!(
        initial_selfbond.metadata.exposures[0].history
            != accepted_commission.metadata.exposures[0].history
    );
    let source_prefix = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    for source_claim in [&initial_selfbond, &accepted_commission] {
        let quote = core
            .ledger
            .staking()
            .unwrap()
            .diagnostics_for(core.own_pool)
            .unwrap();
        let target = u64::try_from(
            active_value(source_claim.metadata.units, quote) / u128::from(dpos::Q) / 2,
        )
        .unwrap();
        assert!(target > 0);
        let focused = continuation(
            &core,
            operator,
            source_claim.clone(),
            Action::RequestTarget,
            Some(target),
        );
        assert!(focused.statement.inputs[0].role == Role::SelfBond);
        assert_eq!(
            focused.statement.outputs[0].1.exposures,
            source_claim.metadata.exposures
        );
        let candidate = core.prove(&focused);
        core.ledger
            .validate_retained_payment(
                &cec_crypto::NativeCrypto::new(),
                &candidate.encode().unwrap(),
            )
            .unwrap();
        assert!(
            crate::dpos_owner::continuation_witness(
                core.ledger.staking().unwrap(),
                secret,
                vec![source_claim.clone()],
                Action::RequestTarget,
                Some(u128::from(target)),
                core.ledger.descriptor().nam_context().identity(),
                core.ledger.root(),
            )
            .is_err()
        );
    }
    let after_source_checks = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    assert_eq!(
        source_prefix.commission_units,
        after_source_checks.commission_units
    );
    assert_eq!(
        source_prefix.commission_materialized_units,
        after_source_checks.commission_materialized_units
    );
    public_positions(&mut store, &mut core);

    // Prepare exactly once before reward accrual. Neither the private temporary
    // output nor its proof embeds a moving retained/withdrawn share quote.
    let h0 = core.ledger.height();
    let target_atoms = 800_000_000;
    let before = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    let preview = cec_ledger::staking::select_target_units(
        dpos::Pool::new(
            before.backing,
            before
                .operator_units
                .checked_add(before.delegator_units)
                .unwrap()
                .units()
                .unwrap(),
        )
        .unwrap(),
        original_units.units().unwrap(),
        target_atoms,
    )
    .unwrap();
    let request = continuation(
        &core,
        secret,
        original.clone(),
        Action::RequestTarget,
        Some(target_atoms),
    );
    assert_eq!(request.statement.target_atoms, Some(target_atoms));
    assert_eq!(request.statement.outputs.len(), 1);
    assert!(request.statement.outputs[0].1.class == dpos::Class::TargetReserved);
    assert_eq!(request.statement.outputs[0].1.units, original_units);
    assert_eq!(
        request.statement.outputs[0].1.exposures,
        original.metadata.exposures
    );
    assert!(
        crate::dpos_owner::continuation_witness(
            core.ledger.staking().unwrap(),
            operator,
            vec![original.clone()],
            Action::RequestTarget,
            Some(u128::from(target_atoms)),
            core.ledger.descriptor().nam_context().identity(),
            core.ledger.root(),
        )
        .is_err()
    );
    let other_target = continuation(
        &core,
        secret,
        original.clone(),
        Action::RequestTarget,
        Some(target_atoms + 1),
    );
    let fixed = continuation(
        &core,
        secret,
        original.clone(),
        Action::RequestExit,
        Some(original_units.units().unwrap().get() / 3),
    );
    assert!(request.statement.nullifiers == other_target.statement.nullifiers);
    assert!(request.statement.nullifiers == fixed.statement.nullifiers);
    let plan = PlanData::from_witness(&request, core.ledger.root()).unwrap();
    store.dpos_reserve(&plan).unwrap();
    for w in [&other_target, &fixed] {
        let p = PlanData::from_witness(w, core.ledger.root()).unwrap();
        assert!(store.dpos_reserve(&p).is_err());
    }
    let candidate = core.prove(&request);
    let competitor = core.prove(&other_target);
    let fixed_candidate = core.prove(&fixed);
    let retained_bytes = candidate.encode().unwrap();
    store.dpos_retain_candidate(&plan, &candidate).unwrap();
    // These alter the actual constrained statement under the ORIGINAL proof.
    // They are proof/codec refusals, distinct from economic reducer checks.
    for mutation in 0..3 {
        let mut changed = request.statement.clone();
        match mutation {
            0 => changed.target_atoms = Some(target_atoms + 1),
            1 => changed.nam_context = [99; 32],
            _ => changed.inputs[0].pool = core.foreign_pool,
        }
        let mut bad = candidate.clone();
        assert!(
            dpos::Artifacts::shared()
                .unwrap()
                .verify_bound(
                    &dpos::Evidence {
                        statement: changed.clone(),
                        proof: cec_nam::proof::decode_claim_proofs(&candidate.proof)
                            .unwrap()
                            .0,
                    },
                    candidate.body.intent().unwrap()
                )
                .is_err()
        );
        bad.body.kind = cec_nam::operation::Kind::DposClaim {
            statement: changed.encode().unwrap(),
        };
        let Ok(bytes) = bad.encode() else {
            // Outer NAM context checks can refuse before proof verification.
            assert_eq!(mutation, 1);
            continue;
        };
        assert!(
            cec_nam::proof::Verifier::new(
                core.ledger.descriptor().nam_context().clone(),
                core.ledger.descriptor().nam_artifacts(),
            )
            .unwrap()
            .verify(&bytes)
            .is_err()
        );
    }
    let uncertain = import_mode(
        &root,
        "target-uncertain",
        &mut store,
        &mut core,
        InventoryCompletion::Retain,
    );
    drop(uncertain);
    assert!(
        audit_commission_inventory(
            &mut store,
            &mut core,
            &genesis,
            InventoryCompletion::Complete
        )
        .is_err()
    );
    while core.ledger.height() < 238 {
        core.apply(None);
    }
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .diagnostics_for(core.own_pool)
            .unwrap()
            .funded_rewards
            > before.funded_rewards
    );
    assert_eq!(candidate.encode().unwrap(), retained_bytes);
    for writer in &core.writers {
        assert!(matches!(
            writer.reserve(&retained_bytes).unwrap(),
            cec_store::VoteOutcome::Vote(_)
        ));
        assert!(writer.reserve(&competitor.encode().unwrap()).is_err());
        assert!(writer.reserve(&fixed_candidate.encode().unwrap()).is_err());
    }
    let inclusion_quote = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    // The sole changed-boundary interruption stages request selection itself.
    // The original writer is reopened and retries its exact serialized input.
    core.apply_with_stage_interruption(&candidate);
    confirm(&mut core, &mut store, &plan, &candidate);
    assert_eq!(core.ledger.height(), 239);
    let source = request.statement.nullifiers[0].bytes();
    let selection = core
        .ledger
        .staking()
        .unwrap()
        .target_selection(source)
        .unwrap()
        .clone();
    assert_eq!(selection.height, 239);
    assert_eq!(selection.operation_index, 0);
    assert_eq!(selection.target_atoms, target_atoms);
    assert_eq!(selection.quote_backing, inclusion_quote.backing);
    assert_eq!(
        selection.quote_supply,
        inclusion_quote
            .operator_units
            .checked_add(inclusion_quote.delegator_units)
            .unwrap()
    );
    assert_eq!(selection.original_units, original_units);
    assert_eq!(
        selection
            .retained_units
            .checked_add(selection.withdrawn_units)
            .unwrap(),
        original_units
    );
    assert!(selection.retained_units != preview.0 && selection.withdrawn_units != preview.1);
    let k = selection.retained_units.units().unwrap().get();
    let x = selection.withdrawn_units.units().unwrap().get();
    assert!(k > 0 && x > 0);
    let b = u128::from(selection.quote_backing.get());
    let s = u128::from(selection.quote_supply.get());
    assert!(b * u128::from(k) / s >= u128::from(target_atoms) * u128::from(dpos::Q));
    assert!(b * u128::from(k - 1) / s < u128::from(target_atoms) * u128::from(dpos::Q));
    let reserved = claim(&mut store, &plan, 0);
    assert!(core.ledger.staking().unwrap().claim_spent(source));
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .realized_target_metadata(&reserved.metadata)
            .is_err()
    );
    drop(import(
        &root,
        "target-pending-selected",
        &mut store,
        &mut core,
    ));

    core.apply(None); // snapshot H=240
    core.apply(None); // last old reward H+1
    let before_e = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    assert_eq!(before_e.delegator_units, original_units);
    core.apply(None); // E=242, NO owner callback or output creation
    let result = core
        .ledger
        .staking()
        .unwrap()
        .result(source)
        .unwrap()
        .clone();
    let after_e = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    assert_eq!(result.effective_height, 242);
    assert_eq!(result.quote_backing, before_e.backing);
    assert_eq!(
        result.quote_supply,
        before_e
            .operator_units
            .checked_add(before_e.delegator_units)
            .unwrap()
    );
    let exited_assets = (u128::from(result.quote_backing.get()) * u128::from(x)
        / u128::from(result.quote_supply.units().unwrap().get())) as u64;
    assert_eq!(result.metadata.units.units().unwrap().get(), exited_assets);
    assert_eq!(after_e.held_reserve.get(), exited_assets);
    assert_eq!(after_e.delegator_units.units().unwrap().get(), k);
    assert!(after_e.operator_units >= before_e.operator_units);
    let effective_funding = core
        .ledger
        .staking()
        .unwrap()
        .funding_record(242)
        .unwrap()
        .allocations[&core.own_pool]
        .clone();
    assert_eq!(
        effective_funding.quote_supply.get() + x,
        result.quote_supply.units().unwrap().get()
    );
    assert_eq!(
        effective_funding.quote_backing.get() + exited_assets,
        before_e.backing.get()
    );
    assert_eq!(result.metadata.maturity_seconds, 242 + 604800 + 1);
    assert!(selection.quote_backing != result.quote_backing);
    core.apply(None);
    core.complete_handover(241, 243);
    core.apply(None);
    let before_realize = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    assert!(
        active_value(selection.retained_units, before_realize)
            > active_value(selection.retained_units, after_e)
    );
    let mut recovered = import(&root, "target-effective-unrealized", &mut store, &mut core);
    let restored = claim(&mut recovered, &plan, 0);
    assert!(restored.encode().unwrap() == reserved.encode().unwrap());
    assert!(crate::nam_spending_secret(&*recovered.seed_copy().unwrap()).unwrap() == secret);
    // No healing from the still-live fixture when an imported public page is
    // missing or altered. Restore only this disposable import's exact bytes.
    let public_directory = recovered
        .engine
        .joint_head()
        .unwrap()
        .objects_directory()
        .parent()
        .unwrap()
        .join("component-public-pages");
    let page = first_file(&public_directory).expect("retained public closure must contain pages");
    let original_page = fs::read(&page).unwrap();
    fs::remove_file(&page).unwrap();
    assert!(core.reopen_archived_public(&recovered.engine).is_err());
    let mut altered_page = original_page.clone();
    altered_page[0] ^= 1;
    fs::write(&page, &altered_page).unwrap();
    assert!(core.reopen_archived_public(&recovered.engine).is_err());
    fs::write(&page, &original_page).unwrap();

    let realization = continuation(&core, secret, restored, Action::RealizeTarget, None);
    let alternate = continuation(&core, secret, reserved.clone(), Action::RealizeTarget, None);
    assert_eq!(realization.statement.outputs.len(), 2);
    assert!(realization.statement.outputs[0].1.class == dpos::Class::Active);
    assert_eq!(
        realization.statement.outputs[0].1.units,
        selection.retained_units
    );
    assert!(realization.statement.outputs[1].1 == result.metadata);
    let output_basis: u128 = realization
        .statement
        .outputs
        .iter()
        .map(|(_, m)| m.exposures[0].basis.get())
        .sum();
    assert_eq!(output_basis, original.metadata.exposures[0].basis.get());
    for mutation in 0..3 {
        let mut bad = realization.statement.clone();
        match mutation {
            0 => bad.outputs.reverse(),
            1 => bad.outputs[0].1.units = Units::new(k + 1).unwrap().into(),
            _ => bad.outputs[1].1.maturity_seconds += 1,
        }
        assert!(core.ledger.staking().unwrap().check(&bad).is_err());
    }
    let realize_plan = PlanData::from_witness(&realization, core.ledger.root()).unwrap();
    let alternate_plan = PlanData::from_witness(&alternate, core.ledger.root()).unwrap();
    store.dpos_reserve(&realize_plan).unwrap();
    assert!(store.dpos_reserve(&alternate_plan).is_err());
    let realized_candidate = core.prove(&realization);
    let alternate_candidate = core.prove(&alternate);
    store
        .dpos_retain_candidate(&realize_plan, &realized_candidate)
        .unwrap();
    core.apply(Some(&realized_candidate));
    confirm(&mut core, &mut store, &realize_plan, &realized_candidate);
    assert_eq!(core.ledger.height(), 245);
    let active = claim(&mut store, &realize_plan, 0);
    assert_eq!(active.metadata.target_lineage, source);
    let exit = claim(&mut store, &realize_plan, 1);
    let after_realize = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    assert_eq!(after_realize.held_reserve, before_realize.held_reserve);
    assert_eq!(after_realize.delegator_units, selection.retained_units);
    assert!(
        active_value(selection.retained_units, after_realize)
            > active_value(selection.retained_units, before_realize)
    );
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .target_selection(source)
            .unwrap()
            == &selection
    );
    assert!(core.ledger.staking().unwrap().result(source).unwrap() == &result);
    assert!(
        core.writers
            .iter()
            .all(|w| w.reserve(&alternate_candidate.encode().unwrap()).is_err())
    );
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .realized_target_metadata(&reserved.metadata)
            .is_err()
    );
    drop(import(&root, "target-two-branches", &mut store, &mut core));
    for (index, label) in [(0, "missing-target-active"), (1, "missing-target-exit")] {
        refuse_private_change(
            &root,
            label,
            &mut store,
            &mut core,
            &[key(
                b"p/dpos-claim/",
                &realization.statement.outputs[index].0.bytes(),
            )],
            &[],
        );
    }
    let mut changed_plan = plan.clone();
    let mut changed_statement = request.statement.clone();
    changed_statement.target_atoms = Some(target_atoms + 1);
    changed_plan.statement = cec_api::encode(&changed_statement.encode().unwrap());
    refuse_private_change(
        &root,
        "altered-target-selection-request",
        &mut store,
        &mut core,
        &[],
        &[(
            key(b"p/dpos-plan/", &plan.id),
            wrapped(serde_json::to_value(changed_plan).unwrap()),
        )],
    );

    // A genuine no-excess instruction consumes exactly once and returns all k;
    // the already-held positive exit remains an independent obligation.
    let return_target =
        u64::try_from(active_value(active.metadata.units, after_realize) / u128::from(dpos::Q))
            .unwrap()
            + 1;
    let no_excess = continuation(
        &core,
        secret,
        active.clone(),
        Action::RequestTarget,
        Some(return_target),
    );
    let (return_plan, _) = settle(&mut core, &mut store, no_excess.clone());
    let return_source = no_excess.statement.nullifiers[0].bytes();
    let returned_selection = core
        .ledger
        .staking()
        .unwrap()
        .target_selection(return_source)
        .unwrap()
        .clone();
    assert_eq!(returned_selection.withdrawn_units, Units::ZERO);
    assert_eq!(returned_selection.retained_units, selection.retained_units);
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .result(return_source)
            .is_none()
    );
    let locked = claim(&mut store, &return_plan, 0);
    core.apply(None); // ownership return has no E dependency
    let owner_return = continuation(&core, secret, locked.clone(), Action::RealizeTarget, None);
    assert_eq!(owner_return.statement.outputs.len(), 1);
    let mut returned_metadata = active.metadata.clone();
    returned_metadata.target_lineage = return_source;
    assert!(owner_return.statement.outputs[0].1 == returned_metadata);
    assert!(owner_return.statement.payout_commitment.is_none());
    let (returned_plan, _) = settle(&mut core, &mut store, owner_return);
    let returned = claim(&mut store, &returned_plan, 0);
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .realized_target_metadata(&locked.metadata)
            .is_err()
    );
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .diagnostics_for(core.own_pool)
            .unwrap()
            .held_reserve
            .get(),
        exited_assets
    );
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .result(return_source)
            .is_none()
    );
    assert_eq!(returned.metadata.units, selection.retained_units);
    let after_return = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    assert!(
        active_value(returned.metadata.units, after_return) / u128::from(dpos::Q)
            > u128::from(return_target)
    );

    // Original E maturity, with no observed evidence; no clock reset at late R.
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .closure_metadata(&exit.metadata)
            .is_err()
    );
    let maturity = u64::try_from(exit.metadata.maturity_seconds).unwrap();
    core.apply_at(None, maturity, 0, vec![]);
    let settlement = continuation(&core, secret, exit.clone(), Action::Settle, None);
    let settlement_plan = PlanData::from_witness(&settlement, core.ledger.root()).unwrap();
    store.dpos_reserve(&settlement_plan).unwrap();
    let settled_candidate = core.prove(&settlement);
    store
        .dpos_retain_candidate(&settlement_plan, &settled_candidate)
        .unwrap();
    core.apply_at(Some(&settled_candidate), maturity, 0, vec![]);
    confirm(&mut core, &mut store, &settlement_plan, &settled_candidate);
    let resolved = claim(&mut store, &settlement_plan, 0);
    assert_eq!(
        resolved.metadata.units.units().unwrap().get(),
        exited_assets
    );
    assert_eq!(
        resolved.metadata.maturity_seconds,
        exit.metadata.maturity_seconds
    );
    assert!(store.nam_notes(None, 128).unwrap().is_empty());
    let redemption = continuation(&core, secret, resolved.clone(), Action::Redeem, None);
    let (payout_atoms, carry) = resolved.metadata.units.units().unwrap().atoms_and_carry();
    assert!(payout_atoms > 107);
    assert_eq!(redemption.statement.payout_atoms, payout_atoms);
    let redemption_plan = PlanData::from_witness(&redemption, core.ledger.root()).unwrap();
    store.dpos_reserve(&redemption_plan).unwrap();
    let redeemed_candidate = core.prove(&redemption);
    store
        .dpos_retain_candidate(&redemption_plan, &redeemed_candidate)
        .unwrap();
    let tree_before = core.ledger.tree_size();
    core.apply_at(Some(&redeemed_candidate), maturity + 1, 0, vec![]);
    let tx = redeemed_candidate.identity().unwrap();
    let at = core.ledger.applied()[&tx];
    let verified = cec_nam::proof::Verifier::new(
        core.ledger.descriptor().nam_context().clone(),
        core.ledger.descriptor().nam_artifacts(),
    )
    .unwrap()
    .verify(&redeemed_candidate.encode().unwrap())
    .unwrap();
    let (payout, association) = crate::dpos_owner::confirmed_payout_note(
        &mut core,
        secret,
        genesis.context().network,
        genesis.genesis_hash(),
        &redemption,
        &verified,
        at,
    )
    .unwrap()
    .unwrap();
    store
        .dpos_confirm_rows(
            &redemption_plan,
            tx,
            at,
            Some((&payout, &association)),
            None,
        )
        .unwrap();
    public_positions(&mut store, &mut core);
    assert_eq!(payout.position, tree_before);
    assert_eq!(payout.opening().unwrap().amount, payout_atoms);
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .diagnostics_for(core.own_pool)
            .unwrap()
            .held_reserve,
        carry
    );
    assert_eq!(store.nam_notes(None, 128).unwrap().len(), 1);
    drop(import(
        &root,
        "target-payout-and-retained-active",
        &mut store,
        &mut core,
    ));
    let spent = spend::run(&root, &mut core, &mut store, secret, &payout);
    assert_eq!(spent.recipient_atoms, 100);
    assert_eq!(spent.fee_atoms, 7);
    assert_eq!(spent.change.opening().unwrap().amount, payout_atoms - 107);
    assert_eq!(core.spend(&payout.nullifier).unwrap(), Some(spent.tx));
    assert_eq!(core.ledger.staking().unwrap().funded_fee_atoms(), 7);
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .result(return_source)
            .is_none()
    );
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .diagnostics_for(core.own_pool)
            .unwrap()
            .delegator_units,
        returned.metadata.units
    );
    // Current native outputs plus bonded/held stock equal issued supply. The
    // historical paid-native flow is deliberately absent from this sum.
    let staking = core.ledger.staking().unwrap();
    let pool_stock = staking
        .pool_ids()
        .into_iter()
        .map(|pool| {
            let d = staking.diagnostics_for(pool).unwrap();
            u128::from(d.backing.get())
                + u128::from(d.commission_reserve.get())
                + u128::from(d.held_reserve.get())
        })
        .sum::<u128>();
    let totals = genesis.descriptor().nam_genesis().partition().totals();
    let liquid_now = totals.liquid + 100 + u128::from(spent.change.opening().unwrap().amount);
    assert_eq!(
        (liquid_now + totals.locked) * u128::from(dpos::Q) + pool_stock,
        core.ledger.issued() * u128::from(dpos::Q)
    );
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .target_selection(source)
            .unwrap()
            == &selection
    );
    assert!(core.ledger.staking().unwrap().result(source).unwrap() == &result);
    drop(import(&root, "target-final-spent", &mut store, &mut core));
    core.conservation();
    core.replay_and_reopen();
    eprintln!(
        "S06_P6_COMPONENT_RESULT {}",
        serde_json::json!({
            "prepared_height":h0,"included_height":selection.height,"effective_height":result.effective_height,
            "late_realization_height":245,"target_atoms":target_atoms,"preview_k":preview.0.get(),"preview_x":preview.1.get(),
            "finalized_k":k,"finalized_x":x,"exit_asset_quanta":exited_assets,"maturity_seconds":maturity,
            "payout_atoms":payout_atoms,"carry_quanta":carry.get(),"recipient_atoms":100,"fee_atoms":7,"owner_change_atoms":payout_atoms-107,
            "no_excess_return_units":returned.metadata.units.units().unwrap().get(),"claim_proofs":core.proof_count,"spend_proofs":spent.genuine_proofs,
            "stage_child_exit":73,"writer_reopens":4,"replay":true,"accounting":core.public_accounting(),
            "block_time_evidence_delivery":"COMPONENT DATA","native_mainnet_activation":"NOT_RUN"
        })
    );
    drop(recovered);
    drop(operator_store);
    drop(store);
    drop(core);
    fs::remove_dir_all(root).unwrap();
}
