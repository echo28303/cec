//! S06-P5 operator initial/commission SHARE withdrawal through the maintained core.
//! Blocks, clocks, evidence and delivery are COMPONENT DATA; no native finality.
use super::*;

fn economic_refusal(core: &mut Core, candidate: &Candidate) {
    let bytes = candidate.encode().unwrap();
    let crypto = cec_crypto::NativeCrypto::new();
    // The proof verifier owns cryptography. Current ownership, consumed sources
    // and economic eligibility are a separate maintained acceptance boundary.
    core.ledger.verify_payment(&crypto, &bytes).unwrap();
    assert!(
        core.ledger
            .validate_retained_payment(&crypto, &bytes)
            .is_err()
    );
    let descriptor = core.ledger.descriptor().clone();
    let context = core.ledger.context();
    assert!(
        cec_ledger::state_view::Evaluator::new(&mut core.pages, &descriptor, context)
            .validate_candidate(&crypto, &bytes)
            .is_err()
    );
}

fn initial(core: &Core, secret: FieldBytes, role: Role) -> Witness {
    let owner = FieldBytes::from_field(cec_nam::note::owner(secret.field()).unwrap());
    let entitlement = core
        .initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.owner == owner && e.role == role && e.pool == core.own_pool)
        .unwrap()
        .identity;
    let state = core.ledger.staking().unwrap();
    Witness::adoption(
        state.binding(),
        state.checkpoint(),
        entitlement,
        secret.field(),
        state.initial_metadata(entitlement).unwrap(),
        core.ledger.descriptor().nam_context().identity(),
        FieldBytes::new(core.ledger.root()).unwrap(),
    )
    .unwrap()
}

fn assert_role_exit(core: &Core, before: cec_ledger::staking::Diagnostics, result: &ExitResult) {
    let after = diagnostics(core);
    assert!(result.metadata.role == Role::SelfBond);
    assert_eq!(result.quote_backing, before.backing);
    assert_eq!(
        result.quote_supply,
        before
            .operator_units
            .checked_add(before.delegator_units)
            .unwrap()
    );
    assert_eq!(
        result.metadata.units.units().unwrap().get(),
        (u128::from(result.quote_backing.get())
            * u128::from(result.requested_units.units().unwrap().get())
            / u128::from(result.quote_supply.get())) as u64
    );
    assert_eq!(after.delegator_units, before.delegator_units);
    assert_eq!(
        after.operator_units,
        before
            .operator_units
            .checked_sub(result.requested_units)
            .unwrap()
            .checked_add(
                after
                    .commission_units
                    .checked_sub(before.commission_units)
                    .unwrap()
            )
            .unwrap()
    );
    assert_eq!(
        after.held_reserve,
        before
            .held_reserve
            .checked_add(result.metadata.units)
            .unwrap()
    );
    assert_eq!(
        after.commission_materialized_units,
        before.commission_materialized_units
    );
    assert!(after.operator_units > Units::ZERO);
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .authority_at(core.ledger.height())
            .unwrap()
            .len(),
        4
    );
}

/// One genuine prepared commission Redeem is checked again against newly supplied
/// evidence before actual acceptance. Only reducer copies receive the observation.
fn finish_commission(
    core: &mut Core,
    store: &mut WalletStore,
    secret: FieldBytes,
    reserved: dpos::Claim,
    result: &ExitResult,
) -> (dpos::Claim, NamNoteData, [u64; 3], PlanData, Candidate) {
    let witness = continuation(core, secret, reserved, Action::RealizeExit, None);
    assert!(witness.statement.outputs[0].1 == result.metadata);
    let (plan, _) = commit(core, store, secret, &witness);
    let realize_height = core.ledger.height();
    let exit = claim(store, &plan, 0);
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .closure_metadata(&exit.metadata)
            .is_err()
    );
    let maturity = u64::try_from(result.metadata.maturity_seconds).unwrap();
    assert!(seconds(core) < maturity);
    core.apply_at(None, maturity, 0, vec![]);
    let witness = continuation(core, secret, exit, Action::Settle, None);
    let (plan, _) = commit(core, store, secret, &witness);
    let settle_height = core.ledger.height();
    let resolved = claim(store, &plan, 0);
    let witness = continuation(core, secret, resolved.clone(), Action::Redeem, None);
    let plan = PlanData::from_witness(&witness, core.ledger.root()).unwrap();
    store.dpos_reserve(&plan).unwrap();
    let candidate = core.prove(&witness);
    store.dpos_retain_candidate(&plan, &candidate).unwrap();
    let entries = core.certified_entries(Some(&candidate));
    let (ctx, mut native) = core.next_input(seconds(core) + 1, 0, vec![]);
    native.evidence.push(cec_ledger::staking::ObservedEvidence {
        identity: [209; 32],
        validator: None,
        offense_height: result.effective_height,
        offense_seconds: result.effective_seconds,
        offense_nanos: result.effective_nanos,
        finalized_height: ctx.height,
        finalized_seconds: u64::try_from(ctx.time.unwrap().seconds).unwrap(),
        finalized_nanos: 0,
        kind: 99,
    });
    let crypto = cec_crypto::NativeCrypto::new();
    let unchanged = core.ledger.state_hash();
    assert!(
        core.ledger
            .prepare_with_native_context(&crypto, ctx, &entries, &native)
            .is_err()
    );
    assert!(
        core.pages
            .prepare_with_native_context(&crypto, ctx, &entries, &native)
            .is_err()
    );
    for writer in &core.writers {
        assert!(
            writer
                .prepare_checkpoint_with_native_context(
                    ctx,
                    &entries,
                    ctx.engine_hash.unwrap(),
                    &native
                )
                .is_err()
        );
        assert_eq!(writer.snapshot().unwrap().state_hash(), unchanged);
    }
    let mut observed = core.ledger.clone();
    let prepared = observed
        .prepare_with_native_context(&crypto, ctx, &[], &native)
        .unwrap();
    observed.activate(&prepared).unwrap();
    assert!(
        observed
            .staking()
            .unwrap()
            .redeemed_metadata(&resolved.metadata)
            .is_err()
    );
    assert_eq!(core.ledger.state_hash(), unchanged);
    assert!(
        store
            .dpos_claim_locked(&witness.statement.nullifiers[0].bytes())
            .unwrap()
    );
    let before = diagnostics(core);
    let tree = core.ledger.tree_size();
    let issued = core.ledger.issued();
    core.apply_at(Some(&candidate), seconds(core) + 1, 0, vec![]);
    let note = confirm(core, store, secret, &witness, &plan, &candidate).unwrap();
    let mature = claim(store, &plan, 0);
    assert_eq!(core.ledger.tree_size(), tree + 1);
    assert_eq!(core.ledger.issued() - issued, 4_000_000);
    let paid = note.opening().unwrap().amount * dpos::Q;
    assert_eq!(
        before.held_reserve.get() - diagnostics(core).held_reserve.get(),
        paid
    );
    assert_eq!(
        diagnostics(core).paid_native - before.paid_native,
        u128::from(paid)
    );
    assert_eq!(
        mature.metadata.units.units().unwrap().get(),
        result.metadata.units.units().unwrap().get() % dpos::Q
    );
    assert_eq!(
        note.opening().unwrap().amount,
        result.metadata.units.units().unwrap().get() / dpos::Q
    );
    assert!(mature.metadata.role == Role::SelfBond);
    (
        mature,
        note,
        [realize_height, settle_height, core.ledger.height()],
        plan,
        candidate,
    )
}

#[test]
#[ignore = "S06-P5 genuine initial/commission SelfBond exits, commission-note fee7 spend and encrypted archive"]
fn genuine_operator_initial_and_commission_exit_note_spend() {
    let root = crate::tests::scratch();
    eprintln!("S06_P5_COMPONENT_SCRATCH {}", root.display());
    let mut seed = [0; 32];
    let mut delegator_seed = [0; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    rand_core::OsRng.fill_bytes(&mut delegator_seed);
    let secret = crate::nam_spending_secret(&seed).unwrap();
    let delegator_secret = crate::nam_spending_secret(&delegator_seed).unwrap();
    let owner = FieldBytes::from_field(cec_nam::note::owner(secret.field()).unwrap());
    let mut core = Core::new_delegation(&root, delegator_secret, secret);
    let genesis = core.initial.clone();
    let pool = genesis
        .descriptor()
        .nam_genesis()
        .partition()
        .pools()
        .iter()
        .find(|p| p.registration.pool == core.own_pool)
        .unwrap();
    assert!(pool.registration.financial_owner == owner);
    assert_ne!(owner.bytes(), pool.registration.operator);
    assert_ne!(owner.bytes(), pool.registration.consensus);
    assert_ne!(pool.registration.operator, pool.registration.consensus);
    assert!(!genesis.descriptor().network_admission_allowed());
    let configuration = core.ledger.staking().unwrap().config();
    assert_eq!(
        (
            configuration.trust_seconds,
            configuration.evidence_seconds,
            configuration.unbonding_seconds
        ),
        (432000, 518400, 604800)
    );
    let initial_operator = diagnostics(&core).operator_units;
    let delegation_units = diagnostics(&core).delegator_units;
    let original_authority = core
        .ledger
        .staking()
        .unwrap()
        .authority_at(1)
        .unwrap()
        .into_iter()
        .map(|p| p.consensus)
        .collect::<Vec<_>>();
    let mut store = fresh(&root.join("wallet"), &genesis, seed);
    let mut delegator_store = fresh(&root.join("delegator-wallet"), &genesis, delegator_seed);
    assert!(store.nam_notes(None, 128).unwrap().is_empty());
    let original_adoption = initial(&core, secret, Role::SelfBond);
    // A real owner proof over somebody else's entitlement passes cryptography,
    // then fails the maintained economic owner check. It earns no certificate.
    let state = core.ledger.staking().unwrap();
    let wrong = Witness::adoption(
        state.binding(),
        state.checkpoint(),
        original_adoption.statement.entitlement,
        delegator_secret.field(),
        original_adoption.statement.outputs[0].1.clone(),
        genesis.descriptor().nam_context().identity(),
        FieldBytes::new(core.ledger.root()).unwrap(),
    )
    .unwrap();
    let invalid_owner = core.prove(&wrong);
    economic_refusal(&mut core, &invalid_owner);
    let (adopted, _) = commit(&mut core, &mut store, secret, &original_adoption);
    let original = claim(&mut store, &adopted, 0);
    assert!(original.metadata.role == Role::SelfBond);
    // Possession of either registered Ed25519 seed does not supply this claim's
    // distinct financial opening. The wallet relation refuses both substitutions.
    for byte in 111u8..=124 {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[byte; 32]);
        if [pool.registration.operator, pool.registration.consensus]
            .contains(&signing.verifying_key().to_bytes())
        {
            let substituted = crate::nam_spending_secret(&[byte; 32]).unwrap();
            assert!(
                crate::dpos_owner::continuation_witness(
                    core.ledger.staking().unwrap(),
                    substituted,
                    vec![original.clone()],
                    Action::RequestExit,
                    Some(1),
                    genesis.descriptor().nam_context().identity(),
                    core.ledger.root(),
                )
                .is_err()
            );
        }
    }
    let witness = initial(&core, delegator_secret, Role::Delegation);
    let (delegator_plan, _) = commit(&mut core, &mut delegator_store, delegator_secret, &witness);
    let delegator_claim = claim(&mut delegator_store, &delegator_plan, 0);
    assert!(
        crate::dpos_owner::continuation_witness(
            core.ledger.staking().unwrap(),
            secret,
            vec![delegator_claim.clone()],
            Action::RequestExit,
            Some(1),
            genesis.descriptor().nam_context().identity(),
            core.ledger.root()
        )
        .is_err()
    );
    assert!(
        crate::dpos_owner::continuation_witness(
            core.ledger.staking().unwrap(),
            delegator_secret,
            vec![original.clone()],
            Action::RequestExit,
            Some(1),
            genesis.descriptor().nam_context().identity(),
            core.ledger.root()
        )
        .is_err()
    );
    core.accrue(true);
    let commission_witness = core.share(core.own_pool, secret);
    let commission_source = commission_witness.statement.entitlement;
    let commission_selection = commission_witness.statement.commission_selection.unwrap();
    let (commission_plan, _) = commit(&mut core, &mut store, secret, &commission_witness);
    let commission = claim(&mut store, &commission_plan, 0);
    assert!(commission.metadata.role == Role::SelfBond);
    assert_ne!(
        commission.metadata.exposures[0].history,
        original.metadata.exposures[0].history
    );
    let materialized = diagnostics(&core).commission_materialized_units;
    assert_eq!(materialized, commission.metadata.units);
    let initial_history = original.metadata.exposures[0].history;
    let commission_history = commission.metadata.exposures[0].history;
    while core.ledger.height() < 238 {
        core.apply(None);
    }
    let requested = Units::new(original.metadata.units.units().unwrap().get() / 4 + 1).unwrap();
    let witness = continuation(
        &core,
        secret,
        original,
        Action::RequestExit,
        Some(requested.get()),
    );
    let (initial_plan, _) = commit(&mut core, &mut store, secret, &witness);
    assert_eq!(core.ledger.height(), 239);
    let remaining_initial = claim(&mut store, &initial_plan, 0);
    let initial_reserved = claim(&mut store, &initial_plan, 1);
    let initial_nf = witness.statement.nullifiers[0].bytes();
    assert_eq!(
        initial_reserved.metadata.exposures[0].history,
        initial_history
    );
    assert_eq!(diagnostics(&core).delegator_units, delegation_units);
    assert_eq!(
        diagnostics(&core).operator_units,
        initial_operator
            .checked_add(diagnostics(&core).commission_units)
            .unwrap()
    );
    core.apply(None);
    let emitted = core.ledger.staking().unwrap().authority_at(242).unwrap();
    let at_snapshot = diagnostics(&core);
    core.apply(None);
    let before_e = diagnostics(&core);
    assert!(before_e.backing > at_snapshot.backing);
    assert_eq!(before_e.held_reserve, at_snapshot.held_reserve);
    // No owner callback or private input at E: the existing scheduler owns debit.
    core.apply_empty_at_with_stage_interruption(242, 37);
    let first = core
        .ledger
        .staking()
        .unwrap()
        .result(initial_nf)
        .unwrap()
        .clone();
    assert_role_exit(&core, before_e, &first);
    assert_eq!(
        first.metadata.exposures,
        initial_reserved.metadata.exposures
    );
    assert_eq!(
        core.ledger.staking().unwrap().authority_at(242).unwrap(),
        emitted
    );
    core.apply(None);
    core.complete_handover(241, 243);
    core.apply(None);
    let (initial_carry, initial_note, initial_heights) =
        finish_exit(&mut core, &mut store, secret, initial_reserved, &first);
    assert_eq!(initial_heights, [245, 247, 248]);
    assert!(initial_carry.metadata.role == Role::SelfBond);
    public_positions(&mut store, &mut core);
    let mut before_commission_exit =
        import(&root, "pre-commission-withdrawal", &mut store, &mut core);
    let full = continuation(
        &core,
        secret,
        commission.clone(),
        Action::RequestExit,
        Some(commission.metadata.units.units().unwrap().get()),
    );
    let alternate = continuation(
        &core,
        secret,
        commission.clone(),
        Action::RequestExit,
        Some(commission.metadata.units.units().unwrap().get()),
    );
    assert_eq!(full.statement.outputs.len(), 1);
    assert_eq!(full.statement.outputs[0].1.class, dpos::Class::Reserved);
    // Genuine ownership/membership cannot replace this prefix's immutable
    // exposure with the initial self-bond cohort, even at the same unit amount.
    let mut substituted = full.statement.outputs[0].1.clone();
    substituted.exposures[0].history = initial_history;
    let wrong_history = Witness::continuation(
        core.ledger.staking().unwrap().binding(),
        core.ledger.staking().unwrap().checkpoint(),
        core.ledger.staking().unwrap().root().unwrap(),
        full.input_claims(),
        full.input_memberships().to_vec(),
        secret.field(),
        vec![substituted],
        Action::RequestExit,
        None,
        genesis.descriptor().nam_context().identity(),
        FieldBytes::new(core.ledger.root()).unwrap(),
    )
    .unwrap();
    let wrong_history = core.prove(&wrong_history);
    economic_refusal(&mut core, &wrong_history);
    let full_plan = PlanData::from_witness(&full, core.ledger.root()).unwrap();
    let alternate_plan = PlanData::from_witness(&alternate, core.ledger.root()).unwrap();
    store.dpos_reserve(&full_plan).unwrap();
    assert!(store.dpos_reserve(&alternate_plan).is_err());
    let candidate = core.prove(&full);
    let competitor = core.prove(&alternate);
    store.dpos_retain_candidate(&full_plan, &candidate).unwrap();
    let bytes = candidate.encode().unwrap();
    let usage = cec_nam::fees::candidate_resources(&candidate).unwrap();
    assert!(bytes.len() <= cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES);
    genesis
        .descriptor()
        .resource_policy()
        .check_capacity(usage)
        .unwrap();
    for writer in &core.writers {
        assert!(matches!(
            writer.reserve(&bytes).unwrap(),
            cec_store::VoteOutcome::Vote(_)
        ));
        assert!(writer.reserve(&competitor.encode().unwrap()).is_err());
    }
    let mut uncertain = import_mode(
        &root,
        "commission-request-uncertain",
        &mut store,
        &mut core,
        InventoryCompletion::Retain,
    );
    assert!(uncertain.check_native_writable().is_err());
    assert!(
        store
            .dpos_claim_locked(&full.statement.nullifiers[0].bytes())
            .unwrap()
    );
    assert!(matches!(
        audit_commission_inventory(
            &mut store,
            &mut core,
            &genesis,
            InventoryCompletion::Complete
        ),
        Err(WalletError::RecoveryGuarded)
    ));
    core.apply_at(Some(&candidate), seconds(&core) + 1, 0, vec![]);
    confirm(&mut core, &mut store, secret, &full, &full_plan, &candidate);
    assert_eq!(core.ledger.height(), 249);
    let commission_reserved = claim(&mut store, &full_plan, 0);
    let commission_nf = full.statement.nullifiers[0].bytes();
    assert_eq!(
        commission_reserved.metadata.exposures[0].history,
        commission_history
    );
    assert_eq!(
        diagnostics(&core).commission_materialized_units,
        materialized
    );
    let d_before = active_value(delegator_claim.metadata.units, diagnostics(&core));
    while core.ledger.height() < 480 {
        tick(&mut core);
    }
    let emitted = core.ledger.staking().unwrap().authority_at(482).unwrap();
    let at_snapshot = diagnostics(&core);
    tick(&mut core);
    let before_e = diagnostics(&core);
    assert!(before_e.backing > at_snapshot.backing);
    assert_eq!(before_e.held_reserve, at_snapshot.held_reserve);
    tick(&mut core);
    let second = core
        .ledger
        .staking()
        .unwrap()
        .result(commission_nf)
        .unwrap()
        .clone();
    assert_role_exit(&core, before_e, &second);
    assert_eq!(
        second.metadata.exposures,
        commission_reserved.metadata.exposures
    );
    assert!(second.metadata.maturity_seconds > first.metadata.maturity_seconds);
    assert_eq!(
        core.ledger.staking().unwrap().authority_at(482).unwrap(),
        emitted
    );
    let projected = core
        .ledger
        .staking()
        .unwrap()
        .pool_for(core.own_pool)
        .unwrap();
    assert!(active_value(delegator_claim.metadata.units, diagnostics(&core)) >= d_before);
    assert!(projected.supply > Units::ZERO);
    tick(&mut core);
    core.complete_handover(481, 483);
    tick(&mut core);
    let (commission_carry, commission_note, commission_heights, redeem_plan, redeem_candidate) =
        finish_commission(&mut core, &mut store, secret, commission_reserved, &second);
    assert_eq!(commission_heights, [485, 487, 488]);
    assert!(commission_note.opening().unwrap().amount > 107);
    assert!(core.ledger.staking().unwrap().result(initial_nf).unwrap() == &first);
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .result(commission_nf)
            .unwrap()
            == &second
    );
    let original_d_cm = delegator_claim
        .commitment(
            core.ledger.staking().unwrap().binding(),
            dpos::Artifacts::profile(),
        )
        .unwrap();
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .commitments()
            .contains(&original_d_cm)
    );
    let delegator_nf = delegator_claim
        .nullifier(
            core.ledger.staking().unwrap().binding(),
            dpos::Artifacts::profile(),
            delegator_secret.field(),
        )
        .unwrap();
    assert!(
        !core
            .ledger
            .staking()
            .unwrap()
            .claim_spent(delegator_nf.bytes())
    );

    assert_eq!(diagnostics(&core).delegator_units, delegation_units);
    assert_eq!(
        diagnostics(&core).commission_materialized_units,
        materialized
    );
    assert_eq!(
        diagnostics(&core).operator_units,
        initial_operator
            .checked_add(diagnostics(&core).commission_units)
            .unwrap()
            .checked_sub(requested)
            .unwrap()
            .checked_sub(commission.metadata.units)
            .unwrap()
    );
    let later = core.share(core.own_pool, secret);
    assert_eq!(
        later.statement.commission_selection.unwrap().predecessor,
        commission_selection.through_height
    );
    assert_ne!(later.statement.entitlement, commission_source);
    assert_eq!(
        later.statement.outputs[0].1.units,
        diagnostics(&core)
            .commission_units
            .checked_sub(materialized)
            .unwrap()
    );
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .check(&later.statement)
            .is_ok()
    );
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .check(&commission_witness.statement),
        Err(dpos::Reject::Conflict),
    );
    let old_prefix = core.prove(&commission_witness);
    economic_refusal(&mut core, &old_prefix);
    let recovered = import(&root, "both-operator-payouts", &mut store, &mut core);
    missing_archive_page_refuses(&core, &recovered, &root);
    drop(recovered);
    let before_atoms =
        initial_note.opening().unwrap().amount + commission_note.opening().unwrap().amount;
    stock(&core, before_atoms);
    let spent = spend::run(&root, &mut core, &mut store, secret, &commission_note);
    assert_eq!(spent.payout_nullifier, commission_note.nullifier);
    assert_eq!((spent.recipient_atoms, spent.fee_atoms), (100, 7));
    assert_eq!(
        spent.change.opening().unwrap().amount + 107,
        commission_note.opening().unwrap().amount
    );
    assert!(core.spend(&initial_note.nullifier).unwrap().is_none());
    assert_eq!(
        core.spend(&commission_note.nullifier).unwrap(),
        Some(spent.tx)
    );
    assert_eq!(core.ledger.staking().unwrap().funded_fee_atoms(), 7);
    assert_eq!(diagnostics(&core).delegator_units, delegation_units);
    let current_stock = stock(&core, before_atoms - 7);
    let summary = audit(&mut store, &mut core, InventoryCompletion::Complete);
    assert!(
        summary["claims"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["status"] == "CONSUMED_HISTORY")
    );
    public_positions(&mut delegator_store, &mut core);
    audit(
        &mut delegator_store,
        &mut core,
        InventoryCompletion::Complete,
    );
    let final_import = import(&root, "post-commission-note-spend", &mut store, &mut core);
    drop(final_import);
    refuse_snapshot(
        &root,
        "missing-commission-payout-association",
        &mut core,
        &mut store,
        &[key(b"p/nam-note-association/", &commission_note.nullifier)],
        &[],
    );
    refuse_snapshot(
        &root,
        "missing-commission-spend",
        &mut core,
        &mut store,
        &[key(b"p/op/", &spent.tx)],
        &[],
    );
    // A coherent old private view receives every current public payment position;
    // it still cannot hide the whole accepted commission withdrawal and spend.
    let mut old_metadata = before_commission_exit.metadata.clone();
    old_metadata.public_scan_count = core.payment_count().unwrap();
    let mut writes = vec![];
    for i in 0..core.payment_count().unwrap() {
        let row = core.payment(i).unwrap();
        writes.push((
            current_key(b"public-payment/", &row.tx)
                .unwrap()
                .as_bytes()
                .to_vec(),
            encode(&PaymentPositionData {
                global_index: i,
                height: row.height,
                index: row.index,
                first_position: row.first_position,
            })
            .unwrap()
            .to_vec(),
        ));
    }
    let mut stale = from_engine(
        before_commission_exit
            .engine
            .component_changed_snapshot(
                &root.join("stale-whole-commission-withdrawal"),
                context(&genesis),
                &[],
                &writes,
                Some(encode(&old_metadata).unwrap().to_vec()),
            )
            .unwrap(),
    );
    stale.audit_dpos_owner().unwrap();
    assert!(
        audit_commission_inventory(
            &mut stale,
            &mut core,
            &genesis,
            InventoryCompletion::Complete
        )
        .is_err()
    );
    core.conservation();
    core.replay_and_reopen();
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .authority_at(core.ledger.height())
            .unwrap()
            .into_iter()
            .map(|p| p.consensus)
            .collect::<Vec<_>>(),
        original_authority
    );
    let result = serde_json::json!({
        "initial":{"request_height":239,"effective_height":242,"completion_heights":initial_heights,
            "requested_units":requested.get(),"asset_quanta":first.metadata.units.units().unwrap().get(),"effective_seconds":first.effective_seconds,
            "maturity":first.metadata.maturity_seconds.to_string(),"deadline":first.liability_deadline,"payout_atoms":initial_note.opening().unwrap().amount,"carry":initial_carry.metadata.units.units().unwrap().get()},
        "commission":{"request_height":249,"effective_height":482,"completion_heights":commission_heights,
            "requested_units":commission.metadata.units.units().unwrap().get(),"asset_quanta":second.metadata.units.units().unwrap().get(),"effective_seconds":second.effective_seconds,
            "maturity":second.metadata.maturity_seconds.to_string(),"deadline":second.liability_deadline,"payout_atoms":commission_note.opening().unwrap().amount,"carry":commission_carry.metadata.units.units().unwrap().get()},
        "spend":{"height":core.ledger.height(),"seconds":spent.seconds,"recipient_atoms":100,"change_atoms":spent.change.opening().unwrap().amount,"fee_atoms":7,"genuine_proofs":spent.genuine_proofs},
        "request_resources":{"candidate_bytes":bytes.len(),"proof_bytes":candidate.proof.len(),"public_bytes":usage.public_bytes,"decode_items":usage.decode_items,"queries":usage.state_queries,"nullifiers":usage.nullifier_writes,"native_appends":usage.output_appends},
        "genuine_dpos_proofs":core.proof_count,"remaining_delegation_units":delegation_units.get(),"initial_operator_units":initial_operator.get(),"remaining_initial_units":remaining_initial.metadata.units.units().unwrap().get(),
        "current_stock_quanta":current_stock.to_string(),"stage_effective_debit_child_exit":73,"independent_archive_reopen":true,"complete_replay":true,"later_prefix_quote_validated":true,
        "accounting":core.public_accounting(),"native_pndr_live_activation":"NOT_RUN"});
    if let Ok(directory) = std::env::var("CEC_S06_P5_EVIDENCE") {
        let directory = Path::new(&directory);
        fs::create_dir_all(directory).unwrap();
        use std::io::Write;
        for (name, value) in [
            ("result.json", result.clone()),
            (
                "provenance.json",
                serde_json::json!({"initial_payout":initial_note,"commission_payout":commission_note,"commission_source":hex::encode(commission_source),"commission_request_plan":full_plan,"commission_redeem_plan":redeem_plan,"commission_redeem_candidate":hex::encode(redeem_candidate.identity().unwrap()),"spend":hex::encode(spent.tx),"recipient_commitment":hex::encode(spent.recipient_commitment)}),
            ),
        ] {
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(directory.join(name))
                .unwrap();
            file.write_all(&serde_json::to_vec_pretty(&value).unwrap())
                .unwrap();
        }
    }
    eprintln!("S06_P5_COMPONENT_RESULT {result}");
    drop(uncertain);
    drop(stale);
    drop(before_commission_exit);
    drop(delegator_store);
    drop(store);
    drop(core);
    fs::remove_dir_all(root).unwrap();
}
