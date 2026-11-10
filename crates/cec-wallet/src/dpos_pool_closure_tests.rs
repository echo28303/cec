//! S06-P8: genuine independent exits from an authenticated, initially paused pool.
//! Finalized block, time, evidence and delivery inputs remain COMPONENT DATA.
use super::*;
use crate::wallet_store::NamNoteData;
use cec_ledger::staking::ExitResult;
use reserve_exit::{evidence_refuses, first_file, refuse_private};
#[path = "dpos_redeem_spend.rs"]
mod spend;

fn adoption(core: &Core, secret: FieldBytes, role: Role) -> Witness {
    let state = core.ledger.staking().unwrap();
    let owner = FieldBytes::from_field(cec_nam::note::owner(secret.field()).unwrap());
    let entitlement = core
        .initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.pool == core.own_pool && e.role == role && e.owner == owner)
        .unwrap();
    Witness::adoption(
        state.binding(),
        state.checkpoint(),
        entitlement.identity,
        secret.field(),
        state.initial_metadata(entitlement.identity).unwrap(),
        core.ledger.descriptor().nam_context().identity(),
        FieldBytes::new(core.ledger.root()).unwrap(),
    )
    .unwrap()
}
fn commit_at(
    core: &mut Core,
    store: &mut WalletStore,
    witness: &Witness,
    seconds: u64,
) -> (PlanData, Candidate) {
    let plan = PlanData::from_witness(witness, core.ledger.root()).unwrap();
    store.dpos_reserve(&plan).unwrap();
    let candidate = core.prove(witness);
    store.dpos_retain_candidate(&plan, &candidate).unwrap();
    core.apply_at(Some(&candidate), seconds, 37, vec![]);
    confirm(core, store, &plan, &candidate);
    (plan, candidate)
}
fn confirm(core: &mut Core, store: &mut WalletStore, plan: &PlanData, candidate: &Candidate) {
    let tx = candidate.identity().unwrap();
    let at = core.ledger.applied()[&tx];
    store.dpos_confirm_rows(plan, tx, at, None, None).unwrap();
    let generation = store.generation();
    store.dpos_confirm_rows(plan, tx, at, None, None).unwrap();
    assert_eq!(generation, store.generation());
    public_positions(store, core);
}
fn archives(root: &Path, label: &str, d: &mut WalletStore, o: &mut WalletStore, core: &mut Core) {
    public_positions(d, core);
    public_positions(o, core);
    drop(import(root, &format!("{label}-D"), d, core));
    drop(import(root, &format!("{label}-O"), o, core));
}
fn result(core: &Core, request: &Witness) -> ExitResult {
    core.ledger
        .staking()
        .unwrap()
        .result(request.statement.nullifiers[0].bytes())
        .unwrap()
        .clone()
}
fn finish(
    root: &Path,
    label: &str,
    core: &mut Core,
    store: &mut WalletStore,
    secret: FieldBytes,
    exit: dpos::Claim,
    result: &ExitResult,
    interrupt: bool,
) -> (NamNoteData, PlanData, dpos::Claim) {
    let maturity = u64::try_from(exit.metadata.maturity_seconds).unwrap();
    let now = core.ledger.staking().unwrap().seconds();
    assert!(now < maturity);
    assert!(
        crate::dpos_owner::continuation_witness(
            core.ledger.staking().unwrap(),
            secret,
            vec![exit.clone()],
            Action::Settle,
            None,
            core.ledger.descriptor().nam_context().identity(),
            core.ledger.root()
        )
        .is_err()
    );
    core.apply_at(None, maturity - 1, 999_999_999, vec![]);
    assert!(
        crate::dpos_owner::continuation_witness(
            core.ledger.staking().unwrap(),
            secret,
            vec![exit.clone()],
            Action::Settle,
            None,
            core.ledger.descriptor().nam_context().identity(),
            core.ledger.root()
        )
        .is_err()
    );
    let work = core
        .ledger
        .staking()
        .unwrap()
        .completion_block_reserve()
        .unwrap();
    core.apply_at(None, maturity, 0, vec![]);
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .completion_block_reserve()
            .unwrap(),
        work - 1
    );
    let settlement = continuation(core, secret, exit, Action::Settle, None);
    let settle_plan = PlanData::from_witness(&settlement, core.ledger.root()).unwrap();
    store.dpos_reserve(&settle_plan).unwrap();
    let settled = core.prove(&settlement);
    store.dpos_retain_candidate(&settle_plan, &settled).unwrap();
    evidence_refuses(core, &settled, result, maturity + 1);
    core.apply_at(Some(&settled), maturity + 1, 0, vec![]);
    confirm(core, store, &settle_plan, &settled);
    let resolved = claim(store, &settle_plan, 0);
    let redemption = continuation(core, secret, resolved.clone(), Action::Redeem, None);
    let plan = PlanData::from_witness(&redemption, core.ledger.root()).unwrap();
    store.dpos_reserve(&plan).unwrap();
    let candidate = core.prove(&redemption);
    store.dpos_retain_candidate(&plan, &candidate).unwrap();
    evidence_refuses(core, &candidate, result, maturity + 2);
    let before_tree = core.ledger.tree_size();
    let before_held = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap()
        .held_reserve;
    if interrupt {
        core.apply_at_with_stage_interruption(&candidate, maturity + 2, 0);
    } else {
        core.apply_at(Some(&candidate), maturity + 2, 0, vec![]);
    }
    let tx = candidate.identity().unwrap();
    let at = core.ledger.applied()[&tx];
    let verified = cec_nam::proof::Verifier::new(
        core.ledger.descriptor().nam_context().clone(),
        core.ledger.descriptor().nam_artifacts(),
    )
    .unwrap()
    .verify(&candidate.encode().unwrap())
    .unwrap();
    let genesis = core.initial.clone();
    let (payout, association) = crate::dpos_owner::confirmed_payout_note(
        core,
        secret,
        genesis.context().network,
        genesis.genesis_hash(),
        &redemption,
        &verified,
        at,
    )
    .unwrap()
    .unwrap();
    assert_eq!(payout.position, before_tree);
    assert_eq!(core.ledger.tree_size(), before_tree + 1);
    assert!(payout.opening().unwrap().amount > 0);
    assert_eq!(redemption.statement.outputs[0].1.units, Units::ZERO);
    assert!(store.dpos_confirm_rows(&plan, tx, at, None, None).is_err());
    store
        .dpos_confirm_rows(&plan, tx, at, Some((&payout, &association)), None)
        .unwrap();
    public_positions(store, core);
    let carry = claim(store, &plan, 0);
    assert!(carry.metadata.class == dpos::Class::Mature);
    assert_eq!(carry.metadata.units, Units::ZERO);
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .diagnostics_for(core.own_pool)
            .unwrap()
            .held_reserve
            .get(),
        before_held.get() - payout.opening().unwrap().amount * dpos::Q
    );
    drop(import(root, label, store, core));
    (payout, plan, resolved)
}

#[test]
#[ignore = "S06-P8 genuine five-registration/four-writer inactive final-share path, independent archives and payout-only spend"]
fn genuine_inactive_pool_final_share_independent_settlement_and_spend() {
    let root = crate::tests::scratch();
    eprintln!("S06_P8_COMPONENT_SCRATCH {}", root.display());
    let mut dseed = [0; 32];
    let mut oseed = [0; 32];
    rand_core::OsRng.fill_bytes(&mut dseed);
    rand_core::OsRng.fill_bytes(&mut oseed);
    let dsecret = crate::nam_spending_secret(&dseed).unwrap();
    let osecret = crate::nam_spending_secret(&oseed).unwrap();
    let mut core = Core::new_inactive(&root, dsecret, osecret);
    let genesis = core.initial.clone();
    let partition = genesis.descriptor().nam_genesis().partition();
    assert_eq!(partition.pools().len(), 5);
    assert_eq!(partition.pools().iter().filter(|p| p.selected).count(), 4);
    let paused = partition
        .pools()
        .iter()
        .find(|p| p.registration.pool == core.own_pool)
        .unwrap();
    assert!(paused.registration.paused && !paused.selected && paused.power > 0);
    assert_eq!(partition.pools()[1].registration.pool, core.own_pool);
    assert_eq!(core.writers.len(), 4);
    assert!(!genesis.descriptor().network_admission_allowed());
    let original_authority = core.ledger.staking().unwrap().authority_at(1).unwrap();
    assert_eq!(original_authority.len(), 4);
    assert!(
        original_authority
            .iter()
            .all(|p| p.pool != core.own_pool && p.power > 0)
    );
    for secret in [dsecret, osecret] {
        let owner = FieldBytes::from_field(cec_nam::note::owner(secret.field()).unwrap());
        assert!(
            genesis
                .descriptor()
                .nam_genesis()
                .partition()
                .liquid_allocations()
                .iter()
                .all(|a| a.owner != owner)
        );
    }
    let mut d = fresh(&root.join("D-wallet"), &genesis, dseed);
    let mut o = fresh(&root.join("O-wallet"), &genesis, oseed);
    let d_adopt = adoption(&core, dsecret, Role::Delegation);
    // A valid proof from O cannot adopt D's authenticated source/role.
    let s = core.ledger.staking().unwrap();
    let wrong = Witness::adoption(
        s.binding(),
        s.checkpoint(),
        d_adopt.statement.entitlement,
        osecret.field(),
        d_adopt.statement.outputs[0].1.clone(),
        core.ledger.descriptor().nam_context().identity(),
        FieldBytes::new(core.ledger.root()).unwrap(),
    )
    .unwrap();
    let wrong_candidate = core.prove(&wrong);
    assert!(
        core.ledger
            .validate_retained_payment(
                &cec_crypto::NativeCrypto::new(),
                &wrong_candidate.encode().unwrap()
            )
            .is_err()
    );
    let (dp, _) = commit_at(&mut core, &mut d, &d_adopt, 699_990);
    let d_active = claim(&mut d, &dp, 0);
    let o_adopt = adoption(&core, osecret, Role::SelfBond);
    let (op, _) = commit_at(&mut core, &mut o, &o_adopt, 699_991);
    let o_active = claim(&mut o, &op, 0);
    archives(&root, "before-exits", &mut d, &mut o, &mut core);
    assert!(
        crate::dpos_owner::continuation_witness(
            core.ledger.staking().unwrap(),
            osecret,
            vec![d_active.clone()],
            Action::RequestExit,
            Some(d_active.metadata.units.get()),
            core.ledger.descriptor().nam_context().identity(),
            core.ledger.root()
        )
        .is_err()
    );
    eprintln!("S06_P8_PHASE authenticated-genesis-and-owner-adoptions");
    let dr = continuation(
        &core,
        dsecret,
        d_active.clone(),
        Action::RequestExit,
        Some(d_active.metadata.units.units().unwrap().get()),
    );
    assert_eq!(dr.statement.outputs.len(), 1);
    let (drp, _) = commit_at(&mut core, &mut d, &dr, 700_000);
    let dresult = result(&core, &dr);
    assert_eq!(dresult.metadata.units.units().unwrap().get(), 300 * dpos::Q);
    assert_eq!(dresult.effective_height, core.ledger.height());
    assert_eq!(
        (dresult.effective_seconds, dresult.effective_nanos),
        (700_000, 37)
    );
    let dw = continuation(
        &core,
        dsecret,
        claim(&mut d, &drp, 0),
        Action::RealizeExit,
        None,
    );
    let (dep, _) = commit_at(&mut core, &mut d, &dw, 700_001);
    let dexit = claim(&mut d, &dep, 0);
    eprintln!("S06_P8_PHASE older-effective-realized-unpaid");
    let before = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    assert_eq!(
        (before.backing.get(), before.held_reserve.get()),
        (100 * dpos::Q, 300 * dpos::Q)
    );
    assert_eq!(
        (
            before.operator_units.units().unwrap().get(),
            before.delegator_units.units().unwrap().get()
        ),
        (100 * dpos::Q, 0)
    );
    archives(
        &root,
        "older-held-before-closure",
        &mut d,
        &mut o,
        &mut core,
    );
    let mut older_archive = import(&root, "older-stale-closure", &mut d, &mut core);

    let or = continuation(
        &core,
        osecret,
        o_active.clone(),
        Action::RequestExit,
        Some(o_active.metadata.units.units().unwrap().get()),
    );
    let competing = continuation(
        &core,
        osecret,
        o_active.clone(),
        Action::RequestExit,
        Some(o_active.metadata.units.units().unwrap().get()),
    );
    let plan = PlanData::from_witness(&or, core.ledger.root()).unwrap();
    let alternate = PlanData::from_witness(&competing, core.ledger.root()).unwrap();
    o.dpos_reserve(&plan).unwrap();
    let generation = o.generation();
    o.dpos_reserve(&plan).unwrap();
    assert_eq!(generation, o.generation());
    assert!(o.dpos_reserve(&alternate).is_err());
    let candidate = core.prove(&or);
    o.dpos_retain_candidate(&plan, &candidate).unwrap();
    drop(import_mode(
        &root,
        "unknown-final-request",
        &mut o,
        &mut core,
        InventoryCompletion::Retain,
    ));
    assert!(
        audit_commission_inventory(&mut o, &mut core, &genesis, InventoryCompletion::Complete)
            .is_err()
    );
    let retained = candidate.encode().unwrap();
    core.apply_at_with_stage_interruption(&candidate, 700_100, 37);
    assert_eq!(retained, candidate.encode().unwrap());
    confirm(&mut core, &mut o, &plan, &candidate);
    assert!(
        core.ledger
            .validate_retained_payment(
                &cec_crypto::NativeCrypto::new(),
                &candidate.encode().unwrap()
            )
            .is_err()
    );
    let oresult = result(&core, &or);
    assert_eq!(oresult.metadata.units, before.backing);
    assert_eq!(
        (oresult.effective_seconds, oresult.effective_nanos),
        (700_100, 37)
    );
    assert_eq!(
        oresult.metadata.maturity_seconds - dresult.metadata.maturity_seconds,
        100
    );
    let closed = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    assert_eq!(
        (
            closed.backing,
            closed.operator_units,
            closed.delegator_units
        ),
        (Units::ZERO, dpos::Shares::ZERO, dpos::Shares::ZERO)
    );
    assert_eq!(closed.held_reserve.get(), 400 * dpos::Q);
    assert_eq!(closed.commission_reserve, Units::ZERO);
    assert_eq!(closed.funded_rewards, 0);
    assert_eq!(core.ledger.staking().unwrap().pool_ids().len(), 5);
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .source_consumed(d_adopt.statement.entitlement)
    );
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .result(dr.statement.nullifiers[0].bytes())
            .unwrap()
            == &dresult
    );
    let debt_after_closure = core
        .ledger
        .staking()
        .unwrap()
        .completion_block_reserve()
        .unwrap();
    assert!(debt_after_closure >= 6);
    archives(
        &root,
        "empty-book-unrealized-final",
        &mut d,
        &mut o,
        &mut core,
    );
    let mut missing = import(&root, "missing-archived-pages", &mut d, &mut core);
    let directory = missing
        .engine
        .joint_head()
        .unwrap()
        .objects_directory()
        .parent()
        .unwrap()
        .join("component-public-pages");
    let page = first_file(&directory).unwrap();
    let live = root
        .join("pages")
        .join(page.strip_prefix(&directory).unwrap());
    assert!(live.is_file());
    fs::remove_file(page).unwrap();
    assert!(core.reopen_archived_public(&missing.engine).is_err());
    drop(missing);

    eprintln!("S06_P8_PHASE final-share-closed-and-archived");
    let ow = continuation(
        &core,
        osecret,
        claim(&mut o, &plan, 0),
        Action::RealizeExit,
        None,
    );
    // A genuine proof cannot convert the last owner's result into a sweep of D's held funds.
    let mut swept = ow.statement.outputs[0].1.clone();
    swept.units = Units::new(400 * dpos::Q).unwrap().into();
    let sweep = altered_witness(&core, &ow, swept, osecret);
    let sweep_candidate = core.prove(&sweep);
    assert!(
        core.ledger
            .validate_retained_payment(
                &cec_crypto::NativeCrypto::new(),
                &sweep_candidate.encode().unwrap()
            )
            .is_err()
    );
    let (oep, _) = commit_at(&mut core, &mut o, &ow, 700_101);
    let oexit = claim(&mut o, &oep, 0);
    assert_eq!(oexit.metadata.units.units().unwrap().get(), 100 * dpos::Q);
    assert_eq!(dexit.metadata.units.units().unwrap().get(), 300 * dpos::Q);
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .diagnostics_for(core.own_pool)
            .unwrap()
            .held_reserve
            .get(),
        400 * dpos::Q
    );
    archives(&root, "both-original-exits", &mut d, &mut o, &mut core);

    eprintln!("S06_P8_PHASE both-original-exits-ready-for-clocks");
    let (dpayout, dpayplan, dresolved) = finish(
        &root,
        "D-paid-after-closure",
        &mut core,
        &mut d,
        dsecret,
        dexit,
        &dresult,
        true,
    );
    assert_eq!(dpayout.opening().unwrap().amount, 300);
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .diagnostics_for(core.own_pool)
            .unwrap()
            .held_reserve
            .get(),
        100 * dpos::Q
    );
    archives(
        &root,
        "older-paid-final-still-held",
        &mut d,
        &mut o,
        &mut core,
    );
    let (opayout, _, _) = finish(
        &root,
        "O-paid-after-closure",
        &mut core,
        &mut o,
        osecret,
        oexit,
        &oresult,
        false,
    );
    assert_eq!(opayout.opening().unwrap().amount, 100);
    assert!(opayout.nullifier != dpayout.nullifier);
    assert!(d.nam_note(&opayout.nullifier).unwrap().is_none());
    assert!(o.nam_note(&dpayout.nullifier).unwrap().is_none());
    archives(&root, "both-paid-zero-held", &mut d, &mut o, &mut core);
    // Original encrypted wallet reopen, then spend exactly its redeemed note.
    let wallet_id = d
        .engine
        .component_export(
            &root.join("original-before-spend.archive"),
            &core.pages.descriptor(),
        )
        .unwrap()
        .wallet;
    drop(d);
    let mut d = from_engine(
        IndexedStore::component_reopen(&root.join("D-wallet"), context(&genesis), wallet_id)
            .unwrap(),
    );
    assert!(d.nam_note(&dpayout.nullifier).unwrap().as_ref() == Some(&dpayout));
    let spent = spend::run_reserve(&root, &mut core, &mut d, dsecret, &dpayout);
    assert_eq!(
        (
            spent.recipient_atoms,
            spent.fee_atoms,
            spent.payout_nullifier
        ),
        (1, 0, dpayout.nullifier)
    );
    let change_atoms = spent.change.as_ref().unwrap().opening().unwrap().amount;
    assert_eq!(change_atoms, 299);
    assert_eq!(core.spend(&dpayout.nullifier).unwrap(), Some(spent.tx));
    assert!(core.spend(&opayout.nullifier).unwrap().is_none());
    assert!(o.nam_note(&opayout.nullifier).unwrap().as_ref() == Some(&opayout));
    archives(&root, "final-payout-only-spent", &mut d, &mut o, &mut core);
    refuse_private(
        &root,
        "missing-D-payout",
        &mut core,
        &mut d,
        &[key(b"p/nam-note/", &dpayout.nullifier)],
        &[],
    );
    refuse_private(
        &root,
        "missing-D-zero-carry",
        &mut core,
        &mut d,
        &[key(
            b"p/dpos-claim/",
            &dpayplan.public().unwrap().outputs[0].0.bytes(),
        )],
        &[],
    );
    // Complete later public scan cannot excuse omitted private claim successors.
    let mut metadata = older_archive.metadata.clone();
    metadata.public_scan_count = core.payment_count().unwrap();
    let mut writes = Vec::new();
    for index in 0..core.payment_count().unwrap() {
        let row = core.payment(index).unwrap();
        writes.push((
            current_key(b"public-payment/", &row.tx)
                .unwrap()
                .as_bytes()
                .to_vec(),
            encode(&PaymentPositionData {
                global_index: index,
                height: row.height,
                index: row.index,
                first_position: row.first_position,
            })
            .unwrap()
            .to_vec(),
        ));
    }
    let mut stale = from_engine(
        older_archive
            .engine
            .component_changed_snapshot(
                &root.join("omitted-D-later-closure"),
                context(&genesis),
                &[],
                &writes,
                Some(encode(&metadata).unwrap().to_vec()),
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
    let later = core.ledger.staking().unwrap().seconds() + 1;
    let evidence = cec_ledger::staking::ObservedEvidence {
        identity: [214; 32],
        validator: None,
        offense_height: dresult.effective_height,
        offense_seconds: dresult.effective_seconds,
        offense_nanos: dresult.effective_nanos,
        finalized_height: core.ledger.height() + 1,
        finalized_seconds: later,
        finalized_nanos: 0,
        kind: 99,
    };
    core.apply_at(None, later, 0, vec![evidence.clone()]);
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .redeemed_metadata(&dresolved.metadata)
            .is_err()
    );
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .historical_redeemed_metadata(
                &dresolved.metadata,
                core.ledger.applied()[&dpayout.origin].0
            )
            .unwrap()
            .1,
        300
    );
    archives(
        &root,
        "history-after-later-evidence",
        &mut d,
        &mut o,
        &mut core,
    );
    let final_state = core.ledger.staking().unwrap();
    let final_pool = final_state.diagnostics_for(core.own_pool).unwrap();
    assert_eq!(
        (
            final_pool.backing,
            final_pool.held_reserve,
            final_pool.commission_reserve
        ),
        (Units::ZERO, Units::ZERO, Units::ZERO)
    );
    assert_eq!(final_pool.paid_native, 400 * u128::from(dpos::Q));
    assert_eq!(final_pool.funded_rewards, 0);
    for witness in [&d_adopt, &o_adopt] {
        assert!(final_state.source_consumed(witness.statement.entitlement));
        assert!(
            final_state
                .initial_metadata(witness.statement.entitlement)
                .unwrap()
                == witness.statement.outputs[0].1
        );
    }
    assert_eq!(final_state.completion_block_reserve().unwrap(), 0);
    for height in 1..=core.ledger.height() {
        assert_eq!(
            final_state.authority_at(height).unwrap(),
            original_authority
        );
        assert!(
            !final_state
                .funding_record(height)
                .unwrap()
                .allocations
                .contains_key(&core.own_pool)
        );
    }
    let pool_stock: u128 = final_state
        .pool_ids()
        .iter()
        .map(|p| {
            let a = final_state.diagnostics_for(*p).unwrap();
            u128::from(a.backing.get())
                + u128::from(a.held_reserve.get())
                + u128::from(a.commission_reserve.get())
        })
        .sum();
    let totals = partition.totals();
    let stock = (totals.liquid + totals.locked + 1 + u128::from(change_atoms) + 100)
        * u128::from(dpos::Q)
        + pool_stock;
    assert_eq!(stock, core.ledger.issued() * u128::from(dpos::Q));
    core.conservation();
    core.replay_and_reopen();
    eprintln!(
        "S06_P8_COMPONENT_RESULT {}",
        serde_json::json!({
        "registered":5,"active":4,"D_request_height":dresult.effective_height,"D_request_seconds":dresult.effective_seconds,
        "D_maturity":dresult.metadata.maturity_seconds,"D_liability_deadline":dresult.liability_deadline,
        "D_realize_height":d.dpos_status(&dep.id).unwrap().confirmed.unwrap().0,"O_request_height":oresult.effective_height,"O_request_seconds":oresult.effective_seconds,
        "O_maturity":oresult.metadata.maturity_seconds,"O_liability_deadline":oresult.liability_deadline,
        "O_realize_height":o.dpos_status(&oep.id).unwrap().confirmed.unwrap().0,"D_payout_height":core.ledger.applied()[&dpayout.origin].0,
        "O_payout_height":core.ledger.applied()[&opayout.origin].0,"D_payout_atoms":300,"O_payout_atoms":100,
        "last_exit_quanta":oresult.metadata.units.units().unwrap().get(),"older_held_quanta":dresult.metadata.units.units().unwrap().get(),
        "recipient_atoms":1,"D_change_atoms":change_atoms,"fee_atoms":0,"final_owner_payout_unspent":true,
        "claim_proofs":core.proof_count,"ordinary_spend_proofs":spent.genuine_proofs,"stage_interruptions":2,
        "debt_after_closure":debt_after_closure,"final_debt":0,"current_stock_quanta":stock.to_string(),
        "D_exact_payout_nullifier":hex::encode(dpayout.nullifier),"D_spend_tx":hex::encode(spent.tx),
        "final_height":core.ledger.height(),"accounting":core.public_accounting(),"scope":"CORE/ARCHIVE COMPONENT DATA"})
    );
    drop(stale);
    drop(older_archive);
    drop(d);
    drop(o);
    drop(core);
    fs::remove_dir_all(root).unwrap();
}
