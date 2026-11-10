//! S06-P7 genuine funded Reserve lifecycle. Blocks, clock and delivery are COMPONENT DATA.
use super::*;
use crate::wallet_store::NamNoteData;
use cec_ledger::staking::{ExitDimension, ExitResult, ObservedEvidence};
#[path = "dpos_redeem_spend.rs"]
mod spend;

fn now(core: &Core) -> u64 {
    core.ledger.staking().unwrap().seconds()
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
    core.apply_at(Some(&candidate), seconds, 0, vec![]);
    confirm(core, store, &plan, &candidate);
    (plan, candidate)
}
pub(super) fn refuse_private(
    root: &Path,
    label: &str,
    core: &mut Core,
    store: &mut WalletStore,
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
        audit_commission_inventory(&mut bad, core, &genesis, InventoryCompletion::Complete)
            .is_err(),
        "{label}"
    );
}
pub(super) fn first_file(directory: &Path) -> Option<std::path::PathBuf> {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            return Some(path);
        }
        if path.is_dir() {
            if let Some(found) = first_file(&path) {
                return Some(found);
            }
        }
    }
    None
}
fn observed(core: &Core, result: &ExitResult, seconds: u64) -> ObservedEvidence {
    ObservedEvidence {
        identity: [217; 32],
        validator: None,
        offense_height: result.effective_height,
        offense_seconds: result.effective_seconds,
        offense_nanos: result.effective_nanos,
        finalized_height: core.ledger.height() + 1,
        finalized_seconds: seconds,
        finalized_nanos: 0,
        kind: 99,
    }
}
/// A prepared genuine proof is insufficient if its containing block has evidence.
/// Reducer-only alternate history never forks a financial signer journal.
pub(super) fn evidence_refuses(
    core: &mut Core,
    candidate: &Candidate,
    result: &ExitResult,
    seconds: u64,
) {
    let crypto = cec_crypto::NativeCrypto::new();
    let entries = core.certified_entries(Some(candidate));
    let (ctx, native) = core.next_input(seconds, 0, vec![]);
    let mut containing = native.clone();
    containing.evidence.push(observed(core, result, seconds));
    let hash = core.ledger.state_hash();
    assert!(
        core.ledger
            .prepare_with_native_context(&crypto, ctx, &entries, &containing)
            .is_err()
    );
    assert!(
        core.pages
            .prepare_with_native_context(&crypto, ctx, &entries, &containing)
            .is_err()
    );
    for writer in &core.writers {
        assert!(
            writer
                .prepare_checkpoint_with_native_context(
                    ctx,
                    &entries,
                    ctx.engine_hash.unwrap(),
                    &containing
                )
                .is_err()
        );
        assert_eq!(writer.snapshot().unwrap().state_hash(), hash);
    }
    let mut later = core.ledger.clone();
    let block = later
        .prepare_with_native_context(&crypto, ctx, &[], &containing)
        .unwrap();
    later.activate(&block).unwrap();
    let mut after = ctx;
    after.height += 1;
    after.time = Some(cec_ledger::ConsensusTime {
        seconds: (seconds + 1) as i64,
        nanos: 0,
    });
    assert!(
        later
            .prepare_with_native_context(&crypto, after, &entries, &native)
            .is_err()
    );
    let mut missing = native;
    missing.evidence_hash = [0; 32];
    assert!(
        core.ledger
            .prepare_with_native_context(&crypto, ctx, &entries, &missing)
            .is_err()
    );
    assert_eq!(core.ledger.state_hash(), hash);
}
fn capture_realize(
    core: &mut Core,
    store: &mut WalletStore,
    secret: FieldBytes,
) -> (
    PlanData,
    PlanData,
    dpos::Claim,
    cec_ledger::staking::ReserveResult,
) {
    let before = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    let work_before = core
        .ledger
        .staking()
        .unwrap()
        .completion_block_reserve()
        .unwrap();
    let capture = core.capture(core.own_pool, secret);
    let (capture_plan, _) = settle(core, store, capture);
    let result = core
        .ledger
        .staking()
        .unwrap()
        .reserve_result(core.own_pool, capture_plan.public().unwrap().entitlement)
        .unwrap()
        .clone();
    assert_eq!(result.amount, before.commission_reserve);
    assert!(result.amount > Units::ZERO && result.realized_height.is_none());
    let after_capture = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    assert_eq!(
        after_capture.held_reserve,
        before.held_reserve.checked_add(result.amount).unwrap()
    );
    // Capture result alone cannot authorize an unmaterialized private claim.
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .requested_reserve_metadata(&result.metadata().unwrap(), [89; 32])
            .is_err()
    );
    let captured_work = core
        .ledger
        .staking()
        .unwrap()
        .completion_block_reserve()
        .unwrap();
    assert!(captured_work >= work_before + 6);
    let realization = core.realize(result.identity, secret);
    let (realize_plan, _) = settle(core, store, realization);
    let materialized = claim(store, &realize_plan, 0);
    assert!(materialized.metadata.class == dpos::Class::BondedReserve);
    assert_eq!(materialized.metadata.units, result.amount);
    assert!(materialized.metadata.exposures[0].history == result.identity);
    let after = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    assert_eq!(after.held_reserve, after_capture.held_reserve);
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .completion_block_reserve()
            .unwrap(),
        captured_work - 1
    );
    assert_eq!(
        after.commission_materialized_reserve,
        before
            .commission_materialized_reserve
            .checked_add(result.amount)
            .unwrap()
    );
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .reserve_realization_metadata(result.identity)
            .is_err()
    );
    (capture_plan, realize_plan, materialized, result)
}

#[test]
#[ignore = "S06-P7 genuine commission Reserve request, late realization, mature native payout/spend and genuine subatom closure"]
fn genuine_reserve_request_late_realization_payout_spend_and_subatom_closure() {
    let root = crate::tests::scratch();
    eprintln!("S06_P7_COMPONENT_SCRATCH {}", root.display());
    let mut seed = [0; 32];
    let mut delegator_seed = [0; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    rand_core::OsRng.fill_bytes(&mut delegator_seed);
    let secret = crate::nam_spending_secret(&seed).unwrap();
    let delegator = crate::nam_spending_secret(&delegator_seed).unwrap();
    let owner = FieldBytes::from_field(cec_nam::note::owner(secret.field()).unwrap());
    let mut core = Core::new_reserve(&root, delegator, secret);
    let genesis = core.initial.clone();
    let mut store = fresh(&root.join("wallet"), &genesis, seed);
    assert!(!genesis.descriptor().network_admission_allowed());
    assert!(store.nam_notes(None, 128).unwrap().is_empty());
    assert!(
        genesis
            .descriptor()
            .nam_genesis()
            .partition()
            .entitlements()
            .iter()
            .any(|e| e.pool == core.own_pool && e.role == Role::Delegation && e.owner != owner)
    );
    let initial = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    assert_eq!(initial.backing.get(), 3 * dpos::Q);
    assert_eq!(initial.delegator_units.units().unwrap().get(), 2 * dpos::Q);
    assert_eq!(initial.operator_units.units().unwrap().get(), dpos::Q);
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .financial_owner(core.own_pool)
            .unwrap()
            == owner
    );
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .authority_at(1)
            .unwrap()
            .len(),
        4
    );

    // Prospectively inspect authentic funded arithmetic before paying for any
    // claim proof. Retain the first positive subatom source, then the larger
    // source. Removing an earlier residual would change later rounding.
    for _ in 0..128 {
        core.apply(None);
        let q = core
            .ledger
            .staking()
            .unwrap()
            .diagnostics_for(core.own_pool)
            .unwrap()
            .commission_reserve
            .get();
        if q > 0 && q < dpos::Q {
            break;
        }
    }
    let small_quote = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap()
        .commission_reserve;
    assert!(
        small_quote > Units::ZERO && small_quote.get() < dpos::Q,
        "authentic fixture must produce a subatom Reserve before any capture"
    );
    let (small_capture, _, small, small_source) = capture_realize(&mut core, &mut store, secret);
    assert_eq!(small.metadata.units, small_quote);
    let quote = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap()
        .commission_reserve;
    let (expected_atoms, expected_carry) = quote.atoms_and_carry();
    assert!(
        expected_atoms > 0 && expected_carry > Units::ZERO,
        "prospective funded main payout sizing"
    );
    let (capture_plan, realize_plan, reserve, source) =
        capture_realize(&mut core, &mut store, secret);
    assert_eq!(reserve.metadata.units, quote);
    assert!(reserve.owner() == owner);
    assert!(small.owner() == owner);
    drop(import(
        &root,
        "reserve-before-withdrawal",
        &mut store,
        &mut core,
    ));
    for mutation in 0..5 {
        let mut wrong = reserve.metadata.clone();
        match mutation {
            0 => wrong.units = Units::new(quote.get() + 1).unwrap().into(),
            1 => wrong.pool = core.foreign_pool,
            2 => wrong.role = Role::Delegation,
            3 => wrong.exposures[0].history = small_source.identity,
            _ => wrong.class = dpos::Class::Active,
        }
        assert!(
            core.ledger
                .staking()
                .unwrap()
                .requested_reserve_metadata(&wrong, [88; 32])
                .is_err()
        );
    }
    for wrong_owner in [delegator, fixture::field(111)] {
        assert!(
            crate::dpos_owner::continuation_witness(
                core.ledger.staking().unwrap(),
                wrong_owner,
                vec![reserve.clone()],
                Action::RequestReserve,
                None,
                core.ledger.descriptor().nam_context().identity(),
                core.ledger.root()
            )
            .is_err()
        );
    }
    for unsupported in [
        (Action::RequestReserve, Some(quote.get() - 1)),
        (Action::RequestExit, Some(quote.get())),
        (Action::RequestTarget, Some(1)),
    ] {
        assert!(
            crate::dpos_owner::continuation_witness(
                core.ledger.staking().unwrap(),
                secret,
                vec![reserve.clone()],
                unsupported.0,
                unsupported.1.map(u128::from),
                core.ledger.descriptor().nam_context().identity(),
                core.ledger.root()
            )
            .is_err()
        );
    }
    let materialized = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    assert_eq!(
        materialized.held_reserve,
        quote.checked_add(small_quote).unwrap()
    );
    assert_eq!(
        materialized.commission_materialized_reserve,
        quote.checked_add(small_quote).unwrap()
    );
    assert!(source.predecessor > small_source.predecessor);
    for _ in 0..3 {
        core.apply(None);
    }
    let held = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    assert_eq!(held.held_reserve, materialized.held_reserve);
    assert!(held.funded_rewards > materialized.funded_rewards);
    assert!(held.commission_units >= materialized.commission_units);
    assert_eq!(held.delegator_units, initial.delegator_units);
    assert_eq!(
        held.commission_materialized_reserve,
        materialized.commission_materialized_reserve
    );

    let request = continuation(&core, secret, reserve.clone(), Action::RequestReserve, None);
    let alternate = continuation(&core, secret, reserve.clone(), Action::RequestReserve, None);
    assert!(request.statement.nullifiers == alternate.statement.nullifiers);
    assert!(request.statement.outputs[0].1.class == dpos::Class::ReserveReserved);
    assert_eq!(request.statement.outputs[0].1.units, quote);
    let plan = PlanData::from_witness(&request, core.ledger.root()).unwrap();
    let other_plan = PlanData::from_witness(&alternate, core.ledger.root()).unwrap();
    store.dpos_reserve(&plan).unwrap();
    let generation = store.generation();
    store.dpos_reserve(&plan).unwrap();
    assert_eq!(store.generation(), generation);
    assert!(store.dpos_reserve(&other_plan).is_err());
    let candidate = core.prove(&request);
    store.dpos_retain_candidate(&plan, &candidate).unwrap();
    let retained = candidate.encode().unwrap();
    drop(import_mode(
        &root,
        "reserve-request-uncertain",
        &mut store,
        &mut core,
        InventoryCompletion::Retain,
    ));
    assert!(
        audit_commission_inventory(
            &mut store,
            &mut core,
            &genesis,
            InventoryCompletion::Complete
        )
        .is_err()
    );
    // Delay well beyond old capture maturity. Only actual request finality
    // starts the seven-day clock; this is monotonic consensus COMPONENT DATA.
    let seconds = 700_000;
    let (ctx, native) = core.next_input(seconds, 37, vec![]);
    let reward_only = core
        .ledger
        .prepare_with_native_context(&cec_crypto::NativeCrypto::new(), ctx, &[], &native)
        .unwrap();
    let reward_quote = reward_only
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    core.apply_at_with_stage_interruption(&candidate, seconds, 37);
    confirm(&mut core, &mut store, &plan, &candidate);
    assert_eq!(candidate.encode().unwrap(), retained);
    let source_nf = request.statement.nullifiers[0].bytes();
    let result = core
        .ledger
        .staking()
        .unwrap()
        .result(source_nf)
        .unwrap()
        .clone();
    let after = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    assert!(
        matches!(result.dimension, ExitDimension::Reserve { result: id } if id == source.identity)
    );
    assert_eq!(result.effective_height, core.ledger.height());
    assert_eq!(
        (result.effective_seconds, result.effective_nanos),
        (seconds, 37)
    );
    assert_eq!(result.quote_backing, Units::ZERO);
    assert_eq!(result.quote_supply, Units::ZERO);
    assert_eq!(result.requested_units, quote);
    assert_eq!(result.metadata.units, quote);
    assert_eq!(
        result.metadata.maturity_seconds,
        u128::from(seconds + 604_801)
    );
    assert_eq!(result.liability_deadline, seconds + 518_400);
    for (actual, expected) in [
        (after.backing, reward_quote.backing),
        (
            after.operator_units.units().unwrap(),
            reward_quote.operator_units.units().unwrap(),
        ),
        (
            after.delegator_units.units().unwrap(),
            reward_quote.delegator_units.units().unwrap(),
        ),
        (after.held_reserve, reward_quote.held_reserve),
        (after.commission_reserve, reward_quote.commission_reserve),
    ] {
        assert_eq!(actual, expected);
    }
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .authority_at(core.ledger.height())
            .unwrap()
            == reward_only
                .staking()
                .unwrap()
                .authority_at(core.ledger.height())
                .unwrap()
    );
    assert!(core.ledger.staking().unwrap().claim_spent(source_nf));
    assert!(
        core.ledger
            .validate_retained_payment(&cec_crypto::NativeCrypto::new(), &retained)
            .is_err()
    );
    let pending = claim(&mut store, &plan, 0);
    drop(import(
        &root,
        "reserve-request-effective",
        &mut store,
        &mut core,
    ));
    for (label, id, prefix) in [
        (
            "missing-captured-source",
            source.identity,
            b"p/dpos-reserve-result/".as_slice(),
        ),
        (
            "missing-original-materialized",
            realize_plan.public().unwrap().outputs[0].0.bytes(),
            b"p/dpos-claim/".as_slice(),
        ),
        (
            "missing-reserve-pending",
            plan.public().unwrap().outputs[0].0.bytes(),
            b"p/dpos-claim/".as_slice(),
        ),
    ] {
        refuse_private(
            &root,
            label,
            &mut core,
            &mut store,
            &[key(prefix, &id)],
            &[],
        );
    }
    // The owner can remain offline after submitting. Immutable E is already
    // present, and independently retained public state owns its clock.
    for offset in 1..=3 {
        core.apply_at(None, seconds + offset, 0, vec![]);
    }
    assert!(core.ledger.staking().unwrap().result(source_nf).unwrap() == &result);
    let mut recovered = import(&root, "reserve-effective-unrealized", &mut store, &mut core);
    let restored = claim(&mut recovered, &plan, 0);
    assert!(restored.encode().unwrap() == pending.encode().unwrap());
    let public = recovered
        .engine
        .joint_head()
        .unwrap()
        .objects_directory()
        .parent()
        .unwrap()
        .join("component-public-pages");
    let page = first_file(&public).unwrap();
    let bytes = fs::read(&page).unwrap();
    fs::remove_file(&page).unwrap();
    assert!(core.reopen_archived_public(&recovered.engine).is_err());
    fs::write(&page, &bytes).unwrap();
    let realization = continuation(&core, secret, restored, Action::RealizeExit, None);
    assert!(realization.statement.outputs[0].1 == result.metadata);
    for mutation in 0..3 {
        let mut changed = realization.statement.clone();
        match mutation {
            0 => changed.outputs[0].1.units = Units::new(quote.get() + 1).unwrap().into(),
            1 => changed.outputs[0].1.maturity_seconds += 1,
            _ => changed.outputs[0].1.exposures[0].debt = Units::new(1).unwrap(),
        }
        assert!(core.ledger.staking().unwrap().check(&changed).is_err());
    }
    let before = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    let next = now(&core) + 1;
    let (exit_plan, _) = commit_at(&mut core, &mut store, &realization, next);
    let exit = claim(&mut store, &exit_plan, 0);
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .diagnostics_for(core.own_pool)
            .unwrap()
            .held_reserve,
        before.held_reserve
    );
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .realized_metadata(&pending.metadata)
            .is_err()
    );
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .closure_metadata(&exit.metadata)
            .is_err()
    ); // old capture maturity already passed
    let maturity = u64::try_from(exit.metadata.maturity_seconds).unwrap();
    core.apply_at(None, maturity - 1, 999_999_999, vec![]);
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .closure_metadata(&exit.metadata)
            .is_err()
    );
    let before_maturity_clock = core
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
        before_maturity_clock - 1
    );
    let settlement = continuation(&core, secret, exit.clone(), Action::Settle, None);
    let settle_plan = PlanData::from_witness(&settlement, core.ledger.root()).unwrap();
    store.dpos_reserve(&settle_plan).unwrap();
    let settled = core.prove(&settlement);
    store.dpos_retain_candidate(&settle_plan, &settled).unwrap();
    evidence_refuses(&mut core, &settled, &result, maturity + 1);
    core.apply_at(Some(&settled), maturity + 1, 0, vec![]);
    confirm(&mut core, &mut store, &settle_plan, &settled);
    let resolved = claim(&mut store, &settle_plan, 0);
    let redemption = continuation(&core, secret, resolved.clone(), Action::Redeem, None);
    assert_eq!(redemption.statement.payout_atoms, expected_atoms);
    assert_eq!(redemption.statement.outputs[0].1.units, expected_carry);
    let redeem_plan = PlanData::from_witness(&redemption, core.ledger.root()).unwrap();
    store.dpos_reserve(&redeem_plan).unwrap();
    let redeemed = core.prove(&redemption);
    store
        .dpos_retain_candidate(&redeem_plan, &redeemed)
        .unwrap();
    evidence_refuses(&mut core, &redeemed, &result, maturity + 2);
    let before_tree = core.ledger.tree_size();
    core.apply_at(Some(&redeemed), maturity + 2, 0, vec![]);
    let tx = redeemed.identity().unwrap();
    let at = core.ledger.applied()[&tx];
    let verified = cec_nam::proof::Verifier::new(
        core.ledger.descriptor().nam_context().clone(),
        core.ledger.descriptor().nam_artifacts(),
    )
    .unwrap()
    .verify(&redeemed.encode().unwrap())
    .unwrap();
    let (payout, association): (NamNoteData, _) = crate::dpos_owner::confirmed_payout_note(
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
    assert_eq!(payout.position, before_tree);
    assert_eq!(payout.opening().unwrap().amount, expected_atoms);
    assert_eq!(quote.get(), expected_atoms * dpos::Q + expected_carry.get());
    assert!(
        store
            .dpos_confirm_rows(&redeem_plan, tx, at, None, None)
            .is_err()
    );
    store
        .dpos_confirm_rows(&redeem_plan, tx, at, Some((&payout, &association)), None)
        .unwrap();
    public_positions(&mut store, &mut core);
    assert_eq!(store.nam_notes(None, 128).unwrap().len(), 1);
    let mut paid_archive = import(&root, "reserve-payout-and-carry", &mut store, &mut core);
    for (label, prefix, id) in [
        (
            "reserve-missing-payout",
            b"p/nam-note/".as_slice(),
            payout.nullifier,
        ),
        (
            "reserve-missing-association",
            b"p/nam-note-association/".as_slice(),
            payout.nullifier,
        ),
        (
            "reserve-missing-carry",
            b"p/dpos-claim/".as_slice(),
            redemption.statement.outputs[0].0.bytes(),
        ),
    ] {
        refuse_private(
            &root,
            label,
            &mut core,
            &mut store,
            &[key(prefix, &id)],
            &[],
        );
    }
    let spent = spend::run_reserve(&root, &mut core, &mut store, secret, &payout);
    assert_eq!(spent.recipient_atoms, 1);
    assert_eq!(spent.fee_atoms, 0);
    assert_eq!(spent.payout_nullifier, payout.nullifier);
    assert_eq!(core.spend(&payout.nullifier).unwrap(), Some(spent.tx));
    let change_atoms = spent
        .change
        .as_ref()
        .map(|c| c.opening().unwrap().amount)
        .unwrap_or(0);
    assert_eq!(change_atoms, expected_atoms - 1);
    assert_eq!(spent.change.is_some(), expected_atoms > 1);
    assert_eq!(core.ledger.staking().unwrap().funded_fee_atoms(), 0);
    // Keeping every later public position cannot excuse a complete omitted
    // private spend/change closure in an otherwise coherent old encrypted set.
    let mut metadata = paid_archive.metadata.clone();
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
        paid_archive
            .engine
            .component_changed_snapshot(
                &root.join("reserve-omitted-later-spend"),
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
    drop(import(&root, "reserve-spent-payout", &mut store, &mut core));

    // The independently captured genuine subatom source uses exactly the same
    // maintained lane and reaches Mature without appending an ordinary note.
    let request_small = continuation(&core, secret, small.clone(), Action::RequestReserve, None);
    let t = now(&core) + 1;
    let (small_request_plan, _) = commit_at(&mut core, &mut store, &request_small, t);
    let small_nf = request_small.statement.nullifiers[0].bytes();
    let small_result = core
        .ledger
        .staking()
        .unwrap()
        .result(small_nf)
        .unwrap()
        .clone();
    assert!(
        matches!(small_result.dimension, ExitDimension::Reserve { result: id } if id == small_source.identity)
    );
    assert_eq!(small_result.effective_seconds, t);
    let pending_small = claim(&mut store, &small_request_plan, 0);
    let realize_small = continuation(&core, secret, pending_small, Action::RealizeExit, None);
    let (small_exit_plan, _) = commit_at(&mut core, &mut store, &realize_small, t + 1);
    let exit_small = claim(&mut store, &small_exit_plan, 0);
    let small_maturity = u64::try_from(exit_small.metadata.maturity_seconds).unwrap();
    core.apply_at(None, small_maturity, 0, vec![]);
    let settle_small = continuation(&core, secret, exit_small, Action::Settle, None);
    let (small_settle_plan, _) =
        commit_at(&mut core, &mut store, &settle_small, small_maturity + 1);
    let resolved_small = claim(&mut store, &small_settle_plan, 0);
    let redeem_small = continuation(&core, secret, resolved_small, Action::Redeem, None);
    assert_eq!(redeem_small.statement.payout_atoms, 0);
    assert!(redeem_small.statement.payout_commitment.is_none());
    assert!(redeem_small.payout_opening().is_none());
    assert_eq!(redeem_small.statement.outputs[0].1.units, small_quote);
    let tree = core.ledger.tree_size();
    let held_before = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap()
        .held_reserve;
    let (small_redeem_plan, small_redeemed) =
        commit_at(&mut core, &mut store, &redeem_small, small_maturity + 2);
    assert_eq!(
        cec_nam::fees::candidate_resources(&small_redeemed)
            .unwrap()
            .output_appends,
        0
    );
    assert_eq!(core.ledger.tree_size(), tree);
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .diagnostics_for(core.own_pool)
            .unwrap()
            .held_reserve,
        held_before
    );
    let small_carry = claim(&mut store, &small_redeem_plan, 0);
    assert!(small_carry.metadata.class == dpos::Class::Mature);
    assert_eq!(small_carry.metadata.units, small_quote);
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .diagnostics_for(core.own_pool)
            .unwrap()
            .held_reserve,
        expected_carry.checked_add(small_quote).unwrap()
    );
    assert!(core.ledger.staking().unwrap().result(source_nf).unwrap() == &result);
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .reserve_result_by_identity(source.identity)
            .unwrap()
            .amount
            == quote
    );
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .reserve_result_by_identity(small_source.identity)
            .unwrap()
            .amount
            == small_quote
    );
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .diagnostics_for(core.own_pool)
            .unwrap()
            .delegator_units,
        initial.delegator_units
    );
    drop(import(
        &root,
        "reserve-final-two-carries-spent-payout",
        &mut store,
        &mut core,
    ));
    // Both separately completed carries retain one prepaid Merge block. The
    // existing genuine same-owner proof discharges exactly that final promise.
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .completion_block_reserve()
            .unwrap(),
        1
    );
    let primary_carry = claim(&mut store, &redeem_plan, 0);
    let merge = crate::dpos_owner::continuation_witness(
        core.ledger.staking().unwrap(),
        secret,
        vec![primary_carry, small_carry.clone()],
        Action::Merge,
        None,
        core.ledger.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    let merged_atoms = merge.statement.payout_atoms;
    let merged_carry = merge.statement.outputs[0].1.units;
    assert_eq!(
        merged_atoms * dpos::Q + merged_carry.units().unwrap().get(),
        expected_carry.get() + small_quote.get()
    );
    let merge_plan = PlanData::from_witness(&merge, core.ledger.root()).unwrap();
    store.dpos_reserve(&merge_plan).unwrap();
    let merged = core.prove(&merge);
    store.dpos_retain_candidate(&merge_plan, &merged).unwrap();
    let merge_time = now(&core) + 1;
    core.apply_at(Some(&merged), merge_time, 0, vec![]);
    let merge_tx = merged.identity().unwrap();
    let merge_at = core.ledger.applied()[&merge_tx];
    let verified_merge = cec_nam::proof::Verifier::new(
        core.ledger.descriptor().nam_context().clone(),
        core.ledger.descriptor().nam_artifacts(),
    )
    .unwrap()
    .verify(&merged.encode().unwrap())
    .unwrap();
    let merge_payout = crate::dpos_owner::confirmed_payout_note(
        &mut core,
        secret,
        genesis.context().network,
        genesis.genesis_hash(),
        &merge,
        &verified_merge,
        merge_at,
    )
    .unwrap();
    store
        .dpos_confirm_rows(
            &merge_plan,
            merge_tx,
            merge_at,
            merge_payout
                .as_ref()
                .map(|(note, association)| (note, association)),
            None,
        )
        .unwrap();
    public_positions(&mut store, &mut core);
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .completion_block_reserve()
            .unwrap(),
        0
    );
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .diagnostics_for(core.own_pool)
            .unwrap()
            .held_reserve,
        merged_carry
    );
    drop(import(
        &root,
        "reserve-prepaid-merge-closed",
        &mut store,
        &mut core,
    ));
    let later_seconds = now(&core) + 1;
    let evidence = observed(&core, &result, later_seconds);
    core.apply_at(None, later_seconds, 0, vec![evidence]);
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .redeemed_metadata(&resolved.metadata)
            .is_err()
    );
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .historical_redeemed_metadata(&resolved.metadata, at.0)
            .unwrap()
            .1,
        expected_atoms
    );
    drop(import(
        &root,
        "reserve-history-after-later-evidence",
        &mut store,
        &mut core,
    ));
    let staking = core.ledger.staking().unwrap();
    let pool_stock: u128 = staking
        .pool_ids()
        .into_iter()
        .map(|p| {
            let d = staking.diagnostics_for(p).unwrap();
            u128::from(d.backing.get())
                + u128::from(d.commission_reserve.get())
                + u128::from(d.held_reserve.get())
        })
        .sum();
    let totals = genesis.descriptor().nam_genesis().partition().totals();
    let stock =
        (totals.liquid + totals.locked + 1 + u128::from(change_atoms) + u128::from(merged_atoms))
            * u128::from(dpos::Q)
            + pool_stock;
    assert_eq!(stock, core.ledger.issued() * u128::from(dpos::Q));
    core.conservation();
    core.replay_and_reopen();
    eprintln!(
        "S06_P7_COMPONENT_RESULT {}",
        serde_json::json!({
            "capture_height":source.applied_height,"capture_quanta":quote.get(),"reserve_result":hex::encode(source.identity),
            "request_height":result.effective_height,"request_seconds":result.effective_seconds,"request_nanos":result.effective_nanos,
            "maturity_seconds":maturity,"payout_atoms":expected_atoms,"carry_quanta":expected_carry.get(),
            "subatom_capture_height":small_source.applied_height,"subatom_quanta":small_quote.get(),
            "primary_source_predecessor":source.predecessor,"subatom_source_predecessor":small_source.predecessor,
            "cumulative_captured_and_materialized_quanta":quote.get()+small_quote.get(),
            "subatom_mature_carry_quanta":small_carry.metadata.units.units().unwrap().get(),"subatom_ordinary_outputs":0,
            "recipient_atoms":1,"owner_change_atoms":change_atoms,"fee_atoms":0,
            "merged_payout_atoms":merged_atoms,"merged_carry_quanta":merged_carry.units().unwrap().get(),
            "final_completion_block_reserve":core.ledger.staking().unwrap().completion_block_reserve().unwrap(),
            "claim_proofs":core.proof_count,"spend_proofs":spent.genuine_proofs,
            "stage_child_exit":73,"writer_reopens":4,"replay":true,"independent_guarded_archives":true,
            "current_stock_quanta":stock.to_string(),"capture_plan":hex::encode(capture_plan.id),"subatom_capture_plan":hex::encode(small_capture.id),
            "block_time_evidence_delivery":"COMPONENT DATA","native_or_pndr_qualification":"NOT_RUN","accounting":core.public_accounting()
        })
    );
    drop(stale);
    drop(paid_archive);
    drop(recovered);
    drop(store);
    drop(core);
    fs::remove_dir_all(root).unwrap();
}
