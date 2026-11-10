//! S06-P9 joined CORE/archive journey. Consensus time, headers and the absence
//! of observed evidence are COMPONENT DATA; owner proofs and four writers are real.
use super::*;
use crate::dpos_move::{prepare_dpos_move_realization, prepare_dpos_move_request};
use cec_ledger::staking::{Diagnostics, MoveResult};
use std::os::unix::fs::DirBuilderExt;

fn scratch() -> std::path::PathBuf {
    let mut nonce = [0; 16];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/tmp");
    fs::create_dir_all(&parent).unwrap();
    let parent = parent.canonicalize().unwrap();
    let root = parent.join(format!("s06-p9-{}", hex::encode(nonce)));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    root
}

fn request(
    core: &Core,
    secret: FieldBytes,
    input: dpos::Claim,
    units: impl Into<dpos::Shares>,
    pool: Id,
) -> Witness {
    prepare_dpos_move_request(
        core.ledger.staking().unwrap(),
        secret,
        input,
        units,
        pool,
        core.ledger.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap()
}

fn realization(core: &Core, secret: FieldBytes, input: dpos::Claim) -> Witness {
    prepare_dpos_move_realization(
        core.ledger.staking().unwrap(),
        secret,
        input,
        core.ledger.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap()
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
) -> PlanData {
    let plan = PlanData::from_witness(witness, core.ledger.root()).unwrap();
    store.dpos_reserve(&plan).unwrap();
    let candidate = core.prove(witness);
    store.dpos_retain_candidate(&plan, &candidate).unwrap();
    core.apply_at(Some(&candidate), seconds, 37, vec![]);
    confirm(core, store, &plan, &candidate);
    plan
}

fn diagnostics(core: &Core, pool: Id) -> Diagnostics {
    core.ledger
        .staking()
        .unwrap()
        .diagnostics_for(pool)
        .unwrap()
}

fn supply(d: Diagnostics) -> u64 {
    d.operator_units.units().unwrap().get() + d.delegator_units.units().unwrap().get()
}

fn pool_assets(d: Diagnostics) -> u128 {
    u128::from(d.backing.get())
        + u128::from(d.commission_reserve.get())
        + u128::from(d.held_reserve.get())
        + d.paid_native
}

fn current_stock(core: &Core) -> u128 {
    let state = core.ledger.staking().unwrap();
    state
        .pool_ids()
        .into_iter()
        .map(|pool| {
            let d = state.diagnostics_for(pool).unwrap();
            u128::from(d.backing.get())
                + u128::from(d.commission_reserve.get())
                + u128::from(d.held_reserve.get())
        })
        .sum()
}

/// Damage only an independently imported encrypted store and audit exclusively
/// against its own retained public closure, even while the live source exists.
fn audit_changed_import(
    root: &Path,
    label: &str,
    source: &mut WalletStore,
    core: &Core,
    removed: &[Vec<u8>],
    changed: &[(Vec<u8>, Vec<u8>)],
    expect_error: bool,
) {
    let mut bad = from_engine(
        source
            .engine
            .component_changed_snapshot(
                &root.join(label),
                context(&core.initial),
                removed,
                changed,
                None,
            )
            .unwrap(),
    );
    // The changed-snapshot seam copies private rows only. Give this test
    // snapshot its own selected public closure and independently import it;
    // otherwise NotSynchronized would conceal every intended history check.
    let archive = root.join(format!("{label}.archive"));
    let selection = bad
        .engine
        .component_export_with_public_closure(
            &archive,
            &core.pages.descriptor(),
            &core.archive_public_closure(),
        )
        .unwrap();
    drop(bad);
    let mut bad = from_engine(
        IndexedStore::component_import(
            &root.join(format!("{label}-import")),
            &archive,
            &selection,
            context(&core.initial),
        )
        .unwrap(),
    );
    let (pages, hashes) = core.reopen_archived_public(&bad.engine).unwrap();
    let mut view = ReopenedView { pages, hashes };
    assert!(
        audit_commission_inventory(
            &mut bad,
            &mut view,
            &core.initial,
            InventoryCompletion::Complete,
        )
        .is_err()
            == expect_error,
        "{label}"
    );
    assert!(bad.check_native_writable().is_err());
}

/// Genuine Settle/Redeem, including the no-note sub-atom case. It deliberately
/// stops at the payout/carry, reusing unchanged P3-P8 ordinary-spend coverage.
fn finish_exit(
    root: &Path,
    label: &str,
    core: &mut Core,
    store: &mut WalletStore,
    secret: FieldBytes,
    input: dpos::Claim,
) -> (u64, dpos::Claim) {
    let pool = input.metadata.pool;
    let amount = input.metadata.units;
    let before_held = diagnostics(core, pool).held_reserve;
    let settle = continuation(core, secret, input, Action::Settle, None);
    let now = core.ledger.staking().unwrap().seconds();
    let plan = commit_at(core, store, &settle, now + 1);
    let resolved = claim(store, &plan, 0);
    assert!(resolved.metadata.class == dpos::Class::Resolved);
    assert_eq!(resolved.metadata.units, amount);
    assert_eq!(diagnostics(core, pool).held_reserve, before_held);
    let witness = continuation(core, secret, resolved, Action::Redeem, None);
    let (atoms, carry) = amount.units().unwrap().atoms_and_carry();
    assert_eq!(witness.statement.payout_atoms, atoms);
    let plan = PlanData::from_witness(&witness, core.ledger.root()).unwrap();
    store.dpos_reserve(&plan).unwrap();
    let candidate = core.prove(&witness);
    store.dpos_retain_candidate(&plan, &candidate).unwrap();
    let before_tree = core.ledger.tree_size();
    let before_paid = diagnostics(core, pool).paid_native;
    core.apply_at(Some(&candidate), now + 2, 37, vec![]);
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
    let payout = crate::dpos_owner::confirmed_payout_note(
        core,
        secret,
        genesis.context().network,
        genesis.genesis_hash(),
        &witness,
        &verified,
        at,
    )
    .unwrap();
    if atoms == 0 {
        assert!(payout.is_none());
        assert!(witness.payout_opening().is_none());
        assert!(witness.statement.payout_commitment.is_none());
    } else {
        let (note, _) = payout.as_ref().unwrap();
        assert_eq!(note.position, before_tree);
        assert_eq!(note.opening().unwrap().amount, atoms);
        assert!(store.dpos_confirm_rows(&plan, tx, at, None, None).is_err());
    }
    store
        .dpos_confirm_rows(
            &plan,
            tx,
            at,
            payout
                .as_ref()
                .map(|(note, association)| (note, association)),
            None,
        )
        .unwrap();
    public_positions(store, core);
    let mature = claim(store, &plan, 0);
    assert!(mature.metadata.class == dpos::Class::Mature);
    assert_eq!(mature.metadata.units, carry);
    assert_eq!(core.ledger.tree_size(), before_tree + u64::from(atoms > 0));
    assert_eq!(
        diagnostics(core, pool).held_reserve.get(),
        before_held.get() - atoms * dpos::Q
    );
    assert_eq!(
        diagnostics(core, pool).paid_native - before_paid,
        u128::from(atoms) * u128::from(dpos::Q)
    );
    drop(import(root, label, store, core));
    (atoms, mature)
}

#[test]
#[ignore = "S06-P9 genuine joined direct move, four writers, cross-pool Stage retry, independent archives and downstream payout/carry"]
fn genuine_direct_redelegation_offline_realization_archives_and_exit() {
    let root = scratch();
    eprintln!("S06_P9_COMPONENT_SCRATCH {}", root.display());
    let mut seed = [0; 32];
    let mut operator_seed = [0; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    rand_core::OsRng.fill_bytes(&mut operator_seed);
    let secret = crate::nam_spending_secret(&seed).unwrap();
    let operator = crate::nam_spending_secret(&operator_seed).unwrap();
    let mut core = Core::new_move(&root, secret, operator);
    assert_eq!(core.writers.len(), 4);
    assert!(!core.initial.descriptor().network_admission_allowed());
    let owner = FieldBytes::from_field(cec_nam::note::owner(secret.field()).unwrap());
    for pool in [core.own_pool, core.foreign_pool] {
        assert!(
            core.ledger
                .staking()
                .unwrap()
                .financial_owner(pool)
                .unwrap()
                != owner
        );
    }
    let entitlement = core
        .initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.pool == core.own_pool && e.owner == owner && e.role == Role::Delegation)
        .unwrap()
        .identity;
    let mut store = fresh(&root.join("wallet"), &core.initial, seed);
    assert!(store.nam_notes(None, 128).unwrap().is_empty());
    while core.ledger.height() < 237 {
        core.apply(None);
    }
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
    let adopted = commit_at(&mut core, &mut store, &adoption, 238);
    let original = claim(&mut store, &adopted, 0);
    let destination = core.foreign_pool;
    let other_destination = core
        .ledger
        .staking()
        .unwrap()
        .pool_ids()
        .into_iter()
        .find(|id| *id != core.own_pool && *id != destination)
        .unwrap();
    let units = Units::new(original.metadata.units.units().unwrap().get() / 2 + 19).unwrap();
    let move_request = request(&core, secret, original.clone(), units, destination);
    assert_eq!(move_request.statement.outputs.len(), 2);
    assert_eq!(move_request.statement.move_destination, Some(destination));
    assert!(crate::dpos_owner::check_live_claim_actions(&move_request.statement).is_err());
    assert!(move_request.statement.outputs.last().unwrap().1.class == dpos::Class::MoveReserved);
    let full = request(
        &core,
        secret,
        original.clone(),
        original.metadata.units,
        destination,
    );
    assert_eq!(full.statement.outputs.len(), 1);
    assert_eq!(full.statement.outputs[0].1.units, original.metadata.units);
    let alternate = request(&core, secret, original.clone(), units, other_destination);
    let ordinary = continuation(
        &core,
        secret,
        original.clone(),
        Action::RequestExit,
        Some(original.metadata.units.units().unwrap().get()),
    );
    for invalid in [
        Units::ZERO,
        Units::new(original.metadata.units.units().unwrap().get() + 1).unwrap(),
    ] {
        assert!(
            prepare_dpos_move_request(
                core.ledger.staking().unwrap(),
                secret,
                original.clone(),
                invalid,
                destination,
                core.ledger.descriptor().nam_context().identity(),
                core.ledger.root()
            )
            .is_err()
        );
    }
    for invalid in [core.own_pool, [99; 32]] {
        assert!(
            prepare_dpos_move_request(
                core.ledger.staking().unwrap(),
                secret,
                original.clone(),
                units,
                invalid,
                core.ledger.descriptor().nam_context().identity(),
                core.ledger.root()
            )
            .is_err()
        );
    }
    assert!(
        prepare_dpos_move_request(
            core.ledger.staking().unwrap(),
            operator,
            original.clone(),
            units,
            destination,
            core.ledger.descriptor().nam_context().identity(),
            core.ledger.root()
        )
        .is_err()
    );
    for field in 0..4 {
        let mut s = move_request.statement.clone();
        match field {
            0 => s.move_destination = Some(core.own_pool),
            1 => s.nam_context = [99; 32],
            2 => s.outputs.last_mut().unwrap().1.exposures[0].basis = Units::ZERO.into(),
            _ => s.inputs[0].role = Role::SelfBond,
        }
        assert!(core.ledger.staking().unwrap().check(&s).is_err());
    }
    let request_plan = PlanData::from_witness(&move_request, core.ledger.root()).unwrap();
    store.dpos_reserve(&request_plan).unwrap();
    let candidate = core.prove(&move_request);
    // Exact destination is a proof input, independently of mutable economic
    // eligibility and the financial writer's one-input exclusion below.
    let mut rebound = dpos::Evidence {
        statement: move_request.statement.clone(),
        proof: cec_nam::proof::decode_claim_proofs(&candidate.proof)
            .unwrap()
            .0,
    };
    rebound.statement.move_destination = Some(other_destination);
    assert!(
        core.proofs
            .verify_bound(&rebound, candidate.body.intent().unwrap())
            .is_err()
    );
    let mut competitors = Vec::new();
    for witness in [&full, &alternate, &ordinary] {
        assert!(witness.statement.nullifiers == move_request.statement.nullifiers);
        let plan = PlanData::from_witness(witness, core.ledger.root()).unwrap();
        assert!(store.dpos_reserve(&plan).is_err());
        let competitor = core.prove(witness);
        assert!(!core.rejects_candidate(&competitor));
        competitors.push(competitor);
    }
    store
        .dpos_retain_candidate(&request_plan, &candidate)
        .unwrap();
    for writer in &core.writers {
        assert!(matches!(
            writer.reserve(&candidate.encode().unwrap()).unwrap(),
            cec_store::VoteOutcome::Vote(_)
        ));
        for competitor in &competitors {
            assert!(writer.reserve(&competitor.encode().unwrap()).is_err());
        }
    }
    let nf = move_request.statement.nullifiers[0].bytes();
    assert!(store.dpos_claim_locked(&nf).unwrap());
    drop(import_mode(
        &root,
        "unknown-request",
        &mut store,
        &mut core,
        InventoryCompletion::Retain,
    ));
    let genesis = core.initial.clone();
    assert!(matches!(
        audit_commission_inventory(
            &mut store,
            &mut core,
            &genesis,
            InventoryCompletion::Complete,
        ),
        Err(WalletError::RecoveryGuarded)
    ));
    let initial_tree = core.ledger.tree_size();
    core.apply(Some(&candidate));
    confirm(&mut core, &mut store, &request_plan, &candidate);
    assert_eq!(core.ledger.height(), 239);
    let remainder = claim(&mut store, &request_plan, 0);
    let reserved = claim(&mut store, &request_plan, 1);
    assert!(remainder.metadata.class == dpos::Class::Active);
    assert_eq!(
        remainder.metadata.units.units().unwrap().get()
            + reserved.metadata.units.units().unwrap().get(),
        original.metadata.units.units().unwrap().get()
    );
    assert_eq!(
        remainder.metadata.exposures[0].basis.get() + reserved.metadata.exposures[0].basis.get(),
        original.metadata.exposures[0].basis.get()
    );
    assert!(
        prepare_dpos_move_realization(
            core.ledger.staking().unwrap(),
            secret,
            reserved.clone(),
            core.ledger.descriptor().nam_context().identity(),
            core.ledger.root()
        )
        .is_err()
    );
    let mut pending_archive = import(&root, "pending", &mut store, &mut core);
    let old = core.ledger.staking().unwrap().authority_at(240).unwrap();
    core.apply(None);
    let source_at_h = diagnostics(&core, core.own_pool);
    let destination_at_h = diagnostics(&core, destination);
    let emitted = core.ledger.staking().unwrap().authority_at(242).unwrap();
    assert!(emitted != old);
    core.apply(None);
    assert_eq!(core.ledger.height(), 241);
    assert_eq!(
        core.ledger.staking().unwrap().authority_at(241).unwrap(),
        old
    );
    let source_before = diagnostics(&core, core.own_pool);
    let destination_before = diagnostics(&core, destination);
    assert_ne!(
        u128::from(source_before.backing.get()) * u128::from(supply(destination_before)),
        u128::from(destination_before.backing.get()) * u128::from(supply(source_before))
    );
    let issued = core.ledger.issued();
    let stock = current_stock(&core);
    // The owner is offline: E conversion, source-held R and destination shares
    // belong to the exact serialized Stage retried by the original identity.
    core.apply_empty_at_with_stage_interruption(242, 37);
    let result: MoveResult = core
        .ledger
        .staking()
        .unwrap()
        .move_result(nf)
        .unwrap()
        .clone();
    let quote = result.quote.as_ref().unwrap().clone();
    let activation = core
        .ledger
        .staking()
        .unwrap()
        .move_activation(nf)
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            activation.effective_height,
            activation.effective_seconds,
            activation.effective_nanos
        ),
        (242, 242, 37)
    );
    assert_eq!(activation.maturity_seconds, 242 + 604800 + 1);
    assert_eq!(quote.source_backing, source_before.backing);
    assert_eq!(quote.source_supply.get(), supply(source_before));
    assert_eq!(quote.destination_backing, destination_before.backing);
    assert_eq!(quote.destination_supply.get(), supply(destination_before));
    assert!(source_at_h.backing < source_before.backing);
    assert!(destination_at_h.backing < destination_before.backing);
    assert!(result.source.exposures == reserved.metadata.exposures);
    assert_eq!(
        quote.assets.get(),
        (u128::from(quote.source_backing.get()) * u128::from(units.get())
            / u128::from(quote.source_supply.get())) as u64
    );
    assert_eq!(
        quote.destination_units.get(),
        (u128::from(quote.assets.get()) * u128::from(quote.destination_supply.get())
            / u128::from(quote.destination_backing.get())) as u64
    );
    assert_eq!(quote.assets.get(), quote.cost.get() + quote.residual.get());
    assert!(quote.destination_units > Units::ZERO && quote.residual > Units::ZERO);
    assert_ne!(units, quote.destination_units);
    assert_ne!(units, quote.assets);
    let source_after = diagnostics(&core, core.own_pool);
    let destination_after = diagnostics(&core, destination);
    let funding = core.ledger.staking().unwrap().funding_record(242).unwrap();
    let source_reward = &funding.allocations[&core.own_pool];
    let destination_reward = &funding.allocations[&destination];
    assert_eq!(
        source_reward.quote_backing.get() + quote.assets.get(),
        source_before.backing.get()
    );
    assert_eq!(
        source_reward.quote_supply.get() + units.get(),
        supply(source_before)
    );
    assert_eq!(
        destination_reward.quote_backing.get(),
        destination_before.backing.get() + quote.cost.get()
    );
    assert_eq!(
        destination_reward.quote_supply.get(),
        supply(destination_before) + quote.destination_units.get()
    );
    assert_eq!(source_after.delegator_units, remainder.metadata.units);
    assert_eq!(
        destination_after.delegator_units.units().unwrap().get(),
        destination_before.delegator_units.units().unwrap().get() + quote.destination_units.get()
    );
    assert_eq!(
        source_after.held_reserve.get(),
        source_before.held_reserve.get() + quote.residual.get()
    );
    assert_eq!(
        destination_after.held_reserve,
        destination_before.held_reserve
    );
    assert_eq!(
        source_after.operator_units.units().unwrap().get(),
        source_before.operator_units.units().unwrap().get() + source_reward.minted.get()
    );
    assert_eq!(
        destination_after.operator_units.units().unwrap().get(),
        destination_before.operator_units.units().unwrap().get() + destination_reward.minted.get()
    );
    assert_eq!(
        source_after.transfer_out - source_before.transfer_out,
        u128::from(quote.cost.get())
    );
    assert_eq!(
        destination_after.transfer_in - destination_before.transfer_in,
        u128::from(quote.cost.get())
    );
    assert_eq!(
        pool_assets(source_after) + u128::from(quote.cost.get()),
        pool_assets(source_before)
            + u128::from(source_reward.allocation_atoms) * u128::from(dpos::Q),
    );
    assert_eq!(
        pool_assets(destination_after),
        pool_assets(destination_before)
            + u128::from(quote.cost.get())
            + u128::from(destination_reward.allocation_atoms) * u128::from(dpos::Q),
    );
    assert_eq!(
        core.ledger.issued() - issued,
        u128::from(funding.reward_atoms)
    );
    assert_eq!(
        current_stock(&core) - stock,
        u128::from(funding.reward_atoms + funding.fee_atoms) * u128::from(dpos::Q)
    );
    assert_eq!(core.ledger.tree_size(), initial_tree);
    assert_eq!(core.ledger.root(), core.initial.root());
    assert!(store.nam_notes(None, 128).unwrap().is_empty());
    assert_eq!(
        core.ledger.staking().unwrap().authority_at(242).unwrap(),
        emitted
    );
    core.replay_and_reopen();
    assert!(core.ledger.staking().unwrap().move_result(nf).unwrap() == &result);
    core.apply(None);
    core.complete_handover(241, 243);
    core.apply(None);
    let mut recovered = import(&root, "effective-unrealized", &mut store, &mut core);
    let recovered_secret = crate::nam_spending_secret(&*recovered.seed_copy().unwrap()).unwrap();
    assert!(recovered_secret == secret);
    let restored_reserved = claim(&mut recovered, &request_plan, 1);
    assert!(restored_reserved.encode().unwrap() == reserved.encode().unwrap());
    let move_realization = realization(&core, recovered_secret, restored_reserved);
    assert_eq!(move_realization.statement.outputs.len(), 2);
    assert!(
        move_realization.statement.outputs[0].1 == result.destination_metadata().unwrap().unwrap()
    );
    assert!(
        move_realization.statement.outputs[1].1
            == result
                .residual_metadata(activation.maturity_seconds)
                .unwrap()
                .unwrap()
    );
    for field in 0..7 {
        let mut s = move_realization.statement.clone();
        match field {
            0 => s.outputs[0].1.pool = core.own_pool,
            1 => {
                s.outputs[0].1.units = Units::new(quote.destination_units.get() + 1)
                    .unwrap()
                    .into()
            }
            2 => s.outputs[0].1.effective_height = 1,
            3 => s.outputs[1].1.maturity_seconds += 1,
            4 => s.outputs[0].1.move_lineage = [99; 32],
            5 => s.outputs[1].1.units = Units::new(quote.residual.get() + 1).unwrap().into(),
            _ => s.outputs[0].1.exposures[0].history = original.metadata.exposures[0].history,
        }
        assert!(core.ledger.staking().unwrap().check(&s).is_err());
    }
    let plan = PlanData::from_witness(&move_realization, core.ledger.root()).unwrap();
    store.dpos_reserve(&plan).unwrap();
    let realized_candidate = core.prove(&move_realization);
    store
        .dpos_retain_candidate(&plan, &realized_candidate)
        .unwrap();
    let before_realization = diagnostics(&core, destination);
    let held = diagnostics(&core, core.own_pool).held_reserve;
    core.apply(Some(&realized_candidate));
    assert_eq!(core.ledger.height(), 245);
    // The encrypted confirmation's selected head survives loss of its reply.
    let wallet_id = store
        .engine
        .component_export(
            &root.join("before-confirm.archive"),
            &core.pages.descriptor(),
        )
        .unwrap()
        .wallet;
    let tx = realized_candidate.identity().unwrap();
    let at = core.ledger.applied()[&tx];
    store.fail_once(indexed_store::Failpoint::HeadDurable);
    assert!(matches!(
        store.dpos_confirm_rows(&plan, tx, at, None, None),
        Err(WalletError::PersistenceUncertain)
    ));
    drop(store);
    let mut store = from_engine(
        IndexedStore::component_reopen(&root.join("wallet"), context(&core.initial), wallet_id)
            .unwrap(),
    );
    let generation = store.generation();
    store.dpos_confirm_rows(&plan, tx, at, None, None).unwrap();
    assert_eq!(store.generation(), generation);
    public_positions(&mut store, &mut core);
    let destination_claim = claim(&mut store, &plan, 0);
    let residual = claim(&mut store, &plan, 1);
    assert!(destination_claim.owner() == original.owner() && residual.owner() == original.owner());
    assert_eq!(destination_claim.metadata.effective_height, 242);
    assert_ne!(
        destination_claim.metadata.exposures[0].history,
        original.metadata.exposures[0].history
    );
    assert_eq!(
        destination_claim.metadata.move_lineage,
        residual.metadata.move_lineage
    );
    assert_eq!(
        destination_claim.metadata.move_lineage,
        result.identity().unwrap()
    );
    assert_eq!(
        destination_claim.metadata.exposures[0].basis,
        quote.destination_units
    );
    assert_eq!(residual.metadata.units, quote.residual);
    assert_eq!(diagnostics(&core, core.own_pool).held_reserve, held);
    assert_eq!(
        diagnostics(&core, destination).delegator_units,
        before_realization.delegator_units
    );
    assert!(
        active_value(destination_claim.metadata.units, before_realization)
            > u128::from(quote.cost.get())
    );
    assert!(
        core.ledger
            .validate_retained_payment(
                &cec_crypto::NativeCrypto::new(),
                &realized_candidate.encode().unwrap(),
            )
            .is_err()
    );
    assert!(
        prepare_dpos_move_realization(
            core.ledger.staking().unwrap(),
            secret,
            reserved,
            core.ledger.descriptor().nam_context().identity(),
            core.ledger.root()
        )
        .is_err()
    );
    let mut realized_archive = import(&root, "realized", &mut store, &mut core);
    audit_changed_import(
        &root,
        "unchanged-reexport-control",
        &mut realized_archive,
        &core,
        &[],
        &[],
        false,
    );
    for (label, cm) in [
        (
            "missing-source-ancestor",
            adopted.public().unwrap().outputs[0].0.bytes(),
        ),
        (
            "missing-remainder",
            request_plan.public().unwrap().outputs[0].0.bytes(),
        ),
        (
            "missing-pending-ancestor",
            request_plan.public().unwrap().outputs[1].0.bytes(),
        ),
        (
            "missing-destination",
            plan.public().unwrap().outputs[0].0.bytes(),
        ),
        (
            "missing-residual",
            plan.public().unwrap().outputs[1].0.bytes(),
        ),
    ] {
        audit_changed_import(
            &root,
            label,
            &mut realized_archive,
            &core,
            &[key(b"p/dpos-claim/", &cm)],
            &[],
            true,
        );
    }
    let cm = plan.public().unwrap().outputs[0].0.bytes();
    let mut altered_row = realized_archive.dpos_claim(&cm).unwrap();
    let mut altered_claim = altered_row.opening().unwrap();
    altered_claim.metadata.move_lineage = [99; 32];
    altered_row.claim = cec_api::encode(&altered_claim.encode().unwrap());
    audit_changed_import(
        &root,
        "altered-source-history",
        &mut realized_archive,
        &core,
        &[],
        &[(
            key(b"p/dpos-claim/", &cm),
            wrapped(serde_json::to_value(altered_row).unwrap()),
        )],
        true,
    );
    // Imported stores remain guarded. Construct the stale private/current
    // public combination only in the explicit disposable component seam.
    let mut stale = from_engine(
        pending_archive
            .engine
            .component_changed_snapshot(
                &root.join("stale-private-current-public"),
                context(&core.initial),
                &[],
                &[],
                None,
            )
            .unwrap(),
    );
    public_positions(&mut stale, &mut core);
    audit_changed_import(
        &root,
        "stale-closure-own-pages",
        &mut stale,
        &core,
        &[],
        &[],
        true,
    );

    // Read-only accountant DATA branch with an actually verified Split. Neither
    // its private signer nor an alternate successful financial history is copied.
    let split = continuation(
        &core,
        secret,
        destination_claim.clone(),
        Action::Split,
        Some(destination_claim.metadata.units.units().unwrap().get() / 2),
    );
    let split_evidence = core.proofs.prove(&split).unwrap();
    let split_checked = core.proofs.verify(&split_evidence).unwrap();
    core.proof_count += 1;
    let mut split_state = core.ledger.staking().unwrap().clone();
    split_state.apply_checked(&split_checked).unwrap();
    let split_descendant = split.output_claims()[0].clone();
    for (state, input) in [
        (core.ledger.staking().unwrap(), destination_claim.clone()),
        (&split_state, split_descendant),
    ] {
        assert!(
            prepare_dpos_move_request(
                state,
                secret,
                input.clone(),
                input.metadata.units,
                core.own_pool,
                core.ledger.descriptor().nam_context().identity(),
                core.ledger.root()
            )
            .is_err()
        );
    }
    // Ordinary FULL unbonding remains available during source liability. Its
    // accepted successor carries the original lot instead of erasing it.
    let ordinary_exit = continuation(
        &core,
        secret,
        destination_claim.clone(),
        Action::RequestExit,
        Some(destination_claim.metadata.units.units().unwrap().get()),
    );
    core.ledger
        .staking()
        .unwrap()
        .check(&ordinary_exit.statement)
        .unwrap();
    assert_eq!(ordinary_exit.statement.outputs.len(), 1);
    assert_eq!(
        ordinary_exit.statement.outputs[0].1.move_lineage,
        result.identity().unwrap()
    );
    // A later authenticated empty common transition releases optional movement.
    // No guarded financial writer signs this separately labelled reducer DATA.
    let (ctx, native) = core.next_input(
        u64::try_from(activation.maturity_seconds).unwrap(),
        0,
        vec![],
    );
    let crypto = cec_crypto::NativeCrypto::new();
    let prepared = core
        .ledger
        .prepare_with_native_context(&crypto, ctx, &[], &native)
        .unwrap();
    let mut later = core.ledger.clone();
    later.activate(&prepared).unwrap();
    let later_request = prepare_dpos_move_request(
        later.staking().unwrap(),
        secret,
        destination_claim.clone(),
        destination_claim.metadata.units,
        core.own_pool,
        later.descriptor().nam_context().identity(),
        later.root(),
    )
    .unwrap();
    let later_candidate = core.prove(&later_request);
    later
        .validate_retained_payment(&crypto, &later_candidate.encode().unwrap())
        .unwrap();
    assert_eq!(
        later_request.statement.inputs[0].move_lineage,
        result.identity().unwrap()
    );
    assert_eq!(core.ledger.height(), 245);
    let exit_plan = commit_at(&mut core, &mut store, &ordinary_exit, 246);
    let exit_pending = claim(&mut store, &exit_plan, 0);
    let exit_nf = ordinary_exit.statement.nullifiers[0].bytes();
    while core.ledger.height() < 480 {
        core.apply(None);
    }
    core.apply(None);
    core.apply(None);
    let exit_result = core
        .ledger
        .staking()
        .unwrap()
        .result(exit_nf)
        .unwrap()
        .clone();
    assert_eq!(exit_result.effective_height, 482);
    assert_eq!(
        exit_result.metadata.move_lineage,
        result.identity().unwrap()
    );
    core.apply(None);
    core.complete_handover(481, 483);
    let exit_realization = continuation(&core, secret, exit_pending, Action::RealizeExit, None);
    let exit_realized_plan = commit_at(&mut core, &mut store, &exit_realization, 484);
    let exit = claim(&mut store, &exit_realized_plan, 0);
    assert_eq!(exit.metadata.move_lineage, result.identity().unwrap());
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .closure_metadata(&exit.metadata)
            .is_err()
    );
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .closure_metadata(&residual.metadata)
            .is_err()
    );
    drop(import(
        &root,
        "downstream-two-history-exit",
        &mut store,
        &mut core,
    ));
    let maturity = u64::try_from(
        exit.metadata
            .maturity_seconds
            .max(residual.metadata.maturity_seconds),
    )
    .unwrap();
    core.apply_at(None, maturity - 1, 999_999_999, vec![]);
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .closure_metadata(&exit.metadata)
            .is_err()
    );
    core.apply_at(None, maturity, 0, vec![]);
    let before_tree = core.ledger.tree_size();
    let (destination_payout, destination_carry) = finish_exit(
        &root,
        "destination-redeemed",
        &mut core,
        &mut store,
        secret,
        exit,
    );
    assert!(destination_payout > 0);
    let (residual_payout, residual_carry) = finish_exit(
        &root,
        "residual-redeemed",
        &mut core,
        &mut store,
        secret,
        residual,
    );
    assert_eq!(
        core.ledger.tree_size() - before_tree,
        u64::from(destination_payout > 0) + u64::from(residual_payout > 0)
    );
    assert_eq!(
        quote.residual.get(),
        residual_payout * dpos::Q + residual_carry.metadata.units.units().unwrap().get()
    );
    assert_eq!(
        diagnostics(&core, core.own_pool).held_reserve,
        residual_carry.metadata.units
    );
    assert_eq!(
        diagnostics(&core, destination).held_reserve,
        destination_carry.metadata.units
    );
    assert_eq!(
        diagnostics(&core, core.own_pool).delegator_units,
        remainder.metadata.units
    );
    assert_eq!(core.ledger.fees(), 0);
    assert_eq!(core.ledger.staking().unwrap().funded_fee_atoms(), 0);
    core.conservation();
    core.replay_and_reopen();
    drop(import(&root, "final-downstream", &mut store, &mut core));
    eprintln!(
        "S06_P9_COMPONENT_RESULT {}",
        serde_json::json!({
            "request_height":239,"snapshot_height":240,"effective_height":242,"realization_height":245,
            "source_share_units":units.get(),"destination_share_units":quote.destination_units.get(),
            "source_asset_quanta":quote.assets.get(),"destination_cost_quanta":quote.cost.get(),"residual_quanta":quote.residual.get(),
            "source_quote_backing":quote.source_backing.get(),"source_quote_supply":quote.source_supply.get(),
            "destination_quote_backing":quote.destination_backing.get(),"destination_quote_supply":quote.destination_supply.get(),
            "source_deadline":activation.liability_deadline,"source_maturity":activation.maturity_seconds.to_string(),
            "destination_exit_effective":exit_result.effective_height,"destination_exit_maturity":exit_result.metadata.maturity_seconds.to_string(),
            "destination_payout_atoms":destination_payout,"destination_carry_quanta":destination_carry.metadata.units.units().unwrap().get(),
            "residual_payout_atoms":residual_payout,"residual_carry_quanta":residual_carry.metadata.units.units().unwrap().get(),
            "genuine_claim_proofs":core.proof_count,"stage_interruptions":1,"writer_reopens":4,"replay":true,
            "split_boundary":"READ_ONLY_VERIFIED_ACCOUNTANT_DATA","later_move":"READ_ONLY_COMMON_EVALUATOR_DATA",
            "accounting":core.public_accounting(),"scope":"CORE/ARCHIVE COMPONENT DATA",
            "penalty_execution":"NOT_RUN","native_protection_recovery":"NOT_RUN","public_activation":"UNAUTHORIZED"
        })
    );
    drop(realized_archive);
    drop(pending_archive);
    drop(recovered);
    drop(store);
    drop(core);
    fs::remove_dir_all(root).unwrap();
}
