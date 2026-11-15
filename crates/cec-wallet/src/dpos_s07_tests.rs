//! One closed S07 monetary journey. Signatures/proofs/writers are genuine;
//! timestamps and native inputs are explicitly scripted COMPONENT DATA.
use super::super::entry;
use super::*;
use cec_ledger::staking::{EvidenceCategory, SeriousAssessment};
use cec_nam::{
    dpos::{Class, Metadata},
    note::{NATIVE, Opening},
    proof::Prover,
};
use fixture::SignedEvidence;
use std::{
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    time::{Duration, Instant, SystemTime},
};

#[cfg(all(
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
#[path = "dpos_s07_p10_tests.rs"]
mod p10;

#[cfg(all(
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
#[path = "dpos_b05_tests.rs"]
mod b05;

#[cfg(all(
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
#[path = "dpos_s07_p11_tests.rs"]
mod p11;

#[cfg(all(
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
#[path = "dpos_s07_p12_tests.rs"]
mod p12;

/// Falsifies the general emitted-move guarantee with actual funded fees and a
/// first post-emission source event. PASS here means the defect was reproduced;
/// no post-emission fallback or successful conversion is asserted.
#[cfg(feature = "local-fault-tests")]
#[test]
#[ignore = "S07-P4 fee repricing witness; fresh signed component, 600-second budget"]
fn genuine_fee_repricing_emitted_move_obstruction() {
    use cec_nam::proof::{NoteTree, SpendWitness, TransferKind};
    const PRINCIPAL: u64 = 49_000_000_000_000;
    const FEE: u64 = 100_000_000_000_000;
    const SELECTED: u64 = 4_100_000_000_000;
    let started = Instant::now();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/s07-p4/follow-on-02");
    let root = parent.canonicalize().unwrap().join(format!(
        "fee-owner-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    eprintln!(
        "S07_P4_F02 retained COMPONENT root={} budget_seconds=600",
        root.display()
    );
    let mut seeds = [[0; 32]; 3];
    for seed in &mut seeds {
        rand_core::OsRng.fill_bytes(seed);
    }
    let [old, later, operator] = seeds.map(|s| crate::nam_spending_secret(&s).unwrap());
    let init = Instant::now();
    let mut core = Core::new_s07_p4_fee(&root, old, later, operator);
    eprintln!(
        "S07_P4_F02 genesis_initialization_ms={}",
        init.elapsed().as_millis()
    );
    let initial = core.initial.clone();
    assert_eq!(initial.staking().unwrap().config().epoch_blocks(), 5);
    assert!(!initial.descriptor().network_admission_allowed());
    let state = initial.staking().unwrap();
    let source = state
        .pool_ids()
        .into_iter()
        .find(|p| state.commission_rate(*p).unwrap() == 1_000_000)
        .unwrap();
    let destination = state
        .pool_ids()
        .into_iter()
        .find(|p| *p != core.own_pool && state.commission_rate(*p).unwrap() == 0)
        .unwrap();
    let mut store = fresh(&root.join("later"), &initial, seeds[1]);
    core.apply(None); // H1 establishes the signed prefix for the funded proof.
    let liquid = entry::append_genesis_note(&mut store, &initial, later);
    assert_eq!(
        liquid.opening().unwrap().amount,
        150_000_000_000_000 - 1 - 400_000_000
    );
    let change = Opening::new(
        NATIVE,
        liquid.opening().unwrap().amount - PRINCIPAL,
        owner(later),
    )
    .unwrap();
    let (deposit, plan, _) = entry::funded_plan(
        &core,
        later,
        &liquid,
        source,
        Role::Delegation,
        PRINCIPAL,
        0,
        &change,
    );
    store.dpos_reserve(&plan).unwrap();
    let prover = Prover::new(initial.descriptor().nam_artifacts()).unwrap();
    let funded = prover
        .fund_claim(
            initial.descriptor().nam_context(),
            &core.proofs,
            &deposit,
            store.dpos_funding_witnesses(&plan).unwrap(),
            std::slice::from_ref(&change),
            0,
        )
        .unwrap();
    core.proof_count += 1;
    store.dpos_retain_candidate(&plan, &funded).unwrap();
    core.apply(Some(&funded)); // H2; entry emits H5, takes effect E7.
    let change_note = entry::confirm_funded(&mut core, &mut store, later, &plan, &funded, &change);
    let pending_entry = claim(&mut store, &plan, 0);
    while core.ledger.height() < 5 {
        core.apply(None);
    }
    let promised_entry = core.ledger.staking().unwrap().authority_at(7).unwrap();
    let tree = NoteTree::new(
        &core
            .ledger
            .commitments()
            .iter()
            .map(|c| FieldBytes::new(*c).unwrap())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let remaining = Opening::new(NATIVE, change.amount - FEE, owner(later)).unwrap();
    let bytes = prover
        .build(
            initial.descriptor().nam_context(),
            TransferKind::Payment,
            vec![
                SpendWitness::new(
                    change,
                    later.field(),
                    tree.membership(change_note.position as u32).unwrap(),
                )
                .unwrap(),
            ],
            std::slice::from_ref(&remaining),
            FEE,
        )
        .unwrap();
    let fee_payment = Candidate::decode(&bytes).unwrap();
    core.proof_count += 1;
    core.apply(Some(&fee_payment)); // H6: funded ordinary fee, old authority.
    assert!(core.ledger.spends().contains_key(&change_note.nullifier));
    assert_eq!(
        core.ledger.staking().unwrap().funded_fee_atoms(),
        u128::from(FEE)
    );
    core.apply(None); // E7 entry uses the already emitted H5 authority.
    assert!(core.ledger.staking().unwrap().authority_at(7).unwrap() == promised_entry);
    let realize = entry::entry_continuation(&core, later, pending_entry, Action::RealizeEntry);
    let realized = commit(&mut core, &mut store, &realize); // H8
    let active = claim(&mut store, &realized, 0);
    assert_eq!(assets(&core, &active.metadata), active.metadata.units);
    let movement = crate::dpos_move::prepare_dpos_move_request(
        core.ledger.staking().unwrap(),
        later,
        active.clone(),
        Units::new(SELECTED).unwrap(),
        destination,
        initial.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    assert!(
        crate::dpos_move::prepare_dpos_move_request(
            core.ledger.staking().unwrap(),
            old,
            active,
            Units::new(SELECTED).unwrap(),
            destination,
            initial.descriptor().nam_context().identity(),
            core.ledger.root()
        )
        .is_err()
    );
    let moved = commit(&mut core, &mut store, &movement); // H9; same owner proof.
    let pending = claim(&mut store, &moved, 1);
    core.apply(None); // H10: the request actually emits for E12.
    let state = core.ledger.staking().unwrap();
    let (effective, quote) = state
        .s07_component_emitted_move(pending.metadata.reservation)
        .unwrap();
    assert_eq!(effective, 12);
    assert_eq!(quote.destination_units.get(), 1);
    assert_eq!(quote.assets.get(), SELECTED);
    let promised_move = state.authority_at(12).unwrap();
    let powers = state.authority_at(11).unwrap();
    let power_sum: u128 = powers.iter().map(|p| u128::from(p.power)).sum();
    let p_dest = u128::from(powers.iter().find(|p| p.pool == destination).unwrap().power);
    let total = state
        .pool_ids()
        .iter()
        .map(|p| {
            let d = state.diagnostics_for(*p).unwrap();
            [d.backing, d.held_reserve, d.commission_reserve, d.unbonded]
                .iter()
                .map(|u| u128::from(u.get()))
                .sum::<u128>()
        })
        .sum::<u128>()
        + u128::from(state.locked_treasury().get());
    let gross = (u128::from(dpos::MAX) - total) / u128::from(dpos::Q);
    let k = (u128::from(quote.destination_backing.get())
        + (gross * p_dest).div_ceil(power_sum) * u128::from(dpos::Q))
    .div_ceil(u128::from(quote.destination_supply.get()));
    assert!(u128::from(SELECTED) >= k);
    let reserved = state.diagnostics().reserved_slots;
    assert!(reserved > 0);
    eprintln!(
        "S07_P4_F02 emitted H=10 E={effective} K={k} selected={SELECTED} reserved={reserved} quote={quote:?}"
    );
    let key = state
        .authority_at(8)
        .unwrap()
        .iter()
        .find(|p| p.pool == source)
        .unwrap()
        .consensus;
    core.apply_signed_at(
        None,
        110,
        123,
        Some(SignedEvidence {
            case: "duplicate_vote",
            reference_height: 8,
            conflicting_height: 8,
            duplicate_consensus: Some(key),
        }),
        false,
    ); // H11: first lifetime event, basis includes effective entry.
    let state = core.ledger.staking().unwrap();
    assert!(state.authority_at(12).unwrap() == promised_move);
    assert_eq!(state.authority_at(12).unwrap().len(), 4);
    assert_eq!(state.authority_at(13).unwrap().len(), 3);
    assert!(state.terminal_halt().is_none());
    let x = state.owned_assets(&pending.metadata).unwrap();
    let target = state.pool_for(destination).unwrap();
    let numerator = u128::from(x.get()) * u128::from(target.supply.get());
    assert!(target.backing > Units::ZERO && target.supply > Units::ZERO && x > Units::ZERO);
    assert!(numerator < u128::from(target.backing.get()));
    let assessment = state.monetary_assessment(source).unwrap();
    assert_eq!(assessment.nominal, assessment.collected);
    assert_eq!(assessment.debt, Units::ZERO);
    assert_eq!(state.locked_treasury(), assessment.collected);
    let prefix = core.ledger.state_hash();
    let failure = core.refuse_signed_empty(); // genuine signed E12 rejected by common evaluator.
    assert_move_value_refusal(&failure);
    assert_eq!(core.ledger.height(), 11);
    assert_eq!(core.ledger.state_hash(), prefix);
    for writer in &core.writers {
        assert_eq!(writer.snapshot().unwrap().state_hash(), prefix);
    }
    core.conservation();
    core.finish_signed();
    let report = serde_json::json!({"scope":"reachable emitted-move obstruction; no completion", "H":10,"E":12,
        "signed_prefix_blocks":11,"signed_refused_height":12,"proofs":core.proof_count,"K":k,"u":SELECTED,
        "X":x.get(),"B":target.backing.get(),"S":target.supply.get(),"v":0,
        "basis":assessment.basis.get(),"nominal":assessment.nominal.get(),"collected":assessment.collected.get(),
        "debt":assessment.debt.get(),"reserved_slots":reserved,"error":format!("{failure:?}"),"elapsed_ms":started.elapsed().as_millis()});
    fs::write(
        root.join("witness.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
    eprintln!("S07_P4_F02_WITNESS {report}");
    assert!(started.elapsed() < Duration::from_secs(600));
}

#[cfg(feature = "local-fault-tests")]
fn assert_move_value_refusal(failure: &cec_abci::observer::ReplayError) {
    let cec_abci::observer::ReplayError::Observed { source, .. } = failure else {
        panic!("{failure:?}");
    };
    assert!(
        matches!(
            source.as_ref(),
            cec_abci::observer::ReplayError::Ledger(cec_ledger::LedgerError::Staking(
                dpos::Reject::State
            ))
        ),
        "{failure:?}"
    );
}

#[cfg(feature = "local-fault-tests")]
#[test]
#[ignore = "Observe the retained P4 fee witness only; no new proofs, signatures or writers"]
fn retained_fee_repricing_obstruction_observation_only() {
    use pndr_recovery::DposRecoveryView;
    let started = Instant::now();
    let source = std::path::PathBuf::from(
        std::env::var("CEC_S07_P4_FEE_OBSERVE_SOURCE").expect("exact retained fee witness"),
    )
    .canonicalize()
    .unwrap();
    let root = source.parent().unwrap().join(format!(
        "fee-observation-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let mut core = Core::observe_s07_p4_obstruction(&source, &root);
    assert_eq!(core.ledger.height(), 11);
    assert!(core.writers.is_empty());
    assert_eq!(core.proof_count, 0);
    assert_eq!(core.payment_count().unwrap(), 4);
    let mut movement = None;
    for index in 0..4 {
        let row = core.payment(index).unwrap();
        let candidate = Candidate::decode(&row.payment).unwrap();
        assert_eq!(candidate.identity().unwrap(), row.tx);
        if row.height == 6 {
            assert_eq!(candidate.body.fee, 100_000_000_000_000);
        }
        if row.height == 9 {
            let cec_nam::operation::Kind::DposClaim { statement } = candidate.body.kind else {
                panic!("move statement")
            };
            let statement = dpos::Statement::decode(&statement).unwrap();
            assert_eq!(statement.action, Action::RequestMove);
            movement = Some(statement.outputs[1].1.clone());
        }
    }
    let pending = movement.unwrap();
    let state = core.ledger.staking().unwrap();
    let (_, accepted_height, accepted, destination) =
        state.historical_move_request(pending.reservation).unwrap();
    assert_eq!(accepted_height, 9);
    assert!(accepted == pending);
    let (effective, quote) = state
        .s07_component_emitted_move(pending.reservation)
        .unwrap();
    assert_eq!(effective, 12);
    assert_eq!(quote.assets.get(), 4_100_000_000_000);
    assert_eq!(quote.destination_units.get(), 1);
    assert_eq!(quote.cost.get(), 4_000_000_960_001);
    assert_eq!(quote.residual.get(), 99_999_039_999);
    assert_eq!(state.funded_fee_atoms(), 100_000_000_000_000);
    assert_eq!(state.funded_subsidy_atoms(), 11 * 4_000_000);
    assert!(state.terminal_halt().is_none());
    let powers = state.authority_at(11).unwrap();
    let p_sum: u128 = powers.iter().map(|p| u128::from(p.power)).sum();
    let p_dest = u128::from(powers.iter().find(|p| p.pool == destination).unwrap().power);
    // H10 has only these conserved inflows; the first assessment occurs at11.
    let total_h = (149_000_000_000_000u128 + 10 * 4_000_000 + 25) * u128::from(dpos::Q);
    let gross = (u128::from(dpos::MAX) - total_h) / u128::from(dpos::Q);
    let k = (u128::from(quote.destination_backing.get())
        + (gross * p_dest).div_ceil(p_sum) * u128::from(dpos::Q))
    .div_ceil(u128::from(quote.destination_supply.get()));
    assert_eq!(k, 4_000_014_853_890);
    let x = state.owned_assets(&pending).unwrap();
    let target = state.pool_for(destination).unwrap();
    let numerator = u128::from(x.get()) * u128::from(target.supply.get());
    assert!(
        x > Units::ZERO
            && target.supply > Units::ZERO
            && numerator < u128::from(target.backing.get())
    );
    let assessment = state.monetary_assessment(pending.pool).unwrap();
    assert_eq!(assessment.nominal, assessment.collected);
    assert_eq!(assessment.debt, Units::ZERO);
    assert_eq!(state.locked_treasury(), assessment.collected);
    assert_eq!(state.authority_at(12).unwrap().len(), 4);
    assert_eq!(state.authority_at(13).unwrap().len(), 3);
    let reserved = state.diagnostics().reserved_slots;
    assert_eq!(reserved, 121);
    let prefix = core.ledger.state_hash();
    let failure = core.refused_signed_suffix();
    assert_move_value_refusal(&failure);
    assert_eq!(core.ledger.state_hash(), prefix);
    core.conservation();
    let report = serde_json::json!({"scope":"authenticated observation of retained reachable obstruction", "source":source,
        "H":10,"E":12,"signed_prefix_blocks":11,"signed_refused_height":12,"retained_proofs":4,"new_proofs":0,"new_signatures":0,"writers":0,
        "K":k,"u":pending.units.units().unwrap().get(),"X":x.get(),"B":target.backing.get(),"S":target.supply.get(),"v":0,
        "X_times_S":numerator,"one_unit_cost":u128::from(target.backing.get()).div_ceil(u128::from(target.supply.get())),
        "basis":assessment.basis.get(),"nominal":assessment.nominal.get(),"collected":assessment.collected.get(),"debt":assessment.debt.get(),
        "reserved_slots":reserved,"error":format!("{failure:?}"),"elapsed_ms":started.elapsed().as_millis()});
    fs::write(
        root.join("witness.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
    eprintln!("S07_P4_F02_OBSERVED {report}");
}

fn owner(secret: FieldBytes) -> FieldBytes {
    FieldBytes::from_field(cec_nam::note::owner(secret.field()).unwrap())
}
fn assets(core: &Core, metadata: &Metadata) -> Units {
    core.ledger
        .staking()
        .unwrap()
        .owned_assets(metadata)
        .unwrap()
}
struct MovePrediction {
    exit_assets: Units,
    units: Units,
    destination: dpos::Pool,
    assets: Units,
    destination_units: Units,
    cost: Units,
    residual: Units,
}

/// Select the partial exit before its proof, using only bounded COMPONENT DATA.
/// Moving its entire remaining Active claim avoids an unnecessary second split
/// and its five additional completion promises. Source commission is zero, so
/// the reducer's known economic origins give an exact forecast despite future
/// block hashes. Actual signed E12/E17 results remain the sole authority.
fn partial_exit_for_positive_full_move(
    core: &Core,
    secret: FieldBytes,
    input: &dpos::Claim,
    destination_pool: Id,
) -> (Witness, MovePrediction) {
    let state = core.ledger.staking().unwrap();
    assert_eq!(core.ledger.height(), 7);
    assert_eq!(input.metadata.class, Class::Active);
    assert!(input.metadata.role == Role::Delegation);
    assert_eq!(input.metadata.exposures.len(), 1);
    assert_eq!(input.metadata.move_lineage, [0; 32]);
    assert_eq!(state.commission_rate(input.metadata.pool).unwrap(), 0);
    const REWARD_ATOMS: u64 = 4_000_000;
    assert_eq!(state.funding_record(7).unwrap().reward_atoms, REWARD_ATOMS);
    let total = input.metadata.units.units().unwrap().get();
    assert!(total > 3);
    for offset in 0..4096_u64 {
        let selected = (total / 3 + 1).checked_add(offset).unwrap();
        if selected == 0 || selected >= total {
            break;
        }
        let request = continuation(
            core,
            secret,
            input.clone(),
            Action::RequestExit,
            Some(selected),
        );
        let (exit_assets, assets, destination) = state
            .s07_component_exit_move_forecast(
                &request.statement,
                16,
                REWARD_ATOMS,
                destination_pool,
            )
            .unwrap();
        assert!(assets > Units::ZERO && destination.backing > destination.supply);
        let destination_units = Units::new(
            u64::try_from(
                u128::from(assets.get()) * u128::from(destination.supply.get())
                    / u128::from(destination.backing.get()),
            )
            .unwrap(),
        )
        .unwrap();
        if destination_units == Units::ZERO {
            continue;
        }
        let (_, entry) = destination
            .deposit_units(destination_units, assets)
            .unwrap();
        if entry.carry == Units::ZERO {
            continue;
        }
        eprintln!(
            "S07 exit/move-input COMPONENT_DATA candidates={} partial_exit_units={} full_move_units={} exit_assets={} destination_backing={} destination_supply={} exact_move_assets={} exact_destination_units={} exact_cost={} positive_residual={}",
            offset + 1,
            selected,
            total - selected,
            exit_assets.get(),
            destination.backing.get(),
            destination.supply.get(),
            assets.get(),
            destination_units.get(),
            entry.cost.get(),
            entry.carry.get()
        );
        return (
            request,
            MovePrediction {
                exit_assets,
                units: Units::new(total - selected).unwrap(),
                destination,
                assets,
                destination_units,
                cost: entry.cost,
                residual: entry.carry,
            },
        );
    }
    panic!(
        "S07 fixture has no positive-residual full move among 4096 DATA-only partial exits; no exit or move proof was made"
    );
}

fn current_assets(core: &Core) -> u128 {
    let state = core.ledger.staking().unwrap();
    state
        .pool_ids()
        .into_iter()
        .map(|pool| {
            let d = state.diagnostics_for(pool).unwrap();
            u128::from(d.backing.get())
                + u128::from(d.held_reserve.get())
                + u128::from(d.commission_reserve.get())
                + u128::from(d.unbonded.get())
        })
        .sum()
}
fn prepare(core: &mut Core, store: &mut WalletStore, witness: &Witness) -> (PlanData, Candidate) {
    core.complete_signed_handover();
    let plan = PlanData::from_witness(witness, core.ledger.root()).unwrap();
    store.dpos_reserve(&plan).unwrap();
    let candidate = core.prove(witness);
    store.dpos_retain_candidate(&plan, &candidate).unwrap();
    (plan, candidate)
}
fn confirm(core: &mut Core, store: &mut WalletStore, plan: &PlanData, candidate: &Candidate) {
    let tx = candidate.identity().unwrap();
    let inclusion = core.ledger.applied()[&tx];
    store
        .dpos_confirm_rows(plan, tx, inclusion, None, None)
        .unwrap();
    let generation = store.generation();
    store
        .dpos_confirm_rows(plan, tx, inclusion, None, None)
        .unwrap();
    assert_eq!(generation, store.generation());
    public_positions(store, core);
}
fn commit(core: &mut Core, store: &mut WalletStore, witness: &Witness) -> PlanData {
    let (plan, candidate) = prepare(core, store, witness);
    core.apply(Some(&candidate));
    confirm(core, store, &plan, &candidate);
    assert!(
        core.ledger
            .validate_retained_payment(
                &cec_crypto::NativeCrypto::new(),
                &candidate.encode().unwrap()
            )
            .is_err()
    );
    plan
}
fn realize_exit(
    core: &mut Core,
    store: &mut WalletStore,
    secret: FieldBytes,
    reserved: dpos::Claim,
) -> dpos::Claim {
    let witness = continuation(core, secret, reserved, Action::RealizeExit, None);
    let plan = commit(core, store, &witness);
    claim(store, &plan, 0)
}
fn finish_exit(
    core: &mut Core,
    store: &mut WalletStore,
    secret: FieldBytes,
    input: dpos::Claim,
) -> (u64, dpos::Claim) {
    finish_exit_with_redeem(core, store, secret, input, |core, candidate| {
        core.apply(Some(candidate));
    })
}

/// Keep the genuine owner path and payout checks shared; only the finalized
/// Redeem block may be selected by the joined evidence integration.
fn finish_exit_with_redeem(
    core: &mut Core,
    store: &mut WalletStore,
    secret: FieldBytes,
    input: dpos::Claim,
    apply_redeem: impl FnOnce(&mut Core, &Candidate),
) -> (u64, dpos::Claim) {
    let net = assets(core, &input.metadata);
    let original_lineage = input.metadata.target_lineage;
    let original_maturity = input.metadata.maturity_seconds;
    let settlement = continuation(core, secret, input, Action::Settle, None);
    assert_eq!(settlement.statement.outputs[0].1.units, net);
    let plan = commit(core, store, &settlement);
    let resolved = claim(store, &plan, 0);
    assert!(resolved.metadata.class == Class::Resolved);
    assert_eq!(resolved.metadata.units, net);
    assert_eq!(resolved.metadata.target_lineage, original_lineage);
    assert_eq!(resolved.metadata.maturity_seconds, original_maturity);
    let redemption = continuation(core, secret, resolved, Action::Redeem, None);
    let (atoms, carry) = net.atoms_and_carry();
    assert_eq!(redemption.statement.payout_atoms, atoms);
    let before_tree = core.ledger.tree_size();
    let pool = redemption.statement.inputs[0].pool;
    let before_held = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(pool)
        .unwrap()
        .held_reserve;
    let (plan, candidate) = prepare(core, store, &redemption);
    apply_redeem(core, &candidate);
    let tx = candidate.identity().unwrap();
    let at = core.ledger.applied()[&tx];
    let verified = cec_nam::proof::Verifier::new(
        core.ledger.descriptor().nam_context().clone(),
        core.ledger.descriptor().nam_artifacts(),
    )
    .unwrap()
    .verify(&candidate.encode().unwrap())
    .unwrap();
    let initial = core.initial.clone();
    let payout = crate::dpos_owner::confirmed_payout_note(
        core,
        secret,
        initial.context().network,
        initial.genesis_hash(),
        &redemption,
        &verified,
        at,
    )
    .unwrap();
    assert_eq!(
        payout
            .as_ref()
            .map(|(note, _)| note.opening().unwrap().amount)
            .unwrap_or(0),
        atoms
    );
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
    let confirmed_generation = store.generation();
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
    assert_eq!(store.generation(), confirmed_generation);
    public_positions(store, core);
    let mature = claim(store, &plan, 0);
    assert!(mature.metadata.class == Class::Mature);
    assert_eq!(mature.metadata.units, carry);
    assert_eq!(core.ledger.tree_size(), before_tree + u64::from(atoms > 0));
    assert_eq!(core.ledger.applied()[&tx], at);
    for nullifier in &redemption.statement.nullifiers {
        assert!(
            core.ledger
                .staking()
                .unwrap()
                .claim_spent(nullifier.bytes())
        );
    }
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .diagnostics_for(pool)
            .unwrap()
            .held_reserve
            .get(),
        before_held.get() - atoms * dpos::Q
    );
    assert!(
        core.ledger
            .validate_retained_payment(
                &cec_crypto::NativeCrypto::new(),
                &candidate.encode().unwrap()
            )
            .is_err()
    );
    (atoms, mature)
}

/// The same independent archive closure and refusal checks serve the genuine
/// run and its observation-only continuation. Both wallets must have completed
/// the current public scan before claiming a complete private inventory.
fn finish_archives(
    root: &Path,
    source_dependency: &Path,
    core: &mut Core,
    old_store: &mut WalletStore,
    later_store: &mut WalletStore,
    residual_commitment: FieldBytes,
    tamper_height: u64,
) {
    let initial = core.initial.clone();
    let archive_started = Instant::now();
    let mut recovered = import(root, "old-final", old_store, core);
    let mut later_recovered = import(root, "later-final", later_store, core);
    assert!(recovered.check_native_writable().is_err());
    assert!(later_recovered.check_native_writable().is_err());
    let data_root = recovered
        .engine
        .joint_head()
        .unwrap()
        .objects_directory()
        .parent()
        .unwrap()
        .to_path_buf();
    let dependency = data_root.join("component-signed-history/blocks/commit-2.json");
    let source_bytes = fs::read(&source_dependency).unwrap();
    let saved = fs::read(&dependency).unwrap();
    fs::remove_file(&dependency).unwrap();
    assert!(core.reopen_archived_public(&recovered.engine).is_err());
    fs::write(&dependency, &saved).unwrap();
    fs::set_permissions(&dependency, fs::Permissions::from_mode(0o444)).unwrap();
    let block = data_root.join(format!(
        "component-signed-history/blocks/block-{tamper_height}.json"
    ));
    let saved_block = fs::read(&block).unwrap();
    fs::set_permissions(&block, fs::Permissions::from_mode(0o600)).unwrap();
    let mut changed = saved_block.clone();
    let index = changed.len() / 2;
    changed[index] ^= 1;
    fs::write(&block, &changed).unwrap();
    assert!(core.reopen_archived_public(&recovered.engine).is_err());
    fs::write(&block, &saved_block).unwrap();
    fs::set_permissions(&block, fs::Permissions::from_mode(0o444)).unwrap();
    assert_eq!(fs::read(&source_dependency).unwrap(), source_bytes);
    assert_eq!(
        archived_audit(&mut recovered, core, InventoryCompletion::Complete),
        audit(old_store, core, InventoryCompletion::Complete)
    );
    // A private liability descendant cannot disappear even when its exact
    // signed public history remains present in its own independent archive.
    let removed = key(b"p/dpos-claim/", &residual_commitment.bytes());
    let mut damaged = from_engine(
        old_store
            .engine
            .component_changed_snapshot(
                &root.join("missing-residual"),
                context(&initial),
                &[removed],
                &[],
                None,
            )
            .unwrap(),
    );
    let damaged_archive = root.join("missing-residual.archive");
    let selection = damaged
        .engine
        .component_export_with_public_closure(
            &damaged_archive,
            &core.pages.descriptor(),
            &core.archive_public_closure(),
        )
        .unwrap();
    drop(damaged);
    let mut damaged = from_engine(
        IndexedStore::component_import(
            &root.join("missing-residual-import"),
            &damaged_archive,
            &selection,
            context(&initial),
        )
        .unwrap(),
    );
    let (pages, hashes) = core.reopen_archived_public(&damaged.engine).unwrap();
    let mut view = ReopenedView { pages, hashes };
    assert!(
        audit_commission_inventory(
            &mut damaged,
            &mut view,
            &initial,
            InventoryCompletion::Complete
        )
        .is_err()
    );
    eprintln!(
        "S07 archive_import_audit_reopen_and_refusals_ms={}",
        archive_started.elapsed().as_millis()
    );
    drop(damaged);
    drop(later_recovered);
    drop(recovered);
}

/// Copy only a stopped component wallet into a fresh private directory. The
/// retained source is never opened by an engine; validator stores are excluded.
fn copy_observation_wallet(source: &Path, destination: &Path) {
    assert!(fs::symlink_metadata(source).unwrap().file_type().is_dir());
    fs::DirBuilder::new()
        .mode(0o700)
        .create(destination)
        .unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        let target = destination.join(entry.file_name());
        if kind.is_dir() {
            copy_observation_wallet(&entry.path(), &target);
        } else {
            assert!(kind.is_file(), "component wallet must not contain symlinks");
            fs::copy(entry.path(), &target).unwrap();
            fs::set_permissions(target, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
}

#[test]
#[ignore = "S07-P2 retained 33-block archive observation only; no new proofs, signatures or writers"]
fn retained_s07_archive_observation_only() {
    use pndr_recovery::DposRecoveryView;
    let started = Instant::now();
    let source = std::path::PathBuf::from(
        std::env::var("CEC_S07_OBSERVE_SOURCE").expect("select completed retained S07 component"),
    )
    .canonicalize()
    .unwrap();
    let root = source.parent().unwrap().join(format!(
        "archive-observation-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    eprintln!(
        "S07 archive observation source={} destination={} new_proofs=0 new_signatures=0 owned_writers=0",
        source.display(),
        root.display()
    );
    let mut core = Core::observe_s07_retained(&source, &root);
    assert_eq!(core.ledger.height(), 33);
    assert_eq!(core.payment_count().unwrap(), 13);
    assert_eq!(core.proof_count, 0);
    assert!(core.writers.is_empty());
    let initial = core.initial.clone();

    // These are accepted public statements from the independently verified
    // retained closure, not a replay of private plans or new proof execution.
    let mut statements = std::collections::BTreeMap::new();
    for index in 0..core.payment_count().unwrap() {
        let row = core.payment(index).unwrap();
        let candidate = Candidate::decode(&row.payment).unwrap();
        assert_eq!(candidate.identity().unwrap(), row.tx);
        assert!(!candidate.proof.is_empty());
        let cec_nam::operation::Kind::DposClaim { statement } = candidate.body.kind else {
            panic!("retained S07 operation is not a claim");
        };
        assert!(
            statements
                .insert(row.height, dpos::Statement::decode(&statement).unwrap())
                .is_none()
        );
    }
    let expected = [
        (2, Action::Adopt),
        (3, Action::Deposit),
        (8, Action::RequestExit),
        (13, Action::RealizeExit),
        (14, Action::RequestMove),
        (18, Action::RealizeMove),
        (22, Action::RealizeEntry),
        (23, Action::RequestExit),
        (28, Action::RealizeExit),
        (29, Action::Settle),
        (30, Action::Redeem),
        (31, Action::Settle),
        (32, Action::Redeem),
    ];
    for (height, action) in expected {
        assert_eq!(statements[&height].action, action);
    }
    let residual_commitment = statements[&18].outputs[1].0;
    assert_eq!(statements[&18].outputs[1].1.class, Class::Exit);
    assert!(statements[&18].outputs[1].1.units > Units::ZERO);

    copy_observation_wallet(&source.join("old"), &root.join("old"));
    copy_observation_wallet(&source.join("later"), &root.join("later"));
    let mut old_store = from_engine(
        IndexedStore::component_reopen(&root.join("old"), context(&initial), [51; 32]).unwrap(),
    );
    let mut later_store = from_engine(
        IndexedStore::component_reopen(&root.join("later"), context(&initial), [51; 32]).unwrap(),
    );
    assert_eq!(old_store.metadata.public_scan_count, 11);
    assert_eq!(later_store.metadata.public_scan_count, 13);
    assert!(matches!(
        audit_commission_inventory(
            &mut old_store,
            &mut core,
            &initial,
            InventoryCompletion::Complete
        ),
        Err(WalletError::History)
    ));
    public_positions(&mut old_store, &mut core);
    public_positions(&mut later_store, &mut core);
    finish_archives(
        &root,
        &source.join("signed-public/blocks/commit-2.json"),
        &mut core,
        &mut old_store,
        &mut later_store,
        residual_commitment,
        21,
    );
    core.conservation();
    assert_eq!(core.pages.state_hash(), core.ledger.state_hash());
    assert_eq!(core.proof_count, 0);
    assert!(core.writers.is_empty());
    let state = core.ledger.staking().unwrap();
    let assessments = state
        .serious_events()
        .keys()
        .map(|pool| {
            let assessment = state.monetary_assessment(*pool).unwrap();
            serde_json::json!({
                "validator": hex::encode(pool),
                "basis": assessment.basis.get(),
                "nominal": assessment.nominal.get(),
                "collected": assessment.collected.get(),
                "shortfall": assessment.debt.get()
            })
        })
        .collect::<Vec<_>>();
    let report = serde_json::json!({
        "retained_signed_blocks_verified": core.ledger.height(),
        "retained_claim_proofs_verified": statements.len(),
        "new_claim_proofs": core.proof_count,
        "new_signatures": 0,
        "owned_writers": core.writers.len(),
        "private_signer_reopen": false,
        "assessments": assessments,
        "source": hex::encode(core.own_pool),
        "destination": hex::encode(core.foreign_pool),
        "old_exit_gross_quanta": statements[&13].outputs[0].1.units.units().unwrap().get(),
        "old_exit_net_quanta": statements[&29].outputs[0].1.units.units().unwrap().get(),
        "old_payout_atoms": statements[&30].payout_atoms,
        "old_carry_quanta": statements[&30].outputs[0].1.units.units().unwrap().get(),
        "later_principal_quanta": statements[&3].outputs[0].1.units.units().unwrap().get(),
        "later_exit_net_quanta": statements[&31].outputs[0].1.units.units().unwrap().get(),
        "later_payout_atoms": statements[&32].payout_atoms,
        "later_carry_quanta": statements[&32].outputs[0].1.units.units().unwrap().get(),
        "positive_move_residual_quanta": statements[&18].outputs[1].1.units.units().unwrap().get(),
        "remaining_account_assets_quanta": current_assets(&core),
        "locked_treasury_quanta": state.locked_treasury().get(),
        "final_state_hash": hex::encode(core.ledger.state_hash()),
        "retained_financial_source": source,
        "observation_root": root,
        "live_activation": false,
        "provider_runs": 0
    });
    drop(later_store);
    drop(old_store);
    drop(core);
    assert!(started.elapsed() <= Duration::from_secs(1200));
    eprintln!(
        "S07_P2_ARCHIVE_OBSERVATION_PASS elapsed_ms={} {}",
        started.elapsed().as_millis(),
        report
    );
}

#[test]
#[ignore = "S07-P2 genuine signed monetary/owner/writer/independent-archive composition; 1200-second component budget"]
fn genuine_historical_penalty_owner_completion_and_independent_archive() {
    let started = Instant::now();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/s07-p2");
    fs::create_dir_all(&parent).unwrap();
    let root = parent.canonicalize().unwrap().join(format!(
        "wallet-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    eprintln!(
        "S07 retained COMPONENT trace {} budget_seconds=1200",
        root.display()
    );
    let mut old_seed = [0; 32];
    let mut later_seed = [0; 32];
    let mut operator_seed = [0; 32];
    for seed in [&mut old_seed, &mut later_seed, &mut operator_seed] {
        rand_core::OsRng.fill_bytes(seed);
    }
    let old = crate::nam_spending_secret(&old_seed).unwrap();
    let later = crate::nam_spending_secret(&later_seed).unwrap();
    let operator = crate::nam_spending_secret(&operator_seed).unwrap();
    let initialization = Instant::now();
    let mut core = Core::new_s07(&root, old, later, operator);
    eprintln!(
        "S07 genesis_owner_proofs_and_initialization_ms={}",
        initialization.elapsed().as_millis()
    );
    let initial = core.initial.clone();
    let source = core.own_pool;
    let destination = core.foreign_pool;
    let mut old_store = fresh(&root.join("old"), &initial, old_seed);
    let mut later_store = fresh(&root.join("later"), &initial, later_seed);
    assert_eq!(initial.staking().unwrap().config().epoch_blocks(), 5);
    assert_eq!(initial.staking().unwrap().config().trust_seconds, 5 * 86400);
    assert_eq!(
        initial.staking().unwrap().config().evidence_seconds,
        6 * 86400
    );
    assert_eq!(
        initial.staking().unwrap().config().unbonding_seconds,
        7 * 86400
    );
    assert!(!initial.descriptor().network_admission_allowed());
    core.apply(None); // h1. The BOB2 population includes h1 owned rewards.
    let source_basis = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(source)
        .unwrap()
        .backing;
    let entitlement = initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.pool == source && e.owner == owner(old) && e.role == Role::Delegation)
        .unwrap()
        .identity;
    let state = core.ledger.staking().unwrap();
    let adoption = Witness::adoption(
        state.binding(),
        state.checkpoint(),
        entitlement,
        old.field(),
        state.initial_metadata(entitlement).unwrap(),
        core.ledger.descriptor().nam_context().identity(),
        FieldBytes::new(core.ledger.root()).unwrap(),
    )
    .unwrap();
    let adopted = commit(&mut core, &mut old_store, &adoption); // h2
    let original = claim(&mut old_store, &adopted, 0);
    assert_eq!(original.metadata.exposures[0].history, entitlement);

    let liquid = entry::append_genesis_note(&mut later_store, &initial, later);
    let principal = 20_000;
    let change = Opening::new(
        NATIVE,
        liquid.opening().unwrap().amount - principal,
        owner(later),
    )
    .unwrap();
    let (deposit, deposit_plan, _) = entry::funded_plan(
        &core,
        later,
        &liquid,
        source,
        Role::Delegation,
        principal,
        0,
        &change,
    );
    later_store.dpos_reserve(&deposit_plan).unwrap();
    let proving = Instant::now();
    let funded = Prover::new(initial.descriptor().nam_artifacts())
        .unwrap()
        .fund_claim(
            initial.descriptor().nam_context(),
            &core.proofs,
            &deposit,
            later_store.dpos_funding_witnesses(&deposit_plan).unwrap(),
            std::slice::from_ref(&change),
            0,
        )
        .unwrap();
    core.proof_count += 1;
    eprintln!(
        "S07 funded_owner_and_native_prove_ms={}",
        proving.elapsed().as_millis()
    );
    later_store
        .dpos_retain_candidate(&deposit_plan, &funded)
        .unwrap();
    core.apply(Some(&funded)); // h3, entry pending until7
    entry::confirm_funded(
        &mut core,
        &mut later_store,
        later,
        &deposit_plan,
        &funded,
        &change,
    );
    assert!(core.ledger.spends().contains_key(&liquid.nullifier));
    let later_pending = claim(&mut later_store, &deposit_plan, 0);
    // The pending entry gets its own effective boundary before an owner exit
    // touches this pool; projection deliberately refuses overlapping entry work.
    while core.ledger.height() < 7 {
        core.apply(None);
    }
    let entry_result = core
        .ledger
        .staking()
        .unwrap()
        .entry_result(deposit.statement.entitlement)
        .unwrap();
    assert_eq!(entry_result.effective_height, 7);
    // Preserve the bounded frontier: this funded entry has no extra refund
    // or carry-Merge branch. Check its actual signed result before exit proofs.
    assert_eq!(entry_result.quote.as_ref().unwrap().residual, Units::ZERO);
    let (request, move_prediction) =
        partial_exit_for_positive_full_move(&core, old, &original, destination);
    let requested = commit(&mut core, &mut old_store, &request); // h8
    let active = claim(&mut old_store, &requested, 0);
    let reserved = claim(&mut old_store, &requested, 1);
    let exit_request = reserved.metadata.reservation;
    while core.ledger.height() < 12 {
        core.apply(None);
    }
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .result(exit_request)
            .unwrap()
            .effective_height,
        12
    );
    let exited = realize_exit(&mut core, &mut old_store, old, reserved); // h13
    assert_eq!(exited.metadata.target_lineage, exit_request);
    let old_exit_gross = exited.metadata.units;
    assert_eq!(old_exit_gross, move_prediction.exit_assets);
    assert_eq!(active.metadata.units, move_prediction.units);
    let move_amount = move_prediction.units;
    let movement = crate::dpos_move::prepare_dpos_move_request(
        core.ledger.staking().unwrap(),
        old,
        active,
        move_amount,
        destination,
        core.ledger.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    assert_eq!(movement.statement.outputs.len(), 1);
    let moved = commit(&mut core, &mut old_store, &movement); // h14
    let move_reserved = claim(&mut old_store, &moved, 0);
    let move_request = move_reserved.metadata.reservation;
    while core.ledger.height() < 17 {
        core.apply(None);
    }
    let move_result = core
        .ledger
        .staking()
        .unwrap()
        .move_result(move_request)
        .unwrap()
        .clone();
    assert_eq!(move_result.effective_height, 17);
    let quote = move_result.quote.as_ref().unwrap();
    // These equalities authenticate the DATA prediction against the actual
    // signed effective17 transition, including its positive residual branch.
    assert_eq!(
        quote.destination_backing,
        move_prediction.destination.backing
    );
    assert_eq!(quote.destination_supply, move_prediction.destination.supply);
    assert_eq!(quote.assets, move_prediction.assets);
    assert_eq!(quote.destination_units, move_prediction.destination_units);
    assert_eq!(quote.cost, move_prediction.cost);
    assert_eq!(quote.residual, move_prediction.residual);
    assert!(quote.residual > Units::ZERO);
    // BOH18 follows the effective17 move and rewards, before18 owner work.
    let destination_basis = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(destination)
        .unwrap()
        .backing;
    let realization = crate::dpos_move::prepare_dpos_move_realization(
        core.ledger.staking().unwrap(),
        old,
        move_reserved,
        core.ledger.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    let realization_plan = commit(&mut core, &mut old_store, &realization); // h18
    let destination_claim = claim(&mut old_store, &realization_plan, 0);
    let residual = claim(&mut old_store, &realization_plan, 1);
    assert_eq!(
        destination_claim.metadata.move_lineage,
        residual.metadata.move_lineage
    );
    assert_eq!(move_result.source.exposures[0].history, entitlement);
    let immutable_destination = destination_claim.metadata.encode().unwrap();
    let immutable_residual = residual.metadata.encode().unwrap();
    core.apply(None); // h19 gives the LCA its canonical18 certificate.

    let later_metadata = core
        .ledger
        .staking()
        .unwrap()
        .realized_entry_metadata(&later_pending.metadata)
        .unwrap()[0]
        .clone();
    let later_before = assets(&core, &later_metadata);
    let old_before = assets(&core, &exited.metadata);
    let dest_before = assets(&core, &destination_claim.metadata);
    let residual_before = assets(&core, &residual.metadata);
    let pre_stock = current_assets(&core);
    let pre_issued = core.ledger.issued();
    let source_key = core
        .ledger
        .staking()
        .unwrap()
        .authority_at(2)
        .unwrap()
        .into_iter()
        .find(|p| p.pool == source)
        .unwrap()
        .consensus;
    core.apply_signed_at(
        None,
        119,
        123,
        Some(SignedEvidence {
            case: "duplicate_vote",
            reference_height: 2,
            conflicting_height: 2,
            duplicate_consensus: Some(source_key),
        }),
        true,
    ); // h20
    let state = core.ledger.staking().unwrap();
    let first_event = state.serious_event(source).unwrap().clone();
    assert_eq!(first_event.attribution_height, 2);
    let assessment = state.monetary_assessment(source).unwrap();
    assert_eq!(assessment.basis, source_basis);
    assert_eq!(assessment.nominal.get(), source_basis.get() / 20);
    assert_eq!(assessment.collected, assessment.nominal);
    assert_eq!(assessment.debt, Units::ZERO);
    assert_eq!(
        state.serious_assessment(source),
        Some(SeriousAssessment::FullyCollected)
    );
    assert_eq!(state.locked_treasury(), assessment.collected);
    let funding = state.funding_record(20).unwrap();
    assert_eq!(
        current_assets(&core) + u128::from(state.locked_treasury().get()),
        pre_stock + u128::from(funding.reward_atoms) * u128::from(dpos::Q)
    );
    assert_eq!(
        core.ledger.issued() - pre_issued,
        u128::from(funding.reward_atoms)
    );
    assert!(assets(&core, &exited.metadata) < old_before);
    let source_reward = &funding.allocations[&source];
    let net_reward = source_reward.allocation_atoms * dpos::Q - source_reward.commission.get();
    // The positive source deduction rebases economic weights to owned assets.
    // This source has zero commission so its forecasting origins stay fixed;
    // destination/other pools still exercise independently priced commission.
    assert_eq!(source_reward.quote_backing, source_reward.quote_supply);
    let reward_backing = source_reward.quote_backing.get() + net_reward + source_reward.cost.get();
    let reward_supply = source_reward.quote_supply.get() + source_reward.minted.get();
    let later_quota_floor = (u128::from(later_before.get()) * u128::from(reward_backing)
        / u128::from(reward_supply)) as u64;
    let later_after = assets(&core, &later_metadata);
    assert!(
        (later_quota_floor..=later_quota_floor + 1).contains(&later_after.get()),
        "later owner pays no source debt and receives its exact quota plus at most one LR quantum"
    );
    let fixed_source = (
        assessment.basis,
        assessment.nominal,
        assessment.collected,
        assessment.debt,
    );
    let treasury_before_second = state.locked_treasury();
    core.apply_signed_at(
        None,
        120,
        123,
        Some(SignedEvidence {
            case: "light_client_attack",
            reference_height: 3,
            conflicting_height: 18,
            duplicate_consensus: None,
        }),
        false,
    ); // h21
    let state = core.ledger.staking().unwrap();
    assert_eq!(state.serious_event(source).unwrap(), &first_event);
    let source_after = state.monetary_assessment(source).unwrap();
    assert_eq!(
        (
            source_after.basis,
            source_after.nominal,
            source_after.collected,
            source_after.debt
        ),
        fixed_source
    );
    let second = state.serious_event(destination).unwrap();
    assert_ne!(second.identity, first_event.identity);
    assert_eq!(
        (second.reference_height, second.attribution_height),
        (3, 18)
    );
    assert!(second.category == EvidenceCategory::AttributableLightClientAttack);
    let destination_assessment = state.monetary_assessment(destination).unwrap();
    assert_eq!(destination_assessment.basis, destination_basis);
    assert_eq!(
        destination_assessment.nominal.get(),
        destination_basis.get() / 20
    );
    assert_eq!(
        destination_assessment.collected,
        destination_assessment.nominal
    );
    assert!(state.locked_treasury() > treasury_before_second);
    let total_collected = state
        .serious_events()
        .keys()
        .map(|pool| state.monetary_assessment(*pool).unwrap().collected.get())
        .sum::<u64>();
    assert_eq!(total_collected, state.locked_treasury().get());
    assert!(assets(&core, &destination_claim.metadata) < dest_before);
    assert!(assets(&core, &residual.metadata) <= residual_before);
    assert!(assets(&core, &destination_claim.metadata) > Units::ZERO);
    assert_eq!(
        claim(&mut old_store, &realization_plan, 0)
            .metadata
            .encode()
            .unwrap(),
        immutable_destination
    );
    assert_eq!(
        claim(&mut old_store, &realization_plan, 1)
            .metadata
            .encode()
            .unwrap(),
        immutable_residual
    );

    let later_realization =
        entry::entry_continuation(&core, later, later_pending, Action::RealizeEntry);
    let later_realized = commit(&mut core, &mut later_store, &later_realization); // h22
    let later_active = claim(&mut later_store, &later_realized, 0);
    assert!(assets(&core, &later_active.metadata).get() >= principal * dpos::Q);
    let later_exit = continuation(
        &core,
        later,
        later_active.clone(),
        Action::RequestExit,
        Some(later_active.metadata.units.units().unwrap().get()),
    );
    let later_request = commit(&mut core, &mut later_store, &later_exit); // h23
    let later_reserved = claim(&mut later_store, &later_request, 0);
    let later_exit_request = later_reserved.metadata.reservation;
    while core.ledger.height() < 27 {
        core.apply(None);
    }
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .result(later_reserved.metadata.reservation)
            .unwrap()
            .effective_height,
        27
    );
    core.complete_signed_handover();
    let realization = continuation(&core, later, later_reserved, Action::RealizeExit, None);
    let (plan, candidate) = prepare(&mut core, &mut later_store, &realization);
    core.apply_signed_at(Some(&candidate), 9 * 86400, 123, None, false); // h28
    confirm(&mut core, &mut later_store, &plan, &candidate);
    let later_exited = claim(&mut later_store, &plan, 0);
    assert_eq!(later_exited.metadata.target_lineage, later_exit_request);
    assert!(assets(&core, &later_exited.metadata).get() >= principal * dpos::Q);
    let reduced = assets(&core, &exited.metadata);
    assert!(reduced < old_exit_gross);
    let (old_atoms, old_carry) = finish_exit(&mut core, &mut old_store, old, exited); // h29/30
    let (later_atoms, later_carry) = finish_exit(&mut core, &mut later_store, later, later_exited); // h31/32
    assert_eq!(
        old_atoms * dpos::Q + old_carry.metadata.units.units().unwrap().get(),
        reduced.get()
    );
    assert!(later_atoms >= principal);
    let treasury = core.ledger.staking().unwrap().locked_treasury();
    core.apply_signed_at(
        None,
        9 * 86400 + 5,
        123,
        Some(SignedEvidence {
            case: "duplicate_vote",
            reference_height: 2,
            conflicting_height: 2,
            duplicate_consensus: Some(source_key),
        }),
        false,
    ); // h33
    assert_eq!(core.ledger.staking().unwrap().locked_treasury(), treasury);
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .serious_event(source)
            .unwrap(),
        &first_event
    );
    assert_eq!(core.proof_count, 13);
    assert_eq!(core.ledger.height(), 33);
    core.finish_signed();

    // Other owners' final operations also belong to each complete public scan.
    public_positions(&mut old_store, &mut core);
    public_positions(&mut later_store, &mut core);
    finish_archives(
        &root,
        &root.join("signed-public/blocks/commit-2.json"),
        &mut core,
        &mut old_store,
        &mut later_store,
        realization_plan.public().unwrap().outputs[1].0,
        21,
    );
    core.conservation();
    core.replay_and_reopen();
    assert!(
        core.writers
            .iter()
            .all(|w| !w.status().unwrap().signing_halted)
    );
    let state = core.ledger.staking().unwrap();
    let source_assessment = state.monetary_assessment(source).unwrap();
    let destination_assessment = state.monetary_assessment(destination).unwrap();
    let assessments = state
        .serious_events()
        .keys()
        .map(|pool| {
            let assessment = state.monetary_assessment(*pool).unwrap();
            serde_json::json!({
                "validator": hex::encode(pool),
                "basis": assessment.basis.get(),
                "nominal": assessment.nominal.get(),
                "collected": assessment.collected.get(),
                "shortfall": assessment.debt.get()
            })
        })
        .collect::<Vec<_>>();
    let report = serde_json::json!({
        "signed_blocks": 33,
        "genuine_claim_proofs": core.proof_count,
        "assessments": assessments,
        "source": {"basis": source_assessment.basis.get(), "nominal": source_assessment.nominal.get(), "collected": source_assessment.collected.get(), "shortfall": source_assessment.debt.get()},
        "destination": {"basis": destination_assessment.basis.get(), "nominal": destination_assessment.nominal.get(), "collected": destination_assessment.collected.get(), "shortfall": destination_assessment.debt.get()},
        "old_exit_gross_quanta": old_exit_gross.get(),
        "old_exit_net_quanta": reduced.get(),
        "old_payout_atoms": old_atoms,
        "old_carry_quanta": old_carry.metadata.units.units().unwrap().get(),
        "later_principal_atoms": principal,
        "later_payout_atoms": later_atoms,
        "later_carry_quanta": later_carry.metadata.units.units().unwrap().get(),
        "remaining_account_assets_quanta": current_assets(&core),
        "locked_treasury_quanta": treasury.get(),
        "retained_root": root,
        "live_activation": false,
        "provider_runs": 0
    });
    drop(later_store);
    drop(old_store);
    drop(core);
    assert!(
        started.elapsed() <= Duration::from_secs(1200),
        "component exceeded declared budget after safe owned cleanup"
    );
    eprintln!(
        "S07_P2_COMPONENT_PASS elapsed_ms={} {}",
        started.elapsed().as_millis(),
        report
    );
}

/// One solvent minority offender, one protected emitted entry, and two owner
/// continuations. This is a fresh COMPONENT history, not a rerun of P2 or a
/// claim of native/lost-device/provider qualification.
#[test]
#[ignore = "S07-P3 genuine tombstoned-source owner/archive boundary; 1200-second component budget"]
fn genuine_tombstoned_source_owner_continuation_and_archive() {
    let started = Instant::now();
    let parent = std::path::PathBuf::from(
        std::env::var("CEC_S07_P3_ROOT").expect("select a private fresh P3 component parent"),
    )
    .canonicalize()
    .unwrap();
    let root = parent.join(format!(
        "owner-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    eprintln!(
        "S07_P3 retained COMPONENT root={} budget_seconds=1200",
        root.display()
    );
    let mut old_seed = [0; 32];
    let mut later_seed = [0; 32];
    let mut operator_seed = [0; 32];
    for seed in [&mut old_seed, &mut later_seed, &mut operator_seed] {
        rand_core::OsRng.fill_bytes(seed);
    }
    let old = crate::nam_spending_secret(&old_seed).unwrap();
    let later = crate::nam_spending_secret(&later_seed).unwrap();
    let operator = crate::nam_spending_secret(&operator_seed).unwrap();
    let mut core = Core::new_s07_p3(&root, old, later, operator);
    let initial = core.initial.clone();
    let source = core.own_pool;
    let destination = core.foreign_pool;
    let mut old_store = fresh(&root.join("old"), &initial, old_seed);
    let mut later_store = fresh(&root.join("later"), &initial, later_seed);
    assert_eq!(initial.staking().unwrap().config().epoch_blocks(), 5);
    assert!(!initial.descriptor().network_admission_allowed());
    core.apply(None); // h1, canonical misconduct reference
    let source_basis = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(source)
        .unwrap()
        .backing;
    let entitlement = initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.pool == source && e.owner == owner(old) && e.role == Role::Delegation)
        .unwrap()
        .identity;
    let state = core.ledger.staking().unwrap();
    let adoption = Witness::adoption(
        state.binding(),
        state.checkpoint(),
        entitlement,
        old.field(),
        state.initial_metadata(entitlement).unwrap(),
        initial.descriptor().nam_context().identity(),
        FieldBytes::new(core.ledger.root()).unwrap(),
    )
    .unwrap();
    let adopted = commit(&mut core, &mut old_store, &adoption); // h2
    let original = claim(&mut old_store, &adopted, 0);

    let liquid = entry::append_genesis_note(&mut later_store, &initial, later);
    let principal = 20_000;
    let change = Opening::new(
        NATIVE,
        liquid.opening().unwrap().amount - principal,
        owner(later),
    )
    .unwrap();
    let (deposit, deposit_plan, _) = entry::funded_plan(
        &core,
        later,
        &liquid,
        source,
        Role::Delegation,
        principal,
        0,
        &change,
    );
    later_store.dpos_reserve(&deposit_plan).unwrap();
    let proving = Instant::now();
    let funded = Prover::new(initial.descriptor().nam_artifacts())
        .unwrap()
        .fund_claim(
            initial.descriptor().nam_context(),
            &core.proofs,
            &deposit,
            later_store.dpos_funding_witnesses(&deposit_plan).unwrap(),
            std::slice::from_ref(&change),
            0,
        )
        .unwrap();
    core.proof_count += 1;
    eprintln!("S07_P3 funded_prove_ms={}", proving.elapsed().as_millis());
    later_store
        .dpos_retain_candidate(&deposit_plan, &funded)
        .unwrap();
    core.apply(Some(&funded)); // h3, entry accepted before tombstone
    entry::confirm_funded(
        &mut core,
        &mut later_store,
        later,
        &deposit_plan,
        &funded,
        &change,
    );
    assert!(core.ledger.spends().contains_key(&liquid.nullifier));
    let later_pending = claim(&mut later_store, &deposit_plan, 0);
    core.apply(None); // h4
    core.apply(None); // h5 emits accepted entry for h7
    let promised = core.ledger.staking().unwrap().authority_at(7).unwrap();
    let initial_powers = core.ledger.staking().unwrap().authority_at(1).unwrap();
    let offender = initial_powers.iter().find(|p| p.pool == source).unwrap();
    assert!(
        u128::from(offender.power) * 3
            < initial_powers
                .iter()
                .map(|p| u128::from(p.power))
                .sum::<u128>()
    );
    let source_key = offender.consensus;
    core.apply_signed_at(
        None,
        105,
        123,
        Some(SignedEvidence {
            case: "duplicate_vote",
            reference_height: 2,
            conflicting_height: 2,
            duplicate_consensus: Some(source_key),
        }),
        false,
    ); // H=6
    let state = core.ledger.staking().unwrap();
    assert!(state.is_tombstoned(source));
    assert!(state.consensus_key_tombstoned(source_key));
    assert!(
        state.authority_at(7).unwrap() == promised,
        "H-1 emitted promise is immutable"
    );
    let assessment = state.monetary_assessment(source).unwrap().clone();
    assert_eq!(assessment.basis, source_basis);
    assert_eq!(assessment.collected, assessment.nominal);
    assert_eq!(assessment.debt, Units::ZERO);
    assert_eq!(state.locked_treasury(), assessment.collected);
    assert!(
        state
            .pending_entry_metadata(
                source,
                Role::Delegation,
                Units::from_atoms(1).unwrap(),
                [81; 32]
            )
            .is_err()
    );
    let treasury = state.locked_treasury();
    core.apply(None); // H+1=7, entry activates under its original emitted promise
    let protected = core
        .ledger
        .staking()
        .unwrap()
        .entry_result(deposit.statement.entitlement)
        .unwrap();
    assert_eq!(protected.effective_height, 7);
    assert!(protected.quote.is_some());
    core.apply(None); // H+2=8, source is inactive
    let state = core.ledger.staking().unwrap();
    assert_eq!(state.authority_at(8).unwrap().len(), 3);
    assert!(
        !state
            .authority_at(8)
            .unwrap()
            .iter()
            .any(|p| p.pool == source)
    );
    assert!(assets(&core, &original.metadata) > Units::ZERO);
    assert!(state.diagnostics_for(source).unwrap().backing > Units::ZERO);

    // A genuine owner authorizes a positive full move AFTER effective
    // exclusion. No operator owner secret is used in either continuation.
    let move_units = original.metadata.units;
    let movement = crate::dpos_move::prepare_dpos_move_request(
        state,
        old,
        original.clone(),
        move_units,
        destination,
        initial.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    let moved = commit(&mut core, &mut old_store, &movement); // h9
    assert_eq!(moved.public().unwrap().outputs.len(), 1);
    let move_reserved = claim(&mut old_store, &moved, 0);
    assert_eq!(move_reserved.metadata.units, original.metadata.units);
    let original_nf = original
        .nullifier(
            initial.staking().unwrap().binding(),
            dpos::Artifacts::profile(),
            old.field(),
        )
        .unwrap()
        .bytes();
    assert!(core.ledger.staking().unwrap().claim_spent(original_nf));
    assert!(
        crate::dpos_move::prepare_dpos_move_request(
            core.ledger.staking().unwrap(),
            later,
            original.clone(),
            original.metadata.units,
            destination,
            initial.descriptor().nam_context().identity(),
            core.ledger.root(),
        )
        .is_err(),
        "wrong owner cannot manufacture a source move"
    );

    let later_realization =
        entry::entry_continuation(&core, later, later_pending, Action::RealizeEntry);
    let later_realized = commit(&mut core, &mut later_store, &later_realization); // h10
    let later_active = claim(&mut later_store, &later_realized, 0);
    assert!(assets(&core, &later_active.metadata).get() >= principal * dpos::Q);
    while core.ledger.height() < 12 {
        core.apply(None);
    }
    let result = core
        .ledger
        .staking()
        .unwrap()
        .move_result(move_reserved.metadata.reservation)
        .unwrap();
    assert_eq!(result.effective_height, 12);
    assert!(result.quote.as_ref().unwrap().assets > Units::ZERO);
    let realization = crate::dpos_move::prepare_dpos_move_realization(
        core.ledger.staking().unwrap(),
        old,
        move_reserved,
        initial.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    let realized_move = commit(&mut core, &mut old_store, &realization); // h13
    let destination_claim = claim(&mut old_store, &realized_move, 0);
    assert_eq!(destination_claim.metadata.pool, destination);
    assert!(assets(&core, &destination_claim.metadata) > Units::ZERO);
    assert!(
        crate::dpos_move::prepare_dpos_move_request(
            core.ledger.staking().unwrap(),
            old,
            destination_claim.clone(),
            destination_claim.metadata.units,
            source,
            initial.descriptor().nam_context().identity(),
            core.ledger.root(),
        )
        .is_err(),
        "tombstoned destination rejects new owner movement"
    );

    // The independent later owner fully exits its protected entry from the
    // same tombstoned source. It owes none of the older owner's assessment.
    let later_principal_value = assets(&core, &later_active.metadata);
    assert!(later_principal_value.get() >= principal * dpos::Q);
    let exit = continuation(
        &core,
        later,
        later_active.clone(),
        Action::RequestExit,
        Some(later_active.metadata.units.units().unwrap().get()),
    );
    let exited = commit(&mut core, &mut later_store, &exit); // h14
    let reserved = claim(&mut later_store, &exited, 0);
    let request = reserved.metadata.reservation;
    while core.ledger.height() < 17 {
        core.apply(None);
    }
    let exit_effective_height = core
        .ledger
        .staking()
        .unwrap()
        .result(request)
        .unwrap()
        .effective_height;
    // Already inactive with no future backing promise: R01/30C.1.
    assert_eq!(exit_effective_height, 14);
    let final_exit = realize_exit(&mut core, &mut later_store, later, reserved); // h18
    assert_eq!(final_exit.metadata.target_lineage, request);
    assert!(assets(&core, &final_exit.metadata).get() >= principal * dpos::Q);
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .claim_spent(exit.statement.nullifiers[0].bytes())
    );
    assert!(
        !core.ledger.staking().unwrap().claim_spent(
            final_exit
                .nullifier(
                    initial.staking().unwrap().binding(),
                    dpos::Artifacts::profile(),
                    later.field(),
                )
                .unwrap()
                .bytes()
        )
    );
    core.apply(None); // h19 authenticates prior owner result and new surviving rewards
    core.finish_signed();
    public_positions(&mut old_store, &mut core);
    public_positions(&mut later_store, &mut core);
    finish_archives(
        &root,
        &root.join("signed-public/blocks/commit-2.json"),
        &mut core,
        &mut old_store,
        &mut later_store,
        destination_claim
            .commitment(
                initial.staking().unwrap().binding(),
                dpos::Artifacts::profile(),
            )
            .unwrap(),
        6,
    );
    core.conservation();
    core.replay_and_reopen();
    let state = core.ledger.staking().unwrap();
    assert!(state.is_tombstoned(source));
    assert_eq!(state.locked_treasury(), treasury);
    assert_eq!(state.monetary_assessment(source).unwrap().debt, Units::ZERO);
    assert!(
        state
            .authority_at(19)
            .unwrap()
            .iter()
            .all(|p| p.pool != source)
    );
    assert_eq!(core.proof_count, 7);
    assert_eq!(core.ledger.height(), 19);
    let report = serde_json::json!({
        "signed_component_blocks": 19, "genuine_owner_proofs": core.proof_count,
        "evidence_height": 6, "exclusion_height": 8,
        "protected_entry_effective_height": 7,
        "post_exclusion_move_effective_height": 12,
        "later_owner_exit_effective_height": exit_effective_height,
        "later_principal_atoms": principal,
        "later_exit_quanta": assets(&core, &final_exit.metadata).get(),
        "move_shape": "full",
        "nominal_quanta": assessment.nominal.get(), "collected_quanta": assessment.collected.get(),
        "debt_quanta": state.monetary_assessment(source).unwrap().debt.get(),
        "live_native_runs": 0, "provider_runs": 0, "lost_device_requalification": false,
        "retained_root": root,
    });
    drop(later_store);
    drop(old_store);
    drop(core);
    assert!(
        started.elapsed() <= Duration::from_secs(1200),
        "component exceeded budget after owned cleanup"
    );
    eprintln!(
        "S07_P3_OWNER_COMPONENT_PASS elapsed_ms={} {}",
        started.elapsed().as_millis(),
        report
    );
}

#[test]
#[ignore = "S07-P4 queued-authority admission, signed owner/replay boundary; 600-second component budget"]
fn genuine_queued_security_move_admission_and_positive_completion() {
    let started = Instant::now();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/s07-p4");
    let root = parent.canonicalize().unwrap().join(format!(
        "owner-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    eprintln!(
        "S07_P4 retained COMPONENT root={} budget_seconds=600",
        root.display()
    );
    let mut seeds = [[0; 32]; 3];
    for seed in &mut seeds {
        rand_core::OsRng.fill_bytes(seed);
    }
    let [old, later, operator] = seeds.map(|seed| crate::nam_spending_secret(&seed).unwrap());
    let initialization = Instant::now();
    let mut core = Core::new_s07_p4(&root, old, later, operator);
    eprintln!(
        "S07_P4 genesis_initialization_ms={}",
        initialization.elapsed().as_millis()
    );
    let initial = core.initial.clone();
    let source = core.own_pool;
    let destination = core.foreign_pool;
    let mut store = fresh(&root.join("old"), &initial, seeds[0]);
    assert_eq!(initial.staking().unwrap().config().epoch_blocks(), 5);
    assert!(!initial.descriptor().network_admission_allowed());
    core.apply(None); // H1: signed historical offense basis, before rewards
    let entitlement = initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.pool == source && e.owner == owner(old) && e.role == Role::Delegation)
        .unwrap()
        .identity;
    let state = core.ledger.staking().unwrap();
    let adoption = Witness::adoption(
        state.binding(),
        state.checkpoint(),
        entitlement,
        old.field(),
        state.initial_metadata(entitlement).unwrap(),
        initial.descriptor().nam_context().identity(),
        FieldBytes::new(core.ledger.root()).unwrap(),
    )
    .unwrap();
    let adopted = commit(&mut core, &mut store, &adoption); // H2
    let original = claim(&mut store, &adopted, 0);
    let movement = crate::dpos_move::prepare_dpos_move_request(
        core.ledger.staking().unwrap(),
        old,
        original.clone(),
        Units::new(1053).unwrap(),
        destination,
        initial.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    assert!(
        crate::dpos_move::prepare_dpos_move_request(
            core.ledger.staking().unwrap(),
            later,
            original.clone(),
            Units::new(1053).unwrap(),
            destination,
            initial.descriptor().nam_context().identity(),
            core.ledger.root(),
        )
        .is_err()
    );
    let small = commit(&mut core, &mut store, &movement); // H3: genuine authorization
    let active = claim(&mut store, &small, 0);
    let pending = claim(&mut store, &small, 1);
    let key = core
        .ledger
        .staking()
        .unwrap()
        .authority_at(1)
        .unwrap()
        .into_iter()
        .find(|p| p.pool == source)
        .unwrap()
        .consensus;
    core.apply_signed_at(
        None,
        103,
        123,
        Some(SignedEvidence {
            case: "duplicate_vote",
            reference_height: 1,
            conflicting_height: 1,
            duplicate_consensus: Some(key),
        }),
        false,
    ); // H-1=4, genuine first lifetime event; correction due H6
    let state = core.ledger.staking().unwrap();
    assert!(state.is_tombstoned(source));
    assert_eq!(state.authority_at(5).unwrap().len(), 4);
    let h6 = state.authority_at(6).unwrap();
    assert_eq!(h6.len(), 3);
    let treasury = state.locked_treasury();
    let assessment = state.monetary_assessment(source).unwrap();
    assert_eq!(assessment.nominal, treasury);
    assert_eq!(assessment.collected, treasury);
    assert_eq!(assessment.debt, Units::ZERO);
    core.apply_signed_at(None, 104, 123, None, true); // changed H5 Stage/reopen/exact retry
    let state = core.ledger.staking().unwrap();
    let result = state.move_result(pending.metadata.reservation).unwrap();
    assert_eq!(result.effective_height, 5);
    assert!(result.quote.is_none()); // refusal is BEFORE emission, retaining source rights
    assert!(state.authority_at(6).unwrap() == h6);
    assert_eq!(state.locked_treasury(), treasury);
    eprintln!(
        "S07_P4 signed_H5 source_assets={} destination_backing={} destination_supply={} treasury={}",
        state.owned_assets(&pending.metadata).unwrap().get(),
        state.pool_for(destination).unwrap().backing.get(),
        state.pool_for(destination).unwrap().supply.get(),
        treasury.get()
    );
    core.apply(None); // H6: redistributed ordinary reward
    let state = core.ledger.staking().unwrap();
    let target = state.pool_for(destination).unwrap();
    let x = state.owned_assets(&pending.metadata).unwrap();
    assert_eq!(
        u128::from(x.get()) * u128::from(target.supply.get()) / u128::from(target.backing.get()),
        0
    );
    eprintln!(
        "S07_P4 signed_H6 source_assets={} destination_backing={} destination_supply={} hypothetical_units=0",
        x.get(),
        target.backing.get(),
        target.supply.get()
    );
    let return_witness = crate::dpos_move::prepare_dpos_move_realization(
        state,
        old,
        pending,
        initial.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    let returned = commit(&mut core, &mut store, &return_witness); // H7
    let returned_claim = claim(&mut store, &returned, 0);
    assert_eq!(returned_claim.metadata.pool, source);
    assert_eq!(returned_claim.metadata.units, Units::new(1053).unwrap());
    assert_eq!(returned_claim.metadata.class, Class::Active);
    assert_eq!(assets(&core, &returned_claim.metadata), x);

    let positive = crate::dpos_move::prepare_dpos_move_request(
        core.ledger.staking().unwrap(),
        old,
        active.clone(),
        active.metadata.units,
        destination,
        initial.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    let positive_plan = commit(&mut core, &mut store, &positive); // H8
    let positive_pending = claim(&mut store, &positive_plan, 0);
    while core.ledger.height() < 11 {
        core.apply(None);
    }
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .move_result(positive_pending.metadata.reservation)
            .is_none()
    );
    core.apply(None); // E12: emitted nonzero move executes
    let result = core
        .ledger
        .staking()
        .unwrap()
        .move_result(positive_pending.metadata.reservation)
        .unwrap()
        .clone();
    let quote = result.quote.as_ref().unwrap().clone();
    assert_eq!(result.effective_height, 12);
    assert!(quote.assets > Units::ZERO && quote.destination_units > Units::ZERO);
    assert_eq!(
        quote.cost.checked_add(quote.residual).unwrap(),
        quote.assets
    );
    let activation = core
        .ledger
        .staking()
        .unwrap()
        .move_activation(result.request)
        .unwrap()
        .unwrap();
    assert_eq!(
        activation.maturity_seconds,
        u128::from(
            activation.effective_seconds + 604800 + u64::from(activation.effective_nanos > 0)
        )
    );
    let realization = crate::dpos_move::prepare_dpos_move_realization(
        core.ledger.staking().unwrap(),
        old,
        positive_pending,
        initial.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    let realized = commit(&mut core, &mut store, &realization); // H13, exact same owner
    let destination_claim = claim(&mut store, &realized, 0);
    assert_eq!(destination_claim.metadata.pool, destination);
    assert_eq!(destination_claim.metadata.units, quote.destination_units);
    assert!(assets(&core, &destination_claim.metadata) > Units::ZERO);
    core.apply(None); // H14 authenticates follow-on history
    public_positions(&mut store, &mut core);
    assert_eq!(core.ledger.staking().unwrap().locked_treasury(), treasury);
    assert!(core.ledger.staking().unwrap().terminal_halt().is_none());
    assert_eq!(
        core.ledger.staking().unwrap().funded_subsidy_atoms(),
        14 * 4_000_000
    );
    core.finish_signed();
    let replay = Instant::now();
    core.replay_and_reopen();
    let replay_ms = replay.elapsed().as_millis();
    let archived = Instant::now();
    let recovered = import(&root, "p4-final", &mut store, &mut core);
    let archive_ms = archived.elapsed().as_millis();
    let summary = serde_json::json!({
        "signed_blocks":14, "genuine_owner_proofs":core.proof_count,
        "refused_before_emission":5, "interrupted_height":5,
        "positive_move_effective":12, "X":quote.assets.get(), "v":quote.destination_units.get(),
        "C":quote.cost.get(), "R":quote.residual.get(), "treasury":treasury.get(),
        "replay_reopen_ms":replay_ms, "archive_ms":archive_ms, "elapsed_ms":started.elapsed().as_millis(),
        "scope":"component; queued-authority correction only; general net-origin invariant inconclusive"
    });
    fs::write(
        root.join("p4-result.json"),
        serde_json::to_vec_pretty(&summary).unwrap(),
    )
    .unwrap();
    eprintln!("S07_P4_COMPONENT_PASS {summary}");
    drop(recovered);
    drop(store);
    drop(core);
    assert!(started.elapsed() < Duration::from_secs(600));
}

/// P5's positive-book eligibility case only: genuine prior owner authorization,
/// first destination evidence at H+1, immutable E authority and owner realization.
/// No sender/provider/archive campaign or zero-book policy is exercised here.
#[cfg(feature = "local-fault-tests")]
#[test]
#[ignore = "S07-P5 fresh offline signed component; 600-second budget"]
fn s07_p5_genuine_destination_exclusion_after_emission() {
    let started = Instant::now();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/s07-p5");
    let root = parent.canonicalize().unwrap().join(format!(
        "eligibility-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    eprintln!(
        "S07_P5 retained COMPONENT root={} budget_seconds=600",
        root.display()
    );
    let mut seeds = [[0; 32]; 3];
    for seed in &mut seeds {
        rand_core::OsRng.fill_bytes(seed);
    }
    let [old, later, operator] = seeds.map(|seed| crate::nam_spending_secret(&seed).unwrap());
    let mut core = Core::new_s07_p3(&root, old, later, operator);
    let initial = core.initial.clone();
    let source = core.own_pool;
    let destination = core.foreign_pool;
    let mut store = fresh(&root.join("owner"), &initial, seeds[0]);
    assert_eq!(initial.staking().unwrap().config().epoch_blocks(), 5);
    assert!(!initial.descriptor().network_admission_allowed());
    core.apply(None); // H1: authenticated historical destination basis.
    let entitlement = initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.pool == source && e.owner == owner(old) && e.role == Role::Delegation)
        .unwrap()
        .identity;
    let state = core.ledger.staking().unwrap();
    let adoption = Witness::adoption(
        state.binding(),
        state.checkpoint(),
        entitlement,
        old.field(),
        state.initial_metadata(entitlement).unwrap(),
        initial.descriptor().nam_context().identity(),
        FieldBytes::new(core.ledger.root()).unwrap(),
    )
    .unwrap();
    let adopted = commit(&mut core, &mut store, &adoption); // H2.
    let original = claim(&mut store, &adopted, 0);
    let movement = crate::dpos_move::prepare_dpos_move_request(
        core.ledger.staking().unwrap(),
        old,
        original.clone(),
        original.metadata.units,
        destination,
        initial.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    let requested = commit(&mut core, &mut store, &movement); // H3.
    let pending = claim(&mut store, &requested, 0);
    core.apply(None); // H4.
    core.apply(None); // H5: actual projection/emission for E7.
    let state = core.ledger.staking().unwrap();
    assert!(state.move_result(pending.metadata.reservation).is_none());
    let promised = state.authority_at(7).unwrap();
    assert!(promised.iter().any(|p| p.pool == destination));
    let key = state
        .authority_at(1)
        .unwrap()
        .into_iter()
        .find(|p| p.pool == destination)
        .unwrap()
        .consensus;
    let h_assets = assets(&core, &pending.metadata);
    core.apply_signed_at(
        None,
        105,
        123,
        Some(SignedEvidence {
            case: "duplicate_vote",
            reference_height: 1,
            conflicting_height: 1,
            duplicate_consensus: Some(key),
        }),
        false,
    ); // H+1=6; first destination event, correction for E+1=8.
    let state = core.ledger.staking().unwrap();
    assert!(state.is_tombstoned(destination) && state.consensus_key_tombstoned(key));
    assert!(state.authority_at(7).unwrap() == promised);
    assert!(
        !state
            .authority_at(8)
            .unwrap()
            .iter()
            .any(|p| p.pool == destination)
    );
    assert!(
        state
            .requested_move_metadata(
                &original.metadata,
                original.metadata.units,
                destination,
                [213; 32],
            )
            .is_err()
    ); // Prospective admission, separate from the emitted request.
    let before_e = state.pool_for(destination).unwrap();
    let x = assets(&core, &pending.metadata);
    assert!(x > Units::ZERO && before_e.backing > Units::ZERO && before_e.supply > Units::ZERO);
    let assessment = state.monetary_assessment(destination).unwrap();
    assert_eq!(assessment.debt, Units::ZERO);
    let treasury = state.locked_treasury();
    assert_eq!(treasury, assessment.collected);
    core.apply_signed_at(None, 106, 123, None, true); // E7, Stage/reopen/exact retry.
    let state = core.ledger.staking().unwrap();
    let result = state
        .move_result(pending.metadata.reservation)
        .unwrap()
        .clone();
    let quote = result.quote.as_ref().unwrap().clone();
    assert_eq!(result.effective_height, 7);
    assert_eq!(quote.assets, x);
    assert!(quote.destination_units > Units::ZERO);
    assert_eq!(quote.cost.checked_add(quote.residual).unwrap(), x);
    let activation = core
        .ledger
        .staking()
        .unwrap()
        .move_activation(result.request)
        .unwrap()
        .unwrap();
    assert_eq!(
        activation.maturity_seconds,
        u128::from(
            activation.effective_seconds + 604800 + u64::from(activation.effective_nanos > 0)
        )
    );
    assert!(state.authority_at(7).unwrap() == promised);
    let outputs = state.realized_move_metadata(&pending.metadata).unwrap();
    let earned_at_e = state.owned_assets(&outputs[0]).unwrap();
    let realization = crate::dpos_move::prepare_dpos_move_realization(
        state,
        old,
        pending,
        initial.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    let realized = commit(&mut core, &mut store, &realization); // H8, after removal.
    let destination_claim = claim(&mut store, &realized, 0);
    assert!(destination_claim.metadata == outputs[0]);
    assert_eq!(assets(&core, &destination_claim.metadata), earned_at_e);
    assert!(earned_at_e >= quote.cost);
    let state = core.ledger.staking().unwrap();
    assert!(
        !state
            .authority_at(8)
            .unwrap()
            .iter()
            .any(|p| p.pool == destination)
    );
    assert_eq!(state.locked_treasury(), treasury);
    assert!(state.terminal_halt().is_none());
    core.apply(None); // H9: authenticates realization and another removed reward height.
    assert_eq!(assets(&core, &destination_claim.metadata), earned_at_e);
    core.finish_signed();
    let replay = Instant::now();
    core.replay_and_reopen();
    public_positions(&mut store, &mut core);
    let report = serde_json::json!({
        "scope":"positive-book prior emitted obligation; offline component, no provider/archive campaign",
        "H":5,"E":7,"event_height":6,"removal_height":8,"realization_height":8,
        "signed_blocks":9,"genuine_owner_proofs":core.proof_count,"stage_retry_height":7,
        "X_H":h_assets.get(),"X_E":x.get(),"B_before_E":before_e.backing.get(),
        "S_before_E":before_e.supply.get(),"v":quote.destination_units.get(),
        "C":quote.cost.get(),"R":quote.residual.get(),"earned_at_E":earned_at_e.get(),
        "treasury":treasury.get(),"ordinary_payout":false,
        "replay_reopen_ms":replay.elapsed().as_millis(),"elapsed_ms":started.elapsed().as_millis()
    });
    fs::write(
        root.join("p5-result.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
    eprintln!("S07_P5_ELIGIBILITY_COMPONENT_PASS {report}");
    drop(store);
    drop(core);
    assert!(started.elapsed() < Duration::from_secs(600));
}

/// Fresh current-context QN01 join. The historical failed witness above stays retained.
#[cfg(all(
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
#[test]
#[ignore = "QN01 explicitly authorized fresh root only; no routine run or retained signer restart"]
fn qn01_genuine_emitted_completion_owner_and_archive() {
    const PRINCIPAL: u64 = 49_000_000_000_000;
    const FEE: u64 = 100_000_000_000_000;
    const SELECTED: u64 = 4_100_000_000_000;
    let started = Instant::now();
    let root = qn_sender::fresh_root();
    eprintln!(
        "S07_QN01 retained COMPONENT root={} budget_seconds=600",
        root.display()
    );
    let mut seeds = [[0; 32]; 3];
    for seed in &mut seeds {
        rand_core::OsRng.fill_bytes(seed);
    }
    let [old, later, operator] = seeds.map(|s| crate::nam_spending_secret(&s).unwrap());
    let init = Instant::now();
    let mut core = Core::new_s07_p4_fee(&root, old, later, operator);
    eprintln!(
        "S07_QN01 genesis_initialization_ms={}",
        init.elapsed().as_millis()
    );
    let initial = core.initial.clone();
    assert_eq!(initial.staking().unwrap().config().epoch_blocks(), 5);
    assert!(!initial.descriptor().network_admission_allowed());
    let state = initial.staking().unwrap();
    let source = state
        .pool_ids()
        .into_iter()
        .find(|p| state.commission_rate(*p).unwrap() == 1_000_000)
        .unwrap();
    let destination = state
        .pool_ids()
        .into_iter()
        .find(|p| *p != core.own_pool && state.commission_rate(*p).unwrap() == 0)
        .unwrap();
    let mut sender = qn_sender::Sender::new(&core, &root.join("later"), seeds[1]);
    // Consume this selected attempt before its first signed block. A retained
    // root cannot be reopened; any replacement requires its own authorization.
    qn_sender::private(
        &root.join("first-signing.json"),
        &serde_json::to_vec(&serde_json::json!({
            "first_height":1,"genesis":hex::encode(initial.genesis_hash()),
            "initial_state":hex::encode(initial.state_hash()),
            "unix_nanos":SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos().to_string()
        })).unwrap(),
    );
    eprintln!("S07_QN01_SIGNING_BEGINS root={}", root.display());
    core.apply(None); // H1 establishes the signed prefix for the funded proof.
    let liquid = sender
        .wallet
        .store
        .nam_notes(None, 16)
        .unwrap()
        .into_iter()
        .find(|n| n.opening().unwrap().amount == 149_999_599_999_999)
        .unwrap();
    assert_eq!(
        liquid.opening().unwrap().amount,
        150_000_000_000_000 - 1 - 400_000_000
    );
    let change = Opening::new(
        NATIVE,
        liquid.opening().unwrap().amount - PRINCIPAL,
        owner(later),
    )
    .unwrap();
    let (deposit, plan, _) = entry::funded_plan(
        &core,
        later,
        &liquid,
        source,
        Role::Delegation,
        PRINCIPAL,
        0,
        &change,
    );
    sender.wallet.store.dpos_reserve(&plan).unwrap();
    let prover = Prover::new(initial.descriptor().nam_artifacts()).unwrap();
    let funded = prover
        .fund_claim(
            initial.descriptor().nam_context(),
            &core.proofs,
            &deposit,
            sender.wallet.store.dpos_funding_witnesses(&plan).unwrap(),
            std::slice::from_ref(&change),
            0,
        )
        .unwrap();
    core.proof_count += 1;
    sender
        .wallet
        .store
        .dpos_retain_candidate(&plan, &funded)
        .unwrap();
    core.apply(Some(&funded)); // H2; entry emits H5, takes effect E7.
    let change_note = entry::confirm_funded(
        &mut core,
        &mut sender.wallet.store,
        later,
        &plan,
        &funded,
        &change,
    );
    let pending_entry = claim(&mut sender.wallet.store, &plan, 0);
    let mut incumbent_store = fresh(&root.join("incumbent"), &initial, seeds[2]);
    let entitlement = initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.pool == destination && e.owner == owner(operator) && e.role == Role::SelfBond)
        .unwrap()
        .identity;
    let state = core.ledger.staking().unwrap();
    let adoption = Witness::adoption(
        state.binding(),
        state.checkpoint(),
        entitlement,
        operator.field(),
        state.initial_metadata(entitlement).unwrap(),
        initial.descriptor().nam_context().identity(),
        FieldBytes::new(core.ledger.root()).unwrap(),
    )
    .unwrap();
    let adopted = commit(&mut core, &mut incumbent_store, &adoption); // H3, before normalization.
    let incumbent = claim(&mut incumbent_store, &adopted, 0);
    let incumbent_metadata = incumbent.metadata.clone();
    while core.ledger.height() < 5 {
        core.apply(None);
    }
    let promised_entry = core.ledger.staking().unwrap().authority_at(7).unwrap();
    sender.bootstrap(&core);
    sender.checkpoint_h5(&core, &change_note, FEE);
    let (fee_payment, remaining) = sender.payment(&core, &change_note, FEE);
    core.proof_count += 1;
    core.apply(Some(&fee_payment)); // H6: funded ordinary fee, old authority.
    assert!(core.ledger.spends().contains_key(&change_note.nullifier));
    assert_eq!(
        core.ledger.staking().unwrap().funded_fee_atoms(),
        u128::from(FEE)
    );
    core.apply(None); // E7 entry uses the already emitted H5 authority.
    assert!(core.ledger.staking().unwrap().authority_at(7).unwrap() == promised_entry);
    sender = sender.confirm_and_reopen(&core, &change_note, &remaining);
    let realize = entry::entry_continuation(&core, later, pending_entry, Action::RealizeEntry);
    let realized = commit(&mut core, &mut sender.wallet.store, &realize); // H8
    let active = claim(&mut sender.wallet.store, &realized, 0);
    assert_eq!(assets(&core, &active.metadata), active.metadata.units);
    let movement = crate::dpos_move::prepare_dpos_move_request(
        core.ledger.staking().unwrap(),
        later,
        active.clone(),
        Units::new(SELECTED).unwrap(),
        destination,
        initial.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    assert!(
        crate::dpos_move::prepare_dpos_move_request(
            core.ledger.staking().unwrap(),
            old,
            active,
            Units::new(SELECTED).unwrap(),
            destination,
            initial.descriptor().nam_context().identity(),
            core.ledger.root()
        )
        .is_err()
    );
    let moved = commit(&mut core, &mut sender.wallet.store, &movement); // H9; same owner proof.
    let pending = claim(&mut sender.wallet.store, &moved, 1);
    core.apply(None); // H10: the request actually emits for E12.
    let state = core.ledger.staking().unwrap();
    let (effective, quote) = state
        .s07_component_emitted_move(pending.metadata.reservation)
        .unwrap();
    assert_eq!(effective, 12);
    assert_eq!(quote.destination_units.get(), 1);
    assert_eq!(quote.assets.get(), SELECTED);
    let promised_move = state.authority_at(12).unwrap();
    let powers = state.authority_at(11).unwrap();
    let power_sum: u128 = powers.iter().map(|p| u128::from(p.power)).sum();
    let p_dest = u128::from(powers.iter().find(|p| p.pool == destination).unwrap().power);
    let total = state
        .pool_ids()
        .iter()
        .map(|p| {
            let d = state.diagnostics_for(*p).unwrap();
            [d.backing, d.held_reserve, d.commission_reserve, d.unbonded]
                .iter()
                .map(|u| u128::from(u.get()))
                .sum::<u128>()
        })
        .sum::<u128>()
        + u128::from(state.locked_treasury().get());
    let gross = (u128::from(dpos::MAX) - total) / u128::from(dpos::Q);
    let k = (u128::from(quote.destination_backing.get())
        + (gross * p_dest).div_ceil(power_sum) * u128::from(dpos::Q))
    .div_ceil(u128::from(quote.destination_supply.get()));
    assert!(u128::from(SELECTED) >= k);
    let reserved = state.diagnostics().reserved_slots;
    assert!(reserved > 0);
    eprintln!(
        "S07_QN01 emitted H=10 E={effective} K={k} selected={SELECTED} reserved={reserved} quote={quote:?}"
    );
    let key = state
        .authority_at(8)
        .unwrap()
        .iter()
        .find(|p| p.pool == source)
        .unwrap()
        .consensus;
    core.apply_signed_at(
        None,
        110,
        123,
        Some(SignedEvidence {
            case: "duplicate_vote",
            reference_height: 8,
            conflicting_height: 8,
            duplicate_consensus: Some(key),
        }),
        false,
    ); // H11: first lifetime event, basis includes effective entry.
    let state = core.ledger.staking().unwrap();
    assert!(state.authority_at(12).unwrap() == promised_move);
    assert_eq!(state.authority_at(12).unwrap().len(), 4);
    assert_eq!(state.authority_at(13).unwrap().len(), 3);
    assert!(state.terminal_halt().is_none());
    let x = state.owned_assets(&pending.metadata).unwrap();
    let target = state.pool_for(destination).unwrap();
    let numerator = u128::from(x.get()) * u128::from(target.supply.get());
    assert!(target.backing > Units::ZERO && target.supply > Units::ZERO && x > Units::ZERO);
    assert!(numerator < u128::from(target.backing.get()));
    let assessment = state.monetary_assessment(source).unwrap();
    assert_eq!(assessment.nominal, assessment.collected);
    assert_eq!(assessment.debt, Units::ZERO);
    assert_eq!(state.locked_treasury(), assessment.collected);
    let treasury = state.locked_treasury();
    // One interruption after staged combined normalization/conversion, followed
    // by the fixture's same-store reopen and exact original signed-input retry.
    core.apply_signed_at(None, 111, 123, None, true); // E12
    let result = core
        .ledger
        .staking()
        .unwrap()
        .move_result(pending.metadata.reservation)
        .unwrap()
        .clone();
    assert!(result.source == pending.metadata);
    let normalized = result.quote.as_ref().unwrap().clone();
    assert_eq!(result.effective_height, 12);
    assert_eq!(
        (
            normalized.assets,
            normalized.destination_units,
            normalized.cost,
            normalized.residual
        ),
        (x, x, x, Units::ZERO)
    );
    assert_eq!(normalized.destination_backing, target.backing);
    assert_eq!(normalized.destination_supply, target.backing);
    assert!(core.ledger.staking().unwrap().authority_at(12).unwrap() == promised_move);
    assert_eq!(core.ledger.staking().unwrap().locked_treasury(), treasury);
    assert!(incumbent.metadata == incumbent_metadata);
    let realization = crate::dpos_move::prepare_dpos_move_realization(
        core.ledger.staking().unwrap(),
        later,
        pending,
        initial.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    let realized = commit(&mut core, &mut sender.wallet.store, &realization); // H13
    let destination_claim = claim(&mut sender.wallet.store, &realized, 0);
    assert!(destination_claim.owner() == owner(later));
    assert_eq!(destination_claim.metadata.pool, destination);
    assert_eq!(destination_claim.metadata.units, x);
    assert_eq!(
        destination_claim.metadata.move_lineage,
        result.identity().unwrap()
    );
    assert!(assets(&core, &destination_claim.metadata) > Units::ZERO);
    // A real incumbent proof opens the unchanged old private claim after QN01.
    let split = crate::dpos_owner::continuation_witness(
        core.ledger.staking().unwrap(),
        operator,
        vec![incumbent],
        Action::Split,
        Some(incumbent_metadata.units.get() / 2),
        initial.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    let split_plan = commit(&mut core, &mut incumbent_store, &split); // H14
    let left = claim(&mut incumbent_store, &split_plan, 0);
    let right = claim(&mut incumbent_store, &split_plan, 1);
    assert_eq!(
        left.metadata
            .units
            .checked_add(right.metadata.units)
            .unwrap(),
        incumbent_metadata.units
    );
    assert_eq!(left.metadata.exposures[0].history, entitlement);
    assert_eq!(right.metadata.exposures[0].history, entitlement);
    let whole = assets(&core, &incumbent_metadata);
    let parts = assets(&core, &left.metadata)
        .checked_add(assets(&core, &right.metadata))
        .unwrap();
    assert!(parts <= whole && whole.get() - parts.get() <= 1);
    core.apply(None); // H15: subsequent ordinary reward/commission and public follow-on.
    let state = core.ledger.staking().unwrap();
    let funding = state.funding_record(15).unwrap();
    assert_eq!(
        funding
            .allocations
            .values()
            .map(|a| a.allocation_atoms)
            .sum::<u64>(),
        4_000_000
    );
    assert!(
        funding
            .allocations
            .values()
            .any(|a| a.commission > Units::ZERO && a.minted > Units::ZERO)
    );
    assert_eq!(state.locked_treasury(), treasury);
    assert_eq!(state.monetary_assessment(source).unwrap().debt, Units::ZERO);
    assert!(state.terminal_halt().is_none());
    let commission_rows = funding.allocations.iter().map(|(pool, a)| {
        let d = state.diagnostics_for(*pool).unwrap();
        assert_eq!(a.reserve_before.checked_add(a.commission).unwrap(), a.cost.checked_add(d.commission_reserve).unwrap());
        assert!(a.minted <= a.cost);
        serde_json::json!({"pool":hex::encode(pool),"gross_atoms":a.allocation_atoms,
            "commission":a.commission.get(),"minted":a.minted.get(),"cost":a.cost.get(),"reserve":d.commission_reserve.get()})
    }).collect::<Vec<_>>();
    core.conservation();
    core.finish_signed();
    fs::write(root.join("financial-result.json"), serde_json::to_vec_pretty(&serde_json::json!({
        "height":15,"profile":hex::encode(initial.staking().unwrap().config().local_profile),
        "proof_profile":hex::encode(dpos::Artifacts::profile()),
        "state_hash":hex::encode(core.ledger.state_hash()),"X":x.get(),"B":target.backing.get(),"S":target.supply.get(),
        "v":normalized.destination_units.get(),"C":normalized.cost.get(),"R":normalized.residual.get(),
        "source_basis":assessment.basis.get(),"collected":assessment.collected.get(),"treasury":treasury.get(),
        "incumbent_whole":whole.get(),"incumbent_parts":parts.get(),"reward_commission":commission_rows
    })).unwrap()).unwrap();
    public_positions(&mut sender.wallet.store, &mut core);
    public_positions(&mut incumbent_store, &mut core);
    let replay = Instant::now();
    core.replay_and_reopen();
    let replay_ms = replay.elapsed().as_millis();
    let archive = Instant::now();
    sender.complete_archive(&core);
    let incumbent_recovered = import(&root, "qn01-incumbent", &mut incumbent_store, &mut core);
    let archive_ms = archive.elapsed().as_millis();
    let report = serde_json::json!({"scope":"QN01 positive-backed component; quantized, not lossless", "H":10,"E":12,
        "signed_blocks":15,"proofs":core.proof_count,"K":k,"u":SELECTED,
        "X":x.get(),"B":target.backing.get(),"S":target.supply.get(),"normalized_S":normalized.destination_supply.get(),"v":normalized.destination_units.get(),"C":normalized.cost.get(),"R":normalized.residual.get(),
        "basis":assessment.basis.get(),"nominal":assessment.nominal.get(),"collected":assessment.collected.get(),
        "debt":assessment.debt.get(),"reserved_slots":reserved,"interrupted_height":12,"replay_ms":replay_ms,"archive_ms":archive_ms,"elapsed_ms":started.elapsed().as_millis()});
    fs::write(
        root.join("result.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
    eprintln!("S07_QN01_COMPONENT {report}");
    drop(incumbent_recovered);

    drop(incumbent_store);
    drop(sender);
    drop(core);
    assert!(started.elapsed() < Duration::from_secs(600));
}

/// Diagnostic continuation of the one QN01 financial history. This does not
/// manufacture a missing ordinary sender intent or recover a lost opening.
#[cfg(feature = "local-fault-tests")]
#[test]
#[ignore = "QN01 retained H15 observation only; zero new financial actions"]
fn qn01_retained_financial_and_archive_observation_only() {
    use pndr_recovery::DposRecoveryView;
    let started = Instant::now();
    let source = std::path::PathBuf::from(std::env::var("CEC_QN01_OBSERVE_SOURCE").unwrap())
        .canonicalize()
        .unwrap();
    let root = source.parent().unwrap().join(format!(
        "qn01-observation-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let saved: serde_json::Value =
        serde_json::from_slice(&fs::read(source.join("financial-result.json")).unwrap()).unwrap();
    let mut core = Core::observe_s07_qn01(&source, &root);
    assert_eq!(core.ledger.height(), 15);
    assert_eq!(
        hex::encode(core.ledger.state_hash()),
        saved["state_hash"].as_str().unwrap()
    );
    assert_eq!(core.proof_count, 0);
    assert!(core.writers.is_empty());
    let initial = core.initial.clone();
    copy_observation_wallet(&source.join("later"), &root.join("later"));
    copy_observation_wallet(&source.join("incumbent"), &root.join("incumbent"));
    let mut later = from_engine(
        IndexedStore::component_reopen(&root.join("later"), context(&initial), [51; 32]).unwrap(),
    );
    let mut incumbent = from_engine(
        IndexedStore::component_reopen(&root.join("incumbent"), context(&initial), [51; 32])
            .unwrap(),
    );
    public_positions(&mut later, &mut core);
    public_positions(&mut incumbent, &mut core);
    later.audit_dpos_owner().unwrap();
    let mut fee = None;
    for index in 0..core.payment_count().unwrap() {
        let row = core.payment(index).unwrap();
        if row.height == 6 {
            fee = Some(Candidate::decode(&row.payment).unwrap());
        }
    }
    let fee = fee.unwrap();
    let tx = fee.identity().unwrap();
    assert_eq!(fee.body.fee, 100_000_000_000_000);
    assert!(later.operation(&tx).unwrap().is_none());
    assert_eq!(later.metadata.operation_count, 0);
    assert!(
        fee.body
            .nullifiers
            .iter()
            .any(|nf| later.nam_note(&nf.bytes()).unwrap().is_some())
    );
    assert!(matches!(
        audit_commission_inventory(
            &mut later,
            &mut core,
            &initial,
            InventoryCompletion::Complete
        ),
        Err(WalletError::History)
    ));
    // The incumbent archive independently replays the same complete signed
    // history and normalizes/values its unchanged old private claim.
    let archive_started = Instant::now();
    let mut recovered = import(&root, "qn01-incumbent", &mut incumbent, &mut core);
    let archive_ms = archive_started.elapsed().as_millis();
    assert!(recovered.check_native_writable().is_err());
    core.conservation();
    let report = serde_json::json!({"height":15,"state_hash":hex::encode(core.ledger.state_hash()),
        "new_proofs":0,"new_signatures":0,"owned_writers":0,"incumbent_archive":"PASS",
        "moved_owner_archive":"BLOCKED_FIXTURE_HISTORY","missing":"H6 fee sender operation and remaining output opening were not retained by the original direct-proof fixture",
        "archive_ms":archive_ms,"elapsed_ms":started.elapsed().as_millis()});
    fs::write(
        root.join("result.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
    eprintln!("S07_QN01_OBSERVATION {} root={}", report, root.display());
    drop(recovered);
    drop(incumbent);
    drop(later);
    drop(core);
    assert!(started.elapsed() < Duration::from_secs(600));
}

#[cfg(all(
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
#[path = "dpos_qn01_sender.rs"]
mod qn_sender;

/// No signed block or included transaction. This checks the real protected
/// initialization, keys, provider handlers and archive/publication capability
/// through real scalar release before starting a full signed history.
#[cfg(all(
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
#[test]
#[ignore = "QN01 explicit fresh release-only component; retains unconfirmed obligations"]
fn qn01_protected_sender_setup_before_signing() {
    let root = qn_sender::fresh_root();
    eprintln!("S07_QN01_SETUP root={} signed_blocks=0", root.display());
    let mut seeds = [[0; 32]; 3];
    for seed in &mut seeds {
        rand_core::OsRng.fill_bytes(seed);
    }
    let [old, later, operator] = seeds.map(|s| crate::nam_spending_secret(&s).unwrap());
    let core = Core::new_s07_p4_fee(&root, old, later, operator);
    let mut sender = qn_sender::Sender::new(&core, &root.join("later"), seeds[1]);
    sender.bootstrap(&core);
    assert_eq!(core.ledger.height(), 0);
    assert_eq!(sender.wallet.store.nam_notes(None, 16).unwrap().len(), 1);
    // Genuinely funded genesis note; no blockchain transaction is included.
    let input = sender.wallet.store.nam_notes(None, 16).unwrap().remove(0);
    let (_, output) = sender.release(&core, &input, 100_000_000_000_000);
    assert_eq!(
        output.amount,
        input.opening().unwrap().amount - 100_000_000_000_000
    );
    let sender = sender.reopen_released(&core);
    assert_eq!(sender.view.height(), 0);
    qn_sender::private(
        &root.join("setup-result.json"),
        b"{\"status\":\"RELEASED_UNCONFIRMED\",\"real_scalar_escape\":true,\"exact_candidate\":true,\"protected_reopen\":true,\"signed_blocks\":0}",
    );
}

/// Fresh matched-format signed COMPONENT integration. Consensus timestamps are
/// scripted one-second DATA; owner proofs, common transitions and writer reopen
/// are genuine. No provider, native-network or archive-recovery claim is made.
#[cfg(feature = "local-fault-tests")]
#[test]
#[ignore = "PR01-H genuine owner proofs, signed H/E history and Stage/reopen; primary owns execution"]
fn genuine_pr01_h_settlement_activation_and_realization() {
    let started = Instant::now();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/tmp");
    fs::create_dir_all(&parent).unwrap();
    let mut nonce = [0; 16];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let root = parent
        .canonicalize()
        .unwrap()
        .join(format!("s07-pr01-h-{}", hex::encode(nonce)));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let Pr01HMove {
        mut core,
        mut store,
        secret: old,
        pending,
        result,
        ..
    } = prepare_pr01_h_move(&root, true, true);
    let initial = core.initial.clone();
    let request = pending.metadata.reservation;
    let quote = result.quote.as_ref().unwrap();
    let body = result.body_identity().unwrap();
    let state = core.ledger.staking().unwrap();
    let activation = state.move_activation(request).unwrap().unwrap();
    let expected = state.realized_move_metadata(&pending.metadata).unwrap();
    assert_eq!(expected[0].units, quote.destination_units);
    if quote.residual != Units::ZERO {
        assert_eq!(expected[1].units, quote.residual);
        assert_eq!(expected[1].maturity_seconds, activation.maturity_seconds);
    }
    let realization = crate::dpos_move::prepare_dpos_move_realization(
        state,
        old,
        pending,
        initial.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    let (realized, candidate) = prepare(&mut core, &mut store, &realization);
    let mut changed = realization.statement.clone();
    changed.outputs[0].1.move_lineage[0] ^= 1;
    let mut bad = candidate.clone();
    bad.body.kind = cec_nam::operation::Kind::DposClaim {
        statement: changed.encode().unwrap(),
    };
    assert!(core.rejects_candidate(&bad));
    core.apply(Some(&candidate)); // genuine exact H result realization H8
    confirm(&mut core, &mut store, &realized, &candidate);
    for (index, metadata) in expected.iter().enumerate() {
        assert!(claim(&mut store, &realized, index).metadata == *metadata);
    }
    core.replay_and_reopen();
    assert!(core.ledger.staking().unwrap().move_result(request).unwrap() == &result);
    core.conservation();
    assert_eq!(core.proof_count, 3);
    eprintln!(
        "PR01_H_SIGNED_COMPONENT_PASS root={} elapsed_ms={} proofs=3 H=5 E=7 realization=8 stage_reopen=true native_provider=NOT_RUN",
        root.display(),
        started.elapsed().as_millis()
    );
}

/// Reuse the exact funded move prefix; no copied move implementation or second
/// owner journey. P6 retains its format/reopen checks and H Stage; P11 places its
/// sole Stage at the first source assessment instead.
struct Pr01HMove {
    core: Core,
    store: WalletStore,
    secret: FieldBytes,
    pending: dpos::Claim,
    result: cec_ledger::staking::MoveResult,
    operator_metadata: Metadata,
    source_operator: [u8; 32],
    source_backing_at_h: Units,
    source_basis_at_h1: Units,
    moved_at_h: Units,
    moved_at_h1: Units,
    operator_at_h: Units,
    operator_at_h1: Units,
}
fn prepare_pr01_h_move(root: &Path, interrupt_at_h: bool, check_formats: bool) -> Pr01HMove {
    prepare_pr01_h_move_with_h1_cut(root, interrupt_at_h, check_formats, |_, _| {})
}

/// Read the actual settled book before H+1 rewards without another move engine.
fn prepare_pr01_h_move_with_h1_cut(
    root: &Path,
    interrupt_at_h: bool,
    check_formats: bool,
    at_beginning_h1: impl FnOnce(&Core, &cec_ledger::staking::MoveResult),
) -> Pr01HMove {
    let mut seeds = [[0; 32]; 3];
    for seed in &mut seeds {
        rand_core::OsRng.fill_bytes(seed);
    }
    let [old, later, operator] = seeds.map(|s| crate::nam_spending_secret(&s).unwrap());
    let mut core = Core::new_s07_p3(&root, old, later, operator);
    let initial = core.initial.clone();
    let source = core.own_pool;
    let destination = core.foreign_pool;
    let mut store = fresh(&root.join("owner"), &initial, seeds[0]);
    assert_eq!(
        initial.staking().unwrap().config().local_profile,
        cec_ledger::staking::s07_profile()
    );
    assert_eq!(initial.staking().unwrap().config().epoch_blocks(), 5);
    assert!(!initial.descriptor().network_admission_allowed());
    core.apply(None); // signed H1, specialized original one-second fixture
    let entitlement = initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.pool == source && e.owner == owner(old) && e.role == Role::Delegation)
        .unwrap()
        .identity;
    let source_operator = initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.pool == source && e.role == Role::SelfBond)
        .unwrap()
        .identity;
    let state = core.ledger.staking().unwrap();
    let operator_metadata = state.initial_metadata(source_operator).unwrap();
    let adoption = Witness::adoption(
        state.binding(),
        state.checkpoint(),
        entitlement,
        old.field(),
        state.initial_metadata(entitlement).unwrap(),
        initial.descriptor().nam_context().identity(),
        FieldBytes::new(core.ledger.root()).unwrap(),
    )
    .unwrap();
    let adopted = commit(&mut core, &mut store, &adoption); // H2
    let original = claim(&mut store, &adopted, 0);
    let movement = crate::dpos_move::prepare_dpos_move_request(
        core.ledger.staking().unwrap(),
        old,
        original.clone(),
        original.metadata.units,
        destination,
        initial.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    assert_eq!(&movement.statement.encode().unwrap()[..6], b"DPCS\x09\x00");
    assert_eq!(
        &movement.statement.outputs[0].1.encode().unwrap()[..5],
        b"DPCM\x07"
    );
    let (requested, candidate) = prepare(&mut core, &mut store, &movement);
    if check_formats {
        // Reuse the genuine proof: a different profile or NAM context cannot own it.
        for profile in [true, false] {
            let mut changed = movement.statement.clone();
            if profile {
                changed.profile[0] ^= 1;
            } else {
                changed.nam_context[0] ^= 1;
            }
            let mut bad = candidate.clone();
            bad.body.kind = cec_nam::operation::Kind::DposClaim {
                statement: changed.encode().unwrap(),
            };
            assert!(core.rejects_candidate(&bad));
        }
    }
    core.apply(Some(&candidate)); // accepted RequestMove H3
    confirm(&mut core, &mut store, &requested, &candidate);
    let pending = claim(&mut store, &requested, 0);
    let request = pending.metadata.reservation;
    core.apply(None); // H4
    let source_before = core.ledger.staking().unwrap().pool_for(source).unwrap();
    let destination_before = core
        .ledger
        .staking()
        .unwrap()
        .pool_for(destination)
        .unwrap();
    let stock_before = current_assets(&core);
    let issued_before = core.ledger.issued();
    let fees_before = core.ledger.fees();
    // H5 commits actual post-reward economics and E7 power in one Stage. The
    // original writer reopens its exact private journal and retries that Stage.
    core.apply_signed_at(None, 104, 123, None, interrupt_at_h);
    let state = core.ledger.staking().unwrap();
    let result = state.move_result(request).unwrap().clone();
    let quote = result.quote.as_ref().unwrap().clone();
    assert_eq!((result.settled_height, result.effective_height), (5, 7));
    assert!(result.source == pending.metadata);
    assert!(quote.assets > Units::ZERO && quote.destination_units > Units::ZERO);
    assert_eq!(
        quote.cost.checked_add(quote.residual).unwrap(),
        quote.assets
    );
    let h_funding = state.funding_record(5).unwrap();
    for (pool, before, backing, supply) in [
        (
            source,
            source_before,
            quote.source_backing,
            quote.source_supply,
        ),
        (
            destination,
            destination_before,
            quote.destination_backing,
            quote.destination_supply,
        ),
    ] {
        let allocation = &h_funding.allocations[&pool];
        let net = Units::from_atoms(allocation.allocation_atoms)
            .unwrap()
            .checked_sub(allocation.commission)
            .unwrap()
            .checked_add(allocation.cost)
            .unwrap();
        assert_eq!(backing, before.backing.checked_add(net).unwrap());
        assert_eq!(
            supply,
            before.supply.checked_add(allocation.minted).unwrap()
        );
    }
    assert_eq!(
        core.ledger.issued() - issued_before,
        u128::from(h_funding.reward_atoms)
    );
    assert_eq!(
        current_assets(&core) - stock_before,
        u128::from(h_funding.reward_atoms) * u128::from(dpos::Q)
    );
    assert_eq!(core.ledger.fees(), fees_before);
    assert_eq!(state.locked_treasury(), Units::ZERO);
    let promised = state.authority_at(7).unwrap();
    let body = result.body_identity().unwrap();
    let destination_metadata = result.destination_metadata().unwrap().unwrap();
    let destination_h = state.owned_assets(&destination_metadata).unwrap();
    let operator_h = state.owned_assets(&operator_metadata).unwrap();
    // Canonical whole-book revaluation can assign one quantum of issuance
    // rounding to an existing origin; private v and retained R stay exact.
    assert!(destination_h.get().abs_diff(quote.cost.get()) <= 1);
    assert!(state.move_activation(request).unwrap().is_none());
    assert!(
        crate::dpos_move::prepare_dpos_move_realization(
            state,
            old,
            pending.clone(),
            initial.descriptor().nam_context().identity(),
            core.ledger.root()
        )
        .is_err()
    );
    state.check_completion_horizon(0).unwrap();
    if check_formats {
        let maximum = state.maximum_encoded_bytes().unwrap();
        let actual = state.encode().unwrap().len();
        assert!(actual <= maximum && maximum <= 16 * 1024 * 1024);
        eprintln!(
            "PR01_H_ADMITTED_CAPACITY actual_bytes={actual} reserved_bytes={maximum} cap_bytes={}",
            16 * 1024 * 1024
        );
        // Durable reconstruction owns key/body/vector validation. Mutate retained
        // bytes only, without modifying any writer or original signed history.
        let encoded = state.encode().unwrap();
        let genesis = initial.descriptor().nam_genesis();
        let trust = cec_nam::genesis::Trust {
            artifact: genesis.artifact_identity(),
            proof: genesis.context().proof,
            policy: genesis.context().policy,
        };
        let decode = |bytes: &[u8]| {
            cec_ledger::staking::State::decode(genesis, &trust, state.config(), bytes)
        };
        let restored = decode(&encoded).unwrap();
        assert!(restored.move_result(request).unwrap() == &result);
        assert!(restored.move_activation(request).unwrap().is_none());
        let quote_bytes = [
            quote.source_backing,
            quote.source_supply,
            quote.destination_backing,
            quote.destination_supply,
            quote.assets,
            quote.destination_units,
            quote.cost,
            quote.residual,
        ]
        .iter()
        .flat_map(|q| q.encode())
        .collect::<Vec<_>>();
        for (label, needle) in [
            ("key", result.key.to_vec()),
            ("vector", result.vector.to_vec()),
            ("quote/body", quote_bytes),
        ] {
            let offset = encoded
                .windows(needle.len())
                .position(|b| b == needle.as_slice())
                .unwrap();
            let mut changed = encoded.clone();
            changed[offset] ^= 1;
            assert!(
                decode(&changed).is_err(),
                "altered {label} must refuse durable reconstruction"
            );
        }
        let mut old_format = encoded.clone();
        old_format[6] = old_format[6].wrapping_sub(1);
        assert!(decode(&old_format).is_err());
        core.replay_and_reopen();
        assert!(core.ledger.staking().unwrap().move_result(request).unwrap() == &result);
    }
    let source_backing_at_h = core
        .ledger
        .staking()
        .unwrap()
        .pool_for(source)
        .unwrap()
        .backing;
    let source_basis_at_h1 = source_backing_at_h.checked_add(quote.assets).unwrap();
    assert_eq!(source_basis_at_h1, quote.source_backing);
    at_beginning_h1(&core, &result);
    // H6 is already destination reward ownership, despite absent E and absent
    // private realization. The source's separate operator interest still earns.
    core.apply(None);
    let state = core.ledger.staking().unwrap();
    assert!(state.owned_assets(&destination_metadata).unwrap() > destination_h);
    assert!(state.owned_assets(&operator_metadata).unwrap() > operator_h);
    assert!(state.move_result(request).unwrap() == &result);
    assert!(state.move_activation(request).unwrap().is_none());
    assert!(state.realized_move_metadata(&pending.metadata).is_err());
    assert_eq!(
        state.move_result(request).unwrap().body_identity().unwrap(),
        body
    );
    state.check_completion_horizon(0).unwrap();
    let moved_at_h1 = state.owned_assets(&destination_metadata).unwrap();
    let operator_at_h1 = state.owned_assets(&operator_metadata).unwrap();
    let source_at_h1 = state.diagnostics_for(source).unwrap();
    let destination_at_h1 = state.diagnostics_for(destination).unwrap();
    let h1_funding = state.funding_record(result.settled_height + 1).unwrap();
    assert_eq!(
        operator_at_h1,
        operator_h
            .checked_add(
                Units::from_atoms(h1_funding.allocations[&source].allocation_atoms).unwrap()
            )
            .unwrap()
    );
    assert_eq!(operator_at_h1, source_at_h1.backing);
    assert_eq!(
        state.pool_for(destination).unwrap().supply,
        quote
            .destination_supply
            .checked_add(quote.destination_units)
            .unwrap()
            .checked_add(h1_funding.allocations[&destination].minted)
            .unwrap()
    );
    let issued_at_h1 = core.ledger.issued();
    let stock_at_h1 = current_assets(&core);
    let tree_at_h1 = core.ledger.tree_size();
    core.apply(None); // E7 only authenticates the original E observation
    let state = core.ledger.staking().unwrap();
    assert!(state.move_result(request).unwrap() == &result);
    assert_eq!(
        state.move_result(request).unwrap().body_identity().unwrap(),
        body
    );
    assert!(state.authority_at(7).unwrap() == promised);
    let activation = state.move_activation(request).unwrap().unwrap();
    assert_eq!(
        (
            activation.effective_height,
            activation.effective_seconds,
            activation.effective_nanos
        ),
        (7, 106, 123)
    );
    assert_eq!(activation.liability_deadline, 106 + 6 * 86400);
    assert_eq!(
        activation.maturity_seconds,
        u128::from(106u64 + 7 * 86400 + 1)
    );
    let e_funding = state.funding_record(7).unwrap();
    assert_eq!(
        core.ledger.issued() - issued_at_h1,
        u128::from(e_funding.reward_atoms)
    );
    assert_eq!(
        current_assets(&core) - stock_at_h1,
        u128::from(e_funding.reward_atoms) * u128::from(dpos::Q)
    );
    assert_eq!(core.ledger.tree_size(), tree_at_h1);
    for (pool, before) in [(source, source_at_h1), (destination, destination_at_h1)] {
        let after = state.diagnostics_for(pool).unwrap();
        assert_eq!(
            (
                after.transfer_in,
                after.transfer_out,
                after.delegator_units,
                after.unbonded
            ),
            (
                before.transfer_in,
                before.transfer_out,
                before.delegator_units,
                before.unbonded
            )
        );
    }
    Pr01HMove {
        core,
        store,
        secret: old,
        pending,
        result,
        operator_metadata,
        source_operator,
        source_backing_at_h,
        source_basis_at_h1,
        moved_at_h: destination_h,
        moved_at_h1,
        operator_at_h: operator_h,
        operator_at_h1,
    }
}

#[cfg(all(
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
#[path = "restricted_owning_tests.rs"]
mod restricted_owning;
