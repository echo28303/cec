//! S06-P3 actual held debit, accepted native note and ordinary spend. All block,
//! time, evidence and delivery inputs remain explicitly COMPONENT DATA.
use super::*;
use crate::wallet_store::{NamNoteData, pndr_recovery::DposRecoveryView};
use cec_ledger::staking::{ExitResult, ObservedEvidence};
use cec_nam::note::NATIVE;
#[path = "dpos_redeem_spend.rs"]
mod spend;

fn observation(core: &Core, result: &ExitResult, seconds: u64) -> ObservedEvidence {
    ObservedEvidence {
        identity: [211; 32],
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
fn refuse_snapshot(
    root: &Path,
    label: &str,
    core: &mut Core,
    store: &mut WalletStore,
    removed: &[Vec<u8>],
    altered: &[(Vec<u8>, Vec<u8>)],
) {
    let genesis = core.initial.clone();
    let mut bad = from_engine(
        store
            .engine
            .component_changed_snapshot(
                &root.join(label),
                context(&genesis),
                removed,
                altered,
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

pub(super) fn run(
    root: &Path,
    core: &mut Core,
    store: &mut WalletStore,
    secret: FieldBytes,
    operator: FieldBytes,
    active: &dpos::Claim,
    resolved: &dpos::Claim,
    result: &ExitResult,
) {
    let crypto = cec_crypto::NativeCrypto::new();
    let genesis = core.initial.clone();
    let seconds = u64::try_from(resolved.metadata.maturity_seconds).unwrap() + 1;
    let amount = resolved.metadata.units.units().unwrap().get();
    let (atoms, carry) = resolved.metadata.units.units().unwrap().atoms_and_carry();
    assert_eq!((atoms, carry.get()), (569_766_323, 3877));
    assert_eq!(amount, atoms * dpos::Q + carry.get());
    assert!(store.nam_notes(None, 128).unwrap().is_empty());
    let witness = continuation(core, secret, resolved.clone(), Action::Redeem, None);
    let alternate = continuation(core, secret, resolved.clone(), Action::Redeem, None);
    assert_eq!(witness.statement.payout_atoms, atoms);
    assert!(witness.output_claims()[0].owner() == resolved.owner());
    assert!(witness.output_claims()[0].metadata.class == dpos::Class::Mature);
    assert_eq!(witness.output_claims()[0].metadata.units, carry);
    let opening = witness.payout_opening().unwrap();
    assert!(opening.asset == NATIVE && opening.owner == resolved.owner());
    assert_eq!(opening.amount, atoms);
    assert!(
        crate::dpos_owner::continuation_witness(
            core.ledger.staking().unwrap(),
            operator,
            vec![resolved.clone()],
            Action::Redeem,
            None,
            core.ledger.descriptor().nam_context().identity(),
            core.ledger.root()
        )
        .is_err()
    );
    // Explicit statement/reducer mutations are not labelled valid-proof soundness tests.
    for mutation in 0..8 {
        let mut s = witness.statement.clone();
        match mutation {
            0 => s.payout_atoms += 1,
            1 => s.outputs[0].1.units = Units::ZERO.into(),
            2 => s.inputs[0].maturity_seconds += 1,
            3 => s.inputs[0].effective_height += 1,
            4 => s.inputs[0].pool = core.foreign_pool,
            5 => s.inputs[0].role = Role::SelfBond,
            6 => s.nam_context = [99; 32],
            _ => s.root = fixture::field(99),
        }
        assert!(core.ledger.staking().unwrap().check(&s).is_err());
    }
    let plan = PlanData::from_witness(&witness, core.ledger.root()).unwrap();
    let alternate_plan = PlanData::from_witness(&alternate, core.ledger.root()).unwrap();
    store.dpos_reserve(&plan).unwrap();
    let generation = store.generation();
    store.dpos_reserve(&plan).unwrap();
    assert_eq!(store.generation(), generation);
    assert!(store.dpos_reserve(&alternate_plan).is_err());
    let candidate = core.prove(&witness);
    let competitor = core.prove(&alternate);
    let usage = cec_nam::fees::candidate_resources(&candidate).unwrap();
    assert_eq!(usage.output_appends, 1);
    assert_eq!(usage.monetary_proofs, 1);
    assert_eq!(usage.nullifier_writes, 1);
    core.ledger
        .descriptor()
        .resource_policy()
        .check_capacity(usage)
        .unwrap();
    assert!(candidate.encode().unwrap().len() <= cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES);
    let tx = candidate.identity().unwrap();
    let nf = witness.statement.nullifiers[0].bytes();
    assert_eq!(nf, alternate.statement.nullifiers[0].bytes());
    store.dpos_retain_candidate(&plan, &candidate).unwrap();
    let uncertain = import_mode(
        root,
        "redeem-uncertain",
        store,
        core,
        InventoryCompletion::Retain,
    );
    drop(uncertain);
    assert!(matches!(
        audit_commission_inventory(store, core, &genesis, InventoryCompletion::Complete),
        Err(WalletError::RecoveryGuarded)
    ));
    for writer in &core.writers {
        assert!(matches!(
            writer.reserve(&candidate.encode().unwrap()).unwrap(),
            cec_store::VoteOutcome::Vote(_)
        ));
        assert!(writer.reserve(&competitor.encode().unwrap()).is_err());
    }
    let entries = core.certified_entries(Some(&candidate));
    let (ctx, native) = core.next_input(seconds, 0, vec![]);
    let clean_hash = core.ledger.state_hash();
    // A real prepared proof and financial certificates do not clear new evidence.
    let mut observed = native.clone();
    observed.evidence.push(observation(core, result, seconds));
    assert!(
        core.ledger
            .prepare_with_native_context(&crypto, ctx, &entries, &observed)
            .is_err()
    );
    assert!(
        core.pages
            .prepare_with_native_context(&crypto, ctx, &entries, &observed)
            .is_err()
    );
    for writer in &core.writers {
        assert!(
            writer
                .prepare_checkpoint_with_native_context(
                    ctx,
                    &entries,
                    ctx.engine_hash.unwrap(),
                    &observed
                )
                .is_err()
        );
        assert_eq!(writer.snapshot().unwrap().state_hash(), clean_hash);
    }
    // Alternate reducer DATA only: no signer history is forked or reset.
    let mut later = core.ledger.clone();
    let observed_block = later
        .prepare_with_native_context(&crypto, ctx, &[], &observed)
        .unwrap();
    later.activate(&observed_block).unwrap();
    let mut later_ctx = ctx;
    later_ctx.height += 1;
    later_ctx.time = Some(cec_ledger::ConsensusTime {
        seconds: (seconds + 1) as i64,
        nanos: 0,
    });
    let later_native = cec_ledger::NativeBlockInput {
        evidence: vec![],
        ..native.clone()
    };
    assert!(
        later
            .prepare_with_native_context(&crypto, later_ctx, &entries, &later_native)
            .is_err()
    );
    assert!(
        later
            .staking()
            .unwrap()
            .redeemed_metadata(&resolved.metadata)
            .is_err()
    );
    assert_eq!(core.ledger.state_hash(), clean_hash);
    assert!(store.dpos_claim_locked(&nf).unwrap());
    {
        let mut view = ArchivedView {
            core,
            state: later.staking().unwrap().clone(),
        };
        audit_commission_inventory(store, &mut view, &genesis, InventoryCompletion::Retain)
            .unwrap();
        assert!(matches!(
            audit_commission_inventory(store, &mut view, &genesis, InventoryCompletion::Complete),
            Err(WalletError::RecoveryGuarded)
        ));
    }
    let before = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    let initial_tree = core.ledger.tree_size();
    let issued = core.ledger.issued();
    core.apply_at_with_stage_interruption(&candidate, seconds, 0);
    let at = *core.ledger.applied().get(&tx).unwrap();
    assert_eq!(at.0, 251);
    let after = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    assert_eq!(
        before.held_reserve.get() - after.held_reserve.get(),
        atoms * dpos::Q
    );
    assert_eq!(after.held_reserve, carry);
    assert_eq!(
        after.paid_native - before.paid_native,
        u128::from(atoms) * u128::from(dpos::Q)
    );
    assert_eq!(core.ledger.issued() - issued, 4_000_000); // normal one-block subsidy only
    assert_eq!(core.ledger.tree_size(), initial_tree + 1);
    assert!(core.ledger.staking().unwrap().claim_spent(nf));
    assert!(
        core.ledger
            .validate_retained_payment(&crypto, &candidate.encode().unwrap())
            .is_err()
    );
    public_positions(store, core);
    let included = import_mode(
        root,
        "redeem-included-before-confirm",
        store,
        core,
        InventoryCompletion::Retain,
    );
    let verified = cec_nam::proof::Verifier::new(
        core.ledger.descriptor().nam_context().clone(),
        core.ledger.descriptor().nam_artifacts(),
    )
    .unwrap()
    .verify(&candidate.encode().unwrap())
    .unwrap();
    let (payout, association) = crate::dpos_owner::confirmed_payout_note(
        core,
        secret,
        genesis.context().network,
        genesis.genesis_hash(),
        &witness,
        &verified,
        at,
    )
    .unwrap()
    .unwrap();
    assert_eq!(payout.position, initial_tree);
    assert!(payout.opening().unwrap() == *opening);
    assert!(store.dpos_confirm_rows(&plan, tx, at, None, None).is_err());
    let before_lookup = store.generation();
    assert!(
        store
            .dpos_check_confirmed_funded_rows(
                &plan,
                tx,
                at,
                Some((&payout, &association)),
                None,
                None
            )
            .is_err()
    );
    assert_eq!(store.generation(), before_lookup);
    let wallet_id = store
        .engine
        .component_export(
            &root.join("redeem-before-confirm.archive"),
            &core.pages.descriptor(),
        )
        .unwrap()
        .wallet;
    store.fail_once(indexed_store::Failpoint::HeadDurable);
    assert!(matches!(
        store.dpos_confirm_rows(&plan, tx, at, Some((&payout, &association)), None),
        Err(WalletError::PersistenceUncertain)
    ));
    drop(std::mem::replace(store, included));
    *store = from_engine(
        IndexedStore::component_reopen(&root.join("wallet"), context(&genesis), wallet_id).unwrap(),
    );
    let generation = store.generation();
    store
        .dpos_confirm_rows(&plan, tx, at, Some((&payout, &association)), None)
        .unwrap();
    assert_eq!(store.generation(), generation);
    store
        .dpos_check_confirmed_funded_rows(&plan, tx, at, Some((&payout, &association)), None, None)
        .unwrap();
    assert!(
        store
            .dpos_check_confirmed_funded_rows(&plan, tx, at, None, None, None)
            .is_err()
    );
    assert!(
        store
            .dpos_check_confirmed_funded_rows(
                &plan,
                tx,
                (at.0 + 1, at.1),
                Some((&payout, &association)),
                None,
                None
            )
            .is_err()
    );
    assert_eq!(store.generation(), generation);
    assert!(store.nam_note(&payout.nullifier).unwrap().as_ref() == Some(&payout));
    assert_eq!(core.commitment(payout.position).unwrap(), payout.commitment);
    assert!(core.spend(&payout.nullifier).unwrap().is_none());
    assert_ne!(payout.nullifier, nf);
    let matured = claim(store, &plan, 0);
    assert!(matured.owner() == active.owner() && matured.metadata.class == dpos::Class::Mature);
    assert_eq!(matured.metadata.units, carry);
    assert!(store.audit_p10_empty_ordinary_rows().is_err());
    let mut payout_archive = import(root, "payout-note-and-carry", store, core);
    for (label, removed) in [
        (
            "missing-payout-opening",
            vec![key(b"p/nam-note/", &payout.nullifier)],
        ),
        (
            "missing-payout-association",
            vec![key(b"p/nam-note-association/", &payout.nullifier)],
        ),
        (
            "missing-mature-carry",
            vec![key(
                b"p/dpos-claim/",
                &witness.statement.outputs[0].0.bytes(),
            )],
        ),
        (
            "missing-resolved-ancestor-p3",
            vec![key(
                b"p/dpos-claim/",
                &resolved
                    .commitment(witness.statement.binding, dpos::Artifacts::profile())
                    .unwrap()
                    .bytes(),
            )],
        ),
    ] {
        refuse_snapshot(root, label, core, store, &removed, &[]);
    }
    let mut corrupt = payout.clone();
    corrupt.opening[0] ^= 1;
    refuse_snapshot(
        root,
        "corrupt-payout-opening",
        core,
        store,
        &[],
        &[(
            key(b"p/nam-note/", &payout.nullifier),
            wrapped(serde_json::to_value(corrupt).unwrap()),
        )],
    );
    let spent = spend::run(root, core, store, secret, &payout);
    assert_eq!(core.ledger.fees(), 0); // fee7 has been consumed into pool allocations
    assert!(
        core.ledger
            .fee_holdings()
            .values()
            .all(|holding| holding.amount == 0)
    );
    assert_eq!(core.ledger.staking().unwrap().funded_fee_atoms(), 7);
    assert_eq!(core.ledger.tree_size(), initial_tree + 3);
    assert_eq!(core.spend(&payout.nullifier).unwrap(), Some(spent.tx));
    assert!(core.spend(&spent.change.nullifier).unwrap().is_none());
    assert_eq!(spent.change.opening().unwrap().amount, atoms - 107);
    assert!(spent.change.opening().unwrap().owner == resolved.owner());
    // Current supply counts current native outputs, never historical paid flow twice.
    let pools = core.ledger.staking().unwrap();
    let pool_stock = pools
        .pool_ids()
        .into_iter()
        .map(|pool| {
            let d = pools.diagnostics_for(pool).unwrap();
            u128::from(d.backing.get())
                + u128::from(d.commission_reserve.get())
                + u128::from(d.held_reserve.get())
        })
        .sum::<u128>();
    let totals = genesis.descriptor().nam_genesis().partition().totals();
    let liquid_now = totals.liquid + 100 + u128::from(spent.change.opening().unwrap().amount);
    let current_stock = (liquid_now + totals.locked) * u128::from(dpos::Q) + pool_stock;
    assert_eq!(current_stock, core.ledger.issued() * u128::from(dpos::Q));
    // A coherent old private selection with complete new public positions must
    // not hide the entire later ordinary spend/change closure.
    let mut old_metadata = payout_archive.metadata.clone();
    old_metadata.public_scan_count = core.payment_count().unwrap();
    let mut public_writes = Vec::new();
    for index in 0..core.payment_count().unwrap() {
        let row = core.payment(index).unwrap();
        public_writes.push((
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
        payout_archive
            .engine
            .component_changed_snapshot(
                &root.join("stale-whole-ordinary-closure"),
                context(&genesis),
                &[],
                &public_writes,
                Some(encode(&old_metadata).unwrap().to_vec()),
            )
            .unwrap(),
    );
    stale.audit_dpos_owner().unwrap();
    assert!(
        audit_commission_inventory(&mut stale, core, &genesis, InventoryCompletion::Complete)
            .is_err()
    );
    drop(stale);
    drop(payout_archive);
    let imported = import(root, "spent-payout-and-current-change", store, core);
    drop(imported);
    for (label, removed) in [
        (
            "missing-current-change",
            vec![key(b"p/nam-note/", &spent.change.nullifier)],
        ),
        (
            "missing-spent-payout",
            vec![key(b"p/nam-note/", &payout.nullifier)],
        ),
        ("missing-accepted-spend", vec![key(b"p/op/", &spent.tx)]),
    ] {
        refuse_snapshot(root, label, core, store, &removed, &[]);
    }
    let later = observation(core, result, seconds + 10);
    core.apply_at(None, seconds + 10, 0, vec![later]);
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
        atoms
    );
    let imported = import(root, "spent-history-after-later-evidence", store, core);
    drop(imported);
    let summary = audit(store, core, InventoryCompletion::Complete);
    assert_eq!(
        summary["claims"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["status"] == "CURRENT")
            .count(),
        2
    );
    core.conservation();
    core.replay_and_reopen();
    if let Some(directory) = std::env::var_os("CEC_S06_P3_EVIDENCE_DIR") {
        use std::io::Write;
        let private = serde_json::json!({"scope":"COMPONENT_DATA", "claim_plan":hex::encode(plan.id),
            "consumed_claim_nullifier":hex::encode(nf),"redeem_transaction":hex::encode(tx),
            "payout_commitment":hex::encode(payout.commitment),"payout_position":payout.position,
            "payout_ordinary_nullifier":hex::encode(payout.nullifier),"payout_association":association,
            "transfer_transaction":hex::encode(spent.tx),"transfer_height":at.0+1,
            "recipient_commitment":hex::encode(spent.recipient_commitment),
            "change_commitment":hex::encode(spent.change.commitment),"change_position":spent.change.position,
            "change_nullifier":hex::encode(spent.change.nullifier),"accepted_state":hex::encode(core.ledger.state_hash()),
            "accounting":core.public_accounting()});
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(Path::new(&directory).join("provenance.json"))
            .unwrap();
        file.write_all(&serde_json::to_vec_pretty(&private).unwrap())
            .unwrap();
        file.sync_all().unwrap();
    }
    eprintln!(
        "S06_P3_COMPONENT_RESULT {}",
        serde_json::json!({"redeem_height":at.0,"redeem_seconds":seconds,"exit_asset_quanta":amount,"payout_atoms":atoms,"held_debit_quanta":atoms*dpos::Q,"mature_carry_quanta":carry.get(),"fee_atoms":7,"recipient_atoms":100,"owner_change_atoms":atoms-107,"staking_proofs":core.proof_count,"ordinary_proofs":spent.genuine_proofs,"spend_height":at.0+1,"spend_seconds":spent.seconds,"current_supply_at_spend_quanta":current_stock.to_string(),"paid_native_unit":"ASSET_QUANTA_HISTORICAL_FLOW","note_origin_and_nullifier_verified":true,"same_block_and_later_evidence_refused":true,"historical_archive_after_later_evidence":true,"stage_child_exit":73,"confirmation_reopen":true,"native_or_pndr_qualification":"NOT_RUN","accounting":core.public_accounting()})
    );
}
