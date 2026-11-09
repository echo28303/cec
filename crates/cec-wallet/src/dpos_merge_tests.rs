//! S06-P4: fresh complete delegation, two real carries and exact Merge-note spend.
//! Blocks, time and delivery envelopes are COMPONENT DATA, never native finality.
use super::*;
use crate::wallet_store::NamNoteData;
use cec_ledger::staking::ExitResult;
#[path = "dpos_redeem_spend.rs"]
mod spend;

fn seconds(core: &Core) -> u64 {
    core.writers[0]
        .checkpoint_record(core.ledger.height())
        .unwrap()
        .map_or(0, |r| u64::try_from(r.time.unwrap().seconds).unwrap())
}
fn tick(core: &mut Core) {
    core.apply_at(None, seconds(core) + 1, 37, vec![]);
}
fn confirm(
    core: &mut Core,
    store: &mut WalletStore,
    secret: FieldBytes,
    witness: &Witness,
    plan: &PlanData,
    candidate: &Candidate,
) -> Option<NamNoteData> {
    let genesis = core.initial.clone();
    let tx = candidate.identity().unwrap();
    let at = core.ledger.applied()[&tx];
    let verified = cec_nam::proof::Verifier::new(
        genesis.descriptor().nam_context().clone(),
        genesis.descriptor().nam_artifacts(),
    )
    .unwrap()
    .verify(&candidate.encode().unwrap())
    .unwrap();
    let payout = crate::dpos_owner::confirmed_payout_note(
        core,
        secret,
        genesis.context().network,
        genesis.genesis_hash(),
        witness,
        &verified,
        at,
    )
    .unwrap();
    store
        .dpos_confirm_rows(plan, tx, at, payout.as_ref().map(|(n, a)| (n, a)), None)
        .unwrap();
    let generation = store.generation();
    store
        .dpos_confirm_rows(plan, tx, at, payout.as_ref().map(|(n, a)| (n, a)), None)
        .unwrap();
    assert_eq!(store.generation(), generation);
    public_positions(store, core);
    payout.map(|(n, _)| n)
}
fn commit(
    core: &mut Core,
    store: &mut WalletStore,
    secret: FieldBytes,
    witness: &Witness,
) -> (PlanData, Option<NamNoteData>) {
    let plan = PlanData::from_witness(witness, core.ledger.root()).unwrap();
    store.dpos_reserve(&plan).unwrap();
    let candidate = core.prove(witness);
    store.dpos_retain_candidate(&plan, &candidate).unwrap();
    core.apply_at(Some(&candidate), seconds(core) + 1, 0, vec![]);
    let payout = confirm(core, store, secret, witness, &plan, &candidate);
    (plan, payout)
}
fn diagnostics(core: &Core) -> cec_ledger::staking::Diagnostics {
    core.ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap()
}
fn stock(core: &Core, current_payout_atoms: u64) -> u128 {
    let s = core.ledger.staking().unwrap();
    let pools = s
        .pool_ids()
        .into_iter()
        .map(|p| {
            let d = s.diagnostics_for(p).unwrap();
            u128::from(d.backing.get())
                + u128::from(d.commission_reserve.get())
                + u128::from(d.held_reserve.get())
        })
        .sum::<u128>();
    let totals = core.initial.descriptor().nam_genesis().partition().totals();
    let total = (totals.liquid + totals.locked + u128::from(current_payout_atoms))
        * u128::from(dpos::Q)
        + pools;
    assert_eq!(total, core.ledger.issued() * u128::from(dpos::Q));
    total
}
fn finish_exit(
    core: &mut Core,
    store: &mut WalletStore,
    secret: FieldBytes,
    reserved: dpos::Claim,
    result: &ExitResult,
) -> (dpos::Claim, NamNoteData, [u64; 3]) {
    let witness = continuation(core, secret, reserved, Action::RealizeExit, None);
    assert!(witness.statement.outputs[0].1 == result.metadata);
    let (plan, none) = commit(core, store, secret, &witness);
    assert!(none.is_none());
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
    let (plan, none) = commit(core, store, secret, &witness);
    assert!(none.is_none());
    let settle_height = core.ledger.height();
    let resolved = claim(store, &plan, 0);
    let witness = continuation(core, secret, resolved, Action::Redeem, None);
    let (plan, payout) = commit(core, store, secret, &witness);
    assert_eq!(
        witness.statement.payout_atoms,
        result.metadata.units.units().unwrap().get() / dpos::Q
    );
    let mature = claim(store, &plan, 0);
    assert!(mature.metadata.class == dpos::Class::Mature);
    assert_eq!(
        mature.metadata.units.units().unwrap().get(),
        result.metadata.units.units().unwrap().get() % dpos::Q
    );
    assert!(mature.metadata.exposures.is_empty());
    assert_eq!(mature.metadata.maturity_seconds, 0);
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .result(result.request)
            .unwrap()
            == result
    );
    (
        mature,
        payout.unwrap(),
        [realize_height, settle_height, core.ledger.height()],
    )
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

fn missing_archive_page_refuses(core: &Core, imported: &WalletStore, live_root: &Path) {
    let directory = imported
        .engine
        .joint_head()
        .unwrap()
        .objects_directory()
        .parent()
        .unwrap()
        .join("component-public-pages");
    let mut pending = vec![directory.clone()];
    let page = loop {
        let parent = pending.pop().expect("archive retains real public pages");
        let mut found = None;
        for entry in fs::read_dir(parent).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                pending.push(entry.path());
            } else {
                found = Some(entry.path());
                break;
            }
        }
        if let Some(file) = found {
            break file;
        }
    };
    let relative = page.strip_prefix(&directory).unwrap();
    assert!(live_root.join("pages").join(relative).is_file());
    fs::remove_file(&page).unwrap(); // disposable imported DATA only
    assert!(core.reopen_archived_public(&imported.engine).is_err());
    assert!(!page.exists()); // no repair/fallback from the still-present source
}

#[test]
fn component_archive_reopens_public_pages_without_live_fallback() {
    let root = crate::tests::scratch();
    let mut seed = [0; 32];
    let mut operator_seed = [0; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    rand_core::OsRng.fill_bytes(&mut operator_seed);
    let mut core = Core::new_delegation(
        &root,
        crate::nam_spending_secret(&seed).unwrap(),
        crate::nam_spending_secret(&operator_seed).unwrap(),
    );
    core.apply(None);
    let mut store = fresh(&root.join("wallet"), &core.initial, seed);
    public_positions(&mut store, &mut core);
    let imported = import(&root, "public-closure-smoke", &mut store, &mut core);
    missing_archive_page_refuses(&core, &imported, &root);
    drop(imported);
    drop(store);
    drop(core);
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[ignore = "S06-P4 genuine complete exit, two-input Merge, exact one-atom spend and encrypted archives"]
fn genuine_full_delegation_carry_merge_and_exact_note_spend() {
    let root = crate::tests::scratch();
    eprintln!("S06_P4_COMPONENT_SCRATCH {}", root.display());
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
    let s = core.ledger.staking().unwrap();
    let adoption = Witness::adoption(
        s.binding(),
        s.checkpoint(),
        entitlement,
        secret.field(),
        s.initial_metadata(entitlement).unwrap(),
        genesis.descriptor().nam_context().identity(),
        FieldBytes::new(core.ledger.root()).unwrap(),
    )
    .unwrap();
    let mut store = fresh(&root.join("wallet"), &genesis, seed);
    assert!(store.nam_notes(None, 128).unwrap().is_empty());
    let (adopted, _) = commit(&mut core, &mut store, secret, &adoption);
    let original = claim(&mut store, &adopted, 0);
    core.accrue(true);
    let foreign = core.share(core.foreign_pool, operator);
    let foreign = core.prove(&foreign);
    core.apply(Some(&foreign));
    public_positions(&mut store, &mut core);
    while core.ledger.height() < 238 {
        core.apply(None);
    }

    // Prospective bounded fixture arithmetic uses the maintained Pool::exit.
    // The future E quote includes all four ordinary rewards through H241.
    let mut projected = core.ledger.clone();
    for h in 239u64..=241 {
        let mut engine = [91; 32];
        engine[..8].copy_from_slice(&h.to_le_bytes());
        let ctx = cec_ledger::BlockContext {
            height: h,
            time: Some(cec_ledger::ConsensusTime {
                seconds: h as i64,
                nanos: 37,
            }),
            engine_hash: Some(engine),
        };
        let powers = |height| {
            let mut v = projected
                .staking()
                .unwrap()
                .authority_at(height)
                .unwrap()
                .into_iter()
                .map(|v| cec_ledger::NativePower {
                    consensus: v.consensus,
                    power: v.power,
                })
                .collect::<Vec<_>>();
            v.sort_by_key(|v| v.consensus);
            v
        };
        let native = cec_ledger::NativeBlockInput {
            current: powers(h),
            next: powers(h + 1),
            evidence_hash: [188; 32],
            evidence: vec![],
        };
        let p = projected
            .prepare_with_native_context(&cec_crypto::NativeCrypto::new(), ctx, &[], &native)
            .unwrap();
        projected.activate(&p).unwrap();
    }
    let requested = Units::new(original.metadata.units.units().unwrap().get() / 3 + 1).unwrap();
    let prospective = projected
        .staking()
        .unwrap()
        .pool_for(core.own_pool)
        .unwrap()
        .exit(requested)
        .unwrap()
        .1;
    assert!(prospective.get() % dpos::Q > dpos::Q / 2);
    // Bounded prospective reward/accountant calculation selected this partial
    // request before admission: E242 -> 3877 carry; full remainder at E482 ->
    // 3056 carry. These are predictions, checked against executed results below.
    let predicted_second = Units::new(6_267_741_674_480u64).unwrap();
    assert_eq!(prospective.get() % dpos::Q, 3877);
    assert!(prospective.get() % dpos::Q + predicted_second.get() % dpos::Q >= dpos::Q);
    drop(projected);
    let witness = continuation(
        &core,
        secret,
        original,
        Action::RequestExit,
        Some(requested.get()),
    );
    let (first_plan, _) = commit(&mut core, &mut store, secret, &witness);
    assert_eq!(core.ledger.height(), 239);
    let active = claim(&mut store, &first_plan, 0);
    let first_reserved = claim(&mut store, &first_plan, 1);
    let first_nf = witness.statement.nullifiers[0].bytes();
    while core.ledger.height() < 242 {
        core.apply(None);
    }
    let first = core
        .ledger
        .staking()
        .unwrap()
        .result(first_nf)
        .unwrap()
        .clone();
    assert_eq!(first.metadata.units, prospective);
    core.apply(None);
    core.complete_handover(241, 243);
    core.apply(None);
    let (left, first_note, first_heights) =
        finish_exit(&mut core, &mut store, secret, first_reserved, &first);
    assert_eq!(first_heights, [245, 247, 248]);

    // The second request consumes the entire remaining Active position, exactly.
    for n in [0, active.metadata.units.units().unwrap().get() + 1] {
        assert!(
            core.ledger
                .staking()
                .unwrap()
                .requested_metadata(&active.metadata, Units::new(n).unwrap(), [33; 32])
                .is_err()
        );
    }
    let full = continuation(
        &core,
        secret,
        active.clone(),
        Action::RequestExit,
        Some(active.metadata.units.units().unwrap().get()),
    );
    assert_eq!(full.statement.outputs.len(), 1);
    assert!(full.statement.outputs[0].1.class == dpos::Class::Reserved);
    assert_eq!(full.statement.outputs[0].1.units, active.metadata.units);
    let partial = continuation(&core, secret, active, Action::RequestExit, Some(1));
    let partial_plan = PlanData::from_witness(&partial, core.ledger.root()).unwrap();
    let (second_plan, _) = commit(&mut core, &mut store, secret, &full);
    assert_eq!(core.ledger.height(), 249);
    assert!(store.dpos_reserve(&partial_plan).is_err());
    let second_reserved = claim(&mut store, &second_plan, 0);
    let second_nf = full.statement.nullifiers[0].bytes();
    while core.ledger.height() < 480 {
        tick(&mut core);
    }
    let emitted = core.ledger.staking().unwrap().authority_at(482).unwrap();
    let snapshot_backing = diagnostics(&core).backing;
    let old_authority = core.ledger.staking().unwrap().authority_at(480).unwrap();
    tick(&mut core);
    let before_e = diagnostics(&core);
    assert!(before_e.backing > snapshot_backing);
    assert_eq!(
        core.ledger.staking().unwrap().authority_at(481).unwrap(),
        old_authority
    );
    let held = before_e.held_reserve;
    tick(&mut core);
    let second = core
        .ledger
        .staking()
        .unwrap()
        .result(second_nf)
        .unwrap()
        .clone();
    assert_eq!(second.effective_height, 482);
    assert_eq!(second.metadata.units, predicted_second);
    assert_eq!(second.quote_backing, before_e.backing);
    assert_eq!(
        second.metadata.units.units().unwrap().get(),
        (u128::from(second.quote_backing.get())
            * u128::from(second_reserved.metadata.units.units().unwrap().get())
            / u128::from(second.quote_supply.get())) as u64
    );
    assert_eq!(diagnostics(&core).delegator_units, Units::ZERO);
    assert!(diagnostics(&core).operator_units > Units::ZERO);
    assert_eq!(
        diagnostics(&core).held_reserve,
        held.checked_add(second.metadata.units).unwrap()
    );
    assert_eq!(
        core.ledger.staking().unwrap().authority_at(482).unwrap(),
        emitted
    );
    assert!(!emitted.is_empty());
    assert_ne!(
        emitted
            .iter()
            .find(|p| p.pool == core.own_pool)
            .unwrap()
            .power,
        (before_e.backing.get() - second.metadata.units.units().unwrap().get()) / dpos::Q
    );
    assert!(second.metadata.maturity_seconds > first.metadata.maturity_seconds);
    assert!(second.liability_deadline > first.liability_deadline);
    tick(&mut core);
    core.complete_handover(481, 483);
    tick(&mut core);
    let (right, second_note, second_heights) =
        finish_exit(&mut core, &mut store, secret, second_reserved, &second);
    assert_eq!(second_heights, [485, 487, 488]);
    let a = left.metadata.units.units().unwrap().get();
    let b = right.metadata.units.units().unwrap().get();
    assert!(
        a > 0 && b > 0 && a < dpos::Q && b < dpos::Q && a + b >= dpos::Q,
        "actual carries {a}+{b}"
    );
    assert_eq!(diagnostics(&core).held_reserve.get(), a + b);
    let before_atoms = first_note.opening().unwrap().amount + second_note.opening().unwrap().amount;
    stock(&core, before_atoms);
    let mut old = import(&root, "pre-merge-both-branches", &mut store, &mut core);
    let merge = |core: &Core, inputs| {
        crate::dpos_owner::continuation_witness(
            core.ledger.staking().unwrap(),
            secret,
            inputs,
            Action::Merge,
            None,
            core.ledger.descriptor().nam_context().identity(),
            core.ledger.root(),
        )
    };
    assert!(merge(&core, vec![left.clone(), left.clone()]).is_err());
    assert!(
        crate::dpos_owner::continuation_witness(
            core.ledger.staking().unwrap(),
            operator,
            vec![left.clone(), right.clone()],
            Action::Merge,
            None,
            genesis.descriptor().nam_context().identity(),
            core.ledger.root()
        )
        .is_err()
    );
    let witness = merge(&core, vec![left.clone(), right.clone()]).unwrap();
    let alternate = merge(&core, vec![right.clone(), left.clone()]).unwrap();
    assert!(witness.statement.nullifiers == alternate.statement.nullifiers);
    assert_eq!(witness.statement.payout_atoms, 1);
    assert_eq!(
        witness.statement.outputs[0].1.units.units().unwrap().get(),
        a + b - dpos::Q
    );
    for mutation in 0..7 {
        let mut s = witness.statement.clone();
        match mutation {
            0 => s.inputs[1].pool = core.foreign_pool,
            1 => s.inputs[1].role = Role::SelfBond,
            2 => s.inputs[1].class = dpos::Class::Resolved,
            3 => s.outputs[0].1.units = Units::new((a + b) % dpos::Q + 1).unwrap().into(),
            4 => s.payout_atoms = 0,
            5 => s.nam_context = [99; 32],
            _ => s.root = fixture::field(99),
        }
        assert!(core.ledger.staking().unwrap().check(&s).is_err());
    }
    let plan = PlanData::from_witness(&witness, core.ledger.root()).unwrap();
    let alternate_plan = PlanData::from_witness(&alternate, core.ledger.root()).unwrap();
    let wallet_id = store
        .engine
        .component_export(&root.join("before-lock.archive"), &core.pages.descriptor())
        .unwrap()
        .wallet;
    store.fail_once(indexed_store::Failpoint::HeadDurable);
    assert!(matches!(
        store.dpos_reserve(&plan),
        Err(WalletError::PersistenceUncertain)
    ));
    drop(store);
    let mut store = from_engine(
        IndexedStore::component_reopen(&root.join("wallet"), context(&genesis), wallet_id).unwrap(),
    );
    let generation = store.generation();
    store.dpos_reserve(&plan).unwrap();
    assert_eq!(generation, store.generation());
    assert!(store.dpos_reserve(&alternate_plan).is_err());
    for nf in &witness.statement.nullifiers {
        assert!(store.dpos_claim_locked(&nf.bytes()).unwrap());
    }
    let candidate = core.prove(&witness);
    let competitor = core.prove(&alternate);
    let bytes = candidate.encode().unwrap();
    let usage = cec_nam::fees::candidate_resources(&candidate).unwrap();
    assert_eq!(usage.nullifier_writes, 2);
    assert_eq!(usage.output_appends, 1);
    assert_eq!(usage.monetary_proofs, 1);
    genesis
        .descriptor()
        .resource_policy()
        .check_capacity(usage)
        .unwrap();
    assert!(bytes.len() <= cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES);
    store.dpos_retain_candidate(&plan, &candidate).unwrap();
    let mut uncertain = import_mode(
        &root,
        "merge-uncertain",
        &mut store,
        &mut core,
        InventoryCompletion::Retain,
    );
    for nf in &witness.statement.nullifiers {
        assert!(uncertain.dpos_claim_locked(&nf.bytes()).unwrap());
    }
    assert!(matches!(
        audit_commission_inventory(
            &mut store,
            &mut core,
            &genesis,
            InventoryCompletion::Complete
        ),
        Err(WalletError::RecoveryGuarded)
    ));
    for writer in &core.writers {
        assert!(matches!(
            writer.reserve(&bytes).unwrap(),
            cec_store::VoteOutcome::Vote(_)
        ));
        assert!(writer.reserve(&competitor.encode().unwrap()).is_err());
    }
    let before = diagnostics(&core);
    let tree = core.ledger.tree_size();
    let next = seconds(&core) + 1;
    core.apply_at_with_stage_interruption(&candidate, next, 0);
    for nf in &witness.statement.nullifiers {
        assert!(core.ledger.staking().unwrap().claim_spent(nf.bytes()));
    }
    assert_eq!(core.ledger.tree_size(), tree + 1);
    assert_eq!(
        before.held_reserve.get() - diagnostics(&core).held_reserve.get(),
        dpos::Q
    );
    assert_eq!(
        diagnostics(&core).paid_native - before.paid_native,
        u128::from(dpos::Q)
    );
    assert_eq!(diagnostics(&core).held_reserve.get(), a + b - dpos::Q);
    let payout = confirm(&mut core, &mut store, secret, &witness, &plan, &candidate).unwrap();
    assert_eq!(payout.origin, candidate.identity().unwrap());
    assert_eq!(payout.position, tree);
    assert_eq!(payout.opening().unwrap().amount, 1);
    assert!(payout.opening().unwrap().owner == owner);
    let successor = claim(&mut store, &plan, 0);
    assert_eq!(
        successor.metadata.units.units().unwrap().get(),
        a + b - dpos::Q
    );
    let merged = import(&root, "merged-note-and-successor", &mut store, &mut core);
    missing_archive_page_refuses(&core, &merged, &root);
    drop(merged);
    for (i, input) in [left, right].iter().enumerate() {
        let cm = input
            .commitment(witness.statement.binding, dpos::Artifacts::profile())
            .unwrap()
            .bytes();
        refuse_snapshot(
            &root,
            &format!("missing-carry-branch-{i}"),
            &mut core,
            &mut store,
            &[key(b"p/dpos-claim/", &cm)],
            &[],
        );
    }
    for (label, key_) in [
        (
            "missing-mature-successor",
            key(b"p/dpos-claim/", &witness.statement.outputs[0].0.bytes()),
        ),
        (
            "missing-merge-payout-association",
            key(b"p/nam-note-association/", &payout.nullifier),
        ),
    ] {
        refuse_snapshot(&root, label, &mut core, &mut store, &[key_], &[]);
    }
    let spent = spend::run_exact(&root, &mut core, &mut store, secret, &payout);
    assert_eq!(spent.payout_nullifier, payout.nullifier);
    assert_eq!((spent.recipient_atoms, spent.fee_atoms), (1, 0));
    assert_eq!(core.spend(&payout.nullifier).unwrap(), Some(spent.tx));
    assert!(core.spend(&first_note.nullifier).unwrap().is_none());
    assert!(core.spend(&second_note.nullifier).unwrap().is_none());
    assert_eq!(store.nam_notes(None, 128).unwrap().len(), 3);
    assert_eq!(core.ledger.tree_size(), genesis.tree_size() + 4);
    assert_eq!(core.ledger.staking().unwrap().funded_fee_atoms(), 0);
    let current_stock = stock(&core, before_atoms + 1);
    let summary = audit(&mut store, &mut core, InventoryCompletion::Complete);
    let claims = summary["claims"].as_array().unwrap();
    assert_eq!(claims.len(), 11);
    assert_eq!(
        claims.iter().filter(|c| c["status"] == "CURRENT").count(),
        1
    );
    assert_eq!(
        claims
            .iter()
            .filter(|c| c["status"] == "CONSUMED_HISTORY")
            .count(),
        10
    );
    let mut metadata = old.metadata.clone();
    metadata.public_scan_count = core.payment_count().unwrap();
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
        old.engine
            .component_changed_snapshot(
                &root.join("stale-whole-merge-and-spend"),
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
    let recovered = import(&root, "post-spend-full-closure", &mut store, &mut core);
    drop(recovered);
    refuse_snapshot(
        &root,
        "missing-merge-note-spend",
        &mut core,
        &mut store,
        &[key(b"p/op/", &spent.tx)],
        &[],
    );
    core.conservation();
    core.replay_and_reopen();
    assert!(core.ledger.staking().unwrap().result(first_nf).unwrap() == &first);
    assert!(core.ledger.staking().unwrap().result(second_nf).unwrap() == &second);
    let provenance = serde_json::json!({"first_payout":first_note,"second_payout":second_note,"merge_plan":plan,"merge_payout":payout,
        "merge_inputs":witness.statement.nullifiers.iter().map(|n|hex::encode(n.bytes())).collect::<Vec<_>>(),"spend":hex::encode(spent.tx),"recipient_commitment":hex::encode(spent.recipient_commitment)});
    if let Ok(directory) = std::env::var("CEC_S06_P4_EVIDENCE") {
        let directory = Path::new(&directory);
        fs::create_dir_all(directory).unwrap();
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(directory.join("provenance.json"))
            .unwrap();
        use std::io::Write;
        file.write_all(&serde_json::to_vec_pretty(&provenance).unwrap())
            .unwrap();
    }
    eprintln!(
        "S06_P4_COMPONENT_RESULT {}",
        serde_json::json!({
            "first":{"request_height":239,"effective_height":242,"completion_heights":first_heights,
                "effective_seconds":first.effective_seconds,"maturity":first.metadata.maturity_seconds.to_string(),
                "deadline":first.liability_deadline,"asset_quanta":first.metadata.units.units().unwrap().get(),"requested_units":requested.get(),"carry":a},
            "second":{"request_height":249,"effective_height":482,"completion_heights":second_heights,
                "effective_seconds":second.effective_seconds,"maturity":second.metadata.maturity_seconds.to_string(),
                "deadline":second.liability_deadline,"asset_quanta":second.metadata.units.units().unwrap().get(),"requested_units":full.statement.inputs[0].units.get(),"carry":b},
            "merge":{"height":489,"seconds":next,"atoms":1,"remainder":a+b-dpos::Q,"candidate_bytes":bytes.len(),"proof_bytes":candidate.proof.len(),
                "public_bytes":usage.public_bytes,"decode_items":usage.decode_items,"proofs":usage.monetary_proofs,"queries":usage.state_queries,"nullifiers":usage.nullifier_writes,"native_appends":usage.output_appends},
            "spend":{"height":core.ledger.height(),"seconds":spent.seconds,"recipient_atoms":1,"change_atoms":0,"fee_atoms":0,"genuine_proofs":spent.genuine_proofs},
            "genuine_dpos_proofs":core.proof_count,"current_stock_quanta":current_stock.to_string(),"current_claims":1,"history_claims":10,
            "remaining_delegation_units":diagnostics(&core).delegator_units.get(),"stage_child_exit":73,"encrypted_two_lock_reopen":true,"complete_replay":true,
            "native_pndr_live_activation":"NOT_RUN","accounting":core.public_accounting()})
    );
    drop(uncertain);
    drop(stale);
    drop(old);
    drop(store);
    drop(core);
    fs::remove_dir_all(root).unwrap();
}

#[path = "dpos_operator_tests.rs"]
mod operator_tests;
