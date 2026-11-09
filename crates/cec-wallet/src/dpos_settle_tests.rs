//! S06-P2 extends the genuine P1 path. All time/evidence inputs are COMPONENT DATA.
use super::*;
use cec_ledger::staking::{EvidenceStatus, ExitResult, ObservedEvidence};

fn observation(core: &Core, result: &ExitResult, seconds: u64) -> ObservedEvidence {
    ObservedEvidence {
        identity: [201; 32],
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

pub(super) fn run(
    root: &Path,
    core: &mut Core,
    store: &mut WalletStore,
    secret: FieldBytes,
    operator: FieldBytes,
    active: &dpos::Claim,
    exit: &dpos::Claim,
    result: &ExitResult,
    with_redemption: bool,
) {
    let crypto = cec_crypto::NativeCrypto::new();
    let genesis = core.initial.clone();
    let amount = exit.metadata.units;
    let maturity = u64::try_from(exit.metadata.maturity_seconds).unwrap();
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .closure_metadata(&exit.metadata)
            .is_err()
    );
    assert!(
        crate::dpos_owner::continuation_witness(
            core.ledger.staking().unwrap(),
            secret,
            vec![exit.clone()],
            Action::Settle,
            None,
            core.ledger.descriptor().nam_context().identity(),
            core.ledger.root(),
        )
        .is_err()
    );
    // Contiguous common blocks, ordinary subsidy once per block. No catch-up issuance.
    core.apply_at(None, result.liability_deadline, 0, vec![]);
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .closure_metadata(&exit.metadata)
            .is_err()
    );
    core.apply_at(None, maturity - 1, 999_999_999, vec![]);
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .closure_metadata(&exit.metadata)
            .is_err()
    );
    core.apply_at(None, maturity - 1, 999_999_999, vec![]);
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .closure_metadata(&exit.metadata)
            .is_err()
    );
    let premature = core.ledger.clone(); // isolated reducer DATA; no signing journal fork
    core.apply_at(None, maturity, 0, vec![]);
    let witness = continuation(core, secret, exit.clone(), Action::Settle, None);
    let alternate = continuation(core, secret, exit.clone(), Action::Settle, None);
    let plan = PlanData::from_witness(&witness, core.ledger.root()).unwrap();
    let alternate_plan = PlanData::from_witness(&alternate, core.ledger.root()).unwrap();
    let mut expected_output = exit.metadata.clone();
    expected_output.class = dpos::Class::Resolved;
    assert!(witness.statement.outputs[0].1 == expected_output);
    assert_eq!(witness.statement.payout_atoms, 0);
    assert!(witness.statement.payout_commitment.is_none());
    // Malformed statement/economic refusals, distinct from proof verification.
    for mutation in 0..8 {
        let mut s = witness.statement.clone();
        match mutation {
            0 => s.outputs[0].1.units = Units::new(amount.get() + 1).unwrap().into(),
            1 => s.outputs[0].1.maturity_seconds += 1,
            2 => s.outputs[0].1.effective_height += 1,
            3 => s.outputs[0].1.exposures[0].basis = Units::ZERO.into(),
            4 => s.outputs[0].1.pool = core.foreign_pool,
            5 => s.inputs[0].role = Role::SelfBond,
            6 => s.root = fixture::field(99),
            _ => s.nam_context = [99; 32],
        }
        assert!(core.ledger.staking().unwrap().check(&s).is_err());
    }
    for field in 0..3 {
        let mut incompatible = exit.metadata.clone();
        let e = &mut incompatible.exposures[0];
        match field {
            0 => e.accounted = Units::new(1).unwrap(),
            1 => e.paid = Units::new(1).unwrap(),
            _ => e.debt = Units::new(1).unwrap(),
        }
        assert!(
            core.ledger
                .staking()
                .unwrap()
                .closure_metadata(&incompatible)
                .is_err()
        );
    }
    assert!(
        crate::dpos_owner::continuation_witness(
            core.ledger.staking().unwrap(),
            operator,
            vec![exit.clone()],
            Action::Settle,
            None,
            core.ledger.descriptor().nam_context().identity(),
            core.ledger.root(),
        )
        .is_err()
    );
    store.dpos_reserve(&plan).unwrap();
    let generation = store.generation();
    store.dpos_reserve(&plan).unwrap();
    assert_eq!(store.generation(), generation);
    assert!(store.dpos_reserve(&alternate_plan).is_err());
    let candidate = core.prove(&witness);
    let alternate_candidate = core.prove(&alternate);
    let nf = witness.statement.nullifiers[0].bytes();
    assert_eq!(nf, alternate.statement.nullifiers[0].bytes());
    assert!(candidate.identity().unwrap() != alternate_candidate.identity().unwrap());
    store.dpos_retain_candidate(&plan, &candidate).unwrap();
    let pending = import_mode(
        root,
        "uncertain-settle",
        store,
        core,
        InventoryCompletion::Retain,
    );
    drop(pending);
    assert!(matches!(
        audit_commission_inventory(store, core, &genesis, InventoryCompletion::Complete),
        Err(WalletError::RecoveryGuarded)
    ));
    // Genuine proof/certificates are reused on reducer DATA branches. No real key
    // or journal is duplicated to manufacture inconsistent financial histories.
    let entries = core.certified_entries(Some(&candidate));
    let (ctx, native) = core.next_input(maturity, 0, vec![]);
    let mut early_ctx = ctx;
    early_ctx.height = premature.height() + 1;
    early_ctx.time = Some(cec_ledger::ConsensusTime {
        seconds: (maturity - 1) as i64,
        nanos: 999_999_999,
    });
    assert!(
        premature
            .staking()
            .unwrap()
            .check(&witness.statement)
            .is_err()
    );
    assert!(
        premature
            .prepare_with_native_context(&crypto, early_ctx, &entries, &native)
            .is_err()
    );
    let before_hash = core.ledger.state_hash();
    for i in 0..4 {
        let mut e = observation(core, result, maturity);
        e.identity[0] += i;
        match i {
            1 => {
                e.validator = Some(
                    core.ledger
                        .staking()
                        .unwrap()
                        .authority_at(ctx.height)
                        .unwrap()[0]
                        .consensus,
                );
                e.kind = 1;
            }
            2 => {
                e.validator = Some([99; 32]);
                e.kind = 2;
            }
            3 => {
                e.offense_height = 1;
                e.offense_seconds = 1;
                e.offense_nanos = 0;
            }
            _ => (),
        }
        let (blocked_ctx, blocked_native) = core.next_input(maturity, 0, vec![e]);
        assert!(
            core.ledger
                .prepare_with_native_context(&crypto, blocked_ctx, &entries, &blocked_native)
                .is_err()
        );
        assert!(
            core.pages
                .prepare_with_native_context(&crypto, blocked_ctx, &entries, &blocked_native)
                .is_err()
        );
        for writer in &core.writers {
            assert!(
                writer
                    .prepare_checkpoint_with_native_context(
                        blocked_ctx,
                        &entries,
                        blocked_ctx.engine_hash.unwrap(),
                        &blocked_native
                    )
                    .is_err()
            );
            assert_eq!(writer.snapshot().unwrap().state_hash(), before_hash);
            assert!(writer.checkpoint_record(ctx.height).unwrap().is_none());
        }
        // Retain an uncertain candidate even when the next observed state blocks it.
        let mut blocked = core.ledger.clone();
        let p = blocked
            .prepare_with_native_context(&crypto, blocked_ctx, &[], &blocked_native)
            .unwrap();
        blocked.activate(&p).unwrap();
        assert!(
            blocked
                .validate_retained_payment(&crypto, &candidate.encode().unwrap())
                .is_err()
        );
        let mut view = ArchivedView {
            core,
            state: blocked.staking().unwrap().clone(),
        };
        audit_commission_inventory(store, &mut view, &genesis, InventoryCompletion::Retain)
            .unwrap();
        assert!(matches!(
            audit_commission_inventory(store, &mut view, &genesis, InventoryCompletion::Complete),
            Err(WalletError::RecoveryGuarded)
        ));
    }
    let mut missing = native.clone();
    missing.evidence_hash = [0; 32];
    for writer in &core.writers {
        assert!(
            writer
                .prepare_checkpoint_with_context(ctx, &entries, ctx.engine_hash.unwrap())
                .is_err()
        );
    }
    assert!(
        core.ledger
            .prepare_with_native_context(&crypto, ctx, &entries, &missing)
            .is_err()
    );
    let mut missing_time = ctx;
    missing_time.time = None;
    assert!(
        core.ledger
            .prepare_with_native_context(&crypto, missing_time, &entries, &native)
            .is_err()
    );
    assert_eq!(core.ledger.state_hash(), before_hash);
    for writer in &core.writers {
        assert!(
            writer
                .reserve(&alternate_candidate.encode().unwrap())
                .is_err()
        );
    }
    let reward_only = core
        .ledger
        .prepare_with_native_context(&crypto, ctx, &[], &native)
        .unwrap();
    let held_before = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap()
        .held_reserve;
    let active_before = active_value(
        active.metadata.units,
        core.ledger
            .staking()
            .unwrap()
            .diagnostics_for(core.own_pool)
            .unwrap(),
    );
    core.apply_at_with_stage_interruption(&candidate, maturity, 0);
    let tx = candidate.identity().unwrap();
    let at = core.ledger.applied()[&tx];
    assert_eq!(at.0, ctx.height);
    assert!(core.ledger.staking().unwrap().claim_spent(nf));
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .result(result.request)
            .unwrap()
            == result
    );
    for pool in core.ledger.staking().unwrap().pool_ids() {
        let after = core
            .ledger
            .staking()
            .unwrap()
            .diagnostics_for(pool)
            .unwrap();
        let mut subsidy_only = reward_only
            .staking()
            .unwrap()
            .diagnostics_for(pool)
            .unwrap();
        assert_eq!(after.claim_count, subsidy_only.claim_count + 1);
        assert_eq!(after.reserved_slots + 1, subsidy_only.reserved_slots);
        subsidy_only.claim_count = after.claim_count;
        subsidy_only.reserved_slots = after.reserved_slots;
        assert_eq!(after, subsidy_only); // Settle has exactly zero asset/stake/reward delta.
    }
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .diagnostics_for(core.own_pool)
            .unwrap()
            .held_reserve,
        held_before
    );
    assert_eq!(held_before, amount);
    assert!(
        active_value(
            active.metadata.units,
            core.ledger
                .staking()
                .unwrap()
                .diagnostics_for(core.own_pool)
                .unwrap()
        ) > active_before
    );
    public_positions(store, core);
    audit_commission_inventory(store, core, &genesis, InventoryCompletion::Retain).unwrap();
    assert!(matches!(
        audit_commission_inventory(store, core, &genesis, InventoryCompletion::Complete),
        Err(WalletError::RecoveryGuarded)
    ));
    let included = import_mode(
        root,
        "settle-included-before-confirm",
        store,
        core,
        InventoryCompletion::Retain,
    );
    // Lose the selected encrypted Head reply; reopen the ORIGINAL wallet and retry exactly.
    let wallet_id = store
        .engine
        .component_export(
            &root.join("settle-before-confirm.archive"),
            &core.pages.descriptor(),
        )
        .unwrap()
        .wallet;
    store.fail_once(indexed_store::Failpoint::HeadDurable);
    assert!(matches!(
        store.dpos_confirm_rows(&plan, tx, at, None, None),
        Err(WalletError::PersistenceUncertain)
    ));
    // Swap out the handle so the original selected head can be reopened without copying history.
    drop(std::mem::replace(store, included));
    *store = from_engine(
        IndexedStore::component_reopen(&root.join("wallet"), context(&core.initial), wallet_id)
            .unwrap(),
    );
    let generation = store.generation();
    store.dpos_confirm_rows(&plan, tx, at, None, None).unwrap();
    assert_eq!(store.generation(), generation);
    let resolved = claim(store, &plan, 0);
    assert!(resolved.metadata == expected_output);
    assert!(resolved.owner() == exit.owner());
    assert_eq!(store.dpos_claims().unwrap().len(), 5);
    let summary = audit(store, core, InventoryCompletion::Complete);
    let claims = summary["claims"].as_array().unwrap();
    assert_eq!(
        claims.iter().filter(|r| r["status"] == "CURRENT").count(),
        2
    );
    assert_eq!(
        claims
            .iter()
            .filter(|r| r["status"] == "CONSUMED_HISTORY")
            .count(),
        3
    );
    let s = plan.public().unwrap();
    let removed = vec![
        key(b"p/dpos-plan/", &plan.id),
        key(b"p/dpos-candidate/", &plan.id),
        key(b"p/dpos-claim/", &s.outputs[0].0.bytes()),
        current_key(b"dpos-status/", &plan.id)
            .unwrap()
            .as_bytes()
            .to_vec(),
        current_key(b"dpos-lock/", &nf).unwrap().as_bytes().to_vec(),
    ];
    let mut stale = from_engine(
        store
            .engine
            .component_changed_snapshot(
                &root.join("stale-whole-settlement"),
                context(&core.initial),
                &removed,
                &[],
                None,
            )
            .unwrap(),
    );
    stale.audit_dpos_owner().unwrap();
    assert!(
        audit_commission_inventory(&mut stale, core, &genesis, InventoryCompletion::Complete)
            .is_err()
    );
    drop(stale);
    for (cm, label) in [
        (s.outputs[0].0.bytes(), "missing-resolved-successor"),
        exit.commitment(witness.statement.binding, dpos::Artifacts::profile())
            .map(|cm| (cm.bytes(), "missing-exit-ancestor"))
            .unwrap(),
    ] {
        let mut bad = from_engine(
            store
                .engine
                .component_changed_snapshot(
                    &root.join(label),
                    context(&core.initial),
                    &[key(b"p/dpos-claim/", &cm)],
                    &[],
                    None,
                )
                .unwrap(),
        );
        assert!(
            audit_commission_inventory(&mut bad, core, &genesis, InventoryCompletion::Complete)
                .is_err()
        );
    }
    let imported = import(root, "resolved-closure", store, core);
    drop(imported);
    if with_redemption {
        super::redemption_tests::run(
            root, core, store, secret, operator, active, &resolved, result,
        );
        return;
    }
    // A later observation blocks current readiness, while accepted history and its
    // opening remain valid. This is no payout waiver or native completeness claim.
    let later = observation(core, result, maturity + 1);
    core.apply_at(None, maturity + 1, 0, vec![later]);
    assert_eq!(
        core.ledger.staking().unwrap().evidence_status(),
        EvidenceStatus::Unresolved
    );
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
            .redeemed_metadata(&resolved.metadata)
            .is_err()
    );
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .historical_closure_metadata(&exit.metadata, at.0)
            .unwrap()
            == resolved.metadata
    );
    assert!(
        store
            .dpos_claim(&s.outputs[0].0.bytes())
            .unwrap()
            .opening()
            .unwrap()
            .encode()
            .unwrap()
            == resolved.encode().unwrap()
    );
    let imported = import(root, "resolved-after-later-observation", store, core);
    drop(imported);
    assert!(
        core.ledger
            .validate_retained_payment(&crypto, &candidate.encode().unwrap())
            .is_err()
    );
    assert_eq!(core.ledger.fees(), 0);
    assert_eq!(core.ledger.tree_size(), core.initial.tree_size());
    core.conservation();
    eprintln!(
        "S06_P2_COMPONENT_RESULT {}",
        serde_json::json!({
            "settlement_height":at.0,"settlement_seconds":maturity,"settlement_nanos":0,
            "effective_seconds":result.effective_seconds,"effective_nanos":result.effective_nanos,
            "maturity_seconds":maturity,"liability_deadline":result.liability_deadline,
            "asset_quanta":amount.get(),"held_before_settle":held_before.get(),"held_after_settle":amount.get(),
            "settlement_operation_asset_delta":0,"settlement_payout_fee_burn":0,
            "normal_subsidy_atoms_per_block":4_000_000,"current_leaves":2,"private_history_rows":5,
            "same_block_evidence_refusals":4,"settle_proofs_generated":2,"genuine_claim_proofs_total":core.proof_count,
            "historical_audit_after_later_observation":true,"imported_destinations_guarded":true,
            "stage_child_exit":73,"encrypted_confirmation_reopen":true,"accounting":core.public_accounting(),
            "native_evidence_completeness":"NOT_RUN","payout":"NOT_RUN"
        })
    );
}
