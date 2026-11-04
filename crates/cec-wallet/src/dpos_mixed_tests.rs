//! P12 joined encrypted-wallet/core test. No native replay token or writer restore.
use super::*;
#[path = "dpos_mixed_fixture.rs"]
mod fixture;
use cec_abci::joint_head::Context;
use cec_nam::{
    dpos::{Action, Witness},
    operation::Candidate,
};
use dpos_owner_store::{PlanData, ResultData, financial_source};
use fixture::Core;
use pndr_recovery::{InventoryCompletion, audit_commission_inventory};
use rand_core::RngCore;
use std::{fs, os::unix::fs::OpenOptionsExt, path::Path};

fn context(ledger: &cec_ledger::Ledger) -> Context {
    let c = ledger.context();
    Context {
        network: c.network,
        config: c.config,
        genesis: ledger.genesis_hash(),
        profile: c.profile,
    }
}
fn metadata(ledger: &cec_ledger::Ledger, seed: [u8; 32]) -> Metadata {
    metadata_for_context(&context(ledger), seed, ledger.descriptor().fee())
}
fn metadata_for_context(c: &Context, seed: [u8; 32], fee: u64) -> Metadata {
    Metadata {
        schema: DOMAIN.into(),
        seed,
        network: c.network,
        profile: c.profile,
        binding: Some(BindingData {
            config: c.config,
            genesis: c.genesis,
            fee,
        }),
        recovery_v2: false,
        next_receiver: [0; 11],
        next_change: [0; 11],
        seed_only_guard: false,
        contradiction_guard: false,
        contradiction: None,
        observed_floor: None,
        private_floor: None,
        operation_count: 0,
        receipt_count: 0,
        event_count: 0,
        intent_count: 0,
        resolution_cursor: 0,
        public_scan_count: 0,
        swap_scan_count: 0,
        swap_credit_objects: 0,
        swap_credit_heads: 0,
        swap_count: 0,
        native_control_count: 0,
        native_control_objects: 0,
        native_control_heads: 0,
        native_control_counts: [0; 4],
        active_ordinary: 0,
        active_recovery: 0,
        admission: Admission {
            ordinary_active: 4096,
            recovery_reserve: 1024,
        },
        completion: CompletionBudget::default(),
    }
}
fn from_engine(mut engine: IndexedStore) -> WalletStore {
    let metadata: Metadata = decode(engine.metadata().unwrap()).unwrap();
    metadata.validate().unwrap();
    let generation = engine.generation();
    WalletStore {
        engine,
        metadata,
        committed_metadata: None,
        committed_generation: generation,
        final_operation_failure: None,
        intent_reservation_failure: None,
    }
}
fn fresh(path: &Path, ledger: &cec_ledger::Ledger, seed: [u8; 32]) -> WalletStore {
    let metadata = metadata(ledger, seed);
    from_engine(
        IndexedStore::component_create(
            path,
            encode(&metadata).unwrap().to_vec(),
            [51; 32],
            context(ledger),
        )
        .unwrap(),
    )
}
fn public_positions(store: &mut WalletStore, core: &mut Core) {
    use pndr_recovery::DposRecoveryView;
    let mut batch = store.batch();
    for i in 0..core.payment_count().unwrap() {
        let row = core.payment(i).unwrap();
        batch
            .current(
                current_key(b"public-payment/", &row.tx).unwrap(),
                &PaymentPositionData {
                    global_index: i,
                    height: row.height,
                    index: row.index,
                    first_position: row.first_position,
                },
            )
            .unwrap();
    }
    batch.metadata.public_scan_count = core.payment_count().unwrap();
    store.commit(batch).unwrap();
}
fn settle(core: &mut Core, store: &mut WalletStore, witness: Witness) -> (PlanData, Candidate) {
    let plan = PlanData::from_witness(&witness, core.ledger.root()).unwrap();
    store.dpos_reserve(&plan).unwrap();
    let candidate = core.prove(&witness);
    store.dpos_retain_candidate(&plan, &candidate).unwrap();
    core.apply(Some(&candidate));
    let tx = candidate.identity().unwrap();
    let inclusion = *core.ledger.applied().get(&tx).unwrap();
    let result = (witness.statement.action == Action::CaptureReserve).then(|| {
        let result = core
            .ledger
            .staking()
            .unwrap()
            .reserve_result_by_identity(
                core.ledger
                    .staking()
                    .unwrap()
                    .reserve_result(
                        witness.statement.reserve_selection.unwrap().pool,
                        witness.statement.entitlement,
                    )
                    .unwrap()
                    .identity,
            )
            .unwrap();
        ResultData::authenticated(&plan, tx, inclusion, result).unwrap()
    });
    store
        .dpos_confirm_rows(&plan, tx, inclusion, None, result.as_ref())
        .unwrap();
    let generation = store.generation();
    store
        .dpos_confirm_rows(&plan, tx, inclusion, None, result.as_ref())
        .unwrap();
    assert_eq!(store.generation(), generation);
    public_positions(store, core);
    (plan, candidate)
}
fn audit(
    store: &mut WalletStore,
    core: &mut Core,
    complete: InventoryCompletion,
) -> serde_json::Value {
    let genesis = core.initial.clone();
    serde_json::to_value(audit_commission_inventory(store, core, &genesis, complete).unwrap())
        .unwrap()
}
fn key(prefix: &[u8], id: &[u8; 32]) -> Vec<u8> {
    [prefix, id.as_slice()].concat()
}
fn wrapped(value: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"schema":DOMAIN,"data":value})).unwrap()
}

#[test]
#[ignore = "P12 focused archive DATA grammar: genuine genesis only, no commission proof"]
fn mixed_component_archive_envelope_roundtrip() {
    let root = crate::tests::scratch();
    eprintln!("P12_COMPONENT_SCRATCH {}", root.display());
    let mut seed = [0; 32];
    let mut foreign_seed = [0; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    rand_core::OsRng.fill_bytes(&mut foreign_seed);
    let own = crate::nam_spending_secret(&seed).unwrap();
    let foreign = crate::nam_spending_secret(&foreign_seed).unwrap();
    let mut core = Core::new(&root, own, foreign);
    core.apply(None);
    let mut store = fresh(&root.join("wallet"), &core.initial, seed);
    let archive = root.join("component.archive");
    let selection = store
        .engine
        .component_export(&archive, &core.pages.descriptor())
        .unwrap();
    let destination = root.join("imported");
    let mut recovered = from_engine(
        IndexedStore::component_import(&destination, &archive, &selection, context(&core.initial))
            .unwrap(),
    );
    assert!(recovered.check_native_writable().is_err());
    assert_eq!(
        audit(&mut recovered, &mut core, InventoryCompletion::Complete),
        audit(&mut store, &mut core, InventoryCompletion::Complete)
    );
    drop(recovered);
    let mut recovered = from_engine(
        IndexedStore::component_reopen_import(
            &destination,
            context(&core.initial),
            selection.wallet,
        )
        .unwrap(),
    );
    assert!(recovered.check_native_writable().is_err());
    drop(recovered);
    drop(store);
    drop(core);
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[ignore = "P12 genuine joined component: seven owner proofs, encrypted archive and four guarded writers"]
fn genuine_mixed_inventory_archive_import_and_recovered_continuation() {
    let root = crate::tests::scratch();
    eprintln!("P12_COMPONENT_SCRATCH {}", root.display());
    let mut seed = [0; 32];
    let mut foreign_seed = [0; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    rand_core::OsRng.fill_bytes(&mut foreign_seed);
    let own_secret = crate::nam_spending_secret(&seed).unwrap();
    let foreign_secret = crate::nam_spending_secret(&foreign_seed).unwrap();
    let mut core = Core::new(&root, own_secret, foreign_secret);
    let mut store = fresh(&root.join("wallet"), &core.initial, seed);
    core.accrue(true);
    let witness = core.share(core.own_pool, own_secret);
    let (c1, _) = settle(&mut core, &mut store, witness);
    core.accrue(false);
    let witness = core.capture(core.own_pool, own_secret);
    let (r1_capture, _) = settle(&mut core, &mut store, witness);
    let r1 = core
        .ledger
        .staking()
        .unwrap()
        .reserve_result(core.own_pool, r1_capture.public().unwrap().entitlement)
        .unwrap()
        .identity;
    let witness = core.realize(r1, own_secret);
    let (r1_realize, _) = settle(&mut core, &mut store, witness);
    let stale_archive = root.join("stale.archive");
    let stale_selection = store
        .engine
        .component_export(&stale_archive, &core.pages.descriptor())
        .unwrap();
    core.accrue(false);
    let witness = core.capture(core.own_pool, own_secret);
    let (r2_capture, _) = settle(&mut core, &mut store, witness);
    let r2 = core
        .ledger
        .staking()
        .unwrap()
        .reserve_result(core.own_pool, r2_capture.public().unwrap().entitlement)
        .unwrap()
        .clone();
    assert!(r2.amount > cec_nam::dpos::Units::ZERO && r2.realized_height.is_none());
    let foreign = core.share(core.foreign_pool, foreign_secret);
    let candidate = core.prove(&foreign);
    core.apply(Some(&candidate));
    public_positions(&mut store, &mut core);
    let before = audit(&mut store, &mut core, InventoryCompletion::Complete);
    assert_eq!(before["claims"].as_array().unwrap().len(), 2);
    assert_eq!(before["results"].as_array().unwrap().len(), 2);
    assert_eq!(core.ledger.staking().unwrap().commitments().len(), 3);
    assert_eq!(store.dpos_plans().unwrap().len(), 4);
    assert_eq!(store.dpos_claims().unwrap().len(), 2);
    let stale_engine = IndexedStore::component_import(
        &root.join("stale-import"),
        &stale_archive,
        &stale_selection,
        context(&core.initial),
    )
    .unwrap();
    let mut stale = from_engine(stale_engine);
    stale.audit_dpos_owner().unwrap();
    let genesis = core.initial.clone();
    assert!(
        audit_commission_inventory(
            &mut stale,
            &mut core,
            &genesis,
            InventoryCompletion::Complete
        )
        .is_err()
    );
    assert!(stale.check_native_writable().is_err());
    drop(stale);

    let archive = root.join("mixed.archive");
    let selection = store
        .engine
        .component_export(&archive, &core.pages.descriptor())
        .unwrap();
    let restored_path = root.join("imported");
    let engine = IndexedStore::component_import(
        &restored_path,
        &archive,
        &selection,
        context(&core.initial),
    )
    .unwrap();
    let mut recovered = from_engine(engine);
    assert!(recovered.check_native_writable().is_err());
    assert_eq!(
        audit(&mut recovered, &mut core, InventoryCompletion::Complete),
        before
    );
    let recovered_seed = recovered.seed_copy().unwrap();
    let recovered_secret = crate::nam_spending_secret(&recovered_seed).unwrap();
    assert!(recovered_secret == own_secret);
    assert_eq!(
        recovered.dpos_result(&r2.identity).unwrap().amount,
        r2.amount.get()
    );
    assert_eq!(recovered.dpos_claims().unwrap().len(), 2);
    assert_eq!(
        serde_json::to_value(recovered.dpos_claims().unwrap()).unwrap(),
        serde_json::to_value(store.dpos_claims().unwrap()).unwrap()
    );
    assert_eq!(
        serde_json::to_value(recovered.dpos_plans().unwrap()).unwrap(),
        serde_json::to_value(store.dpos_plans().unwrap()).unwrap()
    );
    drop(recovered);
    let mut recovered = from_engine(
        IndexedStore::component_reopen_import(
            &restored_path,
            context(&core.initial),
            selection.wallet,
        )
        .unwrap(),
    );
    assert_eq!(
        audit(&mut recovered, &mut core, InventoryCompletion::Complete),
        before
    );
    assert!(recovered.check_native_writable().is_err());

    // Every refusal uses detached encrypted DATA. No accepted note/result is injected.
    let genesis = core.initial.clone();
    let claims = recovered.dpos_claims().unwrap();
    let c1_cm = c1.public().unwrap().outputs[0].0.bytes();
    let candidate_key = key(b"p/dpos-candidate/", &c1.id);
    let c1_source = financial_source(&c1.public().unwrap()).unwrap().unwrap();
    let source_key = current_key(b"dpos-adopt/", &c1_source)
        .unwrap()
        .as_bytes()
        .to_vec();
    let status_key = current_key(b"dpos-status/", &c1.id)
        .unwrap()
        .as_bytes()
        .to_vec();
    let r2_key = key(b"p/dpos-reserve-result/", &r2.identity);
    // The complete R2 private group can be omitted while all public positions,
    // counters and earlier private records remain internally valid.
    let r2_source = financial_source(&r2_capture.public().unwrap())
        .unwrap()
        .unwrap();
    let removed = [
        key(b"p/dpos-plan/", &r2_capture.id),
        key(b"p/dpos-candidate/", &r2_capture.id),
        current_key(b"dpos-status/", &r2_capture.id)
            .unwrap()
            .as_bytes()
            .to_vec(),
        current_key(b"dpos-adopt/", &r2_source)
            .unwrap()
            .as_bytes()
            .to_vec(),
        r2_key.clone(),
    ];
    let mut subset = from_engine(
        recovered
            .engine
            .component_changed_snapshot(
                &root.join("internally-valid-stale-subset"),
                context(&core.initial),
                &removed,
                &[],
                None,
            )
            .unwrap(),
    );
    subset.audit_dpos_owner().unwrap();
    assert!(
        audit_commission_inventory(
            &mut subset,
            &mut core,
            &genesis,
            InventoryCompletion::Complete
        )
        .is_err()
    );
    drop(subset);
    let r2_status = recovered.dpos_status(&r2_capture.id).unwrap();
    let mut unconfirmed = r2_status;
    unconfirmed.confirmed = None;
    let mut included = from_engine(
        recovered
            .engine
            .component_changed_snapshot(
                &root.join("included-unconfirmed"),
                context(&core.initial),
                &[r2_key.clone()],
                &[(
                    current_key(b"dpos-status/", &r2_capture.id)
                        .unwrap()
                        .as_bytes()
                        .to_vec(),
                    wrapped(serde_json::to_value(unconfirmed).unwrap()),
                )],
                None,
            )
            .unwrap(),
    );
    let generation = included.generation();
    audit_commission_inventory(
        &mut included,
        &mut core,
        &genesis,
        InventoryCompletion::Retain,
    )
    .unwrap();
    assert!(matches!(
        audit_commission_inventory(
            &mut included,
            &mut core,
            &genesis,
            InventoryCompletion::Complete
        ),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(included.dpos_source_locked(&r2_source).unwrap());
    assert_eq!(included.generation(), generation);
    drop(included);
    for missing in [
        key(b"p/dpos-claim/", &c1_cm),
        candidate_key.clone(),
        source_key.clone(),
        status_key.clone(),
        r2_key.clone(),
    ] {
        let path = root.join(format!(
            "missing-{}",
            hex::encode(sha2::Sha256::digest(&missing))
        ));
        let mut bad = from_engine(
            recovered
                .engine
                .component_changed_snapshot(&path, context(&core.initial), &[missing], &[], None)
                .unwrap(),
        );
        assert!(
            audit_commission_inventory(
                &mut bad,
                &mut core,
                &genesis,
                InventoryCompletion::Complete
            )
            .is_err()
        );
    }
    let claim = claims.iter().find(|c| c.plan == c1.id).unwrap();
    for field in ["claim", "binding", "profile", "plan"] {
        let mut value = serde_json::to_value(claim).unwrap();
        if field == "claim" {
            value[field] = "00".into();
        } else {
            value[field] = serde_json::json!([99u8; 32].to_vec());
        }
        let mut bad = from_engine(
            recovered
                .engine
                .component_changed_snapshot(
                    &root.join(format!("altered-{field}")),
                    context(&core.initial),
                    &[],
                    &[(key(b"p/dpos-claim/", &c1_cm), wrapped(value))],
                    None,
                )
                .unwrap(),
        );
        assert!(
            audit_commission_inventory(
                &mut bad,
                &mut core,
                &genesis,
                InventoryCompletion::Complete
            )
            .is_err()
        );
    }
    for field in ["amount", "origin", "predecessor", "realized_height"] {
        let mut value = serde_json::to_value(recovered.dpos_result(&r2.identity).unwrap()).unwrap();
        value[field] = match field {
            "origin" => serde_json::json!([99u8; 32].to_vec()),
            "realized_height" => serde_json::json!(core.ledger.height()),
            "predecessor" => serde_json::json!(99),
            _ => serde_json::json!(r2.amount.get() + 1),
        };
        let mut bad = from_engine(
            recovered
                .engine
                .component_changed_snapshot(
                    &root.join(format!("result-{field}")),
                    context(&core.initial),
                    &[],
                    &[(r2_key.clone(), wrapped(value))],
                    None,
                )
                .unwrap(),
        );
        assert!(
            audit_commission_inventory(
                &mut bad,
                &mut core,
                &genesis,
                InventoryCompletion::Complete
            )
            .is_err()
        );
    }
    let mut bad = from_engine(
        recovered
            .engine
            .component_changed_snapshot(
                &root.join("duplicate-alias"),
                context(&core.initial),
                &[],
                &[(
                    key(b"p/dpos-claim/", &[99; 32]),
                    wrapped(serde_json::to_value(claim).unwrap()),
                )],
                None,
            )
            .unwrap(),
    );
    assert!(
        audit_commission_inventory(&mut bad, &mut core, &genesis, InventoryCompletion::Complete)
            .is_err()
    );
    drop(bad);
    let mut bad = from_engine(
        recovered
            .engine
            .component_changed_snapshot(
                &root.join("wrong-source"),
                context(&core.initial),
                &[],
                &[(
                    source_key.clone(),
                    wrapped(serde_json::json!(r1_realize.id)),
                )],
                None,
            )
            .unwrap(),
    );
    assert!(
        audit_commission_inventory(&mut bad, &mut core, &genesis, InventoryCompletion::Complete)
            .is_err()
    );
    drop(bad);
    let c1_tx = recovered.dpos_candidate(&c1.id).unwrap().unwrap().id;
    let position_key = current_key(b"public-payment/", &c1_tx)
        .unwrap()
        .as_bytes()
        .to_vec();
    let mut bad = from_engine(
        recovered
            .engine
            .component_changed_snapshot(
                &root.join("missing-public-position"),
                context(&core.initial),
                &[position_key.clone()],
                &[],
                None,
            )
            .unwrap(),
    );
    assert!(
        audit_commission_inventory(&mut bad, &mut core, &genesis, InventoryCompletion::Complete)
            .is_err()
    );
    drop(bad);
    let original_position: PaymentPositionData =
        decode(&recovered.engine.read(&position_key).unwrap().unwrap()).unwrap();
    for field in ["global_index", "height", "index", "first_position"] {
        let mut value = serde_json::to_value(&original_position).unwrap();
        value[field] = serde_json::json!(99);
        let mut bad = from_engine(
            recovered
                .engine
                .component_changed_snapshot(
                    &root.join(format!("position-{field}")),
                    context(&core.initial),
                    &[],
                    &[(position_key.clone(), wrapped(value))],
                    None,
                )
                .unwrap(),
        );
        assert!(
            audit_commission_inventory(
                &mut bad,
                &mut core,
                &genesis,
                InventoryCompletion::Complete
            )
            .is_err()
        );
    }
    let mut zero_count = serde_json::to_value(&recovered.metadata).unwrap();
    zero_count["public_scan_count"] = 0.into();
    let mut bad = from_engine(
        recovered
            .engine
            .component_changed_snapshot(
                &root.join("misleading-zero-count"),
                context(&core.initial),
                &[],
                &[],
                Some(wrapped(zero_count)),
            )
            .unwrap(),
    );
    assert!(
        audit_commission_inventory(&mut bad, &mut core, &genesis, InventoryCompletion::Complete)
            .is_err()
    );
    drop(bad);
    let mut over = Vec::new();
    for i in 0..=dpos_owner_store::MAX_PLANS {
        let mut alias = [98; 32];
        alias[..8].copy_from_slice(&(i as u64).to_le_bytes());
        over.push((
            key(b"p/dpos-plan/", &alias),
            wrapped(serde_json::to_value(&c1).unwrap()),
        ));
    }
    let mut bad = from_engine(
        recovered
            .engine
            .component_changed_snapshot(
                &root.join("bounded-plan-enumeration"),
                context(&core.initial),
                &[],
                &over,
                None,
            )
            .unwrap(),
    );
    assert!(matches!(bad.dpos_plans(), Err(WalletError::Limit)));
    drop(bad);
    for (label, row) in [
        ("retained", b"p/dpos-unknown/fixture".to_vec()),
        (
            "current",
            indexed_store::CurrentIndexKey::new(b"dpos-unknown/fixture")
                .unwrap()
                .as_bytes()
                .to_vec(),
        ),
    ] {
        let mut bad = from_engine(
            recovered
                .engine
                .component_changed_snapshot(
                    &root.join(format!("unknown-{label}-row")),
                    context(&core.initial),
                    &[],
                    &[(row, wrapped(serde_json::json!({"unknown":true})))],
                    None,
                )
                .unwrap(),
        );
        assert!(bad.audit_dpos_owner().is_err());
    }
    for (label, mutate) in [
        ("class", 0),
        ("origin", 1),
        ("pool", 2),
        ("context", 3),
        ("cursor", 4),
    ] {
        let mut plan = c1.clone();
        let mut statement = plan.public().unwrap();
        match mutate {
            0 => {
                statement.outputs[0].1.class = cec_nam::dpos::Class::BondedReserve;
                assert!(statement.encode().is_err());
                continue;
            }
            1 => statement.entitlement = [99; 32],
            2 => statement.outputs[0].1.pool = core.foreign_pool,
            3 => statement.nam_context = [99; 32],
            _ => {
                statement
                    .commission_selection
                    .as_mut()
                    .unwrap()
                    .through_height += 1
            }
        }
        plan.statement = cec_api::encode(&statement.encode().unwrap());
        let mut bad = from_engine(
            recovered
                .engine
                .component_changed_snapshot(
                    &root.join(format!("plan-{label}")),
                    context(&core.initial),
                    &[],
                    &[(
                        key(b"p/dpos-plan/", &c1.id),
                        wrapped(serde_json::to_value(plan).unwrap()),
                    )],
                    None,
                )
                .unwrap(),
        );
        assert!(
            audit_commission_inventory(
                &mut bad,
                &mut core,
                &genesis,
                InventoryCompletion::Complete
            )
            .is_err()
        );
    }
    let retained = recovered.dpos_candidate(&c1.id).unwrap().unwrap();
    let candidate = Candidate::decode(
        &cec_api::decode(&retained.bytes, cec_nam::operation::MAX_CANDIDATE).unwrap(),
    )
    .unwrap();
    assert!(!core.rejects_candidate(&candidate));
    let same_owner_pool = core
        .ledger
        .staking()
        .unwrap()
        .pool_ids()
        .into_iter()
        .find(|p| *p != core.own_pool && *p != core.foreign_pool)
        .unwrap();
    for mutation in 0..3 {
        let mut altered = candidate.clone();
        let mut statement = c1.public().unwrap();
        match mutation {
            0 => {
                statement.genesis_owner = cec_nam::note::FieldBytes::from_field(
                    cec_nam::note::owner(foreign_secret.field()).unwrap(),
                )
            }
            1 => statement.outputs[0].1.pool = same_owner_pool,
            _ => statement.nam_context = [99; 32],
        }
        altered.body.kind = cec_nam::operation::Kind::DposClaim {
            statement: statement.encode().unwrap(),
        };
        assert!(core.rejects_candidate(&altered));
    }
    // A structurally truncated normal archive cannot install a ready destination.
    let truncated = root.join("truncated.archive");
    let mut bytes = fs::read(&archive).unwrap();
    bytes.pop().unwrap();
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&truncated)
        .unwrap()
        .write_all(&bytes)
        .unwrap();
    assert!(
        IndexedStore::component_import(
            &root.join("truncated-import"),
            &truncated,
            &selection,
            context(&core.initial)
        )
        .is_err()
    );

    // A fresh uncertain plan is preserved during retention but never ready to resume.
    let pending_witness = core.share(core.own_pool, recovered_secret);
    core.ledger
        .staking()
        .unwrap()
        .check(&pending_witness.statement)
        .unwrap();
    for mutation in 0..3 {
        let mut statement = pending_witness.statement.clone();
        match mutation {
            0 => {
                statement.genesis_owner = cec_nam::note::FieldBytes::from_field(
                    cec_nam::note::owner(foreign_secret.field()).unwrap(),
                )
            }
            1 => statement.outputs[0].1.pool = same_owner_pool,
            _ => statement.nam_context = [99; 32],
        }
        assert!(core.ledger.staking().unwrap().check(&statement).is_err());
    }
    let pending_plan = PlanData::from_witness(&pending_witness, core.ledger.root()).unwrap();
    let mut uncertain = from_engine(
        store
            .engine
            .component_changed_snapshot(
                &root.join("uncertain"),
                context(&core.initial),
                &[],
                &[],
                None,
            )
            .unwrap(),
    );
    uncertain.dpos_reserve(&pending_plan).unwrap();
    let mut competing = pending_witness.clone();
    competing
        .statement
        .commission_selection
        .as_mut()
        .unwrap()
        .through_height -= 1;
    let competing = PlanData::from_witness(&competing, core.ledger.root()).unwrap();
    assert_eq!(
        financial_source(&competing.public().unwrap()).unwrap(),
        financial_source(&pending_plan.public().unwrap()).unwrap()
    );
    assert!(uncertain.dpos_reserve(&competing).is_err());
    audit_commission_inventory(
        &mut uncertain,
        &mut core,
        &genesis,
        InventoryCompletion::Retain,
    )
    .unwrap();
    let source = financial_source(&pending_plan.public().unwrap())
        .unwrap()
        .unwrap();
    let generation = uncertain.generation();
    assert!(matches!(
        audit_commission_inventory(
            &mut uncertain,
            &mut core,
            &genesis,
            InventoryCompletion::Complete
        ),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(uncertain.dpos_source_locked(&source).unwrap());
    assert_eq!(uncertain.generation(), generation);
    drop(uncertain);
    // Failure after the actual encrypted DATA selection retains the exact
    // pending plan/lock on disk; reopen reconciles it without another candidate.
    let interrupted_path = root.join("interrupted-selection");
    let mut interrupted = from_engine(
        store
            .engine
            .component_changed_snapshot(&interrupted_path, context(&core.initial), &[], &[], None)
            .unwrap(),
    );
    interrupted.fail_once(indexed_store::Failpoint::HeadDurable);
    assert!(matches!(
        interrupted.dpos_reserve(&pending_plan),
        Err(WalletError::PersistenceUncertain)
    ));
    drop(interrupted);

    let before_selection_path = root.join("before-selection");
    let mut interrupted = from_engine(
        store
            .engine
            .component_changed_snapshot(
                &before_selection_path,
                context(&core.initial),
                &[],
                &[],
                None,
            )
            .unwrap(),
    );
    let original_generation = interrupted.generation();
    interrupted.fail_once(indexed_store::Failpoint::ManifestDurable);
    assert!(matches!(
        interrupted.dpos_reserve(&pending_plan),
        Err(WalletError::PersistenceUncertain)
    ));
    drop(interrupted);
    let mut interrupted = from_engine(
        IndexedStore::component_reopen(
            &before_selection_path,
            context(&core.initial),
            selection.wallet,
        )
        .unwrap(),
    );
    assert_eq!(interrupted.generation(), original_generation);
    assert!(interrupted.dpos_plan(&pending_plan.id).is_err());
    assert!(!interrupted.dpos_source_locked(&source).unwrap());
    interrupted.dpos_reserve(&pending_plan).unwrap();
    assert_eq!(
        interrupted.dpos_plan(&pending_plan.id).unwrap().statement,
        pending_plan.statement
    );
    assert!(interrupted.dpos_source_locked(&source).unwrap());
    drop(interrupted);
    let mut interrupted = from_engine(
        IndexedStore::component_reopen(&interrupted_path, context(&core.initial), selection.wallet)
            .unwrap(),
    );
    assert_eq!(
        interrupted.dpos_plan(&pending_plan.id).unwrap().statement,
        pending_plan.statement
    );
    assert!(interrupted.dpos_source_locked(&source).unwrap());
    let generation = interrupted.generation();
    assert!(interrupted.dpos_reserve(&pending_plan).is_err());
    assert_eq!(interrupted.generation(), generation);
    drop(interrupted);

    // The retained imported destination stays guarded. Its exact recovered seed,
    // result and opening construct proofs at the existing core-only interfaces.
    let pending_result = recovered.dpos_result(&r2.identity).unwrap();
    assert!(pending_result.matches(&r2));
    let recovered_c1 = recovered.dpos_plan(&c1.id).unwrap().public().unwrap();
    let r1_result_before = recovered.dpos_result(&r1).unwrap();
    let r1_opening_before = recovered
        .dpos_claim(&r1_realize.public().unwrap().outputs[0].0.bytes())
        .unwrap();
    let held_before_realization = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap()
        .held_reserve;
    assert_eq!(
        held_before_realization.get(),
        r1_result_before.amount + pending_result.amount
    );
    let witness = core.realize(pending_result.identity, recovered_secret);
    // Both positive captures retain their complete Reserve withdrawal paths:
    // R1's four operations, R2's realization plus four, and one carry Merge.
    // Only occupancy aliases are synthetic DATA; both results and locks are real.
    let mut occupied = Vec::new();
    for i in 0..dpos_owner_store::MAX_PLANS - store.dpos_plans().unwrap().len() - 10 {
        let mut alias = [98; 32];
        alias[..8].copy_from_slice(&(i as u64).to_le_bytes());
        occupied.push((
            key(b"p/dpos-plan/", &alias),
            wrapped(serde_json::to_value(&c1).unwrap()),
        ));
    }
    let mut capacity = from_engine(
        store
            .engine
            .component_changed_snapshot(
                &root.join("mixed-completion-slot"),
                context(&core.initial),
                &[],
                &occupied,
                None,
            )
            .unwrap(),
    );
    let generation = capacity.generation();
    assert!(matches!(
        capacity.dpos_reserve(&pending_plan),
        Err(WalletError::Limit)
    ));
    assert_eq!(capacity.generation(), generation);
    let realization = PlanData::from_witness(&witness, core.ledger.root()).unwrap();
    capacity.dpos_reserve(&realization).unwrap();
    assert_eq!(
        capacity.dpos_plans().unwrap().len() + 9,
        dpos_owner_store::MAX_PLANS
    );
    assert!(capacity.dpos_result(&pending_result.identity).unwrap() == pending_result);
    drop(capacity);
    let duplicate_witness = core.realize(pending_result.identity, recovered_secret);
    let duplicate_plan = PlanData::from_witness(&duplicate_witness, core.ledger.root()).unwrap();
    settle(&mut core, &mut store, witness);
    let held_after_realization = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap()
        .held_reserve;
    assert!(held_after_realization == held_before_realization);
    assert_eq!(
        serde_json::to_value(store.dpos_result(&r1).unwrap()).unwrap(),
        serde_json::to_value(&r1_result_before).unwrap()
    );
    assert_eq!(
        serde_json::to_value(
            store
                .dpos_claim(&r1_realize.public().unwrap().outputs[0].0.bytes())
                .unwrap()
        )
        .unwrap(),
        serde_json::to_value(&r1_opening_before).unwrap()
    );
    assert!(store.dpos_reserve(&duplicate_plan).is_err());
    let witness = core.share(core.own_pool, recovered_secret);
    let (c2, candidate2) = settle(&mut core, &mut store, witness);
    assert_eq!(
        c2.public()
            .unwrap()
            .commission_selection
            .unwrap()
            .predecessor,
        recovered_c1.commission_selection.unwrap().through_height
    );
    // Exact retries re-use already signed bytes and never select another effect.
    let state = core.ledger.state_hash();
    assert!(
        core.writers[0]
            .reserve(&candidate2.encode().unwrap())
            .is_ok()
    );
    assert_eq!(core.ledger.state_hash(), state);
    assert!(recovered.check_native_writable().is_err());
    let after = audit(&mut store, &mut core, InventoryCompletion::Complete);
    assert_eq!(after["claims"].as_array().unwrap().len(), 4);
    assert_eq!(store.dpos_results().unwrap().len(), 2);
    assert_eq!(core.proof_count, 7);
    let c2_statement = c2.public().unwrap();
    let c2_source = financial_source(&c2_statement).unwrap().unwrap();
    let removed = [
        key(b"p/dpos-plan/", &c2.id),
        key(b"p/dpos-candidate/", &c2.id),
        key(b"p/dpos-claim/", &c2_statement.outputs[0].0.bytes()),
        current_key(b"dpos-status/", &c2.id)
            .unwrap()
            .as_bytes()
            .to_vec(),
        current_key(b"dpos-adopt/", &c2_source)
            .unwrap()
            .as_bytes()
            .to_vec(),
    ];
    let mut subset = from_engine(
        store
            .engine
            .component_changed_snapshot(
                &root.join("stale-share-subset"),
                context(&core.initial),
                &removed,
                &[],
                None,
            )
            .unwrap(),
    );
    subset.audit_dpos_owner().unwrap();
    assert!(
        audit_commission_inventory(
            &mut subset,
            &mut core,
            &genesis,
            InventoryCompletion::Complete
        )
        .is_err()
    );
    drop(subset);
    let final_archive = root.join("continued.archive");
    let final_selection = store
        .engine
        .component_export(&final_archive, &core.pages.descriptor())
        .unwrap();
    let final_path = root.join("final-import");
    let mut final_store = from_engine(
        IndexedStore::component_import(
            &final_path,
            &final_archive,
            &final_selection,
            context(&core.initial),
        )
        .unwrap(),
    );
    assert_eq!(
        audit(&mut final_store, &mut core, InventoryCompletion::Complete),
        after
    );
    drop(final_store);
    let mut final_store = from_engine(
        IndexedStore::component_reopen_import(
            &final_path,
            context(&core.initial),
            final_selection.wallet,
        )
        .unwrap(),
    );
    assert_eq!(
        audit(&mut final_store, &mut core, InventoryCompletion::Complete),
        after
    );
    assert!(final_store.check_native_writable().is_err());
    core.conservation();
    core.replay_and_reopen();
    let c1_statement = c1.public().unwrap();
    let c2_statement = c2.public().unwrap();
    eprintln!(
        "P12_PUBLIC_RESULT {}",
        serde_json::json!({
            "c1":{"through_height":c1_statement.commission_selection.unwrap().through_height,"units":c1_statement.outputs[0].1.units.get()},
            "c2":{"predecessor":c2_statement.commission_selection.unwrap().predecessor,"through_height":c2_statement.commission_selection.unwrap().through_height,"units":c2_statement.outputs[0].1.units.get()},
            "r1_quanta":r1_result_before.amount,"r2_quanta":pending_result.amount,"held_before_realization_quanta":held_before_realization.get(),"held_after_realization_quanta":held_after_realization.get(),"accounting":core.public_accounting(),"writer_reopen_count":4,"full_component_replay":true
        })
    );
    drop(final_store);
    drop(recovered);
    drop(store);
    drop(core);
    fs::remove_dir_all(root).unwrap();
    eprintln!(
        "P12 COMPONENT_PUBLIC_INPUTS PASS: 2 genuine genesis allocation proofs; 7 genuine commission proofs; 4 guarded writers/common memory+paged evaluator; encrypted mixed archive import/reopen; exact recovered R2/C2 continuation; owner-scoped foreign coverage; stale/missing/altered/uncertain guarded; native/FENCE/provider/writable recovery NOT_RUN"
    );
}

#[path = "dpos_exit_tests.rs"]
mod exit_tests;

/// COMPONENT DATA: real joined claim/liquid proofs, guarded four-writer
/// certificates and the common economic accountant; no native activation.
#[test]
#[ignore = "S10 funded claim genuine proofs and guarded writer/archive join"]
fn s10_funded_claim_liquid_fee_atomic_writer_and_archive() {
    use cec_nam::{
        note::{NATIVE, Opening},
        proof::{NoteTree, Prover, SpendWitness},
    };
    use pndr_import::ImportAssociation;
    let root = crate::tests::scratch();
    eprintln!("S10_FUNDED_CLAIM_COMPONENT {}", root.display());
    let mut seed = [0; 32];
    let mut foreign_seed = [0; 32];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut seed);
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut foreign_seed);
    let secret = crate::nam_spending_secret(&seed).unwrap();
    let foreign = crate::nam_spending_secret(&foreign_seed).unwrap();
    let mut core = Core::new_funded(&root, secret, foreign);
    let genesis = core.initial.clone();
    let mut store = fresh(&root.join("wallet"), &genesis, seed);
    let owner =
        cec_nam::note::FieldBytes::from_field(cec_nam::note::owner(secret.field()).unwrap());
    let native = genesis.descriptor().nam_genesis();
    let (index, opening) = (0..genesis.tree_size())
        .map(|i| (i, native.opening(i as usize).unwrap()))
        .find(|(_, o)| o.owner == owner)
        .unwrap();
    assert_eq!(opening.asset, NATIVE);
    assert_eq!(opening.amount, 30);
    let nf = opening.nullifier(secret.field()).unwrap().bytes();
    let cm = opening.commitment().unwrap().bytes();
    let note = NamNoteData {
        origin: genesis.genesis_hash(),
        output_index: index as u16,
        nullifier: nf,
        commitment: cm,
        opening: opening.encode().unwrap().to_vec(),
        internal: false,
        position: index,
    };
    let association = ImportAssociation {
        network: genesis.context().network,
        genesis: genesis.genesis_hash(),
        profile: genesis.context().profile,
        tid: genesis.genesis_hash(),
        output_index: index as u16,
        commitment: cm,
        nullifier: nf,
        position: index,
        accepted_height: 0,
        accepted_state: genesis.state_hash(),
    };
    let mut batch = store.batch();
    store
        .nam_append_owned_note(&mut batch, &note, &association)
        .unwrap();
    store.commit(batch).unwrap();
    let entitlement = native
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.owner == owner)
        .unwrap();
    let state = core.ledger.staking().unwrap();
    let witness = Witness::adoption(
        state.binding(),
        state.checkpoint(),
        entitlement.identity,
        secret.field(),
        state.initial_metadata(entitlement.identity).unwrap(),
        genesis.descriptor().nam_context().identity(),
        cec_nam::note::FieldBytes::new(genesis.root()).unwrap(),
    )
    .unwrap();
    let tree = NoteTree::new(native.commitments()).unwrap();
    let membership = tree.membership(index as u32).unwrap();
    let change = Opening::new(NATIVE, 27, owner).unwrap();
    let intent = IntentData {
        id: [91; 32],
        original: None,
        snapshot: CursorData {
            height: 0,
            state_hash: genesis.state_hash(),
        },
        anchor: genesis.root(),
        inputs: vec![nf],
        receiver: vec![0; 32],
        amount: 0,
        change: 0,
        change_index: None,
        sequence: 0,
        witnesses: vec![WitnessData {
            position: index as u32,
            siblings: membership.siblings.iter().map(|s| s.bytes()).collect(),
        }],
        selection_hash: [92; 32],
    };
    let plan = PlanData::from_witness(&witness, genesis.root())
        .unwrap()
        .with_funding(3, &intent, Some(&change))
        .unwrap();
    let bound = plan.resource_bound(genesis.descriptor()).unwrap();
    assert_eq!(bound.monetary_proofs, 2);
    let zero_plan = PlanData::from_witness(&witness, genesis.root()).unwrap();
    assert_eq!(
        zero_plan
            .resource_bound(genesis.descriptor())
            .unwrap()
            .monetary_proofs,
        1
    );
    let estimate = crate::fee_estimator::manual_current_for_usage(
        genesis.descriptor().nam_context().identity(),
        &genesis.descriptor().resource_policy(),
        bound,
        vec![],
        1000,
        60,
    )
    .unwrap();
    assert!(estimate.valid());
    assert_eq!(estimate.resource_upper_bound[2], 2);
    assert_eq!(
        estimate.policy_id_hex,
        hex::encode(genesis.descriptor().nam_context().policy)
    );
    assert!(matches!(
        estimate.advice,
        crate::fee_estimator::Advice::Manual {
            reason: crate::fee_estimator::ManualReason::NoAuthenticatedHistory
        }
    ));
    let bad_change = Opening::new(NATIVE, 28, owner).unwrap();
    let bad_plan = PlanData::from_witness(&witness, genesis.root())
        .unwrap()
        .with_funding(3, &intent, Some(&bad_change))
        .unwrap();
    let before_reservation = store.generation();
    assert!(store.dpos_reserve(&bad_plan).is_err());
    assert_eq!(store.generation(), before_reservation);
    assert!(store.lock_data(&nf).unwrap().is_none());
    let foreign_change = Opening::new(
        NATIVE,
        27,
        cec_nam::note::FieldBytes::from_field(cec_nam::note::owner(foreign.field()).unwrap()),
    )
    .unwrap();
    let bad_plan = PlanData::from_witness(&witness, genesis.root())
        .unwrap()
        .with_funding(3, &intent, Some(&foreign_change))
        .unwrap();
    assert!(store.dpos_reserve(&bad_plan).is_err());
    assert_eq!(store.generation(), before_reservation);
    store.dpos_reserve(&plan).unwrap();
    assert_eq!(store.lock_data(&nf).unwrap().unwrap().original, plan.id);
    store.dpos_begin_proof(plan.id).unwrap();
    assert!(store.dpos_begin_proof(plan.id).is_err());
    assert!(store.dpos_status(&plan.id).unwrap().proof_started);
    let reconstructed = store.dpos_funding_witnesses(&plan).unwrap();
    let prover = Prover::new(genesis.descriptor().nam_artifacts()).unwrap();
    let candidate = prover
        .fund_claim(
            genesis.descriptor().nam_context(),
            &core.proofs,
            &witness,
            reconstructed,
            std::slice::from_ref(&change),
            3,
        )
        .unwrap();
    plan.check_candidate(&candidate).unwrap();
    store.dpos_retain_candidate(&plan, &candidate).unwrap();
    let tx = candidate.identity().unwrap();
    let verifier = cec_nam::proof::Verifier::new(
        genesis.descriptor().nam_context().clone(),
        genesis.descriptor().nam_artifacts(),
    )
    .unwrap();
    let checked = verifier.verify(&candidate.encode().unwrap()).unwrap();
    assert_eq!(candidate.body.fee, 3);
    assert!(candidate.body.nullifiers.iter().any(|n| n.bytes() == nf));
    let (claim_proof, funding_proof) =
        cec_nam::proof::decode_claim_proofs(&candidate.proof).unwrap();
    let change2 = Opening::new(NATIVE, 26, owner).unwrap();
    let alternative = prover
        .fund_claim(
            genesis.descriptor().nam_context(),
            &core.proofs,
            &witness,
            vec![SpendWitness::new(opening.clone(), secret.field(), membership).unwrap()],
            &[change2],
            4,
        )
        .unwrap();
    let (claim2, _) = cec_nam::proof::decode_claim_proofs(&alternative.proof).unwrap();
    let mut mixed = candidate.clone();
    mixed.proof = cec_nam::proof::encode_claim_proofs(&claim2, &funding_proof).unwrap();
    assert!(verifier.verify(&mixed.encode().unwrap()).is_err());
    mixed = alternative.clone();
    let (_, funding2) = cec_nam::proof::decode_claim_proofs(&alternative.proof).unwrap();
    mixed.proof = cec_nam::proof::encode_claim_proofs(&claim_proof, &funding2).unwrap();
    assert!(verifier.verify(&mixed.encode().unwrap()).is_err());
    let archive = root.join("funded-pending.archive");
    let selection = store
        .engine
        .component_export(&archive, &core.pages.descriptor())
        .unwrap();
    let mut pending = from_engine(
        IndexedStore::component_import(
            &root.join("pending-copy"),
            &archive,
            &selection,
            context(&genesis),
        )
        .unwrap(),
    );
    assert!(pending.check_native_writable().is_err());
    assert!(pending.dpos_plan(&plan.id).unwrap() == plan);
    assert!(pending.lock_data(&nf).unwrap().is_some());
    assert_eq!(
        pending.dpos_candidate(&plan.id).unwrap().unwrap().bytes,
        cec_api::encode(&candidate.encode().unwrap())
    );
    core.apply_with_stage_interruption(&candidate);
    let at = core.ledger.applied()[&tx];
    assert_eq!(core.ledger.spends().get(&nf), Some(&tx));
    assert_eq!(core.ledger.fees(), 0);
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .funding_record(at.0)
            .unwrap()
            .fee_atoms,
        3
    );
    assert_eq!(core.pages.state_hash(), core.ledger.state_hash());
    core.replay_and_reopen();
    assert_eq!(core.ledger.staking().unwrap().funded_fee_atoms(), 3);
    let (change_note, change_association) = crate::dpos_owner::confirmed_liquid_note(
        &mut core,
        secret,
        genesis.context().network,
        genesis.genesis_hash(),
        &change,
        0,
        &checked,
        at,
    )
    .unwrap();
    store
        .dpos_confirm_funded_rows(
            &plan,
            tx,
            at,
            None,
            Some((&change_note, &change_association)),
            None,
        )
        .unwrap();
    assert!(store.lock_data(&nf).unwrap().is_none());
    assert_eq!(
        store
            .nam_note(&change_note.nullifier)
            .unwrap()
            .unwrap()
            .opening()
            .unwrap()
            .amount,
        27
    );
    let generation = store.generation();
    store
        .dpos_confirm_funded_rows(
            &plan,
            tx,
            at,
            None,
            Some((&change_note, &change_association)),
            None,
        )
        .unwrap();
    assert_eq!(store.generation(), generation);
    public_positions(&mut store, &mut core);
    store.audit_dpos_owner().unwrap();
    audit(&mut store, &mut core, InventoryCompletion::Complete);
    // An old guarded pending copy retains its original lock even after public
    // finality; only ordinary authenticated confirmation may update that copy.
    assert!(pending.lock_data(&nf).unwrap().is_some());
    assert!(pending.check_native_writable().is_err());
    let terminal = root.join("funded-terminal.archive");
    let terminal_selection = store
        .engine
        .component_export(&terminal, &core.pages.descriptor())
        .unwrap();
    let mut reopened = from_engine(
        IndexedStore::component_import(
            &root.join("terminal-copy"),
            &terminal,
            &terminal_selection,
            context(&genesis),
        )
        .unwrap(),
    );
    reopened.audit_dpos_owner().unwrap();
    assert!(reopened.lock_data(&nf).unwrap().is_none());
    assert!(reopened.check_native_writable().is_err());
    assert_eq!(reopened.dpos_candidate(&plan.id).unwrap().unwrap().id, tx);
    eprintln!(
        "S10 funded claim PASS: two distinct candidates/four proofs, original-only exact retry, swapped linked proofs refused, fee3/change27, guarded Stage/reopen and pending/terminal encrypted archive; synthetic block input, native claim finality NOT_RUN"
    );
}

#[path = "pndr_fee_prepared_test.rs"]
mod fee_prepared;
