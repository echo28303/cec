//! S06-P1 genuine core/archive lifecycle. Synthetic blocks are COMPONENT DATA.
use super::*;
use cec_nam::{
    dpos::{self, Units},
    genesis_partition::Role,
    note::FieldBytes,
};
use pndr_recovery::DposRecoveryView;

fn active_value(units: impl Into<dpos::Shares>, d: cec_ledger::staking::Diagnostics) -> u128 {
    units.into().get() * u128::from(d.backing.get())
        / u128::from(
            d.operator_units.units().unwrap().get() + d.delegator_units.units().unwrap().get(),
        )
}
fn continuation(
    core: &Core,
    secret: FieldBytes,
    input: dpos::Claim,
    action: Action,
    units: Option<u64>,
) -> Witness {
    crate::dpos_owner::continuation_witness(
        core.ledger.staking().unwrap(),
        secret,
        vec![input],
        action,
        units.map(u128::from),
        core.ledger.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap()
}
fn claim(store: &mut WalletStore, plan: &PlanData, index: usize) -> dpos::Claim {
    store
        .dpos_claim(&plan.public().unwrap().outputs[index].0.bytes())
        .unwrap()
        .opening()
        .unwrap()
}
struct ArchivedView<'a> {
    core: &'a mut Core,
    state: cec_ledger::staking::State,
}
impl pndr_recovery::DposRecoveryView for ArchivedView<'_> {
    fn commitment(&mut self, p: u64) -> Result<Id> {
        self.core.commitment(p)
    }
    fn spend(&mut self, nf: &Id) -> Result<Option<Id>> {
        self.core.spend(nf)
    }
    fn state_hash_at(&mut self, h: u64) -> Result<Id> {
        self.core.state_hash_at(h)
    }

    fn note_tree(&mut self) -> Result<(Id, u64)> {
        self.core.note_tree()
    }
    fn staking(&mut self) -> Result<Option<cec_ledger::staking::State>> {
        Ok(Some(self.state.clone()))
    }
    fn accepted_root(&mut self, root: &Id) -> Result<bool> {
        self.core.accepted_root(root)
    }
    fn applied(&mut self, tx: &Id) -> Result<Option<(u64, u32)>> {
        self.core.applied(tx)
    }
    fn payment_count(&self) -> Result<u64> {
        self.core.payment_count()
    }
    fn payment(&mut self, index: u64) -> Result<cec_ledger::paged_state::PublicPaymentRow> {
        self.core.payment(index)
    }
}
struct ReopenedView {
    pages: cec_ledger::paged_state::PagedLedger,
    hashes: std::collections::BTreeMap<u64, Id>,
}
impl pndr_recovery::DposRecoveryView for ReopenedView {
    fn note_tree(&mut self) -> Result<(Id, u64)> {
        Ok((self.pages.root(), self.pages.tree_size()))
    }
    fn staking(&mut self) -> Result<Option<cec_ledger::staking::State>> {
        Ok(self.pages.staking().cloned())
    }
    fn accepted_root(&mut self, root: &Id) -> Result<bool> {
        self.pages.accepted_root(root)
    }
    fn applied(&mut self, tx: &Id) -> Result<Option<(u64, u32)>> {
        self.pages.applied(tx)
    }
    fn payment_count(&self) -> Result<u64> {
        self.pages.payment_count()
    }
    fn payment(&mut self, index: u64) -> Result<cec_ledger::paged_state::PublicPaymentRow> {
        pndr_recovery::DposRecoveryView::payment(&mut self.pages, index)
    }
    fn commitment(&mut self, position: u64) -> Result<Id> {
        pndr_recovery::DposRecoveryView::commitment(&mut self.pages, position)
    }
    fn spend(&mut self, nf: &Id) -> Result<Option<Id>> {
        pndr_recovery::DposRecoveryView::spend(&mut self.pages, nf)
    }
    fn state_hash_at(&mut self, height: u64) -> Result<Id> {
        self.hashes
            .get(&height)
            .copied()
            .ok_or(WalletError::History)
    }
}
impl pndr_recovery::DposRecoveryView for cec_ledger::paged_state::PagedLedger {
    fn commitment(&mut self, position: u64) -> Result<Id> {
        cec_ledger::paged_state::PagedLedger::commitment(self, position)
            .map_err(|_| WalletError::History)
    }
    fn spend(&mut self, nf: &Id) -> Result<Option<Id>> {
        cec_ledger::state_view::StateView::spend(self, nf).map_err(|_| WalletError::History)
    }
    fn state_hash_at(&mut self, height: u64) -> Result<Id> {
        if height == self.height() {
            Ok(self.state_hash())
        } else {
            Err(WalletError::History)
        }
    }

    fn note_tree(&mut self) -> Result<(Id, u64)> {
        Ok((self.root(), self.tree_size()))
    }
    fn staking(&mut self) -> Result<Option<cec_ledger::staking::State>> {
        Ok(cec_ledger::paged_state::PagedLedger::staking(self).cloned())
    }
    fn accepted_root(&mut self, root: &Id) -> Result<bool> {
        cec_ledger::state_view::StateView::accepted_root(self, root)
            .map_err(|_| WalletError::History)
    }
    fn applied(&mut self, tx: &Id) -> Result<Option<(u64, u32)>> {
        cec_ledger::state_view::StateView::applied(self, tx).map_err(|_| WalletError::History)
    }
    fn payment_count(&self) -> Result<u64> {
        Ok(cec_ledger::state_view::StateView::summary(self).applied_count)
    }
    fn payment(&mut self, index: u64) -> Result<cec_ledger::paged_state::PublicPaymentRow> {
        cec_ledger::paged_state::PagedLedger::payment(self, index).map_err(|_| WalletError::History)
    }
}
fn archived_audit(
    store: &mut WalletStore,
    core: &mut Core,
    completion: InventoryCompletion,
) -> serde_json::Value {
    let objects = store
        .engine
        .joint_head()
        .unwrap()
        .selected_backup_objects()
        .unwrap();
    assert_eq!(objects.len(), 4);
    let raw = &objects[2].1;
    let descriptor = cec_ledger::paged_state::PagedStateDescriptor::decode(raw).unwrap();
    assert_eq!(
        descriptor.encode().unwrap(),
        core.pages.descriptor().encode().unwrap()
    );
    let value: serde_json::Value = serde_json::from_slice(raw).unwrap();
    let bytes = hex::decode(value["staking"].as_str().unwrap()).unwrap();
    let g = core.initial.descriptor().nam_genesis();
    let trust = cec_nam::genesis::Trust {
        artifact: g.artifact_identity(),
        proof: g.context().proof,
        policy: g.context().policy,
    };
    let state = cec_ledger::staking::State::decode(
        g,
        &trust,
        core.initial.descriptor().staking_config().unwrap(),
        &bytes,
    )
    .unwrap();
    assert_eq!(
        state.encode().unwrap(),
        core.ledger.staking().unwrap().encode().unwrap()
    );
    let genesis = core.initial.clone();
    // Reopen exclusively from the imported archive's retained public DATA.
    // The live fixture's pages/hash files are not an archive dependency.
    let (pages, hashes) = core.reopen_archived_public(&store.engine).unwrap();
    assert_eq!(
        pages.descriptor().encode().unwrap(),
        descriptor.encode().unwrap()
    );
    let mut view = ReopenedView { pages, hashes };
    assert_eq!(
        view.staking().unwrap().unwrap().encode().unwrap(),
        state.encode().unwrap()
    );
    serde_json::to_value(
        audit_commission_inventory(store, &mut view, &genesis, completion).unwrap(),
    )
    .unwrap()
}
fn import(root: &Path, label: &str, store: &mut WalletStore, core: &mut Core) -> WalletStore {
    import_mode(root, label, store, core, InventoryCompletion::Complete)
}
fn import_mode(
    root: &Path,
    label: &str,
    store: &mut WalletStore,
    core: &mut Core,
    completion: InventoryCompletion,
) -> WalletStore {
    let expected = audit(store, core, completion);
    let archive = root.join(format!("{label}.archive"));
    let closure = core.archive_public_closure();
    let selection = store
        .engine
        .component_export_with_public_closure(&archive, &core.pages.descriptor(), &closure)
        .unwrap();
    let destination = root.join(format!("{label}-import"));
    let mut recovered = from_engine(
        IndexedStore::component_import(&destination, &archive, &selection, context(&core.initial))
            .unwrap(),
    );
    assert!(recovered.check_native_writable().is_err());
    assert_eq!(archived_audit(&mut recovered, core, completion), expected);
    assert_eq!(
        serde_json::to_value(recovered.dpos_plans().unwrap()).unwrap(),
        serde_json::to_value(store.dpos_plans().unwrap()).unwrap()
    );
    assert_eq!(
        serde_json::to_value(recovered.dpos_claims().unwrap()).unwrap(),
        serde_json::to_value(store.dpos_claims().unwrap()).unwrap()
    );
    for plan in store.dpos_plans().unwrap() {
        assert!(
            recovered.dpos_candidate(&plan.id).unwrap() == store.dpos_candidate(&plan.id).unwrap()
        );
    }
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
    assert_eq!(archived_audit(&mut recovered, core, completion), expected);
    recovered
}
fn altered_witness(
    core: &Core,
    original: &Witness,
    output: dpos::Metadata,
    secret: FieldBytes,
) -> Witness {
    let state = core.ledger.staking().unwrap();
    Witness::continuation(
        state.binding(),
        state.checkpoint(),
        state.root().unwrap(),
        original.input_claims(),
        original.input_memberships().to_vec(),
        secret.field(),
        vec![output],
        Action::RealizeExit,
        None,
        core.ledger.descriptor().nam_context().identity(),
        FieldBytes::new(core.ledger.root()).unwrap(),
    )
    .unwrap()
}

#[test]
fn mixed_plan_capacity_retains_each_pending_completion() {
    // Local encrypted-store capacity only: valid private witnesses, synthetic
    // occupancy/result DATA, no proof, accepted claim, replay or payout. The
    // joined P12 case separately exercises real authenticated Reserve results.
    let root = crate::tests::scratch();
    let c = Context {
        network: [1; 32],
        config: [2; 32],
        genesis: [3; 32],
        profile: [4; 32],
    };
    let mut seed = [0; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    let secret = crate::nam_spending_secret(&seed).unwrap();
    let metadata = metadata_for_context(&c, seed);
    let mut store = from_engine(
        IndexedStore::component_create(
            &root.join("base"),
            encode(&metadata).unwrap().to_vec(),
            [5; 32],
            c.clone(),
        )
        .unwrap(),
    );
    let binding = [6; 32];
    let checkpoint = [7; 32];
    let native_root = fixture::field(8);
    let active = dpos::Metadata {
        pool: [9; 32],
        role: Role::Delegation,
        class: dpos::Class::Active,
        units: Units::new(17).unwrap().into(),
        effective_height: 1,
        maturity_seconds: 0,
        reservation: [0; 32],
        target_lineage: [0; 32],
        move_lineage: [0; 32],
        exposures: vec![],
    };
    let adoption = |source| {
        Witness::adoption(
            binding,
            checkpoint,
            source,
            secret.field(),
            active.clone(),
            c.config,
            native_root,
        )
        .unwrap()
    };
    let original = adoption([10; 32]);
    let original_plan = PlanData::from_witness(&original, native_root.bytes()).unwrap();
    store.dpos_reserve(&original_plan).unwrap();
    let input = &original.output_claims()[0];
    let nf = input
        .nullifier(binding, dpos::Artifacts::profile(), secret.field())
        .unwrap();
    let mut requested = dpos::split_metadata(&active, Units::new(10).unwrap()).unwrap();
    requested[1].class = dpos::Class::Reserved;
    requested[1].reservation = nf.bytes();
    let continuing = |input: &dpos::Claim, outputs, action| {
        let cm = input
            .commitment(binding, dpos::Artifacts::profile())
            .unwrap();
        let tree = cec_nam::proof::NoteTree::new(&[cm]).unwrap();
        Witness::continuation(
            binding,
            checkpoint,
            tree.root(),
            std::slice::from_ref(input),
            vec![tree.membership(0).unwrap()],
            secret.field(),
            outputs,
            action,
            None,
            c.config,
            native_root,
        )
        .unwrap()
    };
    let request = continuing(input, requested, Action::RequestExit);
    let request_plan = PlanData::from_witness(&request, native_root.bytes()).unwrap();
    let reserved = &request.output_claims()[1];
    let mut exit = reserved.metadata.clone();
    exit.class = dpos::Class::Exit;
    exit.reservation = [0; 32];
    exit.maturity_seconds = 604801;
    let realized = continuing(reserved, vec![exit], Action::RealizeExit);
    let exit_plan = PlanData::from_witness(&realized, native_root.bytes()).unwrap();
    let mut resolved = realized.output_claims()[0].metadata.clone();
    resolved.class = dpos::Class::Resolved;
    let settlement = continuing(&realized.output_claims()[0], vec![resolved], Action::Settle);
    let settle_plan = PlanData::from_witness(&settlement, native_root.bytes()).unwrap();
    let mut mature = settlement.output_claims()[0].metadata.clone();
    mature.class = dpos::Class::Mature;
    mature.maturity_seconds = 0;
    mature.exposures.clear();
    let redemption = continuing(
        &settlement.output_claims()[0],
        vec![mature.clone()],
        Action::Redeem,
    );
    let redeem_plan = PlanData::from_witness(&redemption, native_root.bytes()).unwrap();
    // Syntactic resource DATA only; the genuine joined path proves positive
    // payout. Sub-atom redemption does not request an ordinary append.
    assert_eq!(redemption.statement.payout_atoms, 0);
    assert!(redemption.payout_opening().is_none());
    let zero_context = cec_nam::operation::Context {
        bootstrap: c.network,
        genesis: c.genesis,
        proof: c.profile,
        policy: c.config,
    };
    let mut zero_statement = redemption.statement.clone();
    zero_statement.nam_context = zero_context.identity();
    let zero_candidate = Candidate {
        body: cec_nam::operation::Body {
            context: zero_context,
            root: native_root,
            nullifiers: zero_statement.nullifiers.clone(),
            outputs: vec![],
            fee: 0,
            admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            kind: cec_nam::operation::Kind::DposClaim {
                statement: zero_statement.encode().unwrap(),
            },
        },
        proof: cec_nam::proof::encode_claim_proofs(&[1], &[]).unwrap(),
        signature: None,
    };
    assert_eq!(
        cec_nam::fees::candidate_resources(&zero_candidate)
            .unwrap()
            .output_appends,
        0
    );

    let capture = Witness::reserve_capture(
        binding,
        checkpoint,
        dpos::ReserveSelection {
            pool: active.pool,
            predecessor: 0,
        },
        secret.field(),
        c.config,
        native_root,
    )
    .unwrap();
    let capture_plan = PlanData::from_witness(&capture, native_root.bytes()).unwrap();
    store.dpos_reserve(&capture_plan).unwrap();
    // The positive Reserve already owns five full-path slots, alongside the
    // delegation's future request and three continuations (different roles).
    for i in 0..dpos_owner_store::MAX_PLANS - 11 {
        let mut source = [11; 32];
        source[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let plan = PlanData::from_witness(&adoption(source), native_root.bytes()).unwrap();
        store.dpos_reserve(&plan).unwrap();
    }
    assert_eq!(store.dpos_plans().unwrap().len(), 23);
    let optional = PlanData::from_witness(&adoption([12; 32]), native_root.bytes()).unwrap();
    let result = cec_ledger::staking::ReserveResult {
        identity: [13; 32],
        source: capture.statement.entitlement,
        statement: cec_nam::digest(
            b"CEC/DPoS/reserve-owner-request/v1",
            &[&capture.statement.encode().unwrap()],
        ),
        pool: active.pool,
        predecessor: 0,
        applied_height: 1,
        applied_seconds: 1,
        applied_nanos: 0,
        block: [14; 32],
        origin: [15; 32],
        origin_height: 1,
        amount: Units::new(17).unwrap(),
        realized_height: None,
    };
    let frozen = ResultData::authenticated(&capture_plan, [16; 32], (1, 0), &result).unwrap();
    let reserve = Witness::reserve_realization(
        binding,
        checkpoint,
        result.identity,
        secret.field(),
        result.metadata().unwrap(),
        c.config,
        native_root,
    )
    .unwrap();
    let reserve_plan = PlanData::from_witness(&reserve, native_root.bytes()).unwrap();
    let mut snapshot = |label: &str, result: Option<&ResultData>, confirmed: bool| {
        let mut writes = Vec::new();
        if let Some(r) = result {
            writes.push((
                key(b"p/dpos-reserve-result/", &r.identity),
                wrapped(serde_json::to_value(r).unwrap()),
            ));
            if confirmed {
                writes.push((
                    current_key(b"dpos-status/", &capture_plan.id)
                        .unwrap()
                        .as_bytes()
                        .to_vec(),
                    wrapped(
                        serde_json::to_value(dpos_owner_store::StatusData {
                            proof_started: true,
                            tx: Some(r.transaction),
                            confirmed: Some((r.applied_height, r.index)),
                        })
                        .unwrap(),
                    ),
                ));
            }
        }
        from_engine(
            store
                .engine
                .component_changed_snapshot(&root.join(label), c.clone(), &[], &writes, None)
                .unwrap(),
        )
    };
    let mut uncertain = snapshot("uncertain", None, false);
    uncertain.dpos_reserve(&optional).unwrap();
    let generation = uncertain.generation();
    assert!(matches!(
        uncertain.dpos_reserve(&request_plan),
        Err(WalletError::Limit)
    ));
    assert_eq!(uncertain.generation(), generation);
    assert!(
        uncertain
            .dpos_source_locked(&capture.statement.entitlement)
            .unwrap()
    );
    assert!(!uncertain.dpos_claim_locked(&nf.bytes()).unwrap());
    drop(uncertain);

    let mut positive = snapshot("positive", Some(&frozen), true);
    positive.dpos_reserve(&request_plan).unwrap();
    let generation = positive.generation();
    assert!(matches!(
        positive.dpos_reserve(&optional),
        Err(WalletError::Limit)
    ));
    assert_eq!(positive.generation(), generation);
    positive.dpos_reserve(&reserve_plan).unwrap();
    positive.dpos_reserve(&exit_plan).unwrap();
    assert_eq!(positive.dpos_plans().unwrap().len(), 26);
    assert!(matches!(
        positive.dpos_reserve(&optional),
        Err(WalletError::Limit)
    ));
    // Same result metadata with alternate private claim randomness cannot
    // discharge the retained realization's exact Settle promise.
    let other_realization = continuing(
        reserved,
        vec![realized.output_claims()[0].metadata.clone()],
        Action::RealizeExit,
    );
    let other_settlement = continuing(
        &other_realization.output_claims()[0],
        vec![settlement.output_claims()[0].metadata.clone()],
        Action::Settle,
    );
    let other_settlement = PlanData::from_witness(&other_settlement, native_root.bytes()).unwrap();
    assert!(matches!(
        positive.dpos_reserve(&other_settlement),
        Err(WalletError::Limit)
    ));
    positive.dpos_reserve(&settle_plan).unwrap();
    let generation = positive.generation();
    positive.dpos_reserve(&settle_plan).unwrap();
    assert_eq!(positive.generation(), generation);
    let other_redeem = continuing(
        &other_settlement.witness(secret).unwrap().output_claims()[0],
        vec![mature],
        Action::Redeem,
    );
    let other_redeem = PlanData::from_witness(&other_redeem, native_root.bytes()).unwrap();
    assert!(matches!(
        positive.dpos_reserve(&other_redeem),
        Err(WalletError::Limit)
    ));
    positive.dpos_reserve(&redeem_plan).unwrap();
    let generation = positive.generation();
    positive.dpos_reserve(&redeem_plan).unwrap();
    assert_eq!(positive.generation(), generation);
    let mut changed_retry = settle_plan.clone();
    changed_retry.outputs.clear();
    assert!(matches!(
        positive.dpos_reserve(&changed_retry),
        Err(WalletError::RecoveryGuarded)
    ));
    assert_eq!(
        positive.dpos_plans().unwrap().len() + 4,
        dpos_owner_store::MAX_PLANS
    );
    assert!(positive.dpos_claim_locked(&nf.bytes()).unwrap());
    assert!(positive.dpos_source_locked(&result.identity).unwrap());
    drop(positive);

    let mut empty = frozen.clone();
    empty.amount = 0;
    let mut completed_empty = snapshot("empty", Some(&empty), true);
    completed_empty.dpos_reserve(&optional).unwrap();
    completed_empty.dpos_reserve(&request_plan).unwrap();
    completed_empty.dpos_reserve(&exit_plan).unwrap();
    completed_empty.dpos_reserve(&settle_plan).unwrap();
    completed_empty.dpos_reserve(&redeem_plan).unwrap();
    // Accepted EMPTY releases the four remaining asset-withdrawal slots which
    // the positive branch still reserves after its materialization.
    for i in 0..4u8 {
        completed_empty
            .dpos_reserve(
                &PlanData::from_witness(&adoption([31 + i; 32]), native_root.bytes()).unwrap(),
            )
            .unwrap();
    }
    assert_eq!(
        completed_empty.dpos_plans().unwrap().len(),
        dpos_owner_store::MAX_PLANS
    );
    drop(completed_empty);
    let mut unconfirmed_empty = snapshot("unconfirmed-empty", Some(&empty), false);
    assert!(matches!(
        unconfirmed_empty.dpos_reserve(&request_plan),
        Err(WalletError::Artifact)
    ));
    drop(unconfirmed_empty);
    empty.source = [99; 32];
    let mut wrong_source = snapshot("wrong-source", Some(&empty), true);
    assert!(matches!(
        wrong_source.dpos_reserve(&request_plan),
        Err(WalletError::Artifact)
    ));
    drop(wrong_source);
    drop(store);
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[ignore = "S06-P1 genuine partial delegation, seven-day result, encrypted archives and guarded Stage child"]
fn genuine_partial_delegation_exit_archive_and_replay() {
    delegation_lifecycle(false, false)
}

#[test]
#[ignore = "S06-P2 genuine mature Settle, component time/evidence, encrypted closure and guarded writer"]
fn genuine_mature_delegation_settlement_archive_and_replay() {
    delegation_lifecycle(true, false)
}

#[test]
#[ignore = "S06-P3 genuine redeem, exact payout spend, encrypted archives and writer interruption"]
fn genuine_delegation_redemption_and_exact_note_spend() {
    delegation_lifecycle(true, true)
}

#[path = "dpos_redeem_tests.rs"]
mod redemption_tests;

#[path = "dpos_merge_tests.rs"]
mod merge_tests;

#[path = "dpos_merge_capacity_tests.rs"]
mod merge_capacity_tests;

#[path = "dpos_settle_tests.rs"]
mod settlement_tests;

#[path = "dpos_target_tests.rs"]
mod target_tests;

fn delegation_lifecycle(with_settlement: bool, with_redemption: bool) {
    if fixture::stage_child() {
        return;
    }
    let root = crate::tests::scratch();
    eprintln!(
        "S06_COMPONENT_SCRATCH settlement={with_settlement} {}",
        root.display()
    );
    let mut seed = [0; 32];
    let mut operator_seed = [0; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    rand_core::OsRng.fill_bytes(&mut operator_seed);
    let secret = crate::nam_spending_secret(&seed).unwrap();
    let operator = crate::nam_spending_secret(&operator_seed).unwrap();
    let mut core = Core::new_delegation(&root, secret, operator);
    assert!(!core.initial.descriptor().network_admission_allowed());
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
    let entitlement = core
        .initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.owner == owner && e.role == Role::Delegation)
        .unwrap()
        .identity;
    let adoption = |core: &Core, sk: FieldBytes| {
        let s = core.ledger.staking().unwrap();
        Witness::adoption(
            s.binding(),
            s.checkpoint(),
            entitlement,
            sk.field(),
            s.initial_metadata(entitlement).unwrap(),
            core.ledger.descriptor().nam_context().identity(),
            FieldBytes::new(core.ledger.root()).unwrap(),
        )
        .unwrap()
    };
    // Genuine valid ownership proof by the operator cannot adopt the delegator's right.
    let wrong = adoption(&core, operator);
    let wrong_candidate = core.prove(&wrong);
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .check(&wrong.statement)
            .is_err()
    );
    assert!(
        core.ledger
            .validate_retained_payment(
                &cec_crypto::NativeCrypto::new(),
                &wrong_candidate.encode().unwrap()
            )
            .is_err()
    );
    let mut store = fresh(&root.join("wallet"), &core.initial, seed);
    let witness = adoption(&core, secret);
    let (adopted, _) = settle(&mut core, &mut store, witness);
    let original = claim(&mut store, &adopted, 0);
    let original_units = original.metadata.units;
    // Legitimate foreign public activity never requires its private opening here.
    core.accrue(true);
    let foreign = core.share(core.foreign_pool, operator);
    let foreign_candidate = core.prove(&foreign);
    core.apply(Some(&foreign_candidate));
    public_positions(&mut store, &mut core);
    while core.ledger.height() < 238 {
        core.apply(None);
    }
    let requested = Units::new(original_units.units().unwrap().get() / 3 + 1).unwrap();
    let request = continuation(
        &core,
        secret,
        original.clone(),
        Action::RequestExit,
        Some(requested.get()),
    );
    let competing = continuation(
        &core,
        secret,
        original.clone(),
        Action::RequestExit,
        Some(requested.get() + 1),
    );
    let request_plan = PlanData::from_witness(&request, core.ledger.root()).unwrap();
    let competing_plan = PlanData::from_witness(&competing, core.ledger.root()).unwrap();
    assert_eq!(request.statement.outputs.len(), 2);
    assert!(request.statement.inputs[0].role == Role::Delegation);
    assert_eq!(
        request.statement.outputs[0].1.units.units().unwrap().get()
            + request.statement.outputs[1].1.units.units().unwrap().get(),
        original_units.units().unwrap().get()
    );
    assert_eq!(
        request.statement.outputs[0].1.exposures[0].basis.get()
            + request.statement.outputs[1].1.exposures[0].basis.get(),
        original.metadata.exposures[0].basis.get()
    );
    assert_eq!(
        request.statement.outputs[1].1.reservation,
        request.statement.nullifiers[0].bytes()
    );
    assert!(
        crate::dpos_owner::continuation_witness(
            core.ledger.staking().unwrap(),
            operator,
            vec![original.clone()],
            Action::RequestExit,
            Some(u128::from(requested.get())),
            core.ledger.descriptor().nam_context().identity(),
            core.ledger.root()
        )
        .is_err()
    );
    let mut selfbond = original.metadata.clone();
    selfbond.role = Role::SelfBond;
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .requested_metadata(
                &selfbond,
                requested,
                request.statement.nullifiers[0].bytes()
            )
            .is_err()
    );
    for mutation in 0..4 {
        let mut statement = request.statement.clone();
        match mutation {
            0 => statement.outputs[1].1.units = Units::new(requested.get() + 1).unwrap().into(),
            1 => statement.inputs[0].exposures[0].history = [99; 32],
            2 => statement.root = fixture::field(99),
            _ => statement.nam_context = [99; 32],
        }
        assert!(core.ledger.staking().unwrap().check(&statement).is_err());
    }
    store.dpos_reserve(&request_plan).unwrap();
    assert!(store.dpos_reserve(&competing_plan).is_err());
    let nf = request.statement.nullifiers[0].bytes();
    assert!(store.dpos_claim_locked(&nf).unwrap());
    let generation = store.generation();
    let genesis = core.initial.clone();
    audit_commission_inventory(&mut store, &mut core, &genesis, InventoryCompletion::Retain)
        .unwrap();
    assert!(matches!(
        audit_commission_inventory(
            &mut store,
            &mut core,
            &genesis,
            InventoryCompletion::Complete
        ),
        Err(WalletError::RecoveryGuarded)
    ));
    assert_eq!(store.generation(), generation);
    assert!(store.dpos_claim_locked(&nf).unwrap());
    let candidate = core.prove(&request);
    let competitor = core.prove(&competing);
    store
        .dpos_retain_candidate(&request_plan, &candidate)
        .unwrap();
    // A valid competing proof cannot obtain even one incompatible sufficient vote.
    for writer in &core.writers {
        assert!(matches!(
            writer.reserve(&candidate.encode().unwrap()).unwrap(),
            cec_store::VoteOutcome::Vote(_)
        ));
        assert!(writer.reserve(&competitor.encode().unwrap()).is_err());
    }
    core.apply(Some(&candidate));
    let at = *core
        .ledger
        .applied()
        .get(&candidate.identity().unwrap())
        .unwrap();
    assert_eq!(at.0, 239);
    store
        .dpos_confirm_rows(&request_plan, candidate.identity().unwrap(), at, None, None)
        .unwrap();
    public_positions(&mut store, &mut core);
    let active = claim(&mut store, &request_plan, 0);
    let reserved = claim(&mut store, &request_plan, 1);
    assert!(core.ledger.staking().unwrap().claim_spent(nf));
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .realized_metadata(&reserved.metadata)
            .is_err()
    );
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .diagnostics_for(core.own_pool)
            .unwrap()
            .held_reserve,
        Units::ZERO
    );
    let pending_before = import(&root, "request-pending", &mut store, &mut core);
    drop(pending_before);
    let old_authority = core.ledger.staking().unwrap().authority_at(240).unwrap();
    core.apply(None);
    assert_eq!(core.ledger.height(), 240);
    let emitted = core.ledger.staking().unwrap().authority_at(242).unwrap();
    assert!(emitted != old_authority);
    assert!(core.ledger.staking().unwrap().result(nf).is_none());
    core.apply(None);
    assert_eq!(core.ledger.height(), 241);
    assert_eq!(
        core.ledger.staking().unwrap().authority_at(241).unwrap(),
        old_authority
    );
    let before_e = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    assert_eq!(before_e.held_reserve, Units::ZERO);
    assert_eq!(before_e.delegator_units, original_units);
    assert!(before_e.funded_rewards > 0);
    // No owner/wallet call at E. Only the common evaluator and guarded writers run.
    core.apply(None);
    assert_eq!(core.ledger.height(), 242);
    let result = core.ledger.staking().unwrap().result(nf).unwrap().clone();
    let after_e = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    assert_eq!(result.effective_height, 242);
    assert_eq!(result.effective_seconds, 242);
    assert_eq!(result.effective_nanos, 37);
    assert_eq!(result.metadata.maturity_seconds, 242 + 604800 + 1);
    assert_eq!(result.quote_backing, before_e.backing);
    assert_eq!(
        result.quote_supply,
        before_e
            .operator_units
            .checked_add(before_e.delegator_units)
            .unwrap()
    );
    let x = (u128::from(result.quote_backing.get()) * u128::from(requested.get())
        / u128::from(result.quote_supply.units().unwrap().get())) as u64;
    assert_eq!(result.metadata.units.units().unwrap().get(), x);
    assert!(x > 0 && x % dpos::Q != 0);
    assert_eq!(result.metadata.exposures, reserved.metadata.exposures);
    assert_eq!(after_e.held_reserve.get(), x);
    assert_eq!(after_e.delegator_units, active.metadata.units);
    let accrual = core
        .ledger
        .staking()
        .unwrap()
        .funding_record(242)
        .unwrap()
        .allocations[&core.own_pool]
        .clone();
    assert_eq!(accrual.quote_backing.get() + x, before_e.backing.get());
    assert_eq!(
        accrual.quote_supply.get() + requested.get(),
        result.quote_supply.units().unwrap().get()
    );
    assert_eq!(
        after_e.funded_rewards - before_e.funded_rewards,
        u128::from(accrual.allocation_atoms) * u128::from(dpos::Q)
    );
    assert_eq!(
        core.ledger.staking().unwrap().authority_at(242).unwrap(),
        emitted
    );
    assert_eq!(
        core.ledger.staking().unwrap().authority_at(243).unwrap(),
        emitted
    );
    assert!(after_e.backing > accrual.quote_backing);
    assert!(
        active_value(active.metadata.units, after_e)
            > active_value(active.metadata.units, before_e)
    );
    let emitted_power = emitted
        .iter()
        .find(|p| p.pool == core.own_pool)
        .unwrap()
        .power;
    let post_h1_exit_floor = (before_e.backing.get() - x) / dpos::Q;
    assert_ne!(emitted_power, post_h1_exit_floor);
    core.apply(None); // H01 continues consensus/rewards while financial authority is closed.
    core.complete_handover(241, 243);
    core.apply(None);
    assert_eq!(core.ledger.height(), 244);
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .result(nf)
            .unwrap()
            .identity()
            .unwrap(),
        result.identity().unwrap()
    );
    let mut recovered = import(&root, "effective-unrealized", &mut store, &mut core);
    let restored_secret = crate::nam_spending_secret(&*recovered.seed_copy().unwrap()).unwrap();
    assert!(restored_secret == secret);
    let restored_reserved = claim(&mut recovered, &request_plan, 1);
    assert!(restored_reserved.encode().unwrap() == reserved.encode().unwrap());
    let realization = continuation(
        &core,
        restored_secret,
        restored_reserved,
        Action::RealizeExit,
        None,
    );
    assert!(realization.statement.outputs[0].1 == result.metadata);
    // Genuine valid proof with an inflated asset output: cryptography passes,
    // current economics refuses it. Timestamp/maturity mutation is separate.
    let mut inflated = result.metadata.clone();
    inflated.units = Units::new(x + 1).unwrap().into();
    let wrong = altered_witness(&core, &realization, inflated, secret);
    let wrong = core.prove(&wrong);
    assert!(
        core.ledger
            .validate_retained_payment(&cec_crypto::NativeCrypto::new(), &wrong.encode().unwrap())
            .is_err()
    );
    for mutation in 0..4 {
        let mut statement = realization.statement.clone();
        match mutation {
            0 => statement.outputs[0].1.maturity_seconds += 1,
            1 => statement.outputs[0].1.effective_height += 1,
            2 => statement.outputs[0].1.exposures[0].basis = Units::ZERO.into(),
            _ => statement.outputs[0].1.pool = core.foreign_pool,
        }
        assert!(core.ledger.staking().unwrap().check(&statement).is_err());
    }
    let alternate = continuation(&core, secret, reserved.clone(), Action::RealizeExit, None);
    let alternate_plan = PlanData::from_witness(&alternate, core.ledger.root()).unwrap();
    let plan = PlanData::from_witness(&realization, core.ledger.root()).unwrap();
    // Synthetic occupancy DATA only: aliases are not an admissible archive.
    // The next exact plan/opening remains genuine. Optional work cannot take
    // the three slots promised to realization, settlement and redemption.
    let mut occupied = Vec::new();
    for i in 0..dpos_owner_store::MAX_PLANS - store.dpos_plans().unwrap().len() - 3 {
        let mut alias = [97; 32];
        alias[..8].copy_from_slice(&(i as u64).to_le_bytes());
        occupied.push((
            key(b"p/dpos-plan/", &alias),
            wrapped(serde_json::to_value(&adopted).unwrap()),
        ));
    }
    let mut capacity = from_engine(
        store
            .engine
            .component_changed_snapshot(
                &root.join("plan-slot-boundary"),
                context(&core.initial),
                &[],
                &occupied,
                None,
            )
            .unwrap(),
    );
    let optional = continuation(&core, secret, active.clone(), Action::RequestExit, Some(1));
    let optional = PlanData::from_witness(&optional, core.ledger.root()).unwrap();
    assert!(matches!(
        capacity.dpos_reserve(&optional),
        Err(WalletError::Limit)
    ));
    capacity.dpos_reserve(&plan).unwrap();
    drop(capacity);
    store.dpos_reserve(&plan).unwrap();
    assert!(store.dpos_reserve(&alternate_plan).is_err());
    let candidate = core.prove(&realization);
    let alternate_candidate = core.prove(&alternate);
    store.dpos_retain_candidate(&plan, &candidate).unwrap();
    let held = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap()
        .held_reserve;
    let before_realize = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    core.apply_with_stage_interruption(&candidate);
    assert_eq!(core.ledger.height(), 245);
    let at = *core
        .ledger
        .applied()
        .get(&candidate.identity().unwrap())
        .unwrap();
    // Lose the encrypted confirmation reply after durable selection too.
    let wallet_id = store
        .engine
        .component_export(
            &root.join("before-confirm.archive"),
            &core.pages.descriptor(),
        )
        .unwrap()
        .wallet;
    store.fail_once(indexed_store::Failpoint::HeadDurable);
    assert!(matches!(
        store.dpos_confirm_rows(&plan, candidate.identity().unwrap(), at, None, None),
        Err(WalletError::PersistenceUncertain)
    ));
    drop(store);
    let mut store = from_engine(
        IndexedStore::component_reopen(&root.join("wallet"), context(&core.initial), wallet_id)
            .unwrap(),
    );
    let generation = store.generation();
    store
        .dpos_confirm_rows(&plan, candidate.identity().unwrap(), at, None, None)
        .unwrap();
    assert_eq!(store.generation(), generation);
    public_positions(&mut store, &mut core);
    let after_realize = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    assert_eq!(after_realize.held_reserve, held);
    assert!(after_realize.backing > before_realize.backing);
    assert!(
        active_value(active.metadata.units, after_realize)
            > active_value(active.metadata.units, before_realize)
    );
    assert!(core.ledger.staking().unwrap().result(nf).unwrap() == &result);
    assert_eq!(after_realize.delegator_units, active.metadata.units);
    assert!(
        core.writers
            .iter()
            .all(|w| w.reserve(&alternate_candidate.encode().unwrap()).is_err())
    );
    let exit = claim(&mut store, &plan, 0);
    assert!(exit.metadata == result.metadata);
    assert_eq!(store.dpos_claims().unwrap().len(), 4);
    let summary = audit(&mut store, &mut core, InventoryCompletion::Complete);
    let rows = summary["claims"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    assert_eq!(rows.iter().filter(|r| r["status"] == "CURRENT").count(), 2);
    assert_eq!(
        rows.iter()
            .filter(|r| r["status"] == "CONSUMED_HISTORY")
            .count(),
        2
    );
    assert_eq!(summary["results"][0]["status"], "REALIZED");
    assert_eq!(summary["results"][0]["amount_asset_quanta"], x);

    // A stale but locally consistent subset keeps all current public positions.
    // It cannot erase a later successor merely because the ancestors decode.
    let s = plan.public().unwrap();
    let removed = vec![
        key(b"p/dpos-plan/", &plan.id),
        key(b"p/dpos-candidate/", &plan.id),
        key(b"p/dpos-claim/", &s.outputs[0].0.bytes()),
        current_key(b"dpos-status/", &plan.id)
            .unwrap()
            .as_bytes()
            .to_vec(),
        current_key(b"dpos-lock/", &s.nullifiers[0].bytes())
            .unwrap()
            .as_bytes()
            .to_vec(),
    ];
    let mut stale = from_engine(
        store
            .engine
            .component_changed_snapshot(
                &root.join("stale-realization"),
                context(&core.initial),
                &removed,
                &[],
                None,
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
    drop(stale);
    for (index, label) in [
        (0, "missing-active-output"),
        (1, "missing-reserved-history"),
    ] {
        let cm = request_plan.public().unwrap().outputs[index].0.bytes();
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
            audit_commission_inventory(
                &mut bad,
                &mut core,
                &genesis,
                InventoryCompletion::Complete
            )
            .is_err()
        );
    }
    // Included-before-Confirm remains Retain DATA and cannot pass Complete.
    let mut status = store.dpos_status(&plan.id).unwrap();
    status.confirmed = None;
    let mut included = from_engine(
        store
            .engine
            .component_changed_snapshot(
                &root.join("included-before-confirm"),
                context(&core.initial),
                &[key(b"p/dpos-claim/", &s.outputs[0].0.bytes())],
                &[(
                    current_key(b"dpos-status/", &plan.id)
                        .unwrap()
                        .as_bytes()
                        .to_vec(),
                    wrapped(serde_json::to_value(status).unwrap()),
                )],
                None,
            )
            .unwrap(),
    );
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
    drop(included);
    let final_store = import(&root, "final-exit", &mut store, &mut core);
    assert_eq!(core.ledger.fees(), 0);
    assert_eq!(core.ledger.staking().unwrap().funded_fee_atoms(), 0);
    assert_eq!(core.ledger.tree_size(), core.initial.tree_size());
    if with_settlement {
        settlement_tests::run(
            &root,
            &mut core,
            &mut store,
            secret,
            operator,
            &active,
            &exit,
            &result,
            with_redemption,
        );
    }
    core.conservation();
    core.replay_and_reopen();
    core.contradictory_stage_refuses();
    core.replay_and_reopen();
    assert!(core.writers[0].status().unwrap().signing_halted);
    eprintln!(
        "S06_DELEGATION_RESULT {}",
        serde_json::json!({
            "request_height":239,"snapshot_height":240,"last_old_reward_height":241,"effective_height":242,"realization_height":245,
            "original_units":original_units.units().unwrap().get(),"requested_units":requested.get(),"remaining_units":active.metadata.units.units().unwrap().get(),
            "effective_quote_backing":result.quote_backing.get(),"effective_quote_supply":result.quote_supply.units().unwrap().get(),"emitted_power":emitted_power,"post_h1_exit_floor":post_h1_exit_floor,"exit_asset_quanta":x,"exit_subquantum_native_carry":x%dpos::Q,
            "effective_seconds":result.effective_seconds,"effective_nanos":result.effective_nanos,"maturity_seconds":result.metadata.maturity_seconds.to_string(),"liability_deadline":result.liability_deadline,
            "active_value_before_E":active_value(active.metadata.units,before_e).to_string(),"active_value_after_E":active_value(active.metadata.units,after_e).to_string(),"active_value_before_R":active_value(active.metadata.units,before_realize).to_string(),"active_value_after_R":active_value(active.metadata.units,after_realize).to_string(),"held_before_realization":held.get(),"held_after_realization":after_realize.held_reserve.get(),"private_history_rows":store.dpos_claims().unwrap().len(),"current_leaves":2,"includes_settlement":with_settlement,"final_height":core.ledger.height(),
            "genuine_claim_proofs":core.proof_count,"accounting":core.public_accounting(),"stage_child_exit":73,"writer_reopens":4,"replay":true,
        })
    );
    drop(final_store);
    drop(recovered);
    drop(store);
    drop(core);
    fs::remove_dir_all(root).unwrap();
}

#[path = "dpos_reserve_exit_tests.rs"]
mod reserve_exit;

#[path = "dpos_pool_closure_tests.rs"]
mod pool_closure;

#[path = "dpos_redelegation_tests.rs"]
mod redelegation;

#[cfg(feature = "local-fault-tests")]
#[path = "dpos_s07_tests.rs"]
mod s07;
