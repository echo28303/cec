//! Genuine funded entry/accountant/archive component. Block context is supplied
//! DATA; native execution and seed-kit recovery belong to the joined P12 run.
use super::*;
use cec_nam::{
    dpos::{self, Class, Units},
    genesis_partition::Role,
    note::{FieldBytes, NATIVE, Opening},
    proof::{NoteTree, Prover},
};
use pndr_import::ImportAssociation;
use pndr_recovery::DposRecoveryView;

fn owner(secret: FieldBytes) -> FieldBytes {
    FieldBytes::from_field(cec_nam::note::owner(secret.field()).unwrap())
}
pub(super) fn append_genesis_note(
    store: &mut WalletStore,
    genesis: &cec_ledger::Ledger,
    secret: FieldBytes,
) -> NamNoteData {
    let (position, opening) = (0..genesis.tree_size())
        .map(|i| {
            (
                i,
                genesis
                    .descriptor()
                    .nam_genesis()
                    .opening(i as usize)
                    .unwrap(),
            )
        })
        .find(|(_, opening)| opening.owner == owner(secret))
        .unwrap();
    let note = NamNoteData {
        origin: genesis.genesis_hash(),
        output_index: position as u16,
        nullifier: opening.nullifier(secret.field()).unwrap().bytes(),
        commitment: opening.commitment().unwrap().bytes(),
        opening: opening.encode().unwrap().to_vec(),
        internal: false,
        position,
    };
    let association = ImportAssociation {
        request: None,
        network: genesis.context().network,
        genesis: genesis.genesis_hash(),
        profile: genesis.context().profile,
        tid: genesis.genesis_hash(),
        output_index: position as u16,
        commitment: note.commitment,
        nullifier: note.nullifier,
        position,
        accepted_height: 0,
        accepted_state: genesis.state_hash(),
    };
    let mut batch = store.batch();
    store
        .nam_append_owned_note(&mut batch, &note, &association)
        .unwrap();
    store.commit(batch).unwrap();
    note
}
pub(super) fn funded_plan(
    core: &Core,
    secret: FieldBytes,
    note: &NamNoteData,
    pool: Id,
    role: Role,
    principal: u64,
    fee: u64,
    change: &Opening,
) -> (Witness, PlanData, IntentData) {
    let state = core.ledger.staking().unwrap();
    let mut source = [0; 32];
    rand_core::OsRng.fill_bytes(&mut source);
    let metadata = state
        .pending_entry_metadata(pool, role, Units::from_atoms(principal).unwrap(), source)
        .unwrap();
    let witness = Witness::deposit(
        state.binding(),
        state.checkpoint(),
        source,
        secret.field(),
        metadata,
        core.ledger.descriptor().nam_context().identity(),
        FieldBytes::new(core.ledger.root()).unwrap(),
    )
    .unwrap();
    let tree = NoteTree::new(
        &core
            .ledger
            .commitments()
            .iter()
            .map(|cm| FieldBytes::new(*cm).unwrap())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let membership = tree.membership(note.position as u32).unwrap();
    let intent = IntentData {
        id: source,
        snapshot: CursorData {
            height: core.ledger.height(),
            state_hash: core.ledger.state_hash(),
        },
        anchor: core.ledger.root(),
        inputs: vec![note.nullifier],
        receiver: vec![0; 32],
        sequence: 0,
        witnesses: vec![WitnessData {
            position: membership.position,
            siblings: membership.siblings.iter().map(|s| s.bytes()).collect(),
        }],
        selection_hash: source,
    };
    let plan = PlanData::from_witness(&witness, core.ledger.root())
        .unwrap()
        .with_funding(fee, &intent, Some(change))
        .unwrap();
    (witness, plan, intent)
}
pub(super) fn confirm_funded(
    core: &mut Core,
    store: &mut WalletStore,
    secret: FieldBytes,
    plan: &PlanData,
    candidate: &Candidate,
    change: &Opening,
) -> NamNoteData {
    let tx = candidate.identity().unwrap();
    let at = core.ledger.applied()[&tx];
    let checked = cec_nam::proof::Verifier::new(
        core.ledger.descriptor().nam_context().clone(),
        core.ledger.descriptor().nam_artifacts(),
    )
    .unwrap()
    .verify(&candidate.encode().unwrap())
    .unwrap();
    let network = core.initial.context().network;
    let genesis = core.initial.genesis_hash();
    let (note, association) = crate::dpos_owner::confirmed_liquid_note(
        core, secret, network, genesis, change, 0, &checked, at,
    )
    .unwrap();
    let before = store.generation();
    assert!(
        store
            .dpos_check_confirmed_funded_rows(plan, tx, at, None, Some((&note, &association)), None)
            .is_err()
    );
    assert_eq!(store.generation(), before);
    store
        .dpos_confirm_funded_rows(plan, tx, at, None, Some((&note, &association)), None)
        .unwrap();
    let confirmed = store.generation();
    store
        .dpos_check_confirmed_funded_rows(plan, tx, at, None, Some((&note, &association)), None)
        .unwrap();
    assert_eq!(store.generation(), confirmed);
    assert!(
        store
            .dpos_check_confirmed_funded_rows(plan, tx, at, None, None, None)
            .is_err()
    );
    assert_eq!(store.generation(), confirmed);
    public_positions(store, core);
    note
}
pub(super) fn entry_continuation(
    core: &Core,
    secret: FieldBytes,
    input: dpos::Claim,
    action: Action,
) -> Witness {
    let state = core.ledger.staking().unwrap();
    let cm = input
        .commitment(state.binding(), dpos::Artifacts::profile())
        .unwrap();
    let position = state.commitments().iter().position(|v| *v == cm).unwrap();
    let (outputs, payout) = match action {
        Action::RealizeEntry => (
            state.realized_entry_metadata(&input.metadata).unwrap(),
            None,
        ),
        Action::RefundEntry => {
            let (metadata, atoms) = state.entry_refund_metadata(&input.metadata).unwrap();
            (
                vec![metadata],
                (atoms > 0).then(|| Opening::new(NATIVE, atoms, owner(secret)).unwrap()),
            )
        }
        _ => panic!("entry continuation"),
    };
    Witness::continuation(
        state.binding(),
        state.checkpoint(),
        state.root().unwrap(),
        &[input],
        vec![
            NoteTree::new(state.commitments())
                .unwrap()
                .membership(position as u32)
                .unwrap(),
        ],
        secret.field(),
        outputs,
        action,
        payout,
        core.ledger.descriptor().nam_context().identity(),
        FieldBytes::new(core.ledger.root()).unwrap(),
    )
    .unwrap()
}

struct ArchivedView {
    pages: cec_ledger::paged_state::PagedLedger,
    hashes: std::collections::BTreeMap<u64, Id>,
}
impl DposRecoveryView for ArchivedView {
    fn commitment(&mut self, p: u64) -> Result<Id> {
        DposRecoveryView::commitment(&mut self.pages, p)
    }
    fn spend(&mut self, nf: &Id) -> Result<Option<Id>> {
        DposRecoveryView::spend(&mut self.pages, nf)
    }
    fn state_hash_at(&mut self, h: u64) -> Result<Id> {
        self.hashes.get(&h).copied().ok_or(WalletError::History)
    }
    fn note_tree(&mut self) -> Result<(Id, u64)> {
        Ok((self.pages.root(), self.pages.tree_size()))
    }
    fn staking(&mut self) -> Result<Option<cec_ledger::staking::State>> {
        Ok(self.pages.staking().cloned())
    }
    fn accepted_root(&mut self, r: &Id) -> Result<bool> {
        self.pages.accepted_root(r)
    }
    fn applied(&mut self, t: &Id) -> Result<Option<(u64, u32)>> {
        self.pages.applied(t)
    }
    fn payment_count(&self) -> Result<u64> {
        self.pages.payment_count()
    }
    fn payment(&mut self, i: u64) -> Result<cec_ledger::paged_state::PublicPaymentRow> {
        DposRecoveryView::payment(&mut self.pages, i)
    }
}

#[test]
#[ignore = "S06-P10 genuine funded entry, guarded Stage/reopen and encrypted archive"]
fn genuine_funded_entry_inventory_and_archive() {
    let root = crate::tests::scratch();
    eprintln!("S06_P10_ENTRY_COMPONENT {}", root.display());
    let mut seed = [0; 32];
    let mut foreign_seed = [0; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    rand_core::OsRng.fill_bytes(&mut foreign_seed);
    let secret = crate::nam_spending_secret(&seed).unwrap();
    let foreign = crate::nam_spending_secret(&foreign_seed).unwrap();
    let mut core = Core::new_entry(&root, secret, foreign);
    let genesis = core.initial.clone();
    let mut store = fresh(&root.join("wallet"), &genesis, seed);
    let note = append_genesis_note(&mut store, &genesis, secret);
    assert_eq!(note.opening().unwrap().amount, 30_000);
    while core.ledger.height() < 238 {
        core.apply(None);
    }
    let delegation_pool = core.foreign_pool;
    let operator_pool = core.own_pool;
    let change = Opening::new(NATIVE, 9_997, owner(secret)).unwrap();
    let (witness, plan, intent) = funded_plan(
        &core,
        secret,
        &note,
        delegation_pool,
        Role::Delegation,
        20_000,
        3,
        &change,
    );
    assert!(witness.statement.genesis_owner != owner(secret));
    let mut wrong = plan.clone();
    wrong.fee = 4;
    assert!(store.dpos_reserve(&wrong).is_err());
    let bad_change = Opening::new(NATIVE, 9_998, owner(secret)).unwrap();
    let bad_plan = PlanData::from_witness(&witness, core.ledger.root())
        .unwrap()
        .with_funding(3, &intent, Some(&bad_change))
        .unwrap();
    let before_reservation = store.generation();
    assert!(store.dpos_reserve(&bad_plan).is_err());
    assert_eq!(store.generation(), before_reservation);
    assert!(store.lock_data(&note.nullifier).unwrap().is_none());
    store.dpos_reserve(&plan).unwrap();
    let prover = Prover::new(genesis.descriptor().nam_artifacts()).unwrap();
    let candidate = prover
        .fund_claim(
            genesis.descriptor().nam_context(),
            &core.proofs,
            &witness,
            store.dpos_funding_witnesses(&plan).unwrap(),
            std::slice::from_ref(&change),
            3,
        )
        .unwrap();
    store.dpos_retain_candidate(&plan, &candidate).unwrap();
    public_positions(&mut store, &mut core);
    audit(&mut store, &mut core, InventoryCompletion::Retain);
    assert!(matches!(
        audit_commission_inventory(
            &mut store,
            &mut core,
            &genesis,
            InventoryCompletion::Complete
        ),
        Err(WalletError::RecoveryGuarded)
    ));
    let pending_archive = root.join("pending.archive");
    let pending_selection = store
        .engine
        .component_export(&pending_archive, &core.pages.descriptor())
        .unwrap();
    let mut pending = from_engine(
        IndexedStore::component_import(
            &root.join("pending"),
            &pending_archive,
            &pending_selection,
            context(&genesis),
        )
        .unwrap(),
    );
    assert!(pending.lock_data(&note.nullifier).unwrap().is_some());
    assert_eq!(
        pending.dpos_candidate(&plan.id).unwrap().unwrap().bytes,
        cec_api::encode(&candidate.encode().unwrap())
    );
    assert!(pending.check_native_writable().is_err());
    core.apply_with_stage_interruption(&candidate);
    let tx = candidate.identity().unwrap();
    let applied = core.ledger.applied()[&tx];
    assert_eq!(core.ledger.spends().get(&note.nullifier), Some(&tx));
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .source_consumed(witness.statement.entitlement)
    );
    let bytes = candidate.encode().unwrap();
    let crypto = cec_crypto::NativeCrypto::new();
    // Historical proof authentication stays valid after inclusion; the common
    // evaluator's current eligibility boundary refuses a second consumption.
    assert!(core.ledger.verify_payment(&crypto, &bytes).is_ok());
    let committed = core.ledger.state_hash();
    assert!(
        core.ledger
            .validate_retained_payment(&crypto, &bytes)
            .is_err()
    );
    assert_eq!(core.ledger.state_hash(), committed);
    assert_eq!(core.ledger.applied().get(&tx), Some(&applied));
    assert_eq!(core.ledger.staking().unwrap().entry_records().count(), 1);
    let next_note = confirm_funded(&mut core, &mut store, secret, &plan, &candidate, &change);
    // Erasing the entire blinded Deposit private branch must not turn its
    // funded principal into an unexplained spent liquid note. Preserve public
    // history and a truthful spend observation in this hostile archive subset.
    let removed = vec![
        key(b"p/dpos-plan/", &plan.id),
        key(b"p/dpos-candidate/", &plan.id),
        key(b"p/dpos-claim/", &witness.statement.outputs[0].0.bytes()),
        current_key(b"dpos-status/", &plan.id)
            .unwrap()
            .as_bytes()
            .to_vec(),
        current_key(b"dpos-adopt/", &witness.statement.entitlement)
            .unwrap()
            .as_bytes()
            .to_vec(),
    ];
    let spent = OwnedSpendData {
        nullifier: note.nullifier,
        spending_tx: candidate.identity().unwrap(),
        height: core.ledger.height(),
        state_hash: core.ledger.state_hash(),
    };
    let expected = audit(&mut store, &mut core, InventoryCompletion::Complete);
    let closure = core.archive_public_closure();
    let control_archive = root.join("entry-graph-control.archive");
    let control_selection = store
        .engine
        .component_export_with_public_closure(&control_archive, &core.pages.descriptor(), &closure)
        .unwrap();
    let mut control = from_engine(
        IndexedStore::component_import(
            &root.join("entry-graph-control"),
            &control_archive,
            &control_selection,
            context(&genesis),
        )
        .unwrap(),
    );
    let (pages, hashes) = core.reopen_archived_public(&control.engine).unwrap();
    let mut control_view = ArchivedView { pages, hashes };
    assert_eq!(
        serde_json::to_value(
            audit_commission_inventory(
                &mut control,
                &mut control_view,
                &genesis,
                InventoryCompletion::Complete
            )
            .unwrap()
        )
        .unwrap(),
        expected
    );
    let mut omitted_data = from_engine(
        control
            .engine
            .component_changed_snapshot(
                &root.join("omitted-entry-graph"),
                context(&genesis),
                &removed,
                &[(
                    key(b"p/nam-note-spent/", &note.nullifier),
                    encode(&spent).unwrap().to_vec(),
                )],
                None,
            )
            .unwrap(),
    );
    omitted_data.audit_dpos_owner().unwrap();
    let omitted_archive = root.join("omitted-entry-graph.archive");
    let omitted_selection = omitted_data
        .engine
        .component_export_with_public_closure(&omitted_archive, &core.pages.descriptor(), &closure)
        .unwrap();
    let mut omitted = from_engine(
        IndexedStore::component_import(
            &root.join("omitted-entry-graph-import"),
            &omitted_archive,
            &omitted_selection,
            context(&genesis),
        )
        .unwrap(),
    );
    let (pages, hashes) = core.reopen_archived_public(&omitted.engine).unwrap();
    let mut omitted_view = ArchivedView { pages, hashes };
    omitted.audit_dpos_owner().unwrap();
    assert!(matches!(
        audit_commission_inventory(
            &mut omitted,
            &mut omitted_view,
            &genesis,
            InventoryCompletion::Retain
        ),
        Err(WalletError::History)
    ));
    drop(omitted);
    let accepted = core
        .ledger
        .staking()
        .unwrap()
        .entry_record(witness.statement.entitlement)
        .unwrap();
    assert_eq!(accepted.accepted_height, 239);
    assert!(accepted.result.is_none());
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .diagnostics_for(delegation_pool)
            .unwrap()
            .unbonded,
        Units::from_atoms(20_000).unwrap()
    );
    let before = core
        .ledger
        .staking()
        .unwrap()
        .pool_for(delegation_pool)
        .unwrap();
    let next_change = Opening::new(NATIVE, 4_996, owner(secret)).unwrap();
    let (topup, topup_plan, _) = funded_plan(
        &core,
        secret,
        &next_note,
        operator_pool,
        Role::SelfBond,
        5_000,
        1,
        &next_change,
    );
    assert!(topup.statement.genesis_owner == owner(secret));
    store.dpos_reserve(&topup_plan).unwrap();
    let topup_candidate = prover
        .fund_claim(
            genesis.descriptor().nam_context(),
            &core.proofs,
            &topup,
            store.dpos_funding_witnesses(&topup_plan).unwrap(),
            std::slice::from_ref(&next_change),
            1,
        )
        .unwrap();
    store
        .dpos_retain_candidate(&topup_plan, &topup_candidate)
        .unwrap();
    core.apply(Some(&topup_candidate));
    confirm_funded(
        &mut core,
        &mut store,
        secret,
        &topup_plan,
        &topup_candidate,
        &next_change,
    );
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .entry_result(witness.statement.entitlement)
            .is_none()
    );
    core.apply(None);
    core.apply_empty_at_with_stage_interruption(242, 37);
    let result = core
        .ledger
        .staking()
        .unwrap()
        .entry_result(witness.statement.entitlement)
        .unwrap()
        .clone();
    let topup_result = core
        .ledger
        .staking()
        .unwrap()
        .entry_result(topup.statement.entitlement)
        .unwrap()
        .clone();
    assert_eq!(result.effective_height, 242);
    assert_eq!(topup_result.effective_height, 242);
    let quote = result.quote.as_ref().unwrap();
    assert!(quote.units > Units::ZERO);
    assert!(quote.backing > before.backing);
    assert_eq!(
        quote.cost.checked_add(quote.residual).unwrap(),
        Units::from_atoms(20_000).unwrap()
    );
    assert_ne!(
        result.identity().unwrap(),
        result.pending.exposures[0].history
    );
    assert_eq!(
        result.active_metadata().unwrap().unwrap().exposures[0].history,
        result.identity().unwrap()
    );
    core.complete_handover(240, 242);
    core.replay_and_reopen();
    let decided = audit(&mut store, &mut core, InventoryCompletion::Complete);
    assert_eq!(
        decided["results"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["kind"] == "FUNDED_ENTRY")
            .count(),
        2
    );
    let mut refunds = 0usize;
    let mut funded_delegation = None;
    for deposited in [&plan, &topup_plan] {
        let pending_claim = store
            .dpos_claim(&deposited.public().unwrap().outputs[0].0.bytes())
            .unwrap()
            .opening()
            .unwrap();
        let continuation = entry_continuation(&core, secret, pending_claim, Action::RealizeEntry);
        let (realized, _) = settle(&mut core, &mut store, continuation);
        for index in 0..realized.outputs.len() {
            let opening = store
                .dpos_claim(&realized.public().unwrap().outputs[index].0.bytes())
                .unwrap()
                .opening()
                .unwrap();
            if opening.metadata.class == Class::Active && opening.metadata.role == Role::Delegation
            {
                assert_eq!(
                    opening.metadata.exposures[0].history,
                    result.identity().unwrap()
                );
                assert_eq!(opening.metadata.effective_height, result.effective_height);
                assert!(funded_delegation.replace(opening.clone()).is_none());
            }
            if opening.metadata.class == Class::EntryResidual {
                refunds += 1;
                let refund = entry_continuation(&core, secret, opening, Action::RefundEntry);
                // Fractional residual carries are real owned value, not forfeiture.
                let payout = refund.payout_opening().cloned();
                let plan = PlanData::from_witness(&refund, core.ledger.root()).unwrap();
                store.dpos_reserve(&plan).unwrap();
                let candidate = core.prove(&refund);
                store.dpos_retain_candidate(&plan, &candidate).unwrap();
                core.apply(Some(&candidate));
                let tx = candidate.identity().unwrap();
                let at = core.ledger.applied()[&tx];
                let checked = cec_nam::proof::Verifier::new(
                    genesis.descriptor().nam_context().clone(),
                    genesis.descriptor().nam_artifacts(),
                )
                .unwrap()
                .verify(&candidate.encode().unwrap())
                .unwrap();
                let note = if payout.is_some() {
                    crate::dpos_owner::confirmed_payout_note(
                        &mut core,
                        secret,
                        genesis.context().network,
                        genesis.genesis_hash(),
                        &refund,
                        &checked,
                        at,
                    )
                    .unwrap()
                } else {
                    None
                };
                store
                    .dpos_confirm_rows(&plan, tx, at, note.as_ref().map(|(n, a)| (n, a)), None)
                    .unwrap();
                public_positions(&mut store, &mut core);
            }
        }
    }
    assert!(
        refunds > 0,
        "fixture must exercise an actual owned entry residual"
    );
    // Exercise the maintained owner consumer with the genuinely funded
    // Delegation successor, independent of the destination operator's key.
    let active = funded_delegation.unwrap();
    let entry_history = result.identity().unwrap();
    let request = crate::dpos_owner::continuation_witness(
        core.ledger.staking().unwrap(),
        secret,
        vec![active.clone()],
        Action::RequestExit,
        Some(active.metadata.units.get()),
        genesis.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    assert_eq!(
        request.statement.outputs[0].1.exposures,
        active.metadata.exposures
    );
    let request_nf = request.statement.nullifiers[0].bytes();
    let (exit_request, _) = settle(&mut core, &mut store, request);
    let reserved = store
        .dpos_claim(&exit_request.public().unwrap().outputs[0].0.bytes())
        .unwrap()
        .opening()
        .unwrap();
    assert_eq!(reserved.metadata.class, Class::Reserved);
    assert_eq!(reserved.metadata.exposures[0].history, entry_history);
    assert!(core.ledger.staking().unwrap().result(request_nf).is_none());
    while core.ledger.height() < 481 {
        core.apply(None);
    }
    core.apply_empty_at_with_stage_interruption(482, 37);
    let exit_result = core
        .ledger
        .staking()
        .unwrap()
        .result(request_nf)
        .unwrap()
        .clone();
    assert_eq!(exit_result.effective_height, 482);
    assert_eq!(exit_result.requested_units, active.metadata.units);
    assert_eq!(exit_result.metadata.exposures[0].history, entry_history);
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .entry_result(result.source)
            .unwrap()
            .identity()
            .unwrap(),
        entry_history
    );
    core.complete_handover(480, 482);
    let realization = crate::dpos_owner::continuation_witness(
        core.ledger.staking().unwrap(),
        secret,
        vec![reserved],
        Action::RealizeExit,
        None,
        genesis.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    let (realized_exit, _) = settle(&mut core, &mut store, realization);
    let exited = store
        .dpos_claim(&realized_exit.public().unwrap().outputs[0].0.bytes())
        .unwrap()
        .opening()
        .unwrap();
    assert!(exited.metadata == exit_result.metadata);
    assert_eq!(exited.metadata.class, Class::Exit);
    assert_eq!(exited.metadata.exposures[0].history, entry_history);
    core.replay_and_reopen();
    let terminal = audit(&mut store, &mut core, InventoryCompletion::Complete);
    assert!(
        terminal["claims"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["class"] == Class::Exit as u8 && row["status"] == "CURRENT")
    );
    let archive = root.join("entry.archive");
    let selection = store
        .engine
        .component_export_with_public_closure(
            &archive,
            &core.pages.descriptor(),
            &core.archive_public_closure(),
        )
        .unwrap();
    let mut recovered = from_engine(
        IndexedStore::component_import(
            &root.join("recovered"),
            &archive,
            &selection,
            context(&genesis),
        )
        .unwrap(),
    );
    let (pages, hashes) = core.reopen_archived_public(&recovered.engine).unwrap();
    let mut archived = ArchivedView { pages, hashes };
    assert_eq!(
        serde_json::to_value(
            audit_commission_inventory(
                &mut recovered,
                &mut archived,
                &genesis,
                InventoryCompletion::Complete
            )
            .unwrap()
        )
        .unwrap(),
        terminal
    );
    assert!(recovered.check_native_writable().is_err());
    assert!(pending.lock_data(&note.nullifier).unwrap().is_some());
    assert_eq!(core.ledger.staking().unwrap().funded_fee_atoms(), 4);
    eprintln!(
        "S06-P10 COMPONENT PASS: native note30000 -> funded principal20000 fee3 change9997 -> SelfBond5000 fee1 change4996; exact retained unknown lock; pending/E242 price and fresh history; funded Delegation RequestExit/E482/RealizeExit preserves entry history; guarded Stage/reopen; complete encrypted funded inventory archive. Native execution/seed-kit recovery/payout spending NOT_RUN"
    );
}

#[test]
#[ignore = "S06 genuine funded proof and weighted financial certificates through PrepareProposal"]
fn genuine_s06_funded_entry_prepare_selected_matches_native_accounting() {
    use cec_core::{
        certificate::{Certificate, Receipt, ReceiptProfile, Vote},
        cj,
        wire::{Phase, put_bytes},
    };
    use cec_ledger::{InitializationTrust, Ledger};
    use ed25519_dalek::{Signer, SigningKey};

    let root = crate::tests::scratch();
    eprintln!("S06_FUNDED_ENTRY_PROPOSAL_COMPONENT {}", root.display());
    let mut seed = [0; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    let secret = crate::nam_spending_secret(&seed).unwrap();
    let foreign = crate::nam_spending_secret(&[87; 32]).unwrap();
    let mut core = Core::new_entry(&root, secret, foreign);
    let original = core.initial.descriptor();
    let artifacts = original.nam_artifacts();
    let genesis_bytes = original.nam_genesis().bytes().to_vec();
    let financial = (0..4)
        .map(|i| SigningKey::from_bytes(&[171 + i; 32]))
        .collect::<Vec<_>>();
    let mut descriptor: serde_json::Value = serde_json::from_slice(original.bytes()).unwrap();
    descriptor["schema_version"] = "cec-network-dpos-s06-local-v3".into();
    descriptor["staking"]["local_profile_hex"] =
        hex::encode(cec_core::pndr_s28_capacity::DposS06Local::identity()).into();
    for (member, key) in descriptor["roster"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .zip(&financial)
    {
        member["cec_public_key_hex"] = hex::encode(key.verifying_key().to_bytes()).into();
    }
    let descriptor = cj::encode(&descriptor).unwrap();
    let trust = InitializationTrust {
        genesis: cec_nam::genesis::Trust {
            artifact: original.nam_genesis().artifact_identity(),
            proof: artifacts.identity(),
            policy: original.nam_context().policy,
        },
        descriptor: cec_ledger::descriptor_digest(&descriptor),
    };
    let crypto = cec_crypto::NativeCrypto::new();
    let mut retired_descriptor: serde_json::Value = serde_json::from_slice(&descriptor).unwrap();
    retired_descriptor["schema_version"] = "cec-network-dpos-s06-local-v1".into();
    let retired_descriptor = cj::encode(&retired_descriptor).unwrap();
    let retired_trust = InitializationTrust {
        descriptor: cec_ledger::descriptor_digest(&retired_descriptor),
        ..trust
    };
    assert!(
        Ledger::initialize_nam(
            &crypto,
            artifacts.clone(),
            &retired_descriptor,
            &genesis_bytes,
            &retired_trust
        )
        .is_err()
    );
    core.ledger =
        Ledger::initialize_nam(&crypto, artifacts, &descriptor, &genesis_bytes, &trust).unwrap();
    core.initial = core.ledger.clone();
    assert!(core.ledger.descriptor().dpos_s06_local());
    let genesis = core.initial.clone();
    let mut store = fresh(&root.join("proposal-wallet"), &genesis, seed);
    let note = append_genesis_note(&mut store, &genesis, secret);
    assert_eq!(note.opening().unwrap().amount, 30_000);
    let change = Opening::new(NATIVE, 29_994, owner(secret)).unwrap();
    let (witness, plan, _) = funded_plan(
        &core,
        secret,
        &note,
        core.own_pool,
        Role::SelfBond,
        5,
        1,
        &change,
    );
    store.dpos_reserve(&plan).unwrap();
    let candidate = Prover::new(genesis.descriptor().nam_artifacts())
        .unwrap()
        .fund_claim(
            genesis.descriptor().nam_context(),
            &core.proofs,
            &witness,
            store.dpos_funding_witnesses(&plan).unwrap(),
            std::slice::from_ref(&change),
            1,
        )
        .unwrap();
    let tx = candidate.identity().unwrap();
    let candidate_bytes = candidate.encode().unwrap();
    let roster = core.ledger.cec_roster_at(1).unwrap();
    let certificate = |phase| {
        let message = roster.statement(&core.ledger.context(), phase, tx);
        let votes = financial
            .iter()
            .enumerate()
            .map(|(i, key)| Vote {
                phase,
                tx,
                signer: i as u32,
                signature: key.sign(&message).to_bytes(),
            })
            .collect::<Vec<_>>();
        Certificate::collect(&core.ledger.context(), &roster, phase, tx, &votes).unwrap()
    };
    let reserve = certificate(Phase::Reserve);
    let publish = certificate(Phase::Publish);
    let mut entry = vec![];
    put_bytes(
        &mut entry,
        &Receipt::encode_selected(&candidate_bytes, &reserve, &publish, ReceiptProfile::Nam)
            .unwrap(),
    )
    .unwrap();
    let entries = vec![entry];
    let (block, native) = core.next_input(1, 0, vec![]);
    let before = core.ledger.state_hash();
    let batch = core
        .ledger
        .proposal_candidates_with_context(&crypto, block, entries.clone());
    assert!(batch.iter().next().unwrap().2.is_ok());
    let selected = batch.prepare_selected(&[0]).unwrap();
    let strict = core
        .ledger
        .prepare_with_context(&crypto, block, &entries)
        .unwrap();
    assert_eq!(selected.state_hash(), strict.state_hash());
    assert_eq!(selected.resource_usage(), strict.resource_usage());
    assert!(!selected.native_authenticated());
    assert!(selected.staking().unwrap().encode().is_err());
    assert!(core.ledger.clone().activate(&selected).is_err());
    assert_eq!(core.ledger.state_hash(), before);
    let pending = selected
        .staking()
        .unwrap()
        .entry_record(witness.statement.entitlement)
        .unwrap();
    assert_eq!(pending.accepted_height, 1);
    assert_eq!(pending.pending.units, Units::from_atoms(5).unwrap());
    assert!(pending.result.is_none());
    let initial = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    let preview = selected
        .staking()
        .unwrap()
        .diagnostics_for(core.own_pool)
        .unwrap();
    assert_eq!(preview.operator_units, initial.operator_units);
    assert_eq!(preview.backing, initial.backing);
    assert_eq!(preview.unbonded, Units::from_atoms(5).unwrap());
    // Missing canonical proposal time and mismatched native authority remain closed.
    let bad_block = cec_ledger::BlockContext::legacy(1);
    assert!(
        core.ledger
            .proposal_candidates_with_context(&crypto, bad_block, entries.clone())
            .prepare_selected(&[0])
            .is_err()
    );
    let mut bad_native = native.clone();
    bad_native.current.pop();
    assert!(
        core.ledger
            .prepare_with_native_context(&crypto, block, &entries, &bad_native)
            .is_err()
    );
    let committed = core
        .ledger
        .prepare_with_native_context(&crypto, block, &entries, &native)
        .unwrap();
    assert!(committed.native_authenticated());
    let actual = committed.staking().unwrap();
    let accepted = actual.entry_record(witness.statement.entitlement).unwrap();
    assert!(accepted.pending == pending.pending);
    assert_eq!(accepted.accepted_height, pending.accepted_height);
    assert_eq!(
        actual.diagnostics_for(core.own_pool).unwrap().unbonded,
        preview.unbonded
    );
    assert_eq!(actual.funded_fee_atoms(), 1);
    core.ledger.activate(&committed).unwrap();
    assert_eq!(core.ledger.spends().get(&note.nullifier), Some(&tx));
    assert_eq!(core.ledger.applied().get(&tx), Some(&(1, 0)));
    assert_eq!(core.ledger.collected_fees(), 0);
    assert!(core.ledger.staking().unwrap().encode().is_ok());
    eprintln!(
        "S06 funded-entry proposal PASS: genuine SelfBond5+fee1 native funding and weighted Reserve/Publish; selected/strict previews agree, preserve pending ownership, refuse activation/serialization; native-context commit consumes exact funding once and accounts fee1. Block/authority inputs are COMPONENT DATA, not native finality."
    );
}
