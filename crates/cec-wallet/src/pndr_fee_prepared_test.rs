//! Real encrypted intent/proof-dispatch retirement after a lost worker result.
//! Four-writer/common-ledger inputs are COMPONENT DATA, not native finality.
use super::*;
use crate::{
    pndr_api::{
        ContributionApproval, ContributionRequest, FinancialState, Quote, ServiceAllowance,
    },
    pndr_contact_runtime::ContactRuntime,
    pndr_send_contact::PinnedContactWorker,
    wallet_v2::WalletV2,
};
use cec_crypto::pndr_contacts::RequestContext;
use cec_nam::{
    note::{FieldBytes, NATIVE, Opening},
    operation::Candidate,
    proof::{Prover, SpendWitness},
};
use pndr_send_store::SendRequestData;
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;

#[test]
#[ignore = "S10 real encrypted prepared fee intent and common-writer terminal proof"]
fn prepared_conditional_terminal_retains_unknown_proof_history_and_releases_only_unspent_funding() {
    use cec_ledger::state_view::StateView;
    if let Ok(retained) = std::env::var("CEC_S10_PREPARED_ARCHIVE_CONTINUE") {
        let root = std::path::PathBuf::from(retained);
        let mut core = Core::reopen_retained_component(&root);
        let genesis = core.initial.clone();
        let reopened = from_engine(
            IndexedStore::component_reopen(
                &root.join("wallet"),
                super::context(&genesis),
                [51; 32],
            )
            .unwrap(),
        );
        // Keep every prior archive/import attempt intact while reusing the
        // exact authenticated component ledger and private intent history.
        let evidence = crate::tests::scratch();
        eprintln!("S10_PREPARED_ARCHIVE_CONTINUATION {}", evidence.display());
        finish_retired_archive(&evidence, &genesis, reopened, &mut core);
        return;
    }
    let root = crate::tests::scratch();
    eprintln!("S10_PREPARED_CONDITIONAL_COMPONENT {}", root.display());
    let mut seed = [0; 32];
    let mut foreign_seed = [0; 32];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut seed);
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut foreign_seed);
    let secret = crate::nam_spending_secret(&seed).unwrap();
    let foreign = crate::nam_spending_secret(&foreign_seed).unwrap();
    let mut core = Core::new_funded(&root, secret, foreign);
    let genesis = core.initial.clone();
    let own = FieldBytes::from_field(cec_nam::note::owner(secret.field()).unwrap());
    let other = FieldBytes::from_field(cec_nam::note::owner(foreign.field()).unwrap());
    let (position, source) = (0..genesis.tree_size())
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
        .find(|(_, o)| o.owner == own)
        .unwrap();
    let own_note = Opening::new(NATIVE, 15, own).unwrap();
    let other_note = Opening::new(NATIVE, 15, other).unwrap();
    let prover = Prover::new(genesis.descriptor().nam_artifacts()).unwrap();
    let source_witness = SpendWitness::new(
        source,
        secret.field(),
        core.pages.nam_witness(position).unwrap(),
    )
    .unwrap();
    let split = Candidate::decode(
        &prover
            .build(
                genesis.descriptor().nam_context(),
                cec_nam::proof::TransferKind::Payment,
                vec![source_witness],
                &[own_note.clone(), other_note.clone()],
                0,
            )
            .unwrap(),
    )
    .unwrap();
    core.apply(Some(&split));
    let split_position = genesis.tree_size();
    let target_witness = SpendWitness::new(
        other_note,
        foreign.field(),
        core.pages.nam_witness(split_position + 1).unwrap(),
    )
    .unwrap();
    let target = Candidate::decode(
        &prover
            .build(
                genesis.descriptor().nam_context(),
                cec_nam::proof::TransferKind::Payment,
                vec![target_witness],
                &[Opening::new(NATIVE, 14, other).unwrap()],
                1,
            )
            .unwrap(),
    )
    .unwrap();
    let entries = core.certified_entries(Some(&target));
    let mut reader = cec_core::wire::Reader::new(&entries[0], entries[0].len()).unwrap();
    let receipt_raw = reader
        .bytes(genesis.descriptor().limits().max_frame_bytes)
        .unwrap();
    let roster = core.ledger.cec_roster_at(core.ledger.height() + 1).unwrap();
    let receipt = cec_core::certificate::Receipt::decode_selected(
        receipt_raw,
        &core.ledger.context(),
        &roster,
        genesis.descriptor().limits().max_transaction_bytes,
        cec_core::certificate::ReceiptProfile::Nam,
    )
    .unwrap();
    let reserve = receipt.reserve.certificate().encode().unwrap();
    let nf = own_note.nullifier(secret.field()).unwrap().bytes();
    let mut store = fresh(&root.join("wallet"), &genesis, seed);
    let note = NamNoteData {
        origin: split.identity().unwrap(),
        output_index: 0,
        nullifier: nf,
        commitment: own_note.commitment().unwrap().bytes(),
        opening: own_note.encode().unwrap().to_vec(),
        internal: true,
        position: split_position,
    };
    let association = pndr_import::ImportAssociation {
        request: None,
        network: genesis.context().network,
        genesis: genesis.genesis_hash(),
        profile: genesis.context().profile,
        tid: split.identity().unwrap(),
        output_index: 0,
        commitment: note.commitment,
        nullifier: nf,
        position: split_position,
        accepted_height: core.ledger.height(),
        accepted_state: core.ledger.state_hash(),
    };
    let mut batch = store.batch();
    store
        .nam_append_owned_note(&mut batch, &note, &association)
        .unwrap();
    store.commit(batch).unwrap();
    let local = [71; 16];
    let command = [72; 32];
    let context = core.ledger.context();
    let approval = ContributionApproval {
        request: ContributionRequest {
            review: None,
            admission: crate::WalletAdmissionPolicy::NoExpiration,
            target_b64: cec_api::encode(&target.encode().unwrap()),
            reserve_b64: cec_api::encode(&reserve),
            slot: 0,
            certify_only: true,
            funding: vec![hex::encode(nf)],
            fee: 1,
        },
        delivery: Quote {
            admission: None,
            quote_id: "11".repeat(32),
            legs: vec![],
            sender_bundle_id_hex: "22".repeat(32),
            sender_policy_commitment_hex: "33".repeat(32),
            sender_bundle_generation: 1,
            network_hex: hex::encode(context.network),
            config_hex: hex::encode(context.config),
            profile_hex: hex::encode(context.profile),
            genesis_hex: hex::encode(genesis.genesis_hash()),
            fee: 1,
            memo: String::new(),
            request_id: None,
            valid_until: 1000,
            service_allowance: ServiceAllowance::Covered,
        },
    };
    store
        .pndr_workflow_confirm_contribution(local, &approval, command, None)
        .unwrap();
    let request = SendRequestData {
        admission: None,
        swap: None,
        command,
        local_command: local,
        legs: vec![],
        supply: None,
        contribution: Some(approval),
        reserve_only: false,
        sender_policy: vec![0; cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64],
        change_context: vec![0; cec_crypto::pndr_nd1::INFO_LEN],
        sender_key: vec![1; 1216],
        sender_recovery_key: vec![2; 1216],
        changes: vec![(NATIVE, 14)],
        memo: vec![],
        fee: 1,
        checked_at: 100,
        sender_until: 1000,
        sender_directory: [1; 32],
        sender_arrangement: [2; 32],
        sender_receiving_policy: [3; 32],
        sender_recovery_locator: [4; 32],
        completion_reserve: 32768,
    };
    let membership = core.pages.nam_witness(split_position).unwrap();
    let intent = IntentData {
        id: command,
        snapshot: CursorData {
            height: core.ledger.height(),
            state_hash: core.ledger.state_hash(),
        },
        anchor: core.ledger.root(),
        inputs: vec![nf],
        receiver: request.intent_commitment().unwrap().to_vec(),
        sequence: 0,
        witnesses: vec![WitnessData {
            position: membership.position,
            siblings: membership.siblings.iter().map(|s| s.bytes()).collect(),
        }],
        selection_hash: [92; 32],
    };
    store
        .pndr_reserve_send(
            intent,
            &request,
            receipt_parser_max(&roster).unwrap() as u64,
        )
        .unwrap();
    store
        .pndr_workflow_mark_proof_dispatch(local, command)
        .unwrap();
    assert!(store.pndr_outbox(&command).unwrap().is_none());
    let descriptor = genesis.descriptor().clone();
    let pending = cec_ledger::state_view::Evaluator::new(&mut core.pages, &descriptor, context)
        .fee_target_state(&target.encode().unwrap())
        .unwrap();
    assert!(matches!(
        pending,
        cec_ledger::fee_market::TargetState::Pending
    ));
    assert!(store.lock_data(&nf).unwrap().is_some());
    drop(store);
    let mut store = from_engine(
        IndexedStore::component_reopen(&root.join("wallet"), super::context(&genesis), [51; 32])
            .unwrap(),
    );
    assert!(store.pndr_workflow_proof_dispatched(&command).unwrap());
    assert!(store.pndr_outbox(&command).unwrap().is_none());
    core.apply(Some(&target));
    let terminal = cec_ledger::state_view::Evaluator::new(&mut core.pages, &descriptor, context)
        .fee_target_state(&target.encode().unwrap())
        .unwrap();
    let cec_ledger::fee_market::TargetState::Included { height } = terminal else {
        panic!("S10 target terminal required")
    };
    assert!(core.pages.spend(&nf).unwrap().is_none());
    let data = ConditionalRetirementData {
        target: target.identity().unwrap(),
        included_height: Some(height),
        invalidating_winner: None,
        observed_height: core.ledger.height(),
        observed_state: core.ledger.state_hash(),
    };
    let mut wallet = WalletV2::from_store(store);
    let operation = wallet
        .store
        .pndr_workflow_operation(&local)
        .unwrap()
        .unwrap();
    let generation = wallet.store.generation();
    // This fixture exercises the same retained projection as S07 with the
    // quorum/common-ledger cut established above. No contact worker is used.
    let executable = root.join("unused-contact-worker");
    let bytes = b"#!/bin/false\n";
    fs::write(&executable, bytes).unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o500)).unwrap();
    let contact = ContactRuntime {
        own_root: [11; 32],
        change_root: [12; 32],
        context: RequestContext {
            network: context.network,
            config: context.config,
            profile: context.profile,
            genesis: genesis.genesis_hash(),
        },
        worker: PinnedContactWorker::pin(&executable, Sha256::digest(bytes).into()).unwrap(),
    };
    let observation = contact
        .retained_activity_at_cut(
            &mut wallet,
            data.observed_height,
            &operation,
            None,
            false,
            false,
        )
        .unwrap();
    assert!(observation.valid());
    assert!(observation.financial == FinancialState::Preparing);
    assert_eq!(observation.verified_height, data.observed_height);
    assert_eq!(
        observation.original_request_sha256_hex,
        Some(operation.fee_original_hash().unwrap())
    );
    let mut store = wallet.store;
    assert_eq!(store.generation(), generation);
    assert!(store.pndr_workflow_operation(&local).unwrap().as_ref() == Some(&operation));
    assert_eq!(store.lock_data(&nf).unwrap().unwrap().original, command);
    assert!(store.conditional_retirement(command).unwrap().is_none());
    assert!(store.pndr_workflow_proof_dispatched(&command).unwrap());
    assert!(store.pndr_outbox(&command).unwrap().is_none());
    assert!(
        store
            .pndr_submission_acknowledgment(&command, None)
            .unwrap()
            .is_none()
    );
    assert!(store.retire_prepared_conditional(command, &data).unwrap());
    assert!(store.lock_data(&nf).unwrap().is_none());
    assert!(store.pndr_workflow_proof_dispatched(&command).unwrap());
    assert!(matches!(
        store.intent_state(&command).unwrap(),
        Some(IntentState::Prepared)
    ));
    assert!(store.pndr_outbox(&command).unwrap().is_none());
    assert_eq!(store.metadata().unwrap().active_ordinary, 0);
    let before = store.generation();
    assert!(!store.retire_prepared_conditional(command, &data).unwrap());
    assert_eq!(store.generation(), before);
    eprintln!(
        "S07_PASSIVE_RETIREMENT_COMPONENT pass=checked_terminal_target_preserved_original_guard_before_explicit_retirement"
    );
    drop(store);
    let mut reopened = from_engine(
        IndexedStore::component_reopen(&root.join("wallet"), super::context(&genesis), [51; 32])
            .unwrap(),
    );
    assert!(reopened.conditional_retirement(command).unwrap().is_some());
    assert!(reopened.lock_data(&nf).unwrap().is_none());
    assert!(reopened.pndr_workflow_proof_dispatched(&command).unwrap());
    assert!(reopened.pndr_outbox(&command).unwrap().is_none());
    finish_retired_archive(&root, &genesis, reopened, &mut core);
}

fn finish_retired_archive(
    root: &std::path::Path,
    genesis: &cec_ledger::Ledger,
    mut reopened: WalletStore,
    core: &mut Core,
) {
    let command = [72; 32];
    let intent = reopened.intent_data(&command).unwrap();
    let nf = intent.inputs[0];
    assert!(
        reopened
            .prepared_conditional_retired_binding(command)
            .unwrap()
    );
    // A component-created source has no native joint head. The archive import
    // installs its guarded encrypted selection; audit that complete selection
    // and its reopened bytes through the maintained recovery checks below.
    let archive = root.join("retired-prepared.archive");
    let selection = reopened
        .engine
        .component_export(&archive, &core.pages.descriptor())
        .unwrap();
    drop(reopened);
    let mut imported = from_engine(
        IndexedStore::component_import(
            &root.join("retired-import"),
            &archive,
            &selection,
            super::context(&genesis),
        )
        .unwrap(),
    );
    pndr_recovery::audit_conditional_archive_component(&mut imported, core).unwrap();
    let terminal = imported.conditional_retirement(command).unwrap().unwrap();
    let authenticated = core.state_hashes[&terminal.observed_height];
    let original = imported.nam_note(&nf).unwrap().unwrap().opening().unwrap();
    let cut = crate::pndr_api::FeeCut {
        height: terminal.observed_height,
        state_hash_hex: hex::encode(authenticated),
        // This component has authenticated evaluator state and four real
        // writers. It does not provide an independently signed native block.
        block_hash_hex: None,
    };
    let projection = crate::pndr_fee_projection::fee_retirement_projection(
        &terminal,
        cut.clone(),
        vec![crate::pndr_api::FeeFundingInput {
            nullifier_hex: hex::encode(nf),
            asset_hex: hex::encode(original.asset),
            amount: original.amount,
        }],
    )
    .unwrap();
    assert!(projection.checkpoint == cut);
    assert_eq!(projection.target_id_hex, hex::encode(terminal.target));
    assert_eq!(projection.target_included_height, terminal.included_height);
    assert_eq!(projection.released_inputs[0].amount, 15);
    assert_eq!(projection.released_inputs[0].asset_hex, hex::encode(NATIVE));
    assert_eq!(projection.released_inputs[0].nullifier_hex, hex::encode(nf));
    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    {
        use crate::native_network::NativeFeeRelease;
        let visible = NativeFeeRelease::project(projection.clone(), false);
        assert_eq!(visible.released_inputs.exact().unwrap()[0].amount, 15);
        let hidden = NativeFeeRelease::project(projection, true);
        assert!(hidden.released_inputs.exact().is_none());
    }
    let generation = imported.generation();
    core.state_hashes.insert(terminal.observed_height, [0; 32]);
    assert!(matches!(
        pndr_recovery::audit_conditional_archive_component(&mut imported, core),
        Err(WalletError::History)
    ));
    assert_eq!(imported.generation(), generation);
    core.state_hashes
        .insert(terminal.observed_height, authenticated);
    // A later spend cannot authenticate an earlier invalidation marker, even
    // when that marker names a real earlier state hash from this same history.
    let mut premature = terminal.clone();
    premature.included_height = None;
    premature.invalidating_winner = Some(terminal.target);
    premature.observed_height -= 1;
    premature.observed_state = core.state_hashes[&premature.observed_height];
    let altered = [(
        key(b"p/nam-send-retired/", &command),
        encode(&premature).unwrap().to_vec(),
    )];
    let mut damaged = imported
        .engine
        .component_changed_snapshot(
            &root.join("premature-retirement"),
            super::context(genesis),
            &[],
            &altered,
            None,
        )
        .unwrap();
    let damaged_archive = root.join("premature-retirement.archive");
    let damaged_selection = damaged
        .component_export(&damaged_archive, &core.pages.descriptor())
        .unwrap();
    drop(damaged);
    let mut damaged = from_engine(
        IndexedStore::component_import(
            &root.join("premature-import"),
            &damaged_archive,
            &damaged_selection,
            super::context(genesis),
        )
        .unwrap(),
    );
    let before = damaged.generation();
    assert!(matches!(
        pndr_recovery::audit_conditional_archive_component(&mut damaged, core),
        Err(WalletError::History)
    ));
    assert_eq!(damaged.generation(), before);
    assert!(damaged.check_native_writable().is_err());
    assert!(imported.check_native_writable().is_err());
    assert!(imported.pndr_outbox(&command).unwrap().is_none());
    assert!(imported.lock_data(&nf).unwrap().is_none());
    assert!(imported.pndr_workflow_proof_dispatched(&command).unwrap());
    drop(imported);
    let mut imported = from_engine(
        IndexedStore::component_reopen_import(
            &root.join("retired-import"),
            super::context(&genesis),
            selection.wallet,
        )
        .unwrap(),
    );
    pndr_recovery::audit_conditional_archive_component(&mut imported, core).unwrap();
    assert!(imported.check_native_writable().is_err());
    eprintln!(
        "S10 prepared terminal PASS_COMPONENT: encrypted intent+proof-dispatch+reopen; actual target quorum/common writer terminal; original funding unspent; zero contribution proofs/candidates/IDs/fees invented; exact tombstone retry; complete private-domain+native conditional semantic audit of encrypted guarded archive/import/reopen"
    );
}
