//! Focused joined core test. Reuses S03's registration-free fixture helpers.
//! Genuine monetary proofs, certificates and durable checkpoints; engine block
//! inputs are synthetic component inputs, and transport framing is a codec fixture.
use super::*;
use cec_crypto::NativeCrypto;
use cec_ledger::{
    BlockContext, ConsensusTime, Ledger, NativeBlockInput, NativePower, paged_state::PagedLedger,
};
use cec_nam::{
    proof::{Artifacts, SpendWitness, TransferKind},
    swap,
};
use cec_store::{DurableWriter, ProvisionedIdentity, WriterConfig};
use std::sync::Arc;

#[allow(dead_code, unused_imports)]
#[path = "../../cec-store/tests/nam/fixture.rs"]
mod native_fixture;
#[allow(dead_code)]
mod financial_handover {
    use super::native_fixture::*;
    use cec_core::{certificate::Roster, handover::Capacity};
    use cec_store::VoteOutcome;
    include!("../../cec-store/tests/nam/financial_fixture.rs");
}
#[allow(dead_code)]
mod swaps {
    use super::native_fixture::*;
    use cec_ledger::native_context::{EngineAppState, NativeGenesisBinding};
    use cec_nam::swap::{self, Branch, EscrowOpening, NativeIntent};
    use sha2::{Digest, Sha256};
    include!("../../cec-store/tests/nam/swaps_fixture.rs");
    pub(super) fn initial(f: &Fixture) -> Ledger {
        bind(f, &synthetic_genesis(f))
    }
}
fn config(root: &std::path::Path, i: usize) -> WriterConfig {
    WriterConfig {
        database: root.join(format!("db-{i}")),
        identity: root.join(format!("identity-{i}")),
    }
}
fn advance(writers: &[DurableWriter], pages: &mut PagedLedger, entry: Vec<u8>) -> Ledger {
    let before = writers[0].snapshot().unwrap();
    let height = before.height() + 1;
    let context = BlockContext {
        height,
        time: Some(ConsensusTime {
            seconds: height as i64,
            nanos: 29,
        }),
        engine_hash: Some({
            let mut hash = [91; 32];
            hash[..8].copy_from_slice(&height.to_le_bytes());
            hash
        }),
    };
    let powers = |h| {
        let mut powers = before
            .staking()
            .unwrap()
            .authority_at(h)
            .unwrap()
            .into_iter()
            .map(|p| NativePower {
                consensus: p.consensus,
                power: p.power,
            })
            .collect::<Vec<_>>();
        powers.sort_by_key(|p| p.consensus);
        powers
    };
    let native = NativeBlockInput {
        current: powers(height),
        next: powers(height + 1),
        evidence_hash: [184; 32],
        evidence: vec![],
    };
    let entries = [entry];
    let crypto = NativeCrypto::new();
    let memory = before
        .prepare_with_native_context(&crypto, context, &entries, &native)
        .unwrap();
    let prepared = pages
        .prepare_with_native_context(&crypto, context, &entries, &native)
        .unwrap();
    assert_eq!(memory.state_hash(), prepared.state_hash());
    for writer in writers {
        let staged = writer
            .prepare_checkpoint_with_native_context(
                context,
                &entries,
                context.engine_hash.unwrap(),
                &native,
            )
            .unwrap();
        writer.commit_checkpoint(height, staged.input_hash).unwrap();
        assert_eq!(writer.snapshot().unwrap().state_hash(), memory.state_hash());
    }
    pages.activate(&prepared).unwrap();
    writers[0].snapshot().unwrap()
}
#[test]
#[ignore = "genuine original funding + zero-fee Swap resolution proof and durable four-writer settlement"]
fn genuine_zero_fee_resolution_has_only_typed_n() {
    let directory = native_fixture::Directory::new();
    let identities = (0..4)
        .map(|i| ProvisionedIdentity::provision(&config(&directory.0, i).identity).unwrap())
        .collect::<Vec<_>>();
    let public = identities
        .iter()
        .map(ProvisionedIdentity::public_key)
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let f = swaps::select(financial_handover::fixture_with_shared(
        &public,
        artifacts.clone(),
    ));
    let initial = swaps::initial(&f);
    // Existing S03 core selection admits zero without modifying the S04 live
    // positive-fee policy or broadening any runtime/native permit.
    assert!(!initial.descriptor().nam_fee_local());
    assert!(!initial.descriptor().network_admission_allowed());
    let limits = cec_store::WriterResourceLimits {
        max_journal_bytes: 64 * 1024 * 1024 * 1024,
        ..Default::default()
    };
    let writers = identities
        .into_iter()
        .enumerate()
        .map(|(i, id)| {
            DurableWriter::create_nam_with_limits(
                config(&directory.0, i),
                id,
                initial.clone(),
                limits,
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let mut pages = PagedLedger::import_genesis(&directory.0.join("pages"), &initial).unwrap();
    // Genuine ordinary setup splits independently authorized principal and CEC
    // fee inputs, with its own fee2 and exact conserved native change.
    let principal = native_fixture::output(NATIVE, 100, 11);
    let funding_fee = native_fixture::output(NATIVE, 17, 11);
    let setup_change = native_fixture::output(NATIVE, 881, 11);
    let setup = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Payment,
            native_fixture::installed_spends(&initial, &f.genesis, &[0]),
            &[principal.clone(), funding_fee.clone(), setup_change],
            2,
        )
        .unwrap();
    let start = initial.tree_size();
    let boot = advance(
        &writers,
        &mut pages,
        financial_handover::certified_entry(&writers, &setup),
    );
    assert_eq!(
        boot.staking().unwrap().funding_record(1).unwrap().fee_atoms,
        2
    );
    let actual = crate::swap_owner::native_context_for_descriptor(boot.descriptor()).unwrap();
    let native = SigningKey::from_bytes(&[31; 32]);
    let external = SigningKey::from_bytes(&[32; 32]);
    let mut terms = super::terms(&native, &external);
    terms.context = actual.clone();
    terms.native_atoms = 100;
    let ne = ExpectedTerms::new(
        &terms,
        Role::NativeContributor,
        native.verifying_key().to_bytes(),
    )
    .unwrap();
    let ee = ExpectedTerms::new(
        &terms,
        Role::ExternalContributor,
        external.verifying_key().to_bytes(),
    )
    .unwrap();
    let signed = SignedOffer::create(terms, &native, &ne, NOW)
        .unwrap()
        .countersign(&external, &ee, NOW)
        .unwrap();
    let approval = ApprovalData::approved(
        &signed,
        &ee,
        &actual,
        crate::nam_owner_from_seed(&[7; 32]).unwrap(),
        NOW,
    )
    .unwrap();
    let escrow = EscrowOpening::new(
        approval
            .restore(&actual, approval.owner)
            .unwrap()
            .intent()
            .clone(),
    )
    .unwrap();
    let swap_artifacts = swap::Artifacts::shared(artifacts.clone()).unwrap();
    let prover = swap::Prover::new(swap_artifacts.clone()).unwrap();
    let funding = prover
        .fund(
            cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            &escrow,
            swaps::spend(&boot, &principal, 11, start),
            vec![swaps::spend(&boot, &funding_fee, 11, start + 1)],
            None,
            &[native_fixture::output(NATIVE, 12, 11)],
            5,
        )
        .unwrap();
    crate::wallet_v2::native_verifier(boot.descriptor())
        .unwrap()
        .verify(&funding.encode().unwrap())
        .unwrap();
    let cpos = boot.tree_size();
    let funded = advance(
        &writers,
        &mut pages,
        financial_handover::certified_entry(&writers, &funding.encode().unwrap()),
    );
    assert_eq!(
        funded
            .staking()
            .unwrap()
            .funding_record(2)
            .unwrap()
            .fee_atoms,
        5
    );
    assert!(
        !funded
            .spends()
            .contains_key(&escrow.consumption().unwrap().bytes())
    );
    assert_eq!(
        funded.commitments()[cpos as usize],
        escrow.commitment().unwrap().bytes()
    );
    let funding_row = pages.payment(1).unwrap();
    assert_eq!(funding_row.tx, funding.identity().unwrap());
    assert_eq!(funding_row.first_position, cpos);
    let trade = TradeData::from_approval(&approval, &escrow, &actual, approval.owner).unwrap();
    let (wallet_path, mut store) = fresh(&trade);
    store.retain_swap_approval(&approval).unwrap();
    let (package, signature, root) = handoff_auth(&mut store, &trade, funding_row.tx);
    // funding_row is the actual second committed native payment: setup was 0.
    super::retain_funding_position(&mut store, &funding_row, 1);

    let (frame, _) = handoff_fixture(&trade); // Typed transport frame only, never funding evidence.
    store
        .retain_swap_handoff(&trade, &frame, &funding_row, &package, &signature, root)
        .unwrap();
    let (mut intent, mut plan) = zero_claim(&trade, [81; 32]);
    let membership = funded.tree().nam_witness(cpos).unwrap();
    intent.anchor = funded.root();
    plan.swap_profile = swap_artifacts.identity();
    plan.escrow_membership = Some(PathData {
        position: membership.position,
        siblings: membership.siblings.iter().map(|s| s.bytes()).collect(),
    });
    plan.statement = cec_api::encode(
        &plan
            .build_statement(&trade, &intent)
            .unwrap()
            .encode()
            .unwrap(),
    );
    let payout = plan.payout_opening().unwrap().unwrap();
    let request = super::request(&mut store, &mut intent, plan.clone());
    super::confirm_request(&mut store, &request);
    intent = store.pndr_reserve_send(intent, &request, 32768).unwrap();
    assert!(intent.inputs.is_empty());
    store.check_swap_reservation(&intent, &plan).unwrap();
    store.mark_swap_exposed(intent.id).unwrap();
    store
        .pndr_workflow_mark_proof_dispatch(request.local_command, intent.id)
        .unwrap();
    let claim = prover
        .resolve(
            cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            &escrow,
            Branch::Claim,
            membership,
            Vec::<SpendWitness>::new(),
            &payout,
            &[],
            0,
            Some([42; 32]),
        )
        .unwrap();
    crate::wallet_v2::native_verifier(funded.descriptor())
        .unwrap()
        .verify(&claim.encode().unwrap())
        .unwrap();
    plan.check_candidate(&trade, &intent, &claim).unwrap();
    assert_eq!(claim.body.fee, 0);
    assert!(claim.body.nullifiers == vec![escrow.consumption().unwrap()]);
    let payload = cec_nam::private::Payload {
        request: None,
        context: claim.body.context.identity(),
        transaction: claim.identity().unwrap(),
        output_index: 0,
        opening: payout.clone(),
        association: package.association().clone(),
    }
    .encode()
    .unwrap();
    let row = pndr_send_store::SignedOutboxData {
        command: intent.id,
        tx: claim.identity().unwrap(),
        bytes: claim.encode().unwrap(),
        outputs: vec![pndr_send_store::RetainedOutput {
            payload: payload.to_vec(),
            role: 1,
            leg: Some(0),
        }],
        exposure: pndr_send_store::ExposurePresumption::PotentialExternalExposure,
    };
    store
        .pndr_finish_send(&row, vec![trade.consumption])
        .unwrap();
    store.audit_swap_owner().unwrap();
    let settled = advance(
        &writers,
        &mut pages,
        financial_handover::certified_entry(&writers, &row.bytes),
    );
    assert_eq!(
        settled
            .staking()
            .unwrap()
            .funding_record(3)
            .unwrap()
            .fee_atoms,
        0
    );
    assert_eq!(settled.spends().get(&trade.consumption), Some(&row.tx));
    let resolved = pages.payment(2).unwrap();
    assert_eq!(resolved.nullifiers, vec![trade.consumption]);
    assert_eq!(resolved.payment, row.bytes);
    assert_eq!(resolved.output_positions, vec![funded.tree_size()]);
    assert_eq!(
        settled.commitments()[resolved.first_position as usize],
        payout.commitment().unwrap().bytes()
    );
    assert_eq!(payout.amount, 100);
    assert_eq!(payout.asset, NATIVE);
    assert_eq!(settled.tree_size(), funded.tree_size() + 1);
    assert_eq!(settled.spends().len(), funded.spends().len() + 1);
    assert_eq!(settled.applied().len(), funded.applied().len() + 1);
    assert!(matches!(
        writers[0].reserve(&row.bytes),
        Ok(cec_store::VoteOutcome::AlreadyCheckpointed)
    )); // Exact retry creates no second effect.
    assert_eq!(
        writers[0].snapshot().unwrap().tree_size(),
        settled.tree_size()
    );
    drop(store);
    let mut store = from_engine(
        IndexedStore::component_reopen(&wallet_path, context(&trade), [51; 32]).unwrap(),
    );
    store.audit_swap_owner().unwrap();
    store.audit_swap_native_context(&actual).unwrap();
    store.check_swap_reservation(&intent, &plan).unwrap();
    assert_eq!(
        store.pndr_outbox(&intent.id).unwrap().unwrap().bytes,
        row.bytes
    );
    let operation = store.operation(&row.tx).unwrap().unwrap();
    assert!(operation.owned_real_inputs.is_empty());
    assert_eq!(operation.candidate_scope, vec![trade.consumption]);
    let mut competing = intent.clone();
    competing.id = [82; 32];
    let mut batch = store.batch();
    assert!(
        store
            .reserve_swap_plan(&mut batch, &competing, &plan)
            .is_err()
    );
    drop(store);
    std::fs::remove_dir_all(wallet_path).unwrap();
    drop(writers);
    let reopened =
        DurableWriter::open_nam_with_limits(config(&directory.0, 0), initial, limits).unwrap();
    assert_eq!(
        reopened.snapshot().unwrap().state_hash(),
        settled.state_hash()
    );
    assert_eq!(
        reopened
            .snapshot()
            .unwrap()
            .spends()
            .get(&trade.consumption),
        Some(&row.tx)
    );
    drop(reopened);
    drop(pages);
}
