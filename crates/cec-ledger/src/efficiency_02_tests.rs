//! Same-proposal checked reuse, compared against strict preparation.
use super::*;

fn empty_ledger(crypto: &NativeCrypto, swaps: bool) -> Ledger {
    let mut descriptor: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../artifacts/ledger-vectors/network-descriptor.json"
    ))
    .unwrap();
    if swaps {
        descriptor["schema_version"] = json!("cec-network-descriptor-v3");
        descriptor["recovery_contract"] = json!(RECOVERY_V2_CONTRACT);
        descriptor["swap_contract"] = json!(descriptor::SWAP_CONTRACT);
        descriptor["swap_fee_policy_id_hex"] = json!(hex::encode([9; 32]));
        descriptor["consensus_limits"]["max_frame_bytes"] = json!(1048576);
    }
    let descriptor = cj::encode(&descriptor).unwrap();
    let parsed = NetworkDescriptor::parse(&descriptor).unwrap();
    let genesis = generate_genesis(crypto, &parsed, &[]).unwrap();
    Ledger::initialize(crypto, &descriptor, &genesis.metadata, &genesis.bundles).unwrap()
}

/// Compare every prepared/delta effect, then independently activated ledgers.
/// Also used by genuine recovery/swap fixture tests at their transition points.
pub(super) fn assert_equivalent(
    ledger: &Ledger,
    strict: &PreparedCheckpoint,
    reused: &PreparedCheckpoint,
) {
    assert_eq!(strict.entries(), reused.entries());
    assert_eq!(strict.block_context(), reused.block_context());
    assert_eq!(strict.context(), reused.context());
    assert_eq!(strict.height(), reused.height());
    assert_eq!(strict.previous_hash(), reused.previous_hash());
    assert_eq!(strict.input_hash(), reused.input_hash());
    assert_eq!(strict.state_hash(), reused.state_hash());
    assert_eq!(strict.history(), reused.history());
    assert_eq!(strict.root(), reused.root());
    assert_eq!(strict.tree_size(), reused.tree_size());
    assert_eq!(strict.burned(), reused.burned());
    assert_eq!(strict.spent_count(), reused.spent_count());
    let payment_bytes = |p: &PreparedCheckpoint| {
        p.payments()
            .iter()
            .map(|p| p.bytes().to_vec())
            .collect::<Vec<_>>()
    };
    assert_eq!(payment_bytes(strict), payment_bytes(reused));
    let (a, b) = (strict.delta(), reused.delta());
    assert_eq!(a.first_commitment_position(), b.first_commitment_position());
    assert_eq!(a.commitments(), b.commitments());
    assert_eq!(a.spends(), b.spends());
    assert_eq!(a.applied(), b.applied());
    assert_eq!(a.root_history_index(), b.root_history_index());
    assert_eq!(a.root(), b.root());
    assert_eq!(a.sealed_nullifiers(), b.sealed_nullifiers());
    assert_eq!(a.recovery_controls(), b.recovery_controls());
    assert_eq!(a.ordinary_outcome_count(), b.ordinary_outcome_count());
    assert_eq!(a.reserved_swap_leaves(), b.reserved_swap_leaves());
    let swap_bytes = |d: &CheckpointDelta| {
        d.swap_records()
            .iter()
            .map(|s| s.encode().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(swap_bytes(a), swap_bytes(b));
    assert_eq!(a.recovery_seals().len(), b.recovery_seals().len());
    for (a, b) in a.recovery_seals().iter().zip(b.recovery_seals()) {
        assert_eq!(a.seal_id, b.seal_id);
        assert_eq!(a.payment, b.payment);
        assert_eq!(a.recovery_id, b.recovery_id);
        assert_eq!(a.scope, b.scope);
        assert_eq!(a.first_height, b.first_height);
        assert_eq!(a.resolve_applied, b.resolve_applied);
        assert_eq!(a.disposition, b.disposition);
        assert_eq!(a.selected, b.selected);
        assert_eq!(a.verified.bytes(), b.verified.bytes());
    }
    let mut a = ledger.clone();
    let mut b = ledger.clone();
    a.activate(strict).unwrap();
    b.activate(reused).unwrap();
    assert_eq!(a.context(), b.context());
    assert_eq!(a.height(), b.height());
    assert_eq!(a.block_context(), b.block_context());
    assert_eq!(a.state_hash(), b.state_hash());
    assert_eq!(a.history(), b.history());
    assert_eq!(a.root(), b.root());
    assert_eq!(a.commitments(), b.commitments());
    assert_eq!(a.spends(), b.spends());
    assert_eq!(a.applied(), b.applied());
    assert_eq!(a.accepted_roots(), b.accepted_roots());
    assert_eq!(a.issued(), b.issued());
    assert_eq!(a.burned(), b.burned());
    assert_eq!(
        recovery_v2::state_digest(&a.state.recovery),
        recovery_v2::state_digest(&b.state.recovery)
    );
    assert_eq!(a.state.swaps.len(), b.state.swaps.len());
    for (id, record) in &a.state.swaps {
        assert_eq!(
            record.encode().unwrap(),
            b.state.swaps[id].encode().unwrap()
        );
    }
    assert_eq!(a.committed_payments().len(), b.committed_payments().len());
    for (a, b) in a.committed_payments().iter().zip(b.committed_payments()) {
        assert_eq!(a.height(), b.height());
        assert_eq!(a.index(), b.index());
        assert_eq!(a.first_position(), b.first_position());
        assert_eq!(a.payment().bytes(), b.payment().bytes());
    }
}

fn compare(
    ledger: &Ledger,
    crypto: &NativeCrypto,
    block: BlockContext,
    offered: Vec<Vec<u8>>,
    selected: &[usize],
) {
    let raw = selected
        .iter()
        .map(|&i| offered[i].clone())
        .collect::<Vec<_>>();
    let strict = ledger.prepare_with_context(crypto, block, &raw);
    let reused = ledger
        .proposal_candidates_with_context(crypto, block, offered)
        .prepare_selected(selected);
    match (strict, reused) {
        (Ok(a), Ok(b)) => assert_equivalent(ledger, &a, &b),
        (Err(a), Err(b)) => assert_eq!(a.to_string(), b.to_string()),
        _ => panic!("strict and checked-selection validity diverged"),
    }
}

#[test]
fn efficiency_02_empty_and_invalid_selection_fail_closed() {
    let crypto = NativeCrypto::new();
    let ledger = empty_ledger(&crypto, false);
    let block = BlockContext::legacy(1);
    compare(&ledger, &crypto, block, vec![], &[]);
    for selected in [&[0][..], &[usize::MAX][..]] {
        assert!(matches!(
            ledger
                .proposal_candidates_with_context(&crypto, block, vec![])
                .prepare_selected(selected),
            Err(LedgerError::Selection)
        ));
    }
    for selected in [&[1][..], &[0, 0][..], &[0, usize::MAX][..]] {
        assert!(matches!(
            ledger
                .proposal_candidates_with_context(&crypto, block, vec![vec![0]])
                .prepare_selected(selected),
            Err(LedgerError::Selection)
        ));
    }
    let source_hash = ledger.state_hash();
    let source_roots = ledger.accepted_roots().clone();
    for _ in 0..3 {
        compare(&ledger, &crypto, block, vec![vec![0]], &[]);
        compare(&ledger, &crypto, block, vec![vec![0]], &[0]);
    }
    assert_eq!(ledger.state_hash(), source_hash);
    assert_eq!(ledger.accepted_roots(), &source_roots);
}

#[test]
fn efficiency_02_selected_preflight_precedes_invalid_entries() {
    let mut crypto = NativeCrypto::new();
    let ledger = empty_ledger(&crypto, false);
    for workers in [1, 4] {
        crypto.configure_verification(workers, 64).unwrap();
        let cap = ledger.descriptor().limits().max_checkpoint_transactions;
        // The offer budget and selected-block budget stay distinct.
        let offered = vec![vec![0]; cap + 1];
        let batch = ledger.proposal_candidates_with_context(
            &crypto,
            BlockContext::legacy(1),
            offered.clone(),
        );
        assert_eq!(batch.iter().len(), cap + 1);
        assert!(batch.iter().all(|(_, _, checked)| checked.is_err()));
        assert!(matches!(
            batch.prepare_selected(&(0..=cap).collect::<Vec<_>>()),
            Err(LedgerError::Core(cec_core::Error::LimitExceeded))
        ));
        compare(&ledger, &crypto, BlockContext::legacy(1), offered, &[cap]);
        compare(
            &ledger,
            &crypto,
            BlockContext::legacy(2),
            vec![vec![0]],
            &[0],
        );
        compare(
            &ledger,
            &crypto,
            BlockContext::legacy(1),
            vec![vec![
                0;
                ledger.descriptor().limits().max_checkpoint_bytes + 1
            ]],
            &[0],
        );
        let before = crypto.verification_stats().requests;
        let too_many = ledger.proposal_candidates_with_context(
            &crypto,
            BlockContext::legacy(1),
            vec![vec![]; cap * 4 + 1],
        );
        assert!(too_many.iter().all(|(_, _, checked)| matches!(
            checked,
            Err(LedgerError::Core(cec_core::Error::LimitExceeded))
        )));
        assert_eq!(before, crypto.verification_stats().requests);
    }
}

#[test]
fn efficiency_02_snapshot_and_context_are_captured_not_rebound() {
    let crypto = NativeCrypto::new();
    let ledger = empty_ledger(&crypto, false);
    let original_context = ledger.context();
    let batch = ledger.proposal_candidates_with_context(&crypto, BlockContext::legacy(1), vec![]);
    let mut changed = ledger.clone();
    changed.context.network[0] ^= 1;
    changed.context.config[0] ^= 1;
    changed.context.profile[0] ^= 1;
    changed.genesis_hash[0] ^= 1;
    changed
        .activate(&changed.prepare(&crypto, 1, &[]).unwrap())
        .unwrap();
    let prepared = batch.prepare_selected(&[]).unwrap();
    assert_eq!(prepared.context(), original_context);
    assert_eq!(prepared.previous_hash(), ledger.state_hash());
    assert!(matches!(
        changed.activate(&prepared),
        Err(LedgerError::Height)
    ));
    assert_equivalent(
        &ledger,
        &ledger.prepare(&crypto, 1, &[]).unwrap(),
        &prepared,
    );
}

#[test]
fn efficiency_02_exact_consensus_time_and_height_preflight_are_preserved() {
    let crypto = NativeCrypto::new();
    let mut ledger = empty_ledger(&crypto, true);
    let timed = |height, seconds, nanos| BlockContext {
        height,
        time: Some(ConsensusTime { seconds, nanos }),
    };
    for block in [
        BlockContext::legacy(1),
        timed(2, 100, 0),
        timed(1, 100, 1_000_000_000),
    ] {
        compare(&ledger, &crypto, block, vec![], &[]);
    }
    let at = timed(1, 100, 17);
    let strict = ledger.prepare_with_context(&crypto, at, &[]).unwrap();
    let reused = ledger
        .proposal_candidates_with_context(&crypto, at, vec![])
        .prepare_selected(&[])
        .unwrap();
    assert_eq!(reused.block_context(), at);
    assert_equivalent(&ledger, &strict, &reused);
    let other = ledger
        .proposal_candidates_with_context(&crypto, timed(1, 100, 18), vec![])
        .prepare_selected(&[])
        .unwrap();
    assert_ne!(reused.input_hash(), other.input_hash());
    assert_ne!(reused.state_hash(), other.state_hash());
    ledger.activate(&reused).unwrap();
    for at in [timed(2, 100, 16), timed(2, 100, 17), timed(2, 100, 18)] {
        compare(&ledger, &crypto, at, vec![], &[]);
    }
}

#[test]
#[ignore = "genuine public native fixture; run optimized component slot"]
fn efficiency_02_genuine_legacy_differential_order_effects_and_no_second_pass() {
    let mut crypto = NativeCrypto::new();
    let ledger = Ledger::initialize(
        &crypto,
        include_bytes!("../../../artifacts/ledger-vectors/network-descriptor.json"),
        include_bytes!("../../../artifacts/ledger-vectors/genesis-metadata.json"),
        include_bytes!("../../../artifacts/ledger-vectors/genesis-bundles.bin"),
    )
    .unwrap();
    let entry = include_bytes!("../../../artifacts/ledger-vectors/checkpoint-entry.bin").to_vec();
    let mut altered = entry.clone();
    *altered.last_mut().unwrap() ^= 1;
    let block = BlockContext::legacy(1);
    for workers in [1, 4] {
        crypto.configure_verification(workers, 64).unwrap();
        for offered in [
            vec![],
            vec![entry.clone()],
            vec![vec![0], entry.clone()],
            vec![entry.clone(), altered.clone()],
            vec![entry.clone(), entry.clone(), vec![0]],
        ] {
            let selected = (0..offered.len()).collect::<Vec<_>>();
            compare(&ledger, &crypto, block, offered, &selected);
        }
        // Duplicate valid entries must still fail ordered evaluation before a
        // later malformed entry. Invalid selections cannot bypass the fold.
        let batch = ledger.proposal_candidates_with_context(
            &crypto,
            block,
            vec![entry.clone(), entry.clone(), vec![0]],
        );
        let after_first = crypto.verification_stats().requests;
        let folds_before = state_view::evaluation_invocations();
        assert!(matches!(
            batch.prepare_selected(&[0, 1, 2]),
            Err(LedgerError::Order)
        ));
        let folds_after = state_view::evaluation_invocations();
        let after_selected = crypto.verification_stats().requests;
        assert_eq!(after_first, after_selected);
        assert_eq!(folds_after - folds_before, 1);
        eprintln!(
            "CEC_EFFICIENCY_02_LEDGER {}",
            json!({
                "case": "duplicate_order_failure", "workers": workers,
                "offered": 3, "selected": 3,
                "crypto_requests_before_selected": after_first,
                "crypto_requests_after_selected": after_selected,
                "ordered_evaluator_invocations_before": folds_before,
                "ordered_evaluator_invocations_after": folds_after,
                "ordered_evaluator_invocation_delta": folds_after - folds_before,
            })
        );
        let batch = ledger.proposal_candidates_with_context(
            &crypto,
            block,
            vec![vec![0], entry.clone(), altered.clone()],
        );
        let after_first = crypto.verification_stats().requests;
        let folds_before = state_view::evaluation_invocations();
        let prepared = batch.prepare_selected(&[1]).unwrap();
        let folds_after = state_view::evaluation_invocations();
        let after_selected = crypto.verification_stats().requests;
        assert_eq!(after_first, after_selected);
        assert_eq!(folds_after - folds_before, 1);
        eprintln!(
            "CEC_EFFICIENCY_02_LEDGER {}",
            json!({
                "case": "valid_selected_subset", "workers": workers,
                "offered": 3, "selected": 1,
                "crypto_requests_before_selected": after_first,
                "crypto_requests_after_selected": after_selected,
                "ordered_evaluator_invocations_before": folds_before,
                "ordered_evaluator_invocations_after": folds_after,
                "ordered_evaluator_invocation_delta": folds_after - folds_before,
            })
        );
        assert_equivalent(
            &ledger,
            &ledger
                .prepare_with_context(&crypto, block, std::slice::from_ref(&entry))
                .unwrap(),
            &prepared,
        );
        let mut impossible = ledger.clone();
        impossible.state.issued = 0;
        compare(&impossible, &crypto, block, vec![entry.clone()], &[0]);
        assert!(matches!(
            impossible
                .proposal_candidates_with_context(&crypto, block, vec![entry.clone()])
                .prepare_selected(&[0]),
            Err(LedgerError::Arithmetic)
        ));
        let mut activated = ledger.clone();
        activated.activate(&prepared).unwrap();
        compare(
            &activated,
            &crypto,
            BlockContext::legacy(2),
            vec![entry.clone()],
            &[0],
        );
    }
}
