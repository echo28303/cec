//! One fresh H01 terminal native fixture. Reuses the existing P3 genesis,
//! pinned verification and guarded writer; no financial actor is started.
use crate::{
    application::CecApplication,
    observer::VerifiedReplay,
    s07_native_tests::{config, id, initialize, limits, load, read, save},
};
use cec_ledger::{
    BlockContext,
    staking::{EvidenceCategory, EvidenceDisposition},
};
use cec_store::{DurableWriter, ProvisionedIdentity};
use serde_json::json;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

fn initialize_terminal(root: &Path) {
    let (plan, context) = initialize(root);
    // The existing canonical genesis already owns these registrations and
    // signatures. Export the exact public requests for fresh guard provisioning.
    let network = read(root.join("network.json"));
    for (index, node) in network["nodes"].as_array().unwrap().iter().enumerate() {
        let signed = plan
            .registrations
            .iter()
            .find(|p| {
                hex::encode(p.registration.consensus) == node["public_key_hex"].as_str().unwrap()
            })
            .unwrap();
        let r = &signed.registration;
        save(
            root.join(format!("genesis-pop-request-{index}.json")),
            &json!({
                "schema":"cec-s07-h01-genesis-pop-v1", "context_hex":hex::encode(context),
                "registration":{"pool_hex":hex::encode(r.pool),"operator_hex":hex::encode(r.operator),"consensus_hex":hex::encode(r.consensus),"financial_owner_hex":hex::encode(r.financial_owner.bytes()),"initial_commission":r.initial_commission,"commission":r.commission,"maximum_commission":r.maximum_commission,"self_bond_minimum":r.self_bond_minimum,"metadata":r.metadata,"sequence":r.sequence,"paused":r.paused,"retired":r.retired}
            }),
        );
        save(
            root.join(format!("genesis-pop-expected-{index}.json")),
            &json!({"public_key_hex":hex::encode(r.consensus),"signature_hex":hex::encode(signed.consensus_pop)}),
        );
    }
}

fn serve(root: &Path, helper: &Path) {
    let index: usize = std::env::var("CEC_S07_NODE").unwrap().parse().unwrap();
    assert!(index < 4);
    let network = read(root.join("network.json"));
    let node = &network["nodes"][index];
    let rpc = node["rpc"].as_str().unwrap();
    let genesis = Arc::new(load(root, helper, Some(rpc), root));
    let identity = ProvisionedIdentity::open_unbound(&config(root, index).identity).unwrap();
    let writer = Arc::new(
        DurableWriter::create_nam_with_limits(
            config(root, index),
            identity,
            genesis.ledger().clone(),
            limits(),
        )
        .unwrap(),
    );
    let maximum = genesis.transport_frame_bytes();
    let app = CecApplication::s07_evidence_only_for_test(
        writer,
        genesis,
        &root.join("engine-genesis.json"),
        rpc,
    )
    .unwrap();
    crate::transport::serve_loopback_with_limits(
        node["abci"].as_str().unwrap().parse().unwrap(),
        app,
        crate::transport::TransportLimits {
            max_frame_bytes: maximum,
            ..Default::default()
        },
    )
    .unwrap();
}

/// Audit the consumed H01 attempt while stopped. Its evidence submission did
/// not reach a terminal block; this path cannot launch or sign anything.
fn audit_untriggered(root: &Path, helper: &Path) {
    let mut common = None;
    for index in 0..4 {
        let started = Instant::now();
        let history = root.join(format!("history/v{index}"));
        assert!(!history.join("block-3.json").exists());
        let genesis = load(root, helper, None, &history);
        let replay = VerifiedReplay::replay_until(
            &genesis,
            helper,
            &root.join("engine-genesis.json"),
            &history,
            2,
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
        assert!(replay.terminal_history().is_err());
        let ledger = replay.ledger();
        let s = ledger.staking().unwrap();
        assert!(s.terminal_halt().is_none());
        assert!(s.serious_events().is_empty() && s.evidence_verdicts().is_empty());
        assert_eq!(s.locked_treasury().get(), 0);
        assert_eq!(s.funded_subsidy_atoms(), 8_000_000);
        assert_eq!(ledger.issued(), genesis.ledger().issued() + 8_000_000);
        assert_eq!(ledger.collected_fees(), 0);
        assert_eq!(ledger.spends(), genesis.ledger().spends());
        let writer = DurableWriter::open_nam_with_limits(
            config(root, index),
            genesis.ledger().clone(),
            limits(),
        )
        .unwrap();
        assert_eq!(writer.snapshot().unwrap().state_hash(), ledger.state_hash());
        assert_eq!(writer.snapshot().unwrap().height(), 2);
        assert!(writer.checkpoint_record(2).unwrap().unwrap().committed);
        assert!(writer.checkpoint_record(3).unwrap().is_none());
        if let Some(hash) = common {
            assert_eq!(ledger.state_hash(), hash);
        } else {
            common = Some(ledger.state_hash());
        }
        save(
            root.join(format!("untriggered-replay-v{index}.json")),
            &json!({
                "status":"PASS_STOPPED_AUDIT_ONLY", "native_terminal_acceptance":"BLOCKED",
                "terminal_height":null, "last_ordinary_authenticated_height":1,
                "last_ordinary_state_hash_hex":hex::encode(replay.blocks()[0].state_hash),
                "signed_tip":2, "signed_tip_block_hash_hex":hex::encode(replay.blocks()[1].block_hash),
                "derived_tip_state_hash_hex":hex::encode(ledger.state_hash()),
                "original_writer_height":2, "terminal_halt":false,
                "assessments":0, "treasury_quanta":"0", "subsidy_atoms":"8000000", "fees_atoms":"0",
                "new_spends":0, "elapsed_seconds":started.elapsed().as_secs_f64()
            }),
        );
    }
}

fn replay(root: &Path, helper: &Path) {
    let public = read(root.join("public.json"));
    let selection = read(root.join("cut.json"));
    let submission = read(root.join("evidence-submission.json"));
    let submitted_identity = read(root.join("stopped-submission-identity.json"));
    let h = selection["H"].as_u64().unwrap();
    assert!(h >= 3 && h < 64);
    assert_eq!(submission["status"], "SUBMITTED_NOT_FINALIZED");
    assert_eq!(submission["offenders"].as_array().unwrap().len(), 4);
    assert_eq!(submitted_identity["status"], "PASS");
    assert_eq!(submitted_identity["H"], selection["H"]);
    assert_eq!(
        submitted_identity["terminal_block_hash_hex"],
        selection["block_hash"]
    );
    assert_eq!(
        submitted_identity["comet_lookup_hash_hex"],
        submission["evidence_hash_hex"]
    );
    assert_eq!(submitted_identity["exact_original_request_included"], true);
    let mut common = None;
    for index in 0..4 {
        let started = Instant::now();
        let history = root.join(format!("history/v{index}"));
        assert!(!history.join(format!("block-{}.json", h + 1)).exists());
        let genesis = load(root, helper, None, &history);
        let deadline = Instant::now() + Duration::from_secs(600);
        let replay = VerifiedReplay::replay_until(
            &genesis,
            helper,
            &root.join("engine-genesis.json"),
            &history,
            h,
            deadline,
        )
        .unwrap();
        let terminal = replay.terminal_history().unwrap();
        let halt = terminal.halt();
        assert_eq!(halt.height, h);
        assert_eq!(halt.reason.as_str(), "HALTED_NO_ELIGIBLE_VALIDATORS");
        let signed = terminal.signed_terminal_block();
        assert_eq!(signed.height, h);
        assert_eq!(signed.block_hash, halt.block);
        assert_eq!(terminal.last_ordinary_state().0, h - 1);
        let ledger = terminal.derived_ledger();
        let s = ledger.staking().unwrap();
        let initial = genesis.ledger().staking().unwrap();
        assert_eq!(ledger.height(), h);
        assert_eq!(s.serious_events().len(), 4);
        assert_eq!(s.evidence_verdicts().len(), 1);
        let verdict = &s.evidence_verdicts()[0].verdict;
        assert_eq!(
            verdict.identity,
            id(&submitted_identity["canonical_evidence_sha256"])
        );
        assert_eq!(
            verdict.category,
            Some(EvidenceCategory::AttributableLightClientAttack)
        );
        assert_eq!(verdict.disposition, EvidenceDisposition::VerifiedTimely);
        assert_eq!(verdict.offenders.len(), 4);
        let native = s.finalized_native_input(h).unwrap();
        assert_eq!(native.evidence.len(), 1);
        assert_eq!(native.current.len(), 4);
        assert_eq!(native.next.len(), 4); // Frozen metadata, not post-H authority.
        let mut nominal = 0u128;
        let mut collected = 0u128;
        let mut debt = 0u128;
        let mut assessments = Vec::new();
        for pool in public["powers"].as_array().unwrap() {
            let pool_id = id(&pool["pool_hex"]);
            let consensus = id(&pool["consensus_hex"]);
            let event = s.serious_event(pool_id).unwrap();
            assert_eq!(event.finalized_height, h);
            assert_eq!(event.historical_consensus, consensus);
            assert_eq!(event.evidence, verdict.identity);
            assert!(s.is_tombstoned(pool_id) && s.consensus_key_tombstoned(consensus));
            let a = s.monetary_assessment(pool_id).unwrap();
            nominal += a.nominal.get() as u128;
            collected += a.collected.get() as u128;
            debt += a.debt.get() as u128;
            assessments.push(json!({"pool_hex":hex::encode(pool_id),"nominal_quanta":a.nominal.get().to_string(),"collected_quanta":a.collected.get().to_string(),"debt_quanta":a.debt.get().to_string()}));
        }
        assert!(collected > 0);
        assert_eq!(collected, s.locked_treasury().get() as u128);
        assert_eq!(
            s.penalty_outflows()
                .values()
                .map(|v| v.get() as u128)
                .sum::<u128>(),
            collected
        );
        assert_eq!(
            ledger.issued(),
            genesis.ledger().issued() + s.funded_subsidy_atoms()
        );
        assert_eq!(ledger.collected_fees(), 0);
        assert_eq!(ledger.tree_size(), genesis.ledger().tree_size());
        assert_eq!(ledger.spends(), genesis.ledger().spends());
        let base = initial.diagnostics();
        let now = s.diagnostics();
        assert_eq!(base.held_reserve, now.held_reserve);
        assert_eq!(base.paid_native, now.paid_native);
        assert_eq!(
            base.backing.get() as u128
                + base.commission_reserve.get() as u128
                + base.held_reserve.get() as u128
                + base.paid_native
                + s.funded_subsidy_atoms() * 4096,
            now.backing.get() as u128
                + now.commission_reserve.get() as u128
                + now.held_reserve.get() as u128
                + now.paid_native
                + collected
        );
        let mut reward_atoms = 0u128;
        let mut rows = Vec::new();
        for height in 1..=h {
            let record = s.funding_record(height).unwrap();
            reward_atoms += record.reward_atoms as u128;
            assert_eq!(record.fee_atoms, 0);
            assert_eq!(
                record
                    .allocations
                    .values()
                    .map(|a| a.allocation_atoms as u128)
                    .sum::<u128>(),
                record.reward_atoms as u128
            );
            rows.push(json!({"height":height,"reward_atoms":record.reward_atoms,"fee_atoms":record.fee_atoms,"allocations":record.allocations.iter().map(|(pool,a)|json!({"pool_hex":hex::encode(pool),"atoms":a.allocation_atoms})).collect::<Vec<_>>()}));
        }
        assert_eq!(reward_atoms, s.funded_subsidy_atoms());
        assert!(s.funding_record(h + 1).is_err());
        assert!(s.finalized_native_input(h + 1).is_err());
        let post_h = BlockContext {
            height: h + 1,
            time: ledger.block_context().time,
            engine_hash: Some([0xe1; 32]),
        };
        assert!(
            ledger
                .prepare_with_native_context(&genesis.crypto(), post_h, &[], &native)
                .is_err()
        );
        assert!(
            replay
                .verify_follow_on_until(
                    &genesis,
                    helper,
                    &root.join("engine-genesis.json"),
                    &history,
                    deadline
                )
                .is_err()
        );
        let writer = DurableWriter::open_nam_with_limits(
            config(root, index),
            genesis.ledger().clone(),
            limits(),
        )
        .unwrap();
        let before = writer.status().unwrap();
        let stopped = writer.snapshot().unwrap();
        assert_eq!(stopped.height(), h);
        assert_eq!(stopped.state_hash(), ledger.state_hash());
        assert_eq!(stopped.staking().unwrap().terminal_halt(), Some(halt));
        assert!(before.signing_halted);
        assert!(writer.checkpoint_record(h).unwrap().unwrap().committed);
        assert!(writer.checkpoint_record(h + 1).unwrap().is_none());
        // A post-terminal exact retry cannot add assessment, rewards or a guard
        // record; it refers to the original authenticated H execution input.
        let record = writer.checkpoint_record(h).unwrap().unwrap();
        assert_eq!(
            writer
                .prepare_checkpoint_with_native_context(
                    BlockContext {
                        height: h,
                        time: record.time,
                        engine_hash: Some(record.engine_block_hash)
                    },
                    &record.entries,
                    record.engine_block_hash,
                    record.native_input.as_ref().unwrap()
                )
                .unwrap(),
            record
        );
        writer.commit_checkpoint(h, record.input_hash).unwrap();
        assert_eq!(
            writer.status().unwrap().durable_sequence,
            before.durable_sequence
        );
        assert!(
            writer
                .prepare_checkpoint_with_native_context(post_h, &[], [0xe1; 32], &native)
                .is_err()
        );
        assert!(writer.resume_pending_votes().is_err());
        assert_eq!(writer.snapshot().unwrap().state_hash(), ledger.state_hash());
        drop(writer);
        let reopened = DurableWriter::open_nam_with_limits(
            config(root, index),
            genesis.ledger().clone(),
            limits(),
        )
        .unwrap();
        assert!(reopened.status().unwrap().signing_halted);
        assert_eq!(
            reopened.snapshot().unwrap().state_hash(),
            ledger.state_hash()
        );
        drop(reopened);
        let hash = ledger.state_hash();
        if let Some(prior) = common {
            assert_eq!(hash, prior);
        } else {
            common = Some(hash);
        }
        save(
            root.join(format!("terminal-replay-v{index}.json")),
            &json!({
                "status":"PASS","H":h,"last_ordinary_height":terminal.last_ordinary_state().0,"last_ordinary_state_hash_hex":hex::encode(terminal.last_ordinary_state().1),"terminal_block_hash_hex":hex::encode(halt.block),"terminal_block_file_sha256":hex::encode(signed.block_file_sha256),"terminal_commit_file_sha256":hex::encode(signed.commit_file_sha256),"derived_state_hash_hex":hex::encode(hash),"reason":halt.reason.as_str(),"nominal_quanta":nominal.to_string(),"collected_quanta":collected.to_string(),"debt_quanta":debt.to_string(),"treasury_quanta":s.locked_treasury().get().to_string(),"funded_subsidy_atoms":reward_atoms.to_string(),"fees_atoms":"0","new_spends":0,"assessments":assessments,"rows":rows,"original_store_reopen":"HALTED","exact_H_retry":"UNCHANGED","post_H_execution":"REFUSED","post_H_financial_signing":"REFUSED","elapsed_seconds":started.elapsed().as_secs_f64()
            }),
        );
    }
}

#[test]
#[ignore = "explicit frozen-artifact single fresh S07-H01 terminal fixture only"]
fn s07_terminal_phase() {
    let root = PathBuf::from(std::env::var("CEC_S07_H01_ROOT").expect("fresh isolated root"));
    assert_eq!(root.canonicalize().unwrap(), root);
    let phase = std::env::var("CEC_S07_NATIVE_PHASE").unwrap();
    if phase == "init" {
        initialize_terminal(&root);
        return;
    }
    let helper = PathBuf::from(std::env::var("CEC_S07_OBSERVER").unwrap());
    match phase.as_str() {
        "serve" => serve(&root, &helper),
        "replay" => replay(&root, &helper),
        "audit-untriggered" => audit_untriggered(&root, &helper),
        _ => panic!("unknown terminal phase"),
    }
}
