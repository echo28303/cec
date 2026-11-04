//! Focused Phase 1 callback regressions. Run explicitly with CEC_P1_METRICS=1,
//! the retained public CEC_EFFICIENCY_02_FIXTURE_ROOT, and --test-threads=1.
//! Public fixtures cover genuine proposal verification; durable callbacks use
//! fresh identities/genesis and one fresh recovery proof, with no network.
use super::efficiency_02_tests::{Fixture, application, request};
use super::*;
use cec_crypto::{
    FullViewingKey, NativeCrypto, PaymentOutput, ProfileArtifacts, Scope, SpendInput,
    generate_spending_key,
};
use cec_ledger::{NetworkDescriptor, generate_genesis};
use cec_store::{ProvisionedIdentity, WriterConfig};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

fn metrics() -> Value {
    let value = crate::callback_metrics::snapshot();
    assert_eq!(value["enabled"], true, "CEC_P1_METRICS=1 required");
    value
}

fn lookup_delta(before: &Value, hits: u64, misses: u64) {
    let after = metrics();
    for (name, delta) in [("hits", hits), ("misses", misses)] {
        assert_eq!(
            after["candidate_cache"][name].as_u64().unwrap()
                - before["candidate_cache"][name].as_u64().unwrap(),
            delta,
            "one cache observation per attempted lookup: {name}"
        );
    }
    for (name, delta) in [("candidate_hits", hits), ("candidate_misses", misses)] {
        assert_eq!(
            after[name].as_u64().unwrap() - before[name].as_u64().unwrap(),
            delta,
            "one application observation per attempted lookup: {name}"
        );
    }
}

fn process_request(entries: &[Vec<u8>]) -> RequestProcessProposal {
    RequestProcessProposal {
        height: 1,
        txs: entries.iter().cloned().map(Into::into).collect(),
        ..Default::default()
    }
}

#[test]
#[ignore = "exact genuine public fixtures; CEC_P1_METRICS=1 and single test thread"]
fn efficiency_phase1_process_hit_and_cold() {
    metrics();
    let mut profiles = vec![false];
    if cfg!(feature = "pndr-local-network-candidate") {
        profiles.push(true);
    }
    for pndr in profiles {
        let fixture = Fixture::load(pndr);
        let crypto = Arc::new(NativeCrypto::checked_new().unwrap());
        let ledger = fixture.ledger(&crypto);
        let warm = application(&ledger, crypto.clone());
        let selected = warm.prepare_proposal(request(&fixture.entries, 1024 * 1024));
        let entries = selected
            .txs
            .iter()
            .map(|tx| tx.to_vec())
            .collect::<Vec<_>>();
        assert_eq!(entries.len(), fixture.entries.len());
        let before = metrics();
        let requests = crypto.verification_stats().requests;
        assert_eq!(
            warm.process_proposal(process_request(&entries)).status,
            response_process_proposal::ProposalStatus::Accept as i32
        );
        lookup_delta(&before, 1, 0);
        assert_eq!(crypto.verification_stats().requests, requests);

        // An independent crypto service establishes real cold verification,
        // rather than merely a candidate-cache miss with warm proof results.
        let cold_crypto = Arc::new(NativeCrypto::checked_new().unwrap());
        let cold_ledger = fixture.ledger(&cold_crypto);
        let cold = application(&cold_ledger, cold_crypto.clone());
        let before = metrics();
        let verification = cold_crypto.verification_stats();
        assert_eq!(
            cold.process_proposal(process_request(&entries)).status,
            response_process_proposal::ProposalStatus::Accept as i32
        );
        lookup_delta(&before, 0, 1);
        let after = cold_crypto.verification_stats();
        assert_eq!(after.requests - verification.requests, entries.len() as u64);
        assert_eq!(
            after.proof_checks - verification.proof_checks,
            entries.len() as u64
        );
        let before = metrics();
        assert_eq!(
            cold.process_proposal(process_request(&entries)).status,
            response_process_proposal::ProposalStatus::Accept as i32
        );
        lookup_delta(&before, 1, 0);
        assert_eq!(cold_crypto.verification_stats().requests, after.requests);
        let mut changed = entries.clone();
        *changed[0].last_mut().unwrap() ^= 1;
        let before = metrics();
        assert_eq!(
            cold.process_proposal(process_request(&changed)).status,
            response_process_proposal::ProposalStatus::Reject as i32
        );
        lookup_delta(&before, 0, 1);
    }
}

fn retained_root() -> PathBuf {
    let parent = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.local/efficiency-phase1");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&parent)
        .unwrap();
    let root = parent.join(format!(
        "durable-callbacks-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    root.canonicalize().unwrap()
}

fn write_new(root: &Path, name: &str, bytes: &[u8]) {
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(root.join(name))
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

fn config(root: &Path, index: usize) -> WriterConfig {
    WriterConfig {
        database: root.join(format!("db-{index}")),
        identity: root.join(format!("identity-{index}")),
    }
}

fn finalize_request(entry: &[u8]) -> RequestFinalizeBlock {
    RequestFinalizeBlock {
        height: 1,
        hash: vec![1; 32].into(),
        txs: vec![entry.to_vec().into()],
        ..Default::default()
    }
}

fn conflict_child(root: &Path, case: &str) {
    let crypto = Arc::new(NativeCrypto::checked_new().unwrap());
    let ledger = Ledger::initialize(
        &crypto,
        &fs::read(root.join("descriptor.json")).unwrap(),
        &fs::read(root.join("genesis-metadata.json")).unwrap(),
        &fs::read(root.join("genesis-bundles.bin")).unwrap(),
    )
    .unwrap();
    let index = if case == "before-commit" { 2 } else { 0 };
    let writer = Arc::new(
        DurableWriter::open(
            config(root, index),
            ledger.clone(),
            ProfileArtifacts::embedded(),
        )
        .unwrap(),
    );
    assert_eq!(
        writer.checkpoint_record(1).unwrap().unwrap().committed,
        case == "after-commit"
    );
    let genesis = Arc::new(ApplicationGenesis::from_verified_ledger_for_test(
        ledger, crypto,
    ));
    let app = CecApplication::new(writer, genesis).unwrap();
    let entry = fs::read(root.join("recovery-seal.bin")).unwrap();
    let offers = if case == "before-commit" {
        vec![entry.clone()]
    } else {
        vec![]
    };
    let mut req = request(&offers, 1024 * 1024);
    req.height = if case == "before-commit" { 1 } else { 2 };
    assert_eq!(app.prepare_proposal(req).txs.len(), offers.len());
    // A poisoned cache makes precedence observable even though the conflict
    // callback terminates the process. The durable replay error must win.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = app.candidates.lock().unwrap();
        panic!("test-only candidate-cache poison");
    }));
    let mut conflict = finalize_request(&entry);
    conflict.hash = vec![2; 32].into();
    app.finalize_block(conflict);
    panic!("conflicting durable FinalizeBlock returned");
}

#[test]
#[ignore = "fresh genuine native proof and retained durable writers; CEC_P1_METRICS=1, single thread"]
fn efficiency_phase1_durable_finalize_precedes_cache() {
    if let Some(root) = std::env::var_os("CEC_EFFICIENCY_PHASE1_CONFLICT_ROOT") {
        let case = std::env::var("CEC_EFFICIENCY_PHASE1_CONFLICT_CASE").unwrap();
        assert!(case == "before-commit" || case == "after-commit");
        conflict_child(Path::new(&root), &case);
        unreachable!();
    }
    metrics();
    let root = retained_root();
    write_new(&root, "RUN-SENTINEL.json", br#"{"purpose":"Phase 1 fresh offline durable callback regression","private_runtime":true,"network_services":false,"disposable":false}"#);
    let configs = (0..3).map(|i| config(&root, i)).collect::<Vec<_>>();
    let identities = configs
        .iter()
        .map(|c| ProvisionedIdentity::provision(&c.identity).unwrap())
        .collect::<Vec<_>>();
    let mut descriptor: Value = serde_json::from_slice(include_bytes!(
        "../../../../artifacts/ledger-vectors/network-descriptor.json"
    ))
    .unwrap();
    descriptor["schema_version"] = json!("cec-network-descriptor-v2");
    descriptor["recovery_contract"] = json!("cec-recovery-convergence-v2");
    descriptor["network_nonce_hex"] = json!(hex::encode(identities[0].public_key()));
    descriptor["consensus_limits"]["max_frame_bytes"] = json!(1048576);
    for (i, identity) in identities.iter().enumerate() {
        descriptor["roster"][i]["cec_public_key_hex"] = json!(hex::encode(identity.public_key()));
    }
    let raw = cec_core::cj::encode(&descriptor).unwrap();
    let descriptor = NetworkDescriptor::parse(&raw).unwrap();
    let crypto = Arc::new(NativeCrypto::checked_new().unwrap());
    let key = generate_spending_key();
    let view = FullViewingKey::from(&key);
    let artifacts = generate_genesis(
        &crypto,
        &descriptor,
        &[PaymentOutput::new(
            view.address_at(0u32, Scope::External),
            100,
        )],
    )
    .unwrap();
    let ledger =
        Ledger::initialize(&crypto, &raw, &artifacts.metadata, &artifacts.bundles).unwrap();
    let notes = ledger.genesis_entries()[0].trial_decrypt(&view.to_ivk(Scope::External));
    assert_eq!(notes.len(), 1);
    let payment = crypto
        .build_recovery_payment(
            &ledger.payment_context(),
            &[SpendInput {
                spending_key: key,
                note: notes[0].note.clone(),
                path: ledger.tree().witness(notes[0].action_index as u64).unwrap(),
            }],
            &[PaymentOutput::new(
                view.address_at(1u32, Scope::Internal),
                99,
            )],
            ledger.tree().root(),
        )
        .unwrap();
    let seal = cec_core::recovery_v2::Seal {
        context: ledger.context(),
        payment,
    };
    let seal_id = seal.id().unwrap();
    let entry = seal.encode_entry().unwrap();
    write_new(&root, "descriptor.json", &raw);
    write_new(&root, "genesis-metadata.json", &artifacts.metadata);
    write_new(&root, "genesis-bundles.bin", &artifacts.bundles);
    write_new(&root, "recovery-seal.bin", &entry);
    let genesis = Arc::new(ApplicationGenesis::from_verified_ledger_for_test(
        ledger.clone(),
        crypto,
    ));
    let mut responses = Vec::new();
    let mut report_replay = None;
    for (index, (identity, config)) in identities.into_iter().zip(configs).enumerate() {
        let journal = config.identity.join("cec-continuity.bin");
        let writer = Arc::new(
            DurableWriter::create(
                config,
                identity,
                ledger.clone(),
                ProfileArtifacts::embedded(),
            )
            .unwrap(),
        );
        let app = CecApplication::new(writer.clone(), genesis.clone()).unwrap();
        if index != 1 {
            let prepared = app.prepare_proposal(request(&[entry.clone()], 1024 * 1024));
            assert_eq!(prepared.txs, vec![prost::bytes::Bytes::from(entry.clone())]);
        }
        let before = metrics();
        let verification = writer.crypto().verification_stats();
        let response = app.finalize_block(finalize_request(&entry));
        lookup_delta(&before, u64::from(index != 1), u64::from(index == 1));
        let verified = writer.crypto().verification_stats();
        if index == 1 {
            assert!(verified.requests > verification.requests);
            assert!(verified.proof_checks > verification.proof_checks);
        } else {
            assert_eq!(verified.requests, verification.requests);
        }
        assert_eq!(response.tx_results, vec![ExecTxResult::default()]);
        assert_eq!(writer.snapshot().unwrap().height(), 0);
        let staged = writer.checkpoint_record(1).unwrap().unwrap();
        assert!(!staged.committed);
        assert_eq!(response.app_hash.as_ref(), staged.state_hash.as_slice());
        assert_eq!(
            *app.selected_commit.lock().unwrap(),
            Some((1, staged.input_hash,false))
        );
        let before = metrics();
        let sequence = writer.status().unwrap().durable_sequence;
        assert_eq!(app.finalize_block(finalize_request(&entry)), response);
        lookup_delta(&before, 0, 0);
        assert_eq!(writer.status().unwrap().durable_sequence, sequence);
        if index != 2 {
            let before = metrics();
            assert_eq!(app.commit().retain_height, 0);
            let after = metrics();
            assert_eq!(
                after["candidate_cache"]["clear_removals"].as_u64().unwrap()
                    - before["candidate_cache"]["clear_removals"]
                        .as_u64()
                        .unwrap(),
                u64::from(index != 1)
            );
            assert_eq!(writer.committed_head().unwrap().height, 1);
            assert!(writer.checkpoint_record(1).unwrap().unwrap().committed);
            let before = metrics();
            let sequence = writer.status().unwrap().durable_sequence;
            assert_eq!(app.finalize_block(finalize_request(&entry)), response);
            lookup_delta(&before, 0, 0);
            assert_eq!(writer.status().unwrap().durable_sequence, sequence);
            assert_eq!(app.commit().retain_height, 0);
            if index == 1 {
                // Exercise completion-credit accounting through actual durable
                // ReportIntent and ReportSigned transitions on this clean key.
                let sequence = writer.status().unwrap().durable_sequence;
                let journal_before = fs::metadata(&journal).unwrap().len();
                let report = writer.recovery_report(seal_id).unwrap();
                assert!(report.candidates.is_empty());
                writer
                    .snapshot()
                    .unwrap()
                    .validate_recovery_report(
                        &writer.crypto(),
                        &seal_id,
                        &report.report,
                        &report.candidates,
                    )
                    .unwrap();
                let encoded = report.report.encode().unwrap();
                let signed_sequence = writer.status().unwrap().durable_sequence;
                assert_eq!(signed_sequence, sequence.checked_add(2).unwrap());
                let journal_signed = fs::metadata(&journal).unwrap().len();
                assert!(journal_signed > journal_before);
                let repeated = writer.recovery_report(seal_id).unwrap();
                assert_eq!(repeated, report);
                assert_eq!(repeated.report.encode().unwrap(), encoded);
                assert_eq!(writer.status().unwrap().durable_sequence, signed_sequence);
                assert_eq!(fs::metadata(&journal).unwrap().len(), journal_signed);
                report_replay = Some((report, signed_sequence, journal_signed));
            }
        }
        responses.push(response);
    }
    assert!(responses.iter().all(|response| *response == responses[0]));
    // Reopen the same untouched state after its original writer and application
    // close. Startup replay must reproduce the exact signed completion report.
    let (report, sequence, journal_length) = report_replay.unwrap();
    let replay_config = config(&root, 1);
    let journal = replay_config.identity.join("cec-continuity.bin");
    let reopened =
        DurableWriter::open(replay_config, ledger.clone(), ProfileArtifacts::embedded()).unwrap();
    assert_eq!(reopened.status().unwrap().durable_sequence, sequence);
    assert_eq!(fs::metadata(&journal).unwrap().len(), journal_length);
    let checkpoint = reopened.checkpoint_record(1).unwrap().unwrap();
    assert!(checkpoint.committed);
    assert_eq!(checkpoint.entries, vec![entry.clone()]);
    assert_eq!(
        checkpoint.state_hash.as_slice(),
        responses[1].app_hash.as_ref()
    );
    let replayed = reopened.recovery_report(seal_id).unwrap();
    assert_eq!(replayed, report);
    assert_eq!(
        replayed.report.encode().unwrap(),
        report.report.encode().unwrap()
    );
    reopened
        .snapshot()
        .unwrap()
        .validate_recovery_report(
            &reopened.crypto(),
            &seal_id,
            &replayed.report,
            &replayed.candidates,
        )
        .unwrap();
    assert_eq!(reopened.status().unwrap().durable_sequence, sequence);
    assert_eq!(fs::metadata(&journal).unwrap().len(), journal_length);
    drop(reopened);
    // Each child reopens its own original history after the parent releases it.
    // A conflict halts that history permanently; no store is reset or retried.
    for case in ["before-commit", "after-commit"] {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["application::efficiency_phase1_tests::efficiency_phase1_durable_finalize_precedes_cache", "--exact", "--ignored", "--nocapture", "--test-threads=1"])
            .env("CEC_EFFICIENCY_PHASE1_CONFLICT_ROOT", &root)
            .env("CEC_EFFICIENCY_PHASE1_CONFLICT_CASE", case)
            .output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(78),
            "{case}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("CEC ABCI stopped: CHECKPOINT_REPLAY_MISMATCH"),
            "{case}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    eprintln!(
        "EFFICIENCY_PHASE1_DURABLE {}",
        json!({"root":root,"fresh_identities":3,"fresh_recovery_payments":1,"warm_and_cold_nonempty_finalize":"equivalent","durable_repeats_before_and_after_commit":"unchanged response and sequence; no cache lookup","recovery_report":"two durable transitions; authenticated exact repeat and original-state replay without sequence/journal growth","conflicts_before_and_after_commit":"exit78 CHECKPOINT_REPLAY_MISMATCH precedes poisoned cache","network_services":false})
    );
}
