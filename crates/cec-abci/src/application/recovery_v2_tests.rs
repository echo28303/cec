//! Genuine native/durable application callback component test. No engine or
//! acceptance network is started; all original private histories are retained.
use super::*;
use cec_core::{certificate::Certificate, cj, recovery_v2::Seal, wire::Phase};
use cec_crypto::{
    FullViewingKey, NativeCrypto, PaymentOutput, ProfileArtifacts, Scope, SpendInput, SpendingKey,
    generate_spending_key,
};
use cec_ledger::{NetworkDescriptor, generate_genesis};
use cec_store::{ProvisionedIdentity, VoteOutcome, WriterConfig};
use serde_json::json;
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

fn retained_root() -> PathBuf {
    let parent = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.local/p2-runs");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&parent)
        .unwrap();
    let root = parent.join(format!(
        "recovery-v2-abci-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(root.join("RUN-SENTINEL.json"))
        .unwrap();
    f.write_all(br#"{"purpose":"recovery-v2 ABCI component","private_runtime":true,"disposable":false,"network_services":false}"#).unwrap();
    f.sync_all().unwrap();
    root.canonicalize().unwrap()
}
fn accepted(app: &CecApplication, height: i64, entries: &[Vec<u8>]) {
    let response = app.process_proposal(RequestProcessProposal {
        height,
        txs: entries.iter().cloned().map(Into::into).collect(),
        ..Default::default()
    });
    assert_eq!(
        response.status,
        response_process_proposal::ProposalStatus::Accept as i32
    );
}
fn finalize(app: &CecApplication, height: i64, entry: Vec<u8>) -> ResponseFinalizeBlock {
    app.finalize_block(RequestFinalizeBlock {
        height,
        hash: vec![height as u8; 32].into(),
        txs: vec![entry.into()],
        ..Default::default()
    })
}

#[test]
#[ignore = "fresh genuine native proofs plus four original durable writers; optimized explicit component test"]
fn native_v2_warm_cold_private_intents_and_finalize_commit_seal() {
    let root = retained_root();
    let configs = (0..4)
        .map(|i| WriterConfig {
            database: root.join(format!("db-{i}")),
            identity: root.join(format!("identity-{i}")),
        })
        .collect::<Vec<_>>();
    let identities = configs
        .iter()
        .map(|c| ProvisionedIdentity::provision(&c.identity).unwrap())
        .collect::<Vec<_>>();
    // Reuse reviewed public peer/comet fixture identities only; CEC signing
    // identities and nonce are freshly provisioned and never copied or reset.
    let mut descriptor: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../../artifacts/ledger-vectors/network-descriptor.json"
    ))
    .unwrap();
    descriptor["schema_version"] = json!("cec-network-descriptor-v2");
    descriptor["recovery_contract"] = json!("cec-recovery-convergence-v2");
    descriptor["network_nonce_hex"] = json!(hex::encode(identities[0].public_key()));
    descriptor["consensus_limits"]["max_frame_bytes"] = json!(1048576);
    for (i, id) in identities.iter().enumerate() {
        descriptor["roster"][i]["cec_public_key_hex"] = json!(hex::encode(id.public_key()));
    }
    let raw = cj::encode(&descriptor).unwrap();
    let d = NetworkDescriptor::parse(&raw).unwrap();
    let crypto = Arc::new(NativeCrypto::checked_new().unwrap());
    let key = generate_spending_key();
    let view = FullViewingKey::from(&key);
    let artifacts = generate_genesis(
        &crypto,
        &d,
        &[
            PaymentOutput::new(view.address_at(0u32, Scope::External), 100),
            PaymentOutput::new(view.address_at(1u32, Scope::External), 100),
        ],
    )
    .unwrap();
    let ledger =
        Ledger::initialize(&crypto, &raw, &artifacts.metadata, &artifacts.bundles).unwrap();
    let notes = ledger.genesis_entries()[0].trial_decrypt(&view.to_ivk(Scope::External));
    assert_eq!(notes.len(), 2);
    let spend = |i: usize| SpendInput {
        spending_key: SpendingKey::from_bytes(*key.to_bytes()).unwrap(),
        note: notes[i].note.clone(),
        path: ledger.tree().witness(notes[i].action_index as u64).unwrap(),
    };
    let ordinary = crypto
        .build_payment(
            &ledger.payment_context(),
            &[spend(0), spend(1)],
            &[PaymentOutput::new(
                view.address_at(2u32, Scope::Internal),
                199,
            )],
            ledger.tree().root(),
        )
        .unwrap();
    let recovery = crypto
        .build_recovery_payment(
            &ledger.payment_context(),
            &[spend(0), spend(1)],
            &[PaymentOutput::new(
                view.address_at(3u32, Scope::Internal),
                199,
            )],
            ledger.tree().root(),
        )
        .unwrap();
    let writers = identities
        .into_iter()
        .zip(configs)
        .map(|(identity, config)| {
            Arc::new(
                DurableWriter::create(
                    config,
                    identity,
                    ledger.clone(),
                    ProfileArtifacts::embedded(),
                )
                .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let votes = [0, 1, 3]
        .iter()
        .map(|&i| match writers[i].reserve(&ordinary).unwrap() {
            VoteOutcome::Vote(v) => v.vote,
            _ => panic!("reserve refused"),
        })
        .collect::<Vec<_>>();
    let rc = Certificate::collect(
        &ledger.context(),
        ledger.descriptor().roster(),
        Phase::Reserve,
        cec_crypto::transaction_id(&ordinary),
        &votes,
    )
    .unwrap();
    assert!(matches!(
        writers[0]
            .publish(&ordinary, &rc.encode().unwrap())
            .unwrap(),
        VoteOutcome::Vote(_)
    ));
    // Three application snapshots now have Publish, Reserve-only, and no
    // ordinary intent. Acceptance/hash must ignore these private differences.
    let genesis = Arc::new(ApplicationGenesis::from_verified_ledger_for_test(
        ledger.clone(),
        crypto.clone(),
    ));
    let apps = writers
        .iter()
        .take(3)
        .map(|w| CecApplication::new(w.clone(), genesis.clone()).unwrap())
        .collect::<Vec<_>>();
    let seal = Seal {
        context: ledger.context(),
        payment: recovery,
    };
    let seal_id = seal.id().unwrap();
    let entry = seal.encode_entry().unwrap();
    let warm = apps[0].prepare_proposal(RequestPrepareProposal {
        height: 1,
        max_tx_bytes: 32 * 1024 * 1024,
        txs: vec![entry.clone().into()],
        ..Default::default()
    });
    assert_eq!(warm.txs.len(), 1);
    assert_eq!(warm.txs[0].as_ref(), entry.as_slice());
    accepted(&apps[0], 1, &[entry.clone()]);
    accepted(&apps[1], 1, &[entry.clone()]);
    accepted(&apps[2], 1, &[entry.clone()]);
    assert!(
        writers
            .iter()
            .all(|w| w.snapshot().unwrap().recovery_seal(&seal_id).is_none())
    );
    // Force the third FinalizeBlock through the fully verified cold writer path.
    apps[2].candidates.lock().unwrap().clear();
    let finals = apps
        .iter()
        .map(|app| finalize(app, 1, entry.clone()))
        .collect::<Vec<_>>();
    assert!(finals.iter().all(|f| f.app_hash == finals[0].app_hash));
    for w in &writers {
        assert!(w.snapshot().unwrap().recovery_seal(&seal_id).is_none());
    }
    for app in &apps {
        app.commit();
    }
    for w in writers.iter().take(3) {
        assert_eq!(
            w.snapshot()
                .unwrap()
                .recovery_seal(&seal_id)
                .unwrap()
                .first_height(),
            1
        );
    }
    // Reports below come from actual intact committed writers, including the
    // retained Publish candidate, rather than hand-signed empty transcripts.
    let bundles = writers
        .iter()
        .take(3)
        .map(|w| w.recovery_report(seal_id).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(bundles[0].candidates.len(), 1);
    assert!(bundles[1].candidates.is_empty());
    assert!(bundles[2].candidates.is_empty());
    let committed = writers[0].snapshot().unwrap();
    let resolve = committed
        .build_recovery_resolve(
            &crypto,
            &seal_id,
            bundles.iter().map(|b| b.report.clone()).collect(),
            bundles[0].candidates.clone(),
        )
        .unwrap();
    assert_eq!(
        resolve.disposition,
        cec_core::recovery_v2::Disposition::OrdinarySelected
    );
    let resolve_entry = resolve.encode_entry().unwrap();
    apps[0].prepare_proposal(RequestPrepareProposal {
        height: 2,
        max_tx_bytes: 32 * 1024 * 1024,
        txs: vec![resolve_entry.clone().into()],
        ..Default::default()
    });
    for app in &apps {
        accepted(app, 2, &[resolve_entry.clone()]);
    }
    apps[2].candidates.lock().unwrap().clear();
    let outcomes = apps
        .iter()
        .map(|app| finalize(app, 2, resolve_entry.clone()))
        .collect::<Vec<_>>();
    assert!(outcomes.iter().all(|f| f.app_hash == outcomes[0].app_hash));
    for w in writers.iter().take(3) {
        assert!(
            !w.snapshot()
                .unwrap()
                .recovery_seal(&seal_id)
                .unwrap()
                .resolve_applied()
        );
    }
    for app in &apps {
        app.commit();
    }
    let target = writers[0].snapshot().unwrap();
    for w in writers.iter().take(3) {
        let s = w.snapshot().unwrap();
        assert_eq!(s.state_hash(), target.state_hash());
        assert_eq!(s.tree_size(), ledger.tree_size() + 2);
        assert_eq!(s.collected_fees(), 1);
        assert_eq!(s.ordinary_outcome_count(), 1);
        assert!(s.recovery_seal(&seal_id).unwrap().resolve_applied());
    }
    let mut cold = ledger;
    let p = cold.prepare(&crypto, 1, &[entry]).unwrap();
    cold.activate(&p).unwrap();
    let p = cold.prepare(&crypto, 2, &[resolve_entry]).unwrap();
    cold.activate(&p).unwrap();
    assert_eq!(cold.state_hash(), target.state_hash());
    assert_eq!(cold.recovery_state_digest(), target.recovery_state_digest());
}
