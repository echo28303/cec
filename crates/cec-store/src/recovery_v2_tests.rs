//! Real RocksDB/guard persistence and selected process SIGKILL boundaries.
use crate::{
    ArtifactKind, DurableWriter, PendingVote, ProvisionedIdentity, StoreError, VoteOutcome,
    WriterConfig,
};
use cec_core::{Id, certificate::Certificate, cj, wire::Phase};
use cec_crypto::{
    FullViewingKey, NativeCrypto, PaymentOutput, ProfileArtifacts, Scope, SpendInput, SpendingKey,
    generate_spending_key,
};
use cec_ledger::{Ledger, NetworkDescriptor, generate_genesis};
use ed25519_dalek::SigningKey;
use libp2p_identity::Keypair;
use rand_core::{OsRng, RngCore};
use serde_json::json;
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

fn nonce() -> Id {
    let mut value = [0; 32];
    OsRng.fill_bytes(&mut value);
    value
}

fn write_private(path: &Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

fn run_directory() -> PathBuf {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/p2-runs");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&parent)
        .unwrap();
    let root = parent.join(format!(
        "recovery-convergence-v2-durable-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    write_private(
        &root.join("RUN-SENTINEL.json"),
        br#"{"purpose":"CEC reachable recovery-v1 durable split regression","private_runtime":true,"disposable":false,"network_services":false}"#,
    );
    root.canonicalize().unwrap()
}

fn config(root: &Path, signer: usize) -> WriterConfig {
    WriterConfig {
        database: root.join(format!("db-{signer}")),
        identity: root.join(format!("identity-{signer}")),
    }
}

fn vote(outcome: VoteOutcome) -> PendingVote {
    match outcome {
        VoteOutcome::Vote(vote) => vote,
        _ => panic!("expected an admitted durable vote"),
    }
}

fn fixture(root: &Path) -> (Ledger, Vec<ProvisionedIdentity>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let identities = (0..4)
        .map(|index| ProvisionedIdentity::provision(&config(root, index).identity).unwrap())
        .collect::<Vec<_>>();
    let members = identities
        .iter()
        .map(|identity| {
            json!({
                "cec_public_key_hex": hex::encode(identity.public_key()),
                "comet_public_key_hex": hex::encode(
                    SigningKey::from_bytes(&nonce()).verifying_key().to_bytes()
                ),
                "transport_peer_id": Keypair::generate_ed25519().public().to_peer_id().to_string(),
            })
        })
        .collect::<Vec<_>>();
    let raw = cj::encode(&json!({
        "schema_version": "cec-network-descriptor-v2",
        "protocol_version": 0,
        "recovery_contract": "cec-recovery-convergence-v2",
        "epoch": 0,
        "network_nonce_hex": hex::encode(nonce()),
        "mode": "cec",
        "profile_id_hex": hex::encode(cec_crypto::reference_profile_id()),
        "roster": members,
        "fixed_fee_atomic": "1",
        "consensus_limits": {
            "max_transaction_bytes": 10000,
            "max_frame_bytes": 65536,
            "max_checkpoint_bytes": 1048576,
            "max_checkpoint_transactions": 64,
        },
    }))
    .unwrap();
    let descriptor = NetworkDescriptor::parse(&raw).unwrap();
    let challenge = nonce();
    descriptor
        .roster()
        .verify_possession(
            challenge,
            &identities
                .iter()
                .map(|identity| identity.prove_possession(challenge).unwrap())
                .collect::<Vec<_>>(),
        )
        .unwrap();
    let crypto = NativeCrypto::checked_new().unwrap();
    let keys = [generate_spending_key(), generate_spending_key()];
    let views = keys.iter().map(FullViewingKey::from).collect::<Vec<_>>();
    let outputs = views
        .iter()
        .map(|view| PaymentOutput::new(view.address_at(0u32, Scope::External), 100))
        .collect::<Vec<_>>();
    println!("V2_DURABLE_STAGE genuine_genesis");
    let artifacts = generate_genesis(&crypto, &descriptor, &outputs).unwrap();
    let ledger =
        Ledger::initialize(&crypto, &raw, &artifacts.metadata, &artifacts.bundles).unwrap();
    let spend = |index: usize| {
        let notes =
            ledger.genesis_entries()[0].trial_decrypt(&views[index].to_ivk(Scope::External));
        assert_eq!(notes.len(), 1);
        let note = &notes[0];
        SpendInput {
            spending_key: SpendingKey::from_bytes(*keys[index].to_bytes()).unwrap(),
            note: note.note.clone(),
            path: ledger.tree().witness(note.action_index as u64).unwrap(),
        }
    };
    let recipient =
        FullViewingKey::from(&generate_spending_key()).address_at(0u32, Scope::External);
    println!("V2_DURABLE_STAGE genuine_ordinary_proof");
    let original = crypto
        .build_payment(
            &ledger.payment_context(),
            &[spend(0), spend(1)],
            &[PaymentOutput::new(recipient, 199)],
            ledger.tree().root(),
        )
        .unwrap();
    println!("V2_DURABLE_STAGE genuine_recovery_proof");
    let recovery = crypto
        .build_recovery_payment(
            &ledger.payment_context(),
            &[spend(0), spend(1)],
            &[PaymentOutput::new(
                views[0].address_at(1u32, Scope::External),
                199,
            )],
            ledger.tree().root(),
        )
        .unwrap();
    let continuation = crypto
        .build_recovery_payment(
            &ledger.payment_context(),
            &[spend(0), spend(1)],
            &[PaymentOutput::new(
                views[0].address_at(2u32, Scope::External),
                199,
            )],
            ledger.tree().root(),
        )
        .unwrap();
    write_private(&root.join("descriptor.json"), &raw);
    write_private(&root.join("genesis.json"), &artifacts.metadata);
    write_private(&root.join("genesis.bin"), &artifacts.bundles);
    write_private(&root.join("original.bin"), &original);
    write_private(&root.join("recovery.bin"), &recovery);
    (ledger, identities, original, recovery, continuation)
}

fn open(root: &Path, index: usize, genesis: &Ledger) -> DurableWriter {
    DurableWriter::open(
        config(root, index),
        genesis.clone(),
        ProfileArtifacts::embedded(),
    )
    .unwrap()
}

#[test]
#[ignore = "child-only SIGKILL boundary, invoked by durable v2 native regression"]
fn report_crash_child() {
    let root = PathBuf::from(std::env::var_os("CEC_V2_DURABLE_ROOT").unwrap());
    let index = std::env::var("CEC_V2_DURABLE_INDEX")
        .unwrap()
        .parse::<usize>()
        .unwrap();
    let crypto = NativeCrypto::checked_new().unwrap();
    let genesis = Ledger::initialize(
        &crypto,
        &fs::read(root.join("descriptor.json")).unwrap(),
        &fs::read(root.join("genesis.json")).unwrap(),
        &fs::read(root.join("genesis.bin")).unwrap(),
    )
    .unwrap();
    let writer = open(&root, index, &genesis);
    let points = [
        crate::tests::Point::AfterPrepare,
        crate::tests::Point::AfterDatabase,
        crate::tests::Point::AfterCommit,
        crate::tests::Point::BeforeSign,
    ];
    writer.inject(crate::tests::Fault {
        point: points[index],
        action: crate::tests::Action::Exit,
        occurrence: if index == 1 { 2 } else { 1 },
        seen: 0,
    });
    let raw = hex::decode(std::env::var("CEC_V2_DURABLE_SEAL").unwrap()).unwrap();
    writer.recovery_report(raw.try_into().unwrap()).unwrap();
    panic!("report crash boundary was not reached");
}

#[test]
#[ignore = "genuine proofs, RocksDB continuity replay, selected actual SIGKILL report boundaries"]
fn genuine_v2_reports_preserve_unsigned_intents_and_sealed_old_votes_across_reopen() {
    use cec_core::recovery_v2::{Disposition, Resolve, Seal};
    use std::os::unix::process::ExitStatusExt;
    let root = run_directory();
    println!("V2_DURABLE_PRIVATE_RUN {}", root.display());
    let (genesis, identities, original, recovery, continuation) = fixture(&root);
    let crypto = NativeCrypto::checked_new().unwrap();
    let original_id = cec_crypto::transaction_id(&original);
    let roster = genesis.descriptor().roster();
    let writers = identities
        .into_iter()
        .enumerate()
        .map(|(i, id)| {
            DurableWriter::create(
                config(&root, i),
                id,
                genesis.clone(),
                ProfileArtifacts::embedded(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let reserves = writers[..3]
        .iter()
        .map(|w| vote(w.reserve(&original).unwrap()).vote)
        .collect::<Vec<_>>();
    let rc = Certificate::collect(
        &genesis.context(),
        roster,
        Phase::Reserve,
        original_id,
        &reserves,
    )
    .unwrap()
    .encode()
    .unwrap();
    // A durable unsigned Publish intent must survive the signing interruption.
    writers[0].inject(crate::tests::Fault {
        point: crate::tests::Point::BeforeSign,
        action: crate::tests::Action::Error,
        occurrence: 1,
        seen: 0,
    });
    assert!(writers[0].publish(&original, &rc).is_err());
    assert!(!writers[1].publish(&original, &rc).is_err());
    drop(writers);
    let writers = (0..4).map(|i| open(&root, i, &genesis)).collect::<Vec<_>>();
    let seal = Seal {
        context: genesis.context(),
        payment: recovery.clone(),
    };
    let seal_id = seal.id().unwrap();
    let entries = vec![seal.encode_entry().unwrap()];
    let prepared = genesis.prepare(&crypto, 1, &entries).unwrap();
    for w in &writers {
        assert!(w.recovery_report(seal_id).is_err());
        w.stage_checkpoint(prepared.clone(), [0x76; 32]).unwrap();
        // Staging does not fence ordinary votes or make reports eligible.
        assert!(w.recovery_report(seal_id).is_err());
        assert!(
            w.pending_recovery_work(None, 64)
                .unwrap()
                .entries
                .is_empty()
        );
        w.commit_checkpoint(1, prepared.input_hash()).unwrap();
        assert!(w.pending_votes().unwrap().is_empty());
        assert!(w.resume_pending_votes().unwrap().is_empty());
        assert!(w.recover(&recovery).is_err());
        assert!(w.reserve(&original).is_err());
        assert!(w.publish(&original, &rc).is_err());
        for kind in [
            ArtifactKind::ReserveVote,
            ArtifactKind::PublishVote,
            ArtifactKind::RecoverVote,
        ] {
            assert!(w.artifacts(kind, original_id, 1).is_err());
        }
        assert!(w.artifact("reserve_votes", &original_id).is_err());
        assert!(!w.status().unwrap().signing_halted);
        assert_eq!(w.status().unwrap().recovery_count, 1);
    }
    let extra_seal = Seal {
        context: genesis.context(),
        payment: continuation,
    };
    let extra_id = extra_seal.id().unwrap();
    let prepared_extra = writers[0]
        .snapshot()
        .unwrap()
        .prepare(&crypto, 2, &[extra_seal.encode_entry().unwrap()])
        .unwrap();
    for w in &writers {
        w.stage_checkpoint(prepared_extra.clone(), [0x78; 32])
            .unwrap();
        w.commit_checkpoint(2, prepared_extra.input_hash()).unwrap();
    }
    drop(writers);
    // Different collectors ask for later work first. Even with vacant slots,
    // every intact validator refuses work outside the same committed prefix.
    for i in 0..4 {
        let mut limits = crate::WriterResourceLimits::default();
        limits.max_pending_votes = 1;
        let w = DurableWriter::open_with_limits(
            config(&root, i),
            genesis.clone(),
            ProfileArtifacts::embedded(),
            limits,
        )
        .unwrap();
        assert!(matches!(w.recovery_report(extra_id), Err(StoreError::Busy)));
        assert!(!w.status().unwrap().signing_halted);
        assert_eq!(w.pending_recovery_work(None, 64).unwrap().entries.len(), 2);
    }
    let mut reports = Vec::new();
    for i in 0..4 {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "writer::recovery_v2_tests::report_crash_child",
                "--nocapture",
            ])
            .env("CEC_V2_DURABLE_ROOT", &root)
            .env("CEC_V2_DURABLE_INDEX", i.to_string())
            .env("CEC_V2_DURABLE_SEAL", hex::encode(seal_id))
            .spawn()
            .unwrap();
        let started = std::time::Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if started.elapsed() > std::time::Duration::from_secs(120) {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("bounded report child exceeded120s");
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        };
        assert_eq!(status.signal(), Some(9));
        let w = open(&root, i, &genesis);
        if i == 3 {
            // This original process died after its durable ReportIntent and
            // before signing. Other q histories will finish without it.
            let g = w.inner.lock().unwrap();
            assert!(g.state.report_intents.contains_key(&seal_id));
            assert!(!g.state.reports.contains_key(&seal_id));
            continue;
        }
        let artifact = w.recovery_report(seal_id).unwrap();
        artifact.report.verify(&genesis.context(), roster).unwrap();
        if i < 2 {
            assert_eq!(artifact.report.candidates, vec![original_id]);
            assert_eq!(artifact.candidates[0].payment, original);
            assert_eq!(artifact.candidates[0].reserve.encode().unwrap(), rc);
        } else {
            assert!(artifact.report.candidates.is_empty());
        }
        let sequence = w.status().unwrap().durable_sequence;
        assert_eq!(w.recovery_report(seal_id).unwrap(), artifact);
        assert_eq!(w.status().unwrap().durable_sequence, sequence);
        drop(w);
        let w = open(&root, i, &genesis);
        assert_eq!(w.recovery_report(seal_id).unwrap(), artifact);
        reports.push(artifact);
    }
    let mut limits = crate::WriterResourceLimits::default();
    limits.max_pending_votes = 1;
    let w = DurableWriter::open_with_limits(
        config(&root, 0),
        genesis.clone(),
        ProfileArtifacts::embedded(),
        limits,
    )
    .unwrap();
    // The first report occupies the only local slot; a valid committed Seal
    // still applies, remains discoverable, and its refusal is resumable.
    assert_eq!(w.pending_recovery_work(None, 64).unwrap().entries.len(), 2);
    assert!(matches!(w.recovery_report(extra_id), Err(StoreError::Busy)));
    assert!(!w.status().unwrap().signing_halted);
    let seq = w.status().unwrap().durable_sequence;
    assert_eq!(w.recovery_report(seal_id).unwrap(), reports[0]);
    assert_eq!(w.status().unwrap().durable_sequence, seq);
    let snapshot = w.snapshot().unwrap();
    let resolve = Resolve {
        context: genesis.context(),
        seal_id,
        reports: reports[..3].iter().map(|a| a.report.clone()).collect(),
        candidates: reports[0].candidates.clone(),
        selected: vec![original_id],
        disposition: Disposition::OrdinarySelected,
    };
    let prepared = snapshot
        .prepare(&crypto, 3, &[resolve.encode_entry().unwrap()])
        .unwrap();
    assert_eq!(prepared.payments().len(), 1);
    w.stage_checkpoint(prepared.clone(), [0x77; 32]).unwrap();
    w.commit_checkpoint(3, prepared.input_hash()).unwrap();
    assert_eq!(w.pending_recovery_work(None, 64).unwrap().entries.len(), 1);
    let resumed = w.recovery_report(extra_id).unwrap();
    assert!(resumed.report.candidates.is_empty());
    assert!(!w.status().unwrap().signing_halted);
    assert_eq!(w.snapshot().unwrap().ordinary_outcome_count(), 1);
    assert_eq!(w.snapshot().unwrap().collected_fees(), 1);
    assert_eq!(w.recovery_report(seal_id).unwrap(), reports[0]);
    drop(w);
    let w = open(&root, 0, &genesis);
    assert_eq!(w.recovery_report(seal_id).unwrap(), reports[0]);
    assert_eq!(w.snapshot().unwrap().ordinary_outcome_count(), 1);
    // q reports from the other original histories complete S while validator3
    // still retains its unsigned intent. Apply the actual committed Resolve;
    // retries/reopen must preserve that intent without signing or quota failure.
    let delayed = open(&root, 3, &genesis);
    let completed = delayed
        .snapshot()
        .unwrap()
        .prepare(&crypto, 3, &[resolve.encode_entry().unwrap()])
        .unwrap();
    delayed
        .stage_checkpoint(completed.clone(), [0x77; 32])
        .unwrap();
    delayed
        .commit_checkpoint(3, completed.input_hash())
        .unwrap();
    let sequence = delayed.status().unwrap().durable_sequence;
    assert!(matches!(
        delayed.recovery_report(seal_id),
        Err(StoreError::Core(cec_core::Error::AlreadyCheckpointed))
    ));
    assert_eq!(delayed.status().unwrap().durable_sequence, sequence);
    assert!(!delayed.status().unwrap().signing_halted);
    {
        let g = delayed.inner.lock().unwrap();
        assert!(g.state.report_intents.contains_key(&seal_id));
        assert!(!g.state.reports.contains_key(&seal_id));
        assert!(!g.state.recovery_credits.contains_key(&seal_id));
        assert!(
            g.store
                .get("meta", &super::report_key(seal_id, false))
                .unwrap()
                .is_some()
        );
        assert!(
            g.store
                .get("meta", &super::report_key(seal_id, true))
                .unwrap()
                .is_none()
        );
    }
    drop(delayed);
    let delayed = open(&root, 3, &genesis);
    assert!(matches!(
        delayed.recovery_report(seal_id),
        Err(StoreError::Core(cec_core::Error::AlreadyCheckpointed))
    ));
    assert!(!delayed.status().unwrap().signing_halted);
    drop(delayed);
    // A refusal at the exact credited journal boundary must not spend the
    // emergency reserve or make its prepaid report completion unavailable.
    let bounded = open(&root, 2, &genesis);
    let prepared = bounded
        .snapshot()
        .unwrap()
        .prepare(&crypto, 3, &[resolve.encode_entry().unwrap()])
        .unwrap();
    bounded
        .stage_checkpoint(prepared.clone(), [0x77; 32])
        .unwrap();
    bounded.commit_checkpoint(3, prepared.input_hash()).unwrap();
    bounded.inject(crate::tests::Fault {
        point: crate::tests::Point::BeforeSign,
        action: crate::tests::Action::Error,
        occurrence: 1,
        seen: 0,
    });
    assert!(bounded.recovery_report(extra_id).is_err());
    drop(bounded);
    let bounded = open(&root, 2, &genesis);
    {
        let mut g = bounded.inner.lock().unwrap();
        let credit = g.state.recovery_credits.values().copied().sum::<u64>();
        let emergency = super::recovery_bounds(&g.state.ledger, g.resources)
            .unwrap()
            .emergency;
        g.resources.max_journal_bytes = g.guard.len().unwrap() + credit + emergency;
        let before = g.guard.len().unwrap();
        for _ in 0..8 {
            assert!(matches!(
                g.persist(
                    &bounded.crypto,
                    super::Event::ResourceRefusal(extra_id),
                    None
                ),
                Err(StoreError::Busy)
            ));
        }
        assert_eq!(g.guard.len().unwrap(), before);
        assert!(!g.failed && !g.state.integrity_halt);
    }
    assert!(
        bounded
            .recovery_report(extra_id)
            .unwrap()
            .report
            .candidates
            .is_empty()
    );
    assert!(!bounded.status().unwrap().signing_halted);
    drop(bounded);
    // Corrupt an approved retained intent in a separate validator's original
    // database after complete authenticated reopen. This never repairs or
    // resets history; the key must remain closed beyond the failed report call.
    drop(w);
    let w = open(&root, 3, &genesis);
    w.inject(crate::tests::Fault {
        point: crate::tests::Point::BeforeSign,
        action: crate::tests::Action::Error,
        occurrence: 1,
        seen: 0,
    });
    assert!(w.recovery_report(extra_id).is_err());
    drop(w);
    let w = open(&root, 3, &genesis);
    {
        let g = w.inner.lock().unwrap();
        let family = g.store.db.cf_handle("meta").unwrap();
        g.store
            .db
            .delete_cf(&family, super::report_key(extra_id, false))
            .unwrap();
    }
    assert!(matches!(
        w.recovery_report(extra_id),
        Err(StoreError::HistoryUnavailable)
    ));
    assert!(w.status().unwrap().signing_halted);
    assert!(matches!(
        w.recovery_report(seal_id),
        Err(StoreError::SigningHalted)
    ));
    drop(w);
    assert!(DurableWriter::open(config(&root, 3), genesis, ProfileArtifacts::embedded()).is_err());
    println!("V2_DURABLE_REPORT_INTENT_VOTE_SIGKILL_REOPEN PASS");
}
