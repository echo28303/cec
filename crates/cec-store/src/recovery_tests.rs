//! Genuine native recovery and retained-history durability. Test-only malicious
//! certificate construction is restricted to explicit contradiction assertions.
use super::*;

fn recovery_receipt(genesis: &Ledger, payment: &[u8], votes: &[Vote]) -> Vec<u8> {
    let tx = cec_crypto::transaction_id(payment);
    let raw = certificate(genesis, Phase::Recover, tx, votes);
    let token = Certificate::decode(&raw, genesis.descriptor().roster())
        .unwrap()
        .verify(&genesis.context(), genesis.descriptor().roster())
        .unwrap();
    Receipt::encode(payment, token.certificate(), token.certificate()).unwrap()
}
fn entry(receipt: &[u8]) -> Vec<u8> {
    let mut raw = Vec::new();
    put_bytes(&mut raw, receipt).unwrap();
    raw
}
fn create_writers(
    root: &Path,
    genesis: &Ledger,
    identities: Vec<ProvisionedIdentity>,
) -> Vec<DurableWriter> {
    identities
        .into_iter()
        .enumerate()
        .map(|(index, identity)| {
            let writer = DurableWriter::create(
                cfg(root, index),
                identity,
                genesis.clone(),
                ProfileArtifacts::embedded(),
            )
            .unwrap();
            writer.enable_record_oracle();
            writer
        })
        .collect()
}

#[test]
fn recovery_journal_encoding_preserves_exact_bytes_and_rejects_truncation() {
    let event = crate::events::Event::Recover(vec![2, 7, 9, 13]);
    let bytes = event.encode().unwrap();
    assert_eq!(&bytes[..2], &[1, 9]);
    assert!(crate::events::Event::decode(&bytes).unwrap() == event);
    for length in 0..bytes.len() {
        assert!(crate::events::Event::decode(&bytes[..length]).is_err());
    }
    let mut extra = bytes;
    extra.push(0);
    assert!(crate::events::Event::decode(&extra).is_err());
}

#[test]
fn recovery_journal_bound_accounts_for_actual_prepare_and_commit_frames() {
    let root = run_directory("recovery-guard-bound");
    let mut guard =
        crate::guard::Guard::create(&root.join("continuity.bin"), [0x51; 32], [0x52; 32]).unwrap();
    for length in [0usize, 1, 4096] {
        let records = vec![codec::Record::new(
            "meta",
            b"bounded-recovery-test",
            vec![0x53; length],
        )];
        let records = codec::CheckedRecords::new(records).unwrap();
        let before = guard.len().unwrap();
        let projected = guard.projected_len(&records).unwrap();
        assert_eq!(projected - before, records.encoded_len() + 190);
        assert_eq!(
            records.encoded_len(),
            codec::encode_records(records.records()).unwrap().len() as u64
        );
        guard.prepare(records.records()).unwrap();
        assert!(guard.len().unwrap() < projected);
        guard.commit().unwrap();
        assert_eq!(guard.len().unwrap(), projected);
    }
}

#[test]
#[ignore = "genuine native recovery, four private durable stores, eight SIGKILL boundaries and survivor respend"]
fn native_recovery_fences_restart_and_survivor_respend() {
    let root = run_directory("recovery-durable");
    println!("RECOVERY_DURABLE_RUN {}", root.display());
    let (genesis, identities, payments) = payment_fixture(&root, true);
    let [ordinary, loser, recovery, survivor] = payments.as_slice() else {
        panic!("four genuine payments");
    };
    let crypto = NativeCrypto::checked_new().unwrap();
    let old = crypto
        .verify_payment(
            ordinary,
            &genesis.payment_context(),
            genesis.accepted_roots(),
        )
        .unwrap();
    let losing = crypto
        .verify_payment(loser, &genesis.payment_context(), genesis.accepted_roots())
        .unwrap();
    let surviving = crypto
        .verify_payment(
            survivor,
            &genesis.payment_context(),
            genesis.accepted_roots(),
        )
        .unwrap();
    fs::write(root.join("recovery.bin"), recovery).unwrap();
    let mut writers = create_writers(&root, &genesis, identities)
        .into_iter()
        .map(Some)
        .collect::<Vec<_>>();
    let reserve_votes = writers[..3]
        .iter()
        .map(|writer| must_vote(writer.as_ref().unwrap().reserve(ordinary).unwrap()).vote)
        .collect::<Vec<_>>();
    let reserve = certificate(&genesis, Phase::Reserve, *old.tx_id(), &reserve_votes);
    let retained_loser = must_vote(writers[3].as_ref().unwrap().reserve(loser).unwrap());
    assert!(writers[0].as_ref().unwrap().recover(ordinary).is_err());
    assert!(writers[0].as_ref().unwrap().reserve(recovery).is_err());
    assert!(
        writers[0]
            .as_ref()
            .unwrap()
            .publish(recovery, &reserve)
            .is_err()
    );

    // Real SIGKILL leaves each complete original store/guard in place. No reset,
    // cloned signing identity or timeout-based release is used between attempts.
    drop(writers[3].take());
    for (point, occurrence) in [
        (Point::BeforePrepare, 1),
        (Point::AfterPrepare, 1),
        (Point::AfterDatabase, 1),
        (Point::AfterCommit, 1),
        (Point::BeforeSign, 1),
        (Point::AfterSign, 1),
        (Point::AfterPrepare, 2),
        (Point::BeforeReturn, 1),
    ] {
        crash(&root, 3, "recover", point, occurrence);
        let writer = open(&root, 3, &genesis);
        if point != Point::BeforePrepare {
            assert!(
                writer.reserve(loser).is_err(),
                "durable recovery fence rejects delayed loser"
            );
            assert!(
                !writer
                    .pending_votes()
                    .unwrap()
                    .iter()
                    .any(|vote| vote.vote.tx == *losing.tx_id())
            );
        }
        assert_eq!(
            writer
                .artifacts(ArtifactKind::ReserveVote, *losing.tx_id(), 1)
                .unwrap(),
            vec![retained_loser.vote.encode()]
        );
    }
    writers[3] = Some(open(&root, 3, &genesis));
    let recovery_votes = writers
        .iter()
        .map(|writer| must_vote(writer.as_ref().unwrap().recover(recovery).unwrap()).vote)
        .collect::<Vec<_>>();
    let tx = cec_crypto::transaction_id(recovery);
    let receipt = recovery_receipt(&genesis, recovery, &recovery_votes[..3]);
    for writer in writers.iter().flatten() {
        let before_retry = writer.status().unwrap().durable_sequence;
        let repeated = must_vote(writer.recover(recovery).unwrap());
        assert_eq!(writer.status().unwrap().durable_sequence, before_retry);
        assert_eq!(
            writer.artifacts(ArtifactKind::RecoverVote, tx, 1).unwrap(),
            vec![repeated.vote.encode()]
        );
        assert!(
            writer.publish(ordinary, &reserve).is_err(),
            "old Reserve certificate cannot publish across fence"
        );
        writer.learn_receipt(&receipt).unwrap();
        let after_receipt = writer.status().unwrap().durable_sequence;
        writer.learn_receipt(&receipt).unwrap();
        assert_eq!(writer.status().unwrap().durable_sequence, after_receipt);
        assert!(!writer.status().unwrap().signing_halted);
        assert_eq!(writer.artifact("tx", &tx).unwrap(), Some(recovery.to_vec()));
        let staged = writer
            .prepare_checkpoint(1, &[entry(&receipt)], [0x81; 32])
            .unwrap();
        writer.commit_checkpoint(1, staged.input_hash).unwrap();
        assert!(writer.pending_votes().unwrap().is_empty());
        assert!(writer.resume_pending_votes().unwrap().is_empty());
        assert!(writer.reserve(loser).is_err());
        assert!(
            writer
                .pending_checkpoint_entries(None, 64)
                .unwrap()
                .entries
                .is_empty()
        );
    }
    let mut hashes = Vec::new();
    for index in 0..4 {
        drop(writers[index].take());
        let reopened = open(&root, index, &genesis);
        assert!(!reopened.status().unwrap().signing_halted);
        assert_eq!(reopened.status().unwrap().recovery_count, 1);
        assert_eq!(reopened.status().unwrap().recovery_budget, 2048);
        assert!(reopened.resume_pending_votes().unwrap().is_empty());
        hashes.push(reopened.committed_head().unwrap().state_hash);
        writers[index] = Some(reopened);
    }
    assert!(hashes.iter().all(|hash| *hash == hashes[0]));
    let target = writers[3].as_ref().unwrap();
    let survivor_nf = *losing
        .nullifiers()
        .iter()
        .find(|nf| surviving.nullifiers().contains(nf))
        .unwrap();
    assert_eq!(
        target.artifact("reserve_history", &survivor_nf).unwrap(),
        Some(losing.tx_id().to_vec())
    );
    let survivor_votes = writers
        .iter()
        .flatten()
        .map(|writer| must_vote(writer.reserve(survivor).unwrap()).vote)
        .collect::<Vec<_>>();
    assert_eq!(
        target.artifact("reserve_history", &survivor_nf).unwrap(),
        Some(losing.tx_id().to_vec()),
        "first owner row remains immutable after reservation retirement"
    );
    let survivor_rc = certificate(
        &genesis,
        Phase::Reserve,
        *surviving.tx_id(),
        &survivor_votes[..3],
    );
    let publish_votes = writers
        .iter()
        .flatten()
        .map(|writer| must_vote(writer.publish(survivor, &survivor_rc).unwrap()).vote)
        .collect::<Vec<_>>();
    let survivor_pc = certificate(
        &genesis,
        Phase::Publish,
        *surviving.tx_id(),
        &publish_votes[..3],
    );
    let roster = genesis.descriptor().roster();
    let rc = Certificate::decode(&survivor_rc, roster)
        .unwrap()
        .verify(&genesis.context(), roster)
        .unwrap();
    let pc = Certificate::decode(&survivor_pc, roster)
        .unwrap()
        .verify(&genesis.context(), roster)
        .unwrap();
    let final_survivor = Receipt::encode(survivor, rc.certificate(), pc.certificate()).unwrap();
    for writer in writers.iter().flatten() {
        let checkpoint = writer
            .prepare_checkpoint(2, &[entry(&final_survivor)], [0x82; 32])
            .unwrap();
        writer.commit_checkpoint(2, checkpoint.input_hash).unwrap();
        assert!(!writer.status().unwrap().signing_halted);
    }
    drop(writers[3].take());
    let restarted = open(&root, 3, &genesis);
    assert_eq!(restarted.status().unwrap().reserve_count, 2);
    assert_eq!(
        restarted.artifact("reserve_history", &survivor_nf).unwrap(),
        Some(losing.tx_id().to_vec())
    );
    assert_eq!(
        restarted
            .artifacts(ArtifactKind::ReserveVote, *losing.tx_id(), 1)
            .unwrap(),
        vec![retained_loser.vote.encode()]
    );
    assert!(restarted.pending_votes().unwrap().is_empty());
    drop(restarted);
    let database = cfg(&root, 3).database;
    let retained = root.join("db-3-retained-missing-history");
    fs::rename(&database, &retained).unwrap();
    assert!(matches!(
        DurableWriter::open(cfg(&root, 3), genesis.clone(), ProfileArtifacts::embedded()),
        Err(StoreError::HistoryUnavailable)
    ));
    fs::rename(retained, database).unwrap();
    println!(
        "RECOVERY_DURABLE_SIGKILL_BOUNDARIES=8 SURVIVOR_RECEIPT_CHECKPOINT=PASS RETAINED_HISTORY=PASS MISSING_HISTORY_REFUSAL=PASS"
    );
}

#[test]
#[ignore = "genuine native recovery and durable unsigned publication exclusion against a different competing transaction"]
fn native_recovery_refuses_all_unsigned_publish_intents_and_retains_contradictions() {
    let root = run_directory("recovery-publish-exclusion");
    println!("RECOVERY_PUBLISH_RUN {}", root.display());
    let (genesis, identities, payments) = payment_fixture(&root, true);
    let [ordinary, competing, recovery, _] = payments.as_slice() else {
        panic!("four genuine payments");
    };
    let mut writers = create_writers(&root, &genesis, identities)
        .into_iter()
        .map(Some)
        .collect::<Vec<_>>();
    let votes = writers[..3]
        .iter()
        .map(|writer| must_vote(writer.as_ref().unwrap().reserve(competing).unwrap()).vote)
        .collect::<Vec<_>>();
    let tx = cec_crypto::transaction_id(competing);
    let rc = certificate(&genesis, Phase::Reserve, tx, &votes);
    // A pending-resource cap refuses a new recovery before installing either
    // fence. Reopening with ordinary bounds preserves the same private history.
    drop(writers[0].take());
    let limited = DurableWriter::open_with_limits(
        cfg(&root, 0),
        genesis.clone(),
        ProfileArtifacts::embedded(),
        WriterResourceLimits {
            max_pending_votes: 1,
            ..WriterResourceLimits::default()
        },
    )
    .unwrap();
    let before = limited.status().unwrap().durable_sequence;
    assert!(matches!(limited.recover(recovery), Err(StoreError::Busy)));
    assert_eq!(limited.status().unwrap().durable_sequence, before);
    assert_eq!(limited.status().unwrap().recovery_count, 0);
    drop(limited);
    writers[0] = Some(open(&root, 0, &genesis));
    // Recover uses ordinary's two inputs; the publication uses a distinct
    // transaction and one shared input. An unsigned intent alone must exclude it.
    let publisher = writers[3].as_ref().unwrap();
    publisher.inject(injected(Point::BeforeSign, Action::Error, 1));
    assert!(publisher.publish(competing, &rc).is_err());
    drop(writers[3].take());
    let publisher = open(&root, 3, &genesis);
    assert!(publisher.recover(recovery).is_err());
    assert!(
        publisher
            .artifacts(ArtifactKind::PublishVote, tx, 1)
            .unwrap()
            .is_empty()
    );
    assert!(publisher.artifact("publish_votes", &tx).unwrap().is_some());
    drop(publisher);
    writers[3] = Some(open(&root, 3, &genesis));
    assert!(writers[3].as_ref().unwrap().recover(recovery).is_err());
    let rec_votes = writers[..3]
        .iter()
        .map(|writer| must_vote(writer.as_ref().unwrap().recover(recovery).unwrap()).vote)
        .collect::<Vec<_>>();
    let receipt = recovery_receipt(&genesis, recovery, &rec_votes);
    // Actual restart with no configured journal headroom suppresses previously
    // signed but still-current Recover votes too. Empty committed checkpoints
    // add authentic durable history, without manufacturing a spend or reset.
    let full = writers[1].as_ref().unwrap();
    let journal = cfg(&root, 1).identity.join("cec-continuity.bin");
    let mut height = 1;
    while fs::metadata(&journal).unwrap().len() < 1024 * 1024 {
        assert!(height <= 4096, "finite journal-bound regression budget");
        let checkpoint = full.prepare_checkpoint(height, &[], [0x91; 32]).unwrap();
        full.commit_checkpoint(height, checkpoint.input_hash)
            .unwrap();
        height += 1;
    }
    drop(writers[1].take());
    assert!(matches!(
        DurableWriter::open_with_limits(
            cfg(&root, 1),
            genesis.clone(),
            ProfileArtifacts::embedded(),
            WriterResourceLimits {
                max_journal_bytes: 1024 * 1024,
                ..WriterResourceLimits::default()
            }
        ),
        Err(StoreError::SigningHalted)
    ));
    writers[1] = Some(open(&root, 1, &genesis));

    // An unsigned genuine Publish intent resumes into an exact Signed-batch
    // boundary. Its signature is retained, but the automatic durable quota halt
    // prevents both the resume response and the outbox from returning that vote.
    let boundary = writers[3].as_mut().unwrap();
    let journal = cfg(&root, 3).identity.join("cec-continuity.bin");
    let mut height = 1;
    while fs::metadata(&journal).unwrap().len() < 1024 * 1024 {
        assert!(height <= 4096, "finite signed-boundary regression budget");
        let checkpoint = boundary
            .prepare_checkpoint(height, &[], [0x93; 32])
            .unwrap();
        boundary
            .commit_checkpoint(height, checkpoint.input_hash)
            .unwrap();
        height += 1;
    }
    boundary.set_exact_signed_journal_boundary(Phase::Publish, tx);
    assert!(matches!(
        boundary.resume_pending_votes(),
        Err(StoreError::SigningHalted)
    ));
    assert!(boundary.status().unwrap().signing_halted);
    assert!(boundary.pending_votes().is_err());
    drop(writers[3].take());
    let boundary = open(&root, 3, &genesis);
    assert!(boundary.status().unwrap().signing_halted);
    assert_eq!(
        boundary
            .artifacts(ArtifactKind::PublishVote, tx, 1)
            .unwrap()
            .len(),
        1
    );
    assert!(boundary.resume_pending_votes().is_err());
    drop(boundary);
    writers[3] = Some(open(&root, 3, &genesis));

    let target = writers[0].as_ref().unwrap();
    target.learn_receipt(&receipt).unwrap();
    assert!(target.reserve(ordinary).is_err());
    // Explicit malicious signer construction is confined to the test: this
    // validly signed full final certificate is impossible under honest fences.
    let malicious_pc =
        adversarial_certificate(&root, &genesis, competing, Phase::Publish, &[0, 1, 2]);
    let roster = genesis.descriptor().roster();
    let reserve = Certificate::decode(&rc, roster)
        .unwrap()
        .verify(&genesis.context(), roster)
        .unwrap();
    let publish = Certificate::decode(&malicious_pc, roster)
        .unwrap()
        .verify(&genesis.context(), roster)
        .unwrap();
    let contradiction =
        Receipt::encode(competing, reserve.certificate(), publish.certificate()).unwrap();
    let journal = cfg(&root, 0).identity.join("cec-continuity.bin");
    let reserve = 2 * genesis.descriptor().limits().max_frame_bytes as u64 + 4096;
    let normal_cap = 1024 * 1024 - reserve;
    let mut height = 1;
    while fs::metadata(&journal).unwrap().len() < normal_cap - 4096 {
        assert!(height <= 4096, "finite authentic evidence quota regression");
        let checkpoint = target.prepare_checkpoint(height, &[], [0x92; 32]).unwrap();
        target
            .commit_checkpoint(height, checkpoint.input_hash)
            .unwrap();
        height += 1;
    }
    drop(writers[0].take());
    let capped = DurableWriter::open_with_limits(
        cfg(&root, 0),
        genesis.clone(),
        ProfileArtifacts::embedded(),
        WriterResourceLimits {
            max_journal_bytes: 1024 * 1024,
            ..WriterResourceLimits::default()
        },
    )
    .unwrap();
    assert!(!capped.status().unwrap().signing_halted);
    assert!(matches!(
        capped.learn_receipt(&contradiction),
        Err(StoreError::Busy)
    ));
    assert!(capped.status().unwrap().signing_halted);
    let quota_halt = crate::events::Event::Halt {
        reason: 2,
        evidence: crate::events::Event::Receipt(contradiction)
            .encode()
            .unwrap(),
    }
    .encode()
    .unwrap();
    let evidence_key = codec::digest(b"CEC-PRIVATE-EVIDENCE-1", &[&quota_halt]);
    assert_eq!(
        capped.artifact("evidence", &evidence_key).unwrap(),
        Some(quota_halt.clone())
    );
    assert!(capped.pending_votes().is_err());
    drop(capped);
    // Increasing resource limits cannot erase the persisted observation or halt.
    let reopened = open(&root, 0, &genesis);
    assert_eq!(
        reopened.artifact("evidence", &evidence_key).unwrap(),
        Some(quota_halt)
    );
    assert!(reopened.status().unwrap().signing_halted);
    assert!(reopened.resume_pending_votes().is_err());
    println!(
        "RECOVERY_UNSIGNED_PUBLISH_REFUSAL=PASS WRONG_CANDIDATE_INTERSECTION=PASS CONTRADICTORY_FINAL_QUOTA_HALT_RESTART=PASS EXACT_SIGNED_BOUNDARY_HALT=PASS"
    );
}
