//! Bounded fresh-state publication faults. Each signer keeps its original history.
use super::*;

#[test]
#[ignore = "four genuine publication SIGKILL/recovery boundaries on fresh original identities"]
fn native_shared_journal_publication_crash_recovery() {
    let root = run_directory("efficiency-phase2-journal");
    println!("EFFICIENCY_PHASE2_JOURNAL_RUN {}", root.display());
    let (genesis, identities, payment, _) = unsigned_fixture(&root);
    let tx = cec_crypto::transaction_id(&payment);
    let writers = identities
        .into_iter()
        .enumerate()
        .map(|(index, identity)| {
            let writer = DurableWriter::create(
                cfg(&root, index),
                identity,
                genesis.clone(),
                ProfileArtifacts::embedded(),
            )
            .unwrap();
            writer.enable_record_oracle();
            writer
        })
        .collect::<Vec<_>>();
    let votes = writers
        .iter()
        .map(|w| must_vote(w.reserve(&payment).unwrap()).vote)
        .collect::<Vec<_>>();
    let rc = certificate(&genesis, Phase::Reserve, tx, &votes[..3]);
    fs::write(root.join("winner.bin"), &payment).unwrap();
    fs::write(root.join("winner.rc"), &rc).unwrap();
    let initial = writers
        .iter()
        .map(|w| w.publication_retry_evidence())
        .collect::<Vec<_>>();
    drop(writers);
    // One independent original signer per fault; no resetting/copying private history.
    for (index, (point, occurrence)) in [
        (Point::AfterPrepare, 1),
        (Point::AfterDatabase, 1),
        (Point::AfterCommit, 1),
        (Point::AfterPrepare, 2),
    ]
    .into_iter()
    .enumerate()
    {
        crash(&root, index, "publish", point, occurrence);
        let writer = open(&root, index, &genesis);
        let recovered = writer.publication_retry_evidence();
        assert_eq!(
            recovered["sequence"].as_u64().unwrap(),
            initial[index]["sequence"].as_u64().unwrap() + occurrence as u64
        );
        assert_eq!(recovered["publication_events"].as_u64().unwrap(), 1);
        assert_eq!(
            recovered["signed_events"].as_u64().unwrap(),
            initial[index]["signed_events"].as_u64().unwrap() + u64::from(occurrence == 2)
        );
        if occurrence == 1 {
            assert!(
                writer
                    .pending_publications(None, 1)
                    .unwrap()
                    .entries
                    .is_empty()
            );
            assert!(
                writer
                    .artifacts(ArtifactKind::PublishVote, tx, 1)
                    .unwrap()
                    .is_empty()
            );
        }
        let pending = writer.resume_pending_votes().unwrap();
        let published = pending
            .iter()
            .find(|v| v.vote.phase == Phase::Publish && v.vote.tx == tx)
            .unwrap()
            .clone();
        assert!(!published.delivered);
        let final_state = writer.publication_retry_evidence();
        assert_eq!(
            final_state["sequence"].as_u64().unwrap(),
            initial[index]["sequence"].as_u64().unwrap() + 2
        );
        assert_eq!(final_state["publication_events"], 1);
        assert_eq!(
            final_state["signed_events"].as_u64().unwrap(),
            initial[index]["signed_events"].as_u64().unwrap() + 1
        );
        let page = writer.pending_publications(None, 1).unwrap();
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].tx, tx);
        assert_eq!(page.entries[0].payment, payment);
        assert_eq!(page.entries[0].reservation_certificate, rc);
        assert_eq!(
            writer.artifacts(ArtifactKind::PublishVote, tx, 1).unwrap(),
            vec![published.vote.encode()]
        );
        writer.mark_delivered(published.id).unwrap();
        let before = writer.publication_retry_evidence();
        let image = writer.evidence_image_hash().unwrap();
        drop(writer);
        let writer = open(&root, index, &genesis);
        let reopened = writer.publication_retry_evidence();
        for key in [
            "sequence",
            "guard_bytes",
            "publication_events",
            "signed_events",
        ] {
            assert_eq!(reopened[key], before[key]);
        }
        assert_eq!(writer.evidence_image_hash().unwrap(), image);
        let before = writer.publication_retry_evidence();
        for _ in 0..2 {
            let retry = must_vote(writer.publish(&payment, &rc).unwrap());
            assert_eq!(retry.id, published.id);
            assert_eq!(retry.vote, published.vote);
            assert!(retry.delivered);
        }
        assert_no_publication_growth(&writer, &before, image);
        snapshot_evidence(&root, &format!("completed-retries-{index}"), &writer);
    }
}
