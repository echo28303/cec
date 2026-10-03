//! Bounded public-key census fixtures and a genuine fresh native writer lifecycle.
//! All directories are newly provisioned, owner-only, and retained for diagnosis.
use super::*;
use cec_core::{certificate::Receipt, cj, wire::put_bytes};
use cec_crypto::{FullViewingKey, PaymentOutput, Scope, SpendInput, generate_spending_key};
use cec_ledger::{NetworkDescriptor, generate_genesis};
use libp2p_identity::Keypair;
use rand_core::{OsRng, RngCore};
use serde_json::json;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::Path,
    sync::{Barrier, mpsc},
    time::Duration,
};

fn directory(label: &str) -> PathBuf {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/backlog-tests");
    fs::create_dir_all(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    let root = parent.join(format!(
        "{label}-{}-{}",
        std::process::id(),
        hex::encode(random())
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    fs::write(root.join("RUN-SENTINEL.json"), br#"{"purpose":"CEC bounded payment backlog tests","private_runtime":true,"disposable":false}"#).unwrap();
    root.canonicalize().unwrap()
}
fn random() -> Id {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes
}
fn config(root: &Path, index: usize) -> WriterConfig {
    WriterConfig {
        database: root.join(format!("db-{index}")),
        identity: root.join(format!("identity-{index}")),
    }
}
fn assert_complete(snapshot: PaymentBacklogSnapshot, pending: u64, finalized: u64, examined: u64) {
    assert_eq!(
        snapshot,
        if snapshot.observation == "durable_aggregate" {
            PaymentBacklogSnapshot::aggregate(pending, finalized, examined)
        } else {
            PaymentBacklogSnapshot::observed(pending, finalized, examined, false)
        }
    );
    assert_eq!(snapshot.pending_total, Some(pending));
    assert_eq!(snapshot.final_total, Some(finalized));
}
fn assert_unavailable(snapshot: PaymentBacklogSnapshot, reason: PaymentBacklogUnavailable) {
    assert_eq!(snapshot.state, PaymentBacklogState::Unavailable);
    assert_eq!(snapshot.unavailable_reason, Some(reason));
    assert_eq!(snapshot.pending_total, None);
    assert_eq!(snapshot.final_total, None);
    assert_eq!(snapshot.pending_observed, None);
    assert_eq!(snapshot.final_observed, None);
    assert_eq!(snapshot.examined, None);
    assert_eq!(snapshot.limit, 64);
}

#[test]
fn retained_keys_exact_cap_and_committed_prefix_tail() {
    let root = directory("cap");
    let mut store = Store::create(&root.join("db")).unwrap();
    let mut applied = BTreeMap::new();
    assert_complete(
        store
            .payment_backlog(|id| applied.contains_key(id))
            .unwrap(),
        0,
        0,
        0,
    );
    for i in 0..64u8 {
        store
            .write(&[("tx", &[i; 32], b"public-key-only-fixture")])
            .unwrap();
        applied.insert([i; 32], (1, u32::from(i)));
    }
    assert_complete(store.payment_backlog(|_| false).unwrap(), 64, 0, 64);
    assert_complete(
        store
            .payment_backlog(|id| applied.contains_key(id))
            .unwrap(),
        0,
        0,
        64,
    );
    store
        .write(&[("tx", &[64; 32], b"public-pending-tail")])
        .unwrap();
    let truncated = store
        .payment_backlog(|id| applied.contains_key(id))
        .unwrap();
    assert_eq!(truncated.state, PaymentBacklogState::Truncated);
    assert_eq!(truncated.examined, Some(64));
    assert_eq!(truncated.pending_observed, Some(0));
    assert_eq!(truncated.final_observed, Some(0));
    assert_eq!(truncated.pending_total, None);
    assert_eq!(truncated.final_total, None);
    assert_eq!(
        store.payment_backlog(|_| false).unwrap().pending_observed,
        Some(64)
    );
    let mut receipt_key = [64; 64];
    receipt_key[32..].fill(0);
    store
        .write(&[("receipts", &receipt_key, b"public-final-tail")])
        .unwrap();
    assert_eq!(
        store
            .payment_backlog(|id| applied.contains_key(id))
            .unwrap(),
        truncated
    );
    // An unexamined tail key's shape must not be inspected either.
    store
        .write(&[("tx", &[255; 33], b"unexamined-test-key")])
        .unwrap();
    assert_eq!(
        store
            .payment_backlog(|id| applied.contains_key(id))
            .unwrap(),
        truncated
    );
}

#[test]
fn distinct_receipt_variants_prefix_absence_and_read_only_census() {
    let root = directory("prefix");
    let mut store = Store::create(&root.join("db")).unwrap();
    for i in [1u8, 2, 3, 4] {
        store
            .write(&[("tx", &[i; 32], b"public-non-payment-value")])
            .unwrap();
    }
    for variant in [0u8, 1, 2] {
        let mut key = [2; 64];
        key[32..].fill(variant);
        // These deliberately opaque values prove census does not parse payloads.
        store
            .write(&[("receipts", &key, b"public-non-receipt-value")])
            .unwrap();
    }
    let before = store.image().unwrap();
    assert_complete(store.payment_backlog(|_| false).unwrap(), 3, 1, 4);
    assert_complete(store.payment_backlog(|id| *id == [2; 32]).unwrap(), 3, 0, 4);
    assert_eq!(store.image().unwrap(), before);
    drop(store);
    let reopened = Store::open_existing(&root.join("db")).unwrap();
    assert_complete(reopened.payment_backlog(|_| false).unwrap(), 3, 1, 4);
}

#[test]
fn census_failure_discards_partial_observations_and_uses_fixed_reasons() {
    let root = directory("unavailable");
    let mut store = Store::create(&root.join("db")).unwrap();
    store
        .write(&[
            ("tx", &[0; 32], b"public-pending"),
            ("tx", &[1; 31], b"public-shape-fixture"),
        ])
        .unwrap();
    let before = store.image().unwrap();
    assert_unavailable(
        PaymentBacklogSnapshot::from_census(store.payment_backlog(|_| false)),
        PaymentBacklogUnavailable::StoreIntegrityFailure,
    );
    assert_eq!(store.image().unwrap(), before);
    let mut receipt_store = Store::create(&root.join("receipt-db")).unwrap();
    receipt_store
        .write(&[
            ("tx", &[1; 32], b"public-pending"),
            ("receipts", &[1; 33], b"public-shape-fixture"),
        ])
        .unwrap();
    assert_unavailable(
        PaymentBacklogSnapshot::from_census(receipt_store.payment_backlog(|_| false)),
        PaymentBacklogUnavailable::StoreIntegrityFailure,
    );
    // A genuine RocksDB missing-directory error exercises error translation;
    // this is not a claim of injected live iterator I/O failure coverage.
    let error = match Store::open_existing(&root.join("never-created")) {
        Err(error @ StoreError::Storage(_)) => error,
        _ => panic!("expected storage error for fresh missing directory"),
    };
    assert_unavailable(
        PaymentBacklogSnapshot::from_census(Err(error)),
        PaymentBacklogUnavailable::StorageFailure,
    );
    assert_eq!(
        PaymentBacklogUnavailable::StorageFailure.code(),
        "STORAGE_FAILURE"
    );
    assert_eq!(
        PaymentBacklogUnavailable::SigningHalted.code(),
        "SIGNING_HALTED"
    );
    assert_eq!(
        PaymentBacklogUnavailable::StoreIntegrityFailure.code(),
        "STORE_INTEGRITY_FAILURE"
    );
    assert_eq!(
        PaymentBacklogUnavailable::BftControlNoCecFastPath.code(),
        "BFT_CONTROL_NO_CEC_FAST_PATH"
    );
}

fn fixture(root: &Path, mode: &str, funded: bool) -> (Ledger, Vec<DurableWriter>, Option<Vec<u8>>) {
    let identities = (0..4)
        .map(|i| ProvisionedIdentity::provision(&config(root, i).identity).unwrap())
        .collect::<Vec<_>>();
    let members = identities.iter().map(|identity| json!({
        "cec_public_key_hex":hex::encode(identity.public_key()),
        "comet_public_key_hex":hex::encode(SigningKey::from_bytes(&random()).verifying_key().to_bytes()),
        "transport_peer_id":Keypair::generate_ed25519().public().to_peer_id().to_string()
    })).collect::<Vec<_>>();
    let raw = cj::encode(&json!({
        "schema_version":"cec-network-descriptor-v0", "protocol_version":0, "epoch":0,
        "network_nonce_hex":hex::encode(random()), "mode":mode,
        "profile_id_hex":hex::encode(cec_crypto::reference_profile_id()), "roster":members,
        "fixed_fee_atomic":"1", "consensus_limits":{"max_transaction_bytes":10000,
        "max_frame_bytes":65536,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64}
    }))
    .unwrap();
    let descriptor = NetworkDescriptor::parse(&raw).unwrap();
    let crypto = NativeCrypto::checked_new().unwrap();
    let key = generate_spending_key();
    let view = FullViewingKey::from(&key);
    let outputs = if funded {
        vec![PaymentOutput::new(
            view.address_at(0u32, Scope::External),
            100,
        )]
    } else {
        vec![]
    };
    let genesis = generate_genesis(&crypto, &descriptor, &outputs).unwrap();
    let ledger = Ledger::initialize(&crypto, &raw, &genesis.metadata, &genesis.bundles).unwrap();
    let payment = funded.then(|| {
        let note = ledger.genesis_entries()[0]
            .trial_decrypt(&view.to_ivk(Scope::External))
            .remove(0);
        let input = SpendInput {
            spending_key: key,
            note: note.note,
            path: ledger.tree().witness(note.action_index as u64).unwrap(),
        };
        let destination =
            FullViewingKey::from(&generate_spending_key()).address_at(0u32, Scope::External);
        crypto
            .build_payment(
                &ledger.payment_context(),
                &[input],
                &[PaymentOutput::new(destination, 99)],
                ledger.tree().root(),
            )
            .unwrap()
    });
    let writers = identities
        .into_iter()
        .enumerate()
        .map(|(i, identity)| {
            DurableWriter::create(
                config(root, i),
                identity,
                ledger.clone(),
                ProfileArtifacts::embedded(),
            )
            .unwrap()
        })
        .collect();
    (ledger, writers, payment)
}

#[test]
fn writer_empty_unavailable_bft_and_poisoned_lock() {
    for mode in ["cec", "bft-control"] {
        let root = directory(mode);
        let (_, writers, _) = fixture(&root, mode, false);
        let writer = &writers[0];
        let before = writer.evidence_image_hash().unwrap();
        let status = writer.status().unwrap();
        let snapshot = writer.health_snapshot().unwrap();
        assert_eq!(snapshot.head, writer.committed_head().unwrap());
        assert_eq!(snapshot.status, status);
        if mode == "cec" {
            assert_complete(snapshot.payment_backlog, 0, 0, 0);
        } else {
            assert_eq!(
                snapshot.payment_backlog,
                PaymentBacklogSnapshot::not_applicable()
            );
        }
        assert_eq!(writer.evidence_image_hash().unwrap(), before);
        // Fresh test-owned key shape makes an accidental census observable.
        writer
            .lock()
            .unwrap()
            .store
            .write(&[("tx", b"test-shape", b"test-value")])
            .unwrap();
        let after_insert = writer.evidence_image_hash().unwrap();
        assert_eq!(writer.status().unwrap(), status); // status stays scan-free.
        let diagnostic = writer.health_snapshot().unwrap();
        if mode == "cec" {
            assert_unavailable(
                diagnostic.payment_backlog,
                PaymentBacklogUnavailable::StoreIntegrityFailure,
            );
        } else {
            assert_eq!(
                diagnostic.payment_backlog,
                PaymentBacklogSnapshot::not_applicable()
            );
        }
        assert!(!diagnostic.status.signing_halted);
        assert_eq!(writer.evidence_image_hash().unwrap(), after_insert);
        for integrity_halt in [false, true] {
            {
                let mut g = writer.lock().unwrap();
                g.failed = !integrity_halt;
                g.state.integrity_halt = integrity_halt;
            }
            let halted = writer.health_snapshot().unwrap();
            assert!(halted.status.signing_halted);
            assert_unavailable(
                halted.payment_backlog,
                PaymentBacklogUnavailable::SigningHalted,
            );
            assert_eq!(writer.evidence_image_hash().unwrap(), after_insert);
        }
        // Existing poisoned-mutex behavior remains a whole-read error.
        let joined = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _guard = writer.inner.lock().unwrap();
                    panic!("test-only writer mutex poison");
                })
                .join()
        });
        assert!(joined.is_err());
        assert!(matches!(
            writer.health_snapshot(),
            Err(StoreError::SigningHalted)
        ));
    }
}

fn vote(outcome: VoteOutcome) -> Vote {
    match outcome {
        VoteOutcome::Vote(pending) => pending.vote,
        _ => panic!("expected genuine durable vote"),
    }
}
fn cert(ledger: &Ledger, phase: Phase, tx: Id, votes: &[Vote]) -> Certificate {
    Certificate::collect(
        &ledger.context(),
        ledger.descriptor().roster(),
        phase,
        tx,
        votes,
    )
    .unwrap()
}

#[test]
#[ignore = "genuine native payment, four fresh durable writers, checkpoint and reopen"]
fn native_pending_final_checkpoint_and_coherent_snapshot() {
    let root = directory("native-lifecycle");
    let (ledger, mut writers, payment) = fixture(&root, "cec", true);
    let payment = payment.unwrap();
    let tx = cec_crypto::transaction_id(&payment);
    let reserves = writers
        .iter()
        .map(|writer| vote(writer.reserve(&payment).unwrap()))
        .collect::<Vec<_>>();
    assert_complete(
        writers[0].health_snapshot().unwrap().payment_backlog,
        1,
        0,
        1,
    );
    let rc = cert(&ledger, Phase::Reserve, tx, &reserves[..3]);
    let rc_bytes = rc.encode().unwrap();
    let published = writers
        .iter()
        .map(|writer| vote(writer.publish(&payment, &rc_bytes).unwrap()))
        .collect::<Vec<_>>();
    let pending = writers[0].health_snapshot().unwrap();
    assert_complete(pending.payment_backlog, 1, 0, 1);
    drop(writers.remove(0));
    writers.insert(
        0,
        DurableWriter::open(
            config(&root, 0),
            ledger.clone(),
            ProfileArtifacts::embedded(),
        )
        .unwrap(),
    );
    assert_eq!(writers[0].health_snapshot().unwrap(), pending);
    let pc = cert(&ledger, Phase::Publish, tx, &published[..3]);
    let receipt = Receipt::encode(&payment, &rc, &pc).unwrap();
    writers[0].learn_receipt(&receipt).unwrap();
    assert_complete(
        writers[0].health_snapshot().unwrap().payment_backlog,
        0,
        1,
        1,
    );
    let rc_variant = cert(&ledger, Phase::Reserve, tx, &reserves[1..]);
    let pc_variant = cert(&ledger, Phase::Publish, tx, &published[1..]);
    let variant = Receipt::encode(&payment, &rc_variant, &pc_variant).unwrap();
    assert_ne!(receipt, variant);
    // The database has the receipt variant but the continuity guard has not yet
    // committed. A failed writer cannot publish its partial-generation counts;
    // reopening retains original signing state and completes exact recovery.
    writers[0].inject(crate::tests::Fault {
        point: crate::tests::Point::AfterDatabase,
        action: crate::tests::Action::Error,
        occurrence: 1,
        seen: 0,
    });
    assert!(writers[0].learn_receipt(&variant).is_err());
    assert_unavailable(
        writers[0].health_snapshot().unwrap().payment_backlog,
        PaymentBacklogUnavailable::SigningHalted,
    );
    drop(writers.remove(0));
    writers.insert(
        0,
        DurableWriter::open(
            config(&root, 0),
            ledger.clone(),
            ProfileArtifacts::embedded(),
        )
        .unwrap(),
    );
    assert_eq!(
        writers[0]
            .artifacts(ArtifactKind::Receipt, tx, 4)
            .unwrap()
            .len(),
        2
    );
    assert_complete(
        writers[0].health_snapshot().unwrap().payment_backlog,
        0,
        1,
        1,
    );
    let mut entry = Vec::new();
    put_bytes(&mut entry, &receipt).unwrap();
    let staged = writers[0]
        .prepare_checkpoint(1, &[entry], [0x71; 32])
        .unwrap();
    let old = writers[0].health_snapshot().unwrap();
    assert_complete(old.payment_backlog, 0, 1, 1);
    let writer = &writers[0];
    let barrier = Barrier::new(3);
    let (send, receive) = mpsc::channel();
    let guard = writer.lock().unwrap();
    // Both public operations rendezvous while the main thread owns the writer
    // mutex. Either serialization order is valid, but a mixed observation is not.
    let (observed, committed) = std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            barrier.wait();
            let snapshot = writer.health_snapshot().unwrap();
            send.send(()).unwrap();
            snapshot
        });
        let committer = scope.spawn(|| {
            barrier.wait();
            let head = writer.commit_checkpoint(1, staged.input_hash).unwrap();
            send.send(()).unwrap();
            head
        });
        barrier.wait();
        assert!(receive.try_recv().is_err());
        drop(guard);
        receive.recv_timeout(Duration::from_secs(60)).unwrap();
        receive.recv_timeout(Duration::from_secs(60)).unwrap();
        (reader.join().unwrap(), committer.join().unwrap())
    });
    let new = writer.health_snapshot().unwrap();
    assert_eq!(new.head, committed);
    assert_eq!(new.head.height, 1);
    assert!(new.status.durable_sequence > old.status.durable_sequence);
    assert_complete(new.payment_backlog, 0, 0, 1);
    assert!(
        observed == old || observed == new,
        "snapshot mixed checkpoint state"
    );
    let image = writer.evidence_image_hash().unwrap();
    assert_eq!(writer.health_snapshot().unwrap(), new);
    assert_eq!(writer.evidence_image_hash().unwrap(), image);
    assert_eq!(
        writer
            .artifacts(ArtifactKind::Receipt, tx, 4)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(writer.artifact("tx", &tx).unwrap(), Some(payment));
    drop(writers.remove(0));
    let reopened =
        DurableWriter::open(config(&root, 0), ledger, ProfileArtifacts::embedded()).unwrap();
    assert_eq!(reopened.health_snapshot().unwrap(), new);
    assert_eq!(reopened.evidence_image_hash().unwrap(), image);
}
