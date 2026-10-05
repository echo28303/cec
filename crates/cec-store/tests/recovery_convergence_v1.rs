//! Historical recovery-v1 C01 at the native verification/durable signing layer.
//! Four independent freshly provisioned writers retain their original RocksDB,
//! WAL, identities and continuity journals across close/reopen. Delivery is
//! selected by the fixture, not an actual native network partition (C09).
//! This does not run CometBFT, claim physical power-loss behavior, or change v1.

use cec_core::{
    Error, Id,
    certificate::{Certificate, Vote},
    cj,
    wire::Phase,
};
use cec_crypto::{
    FullViewingKey, NativeCrypto, PaymentKind, PaymentOutput, ProfileArtifacts, Scope, SpendInput,
    SpendingKey, generate_spending_key,
};
use cec_ledger::{Ledger, NetworkDescriptor, generate_genesis};
use cec_store::{
    ArtifactKind, DurableWriter, PendingVote, ProvisionedIdentity, StoreError, VoteOutcome,
    WriterConfig,
};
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
        "recovery-convergence-v1-split-{}-{}",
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

fn fixture(root: &Path) -> (Ledger, Vec<ProvisionedIdentity>, Vec<u8>, Vec<u8>) {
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
        "schema_version": "cec-network-descriptor-v1",
        "protocol_version": 0,
        "recovery_contract": "cec-safe-contention-recovery-v1",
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
    println!("V1_SPLIT_STAGE genuine_genesis");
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
    println!("V1_SPLIT_STAGE genuine_ordinary_proof");
    let original = crypto
        .build_payment(
            &ledger.payment_context(),
            &[spend(0), spend(1)],
            &[PaymentOutput::new(recipient, 199)],
            ledger.tree().root(),
        )
        .unwrap();
    println!("V1_SPLIT_STAGE genuine_recovery_proof");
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
    write_private(&root.join("descriptor.json"), &raw);
    write_private(&root.join("genesis.json"), &artifacts.metadata);
    write_private(&root.join("genesis.bin"), &artifacts.bundles);
    write_private(&root.join("original.bin"), &original);
    write_private(&root.join("recovery.bin"), &recovery);
    (ledger, identities, original, recovery)
}

#[test]
#[ignore = "genuine genesis and two native proofs, four independent durable signing histories"]
fn genuine_v1_split_stalls_after_original_store_reopen_and_healed_delivery() {
    let root = run_directory();
    println!("V1_SPLIT_PRIVATE_RUN {}", root.display());
    let (genesis, identities, original, recovery) = fixture(&root);
    let crypto = NativeCrypto::checked_new().unwrap();
    let p = crypto
        .verify_payment(
            &original,
            &genesis.payment_context(),
            genesis.accepted_roots(),
        )
        .unwrap();
    let r = crypto
        .verify_payment(
            &recovery,
            &genesis.payment_context(),
            genesis.accepted_roots(),
        )
        .unwrap();
    assert_eq!(p.kind(), PaymentKind::Ordinary);
    assert_eq!(r.kind(), PaymentKind::Recovery);
    // Native builders shuffle action order independently. Compare the exact
    // verified input scope without rewriting either payment or its identity.
    let mut original_scope = *p.nullifiers();
    let mut recovery_scope = *r.nullifiers();
    original_scope.sort_unstable();
    recovery_scope.sort_unstable();
    assert_ne!(original_scope[0], original_scope[1]);
    assert_ne!(recovery_scope[0], recovery_scope[1]);
    assert_eq!(original_scope, recovery_scope);
    assert_ne!(p.tx_id(), r.tx_id());
    let roster = genesis.descriptor().roster();
    assert_eq!(roster.len(), 4);
    assert_eq!(roster.quorum(), 3);
    assert_eq!(roster.faults(), 1);
    let mut writers = identities
        .into_iter()
        .enumerate()
        .map(|(signer, identity)| {
            DurableWriter::create(
                config(&root, signer),
                identity,
                genesis.clone(),
                ProfileArtifacts::embedded(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    println!("V1_SPLIT_STAGE reserve_quorum_then_split");
    let reserves = writers[..roster.quorum()]
        .iter()
        .map(|writer| vote(writer.reserve(&original).unwrap()).vote)
        .collect::<Vec<_>>();
    let reserve_certificate = Certificate::collect(
        &genesis.context(),
        roster,
        Phase::Reserve,
        *p.tx_id(),
        &reserves,
    )
    .unwrap();
    reserve_certificate
        .verify(&genesis.context(), roster)
        .unwrap();
    let reserve_bytes = reserve_certificate.encode().unwrap();
    write_private(&root.join("original.rc"), &reserve_bytes);
    let publishes = writers[..2]
        .iter()
        .map(|writer| vote(writer.publish(&original, &reserve_bytes).unwrap()))
        .collect::<Vec<_>>();
    let recoveries = writers[2..]
        .iter()
        .map(|writer| vote(writer.recover(&recovery).unwrap()))
        .collect::<Vec<_>>();
    let retained_head = writers
        .iter()
        .map(|writer| writer.committed_head().unwrap())
        .collect::<Vec<_>>();

    // Restore delivery to every original participant; no unavailable signer or
    // exhausted resource explains the refusal. Repeat after actual store reopen.
    for reopened in [false, true] {
        if reopened {
            let before_reopen = writers
                .iter()
                .map(|writer| writer.status().unwrap())
                .collect::<Vec<_>>();
            drop(writers);
            println!("V1_SPLIT_STAGE reopen_original_histories");
            writers = (0..roster.len())
                .map(|signer| {
                    DurableWriter::open(
                        config(&root, signer),
                        genesis.clone(),
                        ProfileArtifacts::embedded(),
                    )
                    .unwrap()
                })
                .collect();
            for (writer, expected) in writers.iter().zip(before_reopen) {
                assert_eq!(writer.status().unwrap(), expected);
            }
        }
        for round in 0..4 {
            let order = if round % 2 == 0 {
                vec![0, 1, 2, 3]
            } else {
                vec![3, 2, 1, 0]
            };
            for signer in order {
                let writer = &writers[signer];
                let mut expected_status = writer.status().unwrap();
                if signer < 2 {
                    assert_eq!(
                        vote(writer.publish(&original, &reserve_bytes).unwrap()),
                        publishes[signer]
                    );
                    // Historical Publish retries append the exact publication
                    // event; they retain the same vote and intent accounting.
                    expected_status.durable_sequence += 1;
                    assert!(matches!(
                        writer.recover(&recovery),
                        Err(StoreError::Core(Error::RecoveryGuarded))
                    ));
                    assert_eq!(
                        writer
                            .artifacts(ArtifactKind::RecoverVote, *r.tx_id(), 1)
                            .unwrap(),
                        Vec::<Vec<u8>>::new()
                    );
                } else {
                    assert_eq!(
                        vote(writer.recover(&recovery).unwrap()),
                        recoveries[signer - 2]
                    );
                    assert!(matches!(
                        writer.publish(&original, &reserve_bytes),
                        Err(StoreError::Core(Error::CertifiedConflict))
                    ));
                    assert!(matches!(
                        writer.reserve(&original),
                        Err(StoreError::Core(Error::CertifiedConflict))
                    ));
                    assert_eq!(
                        writer
                            .artifacts(ArtifactKind::PublishVote, *p.tx_id(), 1)
                            .unwrap(),
                        Vec::<Vec<u8>>::new()
                    );
                }
                assert_eq!(writer.status().unwrap(), expected_status);
                assert_eq!(writer.committed_head().unwrap(), retained_head[signer]);
                assert!(!writer.status().unwrap().signing_halted);
                assert_eq!(writer.status().unwrap().recovery_budget, 2048);
                assert!(
                    writer
                        .pending_checkpoint_entries(None, 64)
                        .unwrap()
                        .entries
                        .is_empty()
                );
                if signer < roster.quorum() {
                    assert_eq!(
                        writer
                            .artifacts(ArtifactKind::ReserveVote, *p.tx_id(), 1)
                            .unwrap(),
                        vec![reserves[signer].encode()]
                    );
                    for nf in p.nullifiers() {
                        assert_eq!(
                            writer.artifact("reserve_history", nf).unwrap(),
                            Some(p.tx_id().to_vec())
                        );
                    }
                }
            }
            // Resume delivery from all four actual original histories, including
            // pre-existing exposed signatures. Collect by phase and unique signer.
            let delivered = writers
                .iter()
                .flat_map(|writer| writer.resume_pending_votes().unwrap())
                .map(|pending| pending.vote)
                .collect::<Vec<_>>();
            let collect_phase = |phase, tx| -> Vec<Vote> {
                let by_signer = delivered
                    .iter()
                    .filter(|vote| vote.phase == phase && vote.tx == tx)
                    .map(|vote| {
                        roster.verify_vote(&genesis.context(), vote).unwrap();
                        (vote.signer, vote.clone())
                    })
                    .collect::<std::collections::BTreeMap<_, _>>();
                by_signer.into_values().collect()
            };
            for (phase, tx) in [(Phase::Publish, *p.tx_id()), (Phase::Recover, *r.tx_id())] {
                let available = collect_phase(phase, tx);
                assert_eq!(available.len(), 2);
                assert!(available.len() < roster.quorum());
                assert_eq!(
                    Certificate::collect(&genesis.context(), roster, phase, tx, &available),
                    Err(Error::InvalidCertificate)
                );
            }
        }
    }
    assert_eq!(writers[2].status().unwrap().reserve_count, 1);
    assert_eq!(writers[2].status().unwrap().recovery_count, 1);
    assert_eq!(writers[3].status().unwrap().reserve_count, 0);
    assert_eq!(writers[3].status().unwrap().recovery_count, 1);
    write_private(
        &root.join("RESULT.json"),
        &cj::encode(&json!({
            "case": "C01-v1-production-durable-baseline",
            "outcome": "EXPECTED_V1_PROTOCOL_STALL",
            "validators": roster.len(), "quorum": roster.quorum(), "faults_used": 0,
            "reserve_signers": 3, "publish_signers": 2, "recover_signers": 2,
            "native_payment_proofs": 2, "original_state_reopens": 4,
            "healed_retry_rounds": 8, "committed_payments": 0,
            "actual_native_network_partition": false, "physical_power_loss_claim": false,
            "original_histories_retained": true,
        }))
        .unwrap(),
    );
    drop(writers);
    println!("V1_SPLIT_EXPECTED_STALL PASS original_histories_retained=true");
}
