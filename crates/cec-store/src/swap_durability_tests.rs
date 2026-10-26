//! Genuine branches and original honest signing histories; retained local state.
use super::*;
use cec_core::{
    block_context::{BlockContext, ConsensusTime},
    certificate::{Certificate, Receipt, Vote},
    cj,
    recovery_v2::Seal,
    swap::Control,
    wire::{Phase, put_bytes},
};
use cec_crypto::{
    FullViewingKey, PaymentOutput, Scope, SpendInput, SpendingKey, generate_spending_key,
    swap::SwapPublicTerms,
};
use cec_ledger::{NetworkDescriptor, SwapStatus, generate_genesis};
use ed25519_dalek::Signer;
use rand_core::RngCore;
use std::{
    fs,
    io::Write,
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
};
fn block(height: u64, seconds: i64) -> BlockContext {
    BlockContext {
        engine_hash: None,
        height,
        time: Some(ConsensusTime {
            seconds,
            nanos: 123,
        }),
    }
}
fn cfg(root: &Path, index: usize) -> WriterConfig {
    WriterConfig {
        database: root.join(format!("db-{index}")),
        identity: root.join(format!("identity-{index}")),
    }
}
fn write(root: &Path, name: &str, bytes: &[u8]) {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join(name))
        .unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}
fn vote(v: VoteOutcome) -> Vote {
    match v {
        VoteOutcome::Vote(v) => v.vote,
        _ => panic!("expected durable vote"),
    }
}
fn open(root: &Path, index: usize, genesis: &Ledger, limit: u64) -> DurableWriter {
    let mut limits = WriterResourceLimits::default();
    limits.max_journal_bytes = limit;
    DurableWriter::open_with_limits(
        cfg(root, index),
        genesis.clone(),
        ProfileArtifacts::embedded(),
        limits,
    )
    .unwrap()
}
fn load(root: &Path) -> Ledger {
    Ledger::initialize(
        &NativeCrypto::checked_new().unwrap(),
        &fs::read(root.join("descriptor.json")).unwrap(),
        &fs::read(root.join("genesis.json")).unwrap(),
        &fs::read(root.join("genesis.bin")).unwrap(),
    )
    .unwrap()
}
fn commit(w: &DurableWriter, context: BlockContext, entries: &[Vec<u8>]) {
    let p = w
        .prepare_checkpoint_with_context(context, entries, [context.height as u8; 32])
        .unwrap();
    w.commit_checkpoint(context.height, p.input_hash).unwrap();
}
#[test]
#[ignore = "child-only SIGKILL boundaries invoked by genuine swap durability test"]
fn terminal_crash_child() {
    let root = PathBuf::from(std::env::var_os("CEC_S2_STORE_ROOT").unwrap());
    let index: usize = std::env::var("CEC_S2_STORE_INDEX")
        .unwrap()
        .parse()
        .unwrap();
    let limit = std::env::var("CEC_S2_STORE_LIMIT")
        .unwrap()
        .parse()
        .unwrap();
    let genesis = load(&root);
    let w = open(&root, index, &genesis, limit);
    let entry = fs::read(root.join(if index < 2 { "claim.bin" } else { "refund.bin" })).unwrap();
    let context = block(5, if index < 2 { 199 } else { 300 });
    let point = if index % 2 == 0 {
        crate::tests::Point::AfterPrepare
    } else {
        crate::tests::Point::AfterDatabase
    };
    if index >= 2 {
        w.prepare_checkpoint_with_context(context, &[entry.clone()], [context.height as u8; 32])
            .unwrap();
    }
    w.inject(crate::tests::Fault {
        point,
        action: crate::tests::Action::Exit,
        occurrence: 1,
        seen: 0,
    });
    if index < 2 {
        w.prepare_checkpoint_with_context(context, &[entry], [context.height as u8; 32])
            .unwrap();
    } else {
        let p = w.checkpoint_record(5).unwrap().unwrap();
        w.commit_checkpoint(5, p.input_hash).unwrap();
    }
    panic!("expected terminal SIGKILL boundary");
}
#[test]
#[ignore = "genuine native proofs; honest partial Publish histories; terminal RocksDB SIGKILL/quota component"]
fn genuine_swap_partial_publish_reports_quota_and_terminal_crash_reopen() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/swap-time-tests");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&parent)
        .unwrap();
    let root = parent.join(format!(
        "lifecycle-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let root = root.canonicalize().unwrap();
    write(&root,"RUN-SENTINEL.json",br#"{"purpose":"S2 genuine store/callback components","private_runtime":true,"disposable":false,"network_services":false}"#);
    println!("S2_STORE_PRIVATE_ROOT {}", root.display());
    let identities = (0..4)
        .map(|i| ProvisionedIdentity::provision(&cfg(&root, i).identity).unwrap())
        .collect::<Vec<_>>();
    let roster=identities.iter().enumerate().map(|(i,id)|serde_json::json!({"cec_public_key_hex":hex::encode(id.public_key()),"comet_public_key_hex":hex::encode(ed25519_dalek::SigningKey::from_bytes(&[60+i as u8;32]).verifying_key().to_bytes()),"transport_peer_id":libp2p_identity::Keypair::generate_ed25519().public().to_peer_id().to_string()})).collect::<Vec<_>>();
    let mut nonce = [0; 32];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let raw=cj::encode(&serde_json::json!({"schema_version":"cec-network-descriptor-v3","protocol_version":0,"epoch":0,"recovery_contract":"cec-recovery-convergence-v2","swap_contract":"cec-frozen-native-swaps-v1","swap_fee_policy_id_hex":hex::encode([42;32]),"network_nonce_hex":hex::encode(nonce),"mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),"roster":roster,"fixed_fee_atomic":"1","consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":1048576,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64}})).unwrap();
    let d = NetworkDescriptor::parse(&raw).unwrap();
    let crypto = NativeCrypto::checked_new().unwrap();
    let key = generate_spending_key();
    let fvk = FullViewingKey::from(&key);
    let outputs = (0..6u32)
        .map(|i| PaymentOutput::new(fvk.address_at(i, Scope::External), 100))
        .collect::<Vec<_>>();
    let artifacts = generate_genesis(&crypto, &d, &outputs).unwrap();
    let genesis =
        Ledger::initialize(&crypto, &raw, &artifacts.metadata, &artifacts.bundles).unwrap();
    let notes = genesis
        .genesis_entries()
        .iter()
        .enumerate()
        .flat_map(|(index, e)| {
            e.trial_decrypt(&fvk.to_ivk(Scope::External))
                .into_iter()
                .map(move |n| (index as u64 * 2 + n.action_index as u64, n))
        })
        .collect::<Vec<_>>();
    assert_eq!(notes.len(), 6);
    let inputs = |pair: usize| {
        notes[pair * 2..pair * 2 + 2]
            .iter()
            .map(|(position, n)| SpendInput {
                spending_key: SpendingKey::from_bytes(*key.to_bytes()).unwrap(),
                note: n.note.clone(),
                path: genesis.tree().witness(*position).unwrap(),
            })
            .collect::<Vec<_>>()
    };
    let mut locks = Vec::new();
    for pair in 0..2 {
        let terms = SwapPublicTerms {
            context: genesis.payment_context(),
            genesis_hash: genesis.genesis_hash(),
            capability_version: 1,
            nonce: [5 + pair as u8; 32],
            secret_hash: cec_crypto::swap::secret_hash(&[7; 32]),
            expiry_unix_seconds: 300,
            activation_cutoff_unix_seconds: 250,
            minimum_remaining_seconds: 50,
            fee_policy_id: [42; 32],
            private_terms_commitment: [6; 32],
        };
        locks.push(
            crypto
                .build_swap_lock(
                    &terms,
                    &inputs(pair),
                    &[
                        PaymentOutput::new(
                            fvk.address_at(10 + pair as u32 * 4, Scope::External),
                            99,
                        ),
                        PaymentOutput::new(
                            fvk.address_at(11 + pair as u32 * 4, Scope::External),
                            100,
                        ),
                    ],
                    &[
                        PaymentOutput::new(
                            fvk.address_at(12 + pair as u32 * 4, Scope::External),
                            120,
                        ),
                        PaymentOutput::new(
                            fvk.address_at(13 + pair as u32 * 4, Scope::External),
                            79,
                        ),
                    ],
                    genesis.tree().root(),
                )
                .unwrap(),
        );
    }
    let ordinary = crypto
        .build_payment(
            &genesis.payment_context(),
            &inputs(0),
            &[PaymentOutput::new(
                fvk.address_at(20u32, Scope::External),
                199,
            )],
            genesis.tree().root(),
        )
        .unwrap();
    let conflict = crypto
        .build_payment(
            &genesis.payment_context(),
            &inputs(1),
            &[PaymentOutput::new(
                fvk.address_at(21u32, Scope::External),
                199,
            )],
            genesis.tree().root(),
        )
        .unwrap();
    let recovery = crypto
        .build_recovery_payment(
            &genesis.payment_context(),
            &inputs(2),
            &[PaymentOutput::new(
                fvk.address_at(22u32, Scope::External),
                199,
            )],
            genesis.tree().root(),
        )
        .unwrap();
    let recovery_seal = Seal {
        context: genesis.context(),
        payment: recovery,
    };
    let recovery_seal_id = recovery_seal.id().unwrap();
    for (name, bytes) in [
        ("descriptor.json", raw.as_slice()),
        ("genesis.json", artifacts.metadata.as_slice()),
        ("genesis.bin", artifacts.bundles.as_slice()),
    ] {
        write(&root, name, bytes);
    }
    let writers = identities
        .into_iter()
        .enumerate()
        .map(|(i, id)| {
            DurableWriter::create(
                cfg(&root, i),
                id,
                genesis.clone(),
                ProfileArtifacts::embedded(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let ordinary_id = cec_crypto::transaction_id(&ordinary);
    let reserves = writers[..3]
        .iter()
        .map(|w| vote(w.reserve(&ordinary).unwrap()))
        .collect::<Vec<_>>();
    let reserve_certificate = Certificate::collect(
        &genesis.context(),
        d.roster(),
        Phase::Reserve,
        ordinary_id,
        &reserves,
    )
    .unwrap();
    let rc = reserve_certificate.encode().unwrap();
    writers[0].inject(crate::tests::Fault {
        point: crate::tests::Point::BeforeSign,
        action: crate::tests::Action::Error,
        occurrence: 1,
        seen: 0,
    });
    assert!(writers[0].publish(&ordinary, &rc).is_err());
    // The unsigned durable intent on writer0 coexists with an honest full
    // Publish quorum on writers1/2/3. Its complete receipt remains hidden from
    // checkpoints until after Seal; no fixture signer manufactures this vote.
    let publish_votes = writers[1..]
        .iter()
        .map(|w| vote(w.publish(&ordinary, &rc).unwrap()))
        .collect::<Vec<_>>();
    let publish_certificate = Certificate::collect(
        &genesis.context(),
        d.roster(),
        Phase::Publish,
        ordinary_id,
        &publish_votes,
    )
    .unwrap();
    let mut hidden_receipt = Vec::new();
    put_bytes(
        &mut hidden_receipt,
        &Receipt::encode(&ordinary, &reserve_certificate, &publish_certificate).unwrap(),
    )
    .unwrap();
    assert!(genesis.validate_entry(&crypto, &hidden_receipt).is_ok());
    write(&root, "honest-hidden-receipt.bin", &hidden_receipt);
    // Lose all collector-only material; original private writer histories and
    // the withheld public receipt remain independently retained.
    drop(hidden_receipt);
    drop(publish_votes);
    drop(publish_certificate);
    drop(reserve_certificate);
    drop(writers);
    let writers = (0..4)
        .map(|i| {
            open(
                &root,
                i,
                &genesis,
                WriterResourceLimits::default().max_journal_bytes,
            )
        })
        .collect::<Vec<_>>();
    let seals = locks
        .into_iter()
        .map(|lock| Control::Seal { lock })
        .collect::<Vec<_>>();
    let seal_ids = seals.iter().map(|s| s.id().unwrap()).collect::<Vec<_>>();
    let mut entries = seals
        .iter()
        .map(|s| s.encode_entry().unwrap())
        .collect::<Vec<_>>();
    entries.push(recovery_seal.encode_entry().unwrap());
    entries.sort_by_key(|e| genesis.entry_id(e).unwrap());
    for w in &writers {
        commit(w, block(1, 100), &entries);
        assert!(w.reserve(&ordinary).is_err());
        assert!(w.publish(&ordinary, &rc).is_err());
    }
    let before = writers[0].status().unwrap().durable_sequence;
    assert!(
        writers[0]
            .snapshot()
            .unwrap()
            .recovery_seals()
            .contains_key(&recovery_seal_id)
    );
    assert!(writers[0].swap_report(recovery_seal_id).is_err());
    assert_eq!(writers[0].status().unwrap().durable_sequence, before);
    writers[0].inject(crate::tests::Fault {
        point: crate::tests::Point::BeforeSign,
        action: crate::tests::Action::Error,
        occurrence: 1,
        seen: 0,
    });
    assert!(writers[0].swap_report(seal_ids[0]).is_err());
    drop(writers);
    let writers = (0..4)
        .map(|i| {
            open(
                &root,
                i,
                &genesis,
                WriterResourceLimits::default().max_journal_bytes,
            )
        })
        .collect::<Vec<_>>();
    let reports = writers
        .iter()
        .map(|w| w.swap_report(seal_ids[0]).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(reports[0].report.candidates, vec![ordinary_id]);
    assert_eq!(reports[1].report.candidates, vec![ordinary_id]);
    assert_eq!(reports[2].report.candidates, vec![ordinary_id]);
    assert_eq!(reports[3].report.candidates, vec![ordinary_id]);
    assert_eq!(reports[0].candidates[0].payment, ordinary);
    assert_eq!(writers[0].swap_report(seal_ids[0]).unwrap(), reports[0]);
    let snapshot = writers[0].snapshot().unwrap();
    let fund1 = snapshot
        .build_swap_funding(
            &crypto,
            block(2, 120),
            seal_ids[0],
            reports[..3].iter().map(|a| a.report.clone()).collect(),
            reports[0].candidates.clone(),
        )
        .unwrap()
        .encode_entry()
        .unwrap();
    // Writer0 independently receives the previously valid complete receipt
    // after Seal. Other original writers resolve the protected entitlement
    // from complete reports alone after collector loss.
    commit(
        &writers[0],
        block(2, 110),
        &[fs::read(root.join("honest-hidden-receipt.bin")).unwrap()],
    );
    assert_eq!(writers[0].snapshot().unwrap().collected_fees(), 1);
    for w in &writers[1..] {
        commit(w, block(2, 120), &[fund1.clone()]);
        assert_eq!(
            w.snapshot()
                .unwrap()
                .swap_record(&seal_ids[0])
                .unwrap()
                .status,
            SwapStatus::OrdinarySelected
        );
    }
    let delayed = writers[0].snapshot().unwrap();
    let delayed_fund = delayed
        .build_swap_funding(
            &crypto,
            block(3, 120),
            seal_ids[0],
            reports[..3].iter().map(|a| a.report.clone()).collect(),
            reports[0].candidates.clone(),
        )
        .unwrap()
        .encode_entry()
        .unwrap();
    commit(&writers[0], block(3, 120), &[delayed_fund]);
    assert_eq!(
        writers[0]
            .snapshot()
            .unwrap()
            .swap_record(&seal_ids[0])
            .unwrap()
            .status,
        SwapStatus::Guarded
    );
    assert_eq!(writers[0].snapshot().unwrap().collected_fees(), 1);
    for w in &writers[1..] {
        commit(w, block(3, 120), &[]);
    }
    // This test has separate retained per-writer component outcomes, not a
    // claim that different schedules share a live consensus checkpoint hash.
    for w in &writers {
        let snapshot = w.snapshot().unwrap();
        let payment = snapshot.validate_entry(
            &crypto,
            &fs::read(root.join("honest-hidden-receipt.bin")).unwrap(),
        );
        assert!(payment.is_err());
        assert_eq!(snapshot.tree_size(), genesis.tree_size() + 2);
        assert_eq!(snapshot.reserved_swap_leaves(), 0);
    }
    let reports = writers
        .iter()
        .map(|w| w.swap_report(seal_ids[1]).unwrap())
        .collect::<Vec<_>>();
    assert!(reports.iter().all(|r| r.report.candidates.is_empty()));
    let snapshot = writers[0].snapshot().unwrap();
    let fund2 = snapshot
        .build_swap_funding(
            &crypto,
            block(4, 130),
            seal_ids[1],
            reports[..3].iter().map(|a| a.report.clone()).collect(),
            vec![],
        )
        .unwrap()
        .encode_entry()
        .unwrap();
    for w in &writers {
        commit(w, block(4, 130), &[fund2.clone()]);
        assert_eq!(w.snapshot().unwrap().reserved_swap_leaves(), 2);
    }
    let lock_id = writers[0]
        .snapshot()
        .unwrap()
        .swap_record(&seal_ids[1])
        .unwrap()
        .lock_id;
    let claim = Control::Claim {
        lock_id,
        secret: [7; 32],
    }
    .encode_entry()
    .unwrap();
    let refund = Control::Refund { lock_id }.encode_entry().unwrap();
    write(&root, "claim.bin", &claim);
    write(&root, "refund.bin", &refund);
    write(&root, "fund-active.bin", &fund2);
    write(&root, "seal-active.bin", &seals[1].encode_entry().unwrap());
    // Adversarial callback input is cryptographically valid, intentionally outside
    // honest writer APIs/history. It is not evidence of honest Publish quorum.
    let tx = cec_crypto::transaction_id(&conflict);
    let cert = |phase| {
        let votes = writers[..3]
            .iter()
            .enumerate()
            .map(|(i, w)| Vote {
                phase,
                tx,
                signer: i as u32,
                signature: w
                    .lock()
                    .unwrap()
                    .key
                    .sign(&genesis.context().statement(phase, tx))
                    .to_bytes(),
            })
            .collect::<Vec<_>>();
        Certificate::collect(&genesis.context(), d.roster(), phase, tx, &votes).unwrap()
    };
    let receipt = Receipt::encode(&conflict, &cert(Phase::Reserve), &cert(Phase::Publish)).unwrap();
    let mut conflict_entry = vec![];
    put_bytes(&mut conflict_entry, &receipt).unwrap();
    write(&root, "adversarial-ordinary.bin", &conflict_entry);
    // Second independent scope can be offered as fresh work against a terminal
    // snapshot whose first scope is Active in the callback test.
    write(&root, "seal-other.bin", &seals[0].encode_entry().unwrap());
    let mut limits = Vec::new();
    for w in &writers {
        let mut g = w.lock().unwrap();
        let credits = g.state.recovery_credits.values().sum::<u64>();
        assert_eq!(g.state.recovery_credits.len(), 1);
        let emergency = recovery_bounds(&g.state.ledger, g.resources)
            .unwrap()
            .emergency;
        let exact = g.guard.len().unwrap() + credits + emergency;
        g.resources.max_journal_bytes = exact;
        let before = g.guard.len().unwrap();
        assert!(matches!(
            g.persist(&w.crypto, Event::ResourceRefusal([88; 32]), None),
            Err(StoreError::Busy)
        ));
        assert_eq!(g.guard.len().unwrap(), before);
        limits.push(exact);
    }
    drop(writers);
    for i in 0..4 {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("writer::swap_durability_tests::terminal_crash_child")
            .args(["--ignored", "--exact", "--nocapture"])
            .env("CEC_S2_STORE_ROOT", &root)
            .env("CEC_S2_STORE_INDEX", i.to_string())
            .env("CEC_S2_STORE_LIMIT", limits[i].to_string())
            .status()
            .unwrap();
        assert_eq!(status.signal(), Some(9));
        let w = open(&root, i, &genesis, limits[i]);
        let terminal = if i < 2 { claim.clone() } else { refund.clone() };
        commit(
            &w,
            block(5, if i < 2 { 199 } else { 300 }),
            &[terminal.clone()],
        );
        let snapshot = w.snapshot().unwrap();
        assert_eq!(
            snapshot.swap_record(&lock_id).unwrap().status,
            if i < 2 {
                SwapStatus::Claimed
            } else {
                SwapStatus::Refunded
            }
        );
        assert_eq!(snapshot.reserved_swap_leaves(), 0);
        assert_eq!(snapshot.collected_fees(), 2);
        assert!(w.lock().unwrap().state.recovery_credits.is_empty());
        drop(w);
        let w = open(&root, i, &genesis, limits[i]);
        assert_eq!(w.snapshot().unwrap().state_hash(), snapshot.state_hash());
        commit(&w, block(5, if i < 2 { 199 } else { 300 }), &[terminal]);
        assert!(!w.status().unwrap().signing_halted);
    }
    println!(
        "S2_STORE_COMPONENT_PASS honest_unsigned_partial_publish=2 honest_hidden_publish_quorum=3 collector_reopen=4 delayed_receipt=1 reports=4 terminal_sigkill=4 branches=2 public_fixture={}",
        root.display()
    );
}

#[test]
#[ignore = "child-only SIGKILL installation boundaries invoked by genuine artifact durability test"]
fn installation_crash_child() {
    let root = PathBuf::from(std::env::var_os("CEC_S2_ARTIFACT_ROOT").unwrap());
    let index: usize = std::env::var("CEC_S2_ARTIFACT_INDEX")
        .unwrap()
        .parse()
        .unwrap();
    let height: u64 = std::env::var("CEC_S2_ARTIFACT_HEIGHT")
        .unwrap()
        .parse()
        .unwrap();
    let genesis = load(&root);
    let w = open(
        &root,
        index,
        &genesis,
        WriterResourceLimits::default().max_journal_bytes,
    );
    let entry = fs::read(root.join(if height == 1 { "seal.bin" } else { "fund.bin" })).unwrap();
    let context = block(height, if height == 1 { 100 } else { 120 });
    if index >= 2 {
        w.prepare_checkpoint_with_context(context, &[entry.clone()], [height as u8; 32])
            .unwrap();
    }
    w.inject(crate::tests::Fault {
        point: if index % 2 == 0 {
            crate::tests::Point::AfterPrepare
        } else {
            crate::tests::Point::AfterDatabase
        },
        action: crate::tests::Action::Exit,
        occurrence: 1,
        seen: 0,
    });
    if index < 2 {
        w.prepare_checkpoint_with_context(context, &[entry], [height as u8; 32])
            .unwrap();
    } else {
        let p = w.checkpoint_record(height).unwrap().unwrap();
        w.commit_checkpoint(height, p.input_hash).unwrap();
    }
    panic!("expected installation SIGKILL boundary");
}

#[test]
#[ignore = "CEC16/20 genuine frozen artifact loss/substitution and Seal/Fund atomic WAL restart"]
fn genuine_swap_artifact_loss_substitution_and_installation_crash_reopen() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/swap-time-tests");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&parent)
        .unwrap();
    let root = parent.join(format!(
        "artifact-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let root = root.canonicalize().unwrap();
    write(&root, "RUN-SENTINEL.json", br#"{"purpose":"CEC16/20 genuine original durable artifact faults","private_runtime":true,"disposable":false,"network_services":false}"#);
    println!("CEC16_20_PRIVATE_ROOT {}", root.display());
    let identities = (0..4)
        .map(|i| ProvisionedIdentity::provision(&cfg(&root, i).identity).unwrap())
        .collect::<Vec<_>>();
    let roster = identities.iter().map(|id| serde_json::json!({"cec_public_key_hex":hex::encode(id.public_key()),"comet_public_key_hex":hex::encode(ed25519_dalek::SigningKey::from_bytes(&rand_core::OsRng.next_u64().to_le_bytes().repeat(4).try_into().unwrap()).verifying_key().to_bytes()),"transport_peer_id":libp2p_identity::Keypair::generate_ed25519().public().to_peer_id().to_string()})).collect::<Vec<_>>();
    let mut nonce = [0; 32];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let raw = cj::encode(&serde_json::json!({"schema_version":"cec-network-descriptor-v3","protocol_version":0,"epoch":0,"recovery_contract":"cec-recovery-convergence-v2","swap_contract":"cec-frozen-native-swaps-v1","swap_fee_policy_id_hex":hex::encode([42;32]),"network_nonce_hex":hex::encode(nonce),"mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),"roster":roster,"fixed_fee_atomic":"1","consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":1048576,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64}})).unwrap();
    let d = NetworkDescriptor::parse(&raw).unwrap();
    let crypto = NativeCrypto::checked_new().unwrap();
    let key = generate_spending_key();
    let fvk = FullViewingKey::from(&key);
    let artifacts = generate_genesis(
        &crypto,
        &d,
        &[
            PaymentOutput::new(fvk.address_at(0u32, Scope::External), 100),
            PaymentOutput::new(fvk.address_at(1u32, Scope::External), 100),
        ],
    )
    .unwrap();
    let genesis =
        Ledger::initialize(&crypto, &raw, &artifacts.metadata, &artifacts.bundles).unwrap();
    let notes = genesis.genesis_entries()[0].trial_decrypt(&fvk.to_ivk(Scope::External));
    assert_eq!(notes.len(), 2);
    let inputs = notes
        .iter()
        .map(|n| SpendInput {
            spending_key: SpendingKey::from_bytes(*key.to_bytes()).unwrap(),
            note: n.note.clone(),
            path: genesis.tree().witness(n.action_index as u64).unwrap(),
        })
        .collect::<Vec<_>>();
    let terms = SwapPublicTerms {
        context: genesis.payment_context(),
        genesis_hash: genesis.genesis_hash(),
        capability_version: 1,
        nonce,
        secret_hash: cec_crypto::swap::secret_hash(&[7; 32]),
        expiry_unix_seconds: 300,
        activation_cutoff_unix_seconds: 250,
        minimum_remaining_seconds: 50,
        fee_policy_id: [42; 32],
        private_terms_commitment: [6; 32],
    };
    let lock = crypto
        .build_swap_lock(
            &terms,
            &inputs,
            &[
                PaymentOutput::new(fvk.address_at(2u32, Scope::External), 99),
                PaymentOutput::new(fvk.address_at(3u32, Scope::External), 100),
            ],
            &[
                PaymentOutput::new(fvk.address_at(4u32, Scope::External), 120),
                PaymentOutput::new(fvk.address_at(5u32, Scope::External), 79),
            ],
            genesis.tree().root(),
        )
        .unwrap();
    let seal = Control::Seal { lock: lock.clone() };
    let seal_id = seal.id().unwrap();
    let seal_entry = seal.encode_entry().unwrap();
    for (name, bytes) in [
        ("descriptor.json", raw.as_slice()),
        ("genesis.json", artifacts.metadata.as_slice()),
        ("genesis.bin", artifacts.bundles.as_slice()),
        ("seal.bin", seal_entry.as_slice()),
    ] {
        write(&root, name, bytes);
    }
    let writers = identities
        .into_iter()
        .enumerate()
        .map(|(i, id)| {
            DurableWriter::create(
                cfg(&root, i),
                id,
                genesis.clone(),
                ProfileArtifacts::embedded(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    drop(writers);
    let mut expected_sealed = None;
    let mut expected_active = None;
    for height in 1..=2 {
        let entry = fs::read(root.join(if height == 1 { "seal.bin" } else { "fund.bin" })).unwrap();
        for i in 0..4 {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("writer::swap_durability_tests::installation_crash_child")
                .args(["--ignored", "--exact", "--nocapture"])
                .env("CEC_S2_ARTIFACT_ROOT", &root)
                .env("CEC_S2_ARTIFACT_INDEX", i.to_string())
                .env("CEC_S2_ARTIFACT_HEIGHT", height.to_string())
                .env("RAYON_NUM_THREADS", "4")
                .stdin(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let start = std::time::Instant::now();
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break status;
                }
                if start.elapsed() > std::time::Duration::from_secs(90) {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("installation worker timeout");
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            };
            assert_eq!(status.signal(), Some(9));
            let w = open(
                &root,
                i,
                &genesis,
                WriterResourceLimits::default().max_journal_bytes,
            );
            let before = w.snapshot().unwrap();
            // Stage crash preserves predecessor; Activate crash completes the
            // exact pending synchronous batch. Neither exposes a partial lock.
            assert_eq!(before.height(), if i < 2 { height - 1 } else { height });
            let already_active = before.height() == 2;
            assert_eq!(before.tree_size(), genesis.tree_size());
            assert_eq!(before.collected_fees(), if already_active { 1 } else { 0 });
            assert_eq!(
                before.reserved_swap_leaves(),
                if already_active { 2 } else { 0 }
            );
            assert_eq!(
                before.spends().len() - genesis.spends().len(),
                if already_active { 2 } else { 0 }
            );
            assert_eq!(before.committed_swap_releases().count(), 0);
            if before.height() == 0 {
                assert!(before.swap_record(&seal_id).is_none());
            } else {
                let restored = before.swap_record(&seal_id).unwrap();
                assert_eq!(restored.lock, lock);
                assert_eq!(
                    restored.status,
                    if already_active {
                        SwapStatus::Active
                    } else {
                        SwapStatus::Sealed
                    }
                );
                if already_active {
                    for nf in restored.scope {
                        assert_eq!(before.spends().get(&nf), Some(&restored.lock_id));
                    }
                }
            }
            commit(
                &w,
                block(height, if height == 1 { 100 } else { 120 }),
                &[entry.clone()],
            );
            let snapshot = w.snapshot().unwrap();
            let record = snapshot.swap_record(&seal_id).unwrap();
            assert_eq!(record.lock, lock);
            assert_eq!(
                record.status,
                if height == 1 {
                    SwapStatus::Sealed
                } else {
                    SwapStatus::Active
                }
            );
            assert_eq!(snapshot.tree_size(), genesis.tree_size());
            assert_eq!(snapshot.collected_fees(), u128::from(height - 1));
            assert_eq!(
                snapshot.reserved_swap_leaves(),
                if height == 1 { 0 } else { 2 }
            );
            assert_eq!(
                snapshot.spends().len() - genesis.spends().len(),
                if height == 1 { 0 } else { 2 }
            );
            if height == 2 {
                for nf in record.scope {
                    assert_eq!(snapshot.spends().get(&nf), Some(&record.lock_id));
                }
            }
            assert_eq!(snapshot.committed_swap_releases().count(), 0);
            let expected = if height == 1 {
                &mut expected_sealed
            } else {
                &mut expected_active
            };
            if let Some(bytes) = expected {
                assert_eq!(&record.encode().unwrap(), bytes);
            } else {
                *expected = Some(record.encode().unwrap());
            }
            let state_hash = snapshot.state_hash();
            drop(w);
            let w = open(
                &root,
                i,
                &genesis,
                WriterResourceLimits::default().max_journal_bytes,
            );
            assert_eq!(w.snapshot().unwrap().state_hash(), state_hash);
            assert_eq!(
                w.snapshot()
                    .unwrap()
                    .swap_record(&seal_id)
                    .unwrap()
                    .encode()
                    .unwrap(),
                record.encode().unwrap()
            );
            // Retrying committed bytes does not collect another fee or append leaves.
            commit(
                &w,
                block(height, if height == 1 { 100 } else { 120 }),
                &[entry.clone()],
            );
            assert_eq!(w.snapshot().unwrap().state_hash(), state_hash);
        }
        if height == 1 {
            let writers = (0..4)
                .map(|i| {
                    open(
                        &root,
                        i,
                        &genesis,
                        WriterResourceLimits::default().max_journal_bytes,
                    )
                })
                .collect::<Vec<_>>();
            let reports = writers[..3]
                .iter()
                .map(|w| w.swap_report(seal_id).unwrap().report)
                .collect();
            let fund = writers[0]
                .snapshot()
                .unwrap()
                .build_swap_funding(&crypto, block(2, 120), seal_id, reports, vec![])
                .unwrap()
                .encode_entry()
                .unwrap();
            write(&root, "fund.bin", &fund);
        }
    }
    // Mutate only the original test databases after exporting exact original
    // records. Keep guard/history untouched; never repair or regenerate them.
    for i in 0..4 {
        let w = open(
            &root,
            i,
            &genesis,
            WriterResourceLimits::default().max_journal_bytes,
        );
        let snapshot = w.snapshot().unwrap();
        let original = snapshot.swap_record(&seal_id).unwrap();
        let bytes = original.encode().unwrap();
        write(&root, &format!("original-active-record-{i}.bin"), &bytes);
        let claim = Control::Claim {
            lock_id: original.lock_id,
            secret: [7; 32],
        }
        .encode_entry()
        .unwrap();
        let refund = Control::Refund {
            lock_id: original.lock_id,
        }
        .encode_entry()
        .unwrap();
        assert!(
            snapshot
                .prepare_with_context(&crypto, block(3, 199), &[claim.clone()])
                .is_ok()
        );
        assert!(
            snapshot
                .prepare_with_context(&crypto, block(3, 300), &[refund.clone()])
                .is_ok()
        );
        drop(w);
        let store = Store::open_existing(&cfg(&root, i).database).unwrap();
        let persisted = swap_record(original).unwrap();
        assert_eq!(store.get("meta", &persisted.key).unwrap(), Some(bytes));
        let family = store.db.cf_handle("meta").unwrap();
        let mut batch = rocksdb::WriteBatch::default();
        if i == 0 {
            batch.delete_cf(family, &persisted.key);
        } else {
            let mut corrupt = original.clone();
            let branch_start = corrupt.lock.len() - 2 * cec_crypto::GENESIS_BYTES;
            if i == 1 {
                corrupt
                    .lock
                    .truncate(corrupt.lock.len() - cec_crypto::GENESIS_BYTES);
            }
            if i == 2 {
                let refund = corrupt.lock[branch_start + cec_crypto::GENESIS_BYTES..].to_vec();
                corrupt.lock[branch_start..branch_start + cec_crypto::GENESIS_BYTES]
                    .copy_from_slice(&refund);
            }
            if i == 3 {
                corrupt.lock[branch_start + 10] ^= 1;
            }
            let value = corrupt.encode().unwrap();
            write(&root, &format!("corrupt-active-record-{i}.bin"), &value);
            batch.put_cf(family, &persisted.key, value);
        }
        let mut options = rocksdb::WriteOptions::default();
        options.set_sync(true);
        store.db.write_opt(batch, &options).unwrap();
        drop(store);
        // Production open verifies the original guard against the exact DB
        // before exposing any writer API, so neither Fund nor Claim/Refund can
        // obtain authority from this damaged funded escrow after restart.
        for _ in 0..2 {
            let reopened =
                DurableWriter::open(cfg(&root, i), genesis.clone(), ProfileArtifacts::embedded());
            assert!(matches!(reopened, Err(StoreError::HistoryUnavailable)));
        }
        let store = Store::open_existing(&cfg(&root, i).database).unwrap();
        if i == 0 {
            assert!(store.get("meta", &persisted.key).unwrap().is_none());
        } else {
            assert_eq!(
                store.get("meta", &persisted.key).unwrap(),
                Some(fs::read(root.join(format!("corrupt-active-record-{i}.bin"))).unwrap())
            );
        }
        write(
            &root,
            &format!("blocked-terminal-{i}.bin"),
            if i < 2 { &claim } else { &refund },
        );
    }
    println!(
        "CEC16_20_COMPONENT_PASS seal_fund_sigkill=8 original_reopen=16 damaged_active_original_db=4 reopen_refusals=8 regenerated_artifacts=0 root={}",
        root.display()
    );
}
