//! Fault injection exists only in this test target; production has no fault flag.
#[path = "efficiency_phase2_tests.rs"]
mod efficiency_phase2_tests;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Point {
    BeforePrepare,
    AfterPrepare,
    AfterDatabase,
    AfterCommit,
    BeforeSign,
    AfterSign,
    BeforeReturn,
    BeforeCheckpointReturn,
}
#[derive(Clone, Copy, Debug)]
pub(crate) enum Action {
    Exit,
    Error,
}
#[derive(Clone, Copy, Debug)]
pub(crate) struct Fault {
    pub point: Point,
    pub action: Action,
    pub occurrence: usize,
    pub seen: usize,
}
use super::*;
use cec_core::{
    Id,
    certificate::{Certificate, Receipt, Vote},
    cj,
    wire::{Phase, put_bytes},
};
use cec_crypto::{
    FullViewingKey, NativeCrypto, PaymentOutput, ProfileArtifacts, Scope, SpendInput, SpendingKey,
    generate_spending_key,
};
use cec_ledger::{Ledger, NetworkDescriptor, generate_genesis};
use ed25519_dalek::{Signer, SigningKey};
use libp2p_identity::Keypair;
use serde_json::json;
use std::os::unix::{
    fs::{DirBuilderExt, PermissionsExt},
    process::ExitStatusExt,
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

fn run_directory(label: &str) -> PathBuf {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/p2-runs");
    fs::create_dir_all(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    let path = parent.join(format!(
        "{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    fs::write(path.join("RUN-SENTINEL.json"),br#"{"purpose":"CEC P2 bounded native storage tests","private_runtime":true,"disposable":false}"#).unwrap();
    path.canonicalize().unwrap()
}
fn cfg(root: &Path, index: usize) -> WriterConfig {
    WriterConfig {
        database: root.join(format!("db-{index}")),
        identity: root.join(format!("identity-{index}")),
    }
}
fn load_genesis(root: &Path) -> Ledger {
    let crypto = NativeCrypto::new();
    Ledger::initialize(
        &crypto,
        &fs::read(root.join("descriptor.json")).unwrap(),
        &fs::read(root.join("genesis.json")).unwrap(),
        &fs::read(root.join("genesis.bin")).unwrap(),
    )
    .unwrap()
}
fn open(root: &Path, index: usize, genesis: &Ledger) -> DurableWriter {
    let writer = DurableWriter::open(
        cfg(root, index),
        genesis.clone(),
        ProfileArtifacts::embedded(),
    )
    .unwrap();
    writer.enable_record_oracle();
    writer
}
fn must_vote(outcome: VoteOutcome) -> PendingVote {
    match outcome {
        VoteOutcome::Vote(v) => v,
        other => panic!("expected durable vote, got {other:?}"),
    }
}
fn certificate(ledger: &Ledger, phase: Phase, tx: Id, votes: &[Vote]) -> Vec<u8> {
    Certificate::collect(
        &ledger.context(),
        ledger.descriptor().roster(),
        phase,
        tx,
        votes,
    )
    .unwrap()
    .encode()
    .unwrap()
}
fn unsigned_fixture(root: &Path) -> (Ledger, Vec<ProvisionedIdentity>, Vec<u8>, Vec<u8>) {
    let (ledger, ids, mut payments) = payment_fixture(root, false);
    let conflicting = payments.pop().unwrap();
    let payment = payments.pop().unwrap();
    (ledger, ids, payment, conflicting)
}
fn payment_fixture(
    root: &Path,
    recovery: bool,
) -> (Ledger, Vec<ProvisionedIdentity>, Vec<Vec<u8>>) {
    let ids = (0..4)
        .map(|i| ProvisionedIdentity::provision(&cfg(root, i).identity).unwrap())
        .collect::<Vec<_>>();
    let members=ids.iter().map(|id|json!({"cec_public_key_hex":hex::encode(id.public_key()),"comet_public_key_hex":hex::encode(SigningKey::from_bytes(&rand_seed()).verifying_key().to_bytes()),"transport_peer_id":Keypair::generate_ed25519().public().to_peer_id().to_string()})).collect::<Vec<_>>();
    let raw=cj::encode(&json!({"schema_version":"cec-network-descriptor-v0","protocol_version":0,"epoch":0,"network_nonce_hex":hex::encode(rand_seed()),"mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),"roster":members,"fixed_fee_atomic":"1","consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":65536,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64}})).unwrap();
    let raw = if recovery {
        let mut value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        value["schema_version"] = json!("cec-network-descriptor-v1");
        value["recovery_contract"] = json!("cec-safe-contention-recovery-v1");
        cj::encode(&value).unwrap()
    } else {
        raw
    };
    let descriptor = NetworkDescriptor::parse(&raw).unwrap();
    let challenge = rand_seed();
    let proofs = ids
        .iter()
        .map(|id| id.prove_possession(challenge).unwrap())
        .collect::<Vec<_>>();
    descriptor
        .roster()
        .verify_possession(challenge, &proofs)
        .unwrap();
    let crypto = NativeCrypto::checked_new().unwrap();
    let keys = (0..4).map(|_| generate_spending_key()).collect::<Vec<_>>();
    let views = keys.iter().map(FullViewingKey::from).collect::<Vec<_>>();
    let outputs = views
        .iter()
        .map(|v| PaymentOutput::new(v.address_at(0u32, Scope::External), 100))
        .collect::<Vec<_>>();
    let artifacts = generate_genesis(&crypto, &descriptor, &outputs).unwrap();
    let ledger =
        Ledger::initialize(&crypto, &raw, &artifacts.metadata, &artifacts.bundles).unwrap();
    let spend = |i: usize| {
        let note = ledger.genesis_entries()[i / 2]
            .trial_decrypt(&views[i].to_ivk(Scope::External))
            .remove(0);
        SpendInput {
            spending_key: SpendingKey::from_bytes(*keys[i].to_bytes()).unwrap(),
            note: note.note,
            path: ledger
                .tree()
                .witness((i / 2 * 2 + note.action_index) as u64)
                .unwrap(),
        }
    };
    let destination =
        FullViewingKey::from(&generate_spending_key()).address_at(0u32, Scope::External);
    let payment_t = crypto
        .build_payment(
            &ledger.payment_context(),
            &[spend(0), spend(1)],
            &[PaymentOutput::new(destination, 199)],
            ledger.tree().root(),
        )
        .unwrap();
    let payment_u = crypto
        .build_payment(
            &ledger.payment_context(),
            &[spend(0), spend(2)],
            &[PaymentOutput::new(destination, 199)],
            ledger.tree().root(),
        )
        .unwrap();
    let mut payments = vec![payment_t, payment_u];
    if recovery {
        payments.push(
            crypto
                .build_recovery_payment(
                    &ledger.payment_context(),
                    &[spend(0), spend(1)],
                    &[PaymentOutput::new(destination, 199)],
                    ledger.tree().root(),
                )
                .unwrap(),
        );
        payments.push(
            crypto
                .build_payment(
                    &ledger.payment_context(),
                    &[spend(2), spend(3)],
                    &[PaymentOutput::new(destination, 199)],
                    ledger.tree().root(),
                )
                .unwrap(),
        );
    }
    fs::write(root.join("descriptor.json"), raw).unwrap();
    fs::write(root.join("genesis.json"), artifacts.metadata).unwrap();
    fs::write(root.join("genesis.bin"), artifacts.bundles).unwrap();
    (ledger, ids, payments)
}
fn rand_seed() -> [u8; 32] {
    use rand_core::RngCore;
    let mut b = [0; 32];
    rand_core::OsRng.fill_bytes(&mut b);
    b
}

fn assert_no_publication_growth(writer: &DurableWriter, before: &serde_json::Value, image: Id) {
    let after = writer.publication_retry_evidence();
    for key in [
        "sequence",
        "guard_bytes",
        "publication_events",
        "signed_events",
        "committed_sync_batches",
    ] {
        assert_eq!(before[key], after[key], "retry changed {key}");
    }
    for key in ["persist_state_clone_calls", "durable_records_emitted"] {
        assert_eq!(
            before["writer_metrics"]["counters"][key],
            after["writer_metrics"]["counters"][key]
        );
    }
    for key in ["guard_prepare", "database_write", "guard_commit"] {
        assert_eq!(
            before["writer_metrics"]["timings"][key]["calls"],
            after["writer_metrics"]["timings"][key]["calls"]
        );
    }
    assert_eq!(writer.evidence_image_hash().unwrap(), image);
}

/// Matched baseline/candidate measurement with real proofs, signatures and
/// WAL+sync stores. Fixture/proof generation is outside the timed requests.
#[test]
#[ignore = "bounded genuine proofs and disposable synchronous durable stores"]
fn native_exact_publication_retry_measurement() {
    let root = run_directory("efficiency-publication");
    println!("EFFICIENCY_PUBLICATION_RUN {}", root.display());
    let (genesis, payment, rc, alternative) =
        if let Some(source) = std::env::var_os("CEC_EFFICIENCY_PUBLICATION_SOURCE") {
            let source = PathBuf::from(source);
            for name in [
                "descriptor.json",
                "genesis.json",
                "genesis.bin",
                "payment.bin",
                "reserve.rc",
                "alternative.rc",
            ] {
                fs::copy(source.join(name), root.join(name)).unwrap();
            }
            copy_directory(&source.join("db-0"), &root.join("db-0"));
            copy_directory(&source.join("identity-0"), &root.join("identity-0"));
            (
                load_genesis(&root),
                fs::read(root.join("payment.bin")).unwrap(),
                fs::read(root.join("reserve.rc")).unwrap(),
                fs::read(root.join("alternative.rc")).unwrap(),
            )
        } else {
            let (genesis, identities, payment, _) = unsigned_fixture(&root);
            let writers = identities
                .into_iter()
                .enumerate()
                .map(|(i, identity)| {
                    DurableWriter::create(
                        cfg(&root, i),
                        identity,
                        genesis.clone(),
                        ProfileArtifacts::embedded(),
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>();
            let reserves = writers
                .iter()
                .map(|writer| must_vote(writer.reserve(&payment).unwrap()).vote)
                .collect::<Vec<_>>();
            let tx = cec_crypto::transaction_id(&payment);
            let rc = certificate(&genesis, Phase::Reserve, tx, &reserves[..3]);
            let alternative = certificate(&genesis, Phase::Reserve, tx, &reserves[1..]);
            drop(writers);
            fs::write(root.join("payment.bin"), &payment).unwrap();
            fs::write(root.join("reserve.rc"), &rc).unwrap();
            fs::write(root.join("alternative.rc"), &alternative).unwrap();
            let fixture = root.join("matched-initial");
            fs::DirBuilder::new().mode(0o700).create(&fixture).unwrap();
            for name in [
                "descriptor.json",
                "genesis.json",
                "genesis.bin",
                "payment.bin",
                "reserve.rc",
                "alternative.rc",
            ] {
                fs::copy(root.join(name), fixture.join(name)).unwrap();
            }
            copy_directory(&root.join("db-0"), &fixture.join("db-0"));
            copy_directory(&root.join("identity-0"), &fixture.join("identity-0"));
            println!(
                "EFFICIENCY_PUBLICATION_MATCHED_SOURCE {}",
                fixture.display()
            );
            (genesis, payment, rc, alternative)
        };
    assert_ne!(rc, alternative);
    let writer = open(&root, 0, &genesis);
    assert_eq!(
        writer.publication_retry_evidence()["writer_metrics"]["enabled"],
        true,
        "measurement requires CEC_P1_METRICS=1"
    );
    let before = writer.publication_retry_evidence();
    let started = Instant::now();
    let published = must_vote(writer.publish(&payment, &rc).unwrap());
    println!(
        "EFFICIENCY_PUBLICATION {}",
        json!({
            "stage": "first", "elapsed_ns": started.elapsed().as_nanos(),
            "before": before, "after": writer.publication_retry_evidence(),
        })
    );
    assert!(!published.delivered);
    let before = writer.publication_retry_evidence();
    let image = writer.evidence_image_hash().unwrap();
    // One explicit unmeasured warm-up precedes the per-request samples.
    assert_eq!(must_vote(writer.publish(&payment, &rc).unwrap()), published);
    assert_no_publication_growth(&writer, &before, image);
    for retries in [1, 10, 100] {
        let before = writer.publication_retry_evidence();
        let image = writer.evidence_image_hash().unwrap();
        let mut samples = Vec::new();
        for _ in 0..retries {
            let started = Instant::now();
            let retried = must_vote(writer.publish(&payment, &rc).unwrap());
            samples.push(started.elapsed().as_nanos());
            assert_eq!(retried, published);
        }
        println!(
            "EFFICIENCY_PUBLICATION {}",
            json!({
                "stage": "warm_retries", "retries": retries, "samples_ns": samples,
                "before": before, "after": writer.publication_retry_evidence(),
            })
        );
        assert_no_publication_growth(&writer, &before, image);
    }
    exercise_completed_publication_retries(
        &root,
        genesis,
        writer,
        &payment,
        &rc,
        &alternative,
        published,
    );
}

fn exercise_completed_publication_retries(
    root: &Path,
    genesis: Ledger,
    writer: DurableWriter,
    payment: &[u8],
    rc: &[u8],
    alternative: &[u8],
    published: PendingVote,
) {
    let tx = cec_crypto::transaction_id(payment);
    let before = writer.publication_retry_evidence();
    let image = writer.evidence_image_hash().unwrap();
    let barrier = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        let barrier = &barrier;
        let threads = (0..8)
            .map(|_| {
                let writer = &writer;
                let payment = &payment;
                let rc = &rc;
                scope.spawn(move || {
                    barrier.wait();
                    must_vote(writer.publish(payment, rc).unwrap())
                })
            })
            .collect::<Vec<_>>();
        for thread in threads {
            assert_eq!(thread.join().unwrap(), published);
        }
    });
    assert_no_publication_growth(&writer, &before, image);
    // Different valid RC bytes are legitimate retained evidence.
    let before = writer.publication_retry_evidence();
    assert_eq!(
        must_vote(writer.publish(&payment, &alternative).unwrap()),
        published
    );
    assert_eq!(
        writer.status().unwrap().durable_sequence,
        before["sequence"].as_u64().unwrap() + 1
    );
    let after = writer.publication_retry_evidence();
    assert_eq!(
        after["publication_events"].as_u64().unwrap(),
        before["publication_events"].as_u64().unwrap() + 1
    );
    assert_eq!(after["signed_events"], before["signed_events"]);
    let before = writer.publication_retry_evidence();
    let image = writer.evidence_image_hash().unwrap();
    for _ in 0..2 {
        assert_eq!(
            must_vote(writer.publish(payment, alternative).unwrap()),
            published
        );
    }
    assert_no_publication_growth(&writer, &before, image);
    assert!(
        writer
            .artifacts(ArtifactKind::ReservationCertificate, tx, 8)
            .unwrap()
            .iter()
            .any(|bytes| bytes == alternative)
    );
    writer.mark_delivered(published.id).unwrap();
    let before = writer.publication_retry_evidence();
    let image = writer.evidence_image_hash().unwrap();
    let delivered = must_vote(writer.publish(&payment, &rc).unwrap());
    assert!(delivered.delivered);
    assert_eq!(delivered.vote, published.vote);
    assert_eq!(delivered.id, published.id);
    assert_no_publication_growth(&writer, &before, image);
    let index_before = writer.publication_index_snapshot();
    drop(writer);
    let started = Instant::now();
    let writer = open(&root, 0, &genesis);
    let reopen_ns = started.elapsed().as_nanos();
    assert_eq!(writer.publication_index_snapshot(), index_before);
    let before = writer.publication_retry_evidence();
    let image = writer.evidence_image_hash().unwrap();
    let started = Instant::now();
    assert_eq!(must_vote(writer.publish(&payment, &rc).unwrap()), delivered);
    println!(
        "EFFICIENCY_PUBLICATION {}",
        json!({
            "stage": "reopened_retry", "reopen_ns": reopen_ns,
            "elapsed_ns": started.elapsed().as_nanos(),
            "before": before, "after": writer.publication_retry_evidence(),
        })
    );
    assert_no_publication_growth(&writer, &before, image);
    drop(writer);
    // Separately test a full pending-vote allowance without changing the
    // resources of the matched reopen measurement above.
    let writer = DurableWriter::open_with_limits(
        cfg(&root, 0),
        genesis.clone(),
        ProfileArtifacts::embedded(),
        WriterResourceLimits {
            max_pending_votes: 1,
            ..WriterResourceLimits::default()
        },
    )
    .unwrap();
    writer.enable_record_oracle();
    assert_eq!(writer.pending_votes().unwrap().len(), 1);
    let before = writer.publication_retry_evidence();
    let image = writer.evidence_image_hash().unwrap();
    assert_eq!(must_vote(writer.publish(&payment, &rc).unwrap()), delivered);
    assert_no_publication_growth(&writer, &before, image);
    // A failed return leaves persistence complete but poisons this live writer;
    // subsequent exact retries must still respect the existing failure gate.
    writer.inject(injected(Point::BeforeReturn, Action::Error, 1));
    assert!(writer.publish(&payment, &rc).is_err());
    assert!(matches!(
        writer.publish(&payment, &rc),
        Err(StoreError::SigningHalted)
    ));
    assert_no_publication_growth(&writer, &before, image);
}
fn injected(point: Point, action: Action, occurrence: usize) -> Fault {
    Fault {
        point,
        action,
        occurrence,
        seen: 0,
    }
}
fn point_name(point: Point) -> &'static str {
    match point {
        Point::BeforePrepare => "before_prepare",
        Point::AfterPrepare => "after_prepare",
        Point::AfterDatabase => "after_database",
        Point::AfterCommit => "after_commit",
        Point::BeforeSign => "before_sign",
        Point::AfterSign => "after_sign",
        Point::BeforeReturn => "before_return",
        Point::BeforeCheckpointReturn => "before_checkpoint_return",
    }
}
fn parse_point(raw: &str) -> Point {
    [
        Point::BeforePrepare,
        Point::AfterPrepare,
        Point::AfterDatabase,
        Point::AfterCommit,
        Point::BeforeSign,
        Point::AfterSign,
        Point::BeforeReturn,
        Point::BeforeCheckpointReturn,
    ]
    .into_iter()
    .find(|p| point_name(*p) == raw)
    .unwrap()
}
fn snapshot_evidence(root: &Path, label: &str, writer: &DurableWriter) {
    use std::io::Write;
    let status = writer.status().unwrap();
    let head = writer.committed_head().unwrap();
    let record = json!({"label":label,"database_image_sha256":hex::encode(writer.evidence_image_hash().unwrap()),"durable_sequence":status.durable_sequence,"reserve_count":status.reserve_count,"reserve_budget":status.reserve_budget,"signing_halted":status.signing_halted,"height":head.height,"state_hash_hex":hex::encode(head.state_hash),"durable_pending_vote_bytes_hex":writer.pending_votes().unwrap().iter().map(|v|hex::encode(v.vote.encode())).collect::<Vec<_>>()});
    let mut file = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(root.join("public-durability-trace.jsonl"))
        .unwrap();
    writeln!(&mut file, "{}", serde_json::to_string(&record).unwrap()).unwrap();
    file.sync_all().unwrap();
}
fn crash(root: &Path, index: usize, operation: &str, point: Point, occurrence: usize) {
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "tests::crash_child", "--nocapture"])
        .env("CEC_TEST_CRASH_ROOT", root)
        .env("CEC_TEST_CRASH_INDEX", index.to_string())
        .env("CEC_TEST_CRASH_OPERATION", operation)
        .env("CEC_TEST_CRASH_POINT", point_name(point))
        .env("CEC_TEST_CRASH_OCCURRENCE", occurrence.to_string())
        .env("RAYON_NUM_THREADS", "2")
        .stdin(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if start.elapsed() > Duration::from_secs(120) {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("bounded crash child exceeded120s");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(
        status.signal(),
        Some(9),
        "crash point {} occurrence {} not reached",
        point_name(point),
        occurrence
    );
    {
        let recovered = open(root, index, &load_genesis(root));
        snapshot_evidence(
            root,
            &format!("{operation}:{index}:{}:{occurrence}", point_name(point)),
            &recovered,
        );
    }
    println!(
        "P2_CRASH operation={} validator={} point={} occurrence={} PASS",
        operation,
        index,
        point_name(point),
        occurrence
    );
}
#[test]
#[ignore = "child-only actual process crash; invoked by native storage harness"]
fn crash_child() {
    let root = PathBuf::from(std::env::var_os("CEC_TEST_CRASH_ROOT").expect("child harness root"));
    let point = parse_point(&std::env::var("CEC_TEST_CRASH_POINT").unwrap());
    let occurrence = std::env::var("CEC_TEST_CRASH_OCCURRENCE")
        .unwrap()
        .parse()
        .unwrap();
    let index = std::env::var("CEC_TEST_CRASH_INDEX")
        .unwrap()
        .parse()
        .unwrap();
    let ledger = load_genesis(&root);
    let writer = open(&root, index, &ledger);
    let operation = std::env::var("CEC_TEST_CRASH_OPERATION").unwrap();
    if operation == "after_send" || operation == "after_ack" {
        use std::io::Write;
        let vote = must_vote(
            writer
                .publish(
                    &fs::read(root.join("winner.bin")).unwrap(),
                    &fs::read(root.join("winner.rc")).unwrap(),
                )
                .unwrap(),
        );
        let mut outgoing =
            fs::File::create(root.join(format!("public-outgoing-{operation}-{index}.bin")))
                .unwrap();
        outgoing.write_all(&vote.vote.encode()).unwrap();
        outgoing.sync_all().unwrap();
        assert!(
            writer
                .artifacts(ArtifactKind::PublishVote, vote.vote.tx, 1)
                .unwrap()
                .contains(&vote.vote.encode())
        );
        if operation == "after_ack" {
            writer.mark_delivered(vote.id).unwrap();
        }
        let _ = std::process::Command::new("/bin/kill")
            .args(["-KILL", &std::process::id().to_string()])
            .status();
    } else {
        writer.inject(injected(point, Action::Exit, occurrence));
        if operation == "reserve" {
            let _ = writer.reserve(&fs::read(root.join("winner.bin")).unwrap());
        } else if operation == "recover" {
            let _ = writer.recover(&fs::read(root.join("recovery.bin")).unwrap());
        } else if operation == "publish" {
            let _ = writer.publish(
                &fs::read(root.join("winner.bin")).unwrap(),
                &fs::read(root.join("winner.rc")).unwrap(),
            );
        } else {
            let record = writer
                .prepare_checkpoint(1, &[fs::read(root.join("winner.entry")).unwrap()], [71; 32])
                .unwrap();
            let _ = writer.commit_checkpoint(1, record.input_hash);
        }
    }
    panic!("configured crash was not reached");
}
#[test]
fn owner_only_fresh_identity_and_bounded_codec() {
    let root = run_directory("identity");
    let identity = ProvisionedIdentity::provision(&root.join("identity")).unwrap();
    assert!(ProvisionedIdentity::provision(identity.directory()).is_err());
    let resumed = ProvisionedIdentity::open_unbound(identity.directory()).unwrap();
    assert_eq!(identity.public_key(), resumed.public_key());
    let challenge = rand_seed();
    let proof = identity.prove_possession(challenge).unwrap();
    cec_core::certificate::Roster::from_keys(&[identity.public_key()])
        .unwrap()
        .verify_possession(challenge, &[proof])
        .unwrap();
    let key = identity.directory().join("cec-signing-key.bin");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(ProvisionedIdentity::open_unbound(identity.directory()).is_err());
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let records = vec![codec::Record::new("reserve_history", [1; 32], [2; 32])];
    let encoded = codec::encode_records(&records).unwrap();
    assert_eq!(codec::decode_records(&encoded).unwrap(), records);
    for n in 0..encoded.len() {
        assert!(codec::decode_records(&encoded[..n]).is_err());
    }
    assert!(codec::decode_records(&[1, 255, 255, 255, 255]).is_err());
    assert_eq!(
        cec_core::protocol::reserve_budget((1u64 << 32) - 7, 4).unwrap(),
        0
    );
    assert_eq!(
        cec_core::protocol::reserve_budget((1u64 << 32) - 8, 4).unwrap(),
        1
    );
}

#[test]
#[ignore = "genuine native payments and four durable signing stores"]
fn native_publication_availability_before_final_receipt() {
    let root = run_directory("publication-availability");
    let (genesis, identities, payment, conflicting) = unsigned_fixture(&root);
    let mut writers = identities
        .into_iter()
        .enumerate()
        .map(|(i, identity)| {
            DurableWriter::create(
                cfg(&root, i),
                identity,
                genesis.clone(),
                ProfileArtifacts::embedded(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let tx = cec_crypto::transaction_id(&payment);
    for writer in &writers {
        assert!(
            writer
                .pending_publications(None, 8)
                .unwrap()
                .entries
                .is_empty()
        );
        assert!(matches!(
            writer.pending_publications(None, 0),
            Err(StoreError::Limit)
        ));
        assert!(matches!(
            writer.pending_publications(None, 65),
            Err(StoreError::Limit)
        ));
    }
    let reserves = writers[..3]
        .iter()
        .map(|w| must_vote(w.reserve(&payment).unwrap()).vote)
        .collect::<Vec<_>>();
    let rc = certificate(&genesis, Phase::Reserve, tx, &reserves);
    for writer in &writers {
        assert!(
            writer
                .pending_publications(None, 8)
                .unwrap()
                .entries
                .is_empty()
        );
    }
    let published = must_vote(writers[0].publish(&payment, &rc).unwrap());
    let before = writers[0].evidence_image_hash().unwrap();
    let page = writers[0].pending_publications(None, 1).unwrap();
    assert_eq!(page.next, None);
    assert_eq!(
        page.entries,
        vec![PublicationArtifact {
            tx,
            payment: payment.clone(),
            reservation_certificate: rc.clone(),
        }]
    );
    assert_eq!(writers[0].evidence_image_hash().unwrap(), before);
    assert!(
        writers[0]
            .artifacts(ArtifactKind::Receipt, tx, 1)
            .unwrap()
            .is_empty()
    );
    assert!(
        writers[0]
            .pending_publications(Some(tx), 1)
            .unwrap()
            .entries
            .is_empty()
    );
    assert!(
        writers[0]
            .pending_publications(Some([255; 32]), 1)
            .unwrap()
            .entries
            .is_empty()
    );
    writers[0].mark_delivered(published.id).unwrap();
    assert_eq!(writers[0].pending_publications(None, 8).unwrap(), page);
    // A retained exact vote is eligible independently of its response-delivery
    // marker and remains eligible after a real close/reopen with the same history.
    drop(writers.remove(0));
    writers.insert(0, open(&root, 0, &genesis));
    assert_eq!(writers[0].pending_publications(None, 8).unwrap(), page);

    // A durable unsigned publication intent is insufficient. Inject the actual
    // existing test-only failure before signature construction, then reopen.
    must_vote(writers[3].reserve(&conflicting).unwrap());
    writers[3].inject(injected(Point::BeforeSign, Action::Error, 1));
    assert!(writers[3].publish(&payment, &rc).is_err());
    assert!(matches!(
        writers[3].pending_publications(None, 8),
        Err(StoreError::SigningHalted)
    ));
    drop(writers.pop().unwrap());
    writers.push(open(&root, 3, &genesis));
    assert!(
        writers[3]
            .pending_publications(None, 8)
            .unwrap()
            .entries
            .is_empty()
    );
    assert!(
        writers[3]
            .artifacts(ArtifactKind::PublishVote, tx, 1)
            .unwrap()
            .is_empty()
    );
    let before_resume = writers[3].evidence_image_hash().unwrap();
    assert!(
        writers[3]
            .pending_publications(None, 8)
            .unwrap()
            .entries
            .is_empty()
    );
    assert_eq!(writers[3].evidence_image_hash().unwrap(), before_resume);
    writers[3].resume_pending_votes().unwrap();
    assert_eq!(writers[3].pending_publications(None, 8).unwrap(), page);
    let conflicting_id = cec_crypto::transaction_id(&conflicting);
    let checked = NativeCrypto::new()
        .verify_payment(
            &conflicting,
            &genesis.payment_context(),
            genesis.accepted_roots(),
        )
        .unwrap();
    for nf in checked.nullifiers() {
        assert_eq!(
            writers[3].artifact("reserve_history", nf).unwrap(),
            Some(conflicting_id.to_vec())
        );
    }

    let published_votes = writers[..3]
        .iter()
        .map(|w| must_vote(w.publish(&payment, &rc).unwrap()).vote)
        .collect::<Vec<_>>();
    let pc = certificate(&genesis, Phase::Publish, tx, &published_votes);
    let receipt = Receipt::encode(
        &payment,
        &Certificate::decode(&rc, genesis.descriptor().roster()).unwrap(),
        &Certificate::decode(&pc, genesis.descriptor().roster()).unwrap(),
    )
    .unwrap();
    writers[0].learn_receipt(&receipt).unwrap();
    assert!(
        writers[0]
            .pending_publications(None, 8)
            .unwrap()
            .entries
            .is_empty()
    );
    assert!(
        !writers[1]
            .pending_publications(None, 8)
            .unwrap()
            .entries
            .is_empty()
    );
    let mut entry = Vec::new();
    put_bytes(&mut entry, &receipt).unwrap();
    let staged = writers[1]
        .prepare_checkpoint(1, &[entry], [0x47; 32])
        .unwrap();
    let roots = [genesis.root(), staged.root, [0xff; 32]];
    let initial_sequence = writers[1].status().unwrap().durable_sequence;
    let (before_head, before_membership) = writers[1].committed_anchor_membership(&roots).unwrap();
    assert_eq!(before_head.height, 0);
    assert_eq!(before_membership, vec![true, false, false]);
    assert!(matches!(
        writers[1].committed_anchor_membership(&[[0; 32]; 33]),
        Err(StoreError::Limit)
    ));
    assert_eq!(
        writers[1].status().unwrap().durable_sequence,
        initial_sequence
    );
    // A merely staged checkpoint is not committed inclusion. It must not
    // suppress availability of the still-unapplied retained publication.
    assert!(
        !writers[1]
            .pending_publications(None, 8)
            .unwrap()
            .entries
            .is_empty()
    );
    writers[1].commit_checkpoint(1, staged.input_hash).unwrap();
    let committed_sequence = writers[1].status().unwrap().durable_sequence;
    let (after_head, after_membership) = writers[1].committed_anchor_membership(&roots).unwrap();
    assert_eq!(after_head, writers[1].committed_head().unwrap());
    assert_eq!(after_membership, vec![true, true, false]);
    assert_eq!(
        writers[1].status().unwrap().durable_sequence,
        committed_sequence
    );
    assert!(
        writers[1]
            .pending_publications(None, 8)
            .unwrap()
            .entries
            .is_empty()
    );
    assert!(
        !writers[1]
            .artifacts(ArtifactKind::PublishVote, tx, 1)
            .unwrap()
            .is_empty()
    );
    assert!(
        !writers[1]
            .artifacts(ArtifactKind::ReservationCertificate, tx, 1)
            .unwrap()
            .is_empty()
    );
    println!(
        "PUBLICATION_AVAILABILITY PASS: empty/reserve-only exclusions; exact durable T/RC before PC; no read mutation; response delivery and reopen; unsigned/failure refusal; resumed intent; immutable conflicting reservation; receipt and committed suppression; staged inclusion remains pending"
    );
}
/// Adversarial signatures exist only in the test binary. Some contradiction
/// cases deliberately exceed f to test fail-closed evidence handling.
fn adversarial_certificate(
    root: &Path,
    ledger: &Ledger,
    payment: &[u8],
    phase: Phase,
    indices: &[usize],
) -> Vec<u8> {
    let tx = cec_crypto::transaction_id(payment);
    let votes = indices
        .iter()
        .map(|&i| Vote {
            phase,
            tx,
            signer: i as u32,
            signature: crate::identity::load_key(&cfg(root, i).identity)
                .unwrap()
                .sign(&ledger.context().statement(phase, tx))
                .to_bytes(),
        })
        .collect::<Vec<_>>();
    certificate(ledger, phase, tx, &votes)
}
fn copy_directory(source: &Path, destination: &Path) {
    assert!(
        source.starts_with(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../.local")
                .canonicalize()
                .unwrap()
        )
    );
    assert!(!destination.exists());
    fs::DirBuilder::new()
        .mode(0o700)
        .create(destination)
        .unwrap();
    for item in fs::read_dir(source).unwrap() {
        let item = item.unwrap();
        assert!(!item.file_type().unwrap().is_symlink());
        if item.file_type().unwrap().is_dir() {
            copy_directory(&item.path(), &destination.join(item.file_name()));
        } else {
            fs::copy(item.path(), destination.join(item.file_name())).unwrap();
        }
    }
}
#[test]
#[ignore = "bounded actual native proofs, real disk, restart, concurrency and child crash suite"]
fn native_durable_writer_lifecycle() {
    let started = Instant::now();
    let root = run_directory("native");
    println!("P2_RUN {}", root.display());
    let (genesis, identities, t, u) = unsigned_fixture(&root);
    let mut writers = identities
        .into_iter()
        .enumerate()
        .map(|(i, id)| {
            Some(Arc::new(
                DurableWriter::create(
                    cfg(&root, i),
                    id,
                    genesis.clone(),
                    ProfileArtifacts::embedded(),
                )
                .unwrap(),
            ))
        })
        .collect::<Vec<_>>();
    for writer in &writers {
        writer.as_ref().unwrap().enable_record_oracle();
    }
    assert!(
        DurableWriter::open(cfg(&root, 0), genesis.clone(), ProfileArtifacts::embedded()).is_err()
    );
    assert!(ProvisionedIdentity::open_unbound(&cfg(&root, 0).identity).is_err());
    let w0 = writers[0].as_ref().unwrap().clone();
    let barrier = Arc::new(std::sync::Barrier::new(12));
    let threads = (0..12)
        .map(|i| {
            let w = w0.clone();
            let b = barrier.clone();
            let payment = if i % 2 == 0 { t.clone() } else { u.clone() };
            std::thread::spawn(move || {
                b.wait();
                (cec_crypto::transaction_id(&payment), w.reserve(&payment))
            })
        })
        .collect::<Vec<_>>();
    let results = threads
        .into_iter()
        .map(|t| t.join().unwrap())
        .collect::<Vec<_>>();
    let successful = results
        .iter()
        .filter_map(|(id, r)| r.as_ref().ok().map(|v| (*id, v)))
        .collect::<Vec<_>>();
    assert_eq!(successful.len(), 6);
    let winner_id = successful[0].0;
    assert!(successful.iter().all(|(id, _)| *id == winner_id));
    let (winner, loser) = if winner_id == cec_crypto::transaction_id(&t) {
        (t, u)
    } else {
        (u, t)
    };
    let reserve0 = must_vote(w0.reserve(&winner).unwrap());
    assert_eq!(w0.status().unwrap().reserve_count, 1);
    let crypto = NativeCrypto::new();
    let wp = crypto
        .verify_payment(
            &winner,
            &genesis.payment_context(),
            genesis.accepted_roots(),
        )
        .unwrap();
    let lp = crypto
        .verify_payment(&loser, &genesis.payment_context(), genesis.accepted_roots())
        .unwrap();
    for nf in wp.nullifiers() {
        assert_eq!(
            w0.artifact("reserve_history", nf).unwrap(),
            Some(winner_id.to_vec())
        );
    }
    for nf in lp
        .nullifiers()
        .iter()
        .filter(|nf| !wp.nullifiers().contains(nf))
    {
        assert_eq!(w0.artifact("reserve_history", nf).unwrap(), None);
    }
    let reserve1 = must_vote(writers[1].as_ref().unwrap().reserve(&winner).unwrap());
    // The reservation lifecycle is exercised separately from publication:
    // after a crash, both inputs/counter/intent are present together or absent.
    fs::write(root.join("winner.bin"), &winner).unwrap();
    writers[2] = None;
    crash(&root, 2, "reserve", Point::BeforePrepare, 1);
    {
        let recovered = open(&root, 2, &genesis);
        assert_eq!(recovered.status().unwrap().reserve_count, 0);
        assert!(recovered.pending_votes().unwrap().is_empty());
        for nf in wp.nullifiers() {
            assert_eq!(recovered.artifact("reserve_history", nf).unwrap(), None);
        }
    }
    wal_fault(&root, 2, "reserve", "tear");
    for point in [Point::BeforeSign, Point::AfterSign] {
        crash(&root, 2, "reserve", point, 1);
        let recovered = open(&root, 2, &genesis);
        assert_eq!(recovered.status().unwrap().reserve_count, 1);
        assert!(recovered.pending_votes().unwrap().is_empty());
        for nf in wp.nullifiers() {
            assert_eq!(
                recovered.artifact("reserve_history", nf).unwrap(),
                Some(winner_id.to_vec())
            );
        }
        assert!(matches!(
            recovered.reserve(&loser),
            Err(StoreError::Core(cec_core::Error::ReservationConflict))
        ));
    }
    // Since the intent already exists, occurrence 1 is the signature/outbox
    // batch. Restart completes exactly that prepared record without re-signing.
    crash(&root, 2, "reserve", Point::AfterPrepare, 1);
    crash(&root, 2, "reserve", Point::BeforeReturn, 1);
    writers[2] = Some(Arc::new(open(&root, 2, &genesis)));
    let reserve2 = must_vote(writers[2].as_ref().unwrap().reserve(&winner).unwrap());
    assert_eq!(
        writers[2].as_ref().unwrap().status().unwrap().reserve_count,
        1
    );
    assert_eq!(
        writers[2].as_ref().unwrap().pending_votes().unwrap(),
        vec![reserve2.clone()]
    );
    println!("P2_RESERVE_CRASH_ATOMIC_HISTORY_COUNTER_INTENT PASS");
    let deferred = writers[3]
        .as_ref()
        .unwrap()
        .deferred_reserve(&winner)
        .unwrap();
    let partial = must_vote(writers[3].as_ref().unwrap().reserve(&loser).unwrap());
    assert!(matches!(
        writers[3]
            .as_ref()
            .unwrap()
            .complete_deferred_reserve(deferred),
        Err(StoreError::Core(cec_core::Error::ReservationConflict))
    ));
    assert_eq!(
        writers[3].as_ref().unwrap().status().unwrap().reserve_count,
        1
    );
    println!("P2_NATIVE_DEFERRED_PROOF_WRITER_RECHECK PASS");

    let rc = certificate(
        &genesis,
        Phase::Reserve,
        winner_id,
        &[
            reserve0.vote.clone(),
            reserve1.vote.clone(),
            reserve2.vote.clone(),
        ],
    );
    fs::write(root.join("winner.bin"), &winner).unwrap();
    fs::write(root.join("winner.rc"), &rc).unwrap();
    let before = w0.status().unwrap().durable_sequence;
    let mut bad = winner.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let bad_rc = adversarial_certificate(&root, &genesis, &bad, Phase::Reserve, &[0, 1, 2]);
    assert!(w0.publish(&bad, &bad_rc).is_err());
    assert!(w0.reserve(&bad).is_err());
    let mut trailing = rc.clone();
    trailing.push(0);
    assert!(w0.publish(&winner, &trailing).is_err());
    let other_rc = adversarial_certificate(&root, &genesis, &loser, Phase::Reserve, &[0, 1, 2]);
    assert!(w0.publish(&winner, &other_rc).is_err());
    assert_eq!(w0.status().unwrap().durable_sequence, before);
    println!("P2_NATIVE_ATOMIC_CONCURRENCY_AND_INVALID_REJECTION PASS");
    // Retain an old closed DB snapshot, then perform a newer durable operation.
    drop(w0);
    writers[0] = None;
    let stale = root.join("old-db-0");
    copy_directory(&cfg(&root, 0).database, &stale);
    writers[0] = Some(Arc::new(open(&root, 0, &genesis)));
    let original = must_vote(writers[0].as_ref().unwrap().reserve(&winner).unwrap());
    assert_eq!(original, reserve0);
    writers[0]
        .as_ref()
        .unwrap()
        .mark_delivered(original.id)
        .unwrap();
    writers[0] = None;
    let current = root.join("current-db-0");
    fs::rename(&cfg(&root, 0).database, &current).unwrap();
    copy_directory(&stale, &cfg(&root, 0).database);
    assert!(matches!(
        DurableWriter::open(cfg(&root, 0), genesis.clone(), ProfileArtifacts::embedded()),
        Err(StoreError::HistoryUnavailable)
    ));
    fs::rename(&cfg(&root, 0).database, root.join("rejected-stale-db-0")).unwrap();
    fs::rename(&current, &cfg(&root, 0).database).unwrap();
    // Missing DB is not reconstructed from public genesis or guard records.
    fs::rename(&cfg(&root, 0).database, &current).unwrap();
    assert!(matches!(
        DurableWriter::open(cfg(&root, 0), genesis.clone(), ProfileArtifacts::embedded()),
        Err(StoreError::HistoryUnavailable)
    ));
    fs::rename(&current, &cfg(&root, 0).database).unwrap();
    // Restore only the exact corrupted record after each fail-closed probe.
    for (family, key, value) in [
        ("reserve_history", wp.nullifiers()[0].to_vec(), vec![0; 32]),
        (
            "meta",
            b"reserve_count".to_vec(),
            999u64.to_le_bytes().to_vec(),
        ),
        ("outbox", reserve0.id.to_be_bytes().to_vec(), vec![0; 103]),
    ] {
        let mut raw = Store::open_existing(&cfg(&root, 0).database).unwrap();
        let old = raw.get(family, &key).unwrap().unwrap();
        raw.write(&[(family, &key, &value)]).unwrap();
        drop(raw);
        assert!(matches!(
            DurableWriter::open(cfg(&root, 0), genesis.clone(), ProfileArtifacts::embedded()),
            Err(StoreError::HistoryUnavailable)
        ));
        let mut raw = Store::open_existing(&cfg(&root, 0).database).unwrap();
        raw.write(&[(family, &key, &old)]).unwrap();
    }
    {
        let raw = Store::open_existing(&cfg(&root, 0).database).unwrap();
        let cf = raw.db.cf_handle("reserve_history").unwrap();
        raw.db.delete_cf(cf, wp.nullifiers()[0]).unwrap();
        drop(raw);
        assert!(
            DurableWriter::open(cfg(&root, 0), genesis.clone(), ProfileArtifacts::embedded())
                .is_err()
        );
        let mut raw = Store::open_existing(&cfg(&root, 0).database).unwrap();
        raw.write(&[("reserve_history", &wp.nullifiers()[0], &winner_id)])
            .unwrap();
    }
    let guard = cfg(&root, 0).identity.join("cec-continuity.bin");
    let saved = guard.with_extension("retained");
    fs::rename(&guard, &saved).unwrap();
    assert!(
        DurableWriter::open(cfg(&root, 0), genesis.clone(), ProfileArtifacts::embedded()).is_err()
    );
    fs::rename(saved, guard).unwrap();
    let artifacts = ProfileArtifacts {
        profile: None,
        ..ProfileArtifacts::embedded()
    };
    assert!(DurableWriter::open(cfg(&root, 0), genesis.clone(), artifacts).is_err());
    // A missing required column family cannot be recreated for an existing key.
    copy_directory(&cfg(&root, 0).database, &root.join("before-missing-cf-0"));
    {
        let mut raw = Store::open_existing(&cfg(&root, 0).database).unwrap();
        raw.db.drop_cf("reserve_history").unwrap();
    }
    assert!(matches!(
        DurableWriter::open(cfg(&root, 0), genesis.clone(), ProfileArtifacts::embedded()),
        Err(StoreError::Layout)
    ));
    fs::rename(&cfg(&root, 0).database, root.join("rejected-missing-cf-0")).unwrap();
    fs::rename(root.join("before-missing-cf-0"), &cfg(&root, 0).database).unwrap();
    // An incomplete fsynced frame tail is retained before recovery truncation;
    // a complete-frame checksum mismatch is an integrity failure.
    let guard = cfg(&root, 0).identity.join("cec-continuity.bin");
    let original_guard = fs::read(&guard).unwrap();
    {
        use std::io::Write;
        let mut file = fs::OpenOptions::new().append(true).open(&guard).unwrap();
        file.write_all(&[17, 0, 0]).unwrap();
        file.sync_all().unwrap();
    }
    {
        let _recovered = open(&root, 0, &genesis);
    }
    assert_eq!(fs::read(&guard).unwrap(), original_guard);
    assert!(fs::read_dir(&cfg(&root, 0).identity).unwrap().any(|p| {
        p.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("incomplete-guard-tail-")
    }));
    let mut damaged = original_guard.clone();
    damaged[90] ^= 1;
    fs::write(&guard, &damaged).unwrap();
    assert!(matches!(
        DurableWriter::open(cfg(&root, 0), genesis.clone(), ProfileArtifacts::embedded()),
        Err(StoreError::Integrity)
    ));
    fs::write(&guard, &original_guard).unwrap();
    println!("P2_MISSING_STALE_INCONSISTENT_HISTORY PASS");
    // Actual process SIGKILLs cover intent and exact vote/outbox durability. These
    // test binary hooks are absent from production builds and cannot forge votes.
    writers[1] = None;
    for mode in ["tear", "enospc", "sync"] {
        wal_fault(&root, 1, "publish", mode);
        let recovered = open(&root, 1, &genesis);
        assert_eq!(recovered.status().unwrap().reserve_count, 1);
        assert!(
            recovered
                .pending_votes()
                .unwrap()
                .iter()
                .all(|v| v.vote.phase == Phase::Reserve)
        );
    }
    for point in [
        Point::BeforePrepare,
        Point::AfterPrepare,
        Point::AfterDatabase,
        Point::AfterCommit,
        Point::BeforeSign,
        Point::AfterSign,
    ] {
        crash(&root, 1, "publish", point, 1);
        let recovered = open(&root, 1, &genesis);
        assert_eq!(recovered.status().unwrap().reserve_count, 1);
        assert!(
            recovered
                .pending_votes()
                .unwrap()
                .iter()
                .all(|v| v.vote.phase == Phase::Reserve)
        );
    }
    crash(&root, 1, "publish", Point::AfterPrepare, 2);
    let recovered = open(&root, 1, &genesis);
    let publish1 = must_vote(recovered.publish(&winner, &rc).unwrap());
    drop(recovered);
    crash(&root, 1, "publish", Point::BeforeReturn, 1);
    crash(&root, 1, "after_send", Point::BeforeReturn, 1);
    {
        let recovered = open(&root, 1, &genesis);
        assert!(
            recovered
                .pending_votes()
                .unwrap()
                .iter()
                .any(|v| v.vote == publish1.vote)
        );
    }
    crash(&root, 1, "after_ack", Point::BeforeReturn, 1);
    assert_eq!(
        fs::read(root.join("public-outgoing-after_send-1.bin")).unwrap(),
        publish1.vote.encode()
    );
    assert_eq!(
        fs::read(root.join("public-outgoing-after_ack-1.bin")).unwrap(),
        publish1.vote.encode()
    );
    crash(&root, 0, "publish", Point::AfterDatabase, 2);
    writers[3] = None;
    crash(&root, 3, "publish", Point::AfterCommit, 2);
    writers[0] = Some(Arc::new(open(&root, 0, &genesis)));
    writers[1] = Some(Arc::new(open(&root, 1, &genesis)));
    writers[3] = Some(Arc::new(open(&root, 3, &genesis)));
    let publish0 = must_vote(writers[0].as_ref().unwrap().publish(&winner, &rc).unwrap());
    let again = must_vote(writers[1].as_ref().unwrap().publish(&winner, &rc).unwrap());
    assert_eq!(again.vote, publish1.vote);
    assert_eq!(again.id, publish1.id);
    assert!(again.delivered);
    let publish3 = must_vote(writers[3].as_ref().unwrap().publish(&winner, &rc).unwrap());
    for nf in lp.nullifiers() {
        assert_eq!(
            writers[3]
                .as_ref()
                .unwrap()
                .artifact("reserve_history", nf)
                .unwrap(),
            Some(partial.vote.tx.to_vec())
        );
    }
    assert_eq!(
        writers[3].as_ref().unwrap().status().unwrap().reserve_count,
        1
    );
    let alternative = adversarial_certificate(&root, &genesis, &winner, Phase::Reserve, &[0, 1, 3]);
    assert_eq!(
        must_vote(
            writers[3]
                .as_ref()
                .unwrap()
                .publish(&winner, &alternative)
                .unwrap()
        )
        .vote,
        publish3.vote
    );
    let pc = certificate(
        &genesis,
        Phase::Publish,
        winner_id,
        &[
            publish0.vote.clone(),
            publish1.vote.clone(),
            publish3.vote.clone(),
        ],
    );
    let receipt = Receipt::encode(
        &winner,
        &Certificate::decode(&rc, genesis.descriptor().roster()).unwrap(),
        &Certificate::decode(&pc, genesis.descriptor().roster()).unwrap(),
    )
    .unwrap();
    // Receipt-only retention of another RC is not an exact prior publication
    // request. Persist its first Publish, then recognize subsequent retries.
    let alternative_receipt = Receipt::encode(
        &winner,
        &Certificate::decode(&alternative, genesis.descriptor().roster()).unwrap(),
        &Certificate::decode(&pc, genesis.descriptor().roster()).unwrap(),
    )
    .unwrap();
    let writer1 = writers[1].as_ref().unwrap();
    writer1.learn_receipt(&alternative_receipt).unwrap();
    let before = writer1.status().unwrap().durable_sequence;
    let alternate_vote = must_vote(writer1.publish(&winner, &alternative).unwrap());
    assert_eq!(alternate_vote.vote, publish1.vote);
    assert_eq!(writer1.status().unwrap().durable_sequence, before + 1);
    let before = writer1.publication_retry_evidence();
    let image = writer1.evidence_image_hash().unwrap();
    assert_eq!(
        must_vote(writer1.publish(&winner, &alternative).unwrap()),
        alternate_vote
    );
    assert_no_publication_growth(writer1, &before, image);
    let mut entry = Vec::new();
    put_bytes(&mut entry, &receipt).unwrap();
    fs::write(root.join("winner.entry"), &entry).unwrap();
    writers[3]
        .as_ref()
        .unwrap()
        .learn_receipt(&receipt)
        .unwrap();
    let page = writers[3]
        .as_ref()
        .unwrap()
        .pending_checkpoint_entries(None, 1)
        .unwrap();
    assert_eq!(page.entries, vec![(winner_id, entry.clone())]);
    assert_eq!(page.next, None);

    println!("P2_PARTIAL_SUPERSESSION_CERT_SUBSETS_IMMUTABLE_HISTORY PASS");
    // Inject ENOSPC at the DB-write boundary, after a synced exact prepare.
    // This is write-failure-path evidence, not an actual full filesystem claim.
    let w2 = writers[2].as_ref().unwrap();
    w2.inject(injected(Point::AfterPrepare, Action::Error, 1));
    assert!(
        matches!(w2.publish(&loser,&other_rc),Err(StoreError::Io(ref e)) if e.raw_os_error()==Some(28))
    );
    assert!(w2.status().unwrap().signing_halted);
    assert!(matches!(w2.pending_votes(), Err(StoreError::SigningHalted)));
    writers[2] = None;
    let recovered = open(&root, 2, &genesis);
    let outbox = recovered.resume_pending_votes().unwrap();
    assert!(
        outbox
            .iter()
            .any(|v| v.vote.phase == Phase::Publish && v.vote.tx == *lp.tx_id())
    );
    writers[2] = Some(Arc::new(recovered));
    println!("P2_ENOSPC_ERROR_PATH_NO_ACK_RECOVERY PASS");
    // Valid but >f-adversarial RC conflicts with existing certification: halt
    // is an applied durable transition; it must not be discarded as an error.
    assert_eq!(
        writers[0]
            .as_ref()
            .unwrap()
            .publish(&loser, &other_rc)
            .unwrap(),
        VoteOutcome::SafetyHalt
    );
    assert!(
        writers[0]
            .as_ref()
            .unwrap()
            .status()
            .unwrap()
            .signing_halted
    );
    writers[0] = None;
    writers[0] = Some(Arc::new(open(&root, 0, &genesis)));
    assert!(
        writers[0]
            .as_ref()
            .unwrap()
            .status()
            .unwrap()
            .signing_halted
    );
    // Stage is durable but does not expose a new root. Activation uses the
    // same writer and safely reconciles conflicting partial reservations.
    writers[1] = None;
    crash(&root, 1, "checkpoint", Point::AfterPrepare, 1);
    let recovered = open(&root, 1, &genesis);
    assert_eq!(recovered.committed_head().unwrap().height, 0);
    assert_eq!(
        recovered.accepted_roots().unwrap(),
        genesis.accepted_roots().to_vec()
    );
    assert!(!recovered.checkpoint_record(1).unwrap().unwrap().committed);
    drop(recovered);
    crash(&root, 1, "checkpoint", Point::AfterDatabase, 1);
    writers[1] = Some(Arc::new(open(&root, 1, &genesis)));
    assert_eq!(
        writers[1]
            .as_ref()
            .unwrap()
            .committed_head()
            .unwrap()
            .height,
        1
    );

    writers[1] = None;
    crash(&root, 1, "checkpoint", Point::BeforeCheckpointReturn, 1);
    writers[1] = Some(Arc::new(open(&root, 1, &genesis)));
    writers[3]
        .as_ref()
        .unwrap()
        .prepare_checkpoint(1, std::slice::from_ref(&entry), [71; 32])
        .unwrap();
    writers[3] = None;
    wal_fault(&root, 3, "checkpoint", "tear");
    writers[3] = Some(Arc::new(open(&root, 3, &genesis)));
    assert_eq!(
        writers[3]
            .as_ref()
            .unwrap()
            .committed_head()
            .unwrap()
            .height,
        1
    );
    let mut hashes = Vec::new();
    for (i, writer) in writers.iter().enumerate() {
        let w = writer.as_ref().unwrap();
        let stage = w
            .prepare_checkpoint(1, std::slice::from_ref(&entry), [71; 32])
            .unwrap();
        let committed = w.commit_checkpoint(1, stage.input_hash).unwrap();
        assert_eq!(committed.height, 1);
        hashes.push(committed.state_hash);
        assert!(w.checkpoint_record(1).unwrap().unwrap().committed);
        assert_eq!(w.commit_checkpoint(1, stage.input_hash).unwrap(), committed);
        assert_eq!(w.status().unwrap().signing_halted, i == 0 || i == 2);
    }
    assert!(hashes.iter().all(|h| *h == hashes[0]));
    for writer in &writers {
        let page = writer
            .as_ref()
            .unwrap()
            .pending_checkpoint_entries(None, 64)
            .unwrap();
        assert!(page.entries.is_empty());
        assert_eq!(page.next, None);
    }

    assert_eq!(
        writers[3]
            .as_ref()
            .unwrap()
            .artifact("reserve_history", &lp.nullifiers()[1])
            .unwrap(),
        Some(lp.tx_id().to_vec())
    );
    let before = writers[3].as_ref().unwrap().committed_head().unwrap();
    assert!(matches!(
        writers[3]
            .as_ref()
            .unwrap()
            .prepare_checkpoint(1, std::slice::from_ref(&entry), [72; 32]),
        Err(StoreError::ReplayMismatch)
    ));
    assert_eq!(
        writers[3].as_ref().unwrap().committed_head().unwrap(),
        before
    );
    writers[3] = None;
    let reopened = open(&root, 3, &genesis);
    assert!(reopened.status().unwrap().signing_halted);
    assert_eq!(reopened.committed_head().unwrap(), before);
    println!("P2_CHECKPOINT_REPLAY_RECONCILIATION_HALT PASS");
    assert!(started.elapsed() < Duration::from_secs(600));
    println!(
        "P2_NATIVE_SUITE PASS elapsed_ms={}",
        started.elapsed().as_millis()
    );
}

#[test]
#[ignore = "genuine native payments, four fresh private stores, retained state and ordered-record oracle"]
fn native_prepared_checkpoint_preserves_intervening_private_events() {
    let root = run_directory("p1-intervening-private-events");
    let (genesis, identities, payment, conflicting) = unsigned_fixture(&root);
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
    let tx = cec_crypto::transaction_id(&payment);
    let reserves = writers[..3]
        .iter()
        .map(|writer| must_vote(writer.reserve(&payment).unwrap()).vote)
        .collect::<Vec<_>>();
    let rc = certificate(&genesis, Phase::Reserve, tx, &reserves);
    let publications = writers[..3]
        .iter()
        .map(|writer| must_vote(writer.publish(&payment, &rc).unwrap()).vote)
        .collect::<Vec<_>>();
    let pc = certificate(&genesis, Phase::Publish, tx, &publications);
    let receipt = Receipt::encode(
        &payment,
        &Certificate::decode(&rc, genesis.descriptor().roster()).unwrap(),
        &Certificate::decode(&pc, genesis.descriptor().roster()).unwrap(),
    )
    .unwrap();
    let mut entry = Vec::new();
    put_bytes(&mut entry, &receipt).unwrap();
    let target = &writers[3];
    let retained = target.snapshot().unwrap();
    let retained_root = retained.root();
    let prepared = retained.prepare(&target.crypto(), 1, &[entry]).unwrap();
    // A validated token is bound to its exact event, even before persistence.
    let validated = target.deferred_reserve(&payment).unwrap();
    assert!(matches!(
        validated.check_current(&retained, &events::Event::Reserve(conflicting.clone())),
        Err(StoreError::Integrity)
    ));
    assert!(matches!(
        validated.check_current(
            &retained,
            &events::Event::Publish {
                payment: payment.clone(),
                rc: rc.clone()
            }
        ),
        Err(StoreError::Integrity)
    ));
    let mut changed_context = validated;
    changed_context.context.network[0] ^= 1;
    assert!(matches!(
        changed_context.check_current(&retained, &events::Event::Reserve(payment.clone())),
        Err(StoreError::Integrity)
    ));

    // These private operations occur after preparation; the losing reservation
    // survives the public certificate and consumes its original lifetime budget.
    let losing_vote = must_vote(target.reserve(&conflicting).unwrap());
    target.mark_delivered(losing_vote.id).unwrap();
    let publication = must_vote(target.publish(&payment, &rc).unwrap());
    let staged = target.stage_checkpoint(prepared, [0x79; 32]).unwrap();
    target.learn_receipt(&receipt).unwrap();
    target.mark_delivered(publication.id).unwrap();
    let before_commit = target.status().unwrap();
    assert_eq!(before_commit.reserve_count, 1);
    assert!(target.pending_votes().unwrap().is_empty());
    let committed = target.commit_checkpoint(1, staged.input_hash).unwrap();
    assert_eq!(committed.height, 1);
    assert_eq!(target.status().unwrap().reserve_count, 1);
    assert!(!target.status().unwrap().signing_halted);
    assert!(target.pending_votes().unwrap().is_empty());
    assert!(target.resume_pending_votes().unwrap().is_empty());
    assert_eq!(
        must_vote(target.reserve(&conflicting).unwrap()),
        PendingVote {
            delivered: true,
            ..losing_vote.clone()
        }
    );
    assert_eq!(
        target.reserve(&payment).unwrap(),
        VoteOutcome::AlreadyCheckpointed
    );
    assert_eq!(retained.height(), 0);
    assert_eq!(retained.root(), retained_root);
    assert_eq!(retained.tree_size(), genesis.tree_size());
    let verified_losing = target
        .crypto()
        .verify_payment(
            &conflicting,
            &retained.payment_context(),
            retained.accepted_roots(),
        )
        .unwrap();
    for nf in verified_losing.nullifiers() {
        assert_eq!(
            target.artifact("reserve_history", nf).unwrap(),
            Some(verified_losing.tx_id().to_vec())
        );
    }
    // Empty activation retains a duplicate root and its separate history row.
    let snapshot = target.snapshot().unwrap();
    let empty = snapshot.prepare(&target.crypto(), 2, &[]).unwrap();
    let empty_staged = target.stage_checkpoint(empty, [0x7a; 32]).unwrap();
    target
        .commit_checkpoint(2, empty_staged.input_hash)
        .unwrap();
    let after = target.snapshot().unwrap();
    assert_eq!(after.root(), snapshot.root());
    assert_eq!(
        after.accepted_roots().len(),
        snapshot.accepted_roots().len() + 1
    );
    assert_eq!(
        after.accepted_roots().get(snapshot.accepted_roots().len()),
        Some(&snapshot.root())
    );
    drop(writers);
    let reopened = open(&root, 3, &genesis);
    assert_eq!(reopened.committed_head().unwrap().height, 2);
    assert_eq!(reopened.status().unwrap().reserve_count, 1);
    assert!(reopened.pending_votes().unwrap().is_empty());
    assert_eq!(
        must_vote(reopened.reserve(&conflicting).unwrap()),
        PendingVote {
            delivered: true,
            ..losing_vote
        }
    );
}

#[test]
#[ignore = "child-only native WAL fault; invoked by bounded storage harness"]
fn wal_fault_child() {
    let root = PathBuf::from(std::env::var_os("CEC_TEST_CRASH_ROOT").expect("child harness root"));
    let index = std::env::var("CEC_TEST_CRASH_INDEX")
        .unwrap()
        .parse()
        .unwrap();
    let ledger = load_genesis(&root);
    let writer = open(&root, index, &ledger);
    let before = writer.pending_votes().unwrap();
    let arm = PathBuf::from(std::env::var_os("CEC_TEST_WAL_ARM").unwrap());
    assert!(arm.starts_with(&root));
    fs::write(&arm, b"CEC test-only WAL fault armed").unwrap();
    let operation = std::env::var("CEC_TEST_WAL_OPERATION").unwrap();
    let result = if operation == "reserve" {
        writer
            .reserve(&fs::read(root.join("winner.bin")).unwrap())
            .map(|_| ())
    } else if operation == "publish" {
        writer
            .publish(
                &fs::read(root.join("winner.bin")).unwrap(),
                &fs::read(root.join("winner.rc")).unwrap(),
            )
            .map(|_| ())
    } else {
        let staged = writer
            .prepare_checkpoint(1, &[fs::read(root.join("winner.entry")).unwrap()], [71; 32])
            .unwrap();
        writer.commit_checkpoint(1, staged.input_hash).map(|_| ())
    };
    assert!(
        matches!(result, Err(StoreError::Storage(_))),
        "native RocksDB error expected"
    );
    assert!(writer.status().unwrap().signing_halted);
    assert!(matches!(
        writer.pending_votes(),
        Err(StoreError::SigningHalted)
    ));
    assert!(!before.is_empty());
    println!("P2_NATIVE_WAL_ERROR_NO_ACK PASS");
}
fn wal_fault(root: &Path, index: usize, operation: &str, mode: &str) {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("test-support/wal-fault.c");
    let library = root.join("wal-fault.so");
    if !library.exists() {
        let status = std::process::Command::new("cc")
            .args([
                "-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror", "-o",
            ])
            .arg(&library)
            .arg(source)
            .arg("-ldl")
            .status()
            .unwrap();
        assert!(status.success());
    }
    let arm = root.join(format!("arm-{operation}-{mode}-{index}"));
    assert!(!arm.exists());
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "tests::wal_fault_child",
            "--nocapture",
        ])
        .env("CEC_TEST_CRASH_ROOT", root)
        .env("CEC_TEST_CRASH_INDEX", index.to_string())
        .env("CEC_TEST_WAL_DATABASE", cfg(root, index).database)
        .env("CEC_TEST_WAL_ARM", arm)
        .env("CEC_TEST_WAL_MODE", mode)
        .env("CEC_TEST_WAL_OPERATION", operation)
        .env("LD_PRELOAD", library)
        .env("RAYON_NUM_THREADS", "2")
        .stdin(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if start.elapsed() > Duration::from_secs(120) {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("bounded WAL child exceeded120s");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    if mode == "tear" {
        assert_eq!(status.signal(), Some(9));
    } else {
        assert!(status.success());
    }
    {
        let recovered = open(root, index, &load_genesis(root));
        snapshot_evidence(
            root,
            &format!("native-wal:{mode}:{operation}:{index}"),
            &recovered,
        );
    }
    println!("P2_NATIVE_WAL mode={mode} operation={operation} validator={index} PASS");
}

#[path = "recovery_tests.rs"]
mod recovery_tests;
