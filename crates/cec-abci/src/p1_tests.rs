//! Real callbacks over the original, disk-backed histories of a dedicated fixture.
//!
//! Run explicitly in an optimized test target with `--ignored --test-threads=1`:
//! `CEC_P1_ABCI_RUN=/absolute/fresh/run CEC_P1_ABCI_CORPUS=/absolute/corpus.json`
//! `cargo test --release -p cec-abci application::p1_tests::native_p1_callbacks -- --ignored --exact --nocapture`
//! The maintained lab initializer and `p1_native --plan ...` with the explicit
//! corpus-plan field `"signer_count": 8` must
//! prepare at least five authentic, disjoint receipts for an N9/Q7 CEC run.
//! Validator 8 remains unsigned. This suite consumes the original histories of
//! this never-started, dedicated component fixture; it is not a native acceptance
//! run or a benchmark sample. No private key, database, or wallet is copied/reset.

use super::*;
use crate::cli::ProfileFiles;
use cec_core::{certificate::Receipt, wire::Reader};
use cec_store::{ArtifactKind, PendingVote, VoteOutcome, WriterConfig};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

fn need(ok: bool, code: &'static str) {
    assert!(ok, "{code}");
}
fn read(path: &Path, limit: u64) -> Vec<u8> {
    let metadata = fs::symlink_metadata(path).expect("P1_INPUT_METADATA");
    need(
        metadata.is_file() && !metadata.file_type().is_symlink() && metadata.len() <= limit,
        "P1_INPUT_BOUND",
    );
    fs::read(path).expect("P1_INPUT_READ")
}
fn json(path: &Path) -> Value {
    serde_json::from_slice(&read(path, 8 * 1024 * 1024)).expect("P1_INPUT_JSON")
}
fn field<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name].as_str().expect("P1_REQUIRED_FIELD")
}
fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn id(bytes: &str) -> Id {
    need(bytes.len() == 64, "P1_ID_LENGTH");
    hex::decode(bytes)
        .expect("P1_ID_ENCODING")
        .try_into()
        .expect("P1_ID_LENGTH")
}
fn inside(root: &Path, path: &Path) {
    need(
        path.is_absolute()
            && path.starts_with(root)
            && path != root
            && path
                .components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
        "P1_PATH_BOUNDARY",
    );
    let mut current = root.to_path_buf();
    for component in path
        .strip_prefix(root)
        .expect("P1_PATH_BOUNDARY")
        .components()
    {
        current.push(component);
        if let Ok(metadata) = fs::symlink_metadata(&current) {
            need(!metadata.file_type().is_symlink(), "P1_SYMLINK_REFUSED");
        }
    }
}
fn private_directory(path: &Path) {
    let metadata = fs::symlink_metadata(path).expect("P1_PRIVATE_DIRECTORY");
    let owner = fs::metadata("/proc/self").expect("P1_OWNER").uid();
    need(
        metadata.is_dir()
            && !metadata.file_type().is_symlink()
            && metadata.uid() == owner
            && metadata.mode() & 0o077 == 0,
        "P1_PRIVATE_DIRECTORY",
    );
}

struct Fixture {
    run: PathBuf,
    corpus_path: PathBuf,
    manifest: Value,
    profile: ProfileFiles,
    genesis: Arc<ApplicationGenesis>,
    entries: Vec<Vec<u8>>,
}
impl Fixture {
    fn load() -> Self {
        let run = PathBuf::from(std::env::var_os("CEC_P1_ABCI_RUN").expect("P1_RUN_REQUIRED"));
        let corpus_path =
            PathBuf::from(std::env::var_os("CEC_P1_ABCI_CORPUS").expect("P1_CORPUS_REQUIRED"));
        need(
            run.is_absolute() && run.canonicalize().expect("P1_RUN_CANONICAL") == run,
            "P1_RUN_CANONICAL",
        );
        private_directory(&run);
        inside(&run, &corpus_path);
        let raw_manifest = read(&run.join("manifest.json"), 8 * 1024 * 1024);
        let manifest: Value = serde_json::from_slice(&raw_manifest).expect("P1_MANIFEST_JSON");
        need(
            String::from_utf8(read(&run.join("manifest.sha256"), 128))
                .expect("P1_MANIFEST_SIDECAR")
                .trim()
                == digest(&raw_manifest),
            "P1_MANIFEST_PIN",
        );
        let processes = json(&run.join("processes.json"));
        need(
            processes["processes"].as_array().is_some_and(Vec::is_empty)
                && processes["run_id"] == manifest["run_id"]
                && manifest["canonical_path"] == run.to_string_lossy().as_ref()
                && manifest["mode"] == "cec"
                && manifest["validators"]
                    .as_array()
                    .is_some_and(|v| v.len() == 9),
            "P1_DEDICATED_STOPPED_N9_RUN_REQUIRED",
        );
        let pinned = |relative: &str| {
            let path = run.join(relative);
            inside(&run, &path);
            need(
                digest(&read(&path, 64 * 1024 * 1024))
                    == manifest["immutable_files_sha256"][relative]
                        .as_str()
                        .expect("P1_INPUT_PIN"),
                "P1_IMMUTABLE_INPUT_CHANGED",
            );
            path
        };
        let helper = run.join(field(&manifest["binaries"]["helper"], "file"));
        inside(&run, &helper);
        need(
            digest(&read(&helper, 256 * 1024 * 1024))
                == field(&manifest["binaries"]["helper"], "sha256"),
            "P1_HELPER_PIN",
        );
        let genesis_path = pinned("engine-genesis.json");
        let profile = ProfileFiles::load(&run.join("profile")).expect("P1_PROFILE_REQUIRED");
        let genesis = Arc::new(
            ApplicationGenesis::load(
                &helper,
                &genesis_path,
                id(&digest(&read(&genesis_path, 64 * 1024 * 1024))),
                id(field(&manifest, "config_hash_hex")),
                profile.artifacts(),
            )
            .expect("P1_AUTHENTIC_APPLICATION_GENESIS"),
        );
        need(
            genesis.ledger().descriptor().roster().len() == 9
                && genesis.ledger().descriptor().roster().quorum() == 7
                && genesis.ledger().height() == 0,
            "P1_N9_Q7_GENESIS_REQUIRED",
        );
        let corpus = json(&corpus_path);
        need(
            corpus["schema"] == "cec-p1-receipt-corpus-v1"
                && corpus["status"] == "PASS"
                && corpus["signer_count"] == 8
                && corpus["run_id"] == manifest["run_id"]
                && corpus["manifest_sha256"] == digest(&raw_manifest)
                && corpus["genesis_sha256"] == digest(&read(&genesis_path, 64 * 1024 * 1024)),
            "P1_CORPUS_RUN_BINDING",
        );
        let corpus_root = corpus_path.parent().expect("P1_CORPUS_PARENT");
        let mut entries = corpus["entries"]
            .as_array()
            .expect("P1_CORPUS_ENTRIES")
            .iter()
            .map(|row| {
                let path = corpus_root.join(field(row, "file"));
                inside(corpus_root, &path);
                let entry = read(&path, 2 * 1024 * 1024);
                need(
                    digest(&entry) == field(row, "sha256"),
                    "P1_CORPUS_ENTRY_PIN",
                );
                need(
                    genesis
                        .ledger()
                        .entry_id(&entry)
                        .expect("P1_AUTHENTIC_ENTRY_ID")
                        == id(field(row, "tx_id_hex")),
                    "P1_CORPUS_ENTRY_ID",
                );
                entry
            })
            .collect::<Vec<_>>();
        need(
            entries.len() >= 5 && entries.len() <= 16,
            "P1_FIVE_TO_SIXTEEN_RECEIPTS_REQUIRED",
        );
        entries.sort_by_key(|entry| genesis.ledger().entry_id(entry).expect("P1_ENTRY_ID"));
        let verified = genesis
            .ledger()
            .prepare(&genesis.crypto(), 1, &entries)
            .expect("P1_GENUINE_DISJOINT_CANONICAL_RECEIPTS");
        need(
            verified.payments().len() == entries.len(),
            "P1_COMPLETE_NATIVE_VERIFICATION",
        );
        Self {
            run,
            corpus_path,
            manifest,
            profile,
            genesis,
            entries,
        }
    }
    fn writer(&self, index: usize) -> Arc<DurableWriter> {
        let relative = field(&self.manifest["validators"][index], "node_config");
        let path = self.run.join(relative);
        inside(&self.run, &path);
        need(
            digest(&read(&path, 64 * 1024 * 1024))
                == self.manifest["immutable_files_sha256"][relative]
                    .as_str()
                    .expect("P1_CONFIG_PIN"),
            "P1_NODE_CONFIG_PIN",
        );
        let config = json(&path);
        let database = PathBuf::from(field(&config, "database"));
        let identity = PathBuf::from(field(&config, "identity"));
        inside(&self.run, &database);
        inside(&self.run, &identity);
        Arc::new(
            DurableWriter::open(
                WriterConfig { database, identity },
                self.genesis.ledger().clone(),
                self.profile.artifacts(),
            )
            .expect("P1_ORIGINAL_WRITER_OPEN"),
        )
    }
    fn app(&self, writer: &Arc<DurableWriter>) -> CecApplication {
        CecApplication::new(writer.clone(), self.genesis.clone()).expect("P1_APPLICATION_NEW")
    }
}

fn proposal(height: i64, entries: &[Vec<u8>]) -> RequestProcessProposal {
    RequestProcessProposal {
        height,
        txs: entries.iter().cloned().map(Into::into).collect(),
        ..Default::default()
    }
}
fn finalize(height: i64, entries: &[Vec<u8>], hash: u8) -> RequestFinalizeBlock {
    RequestFinalizeBlock {
        height,
        txs: entries.iter().cloned().map(Into::into).collect(),
        hash: vec![hash; 32].into(),
        ..Default::default()
    }
}
fn query(app: &CecApplication) -> ResponseQuery {
    app.query(RequestQuery {
        path: "/cec/state".into(),
        ..Default::default()
    })
}
fn accepted(app: &CecApplication, height: i64, entries: &[Vec<u8>]) {
    need(
        app.process_proposal(proposal(height, entries)).status
            == response_process_proposal::ProposalStatus::Accept as i32,
        "P1_PROPOSAL_ACCEPT",
    );
}
fn rejected(app: &CecApplication, height: i64, entries: &[Vec<u8>]) {
    need(
        app.process_proposal(proposal(height, entries)).status
            == response_process_proposal::ProposalStatus::Reject as i32,
        "P1_PROPOSAL_REJECT",
    );
}
fn check_tx(app: &CecApplication, entry: &[u8], valid: bool) {
    for kind in [CheckTxType::New, CheckTxType::Recheck] {
        let code = app
            .check_tx(RequestCheckTx {
                tx: entry.to_vec().into(),
                r#type: kind as i32,
                ..Default::default()
            })
            .code;
        need((code == 0) == valid, "P1_CHECKTX_NEW_RECHECK_AGREE");
    }
}
fn vote(outcome: VoteOutcome) -> PendingVote {
    match outcome {
        VoteOutcome::Vote(vote) => vote,
        _ => panic!("P1_ORIGINAL_DURABLE_VOTE_REQUIRED"),
    }
}
fn payment<'a>(ledger: &Ledger, entry: &'a [u8]) -> &'a [u8] {
    let mut reader = Reader::new(entry, ledger.descriptor().limits().max_checkpoint_bytes)
        .expect("P1_ENTRY_FRAMING");
    let raw = reader
        .bytes(ledger.descriptor().limits().max_checkpoint_bytes)
        .expect("P1_RECEIPT_FRAMING");
    reader.finish().expect("P1_ENTRY_TRAILING_BYTES");
    Receipt::decode(
        raw,
        &ledger.context(),
        ledger.descriptor().roster(),
        ledger.descriptor().limits().max_transaction_bytes,
    )
    .expect("P1_GENUINE_RECEIPT")
    .payment
}

#[test]
#[ignore = "genuine optimized native proofs, dedicated stopped N9/Q7 disk-backed fixture, child exits"]
fn native_p1_callbacks() {
    let start = Instant::now();
    let requested_run =
        PathBuf::from(std::env::var_os("CEC_P1_ABCI_RUN").expect("P1_RUN_REQUIRED"));
    need(requested_run.is_absolute(), "P1_RUN_ABSOLUTE_REQUIRED");
    private_directory(&requested_run);
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(requested_run.join("operation.lock"))
        .expect("P1_OPERATION_LOCK");
    lock.try_lock().expect("P1_RUN_BUSY");
    let fixture = Fixture::load();
    let evidence = fixture.run.join("evidence/p1-callback-tests");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&evidence)
        .expect("P1_FRESH_TEST_OUTPUT_REQUIRED");
    let mut marker = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(evidence.join("COMPONENT-ONLY.json"))
        .expect("P1_COMPONENT_MARKER");
    marker.write_all(b"{\"scope\":\"real offline ABCI callbacks; no native acceptance\",\"never_start_this_fixture\":true,\"histories_retained\":true}\n")
        .expect("P1_COMPONENT_MARKER_WRITE");
    marker.sync_all().expect("P1_COMPONENT_MARKER_SYNC");
    let entries = fixture.entries[..2].to_vec();
    let expected = fixture
        .genesis
        .ledger()
        .prepare(&fixture.genesis.crypto(), 1, &entries)
        .expect("P1_EXPECTED_VERIFIED_POSTSTATE");

    // T17/T18/T19/T31: repeated rounds/candidates and New/Recheck cannot modify
    // committed query state, stage a checkpoint, or touch signing/outbox history.
    let writer = fixture.writer(8);
    need(
        writer.status().expect("P1_STATUS").reserve_count == 0,
        "P1_UNSIGNED_VALIDATOR8_REQUIRED",
    );
    let app = fixture.app(&writer);
    let before_status = writer.status().expect("P1_STATUS");
    let before_votes = writer.pending_votes().expect("P1_OUTBOX");
    let before_query = query(&app);
    let before_info = app.info(RequestInfo::default());
    let cold_proofs = app.crypto.verification_stats().proof_checks;
    check_tx(&app, &fixture.entries[4], true);
    need(
        app.crypto.verification_stats().proof_checks == cold_proofs + 1,
        "P1_COLD_NEW_RECHECK_ONE_GENUINE_PROOF",
    );
    let before_prepare_proofs = app.crypto.verification_stats().proof_checks;
    let prepared = app.prepare_proposal(RequestPrepareProposal {
        height: 1,
        max_tx_bytes: i64::MAX,
        txs: vec![
            entries[1].clone().into(),
            entries[0].clone().into(),
            entries[0].clone().into(),
            vec![0].into(),
        ],
        ..Default::default()
    });
    need(
        prepared.txs.iter().map(|e| e.to_vec()).collect::<Vec<_>>() == entries,
        "P1_PREPARE_SORTS_FILTERS_DUPLICATES",
    );
    let proofs = app.crypto.verification_stats().proof_checks;
    need(
        proofs == before_prepare_proofs + 2,
        "P1_TWO_REAL_PREPARE_PROOFS_OBSERVED",
    );
    check_tx(&app, &entries[0], true);
    accepted(&app, 1, &entries);
    need(
        app.crypto.verification_stats().proof_checks == proofs,
        "P1_WARM_NEW_RECHECK_PROCESS_NO_EXTRA_PROOFS",
    );
    accepted(&app, 1, &[]);
    accepted(&app, 1, &entries);
    accepted(&app, 1, &fixture.entries[2..3]);
    accepted(&app, 1, &entries);
    let mut reversed = entries.clone();
    reversed.reverse();
    rejected(&app, 1, &reversed);
    rejected(&app, 1, &[entries[0].clone(), entries[0].clone()]);
    let mut bad_certificate = entries[0].clone();
    *bad_certificate.last_mut().expect("P1_ENTRY_NONEMPTY") ^= 1;
    check_tx(&app, &bad_certificate, false);
    rejected(&app, 1, &[bad_certificate]);
    rejected(&app, 2, &entries);
    rejected(&app, -1, &entries);
    need(
        query(&app) == before_query
            && app.info(RequestInfo::default()) == before_info
            && writer.status().expect("P1_STATUS") == before_status
            && writer.pending_votes().expect("P1_OUTBOX") == before_votes
            && writer
                .checkpoint_record(1)
                .expect("P1_CHECKPOINT")
                .is_none(),
        "P1_PROPOSAL_CALLBACKS_NEVER_MUTATE_DURABLE_OR_QUERY_STATE",
    );

    // Admission offers are larger than a selected block: aggregate block bounds
    // must not reject the whole offered list before independent filtering.
    let limits = fixture.genesis.ledger().descriptor().limits();
    let offered_count = (limits.max_checkpoint_transactions + 1)
        .max(limits.max_checkpoint_bytes / entries[0].len() + 1);
    need(
        offered_count <= limits.max_checkpoint_transactions * 4,
        "P1_FIXTURE_OFFERED_BYTES_BOUND",
    );
    let selected = app.prepare_proposal(RequestPrepareProposal {
        height: 1,
        max_tx_bytes: i64::MAX,
        txs: vec![entries[0].clone().into(); offered_count],
        ..Default::default()
    });
    need(
        selected.txs.len() == 1 && selected.txs[0].as_ref() == entries[0].as_slice(),
        "P1_OFFERED_COUNT_AND_BYTES_ARE_NOT_SELECTED_BLOCK_BOUNDS",
    );
    accepted(&app, 1, &entries);

    // Real private work intervenes after validation. The selected candidate
    // holds committed ledger effects, never an old copy of private writer state.
    let private_payment = payment(fixture.genesis.ledger(), &fixture.entries[2]);
    let pending = vote(
        writer
            .reserve(private_payment)
            .expect("P1_INTERVENING_RESERVE"),
    );
    need(
        writer.status().expect("P1_STATUS").reserve_count == 1 && !pending.delivered,
        "P1_NEW_DURABLE_RESERVATION_AND_VOTE",
    );
    writer
        .mark_delivered(pending.id)
        .expect("P1_INTERVENING_DELIVERY");
    let private_verified = app
        .crypto
        .verify_payment(
            private_payment,
            &fixture.genesis.ledger().payment_context(),
            fixture.genesis.ledger().accepted_roots(),
        )
        .expect("P1_PRIVATE_NATIVE_PAYMENT");
    let history = private_verified
        .nullifiers()
        .iter()
        .map(|nf| {
            (
                *nf,
                writer
                    .artifact("reserve_history", nf)
                    .expect("P1_RESERVE_HISTORY"),
            )
        })
        .collect::<Vec<_>>();
    need(
        history
            .iter()
            .all(|(_, bytes)| bytes.as_deref() == Some(pending.vote.tx.as_slice())),
        "P1_BOTH_INPUTS_DURABLY_RESERVED",
    );
    // Outbox is intentionally not exposed by artifact(). Exact replay returns
    // the persisted delivery flag; signed vote bytes remain publicly readable.
    let delivered = vote(
        writer
            .reserve(private_payment)
            .expect("P1_DELIVERED_RESERVE_REPLAY"),
    );
    let signed_vote = writer
        .artifacts(ArtifactKind::ReserveVote, pending.vote.tx, 1)
        .expect("P1_SIGNED_RESERVE_ARTIFACT");
    need(
        delivered.id == pending.id
            && delivered.vote == pending.vote
            && delivered.delivered
            && signed_vote == vec![pending.vote.encode()]
            && writer
                .pending_votes()
                .expect("P1_OUTBOX")
                .iter()
                .all(|p| p.id != pending.id),
        "P1_DELIVERED_VOTE_RETAINED",
    );
    let after_private = writer.status().expect("P1_STATUS");
    let proofs = app.crypto.verification_stats().proof_checks;
    accepted(&app, 1, &entries);
    let result = app.finalize_block(finalize(1, &entries, 0x61));
    need(
        result.app_hash.as_ref() == expected.state_hash().as_slice()
            && app.crypto.verification_stats().proof_checks == proofs,
        "P1_WARM_PROCESS_FINALIZE_NO_EXTRA_REAL_PROOFS",
    );
    need(
        query(&app) == before_query && app.info(RequestInfo::default()) == before_info,
        "P1_STAGED_POSTSTATE_NOT_VISIBLE_TO_QUERIES",
    );
    let staged = writer
        .checkpoint_record(1)
        .expect("P1_STAGED_RECORD")
        .expect("P1_STAGED_RECORD");
    need(
        !staged.committed
            && staged.input_hash == expected.input_hash()
            && staged.engine_block_hash == [0x61; 32],
        "P1_EXACT_STAGED_HASH_BINDING",
    );
    let staged_sequence = writer.status().expect("P1_STATUS").durable_sequence;
    need(
        app.finalize_block(finalize(1, &entries, 0x61)) == result
            && writer.status().expect("P1_STATUS").durable_sequence == staged_sequence,
        "P1_REPEATED_FINALIZE_BEFORE_COMMIT_IDEMPOTENT",
    );
    app.commit();
    let committed_sequence = writer.status().expect("P1_STATUS").durable_sequence;
    need(
        app.finalize_block(finalize(1, &entries, 0x61)) == result,
        "P1_REPEATED_FINALIZE_AFTER_COMMIT_IDEMPOTENT",
    );
    app.commit();
    app.commit();
    need(
        writer.status().expect("P1_STATUS").durable_sequence == committed_sequence
            && writer.status().expect("P1_STATUS").reserve_count == after_private.reserve_count
            && vote(
                writer
                    .reserve(private_payment)
                    .expect("P1_DELIVERED_RESERVE_REPLAY"),
            ) == delivered
            && writer
                .artifacts(ArtifactKind::ReserveVote, pending.vote.tx, 1)
                .expect("P1_SIGNED_RESERVE_ARTIFACT")
                == signed_vote
            && writer
                .pending_votes()
                .expect("P1_OUTBOX")
                .iter()
                .all(|p| p.id != pending.id)
            && history.iter().all(|(nf, bytes)| {
                writer
                    .artifact("reserve_history", nf)
                    .expect("P1_RESERVE_HISTORY")
                    == *bytes
            })
            && !writer.status().expect("P1_STATUS").signing_halted,
        "P1_COMMIT_RETAINS_INTERVENING_PRIVATE_HISTORY_AND_DELIVERY",
    );
    need(
        writer.snapshot().expect("P1_SNAPSHOT").state_hash() == expected.state_hash()
            && writer.snapshot().expect("P1_SNAPSHOT").tree_size() == expected.tree_size()
            && app.info(RequestInfo::default()).last_block_height == 1,
        "P1_COMMITTED_EXACT_POSTSTATE",
    );
    check_tx(&app, &entries[0], false);
    rejected(&app, 2, &entries);
    println!("P1_T17_T18_T19_T31_REAL_CALLBACKS_PRIVATE_HISTORY PASS");
    drop(app);
    drop(writer);

    // T30: absence/eviction/restart is an optimization miss, with the same
    // authenticated output and synchronous staging behavior.
    let direct_writer = fixture.writer(0);
    let direct = fixture.app(&direct_writer);
    need(
        direct
            .candidates
            .lock()
            .expect("P1_CACHE")
            .get(fixture.genesis.ledger(), 1, &entries)
            .is_none(),
        "P1_DIRECT_FINALIZE_NO_CANDIDATE",
    );
    need(
        direct.finalize_block(finalize(1, &entries, 0x61)) == result,
        "P1_DIRECT_FINALIZE_SAME_RESULT",
    );
    direct.commit();
    need(
        direct_writer.snapshot().expect("P1_SNAPSHOT").state_hash() == expected.state_hash(),
        "P1_DIRECT_FINALIZE_COMPLETE_POSTSTATE",
    );
    drop(direct);
    drop(direct_writer);
    let evicted_writer = fixture.writer(1);
    let evicted = fixture.app(&evicted_writer);
    accepted(&evicted, 1, &entries);
    for entry in fixture.entries.iter().take(5) {
        accepted(&evicted, 1, std::slice::from_ref(entry));
    }
    need(
        evicted
            .candidates
            .lock()
            .expect("P1_CACHE")
            .get(fixture.genesis.ledger(), 1, &entries)
            .is_none(),
        "P1_FIVE_CANDIDATES_EVICT_FIRST",
    );
    need(
        evicted.finalize_block(finalize(1, &entries, 0x61)) == result,
        "P1_EVICTED_FINALIZE_SAME_RESULT",
    );
    drop(evicted);
    drop(evicted_writer);
    let recovered_writer = fixture.writer(1);
    let recovered = fixture.app(&recovered_writer);
    need(
        recovered.finalize_block(finalize(1, &entries, 0x61)) == result,
        "P1_RESTART_EXACT_STAGED_REPLAY",
    );
    recovered.commit();
    need(
        recovered_writer
            .snapshot()
            .expect("P1_SNAPSHOT")
            .state_hash()
            == expected.state_hash(),
        "P1_RESTART_COMMIT_COMPLETE_POSTSTATE",
    );
    drop(recovered);
    drop(recovered_writer);

    let stale_writer = fixture.writer(2);
    let stale = fixture.app(&stale_writer);
    accepted(&stale, 1, &entries);
    let intervening = stale_writer
        .prepare_checkpoint(1, &[], [0x62; 32])
        .expect("P1_NEW_PARENT_STAGE");
    stale_writer
        .commit_checkpoint(1, intervening.input_hash)
        .expect("P1_NEW_PARENT_COMMIT");
    let new_parent = stale_writer.snapshot().expect("P1_SNAPSHOT");
    need(
        stale
            .candidates
            .lock()
            .expect("P1_CACHE")
            .get(&new_parent, 1, &entries)
            .is_none(),
        "P1_STALE_PARENT_CANDIDATE_MISSES",
    );
    rejected(&stale, 1, &entries);
    accepted(&stale, 2, &entries);
    let after_empty = new_parent
        .prepare(&fixture.genesis.crypto(), 2, &entries)
        .expect("P1_NEW_PARENT_EXPECTED");
    need(
        stale
            .finalize_block(finalize(2, &entries, 0x63))
            .app_hash
            .as_ref()
            == after_empty.state_hash().as_slice(),
        "P1_NEW_PARENT_REVALIDATED",
    );
    stale.commit();
    drop(stale);
    drop(stale_writer);
    println!("P1_T30_DIRECT_EVICTED_RESTART_STALE_PARENT PASS");

    for (index, operation) in [
        (3, "changed_entries"),
        (4, "changed_engine_hash"),
        (5, "missing_selection"),
        (6, "changed_entries_committed"),
        (7, "changed_engine_hash_committed"),
    ] {
        let before_writer = fixture.writer(index);
        let before = before_writer.status().expect("P1_STATUS");
        drop(before_writer);
        let log = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(evidence.join(format!("{operation}.log")))
            .expect("P1_CHILD_LOG");
        let mut child = Command::new(std::env::current_exe().expect("P1_CURRENT_TEST_IMAGE"))
            .args([
                "--ignored",
                "--exact",
                "application::p1_tests::p1_abci_stop_child",
                "--nocapture",
            ])
            .env("CEC_P1_ABCI_RUN", &fixture.run)
            .env("CEC_P1_ABCI_CORPUS", &fixture.corpus_path)
            .env("CEC_P1_ABCI_CHILD_OPERATION", operation)
            .env("CEC_P1_ABCI_CHILD_INDEX", index.to_string())
            .env("RAYON_NUM_THREADS", "2")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone().expect("P1_CHILD_LOG")))
            .stderr(Stdio::from(log))
            .spawn()
            .expect("P1_CHILD_START");
        let child_start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().expect("P1_CHILD_WAIT") {
                break status;
            }
            if child_start.elapsed() > Duration::from_secs(600) {
                child.kill().expect("P1_CHILD_KILL");
                let _ = child.wait();
                panic!("P1_CHILD_TIMEOUT");
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        need(status.code() == Some(78), "P1_CHILD_EXITS_WITH_STOP_CODE78");
        let after_writer = fixture.writer(index);
        let after = after_writer.status().expect("P1_STATUS");
        let was_committed = operation.ends_with("_committed");
        need(
            after.reserve_count == before.reserve_count
                && after_writer.committed_head().expect("P1_HEAD").height
                    == u64::from(was_committed),
            "P1_STOP_NEVER_CHANGES_COMMITTED_HEIGHT_OR_RESERVES",
        );
        if operation == "missing_selection" {
            need(
                !after.signing_halted
                    && after.durable_sequence == before.durable_sequence
                    && after_writer
                        .checkpoint_record(1)
                        .expect("P1_CHECKPOINT")
                        .is_none(),
                "P1_COMMIT_WITHOUT_SELECTION_STOPS_WITHOUT_MUTATION",
            );
        } else {
            let record = after_writer
                .checkpoint_record(1)
                .expect("P1_CHECKPOINT")
                .expect("P1_CHECKPOINT");
            need(
                after.signing_halted
                    && record.committed == was_committed
                    && record.entries == entries
                    && record.engine_block_hash == [0x64; 32]
                    && record.state_hash == expected.state_hash(),
                "P1_CHANGED_REPLAY_DURABLY_HALTS_AND_RETAINS_ORIGINAL",
            );
        }
    }
    println!("P1_T30_CHANGED_BYTES_ENGINE_HASH_AND_MISSING_COMMIT_CHILD_STOPS PASS");
    println!(
        "P1_NATIVE_CALLBACK_SUITE PASS elapsed_ms={}",
        start.elapsed().as_millis()
    );
}

/// T33 component regression over the complete retained native_p1_callbacks run.
/// Run alone with CEC_P1_ABCI_RUN and CEC_P1_ABCI_CORPUS pointing to that same
/// stopped fixture, `--ignored --exact --test-threads=1`. This creates no votes,
/// signatures, checkpoints, or new fixture state. Opening the original writer
/// can prewarm its verifier through replay; only this test's application verifier
/// is replaced with a separately profile-checked, KAT-checked cold instance.
#[test]
#[ignore = "genuine cold proofs over a completed retained N9/Q7 callback fixture; run alone"]
fn native_p1_cold_after_commit_callbacks() {
    let requested_run =
        PathBuf::from(std::env::var_os("CEC_P1_ABCI_RUN").expect("P1_RUN_REQUIRED"));
    need(requested_run.is_absolute(), "P1_RUN_ABSOLUTE_REQUIRED");
    private_directory(&requested_run);
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(requested_run.join("operation.lock"))
        .expect("P1_OPERATION_LOCK");
    lock.try_lock().expect("P1_RUN_BUSY");
    let fixture = Fixture::load();
    need(
        json(
            &fixture
                .run
                .join("evidence/p1-callback-tests/COMPONENT-ONLY.json"),
        )["histories_retained"]
            == true,
        "P1_T33_RETAINED_CALLBACK_FIXTURE_REQUIRED",
    );
    let writer = fixture.writer(0);
    let snapshot = writer.snapshot().expect("P1_SNAPSHOT");
    let record = writer
        .checkpoint_record(1)
        .expect("P1_CHECKPOINT")
        .expect("P1_T33_COMMITTED_RECORD_REQUIRED");
    // The original direct-finalize scenario commits these exact sorted rows.
    // Refuse a pristine or different retained history at this writer slot.
    need(
        snapshot.height() == 1
            && record.committed
            && record.entries == fixture.entries[..2]
            && record.state_hash == snapshot.state_hash()
            && record.engine_block_hash == [0x61; 32],
        "P1_T33_EXACT_RETAINED_COMMIT_REQUIRED",
    );
    let entry_a = &fixture.entries[0];
    let entry_b = &fixture.entries[1];
    let id_a = snapshot.entry_id(entry_a).expect("P1_ENTRY_ID");
    let id_b = snapshot.entry_id(entry_b).expect("P1_ENTRY_ID");
    need(
        id_a != id_b
            && snapshot.applied().get(&id_a) == Some(&(1, 0))
            && snapshot.applied().get(&id_b) == Some(&(1, 1))
            && snapshot.payment_context().network_id != [1; 32],
        "P1_T33_DISTINCT_INCLUDED_NON_KAT_RECEIPTS_REQUIRED",
    );

    // Capture every corpus input's private reservation history and both vote
    // phases without reserving/replaying any signing operation or exposing IDs.
    let private_inputs = fixture
        .entries
        .iter()
        .map(|entry| {
            let verified = fixture
                .genesis
                .crypto()
                .verify_payment(
                    payment(fixture.genesis.ledger(), entry),
                    &fixture.genesis.ledger().payment_context(),
                    fixture.genesis.ledger().accepted_roots(),
                )
                .expect("P1_T33_ORIGINAL_CORPUS_PAYMENT");
            (*verified.tx_id(), *verified.nullifiers())
        })
        .collect::<Vec<_>>();
    let private_state = || {
        (
            writer.status().expect("P1_STATUS"),
            writer.pending_votes().expect("P1_OUTBOX"),
            private_inputs
                .iter()
                .map(|(tx, nullifiers)| {
                    (
                        nullifiers
                            .iter()
                            .map(|nf| {
                                writer
                                    .artifact("reserve_history", nf)
                                    .expect("P1_RESERVE_HISTORY")
                            })
                            .collect::<Vec<_>>(),
                        writer
                            .artifacts(ArtifactKind::ReserveVote, *tx, 1)
                            .expect("P1_SIGNED_RESERVE_ARTIFACT"),
                        writer
                            .artifacts(ArtifactKind::PublishVote, *tx, 1)
                            .expect("P1_SIGNED_PUBLISH_ARTIFACT"),
                    )
                })
                .collect::<Vec<_>>(),
        )
    };
    let before_private = private_state();
    let before_head = writer.committed_head().expect("P1_HEAD");
    let original_writer_crypto = writer.crypto();
    let mut app = fixture.app(&writer);
    app.crypto = Arc::new(
        cec_crypto::NativeCrypto::checked_with_profile(
            fixture.profile.artifacts(),
            &snapshot.context().profile,
        )
        .expect("P1_T33_FRESH_PROFILE_CHECKED_NATIVE_CRYPTO"),
    );
    need(
        !Arc::ptr_eq(&app.crypto, &original_writer_crypto),
        "P1_T33_APPLICATION_VERIFIER_IS_FRESH",
    );
    let before_query = query(&app);
    let before_info = app.info(RequestInfo::default());
    // KAT verification may fill public KAT cache entries. Baseline only after
    // construction; the two fixture payments have distinct network/bytes.
    let mut previous = app.crypto.verification_stats();
    for warm in [false, true] {
        for (kind, entry) in [(CheckTxType::New, entry_a), (CheckTxType::Recheck, entry_b)] {
            need(
                app.check_tx(RequestCheckTx {
                    tx: entry.clone().into(),
                    r#type: kind as i32,
                    ..Default::default()
                })
                .code
                    == 1,
                "P1_T33_INCLUDED_NEW_RECHECK_REJECT",
            );
            let current = app.crypto.verification_stats();
            need(
                current.requests == previous.requests + 1
                    && current.parses == previous.parses + 1
                    && current.state_rechecks == previous.state_rechecks + 1,
                "P1_T33_EVERY_CALLBACK_RECHECKS_CURRENT_STATE",
            );
            if warm {
                need(
                    current.hits == previous.hits + 1
                        && current.misses == previous.misses
                        && current.proof_checks == previous.proof_checks
                        && current.authorization_checks == previous.authorization_checks,
                    "P1_T33_WARM_REJECT_REUSES_AUTHENTIC_EVIDENCE",
                );
            } else {
                need(
                    current.misses == previous.misses + 1
                        && current.hits == previous.hits
                        && current.proof_checks == previous.proof_checks + 1
                        && current.authorization_checks
                            == previous.authorization_checks + cec_crypto::ACTIONS as u64 + 1,
                    "P1_T33_EACH_COLD_REJECT_VERIFIES_PROOF_AND_ALL_AUTHORIZATION",
                );
            }
            need(
                writer.committed_head().expect("P1_HEAD") == before_head
                    && writer.checkpoint_record(1).expect("P1_CHECKPOINT").as_ref()
                        == Some(&record)
                    && private_state() == before_private
                    && query(&app) == before_query
                    && app.info(RequestInfo::default()) == before_info
                    && Arc::ptr_eq(&writer.crypto(), &original_writer_crypto),
                "P1_T33_CALLBACKS_RETAIN_COMMITTED_AND_PRIVATE_WRITER_STATE",
            );
            previous = current;
        }
    }
    println!("P1_T33_OFFLINE_COLD_AFTER_COMMIT_NEW_RECHECK_REAL_PROOFS_WARM_REJECT PASS");
}

#[test]
#[ignore = "invoked only by native_p1_callbacks in an isolated subprocess"]
fn p1_abci_stop_child() {
    let operation = std::env::var("CEC_P1_ABCI_CHILD_OPERATION").expect("P1_PARENT_REQUIRED");
    let index: usize = std::env::var("CEC_P1_ABCI_CHILD_INDEX")
        .expect("P1_PARENT_REQUIRED")
        .parse()
        .expect("P1_CHILD_INDEX");
    need(
        matches!(
            (index, operation.as_str()),
            (3, "changed_entries")
                | (4, "changed_engine_hash")
                | (5, "missing_selection")
                | (6, "changed_entries_committed")
                | (7, "changed_engine_hash_committed")
        ),
        "P1_CHILD_OPERATION_ALLOWLIST",
    );
    let fixture = Fixture::load();
    let writer = fixture.writer(index);
    need(
        writer.committed_head().expect("P1_HEAD").height == 0
            && writer
                .checkpoint_record(1)
                .expect("P1_CHECKPOINT")
                .is_none(),
        "P1_PRISTINE_CHILD_CHECKPOINT",
    );
    let app = fixture.app(&writer);
    let entries = fixture.entries[..2].to_vec();
    accepted(&app, 1, &entries);
    if operation == "missing_selection" {
        app.commit();
    } else {
        app.finalize_block(finalize(1, &entries, 0x64));
        if operation.ends_with("_committed") {
            app.commit();
        }
        if operation.starts_with("changed_entries") {
            app.finalize_block(finalize(1, &fixture.entries[2..4], 0x64));
        } else {
            app.finalize_block(finalize(1, &entries, 0x65));
        }
    }
    panic!("P1_EXPECTED_STOP_DID_NOT_OCCUR");
}
