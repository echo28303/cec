//! Separate genuine-crypto application experiment. It never launches engines
//! or claims that its synthetic ABCI block identity is a signed checkpoint.
use cec_abci::{
    NativeApplication, application::CecApplication, cli::ProfileFiles, native_messages::*,
};
use cec_core::{
    certificate::{Certificate, Receipt, Vote},
    wire::{Phase, put_bytes},
};
use cec_store::{ArtifactKind, DurableWriter, VoteOutcome, WriterConfig};
use cec_wallet::{PaymentRequest, Wallet};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn require(value: bool, code: &'static str) -> Result<()> {
    if value {
        Ok(())
    } else {
        eprintln!("PAIRED_ABCI_REJECT {code}");
        Err(code.into())
    }
}
fn digest(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    Ok(hex::encode(hash.finalize()))
}
fn private_directory(path: &Path) -> Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)?;
    Ok(())
}
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    File::open(path.parent().ok_or("NO_PARENT")?)?.sync_all()?;
    Ok(())
}
fn copy_private_directory(source: &Path, destination: &Path) -> Result<()> {
    // Intentionally duplicate a fresh sender's encrypted journal and wrapping
    // key inside this private test target to create a malicious conflicting
    // spend. No validator key/history is copied, reset, imported or reused.
    private_directory(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        require(
            metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.mode() & 0o077 == 0
                && metadata.len() <= 1024 * 1024,
            "PRIVATE_SENDER_SNAPSHOT_BOUND",
        )?;
        let mut input = File::open(entry.path())?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(destination.join(entry.file_name()))?;
        std::io::copy(&mut input, &mut output)?;
        output.sync_all()?;
    }
    File::open(destination)?.sync_all()?;
    Ok(())
}
fn vote(writer: &DurableWriter, payment: &[u8], rc: Option<&[u8]>) -> Result<Vote> {
    let result = match rc {
        Some(rc) => writer.publish(payment, rc)?,
        None => writer.reserve(payment)?,
    };
    let VoteOutcome::Vote(pending) = result else {
        return Err("DURABLE_VOTE_REQUIRED".into());
    };
    writer.mark_delivered(pending.id)?;
    Ok(pending.vote)
}
fn entry(payment: &[u8], rc: &Certificate, pc: &Certificate) -> Result<Vec<u8>> {
    let mut result = Vec::new();
    put_bytes(&mut result, &Receipt::encode(payment, rc, pc)?)?;
    Ok(result)
}
fn check(checks: &mut Vec<Value>, name: &'static str, passed: bool) -> Result<()> {
    require(passed, name)?;
    checks.push(json!({"name":name,"status":"PASS"}));
    Ok(())
}
fn proposal(height: i64, entries: &[Vec<u8>]) -> RequestProcessProposal {
    RequestProcessProposal {
        height,
        txs: entries.iter().cloned().map(Into::into).collect(),
        ..Default::default()
    }
}
fn run() -> Result<()> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    require(args.len() == 1, "USAGE_ONE_FRESH_N7_RUN")?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()?;
    let run = PathBuf::from(&args[0]).canonicalize()?;
    require(
        run.starts_with(root.join(".local").canonicalize()?),
        "CEC_PRIVATE_RUN_BOUNDARY",
    )?;
    let metadata = fs::symlink_metadata(&run)?;
    require(
        metadata.is_dir() && metadata.mode() & 0o077 == 0,
        "PRIVATE_RUN_REQUIRED",
    )?;
    let operation_lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(run.join("operation.lock"))?;
    operation_lock.try_lock()?;
    let processes: Value = cec_lab::read_json(&run.join("processes.json"))?;
    require(
        processes["processes"].as_array().is_some_and(Vec::is_empty),
        "NEVER_STARTED_RUN_REQUIRED",
    )?;
    let manifest: Value = cec_lab::read_json(&run.join("manifest.json"))?;
    let genesis = Arc::new(cec_lab::load_genesis(&run)?);
    let ledger = genesis.ledger();
    require(
        ledger.descriptor().members().len() == 7
            && ledger.descriptor().roster().quorum() == 5
            && ledger.descriptor().mode() == cec_ledger::Mode::Cec,
        "FRESH_N7_Q5_CEC_REQUIRED",
    )?;
    write(&run.join("LOCAL-APP-TEST.json"), b"{\"scope\":\"offline paired ABCI calls only; no native chain; never start this run\",\"validator_history_retained\":true}\n")?;
    let output = run.join("evidence/divergent-proposals");
    private_directory(&output)?;
    private_directory(&output.join("private"))?;
    let begin = Instant::now();
    let profile = ProfileFiles::load(&run.join("profile"))?;
    let mut writers = Vec::new();
    for member in manifest["validators"]
        .as_array()
        .ok_or("MANIFEST_VALIDATORS")?
    {
        let config = cec_node::runtime::read_config(
            &run.join(member["node_config"].as_str().ok_or("NODE_CONFIG")?),
        )?;
        writers.push(Arc::new(DurableWriter::open(
            WriterConfig {
                database: config.database,
                identity: config.identity,
            },
            ledger.clone(),
            profile.artifacts(),
        )?));
    }
    require(
        writers.len() == 7
            && writers.iter().all(|w| {
                w.committed_head().is_ok_and(|h| h.height == 0)
                    && w.status().is_ok_and(|s| s.reserve_count == 0)
            }),
        "UNUSED_PRIVATE_HISTORIES_REQUIRED",
    )?;
    copy_private_directory(
        &run.join("wallets/alice"),
        &output.join("private/conflicting-wallet"),
    )?;
    copy_private_directory(
        &run.join("keyrings/alice"),
        &output.join("private/conflicting-keyring"),
    )?;
    let crypto = genesis.crypto();
    let mut alice = Wallet::open(&run.join("wallets/alice"), &run.join("keyrings/alice"))?;
    let mut conflicting = Wallet::open(
        &output.join("private/conflicting-wallet"),
        &output.join("private/conflicting-keyring"),
    )?;
    let mut bob = Wallet::open(&run.join("wallets/bob"), &run.join("keyrings/bob"))?;
    let mut recipient = Wallet::open(
        &run.join("wallets/recipient"),
        &run.join("keyrings/recipient"),
    )?;
    for wallet in [&mut alice, &mut conflicting, &mut bob, &mut recipient] {
        wallet.initialize_genesis(&crypto, ledger, ledger.genesis_hash())?;
    }
    let address = recipient.receiver()?;
    let request = |value| PaymentRequest::from_address(&address, &ledger.context().network, value);
    let t = alice
        .prepare_payment(&crypto, &request(40)?)?
        .bytes()
        .to_vec();
    let u = conflicting
        .prepare_payment(&crypto, &request(150)?)?
        .bytes()
        .to_vec();
    let v = bob
        .prepare_payment(&crypto, &request(20)?)?
        .bytes()
        .to_vec();
    let context = ledger.context();
    let roster = ledger.descriptor().roster();
    let tx = cec_crypto::transaction_id(&t);
    let ux = cec_crypto::transaction_id(&u);
    let vx = cec_crypto::transaction_id(&v);
    let t_checked =
        crypto.verify_payment(&t, &ledger.payment_context(), ledger.accepted_roots())?;
    let u_checked =
        crypto.verify_payment(&u, &ledger.payment_context(), ledger.accepted_roots())?;
    let mut checks = Vec::new();
    check(
        &mut checks,
        "GENUINE_CONFLICTING_TWO_INPUT_PAYMENT",
        tx != ux
            && t_checked
                .nullifiers()
                .iter()
                .filter(|nf| u_checked.nullifiers().contains(nf))
                .count()
                == 1,
    )?;
    vote(&writers[0], &u, None)?;
    let t_votes = writers[1..]
        .iter()
        .map(|w| vote(w, &t, None))
        .collect::<Result<Vec<_>>>()?;
    let ra = Certificate::collect(&context, roster, Phase::Reserve, tx, &t_votes[..5])?;
    let rb = Certificate::collect(&context, roster, Phase::Reserve, tx, &t_votes[1..])?;
    let (ra_bytes, rb_bytes) = (ra.encode()?, rb.encode()?);
    check(
        &mut checks,
        "TWO_STRICT_VALID_DIFFERENT_RC_SUBSETS",
        ra_bytes != rb_bytes
            && ra.verify(&context, roster).is_ok()
            && rb.verify(&context, roster).is_ok(),
    )?;
    let tv = writers[..5]
        .iter()
        .enumerate()
        .map(|(i, w)| vote(w, &t, Some(if i % 2 == 0 { &ra_bytes } else { &rb_bytes })))
        .collect::<Result<Vec<_>>>()?;
    let pc = Certificate::collect(&context, roster, Phase::Publish, tx, &tv)?;
    check(
        &mut checks,
        "LOCAL_RESERVATION_HISTORY_NOT_REWRITTEN",
        writers[0].reserve(&t).is_err()
            && u_checked.nullifiers().iter().all(|nf| {
                writers[0]
                    .artifact("reserve_history", nf)
                    .is_ok_and(|r| r == Some(ux.to_vec()))
            }),
    )?;
    check(
        &mut checks,
        "DIFFERENT_RETAINED_RC_VARIANTS",
        writers[0]
            .artifacts(ArtifactKind::ReservationCertificate, tx, 8)?
            .contains(&ra_bytes)
            && writers[1]
                .artifacts(ArtifactKind::ReservationCertificate, tx, 8)?
                .contains(&rb_bytes),
    )?;
    let vv = writers[..5]
        .iter()
        .map(|w| vote(w, &v, None))
        .collect::<Result<Vec<_>>>()?;
    let rv = Certificate::collect(&context, roster, Phase::Reserve, vx, &vv)?;
    let rv_bytes = rv.encode()?;
    let pv = writers[..5]
        .iter()
        .map(|w| vote(w, &v, Some(&rv_bytes)))
        .collect::<Result<Vec<_>>>()?;
    let pv = Certificate::collect(&context, roster, Phase::Publish, vx, &pv)?;
    let ta = entry(&t, &ra, &pc)?;
    let tb = entry(&t, &rb, &pc)?;
    let ve = entry(&v, &rv, &pv)?;
    let a = CecApplication::new(writers[0].clone(), genesis.clone())?;
    let b = CecApplication::new(writers[1].clone(), genesis.clone())?;
    let before = (
        writers[0].status()?.reserve_count,
        writers[1].status()?.reserve_count,
    );
    check(
        &mut checks,
        "IDENTICAL_COMMITTED_GENESIS_WITH_DIVERGENT_PRIVATE_HISTORIES",
        a.info(RequestInfo::default()) == b.info(RequestInfo::default()),
    )?;
    // The application has no resident mempool or proof-cache state. These are
    // distinct test-owned candidate pools and differing admission/read histories,
    // not a claim to run two native network mempools in this direct-call test.
    let a_pool = vec![
        ta.clone().into(),
        ve.clone().into(),
        ta.clone().into(),
        vec![1u8].into(),
    ];
    let b_pool = vec![ve.clone().into(), vec![2u8].into()];
    let selected_a = a.prepare_proposal(RequestPrepareProposal {
        height: 1,
        max_tx_bytes: 65536,
        txs: a_pool,
        ..Default::default()
    });
    let selected_b = b.prepare_proposal(RequestPrepareProposal {
        height: 1,
        max_tx_bytes: 65536,
        txs: b_pool,
        ..Default::default()
    });
    check(
        &mut checks,
        "DIFFERENT_CANDIDATE_POOLS_AND_ADMISSION_HISTORY",
        selected_a.txs.len() == 2
            && selected_b.txs.len() == 1
            && a.check_tx(RequestCheckTx {
                tx: ta.clone().into(),
                ..Default::default()
            })
            .code
                == 0
            && b.check_tx(RequestCheckTx {
                tx: vec![9u8].into(),
                ..Default::default()
            })
            .code
                != 0,
    )?;
    let mut valid = vec![ta.clone(), ve];
    valid.sort_by_key(|bytes| ledger.entry_id(bytes).expect("preverified entry"));
    let mut alternative = valid.clone();
    *alternative
        .iter_mut()
        .find(|bytes| **bytes == ta)
        .ok_or("T_MISSING")? = tb.clone();
    let mut reversed = valid.clone();
    reversed.reverse();
    let mut truncated = valid.clone();
    truncated[0].pop();
    let mut mutated = valid.clone();
    let last = mutated[0].len() - 1;
    mutated[0][last] ^= 1;
    let cases = vec![
        ("VALID_COMMON_BYTES", 1, valid.clone(), true),
        ("EQUIVALENT_RC_RECEIPT", 1, alternative.clone(), true),
        ("EMPTY_COMMON_PROPOSAL", 1, vec![], true),
        ("DUPLICATE_PAYMENT", 1, vec![ta.clone(), ta.clone()], false),
        ("REVERSED_CANONICAL_ORDER", 1, reversed, false),
        ("TRUNCATED_RECEIPT", 1, truncated, false),
        ("MUTATED_CERTIFICATE", 1, mutated, false),
        ("SKIPPED_HEIGHT", 2, valid.clone(), false),
        ("NEGATIVE_HEIGHT", -1, valid.clone(), false),
    ];
    for (name, height, entries, accept) in &cases {
        let first = a.process_proposal(proposal(*height, entries));
        let second = b.process_proposal(proposal(*height, entries));
        check(
            &mut checks,
            name,
            first == second
                && (first.status == response_process_proposal::ProposalStatus::Accept as i32)
                    == *accept,
        )?;
    }
    check(
        &mut checks,
        "PROPOSAL_QUERIES_NEVER_RESERVE_OR_COMMIT",
        before
            == (
                writers[0].status()?.reserve_count,
                writers[1].status()?.reserve_count,
            )
            && writers[0].committed_head()?.height == 0
            && writers[1].committed_head()?.height == 0,
    )?;
    let same_a = writers[0].snapshot()?.prepare(&crypto, 1, &valid)?;
    let same_b = writers[1].snapshot()?.prepare(&crypto, 1, &valid)?;
    let other = writers[1].snapshot()?.prepare(&crypto, 1, &alternative)?;
    check(
        &mut checks,
        "SAME_POSTSTATE_AND_EQUIVALENT_RC_EFFECTS",
        same_a.state_hash() == same_b.state_hash() && same_a.state_hash() == other.state_hash(),
    )?;
    let request = RequestFinalizeBlock {
        height: 1,
        txs: valid.iter().cloned().map(Into::into).collect(),
        hash: vec![0x73; 32].into(),
        ..Default::default()
    };
    let result_a = a.finalize_block(request.clone());
    let result_b = b.finalize_block(request);
    check(
        &mut checks,
        "SAME_ACTUAL_FINALIZE_RESULT",
        result_a == result_b,
    )?;
    a.commit();
    b.commit();
    check(
        &mut checks,
        "SAME_DURABLE_COMMITTED_INFO_AND_POSTSTATE",
        a.info(RequestInfo::default()) == b.info(RequestInfo::default())
            && writers[0].snapshot()?.state_hash() == writers[1].snapshot()?.state_hash()
            && writers[0].snapshot()?.collected_fees() == 2
            && writers[0].snapshot()?.tree_size() == ledger.tree_size() + 4,
    )?;
    check(
        &mut checks,
        "APPLIED_PAYMENT_REPLAY_REJECTED",
        a.process_proposal(proposal(2, std::slice::from_ref(&ta)))
            .status
            == response_process_proposal::ProposalStatus::Reject as i32
            && b.process_proposal(proposal(2, std::slice::from_ref(&ta)))
                .status
                == response_process_proposal::ProposalStatus::Reject as i32,
    )?;
    check(
        &mut checks,
        "LOSING_MULTI_INPUT_HISTORY_RETAINED_AFTER_CHECKPOINT",
        u_checked.nullifiers().iter().all(|nf| {
            writers[0]
                .artifact("reserve_history", nf)
                .is_ok_and(|r| r == Some(ux.to_vec()))
        }),
    )?;
    let head = writers[0].committed_head()?;
    for (name, bytes) in [
        ("payment-T.bin", &t),
        ("conflicting-U.bin", &u),
        ("payment-V.bin", &v),
        ("entry-T-A.bin", &ta),
        ("entry-T-B.bin", &tb),
    ] {
        write(&output.join(name), bytes)?;
    }
    let result = json!({"schema":"cec-paired-abci-experiment-v0","status":"PASS","run_id":manifest["run_id"],"config_hash_hex":hex::encode(context.config),"checks":checks,"proposal_cases":cases.len(),"elapsed_ns":begin.elapsed().as_nanos(),"state_hash_hex":hex::encode(head.state_hash),"height":head.height,"mode":"cec","n":7,"q":5,
        "scope":"actual CecApplication calls over genuine crypto/durable writers with divergent partial histories and RC variants; distinct test-owned candidate pools and query histories; no native engines or native finality in this experiment",
        "private_fixture":"duplicated encrypted sender wallet plus separate copied wrapping key under private/ solely for a malicious conflicting payment; no validator key/history copied",
        "synthetic_native_block_hash_hex":hex::encode([0x73;32]),"source_sha256":digest(Path::new(file!()))?,"executable_sha256":digest(Path::new("/proc/self/exe"))?,"cargo_lock_sha256":digest(&root.join("Cargo.lock"))?});
    write(
        &output.join("result.json"),
        &serde_json::to_vec_pretty(&result)?,
    )?;
    println!(
        "{}",
        json!({"status":"PASS","checks":checks.len(),"proposal_cases":cases.len(),"evidence":output.join("result.json")})
    );
    Ok(())
}
fn main() {
    std::panic::set_hook(Box::new(|_| {
        eprintln!("PAIRED_ABCI_PANIC_PRIVATE_DETAILS_SUPPRESSED")
    }));
    if run().is_err() {
        eprintln!("PAIRED_ABCI_FAIL_PRIVATE_DETAILS_SUPPRESSED");
        std::process::exit(1);
    }
}
