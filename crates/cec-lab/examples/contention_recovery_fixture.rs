//! Genuine native contention fixture. Only intentional sender forks copy private
//! wallet material; validator signing material is never copied or synthesized.
use cec_abci::observer::VerifiedReplay;
use cec_core::{
    Id,
    certificate::{Certificate, Receipt, Vote},
    wire::{Frame, Phase},
};
use cec_wallet::{PaymentRequest, Wallet};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::fd::AsRawFd,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
type Result<T = ()> = std::result::Result<T, &'static str>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    schema: String,
    action: String,
    run: PathBuf,
    manifest_sha256: String,
    output: PathBuf,
    wallet: Option<String>,
    recipient: Option<String>,
    amount: Option<u64>,
    tx_id_hex: Option<String>,
    payments: Option<Vec<PathBuf>>,
    receipt: Option<PathBuf>,
    frames: Option<Vec<PathBuf>>,
    phase: Option<u8>,
    history: Option<PathBuf>,
    height: Option<u64>,
    expected_spendable: Option<u128>,
    expected_pending: Option<u128>,
    expected_state: Option<String>,
    required_transactions: Option<Vec<String>>,
    forbidden_transactions: Option<Vec<String>>,
    expected_retry: Option<bool>,
    original_tx_id_hex: Option<String>,
    diagnostic_directory: Option<PathBuf>,
}
fn need(ok: bool, code: &'static str) -> Result {
    if ok { Ok(()) } else { Err(code) }
}
fn sha(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}
fn id(raw: &str) -> Result<Id> {
    need(
        raw.len() == 64
            && raw
                .bytes()
                .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v)),
        "ID_ENCODING",
    )?;
    hex::decode(raw)
        .map_err(|_| "ID_ENCODING")?
        .try_into()
        .map_err(|_| "ID_ENCODING")
}
fn private(path: &Path, directory: bool) -> Result {
    let m = fs::symlink_metadata(path).map_err(|_| "PRIVATE_METADATA")?;
    need(
        path.is_absolute()
            && path.canonicalize().map_err(|_| "PRIVATE_PATH")? == path
            && m.uid() == fs::metadata("/proc/self").map_err(|_| "OWNER")?.uid()
            && m.mode() & 0o077 == 0
            && if directory {
                m.is_dir()
            } else {
                m.is_file() && m.nlink() == 1
            },
        "PRIVATE_PATH",
    )
}
fn read(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    private(path, false)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(0o400000 | 0o4000)
        .open(path)
        .map_err(|_| "READ_OPEN")?;
    let before = file.metadata().map_err(|_| "READ_METADATA")?;
    need(before.len() <= maximum as u64, "READ_BOUND")?;
    let mut raw = Vec::new();
    (&mut file)
        .take(maximum as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "READ")?;
    let after = file.metadata().map_err(|_| "READ_METADATA")?;
    let named = fs::symlink_metadata(path).map_err(|_| "READ_METADATA")?;
    need(
        raw.len() as u64 == before.len()
            && (
                before.dev(),
                before.ino(),
                before.len(),
                before.mtime(),
                before.mtime_nsec(),
                before.ctime(),
                before.ctime_nsec(),
            ) == (
                after.dev(),
                after.ino(),
                after.len(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec(),
            )
            && (after.dev(), after.ino()) == (named.dev(), named.ino()),
        "READ_CHANGED",
    )?;
    Ok(raw)
}
fn write(path: &Path, raw: &[u8]) -> Result {
    private(path.parent().ok_or("OUTPUT_PARENT")?, true)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(0o400000)
        .open(path)
        .map_err(|_| "OUTPUT_NEW")?;
    f.write_all(raw)
        .and_then(|_| f.sync_all())
        .map_err(|_| "OUTPUT_SYNC")?;
    File::open(path.parent().ok_or("OUTPUT_PARENT")?)
        .and_then(|f| f.sync_all())
        .map_err(|_| "OUTPUT_PARENT_SYNC")
}
fn paths(job: &Job, name: &str) -> Result<(PathBuf, PathBuf)> {
    need(
        matches!(
            name,
            "a" | "a-recipient"
                | "b"
                | "b-fork"
                | "b-loser-recipient"
                | "b-winner-recipient"
                | "b-survivor-recipient"
                | "c"
                | "c-recipient"
        ),
        "WALLET_NAME",
    )?;
    if name == "b-fork" {
        let p = job.run.join("evidence/contention-recovery/fork");
        Ok((p.join("wallet"), p.join("keyring")))
    } else {
        Ok((
            job.run.join("wallets").join(name),
            job.run.join("keyrings").join(name),
        ))
    }
}
fn open(job: &Job, name: &str) -> Result<Wallet> {
    let (wallet, keys) = paths(job, name)?;
    Wallet::open(&wallet, &keys).map_err(|_| "WALLET_OPEN")
}
fn run() -> Result<Value> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    need(args.len() == 2 && args[0] == "--input", "COMMAND")?;
    let job: Job =
        serde_json::from_slice(&read(&PathBuf::from(&args[1]), 65536)?).map_err(|_| "JOB")?;
    need(job.schema == "cec-contention-recovery-fixture-v1", "SCHEMA")?;
    private(&job.run, true)?;
    let directory = job.run.join("evidence/contention-recovery");
    private(&directory, true)?;
    need(
        job.output.starts_with(&directory)
            && job
                .output
                .parent()
                .ok_or("OUTPUT_PARENT")?
                .starts_with(&directory),
        "OUTPUT_SCOPE",
    )?;
    need(
        sha(&read(&job.run.join("manifest.json"), 4 * 1024 * 1024)?) == job.manifest_sha256,
        "MANIFEST_CHANGED",
    )?;
    let genesis = cec_lab::load_genesis(&job.run).map_err(|_| "GENESIS")?;
    let crypto = genesis.crypto();
    let ledger = genesis.ledger();
    need(
        ledger.descriptor().roster().len() == 4 && ledger.descriptor().roster().quorum() == 3,
        "N4_QUORUM",
    )?;
    need(
        ledger.descriptor().recovery_enabled() && ledger.payment_context().fee == 1,
        "RECOVERY_DESCRIPTOR_AND_FEE",
    )?;
    let base = json!({"schema":"cec-contention-recovery-fixture-result-v1","action":job.action,"status":"PASS"});
    let mut out = base;
    match job.action.as_str() {
        "forensic" => {
            // Hold the maintained lifecycle lease without writing its bytes.
            unsafe extern "C" {
                fn flock(fd: i32, operation: i32) -> i32;
            }
            let lease_path = job.run.join("operation.lock");
            private(&lease_path, false)?;
            let lease = OpenOptions::new()
                .read(true)
                .custom_flags(0o400000)
                .open(&lease_path)
                .map_err(|_| "FORENSIC_LEASE")?;
            need(
                unsafe { flock(lease.as_raw_fd(), 2 | 4) } == 0,
                "FORENSIC_LEASE_BUSY",
            )?;
            let records: Value =
                serde_json::from_slice(&read(&job.run.join("processes.json"), 16 * 1024 * 1024)?)
                    .map_err(|_| "FORENSIC_PROCESS_RECORDS")?;
            need(
                records["manifest_sha256"].as_str() == Some(job.manifest_sha256.as_str()),
                "FORENSIC_PROCESS_BINDING",
            )?;
            let processes = records["processes"]
                .as_array()
                .ok_or("FORENSIC_PROCESS_RECORDS")?;
            need(processes.len() <= 10000, "FORENSIC_PROCESS_BOUND")?;
            let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .map_err(|_| "FORENSIC_BOOT")?;
            for process in processes {
                if process["boot_id"].as_str() != Some(boot.trim()) {
                    continue;
                }
                let pid = process["pid"].as_u64().ok_or("FORENSIC_PID")?;
                match fs::read_to_string(format!("/proc/{pid}/stat")) {
                    Ok(stat) => {
                        let fields = stat
                            .rsplit_once(')')
                            .ok_or("FORENSIC_PROC_STAT")?
                            .1
                            .split_whitespace()
                            .collect::<Vec<_>>();
                        need(fields.len() > 19, "FORENSIC_PROC_STAT")?;
                        need(
                            process["start_ticks"].as_str() != Some(fields[19]) || fields[0] == "Z",
                            "FORENSIC_ORIGINAL_WRITER_ACTIVE",
                        )?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Err("FORENSIC_PROC_STAT"),
                }
            }
            let diagnostics = job
                .diagnostic_directory
                .as_ref()
                .ok_or("FORENSIC_DIAGNOSTICS")?;
            need(
                diagnostics.starts_with(&directory),
                "FORENSIC_DIAGNOSTIC_SCOPE",
            )?;
            private(diagnostics.parent().ok_or("FORENSIC_DIAGNOSTICS")?, true)?;
            fs::create_dir(diagnostics).map_err(|_| "FORENSIC_DIAGNOSTICS_NEW")?;
            fs::set_permissions(diagnostics, fs::Permissions::from_mode(0o700))
                .map_err(|_| "FORENSIC_DIAGNOSTIC_MODE")?;
            let manifest: Value =
                serde_json::from_slice(&read(&job.run.join("manifest.json"), 4 * 1024 * 1024)?)
                    .map_err(|_| "FORENSIC_MANIFEST")?;
            let validators = manifest["validators"]
                .as_array()
                .ok_or("FORENSIC_VALIDATORS")?;
            need(validators.len() == 4, "FORENSIC_VALIDATORS")?;
            let selected = [
                (
                    "original",
                    id(job
                        .original_tx_id_hex
                        .as_deref()
                        .ok_or("FORENSIC_ORIGINAL_ID")?)?,
                ),
                ("child", id(job.tx_id_hex.as_deref().ok_or("TX_REQUIRED")?)?),
            ];
            let mut counts = Vec::new();
            for (index, validator) in validators.iter().enumerate() {
                let name = format!("v{index:03}");
                need(
                    validator["operator_id"].as_str() == Some(name.as_str()),
                    "FORENSIC_VALIDATOR_ORDER",
                )?;
                let config: Value = serde_json::from_slice(&read(
                    &job.run.join(format!("validators/{name}/node.json")),
                    65536,
                )?)
                .map_err(|_| "FORENSIC_NODE_CONFIG")?;
                let database =
                    PathBuf::from(config["database"].as_str().ok_or("FORENSIC_DATABASE")?);
                need(
                    database == job.run.join(format!("validators/{name}/cec-data")),
                    "FORENSIC_DATABASE_SCOPE",
                )?;
                let store =
                    cec_store::ForensicStore::open_existing(&database, &diagnostics.join(&name))
                        .map_err(|_| "FORENSIC_READ_ONLY_OPEN")?;
                let signer = store
                    .get("meta", b"signer")
                    .map_err(|_| "FORENSIC_LOOKUP")?
                    .ok_or("FORENSIC_SIGNER")?;
                need(signer == (index as u32).to_le_bytes(), "FORENSIC_SIGNER")?;
                for (field, expected) in [
                    (b"network".as_slice(), ledger.context().network),
                    (b"config".as_slice(), ledger.context().config),
                    (b"profile".as_slice(), ledger.context().profile),
                ] {
                    need(
                        store
                            .get("meta", field)
                            .map_err(|_| "FORENSIC_LOOKUP")?
                            .as_deref()
                            == Some(expected.as_slice()),
                        "FORENSIC_CONTEXT",
                    )?;
                }
                let receipts = store
                    .rows("receipts", 256, 16 * 1024 * 1024)
                    .map_err(|_| "FORENSIC_RECEIPT_BOUND_OR_READ")?;
                let mut row = json!({"validator":name});
                for (role, tx) in selected {
                    let payment = store.get("tx", &tx).map_err(|_| "FORENSIC_LOOKUP")?;
                    if let Some(bytes) = &payment {
                        need(
                            cec_crypto::transaction_id(bytes) == tx,
                            "FORENSIC_PAYMENT_ID",
                        )?;
                    }
                    let mut key = b"recovery_vote/".to_vec();
                    key.extend(tx);
                    let recovered = store.get("meta", &key).map_err(|_| "FORENSIC_LOOKUP")?;
                    let mut signed = false;
                    if let Some(value) = &recovered {
                        let statement = ledger.context().statement(Phase::Recover, tx);
                        if value.starts_with(&[1, 0]) {
                            need(
                                value.len() == 6 + statement.len()
                                    && value[2..6] == signer
                                    && value[6..] == statement,
                                "FORENSIC_INTENT_FRAMING",
                            )?;
                        } else {
                            need(
                                value.len() == 2 + statement.len() + Vote::SIZE
                                    && value.starts_with(&[1, 1])
                                    && value[2..2 + statement.len()] == statement,
                                "FORENSIC_VOTE_FRAMING",
                            )?;
                            let vote = Vote::decode(&value[2 + statement.len()..])
                                .map_err(|_| "FORENSIC_VOTE")?;
                            need(
                                vote.phase == Phase::Recover
                                    && vote.tx == tx
                                    && vote.signer == index as u32,
                                "FORENSIC_VOTE_IDENTITY",
                            )?;
                            ledger
                                .descriptor()
                                .roster()
                                .verify_vote(&ledger.context(), &vote)
                                .map_err(|_| "FORENSIC_VOTE_SIGNATURE")?;
                            signed = true;
                        }
                    }
                    let mut authenticated_receipts = 0;
                    let mut recovery_receipts = 0;
                    for (key, raw) in &receipts {
                        need(key.len() == 64, "FORENSIC_RECEIPT_KEY")?;
                        if key[..32] != tx {
                            continue;
                        }
                        let receipt = Receipt::decode(
                            raw,
                            &ledger.context(),
                            ledger.descriptor().roster(),
                            10000,
                        )
                        .map_err(|_| "FORENSIC_RECEIPT_AUTHENTICATION")?;
                        need(
                            cec_crypto::transaction_id(receipt.payment) == tx
                                && payment.as_deref() == Some(receipt.payment),
                            "FORENSIC_RECEIPT_PAYMENT_ID",
                        )?;
                        authenticated_receipts += 1;
                        recovery_receipts += usize::from(receipt.is_recovery());
                    }
                    row[role] = json!({"payment_present":payment.is_some(),"recover_record_present":recovered.is_some(),
                        "authenticated_recover_votes":usize::from(signed),"certificate_authenticated_receipts":authenticated_receipts,
                        "recovery_receipts":recovery_receipts});
                }
                counts.push(row);
            }
            out["validators"] = json!(counts);
            out["read_only_original_database"] = json!(true);
            out["visible_presence_only"] = json!(true);
            out["absence_establishes_unlock_authority"] = json!(false);
            out["monetary_validity_claimed"] = json!(false);
        }
        "context" => {
            out["recovery_descriptor_verified"] = json!(true);
            out["ordinary_fixed_fee_verified"] = json!(true);
        }
        "fork" => {
            need(job.wallet.as_deref() == Some("b"), "FORK_SCOPE")?;
            let (source, keys) = paths(&job, "b")?;
            let mut wallet = open(&job, "b")?;
            wallet
                .initialize_genesis(&crypto, ledger, ledger.genesis_hash())
                .map_err(|_| "INITIALIZE")?;
            need(
                wallet.pending_ids().next().is_none(),
                "FORK_REQUIRES_PRISTINE",
            )?;
            let dest = directory.join("fork");
            fs::create_dir(&dest).map_err(|_| "FORK_NEW")?;
            fs::set_permissions(&dest, fs::Permissions::from_mode(0o700))
                .map_err(|_| "FORK_MODE")?;
            let wrapping = dest.join("keyring");
            fs::create_dir(&wrapping).map_err(|_| "FORK_NEW")?;
            fs::set_permissions(&wrapping, fs::Permissions::from_mode(0o700))
                .map_err(|_| "FORK_MODE")?;
            let archive = dest.join("journal.age");
            wallet
                .export_journal(&archive)
                .map_err(|_| "JOURNAL_EXPORT")?;
            let before = sha(&read(&source.join("wallet.age"), 32 * 1024 * 1024)?);
            for (name, max) in [
                ("identity.txt", 256),
                ("current-head", 256),
                ("writer.lock", 0),
            ] {
                write(&wrapping.join(name), &read(&keys.join(name), max)?)?;
            }
            let restored = Wallet::restore_journal(&dest.join("wallet"), &wrapping, &archive)
                .map_err(|_| "JOURNAL_RESTORE")?;
            need(
                restored.pending_ids().next().is_none()
                    && sha(&read(&source.join("wallet.age"), 32 * 1024 * 1024)?) == before,
                "FORK_SOURCE_CHANGED",
            )?;
            out["original_retained"] = json!(true);
            out["validator_key_copy"] = json!(false);
        }
        "prepare" | "recovery" => {
            let name = job.wallet.as_deref().ok_or("WALLET_REQUIRED")?;
            let mut wallet = open(&job, name)?;
            if let Some(history) = &job.history {
                let replay = VerifiedReplay::replay(
                    &genesis,
                    &job.run.join("bin/cec-engine-observer"),
                    &job.run.join("engine-genesis.json"),
                    history,
                    job.height.ok_or("HEIGHT")?,
                )
                .map_err(|_| "SIGNED_REPLAY")?;
                wallet.scan(&crypto, &replay).map_err(|_| "SCAN")?;
            } else {
                wallet
                    .initialize_genesis(&crypto, ledger, ledger.genesis_hash())
                    .map_err(|_| "INITIALIZE")?;
            }
            let submission = if job.action == "recovery" {
                let original = id(job.tx_id_hex.as_deref().ok_or("TX_REQUIRED")?)?;
                let first = wallet
                    .prepare_recovery(&crypto, &original)
                    .map_err(|_| "RECOVERY_PREPARE")?;
                let second = wallet
                    .prepare_recovery(&crypto, &original)
                    .map_err(|_| "RECOVERY_REPEAT")?;
                need(
                    first.bytes() == second.bytes() && first.tx_id() == second.tx_id(),
                    "RECOVERY_NONIDEMPOTENT",
                )?;
                first
            } else {
                let recipient = job.recipient.as_deref().ok_or("RECIPIENT_REQUIRED")?;
                let address = open(&job, recipient)?.receiver().map_err(|_| "ADDRESS")?;
                let amount = job.amount.ok_or("AMOUNT_REQUIRED")?;
                let request =
                    PaymentRequest::from_address(&address, &ledger.context().network, amount)
                        .map_err(|_| "REQUEST")?;
                let request_path = job.output.with_extension("request.json");
                write(
                    &request_path,
                    &serde_json::to_vec(&json!({"address":address,"amount":amount}))
                        .map_err(|_| "JSON")?,
                )?;
                wallet
                    .prepare_payment(&crypto, &request)
                    .map_err(|_| "PAYMENT_PREPARE")?
            };
            let payment = job.output.with_extension("payment.bin");
            write(&payment, submission.bytes())?;
            out["tx_id_hex"] = json!(hex::encode(submission.tx_id()));
            out["payment_sha256"] = json!(sha(submission.bytes()));
            out["durable_preparation"] = json!(true);
            drop(wallet);
            let reopened = open(&job, name)?;
            let repeated = reopened
                .retry(submission.tx_id())
                .map_err(|_| "DURABLE_EXACT_RETRY")?;
            need(
                repeated.bytes() == submission.bytes(),
                "DURABLE_BYTES_CHANGED",
            )?;
        }
        "collect" | "verify-votes" => {
            let phase: Phase = job.phase.ok_or("PHASE")?.try_into().map_err(|_| "PHASE")?;
            let tx = id(job.tx_id_hex.as_deref().ok_or("TX_REQUIRED")?)?;
            let frames = job.frames.as_ref().ok_or("FRAMES")?;
            need((1..=4).contains(&frames.len()), "FRAME_COUNT")?;
            let mut votes = Vec::new();
            let mut refusals = 0;
            let mut refusal_codes = Vec::new();
            for path in frames {
                need(path.starts_with(&directory), "FRAME_SCOPE")?;
                let raw = read(path, 65536)?;
                let frame = Frame::decode(&raw, &ledger.context(), 65536).map_err(|_| "FRAME")?;
                need(frame.request_id == tx[..16], "REQUEST_ID")?;
                if frame.message_type == 10 {
                    need(frame.body.len() == 2, "REFUSAL_BOUND")?;
                    let code =
                        u16::from_le_bytes(frame.body.try_into().map_err(|_| "REFUSAL_BOUND")?);
                    need((1..=23).contains(&code), "REFUSAL_CODE")?;
                    refusal_codes.push(code);
                    refusals += 1;
                    continue;
                }
                need(
                    frame.message_type
                        == match phase {
                            Phase::Reserve => 2,
                            Phase::Publish => 4,
                            Phase::Recover => 12,
                        },
                    "VOTE_KIND",
                )?;
                let vote = Vote::decode(frame.body).map_err(|_| "VOTE")?;
                need(vote.phase == phase && vote.tx == tx, "VOTE_IDENTITY")?;
                ledger
                    .descriptor()
                    .roster()
                    .verify_vote(&ledger.context(), &vote)
                    .map_err(|_| "VOTE_SIGNATURE")?;
                votes.push(vote);
            }
            if job.action == "collect" {
                let certificate = Certificate::collect(
                    &ledger.context(),
                    ledger.descriptor().roster(),
                    phase,
                    tx,
                    &votes,
                )
                .map_err(|_| "CERTIFICATE")?;
                write(
                    &job.output.with_extension("certificate.bin"),
                    &certificate.encode().map_err(|_| "CERTIFICATE")?,
                )?;
            }
            out["votes"] = json!(votes.len());
            out["refused"] = json!(refusals);
            out["refusal_codes"] = json!(refusal_codes);
            out["strict_votes_verified"] = json!(true);
        }
        "conflict-check" => {
            let paths = job.payments.as_ref().ok_or("PAYMENTS_REQUIRED")?;
            need(paths.len() == 2, "CONFLICT_PAIR")?;
            let mut payments = Vec::new();
            for path in paths {
                need(path.starts_with(&directory), "PAYMENT_SCOPE")?;
                let bytes = read(path, 10000)?;
                payments.push(
                    crypto
                        .verify_payment(&bytes, &ledger.payment_context(), ledger.accepted_roots())
                        .map_err(|_| "GENUINE_CONFLICT_VALIDITY")?,
                );
            }
            need(
                payments[0].tx_id() != payments[1].tx_id()
                    && payments[0].anchor() == payments[1].anchor()
                    && payments[0]
                        .nullifiers()
                        .iter()
                        .filter(|nf| payments[1].nullifiers().contains(nf))
                        .count()
                        == 1,
                "EXACT_COMPETING_INPUT",
            )?;
            out["genuine_overlap_verified"] = json!(true);
        }
        "receipt" => {
            let receipt_path = job.receipt.as_ref().ok_or("RECEIPT_REQUIRED")?;
            need(receipt_path.starts_with(&directory), "RECEIPT_SCOPE")?;
            let raw = read(receipt_path, 65536)?;
            let receipt =
                Receipt::decode(&raw, &ledger.context(), ledger.descriptor().roster(), 10000)
                    .map_err(|_| "RECEIPT_AUTHENTICATION")?;
            let replay = if let Some(history) = &job.history {
                need(
                    history.starts_with(&job.run.join("evidence")),
                    "HISTORY_SCOPE",
                )?;
                Some(
                    VerifiedReplay::replay(
                        &genesis,
                        &job.run.join("bin/cec-engine-observer"),
                        &job.run.join("engine-genesis.json"),
                        history,
                        job.height.ok_or("HEIGHT")?,
                    )
                    .map_err(|_| "SIGNED_REPLAY")?,
                )
            } else {
                None
            };
            let authenticated_ledger = replay.as_ref().map_or(ledger, |v| v.ledger());
            let payment = crypto
                .verify_payment(
                    receipt.payment,
                    &authenticated_ledger.payment_context(),
                    authenticated_ledger.accepted_roots(),
                )
                .map_err(|_| "RECEIPT_MONETARY_VALIDITY")?;
            need(
                payment.tx_id() == &id(job.tx_id_hex.as_deref().ok_or("TX_REQUIRED")?)?,
                "RECEIPT_TX",
            )?;
            write(&job.output.with_extension("payment.bin"), receipt.payment)?;
            out["tx_id_hex"] = json!(hex::encode(payment.tx_id()));
            out["recovery_receipt"] = json!(receipt.is_recovery());
            out["strict_receipt_and_payment_verified"] = json!(true);
        }
        "scan" | "assert" | "refuse-spend" => {
            let name = job.wallet.as_deref().ok_or("WALLET_REQUIRED")?;
            let mut wallet = open(&job, name)?;
            if let Some(history) = &job.history {
                need(
                    history.starts_with(&job.run.join("evidence")),
                    "HISTORY_SCOPE",
                )?;
                let replay = VerifiedReplay::replay(
                    &genesis,
                    &job.run.join("bin/cec-engine-observer"),
                    &job.run.join("engine-genesis.json"),
                    history,
                    job.height.ok_or("HEIGHT")?,
                )
                .map_err(|_| "SIGNED_REPLAY")?;
                for tx in job.required_transactions.as_deref().unwrap_or(&[]) {
                    let wanted = id(tx)?;
                    need(
                        replay
                            .ledger()
                            .committed_payments()
                            .iter()
                            .filter(|p| p.payment().tx_id() == &wanted)
                            .count()
                            == 1,
                        "EXACT_ONCE_REQUIRED",
                    )?;
                }
                for tx in job.forbidden_transactions.as_deref().unwrap_or(&[]) {
                    let wanted = id(tx)?;
                    need(
                        !replay
                            .ledger()
                            .committed_payments()
                            .iter()
                            .any(|p| p.payment().tx_id() == &wanted),
                        "FORBIDDEN_COMMIT",
                    )?;
                }
                wallet.scan(&crypto, &replay).map_err(|_| "SCAN")?;
                out["signed_replay_verified"] = json!(true);
            } else {
                wallet
                    .initialize_genesis(&crypto, ledger, ledger.genesis_hash())
                    .map_err(|_| "INITIALIZE")?;
            }
            let balance = wallet.balances().map_err(|_| "BALANCE")?;
            if let Some(v) = job.expected_spendable {
                need(balance.spendable == v, "SPENDABLE_ASSERTION")?;
            }
            if let Some(v) = job.expected_pending {
                need(balance.pending == v, "PENDING_ASSERTION")?;
            }
            if let Some(tx) = &job.tx_id_hex {
                let tx = id(tx)?;
                let state = format!(
                    "{:?}",
                    wallet.operation_state(&tx).map_err(|_| "OPERATION_STATE")?
                );
                if let Some(expected) = &job.expected_state {
                    need(&state == expected, "STATE_ASSERTION")?;
                }
                out["state"] = json!(state);
                if let Some(expected) = job.expected_retry {
                    need(wallet.retry(&tx).is_ok() == expected, "RETRY_ASSERTION")?;
                }
            }
            if job.action == "refuse-spend" {
                let recipient = job.recipient.as_deref().ok_or("RECIPIENT_REQUIRED")?;
                let address = open(&job, recipient)?.receiver().map_err(|_| "ADDRESS")?;
                let request = PaymentRequest::from_address(&address, &ledger.context().network, 1)
                    .map_err(|_| "REQUEST")?;
                let (path, _) = paths(&job, name)?;
                let before = sha(&read(&path.join("wallet.age"), 32 * 1024 * 1024)?);
                need(
                    matches!(
                        wallet.prepare_payment(&crypto, &request),
                        Err(cec_wallet::WalletError::Insufficient)
                    ),
                    "PREMATURE_SPEND_NOT_REFUSED",
                )?;
                need(
                    sha(&read(&path.join("wallet.age"), 32 * 1024 * 1024)?) == before,
                    "REFUSAL_CHANGED_JOURNAL",
                )?;
                out["premature_spend_refused"] = json!(true);
            }
            out["private_balance_assertions"] = json!(true);
        }
        _ => return Err("ACTION"),
    }
    let bytes = serde_json::to_vec(&out).map_err(|_| "JSON")?;
    write(&job.output, &bytes)?;
    Ok(out)
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    match run() {
        Ok(out) => println!("{out}"),
        Err(code) => {
            eprintln!("{code}");
            std::process::exit(1);
        }
    }
}
