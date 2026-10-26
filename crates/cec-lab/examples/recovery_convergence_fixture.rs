//! Bounded private wallet and signed-replay fixture for recovery convergence v2.
//! No validator signing journal or key is copied. All returned values are private
//! controller evidence; no fast recovery receipt is constructed.
use cec_abci::observer::VerifiedReplay;
use cec_core::{
    Id,
    certificate::{Certificate, Receipt, Vote},
    recovery_v2::Seal,
    wire::{Frame, Phase},
};
use cec_wallet::{PaymentRequest, Wallet};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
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
    seal_id_hex: Option<String>,
    frames: Option<Vec<PathBuf>>,
    phase: Option<u8>,
    payment: Option<PathBuf>,
    reserve: Option<PathBuf>,
    publish: Option<PathBuf>,
    history: Option<PathBuf>,
    height: Option<u64>,
    expected_spendable: Option<u128>,
    expected_pending: Option<u128>,
    required_transactions: Option<Vec<String>>,
    forbidden_transactions: Option<Vec<String>>,
    expected_state: Option<String>,
    payments: Option<Vec<PathBuf>>,
    expected_initial_notes: Option<Vec<u64>>,
    expected_post_spendable: Option<u128>,
    expected_post_pending: Option<u128>,
    expected_overlap: Option<usize>,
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

fn open(job: &Job, name: &str) -> Result<Wallet> {
    if matches!(
        name,
        "continuation-fork" | "extension-fork" | "withheld-fork"
    ) {
        let original = name.strip_suffix("-fork").ok_or("WALLET_NAME")?;
        let root = job
            .run
            .join("evidence/recovery-convergence")
            .join(format!("fork-{original}"));
        return Wallet::open(&root.join("wallet"), &root.join("keyring"))
            .map_err(|_| "WALLET_FORK_OPEN");
    }
    need(
        matches!(
            name,
            "race"
                | "race-recipient"
                | "heal"
                | "heal-recipient"
                | "hidden"
                | "hidden-recipient"
                | "late"
                | "late-recipient"
                | "continuation"
                | "continuation-recipient"
                | "extension"
                | "extension-recipient"
                | "withheld"
                | "withheld-recipient"
        ),
        "WALLET_NAME",
    )?;
    Wallet::open(
        &job.run.join("wallets").join(name),
        &job.run.join("keyrings").join(name),
    )
    .map_err(|_| "WALLET_OPEN")
}
fn run() -> Result<Value> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.len() == 1 && args[0] == "--preflight" {
        return preflight();
    }
    need(args.len() == 2 && args[0] == "--input", "COMMAND")?;
    let job: Job =
        serde_json::from_slice(&read(&PathBuf::from(&args[1]), 65536)?).map_err(|_| "JOB")?;
    need(
        job.schema == "cec-recovery-convergence-fixture-v2",
        "SCHEMA",
    )?;
    private(&job.run, true)?;
    let dir = job.run.join("evidence/recovery-convergence");
    private(&dir, true)?;
    need(job.output.starts_with(&dir), "OUTPUT_SCOPE")?;
    need(
        sha(&read(&job.run.join("manifest.json"), 4 * 1024 * 1024)?) == job.manifest_sha256,
        "MANIFEST_CHANGED",
    )?;
    let genesis = cec_lab::load_genesis(&job.run).map_err(|_| "GENESIS")?;
    let crypto = genesis.crypto();
    let base = genesis.ledger();
    need(
        base.descriptor().recovery_v2_enabled() && !base.descriptor().recovery_enabled(),
        "V2_DESCRIPTOR",
    )?;
    let replay = if let Some(history) = &job.history {
        need(
            history.starts_with(job.run.join("evidence")),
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
    let ledger = replay.as_ref().map_or(base, |r| r.ledger());
    let mut out = json!({"schema":"cec-recovery-convergence-fixture-result-v2","action":job.action,"status":"PASS"});
    match job.action.as_str() {
        "seal-entry" => {
            let path = job.payment.as_ref().ok_or("PAYMENT")?;
            need(path.starts_with(&dir), "PAYMENT_SCOPE")?;
            let raw = read(path, 10000)?;
            let payment = crypto
                .verify_payment(&raw, &ledger.payment_context(), ledger.accepted_roots())
                .map_err(|_| "SEAL_NATIVE_VALIDITY")?;
            need(
                payment.kind() == cec_crypto::PaymentKind::Recovery,
                "SEAL_RECOVERY_KIND",
            )?;
            let seal = Seal {
                context: ledger.context(),
                payment: raw.clone(),
            };
            let entry = seal.encode_entry().map_err(|_| "SEAL_ENTRY_CODEC")?;
            write(&job.output.with_extension("seal-entry.bin"), &entry)?;
            out["seal_id_hex"] = json!(hex::encode(seal.id().map_err(|_| "SEAL_ID_CODEC")?));
            out["entry_sha256"] = json!(sha(&entry));
            out["payment_sha256"] = json!(sha(&raw));
            out["recovery_tx_id_hex"] = json!(hex::encode(payment.tx_id()));
        }
        "fork" => {
            use std::os::unix::fs::DirBuilderExt;
            let original = job.wallet.as_deref().ok_or("FORK_SCOPE")?;
            need(
                matches!(original, "continuation" | "extension" | "withheld"),
                "FORK_SCOPE",
            )?;
            let mut source = open(&job, original)?;
            source
                .initialize_genesis(&crypto, ledger, ledger.genesis_hash())
                .map_err(|_| "FORK_INITIALIZE")?;
            need(
                source.pending_ids().next().is_none(),
                "FORK_BEFORE_ANY_INTENT",
            )?;
            source
                .assert_pristine_note_values(
                    job.expected_initial_notes
                        .as_deref()
                        .ok_or("FORK_INVENTORY_REQUIRED")?,
                )
                .map_err(|_| "FORK_PRISTINE_INVENTORY")?;
            let root = dir.join(format!("fork-{original}"));
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&root)
                .map_err(|_| "FORK_NEW")?;
            let keyring = root.join("keyring");
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&keyring)
                .map_err(|_| "FORK_NEW")?;
            let archive = root.join("journal.age");
            source.export_journal(&archive).map_err(|_| "FORK_EXPORT")?;
            let before = sha(&read(
                &job.run.join("wallets").join(original).join("wallet.age"),
                32 * 1024 * 1024,
            )?);
            for (name, bound) in [
                ("identity.txt", 256),
                ("current-head", 256),
                ("writer.lock", 0),
            ] {
                write(
                    &keyring.join(name),
                    &read(&job.run.join("keyrings").join(original).join(name), bound)?,
                )?;
            }
            let restored = Wallet::restore_journal(&root.join("wallet"), &keyring, &archive)
                .map_err(|_| "FORK_RESTORE")?;
            need(
                restored.pending_ids().next().is_none()
                    && before
                        == sha(&read(
                            &job.run.join("wallets").join(original).join("wallet.age"),
                            32 * 1024 * 1024,
                        )?),
                "FORK_SOURCE_CHANGED",
            )?;
            out["fork_before_any_intent"] = json!(true);
            out["validator_signing_history_copied"] = json!(false);
        }
        "overlap" => {
            let paths = job.payments.as_ref().ok_or("PAYMENTS")?;
            need(paths.len() == 2, "OVERLAP_PAIR")?;
            let mut payments = Vec::new();
            for path in paths {
                need(path.starts_with(&dir), "PAYMENT_SCOPE")?;
                let bytes = read(path, 10000)?;
                payments.push(
                    crypto
                        .verify_payment(&bytes, &ledger.payment_context(), ledger.accepted_roots())
                        .map_err(|_| "OVERLAP_NATIVE_VALIDITY")?,
                );
            }
            let expected = job.expected_overlap.unwrap_or(1);
            need(expected <= 2, "OVERLAP_BOUND")?;
            need(
                payments[0]
                    .nullifiers()
                    .iter()
                    .filter(|nf| payments[1].nullifiers().contains(nf))
                    .count()
                    == expected,
                "EXACT_NATIVE_INPUT_OVERLAP",
            )?;
            if expected == 2 {
                let mut left = payments[0].nullifiers().to_vec();
                let mut right = payments[1].nullifiers().to_vec();
                left.sort_unstable();
                right.sort_unstable();
                need(
                    left.len() == 2 && left[0] != left[1] && left == right,
                    "EXACT_UNORDERED_NATIVE_SCOPE",
                )?;
            }
            out["native_overlap_verified"] = json!(true);
            out["common_public_nullifiers"] = json!(expected);
        }
        "context" => {
            out["validators"] = json!(ledger.descriptor().roster().len());
            out["quorum"] = json!(ledger.descriptor().roster().quorum());
            out["committed_payments"] = json!(ledger.committed_payments().len());
            out["committed_fees_atomic"] = json!(ledger.collected_fees().to_string());
        }
        "prepare" | "recovery" | "scan" | "assert" | "refuse-spend" => {
            let name = job.wallet.as_deref().ok_or("WALLET_REQUIRED")?;
            let mut wallet = open(&job, name)?;
            if let Some(replay) = &replay {
                wallet.scan(&crypto, replay).map_err(|_| "SCAN")?;
            } else {
                wallet
                    .initialize_genesis(&crypto, ledger, ledger.genesis_hash())
                    .map_err(|_| "INITIALIZE")?;
            }
            if let Some(values) = &job.expected_initial_notes {
                wallet
                    .assert_pristine_note_values(values)
                    .map_err(|_| "PRISTINE_INVENTORY")?;
            }
            for tx in job.required_transactions.as_deref().unwrap_or(&[]) {
                let wanted = id(tx)?;
                need(
                    ledger
                        .committed_payments()
                        .iter()
                        .filter(|payment| payment.payment().tx_id() == &wanted)
                        .count()
                        == 1,
                    "REQUIRED_EXACT_ONCE_COMMIT",
                )?;
            }
            for tx in job.forbidden_transactions.as_deref().unwrap_or(&[]) {
                need(!ledger.applied().contains_key(&id(tx)?), "FORBIDDEN_COMMIT")?;
            }
            let balance = wallet.balances().map_err(|_| "BALANCE")?;
            if let Some(expected) = job.expected_spendable {
                need(balance.spendable == expected, "SPENDABLE")?;
            }
            if let Some(expected) = job.expected_pending {
                need(balance.pending == expected, "PENDING")?;
            }
            if let Some(expected) = &job.expected_state {
                need(
                    format!(
                        "{:?}",
                        wallet
                            .operation_state(&id(job.tx_id_hex.as_deref().ok_or("TX_REQUIRED")?)?)
                            .map_err(|_| "OPERATION_STATE")?
                    ) == *expected,
                    "OPERATION_STATE_ASSERTION",
                )?;
            }
            if matches!(job.action.as_str(), "prepare" | "recovery") {
                let submission = if job.action == "recovery" {
                    wallet
                        .prepare_recovery(
                            &crypto,
                            &id(job.tx_id_hex.as_deref().ok_or("TX_REQUIRED")?)?,
                        )
                        .map_err(|_| "RECOVERY_PREPARE")?
                } else {
                    let address = open(&job, job.recipient.as_deref().ok_or("RECIPIENT")?)?
                        .receiver()
                        .map_err(|_| "RECEIVER")?;
                    let req = PaymentRequest::from_address(
                        &address,
                        &ledger.context().network,
                        job.amount.ok_or("AMOUNT")?,
                    )
                    .map_err(|_| "REQUEST")?;
                    wallet
                        .prepare_payment(&crypto, &req)
                        .map_err(|_| "PREPARE")?
                };
                write(
                    &job.output.with_extension("payment.bin"),
                    submission.bytes(),
                )?;
                out["tx_id_hex"] = json!(hex::encode(submission.tx_id()));
                out["payment_sha256"] = json!(sha(submission.bytes()));
                let after = wallet.balances().map_err(|_| "POST_PREPARE_BALANCE")?;
                if let Some(expected) = job.expected_post_spendable {
                    need(after.spendable == expected, "SELECTED_INPUT_SPENDABLE")?;
                }
                if let Some(expected) = job.expected_post_pending {
                    need(after.pending == expected, "SELECTED_INPUT_PENDING")?;
                }
                drop(wallet);
                let mut reopened = open(&job, name)?;
                need(
                    matches!(
                        reopened.retry(submission.tx_id()),
                        Err(cec_wallet::WalletError::NotSynchronized)
                    ),
                    "UNSYNCHRONIZED_RETRY_NOT_REFUSED",
                )?;
                // Reopening retains private intent bytes, but does not restore
                // authenticated public state. V2 retries require that state.
                if let Some(replay) = &replay {
                    reopened.scan(&crypto, replay).map_err(|_| "RETRY_SCAN")?;
                } else {
                    reopened
                        .initialize_genesis(&crypto, ledger, ledger.genesis_hash())
                        .map_err(|_| "RETRY_INITIALIZE")?;
                }
                need(
                    reopened
                        .retry(submission.tx_id())
                        .map_err(|_| "RETRY")?
                        .bytes()
                        == submission.bytes(),
                    "RETRY_BYTES",
                )?;
                let restored = reopened.balances().map_err(|_| "RETRY_BALANCE")?;
                need(
                    restored.spendable == after.spendable
                        && restored.pending == after.pending
                        && restored.guarded == after.guarded
                        && restored.final_not_yet_spendable == after.final_not_yet_spendable,
                    "RETRY_LOCKS",
                )?;
                out["unsynchronized_retry_refused"] = json!(true);
                out["authenticated_exact_retry"] = json!(true);
                out["reopened_locks_preserved"] = json!(true);
            } else if job.action == "refuse-spend" {
                let address = open(&job, job.recipient.as_deref().ok_or("RECIPIENT")?)?
                    .receiver()
                    .map_err(|_| "RECEIVER")?;
                let req = PaymentRequest::from_address(
                    &address,
                    &ledger.context().network,
                    job.amount.unwrap_or(1),
                )
                .map_err(|_| "REQUEST")?;
                let path = job.run.join("wallets").join(name).join("wallet.age");
                let before = sha(&read(&path, 32 * 1024 * 1024)?);
                need(
                    matches!(
                        wallet.prepare_payment(&crypto, &req),
                        Err(cec_wallet::WalletError::Insufficient)
                    ),
                    "PREMATURE_SPEND_NOT_REFUSED",
                )?;
                need(
                    sha(&read(&path, 32 * 1024 * 1024)?) == before,
                    "REFUSAL_CHANGED_JOURNAL",
                )?;
                out["premature_spend_refused"] = json!(true);
            }
        }
        "collect" | "verify-votes" => {
            let phase: Phase = job.phase.ok_or("PHASE")?.try_into().map_err(|_| "PHASE")?;
            need(phase != Phase::Recover, "NO_V2_FAST_RECOVER")?;
            let tx = id(job.tx_id_hex.as_deref().ok_or("TX")?)?;
            let paths = job.frames.as_ref().ok_or("FRAMES")?;
            need(
                !paths.is_empty() && paths.len() <= ledger.descriptor().roster().len(),
                "FRAME_COUNT",
            )?;
            let mut votes = Vec::new();
            let mut refused = 0;
            for path in paths {
                need(path.starts_with(&dir), "FRAME_SCOPE")?;
                let raw = read(path, 1048576)?;
                let frame = Frame::decode(&raw, &ledger.context(), 1048576).map_err(|_| "FRAME")?;
                need(frame.request_id == tx[..16], "REQUEST_ID")?;
                if frame.message_type == 10 {
                    need(frame.body.len() == 2, "REFUSAL")?;
                    refused += 1;
                    continue;
                }
                need(
                    frame.message_type == if phase == Phase::Reserve { 2 } else { 4 },
                    "VOTE_KIND",
                )?;
                let vote = Vote::decode(frame.body).map_err(|_| "VOTE")?;
                need(vote.tx == tx && vote.phase == phase, "VOTE_ID")?;
                ledger
                    .descriptor()
                    .roster()
                    .verify_vote(&ledger.context(), &vote)
                    .map_err(|_| "VOTE_SIGNATURE")?;
                votes.push(vote);
            }
            if job.action == "collect" {
                let cert = Certificate::collect(
                    &ledger.context(),
                    ledger.descriptor().roster(),
                    phase,
                    tx,
                    &votes,
                )
                .map_err(|_| "QUORUM")?;
                write(
                    &job.output.with_extension("certificate.bin"),
                    &cert.encode().map_err(|_| "CERTIFICATE")?,
                )?;
            }
            out["votes"] = json!(votes.len());
            out["refused"] = json!(refused);
            out["frames"] = json!(paths);
        }
        "receipt" => {
            let raw = read(job.payment.as_ref().ok_or("PAYMENT")?, 10000)?;
            let tx = cec_crypto::transaction_id(&raw);
            crypto
                .verify_payment(&raw, &ledger.payment_context(), ledger.accepted_roots())
                .map_err(|_| "PAYMENT_VALIDITY")?;
            let certificate = |path: &Path, phase| -> Result<Certificate> {
                let bytes = read(path, 4096)?;
                let cert = Certificate::decode(&bytes, ledger.descriptor().roster())
                    .map_err(|_| "CERTIFICATE")?;
                let v = cert
                    .verify(&ledger.context(), ledger.descriptor().roster())
                    .map_err(|_| "CERTIFICATE_SIGNATURE")?;
                need(v.phase() == phase && v.tx_id() == tx, "CERTIFICATE_ID")?;
                Ok(cert)
            };
            let reserve = certificate(job.reserve.as_deref().ok_or("RESERVE")?, Phase::Reserve)?;
            let publish = certificate(job.publish.as_deref().ok_or("PUBLISH")?, Phase::Publish)?;
            write(
                &job.output.with_extension("receipt.bin"),
                &Receipt::encode(&raw, &reserve, &publish).map_err(|_| "RECEIPT")?,
            )?;
            out["tx_id_hex"] = json!(hex::encode(tx));
            out["ordinary_final_verified"] = json!(true);
        }
        "seal" => {
            need(replay.is_some(), "SIGNED_REPLAY_REQUIRED")?;
            let seal = ledger
                .recovery_seal(&id(job.seal_id_hex.as_deref().ok_or("SEAL_ID")?)?)
                .ok_or("SEAL_NOT_COMMITTED")?;
            out["resolve_applied"] = json!(seal.resolve_applied());
            out["first_height"] = json!(seal.first_height());
            out["selected"] = json!(seal.selected().iter().map(hex::encode).collect::<Vec<_>>());
            out["disposition"] = json!(seal.disposition().map(|d| format!("{d:?}")));
            out["recovery_tx_id_hex"] = json!(hex::encode(seal.recovery_id()));
            out["payment_sha256"] = json!(sha(seal.payment()));
            out["committed_payments"] = json!(ledger.committed_payments().len());
            out["committed_fees_atomic"] = json!(ledger.collected_fees().to_string());
        }
        _ => return Err("ACTION"),
    }
    write(&job.output, &serde_json::to_vec(&out).map_err(|_| "JSON")?)?;
    Ok(out)
}
fn preflight() -> Result<Value> {
    cec_lab::profile_identity().map_err(|_| "QUALIFIED_PROFILE_PREFLIGHT")?;
    for raw in [
        include_bytes!("recovery-convergence-n4-plan.json").as_slice(),
        include_bytes!("recovery-convergence-n9-plan.json").as_slice(),
    ] {
        let plan: cec_lab::Plan = serde_json::from_slice(raw).map_err(|_| "PLAN_SCHEMA")?;
        plan.validate().map_err(|_| "PLAN_PREINITIALIZATION")?;
        let limits = cec_node::runtime::api_admission_limits(
            plan.consensus_limits.max_frame_bytes,
            plan.local.max_pending,
        )
        .map_err(|_| "API_ADMISSION_BUDGET")?;
        need(
            limits.max_connections == 15 && limits.max_body_bytes == 2_098_176,
            "API_ADMISSION_FIXED_LIMITS",
        )?;
        need(
            plan.recovery_contract.as_deref() == Some(cec_ledger::RECOVERY_V2_CONTRACT),
            "V2_PLAN",
        )?;
    }
    let values = [
        json!({"operation":"submit_recovery","payment_b64":"AA=="}),
        json!({"operation":"resolve_recovery","seal_id_hex":"00".repeat(32)}),
        json!({"operation":"get_recovery_work","after_seal_id_hex":null,"limit":8}),
        json!({"operation":"get_recovery_report","seal_id_hex":"00".repeat(32)}),
        json!({"operation":"submit_payment","payment_b64":"AA=="}),
    ];
    for value in values {
        let _: cec_node::ApiRequest = serde_json::from_value(value).map_err(|_| "API_SCHEMA")?;
    }
    need(serde_json::from_value::<cec_node::ApiRequest>(json!({"operation":"resolve_recovery","seal_id_hex":"00".repeat(32),"unreviewed_field":true})).is_err(),"API_STRICT_SCHEMA")?;
    Ok(
        json!({"schema":"cec-recovery-convergence-preflight-v2","status":"PASS","native_initialized":false,"fast_recovery_finality":false,"api_schema_checked":true,"api_admission_budget_checked":true,"generator_plan_schema_checked":true}),
    )
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    match run() {
        Ok(v) => println!("{}", v),
        Err(code) => {
            eprintln!("{code}");
            std::process::exit(1)
        }
    }
}
