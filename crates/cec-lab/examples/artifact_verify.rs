//! Fixed public-artifact verification for scripts/cec-api-matrix.py.
//! This separate example never opens a writer, wallet, signing key, or socket.
//! Historical validity comes from production native signed-history replay.
use cec_abci::observer::VerifiedReplay;
use cec_core::{
    Id,
    certificate::{Certificate, Receipt, Vote},
    wire::{Phase, Reader},
};
use cec_ledger::Mode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, &'static str>;
const RUN_ID: &str = "b22910aa7339422c9a51958d47e5a07c";
const MANIFEST_SHA256: &str = "e5fb5ed73d50842a14cc6695ae07c9dfb2a7a3ad0af0db18af6bdb026f058f50";
const MAX_INPUT: usize = 9 * 1024 * 1024;
const MAX_FRAME: usize = 65_536;
const MAX_HEIGHT: u64 = 512;
const MAX_HISTORY: u64 = 256 * 1024 * 1024;
const RECORDS: usize = 4 * 4 * 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Payment,
    ReservationCertificate,
    PublishVote,
    Receipt,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    node_index: usize,
    tx_id_hex: String,
    kind: Kind,
    artifact_hex: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    schema: String,
    history_directory: PathBuf,
    history_height: u64,
    artifacts: Vec<Artifact>,
}

fn require(condition: bool, code: &'static str) -> Result<()> {
    if condition { Ok(()) } else { Err(code) }
}

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn regular(path: &Path, root: &Path, maximum: u64, private: bool) -> Result<fs::Metadata> {
    let metadata = fs::symlink_metadata(path).map_err(|_| "INPUT_METADATA")?;
    let canonical = path.canonicalize().map_err(|_| "INPUT_CANONICAL_PATH")?;
    require(
        canonical == path
            && canonical.starts_with(root)
            && metadata.is_file()
            && !metadata.file_type().is_symlink()
            && metadata.len() <= maximum,
        "BOUNDED_REGULAR_INPUT",
    )?;
    if private {
        let uid = fs::metadata("/proc/self")
            .map_err(|_| "PROCESS_METADATA")?
            .uid();
        require(
            metadata.uid() == uid && metadata.mode() & 0o077 == 0,
            "PRIVATE_INPUT",
        )?;
    }
    Ok(metadata)
}

fn read(path: &Path, root: &Path, maximum: usize, private: bool) -> Result<Vec<u8>> {
    let metadata = regular(path, root, maximum as u64, private)?;
    let input = File::open(path).map_err(|_| "INPUT_OPEN")?;
    let opened = input.metadata().map_err(|_| "OPENED_METADATA")?;
    require(
        metadata.dev() == opened.dev() && metadata.ino() == opened.ino(),
        "INPUT_CHANGED",
    )?;
    let mut bytes = Vec::new();
    input
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "INPUT_READ")?;
    require(
        bytes.len() <= maximum && bytes.len() as u64 == metadata.len(),
        "INPUT_LENGTH_CHANGED",
    )?;
    Ok(bytes)
}

fn id(value: &str) -> Result<Id> {
    require(
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "ID_ENCODING",
    )?;
    cec_lab::id(value).map_err(|_| "ID_ENCODING")
}

fn signer_indices(certificate: &Certificate, n: usize) -> Result<BTreeSet<usize>> {
    // Called only after production certificate validation. This reads the
    // authenticated canonical bitmap; it is not an alternate signature check.
    let bytes = certificate.encode().map_err(|_| "CERTIFICATE_ENCODING")?;
    let mut reader = Reader::new(&bytes, MAX_FRAME).map_err(|_| "CERTIFICATE_BOUND")?;
    reader.take(33).map_err(|_| "CERTIFICATE_PREFIX")?;
    let bitmap = reader
        .bytes(n.div_ceil(8))
        .map_err(|_| "CERTIFICATE_BITMAP")?;
    Ok((0..n)
        .filter(|index| bitmap[index / 8] & (1 << (index % 8)) != 0)
        .collect())
}

fn run() -> Result<Value> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    require(
        args.len() == 4 && args[0] == "--run" && args[2] == "--input",
        "USAGE_RUN_INPUT",
    )?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .map_err(|_| "REPOSITORY_ROOT")?;
    let run = PathBuf::from(&args[1]);
    let input = PathBuf::from(&args[3]);
    require(
        run.canonicalize().map_err(|_| "RUN_PATH")? == run
            && run.starts_with(
                root.join(".local")
                    .canonicalize()
                    .map_err(|_| "LOCAL_ROOT")?,
            ),
        "PRIVATE_RUN_BOUNDARY",
    )?;
    let metadata = fs::symlink_metadata(&run).map_err(|_| "RUN_METADATA")?;
    require(
        metadata.is_dir()
            && metadata.mode() & 0o077 == 0
            && metadata.uid()
                == fs::metadata("/proc/self")
                    .map_err(|_| "PROCESS_METADATA")?
                    .uid(),
        "PRIVATE_RUN",
    )?;
    let manifest_bytes = read(&run.join("manifest.json"), &run, 1024 * 1024, true)?;
    require(
        sha(&manifest_bytes) == MANIFEST_SHA256,
        "FROZEN_MANIFEST_HASH",
    )?;
    let manifest: Value = serde_json::from_slice(&manifest_bytes).map_err(|_| "MANIFEST_JSON")?;
    require(
        manifest["run_id"] == RUN_ID
            && manifest["canonical_path"] == run.to_string_lossy().as_ref(),
        "FROZEN_RUN_ID",
    )?;
    require(
        input.starts_with(run.join("evidence")),
        "PUBLIC_JOB_BOUNDARY",
    )?;
    let raw = read(&input, &run, MAX_INPUT, true)?;
    let job: Job = serde_json::from_slice(&raw).map_err(|_| "JOB_JSON")?;
    require(
        job.schema == "cec-api-artifact-verification-v0"
            && job.artifacts.len() == RECORDS
            && (1..=MAX_HEIGHT).contains(&job.history_height),
        "JOB_DECLARED_BOUNDS",
    )?;
    let history_root = root
        .parent()
        .ok_or("PARENT_ROOT")?
        .join("cec-support/evidence/lab")
        .canonicalize()
        .map_err(|_| "REPORT_ROOT")?;
    require(
        job.history_directory
            .canonicalize()
            .map_err(|_| "HISTORY_PATH")?
            == job.history_directory
            && job.history_directory.starts_with(&history_root),
        "SANITIZED_HISTORY_BOUNDARY",
    )?;
    let mut history_bytes = 0_u64;
    for height in 1..=job.history_height {
        for (name, maximum) in [("block", 16 * 1024 * 1024), ("commit", 4 * 1024 * 1024)] {
            let metadata = regular(
                &job.history_directory.join(format!("{name}-{height}.json")),
                &history_root,
                maximum,
                false,
            )?;
            history_bytes = history_bytes
                .checked_add(metadata.len())
                .ok_or("HISTORY_ARITHMETIC")?;
            require(history_bytes <= MAX_HISTORY, "HISTORY_BYTE_BOUND")?;
        }
    }
    let genesis = cec_lab::load_genesis(&run).map_err(|_| "NATIVE_GENESIS_VALIDATION")?;
    let history = VerifiedReplay::replay(
        &genesis,
        &run.join("bin/cec-engine-observer"),
        &run.join("engine-genesis.json"),
        &job.history_directory,
        job.history_height,
    )
    .map_err(|_| "SIGNED_NATIVE_REPLAY")?;
    let ledger = history.ledger();
    let descriptor = ledger.descriptor();
    let roster = descriptor.roster();
    require(
        descriptor.mode() == Mode::Cec
            && roster.len() == 4
            && roster.quorum() == 3
            && ledger.committed_payments().len() == 4
            && descriptor.limits().max_frame_bytes == MAX_FRAME,
        "FROZEN_N4_FOUR_PAYMENTS",
    )?;
    let context = ledger.context();
    let crypto = genesis.crypto();
    let mut payments = BTreeMap::new();
    for committed in ledger.committed_payments() {
        let original = committed.payment();
        // Exact bytes were valid at their original committed height during
        // replay. Reverify the monetary relation/authorization against the
        // accumulated historical root set, without treating a historical
        // payment as a new spend of the now-spent nullifiers.
        let verified = crypto
            .verify_payment(
                original.bytes(),
                &ledger.payment_context(),
                ledger.accepted_roots(),
            )
            .map_err(|_| "COMMITTED_NATIVE_PAYMENT")?;
        require(verified.tx_id() == original.tx_id(), "COMMITTED_ID_BINDING")?;
        payments.insert(*verified.tx_id(), verified);
    }
    let mut seen = BTreeSet::new();
    let mut held_votes = BTreeSet::new();
    let mut required_signers: BTreeMap<Id, BTreeSet<usize>> = BTreeMap::new();
    let mut absent_votes = Vec::new();
    let mut verified_rows = Vec::new();
    let mut by_kind = BTreeMap::new();
    for artifact in &job.artifacts {
        let tx = id(&artifact.tx_id_hex)?;
        require(
            artifact.node_index < roster.len()
                && payments.contains_key(&tx)
                && seen.insert((artifact.node_index, tx, artifact.kind)),
            "UNIQUE_KNOWN_ARTIFACT_RECORD",
        )?;
        let Some(text) = &artifact.artifact_hex else {
            require(
                artifact.kind == Kind::PublishVote,
                "COMMITTED_ARTIFACT_MISSING",
            )?;
            absent_votes.push((artifact.node_index, tx));
            continue;
        };
        require(
            !text.is_empty()
                && text.len() <= MAX_FRAME * 2
                && text.len() % 2 == 0
                && text
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "ARTIFACT_HEX_BOUND",
        )?;
        let bytes = hex::decode(text).map_err(|_| "ARTIFACT_HEX")?;
        let payment = payments.get(&tx).ok_or("COMMITTED_PAYMENT_MISSING")?;
        match artifact.kind {
            Kind::Payment => require(bytes == payment.bytes(), "EXACT_COMMITTED_T")?,
            Kind::ReservationCertificate => {
                let rc = Certificate::decode(&bytes, roster)
                    .map_err(|_| "RC_DECODE")?
                    .verify(&context, roster)
                    .map_err(|_| "RC_VERIFY_STRICT")?;
                require(
                    rc.phase() == Phase::Reserve && rc.tx_id() == tx,
                    "RC_CONTEXT_ID_PHASE",
                )?;
            }
            Kind::PublishVote => {
                let vote = Vote::decode(&bytes).map_err(|_| "VOTE_DECODE")?;
                require(
                    vote.phase == Phase::Publish
                        && vote.tx == tx
                        && vote.signer as usize == artifact.node_index,
                    "LOCAL_VOTE_ID_PHASE_SIGNER",
                )?;
                roster
                    .verify_vote(&context, &vote)
                    .map_err(|_| "VOTE_VERIFY_STRICT")?;
                held_votes.insert((artifact.node_index, tx));
            }
            Kind::Receipt => {
                let receipt = Receipt::decode(
                    &bytes,
                    &context,
                    roster,
                    descriptor.limits().max_transaction_bytes,
                )
                .map_err(|_| "RECEIPT_VERIFY_STRICT")?;
                require(
                    receipt.payment == payment.bytes(),
                    "RECEIPT_EXACT_COMMITTED_T",
                )?;
                required_signers
                    .entry(tx)
                    .or_default()
                    .extend(signer_indices(receipt.publish.certificate(), roster.len())?);
            }
        }
        *by_kind.entry(artifact.kind).or_insert(0_usize) += 1;
        verified_rows.push(
            json!({"node_index":artifact.node_index,"tx_id_hex":artifact.tx_id_hex,
            "kind":artifact.kind,"bytes":bytes.len(),"sha256":sha(&bytes)}),
        );
    }
    // Sixty-four distinct records over exactly four nodes, payments, and kinds
    // is complete coverage. Every observed valid PC creates a retention duty
    // for its actual signers, including signers outside another RC/PC variant.
    require(seen.len() == RECORDS, "COMPLETE_ARTIFACT_MATRIX")?;
    for (tx, signers) in &required_signers {
        for index in signers {
            require(
                held_votes.contains(&(*index, *tx)),
                "PC_SIGNER_VOTE_NOT_RETAINED",
            )?;
        }
    }
    for (index, tx) in &absent_votes {
        require(
            required_signers
                .get(tx)
                .is_some_and(|signers| !signers.contains(index)),
            "ABSENCE_NOT_JUSTIFIED",
        )?;
    }
    require(
        required_signers.len() == 4 && by_kind.get(&Kind::PublishVote).copied().unwrap_or(0) >= 12,
        "ALL_PAYMENTS_QUORUM_VOTES_RETAINED",
    )?;
    Ok(
        json!({"schema":"cec-api-artifact-verification-result-v0","status":"PASS",
        "run_id":RUN_ID,"history_height":ledger.height(),"history_state_hash_hex":hex::encode(ledger.state_hash()),
        "native_tip_hex":hex::encode(history.native_tip()),"verified_artifacts":verified_rows.len(),"by_kind":by_kind,
        "absent_non_pc_signer_votes":absent_votes.len(),"native_payments_reverified":payments.len(),
        "job_sha256":sha(&raw),"source_sha256":sha(include_bytes!("artifact_verify.rs")),
        "cargo_lock_sha256":sha(include_bytes!("../../../Cargo.lock")),"artifacts":verified_rows,
        "scope":"exact historically committed T; production native proof/authorization; strict RC, local publication vote and complete receipt verification; no new-spend acceptance or DB mutation"}),
    )
}

fn main() {
    match run() {
        Ok(result) => println!("{result}"),
        Err(code) => {
            eprintln!("ARTIFACT_VERIFY_REJECT {code}");
            std::process::exit(1);
        }
    }
}
