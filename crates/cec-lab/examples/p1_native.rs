//! Genuine stopped-node corpus preparation through production durable writers.
//! No fixture signing, receipt installation, engine submission or state reset.
use cec_abci::genesis::ApplicationGenesis;
use cec_core::{
    certificate::{Certificate, Receipt},
    wire::{Phase, put_bytes},
};
use cec_crypto::ProfileArtifacts;
use cec_store::{DurableWriter, VoteOutcome, WriterConfig, WriterResourceLimits};
use cec_wallet::{PaymentRequest, Wallet};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    time::Instant,
};

type Result<T> = std::result::Result<T, &'static str>;
const MAX_MEASURED: usize = 1000;
const JSON_MAX_BYTES: u64 = 64 * 1024 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    run_directory: PathBuf,
    run_id: String,
    manifest_sha256: String,
    helper_sha256: String,
    output_directory: PathBuf,
    measured_count: usize,
    #[serde(default = "default_signer_count")]
    signer_count: usize,
}
fn default_signer_count() -> usize {
    9
}
fn need(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(code) }
}
fn sha(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}
fn inside(root: &Path, path: &Path) -> Result<()> {
    need(
        path.is_absolute()
            && path.starts_with(root)
            && path != root
            && path
                .components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
        "PATH_BOUNDARY",
    )?;
    let mut current = root.to_path_buf();
    for part in path
        .strip_prefix(root)
        .map_err(|_| "PATH_BOUNDARY")?
        .components()
    {
        current.push(part);
        if let Ok(m) = fs::symlink_metadata(&current) {
            need(!m.file_type().is_symlink(), "SYMLINK_REFUSED")?;
        }
    }
    Ok(())
}
fn private(path: &Path, directory: bool) -> Result<()> {
    let m = fs::symlink_metadata(path).map_err(|_| "PRIVATE_PATH")?;
    let owner = fs::metadata("/proc/self").map_err(|_| "OWNER")?.uid();
    need(
        m.uid() == owner
            && m.mode() & 0o077 == 0
            && !m.file_type().is_symlink()
            && if directory { m.is_dir() } else { m.is_file() },
        "PRIVATE_PATH",
    )
}
fn read(path: &Path, maximum: u64) -> Result<Vec<u8>> {
    private(path, false)?;
    need(
        fs::metadata(path).map_err(|_| "READ_METADATA")?.len() <= maximum,
        "INPUT_BOUND",
    )?;
    fs::read(path).map_err(|_| "READ_INPUT")
}
fn value(path: &Path) -> Result<Value> {
    serde_json::from_slice(&read(path, JSON_MAX_BYTES)?).map_err(|_| "JSON_INPUT")
}
fn text<'a>(v: &'a Value, field: &str) -> Result<&'a str> {
    v[field].as_str().ok_or("JSON_FIELD")
}
fn id(encoded: &str) -> Result<[u8; 32]> {
    need(
        encoded.len() == 64
            && encoded
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "ID_ENCODING",
    )?;
    hex::decode(encoded)
        .map_err(|_| "ID_ENCODING")?
        .try_into()
        .map_err(|_| "ID_ENCODING")
}
fn new_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| "NEW_DIRECTORY")
}
fn write(path: &Path, raw: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "NEW_OUTPUT")?;
    f.write_all(raw).map_err(|_| "OUTPUT_WRITE")?;
    f.sync_all().map_err(|_| "OUTPUT_SYNC")?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o400)).map_err(|_| "OUTPUT_MODE")?;
    File::open(path.parent().ok_or("OUTPUT_PARENT")?)
        .and_then(|f| f.sync_all())
        .map_err(|_| "OUTPUT_SYNC")
}
fn json_output(path: &Path, v: Value) -> Result<()> {
    write(
        path,
        &serde_json::to_vec_pretty(&v).map_err(|_| "OUTPUT_ENCODING")?,
    )
}
fn pinned(run: &Path, manifest: &Value, relative: &str) -> Result<PathBuf> {
    let path = run.join(relative);
    inside(run, &path)?;
    let expected = manifest["immutable_files_sha256"][relative]
        .as_str()
        .ok_or("UNPINNED_INPUT")?;
    need(
        sha(&read(&path, 64 * 1024 * 1024)?) == expected,
        "IMMUTABLE_INPUT_CHANGED",
    )?;
    Ok(path)
}
fn prebuild(plan_path: &Path) -> Result<Value> {
    let started = Instant::now();
    let plan: Plan =
        serde_json::from_slice(&read(plan_path, 64 * 1024)?).map_err(|_| "PLAN_ENCODING")?;
    need(
        plan.schema == "cec-p1-corpus-plan-v1"
            && (1..=MAX_MEASURED).contains(&plan.measured_count)
            && (7..=9).contains(&plan.signer_count),
        "PLAN_BOUND",
    )?;
    let run = &plan.run_directory;
    private(run, true)?;
    need(
        run.canonicalize().map_err(|_| "RUN_CANONICAL")? == *run,
        "RUN_CANONICAL",
    )?;
    inside(run, plan_path)?;
    inside(run, &plan.output_directory)?;
    let repository =
        PathBuf::from(std::env::var_os("CEC_LAB_REPOSITORY").ok_or("REPOSITORY_REQUIRED")?);
    need(
        repository.is_absolute()
            && repository.canonicalize().map_err(|_| "REPOSITORY")? == repository,
        "REPOSITORY",
    )?;
    inside(&repository.join(".local"), run)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(run.join("operation.lock"))
        .map_err(|_| "RUN_LOCK")?;
    lock.try_lock().map_err(|_| "RUN_BUSY")?;
    let raw_manifest = read(&run.join("manifest.json"), JSON_MAX_BYTES)?;
    need(sha(&raw_manifest) == plan.manifest_sha256, "MANIFEST_PIN")?;
    need(
        String::from_utf8(read(&run.join("manifest.sha256"), 128)?)
            .map_err(|_| "MANIFEST_SIDECAR")?
            .trim()
            == plan.manifest_sha256,
        "MANIFEST_SIDECAR",
    )?;
    let manifest: Value = serde_json::from_slice(&raw_manifest).map_err(|_| "MANIFEST_ENCODING")?;
    let sentinel = value(&run.join("RUN-SENTINEL.json"))?;
    need(
        text(&manifest, "run_id")? == plan.run_id
            && text(&sentinel, "run_id")? == plan.run_id
            && manifest["canonical_path"] == run.to_string_lossy().as_ref()
            && sentinel["canonical_path"] == manifest["canonical_path"]
            && manifest["mode"] == "cec"
            && manifest["resources"]["checkpoint_interval_ms"] == 15000,
        "RUN_IDENTITY",
    )?;
    let rows = manifest["validators"]
        .as_array()
        .ok_or("VALIDATOR_ROSTER")?;
    need(rows.len() == 9, "N9_REQUIRED")?;
    let processes = value(&run.join("processes.json"))?;
    need(
        processes["run_id"] == plan.run_id
            && processes["manifest_sha256"] == plan.manifest_sha256
            && processes["processes"].as_array().is_some_and(Vec::is_empty),
        "NEVER_STARTED_RUN_REQUIRED",
    )?;
    let image = std::env::current_exe().map_err(|_| "SELF_IMAGE")?;
    need(
        sha(&read(&image, 1024 * 1024 * 1024)?) == plan.helper_sha256,
        "HELPER_PIN",
    )?;
    let compiled = cec_lab::profile_identity().map_err(|_| "COMPILED_PROFILE_IDENTITY")?;
    need(
        compiled["driver_sha256"] == manifest["driver_sha256"],
        "COMPILED_DRIVER_IDENTITY",
    )?;
    for name in [
        "crypto-profile.json",
        "crypto-lock.json",
        "verification-key.bin",
        "Cargo.lock",
    ] {
        let profile_path = run.join("profile").join(name);
        inside(run, &profile_path)?;
        need(
            compiled["artifact_sha256"][name] == sha(&read(&profile_path, 64 * 1024 * 1024)?),
            "COMPILED_RUN_PROFILE_IDENTITY",
        )?;
    }
    let helper = run.join(text(&manifest["binaries"]["helper"], "file")?);
    inside(run, &helper)?;
    need(
        sha(&read(&helper, 1024 * 1024 * 1024)?)
            == text(&manifest["binaries"]["helper"], "sha256")?,
        "OBSERVER_PIN",
    )?;
    let genesis_path = pinned(run, &manifest, "engine-genesis.json")?;
    let genesis = ApplicationGenesis::load(
        &helper,
        &genesis_path,
        id(&sha(&read(&genesis_path, 64 * 1024 * 1024)?))?,
        id(text(&manifest, "config_hash_hex")?)?,
        ProfileArtifacts::embedded(),
    )
    .map_err(|_| "GENESIS_VERIFICATION")?;
    let ledger = genesis.ledger();
    let crypto = genesis.crypto();
    need(
        ledger.height() == 0
            && ledger.descriptor().roster().len() == 9
            && ledger.descriptor().roster().quorum() == 7,
        "GENESIS_N9_Q7",
    )?;
    let mut writers = Vec::new();
    for row in rows {
        let config_path = pinned(run, &manifest, text(row, "node_config")?)?;
        let config = value(&config_path)?;
        let database = PathBuf::from(text(&config, "database")?);
        let identity = PathBuf::from(text(&config, "identity")?);
        inside(run, &database)?;
        inside(run, &identity)?;
        let writer = DurableWriter::open_with_limits(
            WriterConfig { database, identity },
            ledger.clone(),
            ProfileArtifacts::embedded(),
            WriterResourceLimits::default(),
        )
        .map_err(|_| "DURABLE_WRITER_OPEN")?;
        need(
            writer.committed_head().map_err(|_| "WRITER_HEAD")?.height == 0
                && writer.status().map_err(|_| "WRITER_STATUS")?.reserve_count == 0,
            "FRESH_WRITER_REQUIRED",
        )?;
        writers.push(writer);
    }
    new_dir(&plan.output_directory)?;
    let mut entries = Vec::new();
    let mut nullifiers = BTreeSet::new();
    for index in 0..=plan.measured_count {
        let sender = value(&pinned(
            run,
            &manifest,
            &format!("wallet-configs/p1-s{index:02}.json"),
        )?)?;
        let recipient = value(&pinned(
            run,
            &manifest,
            &format!("wallet-configs/p1-r{index:02}.json"),
        )?)?;
        let open_wallet = |v: &Value| -> Result<Wallet> {
            let wallet = PathBuf::from(text(v, "wallet_dir")?);
            let keyring = PathBuf::from(text(v, "keyring_dir")?);
            inside(run, &wallet)?;
            inside(run, &keyring)?;
            Wallet::open(&wallet, &keyring).map_err(|_| "WALLET_OPEN")
        };
        let mut receiver = open_wallet(&recipient)?;
        let address = receiver.receiver().map_err(|_| "RECIPIENT_ADDRESS")?;
        drop(receiver);
        let request = PaymentRequest::from_address(&address, &ledger.context().network, 100)
            .map_err(|_| "PAYMENT_REQUEST")?;
        let mut wallet = open_wallet(&sender)?;
        need(
            wallet.pending_ids().next().is_none(),
            "FRESH_WALLET_REQUIRED",
        )?;
        // Reopening preserves the durable journal, but eligibility is derived
        // again only from this authenticated, exact pinned genesis at height0.
        wallet
            .initialize_genesis(&crypto, &ledger, ledger.genesis_hash())
            .map_err(|_| "VERIFIED_GENESIS_WALLET_HANDOFF")?;
        let payment = wallet
            .prepare_payment(&crypto, &request)
            .map_err(|_| "DURABLE_PAYMENT_PREPARATION")?;
        let bytes = payment.bytes();
        let tx = *payment.tx_id();
        let verified = crypto
            .verify_payment(bytes, &ledger.payment_context(), ledger.accepted_roots())
            .map_err(|_| "REAL_PAYMENT_VERIFICATION")?;
        need(
            verified.nullifiers().iter().all(|n| nullifiers.insert(*n)),
            "DISTINCT_NULLIFIERS_REQUIRED",
        )?;
        let mut reserve = Vec::new();
        for writer in writers.iter().take(plan.signer_count) {
            match writer.reserve(bytes).map_err(|_| "DURABLE_RESERVE")? {
                VoteOutcome::Vote(v) => reserve.push(v.vote),
                _ => return Err("RESERVE_NOT_VOTE"),
            }
        }
        let rc = Certificate::collect(
            &ledger.context(),
            ledger.descriptor().roster(),
            Phase::Reserve,
            tx,
            &reserve[..7],
        )
        .map_err(|_| "REAL_RESERVE_CERTIFICATE")?;
        let rc_bytes = rc.encode().map_err(|_| "CERTIFICATE_ENCODING")?;
        let mut publish = Vec::new();
        for writer in writers.iter().take(plan.signer_count) {
            match writer
                .publish(bytes, &rc_bytes)
                .map_err(|_| "DURABLE_PUBLISH")?
            {
                VoteOutcome::Vote(v) => publish.push(v.vote),
                _ => return Err("PUBLISH_NOT_VOTE"),
            }
        }
        let pc = Certificate::collect(
            &ledger.context(),
            ledger.descriptor().roster(),
            Phase::Publish,
            tx,
            &publish[..7],
        )
        .map_err(|_| "REAL_PUBLISH_CERTIFICATE")?;
        let receipt = Receipt::encode(bytes, &rc, &pc).map_err(|_| "RECEIPT_ENCODING")?;
        let mut entry = Vec::new();
        put_bytes(&mut entry, &receipt).map_err(|_| "ENTRY_ENCODING")?;
        need(
            entry.len() <= ledger.descriptor().limits().max_checkpoint_bytes,
            "NATIVE_ENTRY_BOUND",
        )?;
        for writer in &writers {
            need(
                writer
                    .artifacts(cec_store::ArtifactKind::Receipt, tx, 1)
                    .map_err(|_| "RECEIPT_LOOKUP")?
                    .is_empty(),
                "PREMATURE_RECEIPT_INSTALLATION",
            )?;
        }
        let name = format!("entry-{index:02}.bin");
        write(&plan.output_directory.join(&name), &entry)?;
        entries.push(json!({"sample": if index == 0 { "warmup" } else { "measured" }, "tx_id_hex": hex::encode(tx),
            "file":name,"sha256":sha(&entry),"native_bytes":entry.len(),"receipt_bytes":receipt.len(),"payment_bytes":bytes.len()}));
        json_output(
            &plan
                .output_directory
                .join(format!("progress-{index:02}.json")),
            json!({"prepared_count":entries.len(),
            "elapsed_ns":started.elapsed().as_nanos().to_string(),"durable_reserve_votes":reserve.len(),"durable_publish_votes":publish.len()}),
        )?;
    }
    drop(writers);
    let result = json!({"schema":"cec-p1-receipt-corpus-v1","status":"PASS","run_id":plan.run_id,
        "manifest_sha256":plan.manifest_sha256,"helper_sha256":plan.helper_sha256,"genesis_sha256":sha(&read(&genesis_path,64*1024*1024)?),
        "validators":9,"quorum":7,"signer_count":plan.signer_count,"measured_count":plan.measured_count,"entries":entries,
        "preparation_elapsed_ns":started.elapsed().as_nanos().to_string(),
        "signing":"production DurableWriter reserve/publish on original identities; exact seven-vote certificates",
        "receipt_installation":"none; avoids native startup availability relay","timed_scope":"native checkpoint-only receipt submission; durable signing preparation excluded"});
    json_output(&plan.output_directory.join("corpus.json"), result.clone())?;
    Ok(json!({"status":"PASS","prepared_count":plan.measured_count+1,"validators":9,"quorum":7}))
}
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("P1_CORPUS_PANIC_REDACTED")));
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let result = if args.len() == 2 && args[0] == "--plan" {
        prebuild(Path::new(&args[1]))
    } else {
        Err("PLAN_REQUIRED")
    };
    match result {
        Ok(value) => println!("{value}"),
        Err(code) => {
            eprintln!("P1_CORPUS_{code}");
            std::process::exit(1);
        }
    }
}
