//! Development-only exact candidate scan; no campaign gates or wallet mutations.
//! Usage: payment100_privacy PRIVATE_PLAN_JSON
#![allow(dead_code)]
pub use cec_wallet::{Result, WalletError};
#[path = "../src/secret_store.rs"]
mod secret_store;

use cec_abci::{cli::ProfileFiles, genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_crypto::ReceivedNote;
use orchard::{
    keys::{FullViewingKey, Scope, SpendingKey},
    note::ExtractedNoteCommitment,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

type ScanResult<T> = std::result::Result<T, &'static str>;
const FILE_LIMIT: usize = 64 * 1024 * 1024;
const TOTAL_LIMIT: usize = 128 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    wallet_dir: PathBuf,
    keyring_dir: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    run_directory: PathBuf,
    history_directory: PathBuf,
    history_height: u64,
    candidate_directory: PathBuf,
    output_file: PathBuf,
    private_values_file: PathBuf,
    expected_wallet_count: usize,
    #[serde(default)]
    smoke: bool,
    wallets: Vec<Source>,
}
#[derive(Deserialize)]
struct Disk {
    version: String,
    seed: [u8; 32],
    network: [u8; 32],
    profile: [u8; 32],
    operations: Vec<Transaction>,
    receipts: Vec<Transaction>,
}
#[derive(Deserialize)]
struct Transaction {
    tx: [u8; 32],
}
impl Drop for Disk {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}
impl Drop for Transaction {
    fn drop(&mut self) {
        self.tx.zeroize();
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateValues {
    values: Vec<String>,
}
impl Drop for PrivateValues {
    fn drop(&mut self) {
        for value in &mut self.values {
            value.zeroize();
        }
    }
}

fn need(value: bool, failure: &'static str) -> ScanResult<()> {
    if value { Ok(()) } else { Err(failure) }
}
fn directory(path: &Path, private: bool) -> ScanResult<()> {
    let meta = fs::symlink_metadata(path).map_err(|_| "SCAN_DIRECTORY")?;
    need(
        path.is_absolute()
            && path.canonicalize().map_err(|_| "SCAN_DIRECTORY")? == path
            && meta.is_dir()
            && meta.uid() == unsafe { libc::geteuid() }
            && (!private || meta.permissions().mode() & 0o077 == 0),
        "SCAN_DIRECTORY",
    )
}
fn scoped(path: &Path, root: &Path) -> ScanResult<()> {
    need(
        path != root
            && path.starts_with(root)
            && path.canonicalize().map_err(|_| "SCAN_PATH")? == path,
        "SCAN_PATH",
    )
}
fn read(path: &Path, max: usize, private: bool) -> ScanResult<Zeroizing<Vec<u8>>> {
    let meta = fs::symlink_metadata(path).map_err(|_| "SCAN_FILE")?;
    need(
        meta.is_file()
            && meta.len() <= max as u64
            && (!private || meta.permissions().mode() & 0o077 == 0),
        "SCAN_FILE",
    )?;
    let raw = Zeroizing::new(secret_store::read_private(path, max).map_err(|_| "SCAN_FILE")?);
    Ok(raw)
}
fn base64(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len().div_ceil(3) * 4));
    for b in bytes.chunks(3) {
        let value = ((b[0] as u32) << 16)
            | ((b.get(1).copied().unwrap_or(0) as u32) << 8)
            | b.get(2).copied().unwrap_or(0) as u32;
        out.extend([
            ABC[((value >> 18) & 63) as usize],
            ABC[((value >> 12) & 63) as usize],
            if b.len() > 1 {
                ABC[((value >> 6) & 63) as usize]
            } else {
                b'='
            },
            if b.len() > 2 {
                ABC[(value & 63) as usize]
            } else {
                b'='
            },
        ]);
    }
    out
}
fn add(patterns: &mut Vec<Zeroizing<Vec<u8>>>, raw: &[u8]) -> ScanResult<()> {
    need(
        !raw.is_empty() && raw.len() <= 8192 && patterns.len() < 50_000,
        "SCAN_PATTERN_LIMIT",
    )?;
    patterns.push(Zeroizing::new(raw.to_vec()));
    if raw.len() >= 32 {
        patterns.push(Zeroizing::new(hex::encode(raw).into_bytes()));
        patterns.push(Zeroizing::new(hex::encode_upper(raw).into_bytes()));
        patterns.push(base64(raw));
        patterns.push(Zeroizing::new(
            serde_json::to_vec(raw).map_err(|_| "SCAN_PATTERN")?,
        ));
    }
    Ok(())
}
fn note_patterns(
    patterns: &mut Vec<Zeroizing<Vec<u8>>>,
    ledger: &cec_ledger::Ledger,
    received: Vec<ReceivedNote>,
    first: u64,
    notes: &mut usize,
    witnesses: &mut usize,
) -> ScanResult<()> {
    for note in received {
        add(patterns, note.note.rseed().as_bytes())?;
        add(patterns, &note.address.to_raw_address_bytes())?;
        let address = Zeroizing::new(
            cec_wallet::address::encode_address(&ledger.context().network, &note.address)
                .map_err(|_| "SCAN_NOTE")?,
        );
        add(patterns, address.as_bytes())?;
        let path = ledger
            .tree()
            .witness(first + note.action_index as u64)
            .map_err(|_| "SCAN_WITNESS")?;
        need(
            path.root(ExtractedNoteCommitment::from(note.note.commitment()))
                .to_bytes()
                == ledger.root(),
            "SCAN_WITNESS",
        )?;
        let mut encoded = Zeroizing::new(Vec::with_capacity(1028));
        encoded.extend_from_slice(&path.position().to_le_bytes());
        for sibling in path.auth_path() {
            encoded.extend_from_slice(&sibling.to_bytes());
        }
        add(patterns, &encoded)?;
        *notes += 1;
        *witnesses += 1;
    }
    Ok(())
}
fn candidate_files(root: &Path, at: &Path, files: &mut Vec<PathBuf>) -> ScanResult<()> {
    need(files.len() < 256, "SCAN_CANDIDATE_LIMIT")?;
    for entry in fs::read_dir(at).map_err(|_| "SCAN_CANDIDATE")? {
        let path = entry.map_err(|_| "SCAN_CANDIDATE")?.path();
        scoped(&path, root)?;
        let meta = fs::symlink_metadata(&path).map_err(|_| "SCAN_CANDIDATE")?;
        need(!meta.file_type().is_symlink(), "SCAN_CANDIDATE")?;
        if meta.is_dir() {
            directory(&path, true)?;
            candidate_files(root, &path, files)?;
        } else {
            need(meta.is_file(), "SCAN_CANDIDATE")?;
            files.push(path);
        }
    }
    need(files.len() <= 256, "SCAN_CANDIDATE_LIMIT")
}
fn execute(plan_path: &Path) -> ScanResult<Value> {
    let raw = read(plan_path, 1024 * 1024, true)?;
    let plan: Plan = serde_json::from_slice(&raw).map_err(|_| "SCAN_PLAN")?;
    need(
        plan.schema == "cec-payment100-privacy-plan-v1"
            && plan.wallets.len() == plan.expected_wallet_count
            && (plan.expected_wallet_count == 200
                || (plan.smoke && plan.expected_wallet_count == 4))
            && (1..=4096).contains(&plan.history_height),
        "SCAN_PLAN",
    )?;
    let run = &plan.run_directory;
    directory(run, true)?;
    scoped(plan_path, run)?;
    scoped(&plan.private_values_file, run)?;
    directory(&plan.history_directory, true)?;
    scoped(&plan.history_directory, run)?;
    directory(&plan.candidate_directory, true)?;
    let output_parent = plan.output_file.parent().ok_or("SCAN_OUTPUT")?;
    directory(output_parent, true)?;
    need(
        output_parent.starts_with(run)
            && !plan.output_file.starts_with(&plan.candidate_directory)
            && plan.output_file.file_name().is_some()
            && !plan.output_file.exists(),
        "SCAN_OUTPUT",
    )?;
    let sentinel: Value =
        serde_json::from_slice(&read(&run.join("RUN-SENTINEL.json"), 65536, true)?)
            .map_err(|_| "SCAN_RUN")?;
    need(
        sentinel["schema"] == "cec-lab-run-v0"
            && sentinel["canonical_path"].as_str() == run.to_str(),
        "SCAN_RUN",
    )?;
    let manifest: Value =
        serde_json::from_slice(&read(&run.join("manifest.json"), 1024 * 1024, true)?)
            .map_err(|_| "SCAN_RUN")?;
    need(manifest["run_id"] == sentinel["run_id"], "SCAN_RUN")?;
    let id = |value: &Value| -> ScanResult<[u8; 32]> {
        hex::decode(value.as_str().ok_or("SCAN_ID")?)
            .map_err(|_| "SCAN_ID")?
            .try_into()
            .map_err(|_| "SCAN_ID")
    };
    let profile = ProfileFiles::load(&run.join("profile")).map_err(|_| "SCAN_PROFILE")?;
    let genesis = ApplicationGenesis::load(
        &run.join("bin/cec-engine-observer"),
        &run.join("engine-genesis.json"),
        id(&manifest["engine_genesis_sha256"])?,
        id(&manifest["config_hash_hex"])?,
        profile.artifacts(),
    )
    .map_err(|_| "SCAN_GENESIS")?;
    let replay = VerifiedReplay::replay(
        &genesis,
        &run.join("bin/cec-engine-observer"),
        &run.join("engine-genesis.json"),
        &plan.history_directory,
        plan.history_height,
    )
    .map_err(|_| "SCAN_HISTORY")?;
    let ledger = replay.ledger();
    let generated: Value = serde_json::from_slice(&read(
        &run.join("generated-public.json"),
        1024 * 1024,
        true,
    )?)
    .map_err(|_| "SCAN_RUN")?;
    let expected_names: BTreeSet<String> = generated["wallet_names"]
        .as_array()
        .ok_or("SCAN_WALLET_ROSTER")?
        .iter()
        .map(|name| name.as_str().map(str::to_owned).ok_or("SCAN_WALLET_ROSTER"))
        .collect::<ScanResult<_>>()?;
    need(
        expected_names.len() == plan.expected_wallet_count,
        "SCAN_WALLET_ROSTER",
    )?;
    let mut paths = BTreeSet::new();
    let mut seeds = BTreeSet::new();
    let mut wrapping = BTreeSet::new();
    let mut patterns = Vec::new();
    let mut notes = 0;
    let mut witnesses = 0;
    let mut tx_ids = 0;
    let mut names = BTreeSet::new();
    let mut stores = Vec::new();
    for source in &plan.wallets {
        directory(&source.wallet_dir, true)?;
        directory(&source.keyring_dir, true)?;
        need(
            source.wallet_dir.parent() == Some(run.join("wallets").as_path())
                && source.keyring_dir.parent() == Some(run.join("keyrings").as_path())
                && source.wallet_dir.file_name() == source.keyring_dir.file_name()
                && paths.insert(source.wallet_dir.clone()),
            "SCAN_WALLET_PATH",
        )?;
        let (store, plain) =
            secret_store::EncryptedStore::open(&source.wallet_dir, &source.keyring_dir)
                .map_err(|_| "SCAN_WALLET_OPEN")?;
        let disk: Disk = serde_json::from_slice(&plain).map_err(|_| "SCAN_WALLET_FORMAT")?;
        need(
            disk.version == "cec-private-wallet-v1"
                && disk.network == ledger.context().network
                && disk.profile == ledger.context().profile
                && seeds.insert(<[u8; 32]>::from(Sha256::digest(disk.seed))),
            "SCAN_WALLET_IDENTITY",
        )?;
        add(&mut patterns, &disk.seed)?;
        let sk = SpendingKey::from_zip32_seed(&disk.seed, 1, zip32::AccountId::ZERO)
            .map_err(|_| "SCAN_KEY")?;
        add(&mut patterns, sk.to_bytes())?;
        let fvk = FullViewingKey::from(&sk);
        let fvk_raw = Zeroizing::new(fvk.to_bytes());
        add(&mut patterns, fvk_raw.as_slice())?;
        let name = source
            .wallet_dir
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("SCAN_WALLET_NAME")?;
        need(names.insert(name.to_owned()), "SCAN_WALLET_ROSTER")?;
        add(&mut patterns, name.as_bytes())?;
        let identity = read(&source.keyring_dir.join("identity.txt"), 256, true)?;
        need(
            wrapping.insert(<[u8; 32]>::from(Sha256::digest(identity.as_slice()))),
            "SCAN_WRAPPING_IDENTITY",
        )?;
        add(&mut patterns, &identity)?;
        for scope in [Scope::External, Scope::Internal] {
            let ivk = fvk.to_ivk(scope);
            let ivk_raw = Zeroizing::new(ivk.to_bytes());
            add(&mut patterns, ivk_raw.as_slice())?;
            for (index, entry) in ledger.genesis_entries().iter().enumerate() {
                note_patterns(
                    &mut patterns,
                    ledger,
                    entry.trial_decrypt(&ivk),
                    index as u64 * 2,
                    &mut notes,
                    &mut witnesses,
                )?;
            }
            for entry in ledger.committed_payments() {
                note_patterns(
                    &mut patterns,
                    ledger,
                    entry.payment().trial_decrypt(&ivk),
                    entry.first_position(),
                    &mut notes,
                    &mut witnesses,
                )?;
            }
        }
        // Every benchmark wallet issues its first external receiver from index zero.
        let address = fvk.address_at(zip32::DiversifierIndex::from([0; 11]), Scope::External);
        add(&mut patterns, &address.to_raw_address_bytes())?;
        let encoded = Zeroizing::new(
            cec_wallet::address::encode_address(&disk.network, &address)
                .map_err(|_| "SCAN_ADDRESS")?,
        );
        add(&mut patterns, encoded.as_bytes())?;
        for tx in disk.operations.iter().chain(disk.receipts.iter()) {
            add(&mut patterns, &tx.tx)?;
            tx_ids += 1;
        }
        store.check_current().map_err(|_| "SCAN_WALLET_CHANGED")?;
        stores.push(store);
    }
    need(names == expected_names, "SCAN_WALLET_ROSTER")?;
    let values: PrivateValues =
        serde_json::from_slice(&read(&plan.private_values_file, 1024 * 1024, true)?)
            .map_err(|_| "SCAN_PRIVATE_VALUES")?;
    need(values.values.len() <= 2000, "SCAN_PRIVATE_VALUES")?;
    for value in &values.values {
        add(&mut patterns, value.as_bytes())?;
    }
    let mut buckets: Vec<Vec<&[u8]>> = (0..256).map(|_| Vec::new()).collect();
    for pattern in &patterns {
        buckets[pattern[0] as usize].push(pattern.as_slice());
    }
    let contains = |bytes: &[u8]| -> bool {
        bytes.iter().enumerate().any(|(index, first)| {
            buckets[*first as usize]
                .iter()
                .any(|pattern| bytes[index..].starts_with(pattern))
        })
    };
    let mut files = Vec::new();
    candidate_files(
        &plan.candidate_directory,
        &plan.candidate_directory,
        &mut files,
    )?;
    files.sort();
    need(!files.is_empty(), "SCAN_CANDIDATE_EMPTY")?;
    let mut total = 0usize;
    let mut bindings = Vec::new();
    for path in &files {
        let bytes = read(path, FILE_LIMIT, true)?;
        total = total
            .checked_add(bytes.len())
            .ok_or("SCAN_CANDIDATE_LIMIT")?;
        need(total <= TOTAL_LIMIT, "SCAN_CANDIDATE_LIMIT")?;
        need(!contains(&bytes), "SCAN_PRIVATE_PATTERN_FOUND")?;
        let relative = path
            .strip_prefix(&plan.candidate_directory)
            .map_err(|_| "SCAN_CANDIDATE")?;
        need(
            !contains(relative.as_os_str().as_encoded_bytes()),
            "SCAN_PRIVATE_PATTERN_FOUND",
        )?;
        bindings.push(json!({"file":path.strip_prefix(&plan.candidate_directory).map_err(|_| "SCAN_CANDIDATE")?,
            "bytes":bytes.len(),"sha256":hex::encode(Sha256::digest(bytes.as_slice()))}));
    }
    for store in &stores {
        store.check_current().map_err(|_| "SCAN_WALLET_CHANGED")?;
    }
    let result = json!({"schema":"cec-payment100-privacy-result-v1","status":"PASS",
        "wallet_count":plan.wallets.len(),"seed_count":seeds.len(),"wrapping_identity_count":wrapping.len(),
        "derived_spending_key_count":plan.wallets.len(),"derived_viewing_key_count":plan.wallets.len(),
        "wallet_name_count":paths.len(),"first_external_address_count":plan.wallets.len(),
        "note_rseed_count":notes,"complete_committed_witness_count":witnesses,"wallet_transaction_id_count":tx_ids,
        "extra_private_value_count":values.values.len(),"pattern_count":patterns.len(),
        "scanned_files":files.len(),"scanned_bytes":total,"candidate_files":bindings,
        "scope":"standalone development; exact staged bytes and all declared wallets; no campaign acceptance"});
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&plan.output_file)
        .map_err(|_| "SCAN_OUTPUT")?;
    out.write_all(&serde_json::to_vec_pretty(&result).map_err(|_| "SCAN_OUTPUT")?)
        .map_err(|_| "SCAN_OUTPUT")?;
    out.sync_all().map_err(|_| "SCAN_OUTPUT")?;
    File::open(output_parent)
        .and_then(|file| file.sync_all())
        .map_err(|_| "SCAN_OUTPUT")?;
    Ok(result)
}
fn main() {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.len() != 1 {
        eprintln!("SCAN_ARGUMENTS");
        std::process::exit(2);
    }
    match execute(Path::new(&args[0])) {
        Ok(result) => println!("{result}"),
        Err(failure) => {
            eprintln!("{failure}");
            std::process::exit(1);
        }
    }
}
