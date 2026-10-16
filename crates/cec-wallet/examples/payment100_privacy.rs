//! Development-only exact candidate scan; no campaign gates or wallet mutations.
//! Usage: payment100_privacy PRIVATE_PLAN_JSON
#![allow(dead_code)]
pub use cec_wallet::{Result, WalletError};
#[path = "../src/secret_store.rs"]
mod secret_store;

use cec_abci::{cli::ProfileFiles, genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_crypto::{CommitmentTree, NativeCrypto, PAYMENT_BYTES, ReceivedNote, VerifiedPayment};
use orchard::{
    keys::{FullViewingKey, Scope, SpendingKey},
    note::ExtractedNoteCommitment,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

type ScanResult<T> = std::result::Result<T, &'static str>;
const FILE_LIMIT: usize = 64 * 1024 * 1024;
const TOTAL_LIMIT: usize = 128 * 1024 * 1024;
const NSR_FILE_LIMIT: usize = 256 * 1024 * 1024;
const NSR_TOTAL_LIMIT: usize = 1024 * 1024 * 1024;
const HISTORY_TOTAL_LIMIT: u64 = 1024 * 1024 * 1024;
const NSR_PATTERN_BYTES: usize = 256 * 1024 * 1024;
const NSR_JOURNAL_LIMIT: usize = 8192;
const DECRYPT_ACTION_LIMIT: usize = 64_000_000;
const HISTORICAL_ANCHOR_LIMIT: usize = 4096;
const HISTORICAL_REQUEST_LIMIT: usize = 16_384;
const OWNED_NOTE_LIMIT: usize = 65_536;
const HISTORICAL_LEAF_LIMIT: u64 = 262_144;

#[derive(PartialEq, Eq)]
struct OwnedInput {
    position: u64,
    commitment: [u8; 32],
}
impl Drop for OwnedInput {
    fn drop(&mut self) {
        self.position.zeroize();
    }
}
#[derive(Default)]
struct OwnedInputs(BTreeMap<[u8; 32], OwnedInput>);
impl Drop for OwnedInputs {
    fn drop(&mut self) {
        while let Some((mut nullifier, _)) = self.0.pop_first() {
            nullifier.zeroize();
        }
    }
}

#[derive(Default)]
struct HistoricalRequests {
    inputs: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>>,
    anchors: BTreeSet<[u8; 32]>,
    count: usize,
}
impl HistoricalRequests {
    fn add(&mut self, nullifier: [u8; 32], anchor: [u8; 32]) -> ScanResult<()> {
        if self
            .inputs
            .get(&nullifier)
            .is_some_and(|roots| roots.contains(&anchor))
        {
            return Ok(());
        }
        need(
            self.count < HISTORICAL_REQUEST_LIMIT
                && (self.anchors.contains(&anchor) || self.anchors.len() < HISTORICAL_ANCHOR_LIMIT),
            "SCAN_HISTORICAL_LIMIT",
        )?;
        self.inputs.entry(nullifier).or_default().insert(anchor);
        self.anchors.insert(anchor);
        self.count += 1;
        Ok(())
    }
}
impl Drop for HistoricalRequests {
    fn drop(&mut self) {
        while let Some((mut nullifier, _)) = self.inputs.pop_first() {
            nullifier.zeroize();
        }
    }
}

struct Patterns {
    entries: Vec<Zeroizing<Vec<u8>>>,
    bytes: usize,
    count_limit: usize,
    byte_limit: usize,
}
impl Patterns {
    fn new(nsr: bool) -> Self {
        Self {
            entries: Vec::new(),
            bytes: 0,
            count_limit: if nsr { 1_000_000 } else { 50_000 },
            byte_limit: NSR_PATTERN_BYTES,
        }
    }
    fn push(&mut self, pattern: Zeroizing<Vec<u8>>) -> ScanResult<()> {
        self.bytes = self
            .bytes
            .checked_add(pattern.len())
            .ok_or("SCAN_PATTERN_LIMIT")?;
        need(
            self.entries.len() < self.count_limit && self.bytes <= self.byte_limit,
            "SCAN_PATTERN_LIMIT",
        )?;
        self.entries.push(pattern);
        Ok(())
    }
    fn len(&self) -> usize {
        self.entries.len()
    }
}

// Index only fixed-size prefixes and zeroize copied prefixes on drop. Bounds
// cover both patterns and the index's finite population. This avoids
// comparing every wallet's patterns at each byte of a large public candidate.
struct Matcher<'a> {
    patterns: &'a Patterns,
    prefixes: HashMap<[u8; 8], Vec<usize>>,
    short: [HashMap<[u8; 8], ()>; 7],
}
impl<'a> Matcher<'a> {
    fn new(patterns: &'a Patterns) -> Self {
        let mut prefixes = HashMap::<[u8; 8], Vec<usize>>::new();
        let mut short: [HashMap<[u8; 8], ()>; 7] = std::array::from_fn(|_| HashMap::new());
        for (index, pattern) in patterns.entries.iter().enumerate() {
            if let Some(prefix) = pattern.get(..8) {
                prefixes
                    .entry(prefix.try_into().expect("fixed prefix"))
                    .or_default()
                    .push(index);
            } else {
                let mut prefix = Zeroizing::new([0u8; 8]);
                prefix[..pattern.len()].copy_from_slice(pattern);
                short[pattern.len() - 1].insert(*prefix, ());
            }
        }
        Self {
            patterns,
            prefixes,
            short,
        }
    }
    fn contains(&self, bytes: &[u8]) -> bool {
        for (index, patterns) in self.short.iter().enumerate() {
            if !patterns.is_empty()
                && bytes.windows(index + 1).any(|window| {
                    let mut prefix = Zeroizing::new([0u8; 8]);
                    prefix[..window.len()].copy_from_slice(window);
                    patterns.contains_key(&*prefix)
                })
            {
                return true;
            }
        }
        bytes.windows(8).enumerate().any(|(at, window)| {
            self.prefixes
                .get(<&[u8; 8]>::try_from(window).expect("fixed window"))
                .is_some_and(|indices| {
                    indices
                        .iter()
                        .any(|index| bytes[at..].starts_with(&self.patterns.entries[*index]))
                })
        })
    }
}
impl Drop for Matcher<'_> {
    fn drop(&mut self) {
        for (mut prefix, _) in self.prefixes.drain() {
            prefix.zeroize();
        }
        for patterns in &mut self.short {
            for (mut prefix, _) in patterns.drain() {
                prefix.zeroize();
            }
        }
    }
}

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
    bytes: Vec<u8>,
    #[serde(default)]
    inputs: Vec<[u8; 32]>,
}
impl Drop for Disk {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}
impl Drop for Transaction {
    fn drop(&mut self) {
        self.tx.zeroize();
        self.bytes.zeroize();
        self.inputs.zeroize();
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
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.nlink() == 1
            && meta.len() <= max as u64
            && (!private || meta.permissions().mode() & 0o077 == 0),
        "SCAN_FILE",
    )?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "SCAN_FILE")?;
    let identity = |meta: &fs::Metadata| {
        (
            meta.dev(),
            meta.ino(),
            meta.mode(),
            meta.uid(),
            meta.nlink(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
        )
    };
    need(
        identity(&meta) == identity(&file.metadata().map_err(|_| "SCAN_FILE")?),
        "SCAN_FILE_CHANGED",
    )?;
    let mut raw = Zeroizing::new(Vec::new());
    (&mut file)
        .take((max + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| "SCAN_FILE")?;
    need(
        raw.len() as u64 == meta.len()
            && identity(&meta) == identity(&file.metadata().map_err(|_| "SCAN_FILE")?)
            && identity(&meta) == identity(&fs::symlink_metadata(path).map_err(|_| "SCAN_FILE")?),
        "SCAN_FILE_CHANGED",
    )?;
    Ok(raw)
}

fn history_byte_total(total: u64, length: u64) -> ScanResult<u64> {
    let total = total.checked_add(length).ok_or("SCAN_HISTORY_LIMIT")?;
    need(total <= HISTORY_TOTAL_LIMIT, "SCAN_HISTORY_LIMIT")?;
    Ok(total)
}

// Admit every canonical replay input before loading crypto or spawning the
// observer. File metadata suffices; no private history bytes are copied here.
// The observer still authenticates the complete original signed history.
fn admit_history(directory: &Path, height: u64) -> ScanResult<u64> {
    need((1..=65_536).contains(&height), "SCAN_HISTORY_LIMIT")?;
    let mut total = 0;
    for height in 1..=height {
        for kind in ["block", "commit"] {
            let path = directory.join(format!("{kind}-{height}.json"));
            scoped(&path, directory)?;
            let meta = fs::symlink_metadata(&path).map_err(|_| "SCAN_HISTORY_FILE")?;
            need(
                meta.is_file()
                    && meta.uid() == unsafe { libc::geteuid() }
                    && meta.nlink() == 1
                    && meta.permissions().mode() & 0o077 == 0
                    && meta.len() <= FILE_LIMIT as u64,
                "SCAN_HISTORY_FILE",
            )?;
            total = history_byte_total(total, meta.len())?;
        }
    }
    Ok(total)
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
fn add(patterns: &mut Patterns, raw: &[u8]) -> ScanResult<()> {
    need(!raw.is_empty() && raw.len() <= 8192, "SCAN_PATTERN_LIMIT")?;
    patterns.push(Zeroizing::new(raw.to_vec()))?;
    if raw.len() >= 32 {
        patterns.push(Zeroizing::new(hex::encode(raw).into_bytes()))?;
        patterns.push(Zeroizing::new(hex::encode_upper(raw).into_bytes()))?;
        patterns.push(base64(raw))?;
        patterns.push(Zeroizing::new(
            serde_json::to_vec(raw).map_err(|_| "SCAN_PATTERN")?,
        ))?;
    }
    Ok(())
}
#[allow(clippy::too_many_arguments)]
fn note_patterns(
    patterns: &mut Patterns,
    ledger: &cec_ledger::Ledger,
    received: Vec<ReceivedNote>,
    first: u64,
    notes: &mut usize,
    witnesses: &mut usize,
    fvk: &FullViewingKey,
    owned: &mut OwnedInputs,
) -> ScanResult<()> {
    for note in received {
        let position = first
            .checked_add(note.action_index as u64)
            .ok_or("SCAN_NOTE_CONTEXT")?;
        let nullifier = note.note.nullifier(fvk).to_bytes();
        let input = OwnedInput {
            position,
            commitment: ExtractedNoteCommitment::from(note.note.commitment()).to_bytes(),
        };
        if let Some(previous) = owned.0.get(&nullifier) {
            need(previous == &input, "SCAN_NOTE_CONTEXT")?;
        } else {
            need(owned.0.len() < OWNED_NOTE_LIMIT, "SCAN_NOTE_LIMIT")?;
            owned.0.insert(nullifier, input);
        }
        add(patterns, note.note.rseed().as_bytes())?;
        add(patterns, &note.address.to_raw_address_bytes())?;
        memo_patterns(patterns, &note.memo)?;
        let address = Zeroizing::new(
            cec_wallet::address::encode_address(&ledger.context().network, &note.address)
                .map_err(|_| "SCAN_NOTE")?,
        );
        add(patterns, address.as_bytes())?;
        let path = ledger
            .tree()
            .witness(position)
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
fn memo_patterns(patterns: &mut Patterns, memo: &[u8; 512]) -> ScanResult<()> {
    // Empty/padding-only memos are ubiquitous public zeros, not identifying
    // secret canaries. Keep that omission explicit in the result.
    if let Some(last) = memo.iter().rposition(|byte| *byte != 0) {
        add(patterns, memo)?;
        if last + 1 >= 8 && last + 1 < memo.len() {
            add(patterns, &memo[..=last])?;
        }
    }
    Ok(())
}

fn journal_payment(
    journal: &mut BTreeMap<[u8; 32], VerifiedPayment>,
    crypto: &NativeCrypto,
    ledger: &cec_ledger::Ledger,
    tx: &Transaction,
    receipt: bool,
) -> ScanResult<VerifiedPayment> {
    let raw = if receipt {
        cec_core::certificate::Receipt::decode(
            &tx.bytes,
            &ledger.context(),
            ledger.descriptor().roster(),
            PAYMENT_BYTES,
        )
        .map_err(|_| "SCAN_JOURNAL_RECEIPT")?
        .payment
    } else {
        &tx.bytes
    };
    need(cec_crypto::transaction_id(raw) == tx.tx, "SCAN_JOURNAL_ID")?;
    if ledger.applied().contains_key(&tx.tx) {
        let committed = ledger
            .committed_payments()
            .iter()
            .find(|entry| *entry.payment().tx_id() == tx.tx)
            .ok_or("SCAN_JOURNAL_ID")?;
        need(committed.payment().bytes() == raw, "SCAN_JOURNAL_ID")?;
        return Ok(committed
            .payment()
            .legacy()
            .ok_or("SCAN_UNSUPPORTED_PAYMENT_PROFILE")?
            .clone());
    }
    if let Some(payment) = journal.get(&tx.tx) {
        need(payment.bytes() == raw, "SCAN_JOURNAL_ID")?;
        return Ok(payment.clone());
    }
    need(journal.len() < NSR_JOURNAL_LIMIT, "SCAN_JOURNAL_LIMIT")?;
    let payment = crypto
        .verify_payment(raw, &ledger.payment_context(), ledger.accepted_roots())
        .map_err(|_| "SCAN_JOURNAL_PAYMENT")?;
    // Conflicted submissions remain genuine journal evidence. Verification of
    // their proofs is retained; they are never counted as accepted payments.
    journal.insert(tx.tx, payment.clone());
    Ok(payment)
}

fn historical_inputs(
    inputs: &[[u8; 32]],
    proof_nullifiers: &[[u8; 32]],
    anchor: &[u8; 32],
    wallet_owned: &OwnedInputs,
    historical: &mut HistoricalRequests,
) -> ScanResult<()> {
    need(
        !inputs.is_empty()
            && inputs.len() <= 2
            && inputs.iter().collect::<BTreeSet<_>>().len() == inputs.len(),
        "SCAN_JOURNAL_INPUT",
    )?;
    for nullifier in inputs {
        // The actual wallet's decrypted original note and verified proof must
        // agree. Dummy spends are excluded by the persisted real-input journal.
        // Spent notes remain available in authenticated commitment history.
        need(
            wallet_owned.0.contains_key(nullifier) && proof_nullifiers.contains(nullifier),
            "SCAN_JOURNAL_INPUT",
        )?;
        historical.add(*nullifier, *anchor)?;
    }
    Ok(())
}

fn historical_trees(
    ledger: &cec_ledger::Ledger,
    requested: &BTreeSet<[u8; 32]>,
) -> ScanResult<BTreeMap<[u8; 32], CommitmentTree>> {
    need(
        requested.len() <= HISTORICAL_ANCHOR_LIMIT
            && ledger.tree_size() <= HISTORICAL_LEAF_LIMIT
            && ledger.accepted_roots().len() as u64
                == ledger
                    .height()
                    .checked_add(1)
                    .ok_or("SCAN_HISTORICAL_CONTEXT")?,
        "SCAN_HISTORICAL_LIMIT",
    )?;
    // All these commitments and roots already passed the pinned signed replay,
    // full monetary/proof validation and deterministic checkpoint acceptance.
    // Reconstruct once, checking every native checkpoint including empty ones.
    let mut tree = CommitmentTree::default();
    for entry in ledger.genesis_entries() {
        tree.append(entry.commitments())
            .map_err(|_| "SCAN_HISTORICAL_TREE")?;
    }
    let mut payments = ledger.committed_payments().iter().peekable();
    let mut result = BTreeMap::new();
    for height in 0..=ledger.height() {
        let mut commitments = Vec::new();
        while payments
            .peek()
            .is_some_and(|entry| entry.height() == height)
        {
            let entry = payments.next().ok_or("SCAN_HISTORICAL_CONTEXT")?;
            need(
                height > 0
                    && entry.first_position()
                        == tree
                            .len()
                            .checked_add(commitments.len() as u64)
                            .ok_or("SCAN_HISTORICAL_CONTEXT")?
                    && entry.index() as usize == commitments.len() / 2,
                "SCAN_HISTORICAL_CONTEXT",
            )?;
            commitments.extend_from_slice(entry.payment().commitments());
            need(commitments.len() <= 2048, "SCAN_HISTORICAL_LIMIT")?;
        }
        tree.append(&commitments)
            .map_err(|_| "SCAN_HISTORICAL_TREE")?;
        let root = tree.root().to_bytes();
        need(
            ledger.accepted_roots().get(height as usize) == Some(&root),
            "SCAN_HISTORICAL_ROOT",
        )?;
        if requested.contains(&root) {
            result.entry(root).or_insert_with(|| tree.clone());
        }
    }
    need(
        payments.next().is_none()
            && tree.len() == ledger.tree_size()
            && tree.root().to_bytes() == ledger.root()
            && result.len() == requested.len(),
        "SCAN_HISTORICAL_CONTEXT",
    )?;
    Ok(result)
}

fn historical_witness_pattern(
    patterns: &mut Patterns,
    tree: &CommitmentTree,
    anchor: &[u8; 32],
    input: &OwnedInput,
) -> ScanResult<()> {
    need(
        tree.root().to_bytes() == *anchor && input.position < tree.len(),
        "SCAN_HISTORICAL_ROOT",
    )?;
    let commitment = Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(
        &input.commitment,
    ))
    .ok_or("SCAN_HISTORICAL_COMMITMENT")?;
    let path = tree
        .witness(input.position)
        .map_err(|_| "SCAN_HISTORICAL_WITNESS")?;
    need(
        path.root(commitment).to_bytes() == *anchor,
        "SCAN_HISTORICAL_WITNESS",
    )?;
    let mut encoded = Zeroizing::new(Vec::with_capacity(1028));
    encoded.extend_from_slice(&path.position().to_le_bytes());
    for sibling in path.auth_path() {
        encoded.extend_from_slice(&sibling.to_bytes());
    }
    add(patterns, &encoded)
}
fn candidate_files(
    root: &Path,
    at: &Path,
    files: &mut Vec<PathBuf>,
    maximum: usize,
    depth: usize,
    visited: &mut usize,
) -> ScanResult<()> {
    need(files.len() < maximum && depth <= 16, "SCAN_CANDIDATE_LIMIT")?;
    for entry in fs::read_dir(at).map_err(|_| "SCAN_CANDIDATE")? {
        *visited = visited.checked_add(1).ok_or("SCAN_CANDIDATE_LIMIT")?;
        need(*visited <= 4096, "SCAN_CANDIDATE_LIMIT")?;
        let path = entry.map_err(|_| "SCAN_CANDIDATE")?.path();
        scoped(&path, root)?;
        let meta = fs::symlink_metadata(&path).map_err(|_| "SCAN_CANDIDATE")?;
        need(!meta.file_type().is_symlink(), "SCAN_CANDIDATE")?;
        if meta.is_dir() {
            directory(&path, true)?;
            candidate_files(root, &path, files, maximum, depth + 1, visited)?;
        } else {
            need(meta.is_file(), "SCAN_CANDIDATE")?;
            files.push(path);
        }
    }
    need(files.len() <= maximum, "SCAN_CANDIDATE_LIMIT")
}
fn validate_plan(plan: &Plan) -> ScanResult<bool> {
    let nsr = plan.schema == "cec-nsr-privacy-plan-v1";
    need(
        (nsr || plan.schema == "cec-payment100-privacy-plan-v1")
            && plan.wallets.len() == plan.expected_wallet_count
            && ((nsr && !plan.smoke && (1..=2048).contains(&plan.expected_wallet_count))
                || (!nsr && plan.expected_wallet_count == 200)
                || (!nsr && plan.smoke && plan.expected_wallet_count == 4))
            && (1..=if nsr { 65_536 } else { 4096 }).contains(&plan.history_height),
        "SCAN_PLAN",
    )?;
    Ok(nsr)
}
fn execute(plan_path: &Path) -> ScanResult<Value> {
    let raw = read(plan_path, 1024 * 1024, true)?;
    let plan: Plan = serde_json::from_slice(&raw).map_err(|_| "SCAN_PLAN")?;
    let nsr = validate_plan(&plan)?;
    let mut fd_limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    need(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut fd_limit) } == 0
            && plan
                .wallets
                .len()
                .checked_add(64)
                .is_some_and(|required| required as u64 <= fd_limit.rlim_cur),
        "SCAN_FD_LIMIT",
    )?;
    let run = &plan.run_directory;
    directory(run, true)?;
    scoped(plan_path, run)?;
    scoped(&plan.private_values_file, run)?;
    directory(&plan.history_directory, true)?;
    scoped(&plan.history_directory, run)?;
    admit_history(&plan.history_directory, plan.history_height)?;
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
    // This scanner inventories encrypted legacy notes. A ciphertext-free
    // candidate requires its own export contract, including for empty history.
    need(
        !genesis.ledger().descriptor().is_pndr_public_candidate(),
        "SCAN_UNSUPPORTED_PAYMENT_PROFILE",
    )?;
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
    let roster = generated["wallet_names"]
        .as_array()
        .ok_or("SCAN_WALLET_ROSTER")?;
    let expected_names: BTreeSet<String> = roster
        .iter()
        .map(|name| name.as_str().map(str::to_owned).ok_or("SCAN_WALLET_ROSTER"))
        .collect::<ScanResult<_>>()?;
    need(
        expected_names.len() == plan.expected_wallet_count && expected_names.len() == roster.len(),
        "SCAN_WALLET_ROSTER",
    )?;
    let mut paths = BTreeSet::new();
    let mut seeds = BTreeSet::new();
    let mut wrapping = BTreeSet::new();
    let mut patterns = Patterns::new(nsr);
    let crypto = genesis.crypto();
    let mut journal = BTreeMap::new();
    let mut owned = OwnedInputs::default();
    let mut historical = HistoricalRequests::default();
    let mut viewing_keys = Vec::new();
    let mut journal_bytes = 0usize;
    let mut notes = 0;
    let mut witnesses = 0;
    let mut tx_ids = 0;
    let mut names = BTreeSet::new();
    let mut stores = Vec::new();
    let history_entries = ledger
        .genesis_entries()
        .len()
        .checked_add(ledger.committed_payments().len())
        .ok_or("SCAN_DECRYPT_LIMIT")?;
    let decrypt_actions = |entries: usize| {
        entries
            .checked_mul(plan.wallets.len())
            .and_then(|count| count.checked_mul(4))
    };
    need(
        decrypt_actions(history_entries).is_some_and(|count| count <= DECRYPT_ACTION_LIMIT),
        "SCAN_DECRYPT_LIMIT",
    )?;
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
        journal_bytes = journal_bytes
            .checked_add(plain.len())
            .ok_or("SCAN_JOURNAL_LIMIT")?;
        need(
            journal_bytes <= if nsr { 512 * 1024 * 1024 } else { TOTAL_LIMIT }
                && disk.operations.len() <= 2048
                && disk.receipts.len() <= 2048,
            "SCAN_JOURNAL_LIMIT",
        )?;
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
        viewing_keys.push(fvk_raw);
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
        let mut wallet_owned = OwnedInputs::default();
        for scope in [Scope::External, Scope::Internal] {
            add(&mut patterns, fvk.to_ovk(scope).as_ref())?;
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
                    &fvk,
                    &mut wallet_owned,
                )?;
            }
            for entry in ledger.committed_payments() {
                note_patterns(
                    &mut patterns,
                    ledger,
                    entry
                        .payment()
                        .legacy()
                        .ok_or("SCAN_UNSUPPORTED_PAYMENT_PROFILE")?
                        .trial_decrypt(&ivk),
                    entry.first_position(),
                    &mut notes,
                    &mut witnesses,
                    &fvk,
                    &mut wallet_owned,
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
        for tx in &disk.operations {
            let payment = journal_payment(&mut journal, &crypto, ledger, tx, false)?;
            historical_inputs(
                &tx.inputs,
                payment.nullifiers(),
                payment.anchor(),
                &wallet_owned,
                &mut historical,
            )?;
        }
        while let Some((nullifier, input)) = wallet_owned.0.pop_first() {
            need(owned.0.len() < OWNED_NOTE_LIMIT, "SCAN_NOTE_LIMIT")?;
            need(
                owned.0.insert(nullifier, input).is_none(),
                "SCAN_NOTE_CONTEXT",
            )?;
        }
        for tx in &disk.receipts {
            journal_payment(&mut journal, &crypto, ledger, tx, true)?;
        }
        for tx in disk.operations.iter().chain(disk.receipts.iter()) {
            add(&mut patterns, &tx.tx)?;
            tx_ids += 1;
        }
        store.check_current().map_err(|_| "SCAN_WALLET_CHANGED")?;
        stores.push(store);
    }
    need(names == expected_names, "SCAN_WALLET_ROSTER")?;
    let trees = historical_trees(ledger, &historical.anchors)?;
    let mut historical_witnesses = 0usize;
    for (nullifier, anchors) in &historical.inputs {
        let input = owned.0.get(nullifier).ok_or("SCAN_JOURNAL_INPUT")?;
        for anchor in anchors {
            let tree = trees.get(anchor).ok_or("SCAN_HISTORICAL_CONTEXT")?;
            historical_witness_pattern(&mut patterns, tree, anchor, input)?;
            historical_witnesses += 1;
        }
    }
    need(
        historical_witnesses == historical.count,
        "SCAN_HISTORICAL_CONTEXT",
    )?;
    let mut uncommitted_notes = 0usize;
    let decrypt_action_count = decrypt_actions(
        history_entries
            .checked_add(journal.len())
            .ok_or("SCAN_DECRYPT_LIMIT")?,
    )
    .filter(|count| *count <= DECRYPT_ACTION_LIMIT)
    .ok_or("SCAN_DECRYPT_LIMIT")?;
    // Scan the complete journal union with every wallet's viewing keys: a
    // recipient may not yet have imported a receipt for the sender's prepared
    // submission. Such output randomness still belongs in a confidentiality scan.
    for raw in &viewing_keys {
        let fvk = FullViewingKey::from_bytes(raw).ok_or("SCAN_KEY")?;
        for scope in [Scope::External, Scope::Internal] {
            let ivk = fvk.to_ivk(scope);
            for payment in journal.values() {
                for note in payment.trial_decrypt(&ivk) {
                    add(&mut patterns, note.note.rseed().as_bytes())?;
                    add(&mut patterns, &note.address.to_raw_address_bytes())?;
                    let address = Zeroizing::new(
                        cec_wallet::address::encode_address(
                            &ledger.context().network,
                            &note.address,
                        )
                        .map_err(|_| "SCAN_NOTE")?,
                    );
                    add(&mut patterns, address.as_bytes())?;
                    memo_patterns(&mut patterns, &note.memo)?;
                    uncommitted_notes += 1;
                }
            }
        }
    }
    let values: PrivateValues = serde_json::from_slice(&read(
        &plan.private_values_file,
        if nsr { 16 * 1024 * 1024 } else { 1024 * 1024 },
        true,
    )?)
    .map_err(|_| "SCAN_PRIVATE_VALUES")?;
    need(
        values.values.len() <= if nsr { 65_536 } else { 2000 },
        "SCAN_PRIVATE_VALUES",
    )?;
    for value in &values.values {
        add(&mut patterns, value.as_bytes())?;
    }
    let matcher = Matcher::new(&patterns);
    for pattern in &patterns.entries {
        need(matcher.contains(pattern), "SCAN_POSITIVE_PROBE")?;
    }
    let mut files = Vec::new();
    let mut visited = 0usize;
    candidate_files(
        &plan.candidate_directory,
        &plan.candidate_directory,
        &mut files,
        if nsr { 1024 } else { 256 },
        0,
        &mut visited,
    )?;
    files.sort();
    need(!files.is_empty(), "SCAN_CANDIDATE_EMPTY")?;
    let mut total = 0usize;
    let mut bindings = Vec::new();
    for path in &files {
        let bytes = read(path, if nsr { NSR_FILE_LIMIT } else { FILE_LIMIT }, true)?;
        total = total
            .checked_add(bytes.len())
            .ok_or("SCAN_CANDIDATE_LIMIT")?;
        need(
            total <= if nsr { NSR_TOTAL_LIMIT } else { TOTAL_LIMIT },
            "SCAN_CANDIDATE_LIMIT",
        )?;
        need(!matcher.contains(&bytes), "SCAN_PRIVATE_PATTERN_FOUND")?;
        let relative = path
            .strip_prefix(&plan.candidate_directory)
            .map_err(|_| "SCAN_CANDIDATE")?;
        need(
            !matcher.contains(relative.as_os_str().as_encoded_bytes()),
            "SCAN_PRIVATE_PATTERN_FOUND",
        )?;
        bindings.push(json!({"file":path.strip_prefix(&plan.candidate_directory).map_err(|_| "SCAN_CANDIDATE")?,
            "bytes":bytes.len(),"sha256":hex::encode(Sha256::digest(bytes.as_slice()))}));
    }
    for store in &stores {
        store.check_current().map_err(|_| "SCAN_WALLET_CHANGED")?;
    }
    let result = json!({"schema":if nsr { "cec-nsr-privacy-result-v1" } else { "cec-payment100-privacy-result-v1" },"status":"PASS",
        "wallet_count":plan.wallets.len(),"seed_count":seeds.len(),"wrapping_identity_count":wrapping.len(),
        "derived_spending_key_count":plan.wallets.len(),"derived_viewing_key_count":plan.wallets.len(),
        "wallet_name_count":paths.len(),"first_external_address_count":plan.wallets.len(),
        "note_rseed_count":notes,"complete_committed_witness_count":witnesses,"wallet_transaction_id_count":tx_ids,
        "uncommitted_journal_payment_count":journal.len(),"uncommitted_note_rseed_count":uncommitted_notes,
        "journal_plaintext_bytes":journal_bytes,"pattern_bytes":patterns.bytes,
        "historical_input_witness_count":historical_witnesses,
        "historical_input_anchor_count":historical.count,"historical_anchor_count":trees.len(),
        "historical_witness_state":if historical.count == 0 {"NOT_APPLICABLE_NO_PREPARED_INPUTS"} else {"COMPLETE"},
        "historical_witness_scope":"actual persisted wallet-operation real inputs; original note positions and proof anchors; full paths independently checked against authenticated signed replay roots",
        "historical_anchor_limit":HISTORICAL_ANCHOR_LIMIT,"historical_input_anchor_limit":HISTORICAL_REQUEST_LIMIT,
        "owned_note_limit":OWNED_NOTE_LIMIT,"historical_replay_leaf_limit":HISTORICAL_LEAF_LIMIT,
        "trial_decrypt_action_budget":DECRYPT_ACTION_LIMIT,"trial_decrypt_action_count":decrypt_action_count,
        "encodings":["raw","hex_lower","hex_upper","base64","compact_decimal_json_array"],
        "positive_scan_material_probe_count":patterns.len(),
        "encoding_scope":"all material raw; material at least 32 bytes also encoded in hex, base64 and compact decimal arrays",
        "history_height":plan.history_height,
        "omissions":["no witness exists for uncommitted output","zero-padding-only memos are not identifying scan material","short memo prefix below eight bytes is excluded; full nonzero memo is scanned"],
        "private_histories_unchanged":true,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::DirBuilderExt,
        sync::atomic::{AtomicU64, Ordering},
    };

    struct HistoryFixture {
        root: PathBuf,
        history: PathBuf,
        files: Vec<PathBuf>,
    }
    impl HistoryFixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!(
                "cec-privacy-history-{}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            let root = root.canonicalize().unwrap();
            let history = root.join("history");
            fs::DirBuilder::new().mode(0o700).create(&history).unwrap();
            Self {
                root,
                history,
                files: Vec::new(),
            }
        }
        fn file(&mut self, path: PathBuf, length: u64) {
            // Sparse zero-content files exercise metadata bounds without
            // allocating or reading a GiB of history, or creating secrets.
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            self.files.push(path);
            file.set_len(length).unwrap();
        }
        fn checkpoint(&mut self, height: u64, block: u64, commit: u64) {
            self.file(self.history.join(format!("block-{height}.json")), block);
            self.file(self.history.join(format!("commit-{height}.json")), commit);
        }
    }
    impl Drop for HistoryFixture {
        fn drop(&mut self) {
            for path in &self.files {
                let _ = fs::remove_file(path);
            }
            let _ = fs::remove_dir(&self.history);
            let _ = fs::remove_dir(&self.root);
        }
    }

    fn plan(schema: &str, count: usize, smoke: bool, height: u64) -> Plan {
        Plan {
            schema: schema.to_owned(),
            run_directory: "/synthetic".into(),
            history_directory: "/synthetic/history".into(),
            candidate_directory: "/synthetic/candidate".into(),
            output_file: "/synthetic/result".into(),
            private_values_file: "/synthetic/values".into(),
            expected_wallet_count: count,
            history_height: height,
            smoke,
            wallets: (0..count)
                .map(|_| Source {
                    wallet_dir: "/synthetic/wallet".into(),
                    keyring_dir: "/synthetic/keyring".into(),
                })
                .collect(),
        }
    }

    #[test]
    fn prospective_nsr_roster_limits_and_legacy_scope_are_distinct() {
        for count in [1, 4, 200, 1003, 2048] {
            assert_eq!(
                validate_plan(&plan("cec-nsr-privacy-plan-v1", count, false, 65_536)),
                Ok(true)
            );
        }
        for count in [0, 2049] {
            assert_eq!(
                validate_plan(&plan("cec-nsr-privacy-plan-v1", count, false, 1)),
                Err("SCAN_PLAN")
            );
        }
        assert_eq!(
            validate_plan(&plan("cec-nsr-privacy-plan-v1", 1003, true, 1)),
            Err("SCAN_PLAN")
        );
        assert_eq!(
            validate_plan(&plan("cec-nsr-privacy-plan-v1", 1, false, 65_537)),
            Err("SCAN_PLAN")
        );
        assert_eq!(
            validate_plan(&plan("cec-payment100-privacy-plan-v1", 200, false, 4096)),
            Ok(false)
        );
        assert_eq!(
            validate_plan(&plan("cec-payment100-privacy-plan-v1", 4, true, 1)),
            Ok(false)
        );
        assert_eq!(
            validate_plan(&plan("cec-payment100-privacy-plan-v1", 1003, false, 1)),
            Err("SCAN_PLAN")
        );
        let mut bad = plan("cec-nsr-privacy-plan-v1", 1, false, 1);
        bad.wallets.clear();
        assert_eq!(validate_plan(&bad), Err("SCAN_PLAN"));
    }

    #[test]
    fn history_admission_sparse_exact_and_one_over_cumulative_limit() {
        let mut fixture = HistoryFixture::new();
        for height in 1..=8 {
            fixture.checkpoint(height, FILE_LIMIT as u64, FILE_LIMIT as u64);
        }
        assert_eq!(admit_history(&fixture.history, 8), Ok(HISTORY_TOTAL_LIMIT));
        fixture.checkpoint(9, 1, 0);
        assert_eq!(
            admit_history(&fixture.history, 9),
            Err("SCAN_HISTORY_LIMIT")
        );
    }

    #[test]
    fn history_admission_checked_arithmetic_and_per_file_limit() {
        assert_eq!(
            history_byte_total(HISTORY_TOTAL_LIMIT - 1, 1),
            Ok(HISTORY_TOTAL_LIMIT)
        );
        assert_eq!(
            history_byte_total(HISTORY_TOTAL_LIMIT, 1),
            Err("SCAN_HISTORY_LIMIT")
        );
        assert_eq!(history_byte_total(u64::MAX, 1), Err("SCAN_HISTORY_LIMIT"));
        let mut fixture = HistoryFixture::new();
        fixture.checkpoint(1, FILE_LIMIT as u64 + 1, 0);
        assert_eq!(admit_history(&fixture.history, 1), Err("SCAN_HISTORY_FILE"));
        assert_eq!(
            admit_history(&fixture.history, 0),
            Err("SCAN_HISTORY_LIMIT")
        );
        assert_eq!(
            admit_history(&fixture.history, 65_537),
            Err("SCAN_HISTORY_LIMIT")
        );
    }

    #[test]
    fn history_admission_checks_late_required_files_and_private_paths() {
        let mut fixture = HistoryFixture::new();
        fixture.checkpoint(1, 0, 0);
        fixture.file(fixture.history.join("block-2.json"), 0);
        assert_eq!(admit_history(&fixture.history, 2), Err("SCAN_PATH"));
        fixture.file(fixture.history.join("commit-2.json"), 0);
        let late = fixture.history.join("commit-2.json");
        fs::set_permissions(&late, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(admit_history(&fixture.history, 2), Err("SCAN_HISTORY_FILE"));
        fs::set_permissions(&late, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&late).unwrap();
        std::os::unix::fs::symlink(fixture.history.join("commit-1.json"), &late).unwrap();
        assert_eq!(admit_history(&fixture.history, 2), Err("SCAN_PATH"));
        fs::remove_file(&late).unwrap();
        fs::hard_link(fixture.history.join("commit-1.json"), &late).unwrap();
        assert_eq!(admit_history(&fixture.history, 2), Err("SCAN_HISTORY_FILE"));
    }

    #[test]
    fn over_limit_history_is_refused_before_any_crypto_or_replay_prerequisite() {
        let mut fixture = HistoryFixture::new();
        for height in 1..=8 {
            fixture.checkpoint(height, FILE_LIMIT as u64, FILE_LIMIT as u64);
        }
        fixture.checkpoint(9, 1, 0);
        fixture.file(fixture.root.join("private-values.json"), 0);
        let mut plan = plan("cec-nsr-privacy-plan-v1", 1, false, 9);
        plan.run_directory = fixture.root.clone();
        plan.history_directory = fixture.history.clone();
        plan.private_values_file = fixture.root.join("private-values.json");
        let value = json!({
            "schema":plan.schema,"run_directory":plan.run_directory,
            "history_directory":plan.history_directory,"history_height":plan.history_height,
            "candidate_directory":plan.candidate_directory,"output_file":plan.output_file,
            "private_values_file":plan.private_values_file,"expected_wallet_count":plan.expected_wallet_count,
            "smoke":plan.smoke,"wallets":[{"wallet_dir":"/unused/wallet","keyring_dir":"/unused/keyring"}]
        });
        let plan_path = fixture.root.join("plan.json");
        fixture.file(plan_path.clone(), 0);
        fs::write(&plan_path, serde_json::to_vec(&value).unwrap()).unwrap();
        // There is no sentinel, profile, genesis, observer, candidate, or wallet.
        // Reaching any of those prerequisites instead would fail differently.
        assert_eq!(execute(&plan_path), Err("SCAN_HISTORY_LIMIT"));
    }

    #[test]
    fn indexed_matcher_detects_all_declared_encodings_at_file_boundaries() {
        let material = [0xabu8; 32];
        let mut patterns = Patterns::new(true);
        add(&mut patterns, &material).unwrap();
        let matcher = Matcher::new(&patterns);
        for pattern in &patterns.entries {
            assert!(matcher.contains(pattern));
            let mut at_start = pattern.to_vec();
            at_start.extend_from_slice(b"suffix");
            assert!(matcher.contains(&at_start));
            let mut at_end = b"prefix".to_vec();
            at_end.extend_from_slice(pattern);
            assert!(matcher.contains(&at_end));
        }
        assert!(!matcher.contains(b"reviewed aggregate counters"));
    }

    #[test]
    fn indexed_matcher_checks_suffix_after_colliding_prefix_and_short_lengths() {
        let mut patterns = Patterns::new(true);
        for material in [
            b"a".as_slice(),
            b"short77",
            b"12345678alpha",
            b"12345678omega",
        ] {
            add(&mut patterns, material).unwrap();
        }
        let matcher = Matcher::new(&patterns);
        assert!(matcher.contains(b"xshort77"));
        assert!(matcher.contains(b"12345678omega"));
        assert!(matcher.contains(b"a"));
        assert!(!matcher.contains(b"12345678zzz"));
        assert!(!matcher.contains(b"short7"));
    }

    #[test]
    fn every_encoded_pattern_is_subject_to_count_and_byte_limits() {
        let mut patterns = Patterns::new(false);
        patterns.count_limit = 5;
        add(&mut patterns, &[0xabu8; 32]).unwrap();
        assert_eq!(patterns.len(), 5);
        assert_eq!(add(&mut patterns, b"another"), Err("SCAN_PATTERN_LIMIT"));
        let mut patterns = Patterns::new(true);
        patterns.byte_limit = 3;
        assert_eq!(add(&mut patterns, b"four"), Err("SCAN_PATTERN_LIMIT"));
        assert!(patterns.entries.is_empty());
    }

    #[test]
    fn nonzero_memo_canaries_cover_full_and_visible_prefix() {
        let mut patterns = Patterns::new(true);
        let mut memo = [0u8; 512];
        memo_patterns(&mut patterns, &memo).unwrap();
        assert!(patterns.entries.is_empty());
        memo[..20].copy_from_slice(b"disposable-memo-only");
        memo_patterns(&mut patterns, &memo).unwrap();
        let matcher = Matcher::new(&patterns);
        assert!(matcher.contains(b"prefix disposable-memo-only suffix"));
        assert!(matcher.contains(&memo));
    }

    #[test]
    fn historical_requests_deduplicate_and_enforce_finite_limits() {
        let mut requests = HistoricalRequests::default();
        requests.add([1; 32], [2; 32]).unwrap();
        requests.add([1; 32], [2; 32]).unwrap();
        assert_eq!(requests.count, 1);
        assert_eq!(requests.anchors.len(), 1);
        requests.count = HISTORICAL_REQUEST_LIMIT;
        assert_eq!(requests.add([3; 32], [2; 32]), Err("SCAN_HISTORICAL_LIMIT"));
        // Even at capacity an exact duplicate consumes no new scan resource.
        requests.add([1; 32], [2; 32]).unwrap();
        let mut requests = HistoricalRequests::default();
        for index in 0..HISTORICAL_ANCHOR_LIMIT {
            let mut anchor = [0u8; 32];
            anchor[..8].copy_from_slice(&(index as u64).to_le_bytes());
            requests.add([1; 32], anchor).unwrap();
        }
        assert_eq!(requests.anchors.len(), HISTORICAL_ANCHOR_LIMIT);
        assert_eq!(
            requests.add([1; 32], [255; 32]),
            Err("SCAN_HISTORICAL_LIMIT")
        );
    }

    #[test]
    fn historical_real_inputs_require_owned_original_notes_and_verified_nullifiers() {
        let mut owned = OwnedInputs::default();
        owned.0.insert(
            [1; 32],
            OwnedInput {
                position: 0,
                commitment: [0; 32],
            },
        );
        let mut requests = HistoricalRequests::default();
        historical_inputs(
            &[[1; 32]],
            &[[1; 32], [2; 32]],
            &[3; 32],
            &owned,
            &mut requests,
        )
        .unwrap();
        assert_eq!(requests.count, 1); // The proof's dummy nullifier is not requested.
        for (inputs, proof) in [
            (vec![], vec![[1; 32]]),
            (vec![[1; 32], [1; 32]], vec![[1; 32]]),
            (vec![[2; 32]], vec![[1; 32], [2; 32]]),
            (vec![[1; 32]], vec![[2; 32]]),
            (
                vec![[1; 32], [2; 32], [3; 32]],
                vec![[1; 32], [2; 32], [3; 32]],
            ),
        ] {
            assert_eq!(
                historical_inputs(&inputs, &proof, &[3; 32], &owned, &mut requests),
                Err("SCAN_JOURNAL_INPUT")
            );
        }
        assert_eq!(requests.count, 1);
    }

    #[test]
    fn historical_path_canaries_bind_original_position_commitment_and_anchor() {
        let mut first = [0u8; 32];
        first[0] = 1;
        let mut second = [0u8; 32];
        // Orchard's uncommitted leaf is two; appending it would leave the
        // padded root unchanged and would not exercise a different anchor.
        second[0] = 3;
        let tree = CommitmentTree::from_commitments(&[first]).unwrap();
        let anchor = tree.root().to_bytes();
        let input = OwnedInput {
            position: 0,
            commitment: first,
        };
        let mut patterns = Patterns::new(true);
        historical_witness_pattern(&mut patterns, &tree, &anchor, &input).unwrap();
        assert_eq!(patterns.len(), 5);
        let path = tree.witness(0).unwrap();
        let mut original = path.position().to_le_bytes().to_vec();
        for sibling in path.auth_path() {
            original.extend_from_slice(&sibling.to_bytes());
        }
        assert_eq!(original.len(), 1028);
        let matcher = Matcher::new(&patterns);
        assert!(matcher.contains(&original));
        for pattern in &patterns.entries {
            assert!(matcher.contains(pattern));
        }
        assert!(!matcher.contains(b"public aggregate counters"));
        let mut latest = tree.clone();
        latest.append(&[second]).unwrap();
        assert_ne!(latest.root().to_bytes(), anchor);
        assert_eq!(
            historical_witness_pattern(&mut Patterns::new(true), &latest, &anchor, &input),
            Err("SCAN_HISTORICAL_ROOT")
        );
        assert_eq!(
            historical_witness_pattern(
                &mut Patterns::new(true),
                &tree,
                &anchor,
                &OwnedInput {
                    position: 1,
                    commitment: first
                }
            ),
            Err("SCAN_HISTORICAL_ROOT")
        );
        assert_eq!(
            historical_witness_pattern(
                &mut Patterns::new(true),
                &tree,
                &anchor,
                &OwnedInput {
                    position: 0,
                    commitment: second
                }
            ),
            Err("SCAN_HISTORICAL_WITNESS")
        );
    }
}
