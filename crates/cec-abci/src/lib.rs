//! Native ABCI 0.38 compatibility probe.
//!
//! This deliberately separate probe is NOT a CEC ledger, cryptographic verifier,
//! validator, or durable signing store. Its small synchronous file store tests
//! the native engine's staged/committed lifecycle before the RocksDB-backed CEC
//! application is integrated. Only explicit public probe transactions are valid.

pub mod transport;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tendermint_abci::Application;
use tendermint_proto::v0_38::abci::*;

const SCHEMA: &str = "cec-abci-p0-probe-v0";
const MAX_TRANSACTIONS: usize = 32;
const MAX_TRANSACTION_BYTES: usize = 256;
const MAX_BLOCKS: usize = 10_000;
const MAX_STORE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("probe storage I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("probe storage encoding failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("probe integrity failure: {0}")]
    Integrity(&'static str),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BlockInput {
    pub height: i64,
    pub block_hash: Vec<u8>,
    pub transactions: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BlockRecord {
    pub input: BlockInput,
    pub input_hash: [u8; 32],
    pub app_hash: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub schema: String,
    pub chain_id: Option<String>,
    pub genesis_bytes: Vec<u8>,
    pub genesis_hash: Option<[u8; 32]>,
    pub committed_height: i64,
    pub committed_hash: Option<[u8; 32]>,
    pub prepared: Option<BlockRecord>,
    pub committed: Vec<BlockRecord>,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            schema: SCHEMA.to_owned(),
            chain_id: None,
            genesis_bytes: Vec::new(),
            genesis_hash: None,
            committed_height: 0,
            committed_hash: None,
            prepared: None,
            committed: Vec::new(),
        }
    }
}

fn hash_fields(domain: &[u8], fields: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    for field in fields {
        hash.update((field.len() as u64).to_le_bytes());
        hash.update(field);
    }
    hash.finalize().into()
}

fn valid_transaction(tx: &[u8]) -> bool {
    tx.starts_with(b"CEC-P0:") && tx.len() <= MAX_TRANSACTION_BYTES
}

fn valid_transactions(transactions: &[Vec<u8>]) -> bool {
    transactions.len() <= MAX_TRANSACTIONS && transactions.iter().all(|tx| valid_transaction(tx))
}

fn block_record(previous: &[u8; 32], input: BlockInput) -> Result<BlockRecord, Error> {
    if input.height < 1 || input.block_hash.len() != 32 || !valid_transactions(&input.transactions)
    {
        return Err(Error::Integrity("invalid bounded probe block"));
    }
    let mut encoded = input.height.to_le_bytes().to_vec();
    encoded.extend_from_slice(&input.block_hash);
    encoded.extend_from_slice(&(input.transactions.len() as u32).to_le_bytes());
    for transaction in &input.transactions {
        encoded.extend_from_slice(&(transaction.len() as u32).to_le_bytes());
        encoded.extend_from_slice(transaction);
    }
    let input_hash = hash_fields(b"CEC-ABCI-P0-INPUT\0", &[&encoded]);
    let app_hash = hash_fields(b"CEC-ABCI-P0-STATE\0", &[previous, &input_hash]);
    Ok(BlockRecord {
        input,
        input_hash,
        app_hash,
    })
}

/// Independently rebuild all committed hashes from stored public probe inputs.
/// This checks deterministic application replay, not native consensus signatures.
pub fn verify_snapshot(snapshot: &Snapshot) -> Result<(), Error> {
    if snapshot.schema != SCHEMA || snapshot.committed.len() > MAX_BLOCKS {
        return Err(Error::Integrity("unsupported or oversized probe store"));
    }
    let Some(chain_id) = &snapshot.chain_id else {
        if snapshot != &Snapshot::default() {
            return Err(Error::Integrity("inconsistent uninitialized store"));
        }
        return Ok(());
    };
    if !chain_id.starts_with("cec-p0-") || chain_id.len() > 50 {
        return Err(Error::Integrity("invalid probe chain identifier"));
    }
    let genesis_hash = hash_fields(
        b"CEC-ABCI-P0-GENESIS\0",
        &[chain_id.as_bytes(), &snapshot.genesis_bytes],
    );
    if snapshot.genesis_hash != Some(genesis_hash) {
        return Err(Error::Integrity("genesis hash mismatch"));
    }
    let mut previous = genesis_hash;
    let mut height = 0;
    for record in &snapshot.committed {
        height += 1;
        if record.input.height != height
            || block_record(&previous, record.input.clone())? != *record
        {
            return Err(Error::Integrity("committed replay mismatch"));
        }
        previous = record.app_hash;
    }
    if snapshot.committed_height != height || snapshot.committed_hash != Some(previous) {
        return Err(Error::Integrity("committed metadata mismatch"));
    }
    if let Some(prepared) = &snapshot.prepared
        && (prepared.input.height != height + 1
            || block_record(&previous, prepared.input.clone())? != *prepared)
    {
        return Err(Error::Integrity("prepared replay mismatch"));
    }
    Ok(())
}

pub struct ProbeStore {
    directory: PathBuf,
    // The exclusive OS lock remains held for the complete store lifetime.
    _lock: File,
    snapshot: Snapshot,
}

impl ProbeStore {
    pub fn open(directory: &Path) -> Result<Self, Error> {
        if !directory.is_dir() {
            return Err(Error::Integrity(
                "caller must create a dedicated probe directory",
            ));
        }
        let directory = directory.canonicalize()?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join("store.lock"))?;
        lock.try_lock()
            .map_err(|_| Error::Integrity("probe store is already open"))?;
        let path = directory.join("state.json");
        let snapshot = if path.exists() {
            let file = File::open(&path)?;
            if file.metadata()?.len() > MAX_STORE_BYTES {
                return Err(Error::Integrity("oversized probe store"));
            }
            let mut bytes = Vec::new();
            file.take(MAX_STORE_BYTES + 1).read_to_end(&mut bytes)?;
            serde_json::from_slice(&bytes)?
        } else {
            Snapshot::default()
        };
        verify_snapshot(&snapshot)?;
        Ok(Self {
            directory,
            _lock: lock,
            snapshot,
        })
    }

    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    fn persist(&mut self, next: Snapshot) -> Result<(), Error> {
        verify_snapshot(&next)?;
        let bytes = serde_json::to_vec(&next)?;
        if bytes.len() as u64 > MAX_STORE_BYTES {
            return Err(Error::Integrity("probe store size limit reached"));
        }
        let pending = self.directory.join("state.pending.json");
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&pending)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(pending, self.directory.join("state.json"))?;
        File::open(&self.directory)?.sync_all()?;
        self.snapshot = next;
        Ok(())
    }

    pub fn initialize(&mut self, chain_id: &str, genesis: &[u8]) -> Result<[u8; 32], Error> {
        #[derive(Deserialize, Serialize)]
        #[serde(deny_unknown_fields)]
        struct Genesis {
            probe: String,
        }
        if genesis.len() > 1024 {
            return Err(Error::Integrity("invalid probe genesis"));
        }
        let decoded: Genesis = serde_json::from_slice(genesis)?;
        if decoded.probe != SCHEMA {
            return Err(Error::Integrity("invalid probe genesis"));
        }
        // CometBFT re-marshals its JSON genesis when it persists the genesis
        // document, so replay InitChain need not preserve wrapper whitespace.
        // This probe has a one-field marker, canonicalized here. Real CEC must
        // validate the prescribed canonical payload inside that transport
        // wrapper (for example exact canonical bytes in a base64 field).
        let genesis = serde_json::to_vec(&decoded)?;
        if let Some(old_chain) = &self.snapshot.chain_id {
            if old_chain != chain_id || self.snapshot.genesis_bytes != genesis {
                return Err(Error::Integrity("inconsistent repeated InitChain"));
            }
            return self
                .snapshot
                .genesis_hash
                .ok_or(Error::Integrity("missing genesis hash"));
        }
        let hash = hash_fields(b"CEC-ABCI-P0-GENESIS\0", &[chain_id.as_bytes(), &genesis]);
        let next = Snapshot {
            chain_id: Some(chain_id.to_owned()),
            genesis_bytes: genesis,
            genesis_hash: Some(hash),
            committed_hash: Some(hash),
            ..Snapshot::default()
        };
        self.persist(next)?;
        Ok(hash)
    }

    pub fn stage(&mut self, input: BlockInput) -> Result<(BlockRecord, bool), Error> {
        if input.height <= self.snapshot.committed_height {
            let prior = self
                .snapshot
                .committed
                .iter()
                .find(|record| record.input.height == input.height)
                .ok_or(Error::Integrity("missing historical replay record"))?;
            if prior.input != input {
                return Err(Error::Integrity("different input at committed height"));
            }
            return Ok((prior.clone(), true));
        }
        if input.height != self.snapshot.committed_height + 1 {
            return Err(Error::Integrity("nonconsecutive FinalizeBlock height"));
        }
        if let Some(prepared) = &self.snapshot.prepared {
            if prepared.input != input {
                return Err(Error::Integrity("different input at prepared height"));
            }
            return Ok((prepared.clone(), true));
        }
        if self.snapshot.committed.len() >= MAX_BLOCKS {
            return Err(Error::Integrity("probe history limit reached"));
        }
        let previous = self
            .snapshot
            .committed_hash
            .ok_or(Error::Integrity("FinalizeBlock before InitChain"))?;
        let record = block_record(&previous, input)?;
        let mut next = self.snapshot.clone();
        next.prepared = Some(record.clone());
        self.persist(next)?;
        Ok((record, false))
    }

    pub fn activate(&mut self) -> Result<i64, Error> {
        let mut next = self.snapshot.clone();
        let Some(prepared) = next.prepared.take() else {
            return Ok(next.committed_height);
        };
        next.committed_height = prepared.input.height;
        next.committed_hash = Some(prepared.app_hash);
        next.committed.push(prepared);
        self.persist(next)?;
        Ok(self.snapshot.committed_height)
    }

    fn event(&self, value: serde_json::Value) -> Result<(), Error> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.directory.join("events.jsonl"))?;
        serde_json::to_writer(&mut file, &value)?;
        file.write_all(b"\n")?;
        file.sync_data()?;
        Ok(())
    }
}

/// Crash switches exist only in this dedicated compatibility probe. There are
/// no validators, certificates, secret signers, or cryptographic mock interfaces.
#[derive(Clone, Copy, Default)]
pub struct ProbeCrash {
    pub after_stage: Option<i64>,
    pub after_commit: Option<i64>,
}

#[derive(Clone)]
pub struct ProbeApplication {
    store: Arc<Mutex<ProbeStore>>,
    crash: ProbeCrash,
}

fn require<T>(result: Result<T, Error>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => {
            eprintln!("ABCI probe stopped: {error}");
            // The upstream trait cannot return application errors. Exit the
            // dedicated probe, ensuring no connection can continue from a
            // storage/integrity failure or emit a successful response.
            std::process::exit(78);
        }
    }
}

impl ProbeApplication {
    pub fn new(store: ProbeStore, crash: ProbeCrash) -> Self {
        Self {
            store: Arc::new(Mutex::new(store)),
            crash,
        }
    }
}

impl Application for ProbeApplication {
    fn info(&self, _: RequestInfo) -> ResponseInfo {
        let store = self.store.lock().expect("probe writer poisoned");
        let snapshot = store.snapshot();
        require(store.event(serde_json::json!({
            "method": "Info", "committed_height": snapshot.committed_height,
            "prepared_height": snapshot.prepared.as_ref().map(|p| p.input.height),
            "app_hash": snapshot.committed_hash.map(hex::encode),
        })));
        ResponseInfo {
            data: SCHEMA.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            app_version: 0,
            last_block_height: snapshot.committed_height,
            last_block_app_hash: snapshot
                .committed_hash
                .map(Vec::from)
                .unwrap_or_default()
                .into(),
        }
    }

    fn init_chain(&self, request: RequestInitChain) -> ResponseInitChain {
        if request.initial_height != 1 {
            require::<()>(Err(Error::Integrity("probe initial height must be one")));
        }
        let mut store = self.store.lock().expect("probe writer poisoned");
        let hash = require(store.initialize(&request.chain_id, &request.app_state_bytes));
        require(
            store.event(serde_json::json!({"method":"InitChain", "app_hash":hex::encode(hash)})),
        );
        ResponseInitChain {
            app_hash: hash.to_vec().into(),
            ..Default::default()
        }
    }

    fn check_tx(&self, request: RequestCheckTx) -> ResponseCheckTx {
        ResponseCheckTx {
            code: u32::from(!valid_transaction(&request.tx)),
            ..Default::default()
        }
    }

    fn prepare_proposal(&self, request: RequestPrepareProposal) -> ResponsePrepareProposal {
        let mut remaining = usize::try_from(request.max_tx_bytes).unwrap_or(0);
        let txs: Vec<_> = request
            .txs
            .into_iter()
            .filter(|tx| valid_transaction(tx))
            .filter(|tx| {
                if tx.len() <= remaining {
                    remaining -= tx.len();
                    true
                } else {
                    false
                }
            })
            .take(MAX_TRANSACTIONS)
            .collect();
        let store = self.store.lock().expect("probe writer poisoned");
        require(store.event(
            serde_json::json!({"method":"PrepareProposal", "height":request.height,
            "selected_transaction_count":txs.len()}),
        ));
        ResponsePrepareProposal { txs }
    }

    fn process_proposal(&self, request: RequestProcessProposal) -> ResponseProcessProposal {
        let valid = request.txs.len() <= MAX_TRANSACTIONS
            && request.txs.iter().all(|tx| valid_transaction(tx));
        let store = self.store.lock().expect("probe writer poisoned");
        require(store.event(
            serde_json::json!({"method":"ProcessProposal", "height":request.height,
            "accepted":valid, "transaction_count":request.txs.len()}),
        ));
        ResponseProcessProposal {
            status: if valid {
                response_process_proposal::ProposalStatus::Accept
            } else {
                response_process_proposal::ProposalStatus::Reject
            } as i32,
        }
    }

    fn finalize_block(&self, request: RequestFinalizeBlock) -> ResponseFinalizeBlock {
        let input = BlockInput {
            height: request.height,
            block_hash: request.hash.to_vec(),
            transactions: request.txs.iter().map(|tx| tx.to_vec()).collect(),
        };
        let mut store = self.store.lock().expect("probe writer poisoned");
        let (record, replay) = require(store.stage(input));
        require(store.event(serde_json::json!({
            "method":"FinalizeBlock", "height":request.height, "replay":replay,
            "committed_height":store.snapshot().committed_height,
            "input_hash":hex::encode(record.input_hash), "app_hash":hex::encode(record.app_hash),
        })));
        if self.crash.after_stage == Some(request.height) {
            std::process::exit(86);
        }
        ResponseFinalizeBlock {
            tx_results: request
                .txs
                .iter()
                .map(|_| ExecTxResult::default())
                .collect(),
            app_hash: record.app_hash.to_vec().into(),
            ..Default::default()
        }
    }

    fn commit(&self) -> ResponseCommit {
        let mut store = self.store.lock().expect("probe writer poisoned");
        let height = require(store.activate());
        require(
            store.event(serde_json::json!({"method":"Commit", "height":height,
            "app_hash":store.snapshot().committed_hash.map(hex::encode)})),
        );
        if self.crash.after_commit == Some(height) {
            std::process::exit(87);
        }
        ResponseCommit { retain_height: 0 }
    }

    fn offer_snapshot(&self, _: RequestOfferSnapshot) -> ResponseOfferSnapshot {
        ResponseOfferSnapshot {
            result: response_offer_snapshot::Result::Reject as i32,
        }
    }

    fn verify_vote_extension(&self, _: RequestVerifyVoteExtension) -> ResponseVerifyVoteExtension {
        ResponseVerifyVoteExtension {
            status: response_verify_vote_extension::VerifyStatus::Reject as i32,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn directory() -> PathBuf {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/abci-unit-tests");
        fs::create_dir_all(&root).unwrap();
        let path = root.join(format!(
            "{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    fn genesis(store: &mut ProbeStore) {
        store
            .initialize("cec-p0-unit", br#"{"probe":"cec-abci-p0-probe-v0"}"#)
            .unwrap();
    }

    fn input(height: i64) -> BlockInput {
        BlockInput {
            height,
            block_hash: vec![height as u8; 32],
            transactions: vec![b"CEC-P0:unit".to_vec()],
        }
    }

    #[test]
    fn stage_reopen_activate_and_replay_are_idempotent() {
        let dir = directory();
        let mut store = ProbeStore::open(&dir).unwrap();
        genesis(&mut store);
        let initial = store.snapshot().committed_hash;
        let (record, replay) = store.stage(input(1)).unwrap();
        assert!(!replay);
        assert_eq!(store.snapshot().committed_height, 0);
        assert_eq!(store.snapshot().committed_hash, initial);
        assert!(ProbeStore::open(&dir).is_err());
        drop(store);
        let mut store = ProbeStore::open(&dir).unwrap();
        assert_eq!(store.stage(input(1)).unwrap(), (record.clone(), true));
        assert_eq!(store.activate().unwrap(), 1);
        assert_eq!(store.activate().unwrap(), 1);
        drop(store);
        let mut store = ProbeStore::open(&dir).unwrap();
        assert_eq!(store.snapshot().committed_hash, Some(record.app_hash));
        assert_eq!(store.stage(input(1)).unwrap(), (record, true));
        assert_eq!(store.snapshot().committed.len(), 1);
        verify_snapshot(store.snapshot()).unwrap();
    }

    #[test]
    fn different_replay_inputs_and_reinitialization_fail() {
        let dir = directory();
        let mut store = ProbeStore::open(&dir).unwrap();
        genesis(&mut store);
        store.stage(input(1)).unwrap();
        let mut different = input(1);
        different.transactions.push(b"CEC-P0:changed".to_vec());
        assert!(store.stage(different.clone()).is_err());
        store.activate().unwrap();
        assert!(store.stage(different).is_err());
        assert!(store.stage(input(3)).is_err());
        assert!(
            store
                .initialize("cec-p0-other", br#"{"probe":"cec-abci-p0-probe-v0"}"#)
                .is_err()
        );
        assert!(
            store
                .initialize("cec-p0-unit", br#"{"probe":"wrong"}"#)
                .is_err()
        );
        assert_eq!(store.snapshot().committed.len(), 1);
    }

    #[test]
    fn engine_genesis_json_remarshal_preserves_identity() {
        let dir = directory();
        let mut store = ProbeStore::open(&dir).unwrap();
        let hash = store
            .initialize(
                "cec-p0-unit",
                b"{\n  \"probe\": \"cec-abci-p0-probe-v0\"\n}",
            )
            .unwrap();
        assert_eq!(
            store
                .initialize("cec-p0-unit", br#"{"probe":"cec-abci-p0-probe-v0"}"#)
                .unwrap(),
            hash
        );
        assert!(
            store
                .initialize(
                    "cec-p0-unit",
                    br#"{"probe":"cec-abci-p0-probe-v0","extra":0}"#
                )
                .is_err()
        );
        assert!(
            store
                .initialize(
                    "cec-p0-unit",
                    br#"{"probe":"cec-abci-p0-probe-v0","probe":"cec-abci-p0-probe-v0"}"#
                )
                .is_err()
        );
    }

    #[test]
    fn corrupt_replay_metadata_fails_closed() {
        let dir = directory();
        let mut store = ProbeStore::open(&dir).unwrap();
        genesis(&mut store);
        store.stage(input(1)).unwrap();
        store.activate().unwrap();
        let mut corrupted = store.snapshot().clone();
        corrupted.committed[0].input_hash[0] ^= 1;
        fs::write(
            dir.join("state.json"),
            serde_json::to_vec(&corrupted).unwrap(),
        )
        .unwrap();
        drop(store);
        assert!(ProbeStore::open(&dir).is_err());
    }

    #[test]
    fn bounded_proposal_validation_and_read_only_info() {
        let dir = directory();
        let mut store = ProbeStore::open(&dir).unwrap();
        genesis(&mut store);
        store.stage(input(1)).unwrap();
        let app = ProbeApplication::new(store, ProbeCrash::default());
        assert_eq!(app.info(RequestInfo::default()).last_block_height, 0);
        assert_eq!(
            app.check_tx(RequestCheckTx {
                tx: b"bad".to_vec().into(),
                ..Default::default()
            })
            .code,
            1
        );
        assert_eq!(
            app.process_proposal(RequestProcessProposal {
                txs: vec![b"bad".to_vec().into()],
                ..Default::default()
            })
            .status,
            response_process_proposal::ProposalStatus::Reject as i32
        );
        assert_eq!(
            app.offer_snapshot(RequestOfferSnapshot::default()).result,
            response_offer_snapshot::Result::Reject as i32
        );
    }
}
