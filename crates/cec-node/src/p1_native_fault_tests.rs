//! Isolated ignored-test entry for genuine full-node durable crash/restart.
//! The four launch variables are consumed only here, never by production run.
use crate::runtime;
use cec_abci::{NativeApplication, application::CecApplication, native_messages::*};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
};

type Check<T = ()> = std::result::Result<T, &'static str>;

fn need(value: bool, code: &'static str) -> Check {
    if value { Ok(()) } else { Err(code) }
}

fn env(name: &str) -> Check<String> {
    std::env::var(name).map_err(|_| "P1_FAULT_ENV")
}

// Shared mount ancestors may be public. The selected containing directory and
// leaf are owner-only, and no component may redirect through a symlink.
fn private_parent(path: &Path) -> Check {
    need(
        path.is_absolute()
            && path
                .components()
                .all(|part| matches!(part, Component::RootDir | Component::Normal(_))),
        "P1_FAULT_PATH",
    )?;
    let parent = path.parent().ok_or("P1_FAULT_PATH")?;
    let mut cursor = PathBuf::new();
    for part in parent.components() {
        cursor.push(part.as_os_str());
        let metadata = fs::symlink_metadata(&cursor).map_err(|_| "P1_FAULT_PATH")?;
        need(
            metadata.is_dir() && !metadata.file_type().is_symlink(),
            "P1_FAULT_PATH",
        )?;
    }
    let metadata = fs::symlink_metadata(parent).map_err(|_| "P1_FAULT_PATH")?;
    need(
        metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.permissions().mode() & 0o077 == 0,
        "P1_FAULT_PRIVATE_PARENT",
    )
}

fn private_file(file: &File, maximum: u64) -> Check {
    let metadata = file.metadata().map_err(|_| "P1_FAULT_FILE")?;
    need(
        metadata.is_file()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.permissions().mode() & 0o077 == 0
            && metadata.nlink() == 1
            && metadata.len() <= maximum,
        "P1_FAULT_PRIVATE_FILE",
    )
}

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Stage,
    Commit,
}

#[derive(Clone)]
struct Staged {
    height: i64,
    state_hash: String,
    entry_count: usize,
    committed_height: i64,
    committed_state_hash: String,
}

#[derive(Clone)]
struct FaultApplication {
    inner: CecApplication,
    phase: Phase,
    entry_sha256: [u8; 32],
    staged: Arc<Mutex<Option<Staged>>>,
    events: Arc<Mutex<File>>,
}

fn stop(code: &'static str) -> ! {
    eprintln!("{code}");
    std::process::exit(78)
}

impl FaultApplication {
    fn event(&self, event: serde_json::Value) {
        let result = (|| -> Check {
            let mut file = self.events.lock().map_err(|_| "P1_FAULT_EVENT_LOCK")?;
            private_file(&file, 1024 * 1024)?;
            serde_json::to_writer(&mut *file, &event).map_err(|_| "P1_FAULT_EVENT_WRITE")?;
            file.write_all(b"\n").map_err(|_| "P1_FAULT_EVENT_WRITE")?;
            file.sync_all().map_err(|_| "P1_FAULT_EVENT_SYNC")
        })();
        if let Err(code) = result {
            stop(code);
        }
    }
}

impl NativeApplication for FaultApplication {
    fn echo(&self, request: RequestEcho) -> ResponseEcho {
        self.inner.echo(request)
    }
    fn flush(&self) -> ResponseFlush {
        self.inner.flush()
    }
    fn info(&self, request: RequestInfo) -> ResponseInfo {
        self.inner.info(request)
    }
    fn init_chain(&self, request: RequestInitChain) -> ResponseInitChain {
        self.inner.init_chain(request)
    }
    fn query(&self, request: RequestQuery) -> ResponseQuery {
        self.inner.query(request)
    }
    fn check_tx(&self, request: RequestCheckTx) -> ResponseCheckTx {
        self.inner.check_tx(request)
    }
    fn list_snapshots(&self) -> ResponseListSnapshots {
        self.inner.list_snapshots()
    }
    fn offer_snapshot(&self, request: RequestOfferSnapshot) -> ResponseOfferSnapshot {
        self.inner.offer_snapshot(request)
    }
    fn load_snapshot_chunk(&self, request: RequestLoadSnapshotChunk) -> ResponseLoadSnapshotChunk {
        self.inner.load_snapshot_chunk(request)
    }
    fn apply_snapshot_chunk(
        &self,
        request: RequestApplySnapshotChunk,
    ) -> ResponseApplySnapshotChunk {
        self.inner.apply_snapshot_chunk(request)
    }
    fn prepare_proposal(&self, request: RequestPrepareProposal) -> ResponsePrepareProposal {
        self.inner.prepare_proposal(request)
    }
    fn process_proposal(&self, request: RequestProcessProposal) -> ResponseProcessProposal {
        self.inner.process_proposal(request)
    }
    fn extend_vote(&self, request: RequestExtendVote) -> ResponseExtendVote {
        self.inner.extend_vote(request)
    }
    fn verify_vote_extension(
        &self,
        request: RequestVerifyVoteExtension,
    ) -> ResponseVerifyVoteExtension {
        self.inner.verify_vote_extension(request)
    }
    fn finalize_block(&self, request: RequestFinalizeBlock) -> ResponseFinalizeBlock {
        let matched = request
            .txs
            .iter()
            .any(|entry| <[u8; 32]>::from(Sha256::digest(entry)) == self.entry_sha256);
        let height = request.height;
        let entry_count = request.txs.len();
        // The real application persists and selects its stage before returning.
        let response = self.inner.finalize_block(request);
        let staged = matched.then(|| {
            let info = self.inner.info(RequestInfo::default());
            Staged {
                height,
                state_hash: hex::encode(&response.app_hash),
                entry_count,
                committed_height: info.last_block_height,
                committed_state_hash: hex::encode(info.last_block_app_hash),
            }
        });
        *self
            .staged
            .lock()
            .unwrap_or_else(|_| stop("P1_FAULT_STAGE_LOCK")) = staged.clone();
        if let Some(staged) = staged
            && self.phase == Phase::Stage
        {
            self.event(serde_json::json!({
                "phase":"AFTER_DURABLE_STAGE",
                "height":height,
                "state_hash":staged.state_hash,
                "entry_count":entry_count,
                "committed_height":staged.committed_height,
                "committed_state_hash":staged.committed_state_hash,
                "crash":true,
                "exit_code":86,
            }));
            std::process::exit(86);
        }
        response
    }
    fn commit(&self) -> ResponseCommit {
        // Commit durability belongs entirely to the genuine application.
        let response = self.inner.commit();
        let staged = self
            .staged
            .lock()
            .unwrap_or_else(|_| stop("P1_FAULT_STAGE_LOCK"))
            .clone();
        if let Some(staged) = staged
            && self.phase == Phase::Commit
        {
            let info = self.inner.info(RequestInfo::default());
            if info.last_block_height != staged.height
                || hex::encode(&info.last_block_app_hash) != staged.state_hash
            {
                stop("P1_FAULT_COMMIT_BINDING");
            }
            self.event(serde_json::json!({
                "phase":"AFTER_DURABLE_COMMIT_BEFORE_REPLY",
                "height":info.last_block_height,
                "state_hash":hex::encode(info.last_block_app_hash),
                "staged_height":staged.height,
                "staged_state_hash":staged.state_hash,
                "entry_count":staged.entry_count,
                "committed_height":staged.committed_height,
                "committed_state_hash":staged.committed_state_hash,
                "crash":true,
                "exit_code":87,
            }));
            std::process::exit(87);
        }
        response
    }
}

fn entry() -> Check {
    let config_path = PathBuf::from(env("CEC_P1_NATIVE_FAULT_CONFIG")?);
    let phase = match env("CEC_P1_NATIVE_FAULT_PHASE")?.as_str() {
        "stage" => Phase::Stage,
        "commit" => Phase::Commit,
        _ => return Err("P1_FAULT_PHASE"),
    };
    let entry_hex = env("CEC_P1_NATIVE_FAULT_ENTRY_SHA256")?;
    need(
        entry_hex.len() == 64
            && entry_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "P1_FAULT_ENTRY_SHA256",
    )?;
    let entry_sha256 = hex::decode(entry_hex)
        .map_err(|_| "P1_FAULT_ENTRY_SHA256")?
        .try_into()
        .map_err(|_| "P1_FAULT_ENTRY_SHA256")?;
    let event_path = PathBuf::from(env("CEC_P1_NATIVE_FAULT_EVENTS")?);
    private_parent(&config_path)?;
    private_parent(&event_path)?;
    let config_file = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&config_path)
        .map_err(|_| "P1_FAULT_CONFIG_OPEN")?;
    private_file(&config_file, 1024 * 1024)?;
    let config = runtime::read_config(&config_path).map_err(|_| "P1_FAULT_CONFIG")?;
    // A fresh create-only event file cannot overwrite earlier retained evidence.
    let events = OpenOptions::new()
        .create_new(true)
        .append(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(event_path)
        .map_err(|_| "P1_FAULT_EVENTS_OPEN")?;
    private_file(&events, 0)?;
    rayon::ThreadPoolBuilder::new()
        .num_threads(config.proof_threads)
        .build_global()
        .map_err(|_| "P1_FAULT_RAYON")?;
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(config.verification_workers + 2)
        .enable_all()
        .build()
        .map_err(|_| "P1_FAULT_TOKIO")?
        .block_on(runtime::run_with_application(config, false, |inner| {
            FaultApplication {
                inner,
                phase,
                entry_sha256,
                staged: Arc::new(Mutex::new(None)),
                events: Arc::new(Mutex::new(events)),
            }
        }))
        .map_err(|_| "P1_FAULT_RUNTIME")
}

#[test]
#[ignore = "dedicated isolated native P1 smoke process; requires private launch inputs"]
fn native_fault_node_entry() {
    if let Err(code) = entry() {
        stop(code);
    }
}
