//! Dedicated genuine-application failure harness. Never a production node mode.
use cec_abci::{
    application::CecApplication,
    cli::{CliResult, NodeOptions},
    transport,
};
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tendermint_abci::Application;
use tendermint_proto::v0_38::abci::*;

#[derive(Clone)]
struct CrashApplication {
    inner: CecApplication,
    stage_entry: Option<[u8; 32]>,
    commit_entry: Option<[u8; 32]>,
    pending_crash: Arc<AtomicBool>,
    events: PathBuf,
}
impl CrashApplication {
    fn event(&self, event: serde_json::Value) {
        let result = (|| -> CliResult<()> {
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&self.events)?;
            serde_json::to_writer(&mut file, &event)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            std::process::exit(78);
        }
    }
}
impl Application for CrashApplication {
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
    fn prepare_proposal(&self, request: RequestPrepareProposal) -> ResponsePrepareProposal {
        self.inner.prepare_proposal(request)
    }
    fn process_proposal(&self, request: RequestProcessProposal) -> ResponseProcessProposal {
        self.inner.process_proposal(request)
    }
    fn offer_snapshot(&self, request: RequestOfferSnapshot) -> ResponseOfferSnapshot {
        self.inner.offer_snapshot(request)
    }
    fn apply_snapshot_chunk(
        &self,
        request: RequestApplySnapshotChunk,
    ) -> ResponseApplySnapshotChunk {
        self.inner.apply_snapshot_chunk(request)
    }
    fn verify_vote_extension(
        &self,
        request: RequestVerifyVoteExtension,
    ) -> ResponseVerifyVoteExtension {
        self.inner.verify_vote_extension(request)
    }
    fn finalize_block(&self, request: RequestFinalizeBlock) -> ResponseFinalizeBlock {
        let hashes = request
            .txs
            .iter()
            .map(|entry| <[u8; 32]>::from(Sha256::digest(entry)))
            .collect::<Vec<_>>();
        let stage = self
            .stage_entry
            .is_some_and(|wanted| hashes.contains(&wanted));
        self.pending_crash.store(
            self.commit_entry
                .is_some_and(|wanted| hashes.contains(&wanted)),
            Ordering::SeqCst,
        );
        let height = request.height;
        let response = self.inner.finalize_block(request);
        let committed = self.inner.info(RequestInfo::default());
        self.event(serde_json::json!({"phase":"AFTER_DURABLE_STAGE","height":height,"committed_height":committed.last_block_height,"state_hash":hex::encode(&response.app_hash),"crash":stage}));
        if stage {
            std::process::exit(86);
        }
        response
    }
    fn commit(&self) -> ResponseCommit {
        let response = self.inner.commit();
        let info = self.inner.info(RequestInfo::default());
        let crash = self.pending_crash.load(Ordering::SeqCst);
        self.event(serde_json::json!({"phase":"AFTER_DURABLE_COMMIT_BEFORE_REPLY","height":info.last_block_height,"state_hash":hex::encode(info.last_block_app_hash),"crash":crash}));
        if crash {
            std::process::exit(87);
        }
        response
    }
}
fn main() -> CliResult<()> {
    let mut arguments = std::env::args().skip(1);
    let mut rest = Vec::new();
    let (mut stage, mut commit, mut events) = (None, None, None);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--crash-after-stage-entry-sha256" => {
                stage = Some(
                    hex::decode(arguments.next().ok_or("missing stage entry hash")?)?
                        .try_into()
                        .map_err(|_| "invalid stage hash")?,
                )
            }
            "--crash-after-commit-entry-sha256" => {
                commit = Some(
                    hex::decode(arguments.next().ok_or("missing commit entry hash")?)?
                        .try_into()
                        .map_err(|_| "invalid commit hash")?,
                )
            }
            "--events" => {
                events = Some(PathBuf::from(arguments.next().ok_or("missing event path")?))
            }
            _ => rest.push(argument),
        }
    }
    if stage.is_some() == commit.is_some() {
        return Err("select exactly one crash point".into());
    }
    let options = NodeOptions::parse(rest.into_iter())?;
    let (inner, _writer, listen, limits) = options.application()?;
    let app = CrashApplication {
        inner,
        stage_entry: stage,
        commit_entry: commit,
        pending_crash: Arc::new(AtomicBool::new(false)),
        events: events.ok_or("--events required")?,
    };
    transport::serve_loopback_with_limits(listen, app, limits)?;
    Ok(())
}
