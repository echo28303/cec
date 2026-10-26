//! Public fixture setup only: authenticate one prefix, then derive each height's
//! mandatory replay fields with a linear common-ledger fold of the same bytes.
//! No journal, signer state, new verifier API or network initialization.
use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_api::checkpoints::{Checkpoint, MAX_BLOCK, MAX_COMMIT, Replay};
use cec_core::block_context::BlockContext;
use sha2::{Digest, Sha256};
use std::{fs, io::Read, path::Path, time::Instant};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn read(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.len() > maximum as u64 {
        return Err("CHECKPOINT_FIXTURE_FILE".into());
    }
    let mut raw = Vec::new();
    fs::File::open(path)?
        .take(maximum as u64 + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > maximum {
        return Err("CHECKPOINT_FIXTURE_FILE_BOUND".into());
    }
    Ok(raw)
}
pub fn verified_records(
    genesis: &ApplicationGenesis,
    helper: &Path,
    engine: &Path,
    history: &Path,
    tip: u64,
    deadline: Instant,
) -> Result<Vec<Checkpoint>> {
    let oracle = VerifiedReplay::replay_until(genesis, helper, engine, history, tip, deadline)?;
    let mut ledger = genesis.ledger().clone();
    let crypto = genesis.crypto();
    let limits = ledger.descriptor().limits().clone();
    let mut records = Vec::new();
    for evidence in oracle.blocks() {
        if Instant::now() >= deadline {
            return Err("CHECKPOINT_FIXTURE_DEADLINE".into());
        }
        let block = read(
            &history.join(format!("block-{}.json", evidence.height)),
            MAX_BLOCK,
        )?;
        let commit = read(
            &history.join(format!("commit-{}.json", evidence.height)),
            MAX_COMMIT,
        )?;
        if <[u8; 32]>::from(Sha256::digest(&block)) != evidence.block_file_sha256
            || <[u8; 32]>::from(Sha256::digest(&commit)) != evidence.commit_file_sha256
        {
            return Err("CHECKPOINT_FIXTURE_CHANGED".into());
        }
        let value: serde_json::Value = serde_json::from_slice(&block)?;
        // These are the two current native file shapes, already authenticated.
        let native = value.get("result").unwrap_or(&value);
        let txs = native
            .pointer("/block/data/txs")
            .ok_or("CHECKPOINT_FIXTURE_TXS")?;
        let mut entries = Vec::new();
        let mut total = 0usize;
        if !txs.is_null() {
            let txs = txs.as_array().ok_or("CHECKPOINT_FIXTURE_TXS")?;
            if txs.len() > limits.max_checkpoint_transactions {
                return Err("CHECKPOINT_FIXTURE_COUNT".into());
            }
            for tx in txs {
                let entry = cec_api::decode(
                    tx.as_str().ok_or("CHECKPOINT_FIXTURE_TX")?,
                    limits.max_checkpoint_bytes,
                )?;
                total = total
                    .checked_add(entry.len())
                    .ok_or("CHECKPOINT_FIXTURE_BYTES")?;
                if total > limits.max_checkpoint_bytes {
                    return Err("CHECKPOINT_FIXTURE_BYTES".into());
                }
                entries.push(entry);
            }
        }
        let prepared = ledger.prepare_with_context(
            &crypto,
            BlockContext {
                engine_hash: Some(evidence.block_hash),
                height: evidence.height,
                time: evidence.consensus_time,
            },
            &entries,
        )?;
        ledger.activate(&prepared)?;
        if ledger.state_hash() != evidence.state_hash {
            return Err("CHECKPOINT_FIXTURE_STATE".into());
        }
        records.push(Checkpoint {
            height: evidence.height,
            block: block.into(),
            commit: commit.into(),
            replay: Replay {
                state_hash: ledger.state_hash(),
                root: ledger.root(),
                tree_size: ledger.tree_size(),
                engine_block_hash: evidence.block_hash,
            },
        });
    }
    if ledger.height() != tip
        || ledger.state_hash() != oracle.ledger().state_hash()
        || Instant::now() >= deadline
    {
        return Err("CHECKPOINT_FIXTURE_PREFIX".into());
    }
    Ok(records)
}
