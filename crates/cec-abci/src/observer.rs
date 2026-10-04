//! Read-only independently authenticated checkpoint history for wallet scanning.
//!
//! Only the native verifier plus complete Rust ledger replay may construct this
//! token. A deterministic ledger transition alone does not prove inclusion.

use cec_core::Id;
use cec_ledger::Ledger;
use serde::Deserialize;
use std::{collections::BTreeSet, ffi::OsStr, path::Path};

use crate::{
    genesis::{ApplicationGenesis, decode_hex},
    native::{NativeError, NativeProcess},
};

#[derive(Debug, thiserror::Error)]
pub enum ReplayError {
    #[error(transparent)]
    Native(#[from] NativeError),
    #[error(transparent)]
    Ledger(#[from] cec_ledger::LedgerError),
    #[error("SIGNED_CHECKPOINT_EVIDENCE_MISMATCH")]
    Evidence,
}

#[derive(Clone, Debug)]
pub struct BlockEvidence {
    pub height: u64,
    pub block_hash: Id,
    pub block_file_sha256: Id,
    pub commit_file_sha256: Id,
    pub data_hash: Id,
    pub validator_hash: Id,
    pub result_hash: Id,
    pub state_hash: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    schema: String,
    genesis_sha256: String,
    chain_id: String,
    engine_public_keys_hex: Vec<String>,
    equal_power: i64,
    end_height: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Block {
    schema: String,
    height: u64,
    block_hash_hex: String,
    header_app_hash_hex: String,
    entries_hex: Vec<String>,
    block_file_sha256: String,
    commit_file_sha256: String,
    native_data_hash_hex: String,
    native_validators_hash_hex: String,
    native_post_results_hash_hex: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Complete {
    schema: String,
    verified_height: u64,
}

fn id(encoded: &str) -> Result<Id, ReplayError> {
    decode_hex(encoded, 32)
        .map_err(|_| ReplayError::Evidence)?
        .try_into()
        .map_err(|_| ReplayError::Evidence)
}

pub struct VerifiedReplay {
    ledger: Ledger,
    native_tip: Id,
    engine_genesis_sha256: Id,
    blocks: Vec<BlockEvidence>,
    genesis_state_hash: Id,
}

impl VerifiedReplay {
    /// This is the only constructor. Both the native child and independent CEC
    /// replay must complete successfully before any inclusion token is returned.
    pub fn replay(
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine_genesis_file: &Path,
        blocks_directory: &Path,
        end_height: u64,
    ) -> Result<Self, ReplayError> {
        if end_height == 0 || end_height > 1_000_000 {
            return Err(ReplayError::Evidence);
        }
        let sha = hex::encode(genesis.engine_sha256());
        let height = end_height.to_string();
        let mut child = NativeProcess::spawn(
            helper,
            &[
                OsStr::new("--genesis"),
                engine_genesis_file.as_os_str(),
                OsStr::new("--genesis-sha256"),
                OsStr::new(&sha),
                OsStr::new("--blocks"),
                blocks_directory.as_os_str(),
                OsStr::new("--height"),
                OsStr::new(&height),
            ],
        )?;
        let start: Start = child.line()?;
        let supplied_keys = start
            .engine_public_keys_hex
            .iter()
            .map(|key| id(key))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let wanted_keys = genesis
            .ledger()
            .descriptor()
            .members()
            .iter()
            .map(|member| member.comet_public_key)
            .collect::<BTreeSet<_>>();
        if start.schema != "cec-native-observer-start-v0"
            || start.genesis_sha256 != sha
            || start.chain_id != genesis.ledger().chain_id()
            || start.end_height != end_height
            || start.equal_power <= 0
            || supplied_keys != wanted_keys
            || supplied_keys.len() != start.engine_public_keys_hex.len()
        {
            return Err(ReplayError::Evidence);
        }
        let crypto = genesis.crypto();
        let mut ledger = genesis.ledger().clone();
        let mut evidence = Vec::new();
        let mut native_tip = [0; 32];
        for height in 1..=end_height {
            let block: Block = child.line()?;
            if block.schema != "cec-native-observer-block-v0"
                || block.height != height
                || id(&block.header_app_hash_hex)? != ledger.state_hash()
                || block.entries_hex.len()
                    > ledger.descriptor().limits().max_checkpoint_transactions
            {
                return Err(ReplayError::Evidence);
            }
            let maximum = ledger.descriptor().limits().max_checkpoint_bytes;
            let mut bytes = 0_usize;
            let entries = block
                .entries_hex
                .iter()
                .map(|entry| {
                    bytes = bytes
                        .checked_add(entry.len() / 2)
                        .ok_or(ReplayError::Evidence)?;
                    if bytes > maximum {
                        return Err(ReplayError::Evidence);
                    }
                    decode_hex(entry, maximum).map_err(|_| ReplayError::Evidence)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let prepared = ledger.prepare(&crypto, height, &entries)?;
            ledger.activate(&prepared)?;
            native_tip = id(&block.block_hash_hex)?;
            evidence.push(BlockEvidence {
                height,
                block_hash: native_tip,
                block_file_sha256: id(&block.block_file_sha256)?,
                commit_file_sha256: id(&block.commit_file_sha256)?,
                data_hash: id(&block.native_data_hash_hex)?,
                validator_hash: id(&block.native_validators_hash_hex)?,
                result_hash: id(&block.native_post_results_hash_hex)?,
                state_hash: ledger.state_hash(),
            });
        }
        let complete: Complete = child.line()?;
        if complete.schema != "cec-native-observer-complete-v0"
            || complete.verified_height != end_height
        {
            return Err(ReplayError::Evidence);
        }
        child.finish()?;
        Ok(Self {
            ledger,
            native_tip,
            engine_genesis_sha256: genesis.engine_sha256(),
            blocks: evidence,
            genesis_state_hash: genesis.ledger().state_hash(),
        })
    }

    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    pub fn native_tip(&self) -> Id {
        self.native_tip
    }

    pub fn engine_genesis_sha256(&self) -> Id {
        self.engine_genesis_sha256
    }

    pub fn blocks(&self) -> &[BlockEvidence] {
        &self.blocks
    }
    /// Trusted height-zero prefix, pinned by the independently verified genesis.
    pub fn genesis_state_hash(&self) -> Id {
        self.genesis_state_hash
    }
}
