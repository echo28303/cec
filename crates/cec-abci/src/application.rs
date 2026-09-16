//! Genuine CEC ABCI methods over one durable writer and committed snapshots.
use crate::genesis::ApplicationGenesis;
use cec_core::Id;
use cec_ledger::{Ledger, LedgerError};
use cec_store::DurableWriter;
use std::{
    collections::BTreeSet,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use tendermint_abci::Application;
use tendermint_proto::v0_38::abci::*;

#[derive(Clone)]
pub struct CecApplication {
    writer: Arc<DurableWriter>,
    genesis: Arc<ApplicationGenesis>,
    selected_commit: Arc<Mutex<Option<(u64, Id)>>>,
    handshake_observed: Arc<AtomicBool>,
}

fn require<T>(result: Result<T, impl std::fmt::Display>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => {
            eprintln!("CEC ABCI stopped: {error}");
            // The upstream Application trait cannot report a local execution
            // error. No connection may continue and return a successful reply.
            std::process::exit(78);
        }
    }
}

fn reject_or_stop(error: LedgerError) {
    if matches!(
        error,
        LedgerError::ResourceLimit
            | LedgerError::Crypto(
                cec_crypto::CryptoError::MissingProfile | cec_crypto::CryptoError::ProfileMismatch
            )
    ) {
        require::<()>(Err(error));
    }
}

fn native_transaction_size(length: usize) -> Option<usize> {
    let mut remaining = length;
    let mut varint = 1_usize;
    while remaining >= 128 {
        remaining >>= 7;
        varint += 1;
    }
    length.checked_add(1 + varint)
}

impl CecApplication {
    pub fn new(
        writer: Arc<DurableWriter>,
        genesis: Arc<ApplicationGenesis>,
    ) -> Result<Self, cec_store::StoreError> {
        let snapshot = writer.snapshot()?;
        if snapshot.context() != genesis.ledger().context()
            || snapshot.genesis_hash() != genesis.ledger().genesis_hash()
        {
            return Err(cec_store::StoreError::Configuration);
        }
        Ok(Self {
            writer,
            genesis,
            selected_commit: Arc::new(Mutex::new(None)),
            handshake_observed: Arc::new(AtomicBool::new(false)),
        })
    }

    /// A successful native startup callback has reached this exact application
    /// instance. This is only one readiness input: callers must also verify the
    /// owned engine identity, chain, committed height and application hash.
    pub fn handshake_observed(&self) -> bool {
        self.handshake_observed.load(Ordering::Acquire)
    }

    fn snapshot(&self) -> Ledger {
        require(self.writer.snapshot())
    }
}

impl Application for CecApplication {
    fn info(&self, _: RequestInfo) -> ResponseInfo {
        let head = require(self.writer.committed_head());
        self.handshake_observed.store(true, Ordering::Release);
        ResponseInfo {
            data: "cec-v0-reference".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            app_version: 0,
            last_block_height: require(i64::try_from(head.height)),
            last_block_app_hash: head.state_hash.to_vec().into(),
        }
    }

    fn init_chain(&self, request: RequestInitChain) -> ResponseInitChain {
        require(self.genesis.validate_request(&request));
        self.handshake_observed.store(true, Ordering::Release);
        // create/open already durably initialized and fully verified this exact
        // genesis. Repeated native InitChain never recreates or erases history.
        ResponseInitChain {
            app_hash: self.genesis.ledger().state_hash().to_vec().into(),
            ..Default::default()
        }
    }

    fn check_tx(&self, request: RequestCheckTx) -> ResponseCheckTx {
        let snapshot = self.snapshot();
        let result = snapshot.validate_entry(&self.genesis.crypto(), &request.tx);
        let code = match result {
            Ok(_) => 0,
            Err(error) => {
                reject_or_stop(error);
                1
            }
        };
        ResponseCheckTx {
            code,
            ..Default::default()
        }
    }

    fn prepare_proposal(&self, request: RequestPrepareProposal) -> ResponsePrepareProposal {
        let snapshot = self.snapshot();
        if u64::try_from(request.height).ok() != snapshot.height().checked_add(1)
            || request.max_tx_bytes < 0
        {
            require::<()>(Err("unexpected native PrepareProposal height/bound"));
        }
        let limits = snapshot.descriptor().limits();
        let crypto = self.genesis.crypto();
        let mut candidates = request
            .txs
            .into_iter()
            .take(limits.max_checkpoint_transactions.saturating_mul(4))
            .filter_map(|bytes| match snapshot.entry_id(&bytes) {
                Ok(id) => Some((id, bytes)),
                Err(error) => {
                    reject_or_stop(error);
                    None
                }
            })
            .collect::<Vec<_>>();
        candidates.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        let mut ids = BTreeSet::new();
        let mut nullifiers = BTreeSet::new();
        let mut bytes = 0_usize;
        let mut native_bytes = 0_usize;
        let mut selected = Vec::new();
        for (id, entry) in candidates {
            if selected.len() == limits.max_checkpoint_transactions {
                break;
            }
            if ids.contains(&id) {
                continue;
            }
            let Some(next_bytes) = bytes.checked_add(entry.len()) else {
                continue;
            };
            let Some(next_native) =
                native_transaction_size(entry.len()).and_then(|n| native_bytes.checked_add(n))
            else {
                continue;
            };
            if next_bytes > limits.max_checkpoint_bytes
                || next_native as u128 > request.max_tx_bytes as u128
            {
                continue;
            }
            let payment = match snapshot.validate_entry(&crypto, &entry) {
                Ok(payment) => payment,
                Err(error) => {
                    reject_or_stop(error);
                    continue;
                }
            };
            if payment
                .nullifiers()
                .iter()
                .any(|nf| nullifiers.contains(nf))
            {
                continue;
            }
            if snapshot
                .tree_size()
                .checked_add(2 * (selected.len() as u64 + 1))
                .is_none_or(|size| size > cec_crypto::TREE_CAPACITY)
            {
                break;
            }
            nullifiers.extend(payment.nullifiers().iter().copied());
            ids.insert(id);
            bytes = next_bytes;
            native_bytes = next_native;
            selected.push(entry);
        }
        let raw = selected
            .iter()
            .map(|entry| entry.to_vec())
            .collect::<Vec<_>>();
        // Verify the full selected batch, including arithmetic/root semantics.
        require(snapshot.prepare(&crypto, request.height as u64, &raw));
        ResponsePrepareProposal { txs: selected }
    }

    fn process_proposal(&self, request: RequestProcessProposal) -> ResponseProcessProposal {
        let snapshot = self.snapshot();
        let entries = request
            .txs
            .iter()
            .map(|entry| entry.to_vec())
            .collect::<Vec<_>>();
        let valid = match u64::try_from(request.height) {
            Ok(height) => match snapshot.prepare(&self.genesis.crypto(), height, &entries) {
                Ok(_) => true,
                Err(error) => {
                    reject_or_stop(error);
                    false
                }
            },
            Err(_) => false,
        };
        ResponseProcessProposal {
            status: if valid {
                response_process_proposal::ProposalStatus::Accept
            } else {
                response_process_proposal::ProposalStatus::Reject
            } as i32,
        }
    }

    fn finalize_block(&self, request: RequestFinalizeBlock) -> ResponseFinalizeBlock {
        let height = require(u64::try_from(request.height));
        let block_hash: Id = require(
            request
                .hash
                .as_ref()
                .try_into()
                .map_err(|_| "invalid native block hash"),
        );
        let entries = request
            .txs
            .iter()
            .map(|entry| entry.to_vec())
            .collect::<Vec<_>>();
        let record = require(self.writer.prepare_checkpoint(height, &entries, block_hash));
        *require(
            self.selected_commit
                .lock()
                .map_err(|_| "ABCI lifecycle lock poisoned"),
        ) = Some((record.height, record.input_hash));
        ResponseFinalizeBlock {
            tx_results: entries.iter().map(|_| ExecTxResult::default()).collect(),
            app_hash: record.state_hash.to_vec().into(),
            ..Default::default()
        }
    }

    fn commit(&self) -> ResponseCommit {
        let selected = *require(
            self.selected_commit
                .lock()
                .map_err(|_| "ABCI lifecycle lock poisoned"),
        );
        let (height, input_hash) = require(selected.ok_or("Commit without selected FinalizeBlock"));
        require(self.writer.commit_checkpoint(height, input_hash));
        ResponseCommit { retain_height: 0 }
    }

    fn query(&self, request: RequestQuery) -> ResponseQuery {
        if request.path != "/cec/state"
            || !request.data.is_empty()
            || request.prove
            || request.height != 0
        {
            return ResponseQuery {
                code: 1,
                ..Default::default()
            };
        }
        let snapshot = self.snapshot();
        let value = require(serde_json::to_vec(&serde_json::json!({
            "config_hash":hex::encode(snapshot.context().config),"height":snapshot.height(),
            "state_hash":hex::encode(snapshot.state_hash()),"root":hex::encode(snapshot.root()),
            "tree_size":snapshot.tree_size(),"spent_count":snapshot.spends().len(),
            "issued_atomic":snapshot.issued().to_string(),"burned_atomic":snapshot.burned().to_string(),
        })));
        ResponseQuery {
            value: value.into(),
            height: require(i64::try_from(snapshot.height())),
            ..Default::default()
        }
    }

    fn offer_snapshot(&self, _: RequestOfferSnapshot) -> ResponseOfferSnapshot {
        ResponseOfferSnapshot {
            result: response_offer_snapshot::Result::Reject as i32,
        }
    }
    fn apply_snapshot_chunk(&self, _: RequestApplySnapshotChunk) -> ResponseApplySnapshotChunk {
        ResponseApplySnapshotChunk {
            result: response_apply_snapshot_chunk::Result::Abort as i32,
            ..Default::default()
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
    #[test]
    fn native_protobuf_transaction_size_counts_length_boundaries() {
        for length in [0, 1, 127, 128, 16383, 16384] {
            let data = tendermint_proto::v0_38::types::Data {
                txs: vec![vec![0; length]],
            };
            assert_eq!(
                native_transaction_size(length),
                Some(prost::Message::encoded_len(&data))
            );
        }
        assert_eq!(native_transaction_size(usize::MAX), None);
    }
}
