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
    #[cfg(not(test))]
    writer: Arc<DurableWriter>,
    #[cfg(test)]
    writer: TestApplicationWriter,
    genesis: Arc<ApplicationGenesis>,
    selected_commit: Arc<Mutex<Option<(u64, Id)>>>,
    candidates: Arc<Mutex<crate::candidate_cache::CandidateCache>>,
    crypto: Arc<cec_crypto::NativeCrypto>,
    handshake_observed: Arc<AtomicBool>,
}

// Test binaries can exercise the real read-only callbacks over authenticated
// public history without opening/copying a signer identity or durable database.
// This entire type disappears from non-test builds; ordinary test fixtures still
// delegate every operation to their real durable writer.
#[cfg(test)]
#[derive(Clone)]
enum TestApplicationWriter {
    Durable(Arc<DurableWriter>),
    PublicSnapshot(Ledger),
}

#[cfg(test)]
impl TestApplicationWriter {
    fn durable(&self) -> &DurableWriter {
        match self {
            Self::Durable(writer) => writer,
            Self::PublicSnapshot(_) => {
                panic!("CEC_TEST_PUBLIC_SNAPSHOT_DURABLE_CALLBACK_REFUSED")
            }
        }
    }
    fn snapshot(&self) -> Result<Ledger, cec_store::StoreError> {
        match self {
            Self::Durable(writer) => writer.snapshot(),
            Self::PublicSnapshot(snapshot) => Ok(snapshot.clone()),
        }
    }
    fn committed_head(&self) -> Result<cec_store::CommittedHead, cec_store::StoreError> {
        self.durable().committed_head()
    }
    fn checkpoint_record(
        &self,
        height: u64,
    ) -> Result<Option<cec_store::CheckpointRecord>, cec_store::StoreError> {
        self.durable().checkpoint_record(height)
    }
    fn prepare_checkpoint(
        &self,
        height: u64,
        entries: &[Vec<u8>],
        hash: Id,
    ) -> Result<cec_store::CheckpointRecord, cec_store::StoreError> {
        self.durable().prepare_checkpoint(height, entries, hash)
    }
    fn stage_checkpoint(
        &self,
        prepared: cec_ledger::PreparedCheckpoint,
        hash: Id,
    ) -> Result<cec_store::CheckpointRecord, cec_store::StoreError> {
        self.durable().stage_checkpoint(prepared, hash)
    }
    fn commit_checkpoint(
        &self,
        height: u64,
        input_hash: Id,
    ) -> Result<cec_store::CommittedHead, cec_store::StoreError> {
        self.durable().commit_checkpoint(height, input_hash)
    }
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
                cec_crypto::CryptoError::MissingProfile
                    | cec_crypto::CryptoError::ProfileMismatch
                    | cec_crypto::CryptoError::VerificationBusy
                    | cec_crypto::CryptoError::VerificationExecution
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
        let crypto = writer.crypto();
        Ok(Self {
            #[cfg(not(test))]
            writer,
            #[cfg(test)]
            writer: TestApplicationWriter::Durable(writer),
            genesis,
            selected_commit: Arc::new(Mutex::new(None)),
            candidates: Arc::new(Mutex::new(crate::candidate_cache::CandidateCache::default())),
            crypto,
            handshake_observed: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Only the test binary exposes this public-history callback fixture.
    /// Monetary verification still uses the checked production NativeCrypto.
    #[cfg(test)]
    pub(crate) fn from_public_snapshot_for_test(
        genesis: Arc<ApplicationGenesis>,
        snapshot: Ledger,
        crypto: Arc<cec_crypto::NativeCrypto>,
        binding: (cec_core::wire::Context, Id),
    ) -> Result<Self, cec_store::StoreError> {
        if snapshot.context() != genesis.ledger().context()
            || snapshot.genesis_hash() != genesis.ledger().genesis_hash()
            || snapshot.context() != binding.0
            || snapshot.genesis_hash() != binding.1
        {
            return Err(cec_store::StoreError::Configuration);
        }
        Ok(Self {
            writer: TestApplicationWriter::PublicSnapshot(snapshot),
            genesis,
            selected_commit: Arc::new(Mutex::new(None)),
            candidates: Arc::new(Mutex::new(crate::candidate_cache::CandidateCache::default())),
            crypto,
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
        let _span = crate::callback_metrics::Span::new(6);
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
        let _span =
            crate::callback_metrics::Span::new(if request.r#type == CheckTxType::Recheck as i32 {
                1
            } else {
                0
            });
        let snapshot = self.snapshot();
        crate::callback_metrics::state_recheck();
        let result = snapshot.validate_checkpoint_entry(&self.crypto, &request.tx);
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
        let _span = crate::callback_metrics::Span::new(2);
        let snapshot = self.snapshot();
        if u64::try_from(request.height).ok() != snapshot.height().checked_add(1)
            || request.max_tx_bytes < 0
        {
            require::<()>(Err("unexpected native PrepareProposal height/bound"));
        }
        crate::callback_metrics::native_prepare_limit(request.max_tx_bytes);
        let limits = snapshot.descriptor().limits();
        let crypto = self.crypto.clone();
        let offered = request
            .txs
            .into_iter()
            .take(limits.max_checkpoint_transactions.saturating_mul(4))
            .collect::<Vec<_>>();
        let raw = offered
            .iter()
            .map(|entry| entry.to_vec())
            .collect::<Vec<_>>();
        let checked = snapshot.validate_checkpoint_candidates(&crypto, &raw);
        let mut candidates = offered
            .into_iter()
            .zip(checked)
            .filter_map(|(bytes, result)| match result {
                Ok(entry) => Some((entry.entry_id(), bytes, entry)),
                Err(error) => {
                    reject_or_stop(error);
                    None
                }
            })
            .collect::<Vec<_>>();
        candidates.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        let mut ids = BTreeSet::new();
        let mut nullifiers = BTreeSet::new();
        let mut monetary_ids = BTreeSet::new();
        let mut work_ids = BTreeSet::new();
        let mut monetary_count = 0usize;
        let mut ordinary_count = 0u64;
        let mut includes_recovery = false;
        let mut bytes = 0_usize;
        let mut native_bytes = 0_usize;
        let mut selected = Vec::new();
        for (id, entry, checked) in candidates {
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
            if checked.seal_id().is_some_and(|id| work_ids.contains(&id)) {
                continue;
            }
            if checked.payments().iter().any(|p| {
                p.nullifiers().iter().any(|nf| nullifiers.contains(nf))
                    || monetary_ids.contains(p.tx_id())
                    || ids.contains(p.tx_id())
            }) || monetary_ids.contains(&id)
            {
                continue;
            }
            let Some(next_monetary_count) = monetary_count.checked_add(checked.payments().len())
            else {
                continue;
            };
            let new_ordinary_count = checked
                .payments()
                .iter()
                .filter(|p| p.kind() == cec_crypto::PaymentKind::Ordinary)
                .count() as u64;
            let Some(next_ordinary_count) = ordinary_count.checked_add(new_ordinary_count) else {
                continue;
            };
            let next_includes_recovery = includes_recovery
                || checked
                    .payments()
                    .iter()
                    .any(|p| p.kind() == cec_crypto::PaymentKind::Recovery);
            if snapshot
                .checkpoint_capacity(
                    next_monetary_count,
                    next_ordinary_count,
                    next_includes_recovery,
                )
                .is_err()
            {
                continue;
            }
            for p in checked.payments() {
                nullifiers.extend(p.nullifiers().iter().copied());
                monetary_ids.insert(*p.tx_id());
            }
            if let Some(id) = checked.seal_id() {
                work_ids.insert(id);
            }
            monetary_count = next_monetary_count;
            ordinary_count = next_ordinary_count;
            includes_recovery = next_includes_recovery;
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
        let prepared = require(snapshot.prepare(&crypto, request.height as u64, &raw));
        require(
            self.candidates
                .lock()
                .map_err(|_| "candidate cache lock poisoned"),
        )
        .insert(&snapshot, prepared);
        ResponsePrepareProposal { txs: selected }
    }

    fn process_proposal(&self, request: RequestProcessProposal) -> ResponseProcessProposal {
        let _span = crate::callback_metrics::Span::new(3);
        let snapshot = self.snapshot();
        let entries = request
            .txs
            .iter()
            .map(|entry| entry.to_vec())
            .collect::<Vec<_>>();
        let valid = match u64::try_from(request.height) {
            Ok(height) => {
                let cached = require(
                    self.candidates
                        .lock()
                        .map_err(|_| "candidate cache lock poisoned"),
                )
                .get(&snapshot, height, &entries);
                crate::callback_metrics::candidate(cached.is_some());
                if cached.is_some() {
                    true
                } else {
                    match snapshot.prepare(&self.crypto, height, &entries) {
                        Ok(prepared) => {
                            require(
                                self.candidates
                                    .lock()
                                    .map_err(|_| "candidate cache lock poisoned"),
                            )
                            .insert(&snapshot, prepared);
                            true
                        }
                        Err(error) => {
                            reject_or_stop(error);
                            false
                        }
                    }
                }
            }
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
        let _span = crate::callback_metrics::Span::new(4);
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
        // Durable replay/conflict semantics precede any in-memory reuse. The
        // parent may already have advanced after an exact repeated FinalizeBlock.
        let existing = require(self.writer.checkpoint_record(height));
        let record = if existing.is_some() {
            require(self.writer.prepare_checkpoint(height, &entries, block_hash))
        } else {
            let snapshot = self.snapshot();
            let prepared = require(
                self.candidates
                    .lock()
                    .map_err(|_| "candidate cache lock poisoned"),
            )
            .get(&snapshot, height, &entries);
            crate::callback_metrics::candidate(prepared.is_some());
            if let Some(prepared) = prepared {
                require(self.writer.stage_checkpoint(prepared, block_hash))
            } else {
                require(self.writer.prepare_checkpoint(height, &entries, block_hash))
            }
        };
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
        let _span = crate::callback_metrics::Span::new(5);
        let selected = *require(
            self.selected_commit
                .lock()
                .map_err(|_| "ABCI lifecycle lock poisoned"),
        );
        let (height, input_hash) = require(selected.ok_or("Commit without selected FinalizeBlock"));
        require(self.writer.commit_checkpoint(height, input_hash));
        require(
            self.candidates
                .lock()
                .map_err(|_| "candidate cache lock poisoned"),
        )
        .clear();
        ResponseCommit { retain_height: 0 }
    }

    fn query(&self, request: RequestQuery) -> ResponseQuery {
        let _span = crate::callback_metrics::Span::new(7);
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
#[path = "p1_tests.rs"]
mod p1_tests;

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

#[cfg(test)]
mod recovery_v2_tests;
