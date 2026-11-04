//! Genuine CEC ABCI methods over one durable writer and committed snapshots.
use crate::genesis::ApplicationGenesis;
use cec_core::{
    Id,
    block_context::{BlockContext, ConsensusTime},
};
#[cfg(test)]
use cec_ledger::NativeBlockInput;
use cec_ledger::{Ledger, LedgerError};
use cec_store::DurableWriter;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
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
    selected_commit: Arc<Mutex<Option<(u64, Id, bool)>>>,
    candidates: Arc<Mutex<crate::candidate_cache::CandidateCache>>,
    crypto: Arc<cec_crypto::NativeCrypto>,
    handshake_observed: Arc<AtomicBool>,
    native_source: Option<Arc<FinalizedNativeSource>>,
    optional_selection: Option<(u64, u128)>,
}

struct FinalizedNativeSource {
    helper: Arc<crate::native::NativeExecutable>,
    engine_genesis: PathBuf,
    rpc: String,
}
// Test binaries can exercise the real read-only callbacks over authenticated
// public history without opening/copying a signer identity or durable database.
// This entire type disappears from non-test builds; ordinary test fixtures still
// delegate every operation to their real durable writer.
#[cfg(test)]
#[derive(Clone)]
enum TestApplicationWriter {
    Durable(Arc<DurableWriter>),
    PublicSnapshot(Ledger, u64),
}

#[cfg(test)]
impl TestApplicationWriter {
    fn durable(&self) -> &DurableWriter {
        match self {
            Self::Durable(writer) => writer,
            Self::PublicSnapshot(_, _) => {
                panic!("CEC_TEST_PUBLIC_SNAPSHOT_DURABLE_CALLBACK_REFUSED")
            }
        }
    }
    fn snapshot(&self) -> Result<Ledger, cec_store::StoreError> {
        match self {
            Self::Durable(writer) => writer.snapshot(),
            Self::PublicSnapshot(snapshot, _) => Ok(snapshot.clone()),
        }
    }
    fn nam_s10_fee_window(&self) -> Result<u64, cec_store::StoreError> {
        match self {
            Self::Durable(writer) => writer.nam_s10_fee_window(),
            Self::PublicSnapshot(_, window) => Ok(*window),
        }
    }
    fn close_nam_s10_fee_window(&self, height: u64) -> Result<(), cec_store::StoreError> {
        self.durable().close_nam_s10_fee_window(height)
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
    fn prepare_checkpoint_with_context(
        &self,
        context: BlockContext,
        entries: &[Vec<u8>],
        hash: Id,
    ) -> Result<cec_store::CheckpointRecord, cec_store::StoreError> {
        self.durable()
            .prepare_checkpoint_with_context(context, entries, hash)
    }
    fn prepare_checkpoint_with_native_context(
        &self,
        context: BlockContext,
        entries: &[Vec<u8>],
        hash: Id,
        native: &NativeBlockInput,
    ) -> Result<cec_store::CheckpointRecord, cec_store::StoreError> {
        self.durable()
            .prepare_checkpoint_with_native_context(context, entries, hash, native)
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

fn reject_or_stop(error: &LedgerError) {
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

// The ABCI request timestamp is authenticated by CometBFT proposal/finalize
// processing. Current monetary finalization also binds the engine block hash;
// provisional PrepareProposal has no engine hash yet.
fn block_context(
    ledger: &Ledger,
    height: u64,
    time: Option<&tendermint_proto::google::protobuf::Timestamp>,
    engine_hash: Option<Id>,
) -> Result<BlockContext, &'static str> {
    if engine_hash == Some([0; 32]) {
        return Err("ENGINE_BLOCK_HASH_INVALID");
    }
    if !ledger.descriptor().swaps_enabled() && ledger.staking().is_none() {
        return Ok(BlockContext {
            engine_hash,
            height,
            time: None,
        });
    }
    Ok(BlockContext {
        engine_hash,
        height,
        time: Some(consensus_time(time)?),
    })
}
fn consensus_time(
    time: Option<&tendermint_proto::google::protobuf::Timestamp>,
) -> Result<ConsensusTime, &'static str> {
    let time = time.ok_or("CONSENSUS_TIME_MISSING")?;
    let time = ConsensusTime {
        seconds: time.seconds,
        nanos: u32::try_from(time.nanos).map_err(|_| "CONSENSUS_TIME_INVALID")?,
    };
    time.validate().map_err(|_| "CONSENSUS_TIME_INVALID")
}

fn terminal_hint(entry: &[u8]) -> bool {
    let Ok(mut outer) = cec_core::wire::Reader::new(entry, entry.len()) else {
        return false;
    };
    let Ok(body) = outer.bytes(entry.len()) else {
        return false;
    };
    if outer.finish().is_err() || !body.starts_with(cec_core::swap::ENTRY_PREFIX) {
        return false;
    }
    let prefix = cec_core::swap::ENTRY_PREFIX.len();
    matches!(body.get(prefix), Some(3)) && body.len() == prefix + 1 + 64
        || matches!(body.get(prefix), Some(4)) && body.len() == prefix + 1 + 32
}
fn terminal_priority(control: Option<&cec_core::swap::Control>) -> u8 {
    if matches!(
        control,
        Some(cec_core::swap::Control::Claim { .. } | cec_core::swap::Control::Refund { .. })
    ) {
        0
    } else {
        1
    }
}
// Only invoked after common candidate verification. Deferred funding has no
// ordinary payment token, but it consumes its exact scope and reserves leaves.
fn swap_selection_effects(
    control: Option<&cec_core::swap::Control>,
    scope: Option<[Id; 2]>,
) -> (Option<[Id; 2]>, usize) {
    if matches!(control,Some(cec_core::swap::Control::Fund{resolution}) if resolution.disposition==cec_core::recovery_v2::Disposition::RecoverySelected)
    {
        (scope, 1)
    } else {
        (None, 0)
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
        Self::configured(writer, genesis, None)
    }
    /// Separate local DPoS startup requires a complete native evidence source.
    /// The URL transports bytes; every result is bound to actual FinalizeBlock.
    pub fn new_dpos_i5(
        writer: Arc<DurableWriter>,
        genesis: Arc<ApplicationGenesis>,
        engine_genesis: &Path,
        engine_rpc: &str,
    ) -> Result<Self, cec_store::StoreError> {
        if genesis.ledger().staking().is_none_or(|staking| {
            staking.config().local_profile != cec_core::pndr_s28_capacity::DposI5Local::identity()
        }) {
            return Err(cec_store::StoreError::Configuration);
        }
        Self::new_dpos_native(writer, genesis, engine_genesis, engine_rpc)
    }
    /// Fixed-member local P3 consensus with all client financial admission closed.
    pub fn new_dpos_p3(
        writer: Arc<DurableWriter>,
        genesis: Arc<ApplicationGenesis>,
        engine_genesis: &Path,
        engine_rpc: &str,
    ) -> Result<Self, cec_store::StoreError> {
        if !genesis.ledger().descriptor().dpos_reward_only() {
            return Err(cec_store::StoreError::Configuration);
        }
        Self::new_dpos_native(writer, genesis, engine_genesis, engine_rpc)
    }
    /// Fixed-four local native money with separately bound financial authority.
    pub fn new_dpos_p5(
        writer: Arc<DurableWriter>,
        genesis: Arc<ApplicationGenesis>,
        engine_genesis: &Path,
        engine_rpc: &str,
    ) -> Result<Self, cec_store::StoreError> {
        if genesis
            .ledger()
            .descriptor()
            .staking_config()
            .map(|c| c.local_profile)
            != Some(cec_core::pndr_s28_capacity::DposP5Local::identity())
        {
            return Err(cec_store::StoreError::Configuration);
        }
        Self::new_dpos_native(writer, genesis, engine_genesis, engine_rpc)
    }
    pub fn new_nam_s10(
        writer: Arc<DurableWriter>,
        genesis: Arc<ApplicationGenesis>,
        engine_genesis: &Path,
        engine_rpc: &str,
    ) -> Result<Self, cec_store::StoreError> {
        if !genesis.ledger().descriptor().nam_s10_local() {
            return Err(cec_store::StoreError::Configuration);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            let permit = genesis
                .ledger()
                .descriptor()
                .local_pndr_authorization()
                .ok_or(cec_store::StoreError::Configuration)?
                .manifest();
            let selection = &permit["optional_selection"];
            let bytes = selection["max_public_bytes"]
                .as_u64()
                .ok_or(cec_store::StoreError::Configuration)?;
            let work = selection["max_work"]
                .as_str()
                .and_then(|v| v.parse::<u128>().ok())
                .ok_or(cec_store::StoreError::Configuration)?;
            let mut app = Self::new_dpos_native(writer, genesis, engine_genesis, engine_rpc)?;
            app.optional_selection = Some((bytes, work));
            Ok(app)
        }
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        {
            let _ = (writer, genesis, engine_genesis, engine_rpc);
            Err(cec_store::StoreError::Configuration)
        }
    }
    /// P6 ordinary owner payments retain the same authenticated native writer.
    pub fn new_dpos_p6(
        writer: Arc<DurableWriter>,
        genesis: Arc<ApplicationGenesis>,
        engine_genesis: &Path,
        engine_rpc: &str,
    ) -> Result<Self, cec_store::StoreError> {
        if !genesis.ledger().descriptor().dpos_owner_transfer() {
            return Err(cec_store::StoreError::Configuration);
        }
        Self::new_dpos_native(writer, genesis, engine_genesis, engine_rpc)
    }
    /// P7 only materializes finalized-prefix commission shares under its exact permit.
    pub fn new_dpos_p7(
        writer: Arc<DurableWriter>,
        genesis: Arc<ApplicationGenesis>,
        engine_genesis: &Path,
        engine_rpc: &str,
    ) -> Result<Self, cec_store::StoreError> {
        if !genesis.ledger().descriptor().dpos_commission_share()
            || genesis.ledger().descriptor().dpos_share_recovery()
        {
            return Err(cec_store::StoreError::Configuration);
        }
        Self::new_dpos_native(writer, genesis, engine_genesis, engine_rpc)
    }
    /// P11 recovers existing SHARE claims and continues disjoint prefixes under its exact permit.
    pub fn new_dpos_p11(
        writer: Arc<DurableWriter>,
        genesis: Arc<ApplicationGenesis>,
        engine_genesis: &Path,
        engine_rpc: &str,
    ) -> Result<Self, cec_store::StoreError> {
        if !genesis.ledger().descriptor().dpos_share_recovery() {
            return Err(cec_store::StoreError::Configuration);
        }
        Self::new_dpos_native(writer, genesis, engine_genesis, engine_rpc)
    }
    /// P10 restores, captures and realizes commission Reserve under its exact permit.
    pub fn new_dpos_p10(
        writer: Arc<DurableWriter>,
        genesis: Arc<ApplicationGenesis>,
        engine_genesis: &Path,
        engine_rpc: &str,
    ) -> Result<Self, cec_store::StoreError> {
        if !genesis.ledger().descriptor().dpos_reserve_recovery() {
            return Err(cec_store::StoreError::Configuration);
        }
        Self::new_dpos_native(writer, genesis, engine_genesis, engine_rpc)
    }
    /// P9 only captures and realizes commission Reserve under its exact permit.
    pub fn new_dpos_p9(
        writer: Arc<DurableWriter>,
        genesis: Arc<ApplicationGenesis>,
        engine_genesis: &Path,
        engine_rpc: &str,
    ) -> Result<Self, cec_store::StoreError> {
        if !genesis.ledger().descriptor().dpos_reserve_capture()
            || genesis.ledger().descriptor().dpos_reserve_recovery()
        {
            return Err(cec_store::StoreError::Configuration);
        }
        Self::new_dpos_native(writer, genesis, engine_genesis, engine_rpc)
    }
    fn new_dpos_native(
        writer: Arc<DurableWriter>,
        genesis: Arc<ApplicationGenesis>,
        engine_genesis: &Path,
        engine_rpc: &str,
    ) -> Result<Self, cec_store::StoreError> {
        let rpc = engine_rpc
            .strip_prefix("http://")
            .ok_or(cec_store::StoreError::Configuration)?;
        let endpoint: std::net::SocketAddr = rpc
            .strip_suffix('/')
            .unwrap_or(rpc)
            .parse()
            .map_err(|_| cec_store::StoreError::Configuration)?;
        if !endpoint.ip().is_loopback()
            || endpoint.port() == 0
            || genesis.ledger().staking().is_none()
        {
            return Err(cec_store::StoreError::Configuration);
        }
        let helper = genesis
            .native_executable()
            .ok_or(cec_store::StoreError::Configuration)?;
        Self::configured(
            writer,
            genesis,
            Some(Arc::new(FinalizedNativeSource {
                helper,
                engine_genesis: engine_genesis.to_path_buf(),
                rpc: engine_rpc.to_owned(),
            })),
        )
    }
    fn configured(
        writer: Arc<DurableWriter>,
        genesis: Arc<ApplicationGenesis>,
        native_source: Option<Arc<FinalizedNativeSource>>,
    ) -> Result<Self, cec_store::StoreError> {
        if let Some(staking) = genesis.ledger().staking() {
            // Each supported local profile retains its own authorization.
            let profile = staking.config().local_profile;
            if (profile != cec_core::pndr_s28_capacity::NamS10Local::identity()
                && profile != cec_core::pndr_s28_capacity::DposI5Local::identity()
                && profile != cec_core::pndr_s28_capacity::DposP3Local::identity()
                && profile != cec_core::pndr_s28_capacity::DposP5Local::identity()
                && profile != cec_core::pndr_s28_capacity::DposP6Local::identity()
                && profile != cec_core::pndr_s28_capacity::DposP7Local::identity()
                && profile != cec_core::pndr_s28_capacity::DposP9Local::identity()
                && profile != cec_core::pndr_s28_capacity::DposP10Local::identity()
                && profile != cec_core::pndr_s28_capacity::DposP11Local::identity())
                || native_source.is_none()
            {
                return Err(cec_store::StoreError::Configuration);
            }
        }
        // The explicit evaluation genesis factory authorizes offline replay,
        // never a live ABCI application. Refuse before consulting its writer or
        // creating proposal caches and any reachable actionable callbacks.
        if !genesis.ledger().descriptor().network_admission_allowed() {
            return Err(cec_store::StoreError::Configuration);
        }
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
            native_source,
            optional_selection: None,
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
        if !genesis.ledger().descriptor().network_admission_allowed()
            || snapshot.context() != genesis.ledger().context()
            || snapshot.genesis_hash() != genesis.ledger().genesis_hash()
            || snapshot.context() != binding.0
            || snapshot.genesis_hash() != binding.1
        {
            return Err(cec_store::StoreError::Configuration);
        }
        Ok(Self {
            writer: TestApplicationWriter::PublicSnapshot(snapshot, 0),
            genesis,
            selected_commit: Arc::new(Mutex::new(None)),
            candidates: Arc::new(Mutex::new(crate::candidate_cache::CandidateCache::default())),
            crypto,
            handshake_observed: Arc::new(AtomicBool::new(false)),
            native_source: None,
            optional_selection: None,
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
        if snapshot.descriptor().dpos_reward_only() {
            return ResponseCheckTx {
                code: 1,
                ..Default::default()
            };
        }
        crate::callback_metrics::state_recheck();
        // Mempool admission uses the last authenticated committed timestamp.
        // Proposal/finalize independently re-evaluate at their own exact time.
        let result = snapshot.validate_checkpoint_entry_with_context(
            &self.crypto,
            snapshot.block_context(),
            &request.tx,
        );
        let code = match result {
            Ok(_) => 0,
            Err(error) => {
                reject_or_stop(&error);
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
        let context = require(block_context(
            &snapshot,
            request.height as u64,
            request.time.as_ref(),
            None,
        ));
        crate::callback_metrics::native_prepare_limit(request.max_tx_bytes);
        let limits = snapshot.descriptor().limits();
        let crypto = self.crypto.clone();
        let mut offered = if snapshot.descriptor().dpos_reward_only() {
            Vec::new()
        } else {
            request.txs
        };
        if snapshot.descriptor().swaps_enabled() {
            // Reserve the finite verification window for completion-shaped
            // entries first; the common evaluator still authenticates each.
            offered.sort_by_key(|entry| !terminal_hint(entry));
        }
        offered.truncate(limits.max_checkpoint_transactions.saturating_mul(4));
        let raw = offered
            .into_iter()
            .map(|entry| entry.to_vec())
            .collect::<Vec<_>>();
        let checked = require(
            snapshot
                .proposal_candidates_with_context(&crypto, context, raw)
                .with_fee_options(request.max_tx_bytes as u64, self.optional_selection),
        );
        let mut candidates = checked
            .iter()
            .filter_map(|(index, bytes, result)| match result {
                Ok(entry) => {
                    let usage = require(snapshot.checkpoint_entry_resources(bytes, entry));
                    let work = require(snapshot.descriptor().resource_policy().work(usage));
                    Some((
                        entry.entry_id(),
                        bytes,
                        entry,
                        index,
                        usage,
                        work,
                        require(entry.offered_fee()),
                    ))
                }
                Err(error) => {
                    reject_or_stop(error);
                    None
                }
            })
            .collect::<Vec<_>>();
        candidates.sort_unstable_by(|a, b| {
            (!a.2.mandatory())
                .cmp(&(!b.2.mandatory()))
                .then(
                    terminal_priority(a.2.swap_control())
                        .cmp(&terminal_priority(b.2.swap_control())),
                )
                .then_with(|| {
                    if !a.2.mandatory() && !b.2.mandatory() {
                        require(cec_nam::fee_selection::compare_rates(b.6, b.5, a.6, a.5))
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .then(a.0.cmp(&b.0))
                .then(a.1.cmp(b.1))
        });
        let selection_observed = if snapshot.descriptor().nam_s10_local() {
            Some(candidates.iter().map(|c|serde_json::json!({
            "target":hex::encode(c.0),"members":c.2.payments().iter().map(|p|hex::encode(p.tx_id())).collect::<Vec<_>>(),
            "mandatory":c.2.mandatory(),"fee":c.6.to_string(),"work":c.5.to_string(),"usage":c.4.terms()
        })).collect::<Vec<_>>())
        } else {
            None
        };
        let mut ids = BTreeSet::new();
        let mut nullifiers = BTreeSet::new();
        let mut monetary_ids = BTreeSet::new();
        let mut work_ids = BTreeSet::new();
        let mut monetary_count = 0usize;
        let mut output_count = 0usize;
        let mut new_lock_count = 0usize;
        let mut ordinary_count = 0u64;
        let mut includes_recovery = false;
        let mut bytes = 0_usize;
        let mut native_bytes = 0_usize;
        let mut selected = Vec::new();
        // Shared checkpoint work is reserved once, before optional groups.
        let mut resources = require(cec_ledger::fee_market::checkpoint_resources(
            snapshot.staking(),
        ));
        let mut total_fee = 0u128;
        let mut optional_usage = cec_nam::fees::ResourceUsage::default();
        let optional_open = !snapshot.descriptor().nam_s10_local()
            || require(self.writer.nam_s10_fee_window()) == request.height as u64;
        for (id, entry, checked, index, usage, _, fee) in candidates {
            if !checked.mandatory() && !optional_open {
                continue;
            }
            if selected.len() == limits.max_checkpoint_transactions {
                break;
            }
            if ids.contains(&id) {
                continue;
            }
            let Ok(next_resources) = resources.checked_add(usage) else {
                continue;
            };
            if snapshot
                .descriptor()
                .resource_policy()
                .check_capacity(next_resources)
                .is_err()
            {
                continue;
            }
            let Some(next_fee) = total_fee.checked_add(fee) else {
                continue;
            };
            if snapshot.descriptor().dpos_enabled() && next_fee > u64::MAX as u128 {
                continue;
            }
            let next_optional = if !checked.mandatory() {
                let Ok(next) = optional_usage.checked_add(usage) else {
                    continue;
                };
                if self.optional_selection.is_some_and(|(bytes, work)| {
                    next.public_bytes > bytes
                        || snapshot
                            .descriptor()
                            .resource_policy()
                            .work(next)
                            .ok()
                            .is_none_or(|n| n > work)
                }) {
                    continue;
                }
                next
            } else {
                optional_usage
            };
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
            let scope = match checked.swap_control() {
                Some(cec_core::swap::Control::Fund { resolution }) => snapshot
                    .swap_records()
                    .get(&resolution.seal_id)
                    .map(|r| r.scope),
                _ => None,
            };
            let (deferred_scope, new_locks) = swap_selection_effects(checked.swap_control(), scope);
            if new_locks > 0 && deferred_scope.is_none() {
                continue;
            }
            if deferred_scope.is_some_and(|scope| scope.iter().any(|nf| nullifiers.contains(nf))) {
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
            if next_monetary_count > limits.max_checkpoint_transactions {
                continue;
            }
            let Some(next_output_count) = checked
                .payments()
                .iter()
                .try_fold(output_count, |n, p| n.checked_add(p.commitments().len()))
            else {
                continue;
            };
            let Some(next_lock_count) = new_lock_count.checked_add(new_locks) else {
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
                .checkpoint_capacity_with_swap_locks(
                    next_output_count,
                    next_ordinary_count,
                    next_includes_recovery,
                    next_lock_count,
                )
                .is_err()
            {
                continue;
            }
            if let Some(scope) = deferred_scope {
                nullifiers.extend(scope);
            }
            for p in checked.payments() {
                nullifiers.extend(p.nullifiers().iter().copied());
                monetary_ids.insert(*p.tx_id());
            }
            if let Some(id) = checked.seal_id() {
                work_ids.insert(id);
            }
            monetary_count = next_monetary_count;
            output_count = next_output_count;
            new_lock_count = next_lock_count;
            ordinary_count = next_ordinary_count;
            includes_recovery = next_includes_recovery;
            ids.insert(id);
            bytes = next_bytes;
            native_bytes = next_native;
            resources = next_resources;
            total_fee = next_fee;
            optional_usage = next_optional;
            selected.push((id, entry, index));
        }
        // Priority controls admission only. Consensus retains canonical ID order.
        selected.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(b.1)));
        if let Some(eligible) = selection_observed {
            eprintln!(
                "CEC_NAM_S10_SELECTION {}",
                serde_json::json!({"height":request.height,"window_open":optional_open,"optional_budget":self.optional_selection.map(|(b,w)|(b,w.to_string())),"eligible":eligible,"selected_targets":selected.iter().map(|e|hex::encode(e.0)).collect::<Vec<_>>(),"total_usage":resources.terms(),"optional_usage":optional_usage.terms()})
            );
        }
        let indices = selected.iter().map(|entry| entry.2).collect::<Vec<_>>();
        // Copy only the selected response bytes; trust remains inside the batch.
        let selected = selected
            .into_iter()
            .map(|(_, entry, _)| entry.to_vec().into())
            .collect::<Vec<_>>();
        // Retain final preflight, ordered state fold and checkpoint materialization.
        let prepared = require(checked.prepare_selected(&indices));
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
        if snapshot.descriptor().dpos_reward_only() && !request.txs.is_empty() {
            return ResponseProcessProposal {
                status: response_process_proposal::ProposalStatus::Reject as i32,
            };
        }
        let valid = match u64::try_from(request.height) {
            Ok(height) => {
                let Ok(engine_hash) = Id::try_from(request.hash.as_ref()) else {
                    return ResponseProcessProposal {
                        status: response_process_proposal::ProposalStatus::Reject as i32,
                    };
                };
                let Ok(context) =
                    block_context(&snapshot, height, request.time.as_ref(), Some(engine_hash))
                else {
                    return ResponseProcessProposal {
                        status: response_process_proposal::ProposalStatus::Reject as i32,
                    };
                };
                let cached = snapshot.staking().is_none()
                    && require(
                        self.candidates
                            .lock()
                            .map_err(|_| "candidate cache lock poisoned"),
                    )
                    .contains_with_context(&snapshot, context, &request.txs);
                crate::callback_metrics::candidate(cached);
                if cached {
                    true
                } else {
                    let entries = request
                        .txs
                        .iter()
                        .map(|entry| entry.to_vec())
                        .collect::<Vec<_>>();
                    match snapshot.prepare_with_context(&self.crypto, context, &entries) {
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
                            reject_or_stop(&error);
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
        let snapshot = self.snapshot();
        if snapshot.descriptor().dpos_reward_only() && !request.txs.is_empty() {
            require::<()>(Err("DPOS_P3_CLIENT_ADMISSION_CLOSED"));
        }
        let block_hash: Id = require(
            request
                .hash
                .as_ref()
                .try_into()
                .map_err(|_| "invalid native block hash"),
        );
        let context = require(block_context(
            &snapshot,
            height,
            request.time.as_ref(),
            Some(block_hash),
        ));
        // Durable replay/conflict semantics precede any in-memory reuse. The
        // parent may already have advanced after an exact repeated FinalizeBlock.
        let existing = require(self.writer.checkpoint_record(height));
        let record = if let Some(staking) = snapshot.staking() {
            let source = require(
                self.native_source
                    .as_ref()
                    .ok_or("DPOS_NATIVE_EVIDENCE_SOURCE_MISSING"),
            );
            let entries = request.txs.iter().map(|tx| tx.to_vec()).collect::<Vec<_>>();
            let native = require(crate::observer::inspect_finalized_native(
                &self.genesis,
                &source.helper,
                &source.engine_genesis,
                &source.rpc,
                context,
                existing
                    .as_ref()
                    .map_or(snapshot.state_hash(), |record| record.previous_hash),
                &entries,
                staking,
            ));
            require(
                self.writer
                    .prepare_checkpoint_with_native_context(context, &entries, block_hash, &native),
            )
        } else if existing.is_some() {
            let entries = request
                .txs
                .iter()
                .map(|entry| entry.to_vec())
                .collect::<Vec<_>>();
            require(
                self.writer
                    .prepare_checkpoint_with_context(context, &entries, block_hash),
            )
        } else {
            let prepared = require(
                self.candidates
                    .lock()
                    .map_err(|_| "candidate cache lock poisoned"),
            )
            .get_with_context(&snapshot, context, &request.txs);
            crate::callback_metrics::candidate(prepared.is_some());
            if let Some(prepared) = prepared {
                require(self.writer.stage_checkpoint(prepared, block_hash))
            } else {
                let entries = request
                    .txs
                    .iter()
                    .map(|entry| entry.to_vec())
                    .collect::<Vec<_>>();
                require(
                    self.writer
                        .prepare_checkpoint_with_context(context, &entries, block_hash),
                )
            }
        };
        *require(
            self.selected_commit
                .lock()
                .map_err(|_| "ABCI lifecycle lock poisoned"),
        ) = Some((
            record.height,
            record.input_hash,
            snapshot.descriptor().nam_s10_local()
                && request.txs.iter().any(|tx| {
                    let mut r = match cec_core::wire::Reader::new(tx, tx.len()) {
                        Ok(r) => r,
                        Err(_) => return false,
                    };
                    let body = match r.bytes(tx.len()) {
                        Ok(b) => b,
                        Err(_) => return false,
                    };
                    cec_core::conditional::FeeGroup::decode(body).is_ok_and(|g| g.publish.is_none())
                }),
        ));
        let validator_updates = record
            .validator_update
            .clone()
            .into_iter()
            .flatten()
            .map(|update| ValidatorUpdate {
                pub_key: Some(tendermint_proto::v0_38::crypto::PublicKey {
                    sum: Some(tendermint_proto::v0_38::crypto::public_key::Sum::Ed25519(
                        update.consensus.to_vec(),
                    )),
                }),
                power: require(i64::try_from(update.power)),
            })
            .collect();
        ResponseFinalizeBlock {
            validator_updates,
            tx_results: request
                .txs
                .iter()
                .map(|_| ExecTxResult::default())
                .collect(),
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
        let (height, input_hash, optional) =
            require(selected.ok_or("Commit without selected FinalizeBlock"));
        require(self.writer.commit_checkpoint(height, input_hash));
        if optional {
            require(self.writer.close_nam_s10_fee_window(height));
        }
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
            "issued_atomic":snapshot.issued().to_string(),"collected_fees_atomic":snapshot.collected_fees().to_string(),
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
#[path = "application/fee_proposal_tests.rs"]
mod fee_proposal_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn efficiency_02_fatal_validation_errors_stop() {
        if let Ok(case) = std::env::var("CEC_EFFICIENCY_02_FATAL_CASE") {
            let error = match case.as_str() {
                "resource" => LedgerError::ResourceLimit,
                "profile" => cec_crypto::CryptoError::ProfileMismatch.into(),
                "missing" => cec_crypto::CryptoError::MissingProfile.into(),
                "busy" => cec_crypto::CryptoError::VerificationBusy.into(),
                "execution" => cec_crypto::CryptoError::VerificationExecution.into(),
                _ => panic!("unknown child case"),
            };
            reject_or_stop(&error);
            panic!("fatal validation error was downgraded");
        }
        for case in ["resource", "profile", "missing", "busy", "execution"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "application::tests::efficiency_02_fatal_validation_errors_stop",
                    "--exact",
                ])
                .env("CEC_EFFICIENCY_02_FATAL_CASE", case)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(78), "{case}");
        }
        // Ordinary invalid offers still return to filtering.
        reject_or_stop(&LedgerError::Order);
        reject_or_stop(&cec_crypto::CryptoError::InvalidProof.into());
    }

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

#[cfg(test)]
mod consensus_time_tests {
    use super::*;
    use tendermint_proto::google::protobuf::Timestamp;
    #[test]
    fn consensus_time_proposal_prioritizes_only_framed_completion_hints() {
        use cec_core::swap::Control;
        let claim = Control::Claim {
            lock_id: [1; 32],
            secret: [2; 32],
        };
        let refund = Control::Refund { lock_id: [1; 32] };
        let seal = Control::Seal { lock: vec![3; 10] };
        for terminal in [&claim, &refund] {
            let bytes = terminal.encode_entry().unwrap();
            assert!(terminal_hint(&bytes));
            assert_eq!(terminal_priority(Some(terminal)), 0);
            assert!(!terminal_hint(&bytes[..bytes.len() - 1]));
            let mut trailing = bytes;
            trailing.push(0);
            assert!(!terminal_hint(&trailing));
        }
        assert!(!terminal_hint(&seal.encode_entry().unwrap()));
        assert_eq!(terminal_priority(Some(&seal)), 1);
        assert_eq!(terminal_priority(None), 1);
    }
    #[test]
    fn consensus_time_proposal_deferred_fund_reserves_exact_scope_and_leaves() {
        use cec_core::{
            recovery_v2::{Disposition, Resolve},
            swap::Control,
        };
        let mut resolution = Resolve {
            context: cec_core::wire::Context {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
            },
            seal_id: [4; 32],
            reports: vec![],
            candidates: vec![],
            selected: vec![],
            disposition: Disposition::RecoverySelected,
        };
        let scope = [[5; 32], [6; 32]];
        assert_eq!(
            swap_selection_effects(
                Some(&Control::Fund {
                    resolution: resolution.clone()
                }),
                Some(scope)
            ),
            (Some(scope), 1)
        );
        // Missing authenticated storage retains a nonzero lock count so the
        // caller rejects it rather than silently omitting its effects.
        assert_eq!(
            swap_selection_effects(
                Some(&Control::Fund {
                    resolution: resolution.clone()
                }),
                None
            ),
            (None, 1)
        );
        for disposition in [
            Disposition::OrdinarySelected,
            Disposition::AlreadyConsumed,
            Disposition::Superseded,
        ] {
            resolution.disposition = disposition;
            assert_eq!(
                swap_selection_effects(
                    Some(&Control::Fund {
                        resolution: resolution.clone()
                    }),
                    Some(scope)
                ),
                (None, 0)
            );
        }
        assert_eq!(
            swap_selection_effects(Some(&Control::Refund { lock_id: [4; 32] }), Some(scope)),
            (None, 0)
        );
    }
    #[test]
    fn consensus_time_requires_exact_valid_seconds_and_nanos() {
        assert_eq!(consensus_time(None), Err("CONSENSUS_TIME_MISSING"));
        for (seconds, nanos) in [
            (-1, 0),
            (253_402_300_800, 0),
            (100, -1),
            (100, 1_000_000_000),
        ] {
            assert_eq!(
                consensus_time(Some(&Timestamp { seconds, nanos })),
                Err("CONSENSUS_TIME_INVALID")
            );
        }
        assert_eq!(
            consensus_time(Some(&Timestamp {
                seconds: 100,
                nanos: 999_999_999
            })),
            Ok(ConsensusTime {
                seconds: 100,
                nanos: 999_999_999
            })
        );
        assert_eq!(
            consensus_time(Some(&Timestamp {
                seconds: 101,
                nanos: 0
            })),
            Ok(ConsensusTime {
                seconds: 101,
                nanos: 0
            })
        );
    }
}

#[cfg(test)]
mod swap_proposal_tests;

#[cfg(test)]
mod efficiency_02_reference;
#[cfg(test)]
mod efficiency_02_tests;

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod efficiency_03_tests;

#[cfg(test)]
mod efficiency_phase1_tests;

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod efficiency_phase3_tests;
