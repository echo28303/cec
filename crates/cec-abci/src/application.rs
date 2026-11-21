//! Genuine CEC ABCI methods over one durable writer and committed snapshots.
use crate::genesis::ApplicationGenesis;
use cec_core::{
    Id,
    block_context::{BlockContext, ConsensusTime},
};
use cec_ledger::{Ledger, LedgerError, NativeBlockInput};
use cec_store::{DurableWriter, StoreError};
use sha2::{Digest, Sha256};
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

#[path = "application_operational_entry.rs"]
mod operational_entry;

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
    operational_projection: Option<Arc<operational_entry::ProjectionFile>>,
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
    fn select_retained_segment(&self) -> Result<(), StoreError> {
        self.durable().select_retained_segment()
    }
    fn native_authority_projection(
        &self,
    ) -> Result<cec_store::NativeAuthorityProjection, cec_store::StoreError> {
        self.durable().native_authority_projection()
    }
    fn native_authority_control_suffix(
        &self,
        projection: &cec_store::NativeAuthorityProjection,
        after: Option<(u64, u32)>,
    ) -> Result<
        impl Iterator<Item = Result<cec_ledger::staking::ControlReceipt, cec_store::StoreError>> + use<>,
        cec_store::StoreError,
    > {
        self.durable()
            .native_authority_control_suffix(projection, after)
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
            | LedgerError::Nam(cec_nam::Reject::Artifact)
            | LedgerError::Crypto(
                cec_crypto::CryptoError::Nam(cec_nam::Reject::Artifact)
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
    if ledger.staking().is_none() {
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

/// A7 selects the next public interval in the last block before its
/// previously selected end. The following committed block anchors the
/// private provision in the same writer's existing custody.
fn a7_requires_segment(ledger: &Ledger, height: u64) -> bool {
    ledger.descriptor().dpos_b10_retained_live_local()
        && ledger.height().checked_add(1) == Some(height)
        && ledger
            .staking()
            .is_some_and(|staking| height.checked_add(1) == staking.retained_selected_end())
}

fn a7_empty_native_evidence_hash() -> Id {
    // Comet v0.38 hashes an empty evidence list as SHA256(empty). The pinned
    // observer exports SHA256 of that exact header evidence root.
    Sha256::digest(Sha256::digest([])).into()
}

fn a7_proposed_segment(ledger: &Ledger, height: u64) -> Result<Vec<u8>, StoreError> {
    let staking = ledger.staking().ok_or(StoreError::Integrity)?;
    let native = NativeBlockInput {
        current: crate::observer::staking_native_powers(staking, height)
            .map_err(|_| StoreError::Integrity)?,
        next: crate::observer::staking_native_powers(
            staking,
            height.checked_add(1).ok_or(StoreError::Limit)?,
        )
        .map_err(|_| StoreError::Integrity)?,
        evidence_hash: a7_empty_native_evidence_hash(),
        evidence: Vec::new(),
    };
    Ok(cec_ledger::retained_lifetime::Transition::prepare(ledger, &native)?.encode()?)
}

fn a7_exact_segment(entries: &[impl AsRef<[u8]>], expected: &[u8]) -> bool {
    matches!(entries, [entry] if entry.as_ref() == expected)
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

/// ABCI validator updates are a change set. The scheduler stores only its
/// positive economic projection; newly removed native keys need an explicit
/// zero in the response, without changing that authenticated stored record.
fn validator_update_delta(
    previous: &[cec_ledger::staking::Power],
    projected: &[cec_ledger::staking::Power],
) -> Result<Vec<ValidatorUpdate>, &'static str> {
    let mut before = BTreeSet::new();
    let mut after = BTreeSet::new();
    if previous.is_empty()
        || projected.is_empty()
        || previous
            .iter()
            .any(|p| p.power == 0 || !before.insert(p.consensus))
        || projected
            .iter()
            .any(|p| p.power == 0 || !after.insert(p.consensus))
    {
        return Err("INVALID_VALIDATOR_UPDATE_SET");
    }
    let encode = |key: Id, power: u64| -> Result<ValidatorUpdate, &'static str> {
        Ok(ValidatorUpdate {
            pub_key: Some(tendermint_proto::v0_38::crypto::PublicKey {
                sum: Some(tendermint_proto::v0_38::crypto::public_key::Sum::Ed25519(
                    key.to_vec(),
                )),
            }),
            power: i64::try_from(power).map_err(|_| "INVALID_VALIDATOR_POWER")?,
        })
    };
    let mut updates = projected
        .iter()
        .map(|p| encode(p.consensus, p.power))
        .collect::<Result<Vec<_>, _>>()?;
    for key in before.difference(&after) {
        updates.push(encode(*key, 0)?);
    }
    Ok(updates)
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
    pub fn new_nam_fee_local(
        writer: Arc<DurableWriter>,
        genesis: Arc<ApplicationGenesis>,
        engine_genesis: &Path,
        engine_rpc: &str,
    ) -> Result<Self, cec_store::StoreError> {
        if !genesis.ledger().descriptor().nam_fee_local() {
            return Err(cec_store::StoreError::Configuration);
        }
        if genesis.ledger().descriptor().dpos_s02_candidate() {
            return Self::new_dpos_native(writer, genesis, engine_genesis, engine_rpc);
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
    /// Only the exact closed native-entry genesis and pinned local evidence
    /// source may construct this application.
    pub fn new_dpos_operational_entry(
        writer: Arc<DurableWriter>,
        genesis: Arc<ApplicationGenesis>,
        engine_genesis: &Path,
        engine_rpc: &str,
    ) -> Result<Self, cec_store::StoreError> {
        if !genesis.ledger().descriptor().dpos_operational_entry() {
            return Err(cec_store::StoreError::Configuration);
        }
        Self::new_dpos_native(writer, genesis, engine_genesis, engine_rpc)
    }
    /// B01 is a separate closed capability; old operational-entry profiles
    /// keep their single rotation meaning.
    pub fn new_dpos_native_lifecycle(
        writer: Arc<DurableWriter>,
        genesis: Arc<ApplicationGenesis>,
        engine_genesis: &Path,
        engine_rpc: &str,
    ) -> Result<Self, cec_store::StoreError> {
        if !genesis.ledger().descriptor().dpos_native_lifecycle() {
            return Err(cec_store::StoreError::Configuration);
        }
        Self::new_dpos_native(writer, genesis, engine_genesis, engine_rpc)
    }
    pub fn new_dpos_authority_continuity(
        writer: Arc<DurableWriter>,
        genesis: Arc<ApplicationGenesis>,
        engine_genesis: &Path,
        engine_rpc: &str,
    ) -> Result<Self, cec_store::StoreError> {
        if !genesis.ledger().descriptor().dpos_authority_continuity()
            || genesis.ledger().descriptor().dpos_b06_local()
            || genesis.ledger().descriptor().dpos_b04_local()
            || ((genesis.ledger().descriptor().dpos_b08_local()
                || genesis.ledger().descriptor().dpos_b07_local())
                && !genesis.ledger().descriptor().network_admission_allowed())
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
        Self::configured_inner(writer, genesis, native_source, false)
    }
    /// Isolated native evidence integration only. Production callers cannot
    /// construct this authority, and every financial callback remains closed.
    #[cfg(test)]
    pub(crate) fn s07_evidence_only_for_test(
        writer: Arc<DurableWriter>,
        genesis: Arc<ApplicationGenesis>,
        engine_genesis: &Path,
        engine_rpc: &str,
    ) -> Result<Self, cec_store::StoreError> {
        let endpoint: std::net::SocketAddr = engine_rpc
            .strip_prefix("http://")
            .ok_or(cec_store::StoreError::Configuration)?
            .parse()
            .map_err(|_| cec_store::StoreError::Configuration)?;
        if !endpoint.ip().is_loopback()
            || endpoint.port() == 0
            || !genesis.ledger().descriptor().dpos_s07_core()
            || genesis.ledger().descriptor().network_admission_allowed()
        {
            return Err(cec_store::StoreError::Configuration);
        }
        let helper = genesis
            .native_executable()
            .ok_or(cec_store::StoreError::Configuration)?;
        Self::configured_inner(
            writer,
            genesis,
            Some(Arc::new(FinalizedNativeSource {
                helper,
                engine_genesis: engine_genesis.to_path_buf(),
                rpc: engine_rpc.to_owned(),
            })),
            true,
        )
    }
    fn configured_inner(
        writer: Arc<DurableWriter>,
        genesis: Arc<ApplicationGenesis>,
        native_source: Option<Arc<FinalizedNativeSource>>,
        s07_evidence_only: bool,
    ) -> Result<Self, cec_store::StoreError> {
        let s07_evidence_only =
            cfg!(test) && s07_evidence_only && genesis.ledger().descriptor().dpos_s07_core();
        if ((genesis.ledger().descriptor().dpos_b08_local()
            || genesis.ledger().descriptor().dpos_b07_local())
            || genesis.ledger().descriptor().dpos_b06_local()
            || genesis.ledger().descriptor().dpos_b04_local())
            && !genesis.ledger().descriptor().network_admission_allowed()
        {
            return Err(cec_store::StoreError::Configuration);
        }
        let descriptor = genesis.ledger().descriptor();
        let operational_projection = if descriptor.dpos_b10_retained_live_local() {
            let source = native_source
                .as_ref()
                .filter(|source| {
                    source.helper.authority_continuity()
                        && descriptor.network_admission_allowed()
                        && genesis.ledger().evidence_rpc_matches(&source.rpc)
                })
                .ok_or(cec_store::StoreError::Configuration)?;
            Some(Arc::new(operational_entry::ProjectionFile::open_a7(
                &source.engine_genesis,
            )?))
        } else if descriptor.dpos_operational_native() && !descriptor.admission_deadlines_enabled()
        {
            let source = native_source
                .as_ref()
                .filter(|source| {
                    ((source.helper.operational_entry()
                        && genesis.ledger().descriptor().dpos_operational_entry())
                        || (source.helper.native_lifecycle()
                            && genesis.ledger().descriptor().dpos_native_lifecycle())
                        || (source.helper.authority_continuity()
                            && genesis.ledger().descriptor().dpos_authority_continuity()))
                        && genesis.ledger().evidence_rpc_matches(&source.rpc)
                        && (!genesis.ledger().descriptor().network_admission_allowed()
                            || (genesis.ledger().descriptor().dpos_b08_local()
                                || genesis.ledger().descriptor().dpos_b07_local()))
                })
                .ok_or(cec_store::StoreError::Configuration)?;
            Some(Arc::new(operational_entry::ProjectionFile::open(
                &source.engine_genesis,
            )?))
        } else {
            None
        };
        if let Some(staking) = genesis.ledger().staking() {
            // Each supported local profile retains its own authorization.
            let profile = staking.config().local_profile;
            if (profile != cec_core::pndr_s28_capacity::SwapsS18Local::identity()
                && profile != cec_core::pndr_s28_capacity::SwapsS09Local::identity()
                && profile != cec_core::pndr_s28_capacity::SwapsS08Local::identity()
                && profile != cec_core::pndr_s28_capacity::SwapsS07Local::identity()
                && profile != cec_core::pndr_s28_capacity::SwapsS06Local::identity()
                && profile != cec_core::pndr_s28_capacity::SwapsS05Local::identity()
                && profile != cec_core::pndr_s28_capacity::SwapsS04Local::identity()
                && profile != cec_core::pndr_s28_capacity::DposS06Local::identity()
                && profile != cec_core::pndr_s28_capacity::NamS12Local::identity()
                && profile != cec_core::pndr_s28_capacity::NamS10Local::identity()
                && profile != cec_core::pndr_s28_capacity::DposI5Local::identity()
                && profile != cec_core::pndr_s28_capacity::DposP3Local::identity()
                && profile != cec_core::pndr_s28_capacity::DposP5Local::identity()
                && profile != cec_core::pndr_s28_capacity::DposP6Local::identity()
                && profile != cec_core::pndr_s28_capacity::DposP7Local::identity()
                && profile != cec_core::pndr_s28_capacity::DposP9Local::identity()
                && profile != cec_core::pndr_s28_capacity::DposP10Local::identity()
                && profile != cec_core::pndr_s28_capacity::DposP11Local::identity()
                && !staking.config().admission_deadlines())
                && !s07_evidence_only
                && operational_projection.is_none()
                || native_source.is_none()
            {
                return Err(cec_store::StoreError::Configuration);
            }
        }
        // An offline genesis cannot select a live application. Operational
        // entry requires its separate exact loader and bound local RPC.
        if !genesis.ledger().descriptor().network_admission_allowed()
            && !s07_evidence_only
            && operational_projection.is_none()
        {
            return Err(cec_store::StoreError::Configuration);
        }
        let snapshot = writer.snapshot()?;
        if snapshot.context() != genesis.ledger().context()
            || snapshot.genesis_hash() != genesis.ledger().genesis_hash()
            || snapshot
                .operational_extension()
                .map(|extension| extension.identity())
                != genesis
                    .operational_extension()
                    .map(|extension| extension.identity())
        {
            return Err(cec_store::StoreError::Configuration);
        }
        let crypto = writer.crypto();
        let optional_selection = descriptor.dpos_s02_candidate().then(|| {
            let policy = descriptor.resource_policy();
            (policy.max_public_bytes, policy.max_work)
        });
        let application = Self {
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
            operational_projection,
            optional_selection,
        };
        application.complete_a7_retained_interval(&snapshot)?;
        application.publish_operational_projection()?;
        Ok(application)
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
            operational_projection: None,
            optional_selection: None,
        })
    }

    /// A successful native startup callback has reached this exact application
    /// instance. This is only one readiness input: callers must also verify the
    /// owned engine identity, chain, committed height and application hash.
    pub fn handshake_observed(&self) -> bool {
        self.handshake_observed.load(Ordering::Acquire)
    }

    fn complete_a7_retained_interval(&self, ledger: &Ledger) -> Result<(), StoreError> {
        let height = ledger.height();
        if !ledger.descriptor().dpos_b10_retained_live_local()
            || height == 0
            || height % cec_core::pndr_dpos_b10_a1_binding::SEGMENT_BLOCKS != 0
        {
            return Ok(());
        }
        // If Commit activated this exact cut before interruption, the
        // ordinary writer reconciles the original private journal/DB event
        // or completes the one still-missing selection at the same height.
        self.writer.select_retained_segment()
    }

    fn publish_operational_projection(&self) -> Result<(), cec_store::StoreError> {
        if let Some(file) = &self.operational_projection {
            let projection = self.writer.native_authority_projection()?;
            if self
                .genesis
                .ledger()
                .descriptor()
                .dpos_b10_retained_live_local()
            {
                file.publish_a7(&self.genesis, &projection, |after| {
                    self.writer
                        .native_authority_control_suffix(&projection, after)
                })?;
            } else {
                file.publish(&self.genesis, &projection)?;
            }
        }
        Ok(())
    }

    fn uses_legacy_operational_projection(&self) -> bool {
        self.operational_projection.is_some()
            && !self
                .genesis
                .ledger()
                .descriptor()
                .dpos_b10_retained_live_local()
    }

    /// Keep the historical component profiles closed and admit only the
    /// canonical controls of the independently selected closed capability.
    fn allows_native_entries(&self, ledger: &Ledger, txs: &[prost::bytes::Bytes]) -> bool {
        if self.uses_legacy_operational_projection() {
            if ledger.descriptor().dpos_authority_continuity() {
                return txs.len() <= ledger.descriptor().limits().max_checkpoint_transactions
                    && txs
                        .iter()
                        .all(|tx| operational_entry::framed_continuity(tx));
            }
            let lifecycle = ledger.descriptor().dpos_native_lifecycle();
            return txs.len() <= if lifecycle { 2 } else { 1 }
                && txs
                    .iter()
                    .all(|tx| operational_entry::framed_control(tx, lifecycle));
        }
        txs.is_empty()
            || (!ledger.descriptor().dpos_reward_only()
                && (!ledger.descriptor().dpos_s07_core()
                    || ledger.descriptor().admission_deadlines_enabled()))
    }

    fn rotation_conflicts_with_proposed_evidence(
        &self,
        ledger: &Ledger,
        misbehavior: &[Misbehavior],
    ) -> bool {
        self.uses_legacy_operational_projection()
            && !misbehavior.is_empty()
            && (ledger.descriptor().dpos_native_lifecycle()
                || ledger
                    .staking()
                    .is_none_or(|state| state.rotation_receipt().is_none()))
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
        if !self.allows_native_entries(&snapshot, std::slice::from_ref(&request.tx))
            || (self.uses_legacy_operational_projection()
                && snapshot
                    .staking()
                    .is_some_and(|state| state.terminal_halt().is_some()))
        {
            return ResponseCheckTx {
                code: 1,
                ..Default::default()
            };
        }
        crate::callback_metrics::state_recheck();
        if self.uses_legacy_operational_projection()
            && (snapshot.descriptor().dpos_native_lifecycle()
                || snapshot.descriptor().dpos_authority_continuity())
        {
            let Some(height) = snapshot.height().checked_add(1) else {
                return ResponseCheckTx {
                    code: 1,
                    ..Default::default()
                };
            };
            let context = BlockContext {
                height,
                engine_hash: None,
                time: snapshot
                    .block_context()
                    .time
                    .or_else(|| self.genesis.initial_time()),
            };
            let result = snapshot.validate_operational_native_controls(
                &self.crypto,
                context,
                &[request.tx.to_vec()],
            );
            if let Err(error) = &result {
                reject_or_stop(error);
            }
            return ResponseCheckTx {
                code: u32::from(result.is_err()),
                ..Default::default()
            };
        }
        // Mempool admission uses the last authenticated committed timestamp.
        // Proposal/finalize independently re-evaluate at their own exact time.
        let result = snapshot.validate_checkpoint_entry_with_context(
            &self.crypto,
            snapshot.block_context(),
            &request.tx,
        );
        let code = match result {
            Ok(entry)
                if self.uses_legacy_operational_projection()
                    && snapshot
                        .staking()
                        .and_then(|state| state.rotation_receipt())
                        .is_some_and(|receipt| {
                            receipt.request.identity().ok() != Some(entry.entry_id())
                        }) =>
            {
                1
            }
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
        if snapshot
            .staking()
            .is_some_and(|s| s.terminal_halt().is_some())
        {
            require::<()>(Err("HALTED_NO_ELIGIBLE_VALIDATORS"));
        }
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
        if a7_requires_segment(&snapshot, context.height) {
            // S01's interval entry binds the prestate and selected authority.
            // The owning Finalize path authenticates the block's actual evidence.
            if !snapshot.descriptor().dpos_synthetic_candidate() && !request.misbehavior.is_empty() {
                return ResponsePrepareProposal::default();
            }
            let entry = require(a7_proposed_segment(&snapshot, context.height));
            if entry.len() > limits.max_checkpoint_bytes
                || native_transaction_size(entry.len())
                    .is_none_or(|size| size as u128 > request.max_tx_bytes as u128)
            {
                return ResponsePrepareProposal::default();
            }
            return ResponsePrepareProposal {
                txs: vec![entry.into()],
            };
        }
        if self.uses_legacy_operational_projection() {
            // A fresh request can wait for the actual evidence to be finalized
            // and reflected in committed eligibility. Do not predict verdicts
            // from provisional native misbehavior metadata.
            if self.rotation_conflicts_with_proposed_evidence(&snapshot, &request.misbehavior) {
                return ResponsePrepareProposal::default();
            }
            // Fold the bounded prefix in canonical order. Invalid candidates
            // remain advisory refusals; finalization independently checks it.
            let lifecycle = snapshot.descriptor().dpos_native_lifecycle();
            let continuity = snapshot.descriptor().dpos_authority_continuity();
            let mut selected: Vec<prost::bytes::Bytes> = Vec::new();
            let mut bytes = 0u128;
            for tx in request
                .txs
                .into_iter()
                .take(limits.max_checkpoint_transactions.saturating_mul(4))
            {
                if selected.len()
                    >= if continuity {
                        limits.max_checkpoint_transactions
                    } else if lifecycle {
                        2
                    } else {
                        1
                    }
                {
                    break;
                }
                let Some(size) = native_transaction_size(tx.len()) else {
                    continue;
                };
                if selected.len() >= limits.max_checkpoint_transactions
                    || tx.len() > limits.max_checkpoint_bytes
                    || !(if continuity {
                        operational_entry::framed_continuity(&tx)
                    } else {
                        operational_entry::framed_control(&tx, lifecycle)
                    })
                    || bytes + size as u128 > request.max_tx_bytes as u128
                {
                    continue;
                }
                let mut entries = selected
                    .iter()
                    .map(|entry| entry.to_vec())
                    .collect::<Vec<_>>();
                entries.push(tx.to_vec());
                match snapshot.validate_operational_native_controls(&self.crypto, context, &entries)
                {
                    Ok(()) => {
                        selected.push(tx);
                        bytes += size as u128;
                    }
                    Err(error) => reject_or_stop(&error),
                }
            }
            return ResponsePrepareProposal { txs: selected };
        }
        let crypto = self.crypto.clone();
        let mut offered = if snapshot.descriptor().dpos_reward_only()
            || (snapshot.descriptor().dpos_s07_core()
                && !snapshot.descriptor().admission_deadlines_enabled())
        {
            Vec::new()
        } else {
            request.txs
        };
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
        let selection_observed = if snapshot.descriptor().nam_fee_local() {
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
        let mut monetary_count = 0usize;
        let mut output_count = 0usize;
        let mut bytes = 0_usize;
        let mut native_bytes = 0_usize;
        let mut selected = Vec::new();
        // Shared checkpoint work is reserved once, before optional groups.
        let mut resources = require(cec_ledger::fee_market::checkpoint_resources(
            snapshot.staking(),
        ));
        let mut total_fee = 0u128;
        let mut optional_usage = cec_nam::fees::ResourceUsage::default();
        // The S02 permit and descriptor bound the selection. Its wallet approval
        // opens one contribution through the ordinary proposal path.
        let optional_open = snapshot.descriptor().dpos_s02_candidate()
            || !snapshot.descriptor().nam_fee_local()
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
            if snapshot.checkpoint_capacity(next_output_count).is_err() {
                continue;
            }
            for p in checked.payments() {
                nullifiers.extend(p.nullifiers().iter().copied());
                monetary_ids.insert(*p.tx_id());
            }
            monetary_count = next_monetary_count;
            output_count = next_output_count;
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
        if snapshot.descriptor().admission_deadlines_enabled() {
            return ResponsePrepareProposal {
                txs: require(checked.validate_continuity_selected(&indices))
                    .into_iter()
                    .map(Into::into)
                    .collect(),
            };
        }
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
        if snapshot
            .staking()
            .is_some_and(|s| s.terminal_halt().is_some())
        {
            return ResponseProcessProposal {
                status: response_process_proposal::ProposalStatus::Reject as i32,
            };
        }
        if !self.allows_native_entries(&snapshot, &request.txs)
            || (!request.txs.is_empty()
                && self.rotation_conflicts_with_proposed_evidence(&snapshot, &request.misbehavior))
        {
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
                if a7_requires_segment(&snapshot, height)
                    && ((!snapshot.descriptor().dpos_synthetic_candidate()
                        && !request.misbehavior.is_empty())
                        || !a7_proposed_segment(&snapshot, height)
                            .is_ok_and(|expected| a7_exact_segment(&request.txs, &expected)))
                {
                    return ResponseProcessProposal {
                        status: response_process_proposal::ProposalStatus::Reject as i32,
                    };
                }
                if (self.uses_legacy_operational_projection()
                    || snapshot.descriptor().admission_deadlines_enabled())
                    && !request.txs.is_empty()
                {
                    let entries = request.txs.iter().map(|tx| tx.to_vec()).collect::<Vec<_>>();
                    let result = snapshot.validate_operational_native_controls(
                        &self.crypto,
                        context,
                        &entries,
                    );
                    if let Err(error) = &result {
                        reject_or_stop(error);
                    }
                    return ResponseProcessProposal {
                        status: if result.is_ok() {
                            response_process_proposal::ProposalStatus::Accept
                        } else {
                            response_process_proposal::ProposalStatus::Reject
                        } as i32,
                    };
                }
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
        if snapshot
            .staking()
            .and_then(|s| s.terminal_halt())
            .is_some_and(|halt| height > halt.height)
        {
            require::<()>(Err("HALTED_NO_ELIGIBLE_VALIDATORS"));
        }
        if !self.allows_native_entries(&snapshot, &request.txs) {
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
            if existing.is_none() && a7_requires_segment(&snapshot, height) {
                let expected = require(
                    cec_ledger::retained_lifetime::Transition::prepare(&snapshot, &native)
                        .and_then(|transition| transition.encode()),
                );
                if (!snapshot.descriptor().dpos_synthetic_candidate()
                    && (!native.evidence.is_empty()
                        || native.evidence_hash != a7_empty_native_evidence_hash()))
                    || !a7_exact_segment(&entries, &expected)
                {
                    require::<()>(Err("A7_RETAINED_INTERVAL_SELECTION_REFUSED"));
                }
            }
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
            snapshot.descriptor().nam_fee_local()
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
        let events = if let Some(halt) = record.terminal_halt {
            if halt.height != height
                || halt.block != block_hash
                || record.validator_update.is_some()
            {
                require::<()>(Err("INVALID_TERMINAL_TRANSITION"));
            }
            // The guarded engine durably fences its existing private signing
            // journal before returning this FinalizeBlock response to Comet.
            // This is completion fencing; authenticated application authority
            // remains the exact Stage result, activated by Commit below.
            vec![Event {
                r#type: "cec.terminal".to_owned(),
                attributes: [
                    ("reason", "HALTED_NO_ELIGIBLE_VALIDATORS".to_owned()),
                    ("height", height.to_string()),
                    ("block_hash", hex::encode(block_hash)),
                    ("app_hash", hex::encode(record.state_hash)),
                    ("context", hex::encode(snapshot.context().config)),
                ]
                .into_iter()
                .map(|(key, value)| EventAttribute {
                    key: key.to_owned(),
                    value,
                    index: false,
                })
                .collect(),
            }]
        } else {
            Vec::new()
        };
        let validator_updates = if let Some(projected) = &record.validator_update {
            // H's response takes effect at H+2. H+1 is the previous native
            // authority even on a repeated FinalizeBlock after later commits.
            let staking = require(snapshot.staking().ok_or("MISSING_VALIDATOR_STATE"));
            let previous_height = require(
                record
                    .height
                    .checked_add(1)
                    .ok_or("INVALID_VALIDATOR_HEIGHT"),
            );
            let previous = require(staking.authority_at(previous_height));
            require(validator_update_delta(&previous, projected))
        } else {
            Vec::new()
        };
        ResponseFinalizeBlock {
            validator_updates,
            events,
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
        let selected = require(
            self.selected_commit
                .lock()
                .map_err(|_| "ABCI lifecycle lock poisoned"),
        );
        let (height, input_hash, optional) =
            require((*selected).ok_or("Commit without selected FinalizeBlock"));
        require(self.writer.commit_checkpoint(height, input_hash));
        if self
            .genesis
            .ledger()
            .descriptor()
            .dpos_b10_retained_live_local()
            && height % cec_core::pndr_dpos_b10_a1_binding::SEGMENT_BLOCKS == 0
        {
            require(self.complete_a7_retained_interval(&self.snapshot()));
        }
        // Publish only after writer activation and any private interval cut. The lifecycle lock keeps two
        // Commit callbacks from writing projections in the reverse order.
        require(self.publish_operational_projection());
        drop(selected);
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
            "tree_size":snapshot.tree_size(),"spent_count":snapshot.spent_count(),
            "issued_atomic":snapshot.issued().to_string(),"collected_fees_atomic":snapshot.collected_fees().to_string(),
            "terminal":snapshot.staking().and_then(|s| s.terminal_halt()).map(|h| serde_json::json!({
                "reason":"HALTED_NO_ELIGIBLE_VALIDATORS", "height":h.height,"block_hash":hex::encode(h.block)
            })),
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
    fn a7_retained_boundary_requires_exact_singleton_and_empty_evidence_digest() {
        // This is the observer digest over the empty Comet Merkle evidence
        // commitment, independently calculated from its pinned wire formula.
        assert_eq!(
            hex::encode(a7_empty_native_evidence_hash()),
            "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456"
        );
        let selected = b"canonical-retained-selection".to_vec();
        assert!(a7_exact_segment(std::slice::from_ref(&selected), &selected));
        let empty: [Vec<u8>; 0] = [];
        assert!(!a7_exact_segment(&empty, &selected));
        assert!(!a7_exact_segment(&[selected.clone(), vec![]], &selected));
        assert!(!a7_exact_segment(&[vec![0]], &selected));
    }

    #[test]
    fn finalize_response_deletes_only_newly_removed_validator() {
        use cec_ledger::staking::Power;
        use prost::Message;
        let previous = (1..=4)
            .map(|n| Power {
                pool: [n; 32],
                consensus: [n; 32],
                power: u64::from(n) * 10,
            })
            .collect::<Vec<_>>();
        let projected = vec![previous[0], previous[2], previous[3]];
        let response = ResponseFinalizeBlock {
            validator_updates: validator_update_delta(&previous, &projected).unwrap(),
            ..Default::default()
        };
        let decoded = ResponseFinalizeBlock::decode(response.encode_to_vec().as_slice()).unwrap();
        assert_eq!(
            decoded
                .validator_updates
                .iter()
                .map(|v| v.power)
                .collect::<Vec<_>>(),
            vec![10, 30, 40, 0]
        );
        assert_eq!(
            decoded.validator_updates[3].pub_key.as_ref().unwrap().sum,
            Some(tendermint_proto::v0_38::crypto::public_key::Sum::Ed25519(
                vec![2; 32]
            ))
        );
        // The immutable H+1 predecessor produces the same response after the
        // caller's current ledger advances. Never derive deletion from latest.
        assert_eq!(
            validator_update_delta(&previous, &projected).unwrap(),
            response.validator_updates
        );
        let mut later = projected.clone();
        later[0].power += 1;
        let later_updates = validator_update_delta(&projected, &later).unwrap();
        assert_eq!(later_updates.len(), 3);
        assert!(later_updates.iter().all(|v| v.power > 0));
        assert_eq!(projected.len(), 3); // Stored economic projection is untouched.
        let mut invalid = projected.clone();
        invalid[0].power = 0;
        assert!(validator_update_delta(&previous, &invalid).is_err());
    }
    #[test]
    fn current_fatal_validation_errors_stop() {
        if let Ok(case) = std::env::var("CEC_FATAL_VALIDATION_CASE") {
            let error = match case.as_str() {
                "resource" => LedgerError::ResourceLimit,
                "artifact_crypto" => cec_crypto::CryptoError::Nam(cec_nam::Reject::Artifact).into(),
                "artifact_ledger" => LedgerError::Nam(cec_nam::Reject::Artifact),
                "busy" => cec_crypto::CryptoError::VerificationBusy.into(),
                "execution" => cec_crypto::CryptoError::VerificationExecution.into(),
                _ => panic!("unknown child case"),
            };
            reject_or_stop(&error);
            panic!("fatal validation error was downgraded");
        }
        for case in [
            "resource",
            "artifact_crypto",
            "artifact_ledger",
            "busy",
            "execution",
        ] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "application::tests::current_fatal_validation_errors_stop",
                    "--exact",
                ])
                .env("CEC_FATAL_VALIDATION_CASE", case)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(78), "{case}");
        }
        // Ordinary invalid offers still return to filtering.
        reject_or_stop(&LedgerError::Order);
        reject_or_stop(&cec_crypto::CryptoError::Nam(cec_nam::Reject::Proof).into());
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
mod consensus_time_tests {
    use super::*;
    use tendermint_proto::google::protobuf::Timestamp;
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
