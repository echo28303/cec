//! Explicit closed-profile client observations. Independent pins and a trustworthy
//! local clock are inputs; only native verification + CEC replay creates authority.
use crate::{
    genesis::ApplicationGenesis,
    observer::{BlockEvidence, ReplayError, VerifiedReplay},
    participation::{OperatorDutyCut, OperatorParticipation},
};
use cec_core::{Id, block_context::ConsensusTime};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Read,
    path::Path,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

pub const TRUST_SECONDS: i64 = 432_000;

/// Consumer dispatch is explicit. S07 and CurrentDpos keep their unadmitted
/// component bindings. B06Local additionally requires its exact fresh descriptor
/// and checked local runtime permit; freshness never creates that permit.
/// CurrentNamLocal retains the same independent-pin, replay, clock and guard
/// boundaries for the checked generic nonstaking NAM local authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientTrustProfile {
    S07,
    CurrentDpos,
    /// Fixed-validator NAM with its separately checked generic local permit.
    #[cfg(feature = "pndr-local-network-candidate")]
    CurrentNamLocal,
    /// Exact new local descriptor plus its independently checked runtime permit.
    B06Local,
    /// B04 owner/recovery/recipient descriptor and separately checked permit.
    B04Local,
    /// Exact fresh B08 descriptor and independently checked runtime permit.
    B08Local,
    /// Inactive integrated semantics plus its independently checked local permit.
    B10IntegratedLocal,
    /// Exact finite-lifetime semantics and its separately checked local permit.
    B10LifetimeLocal,
    B10RetainedLocal,
    B10A7LiveLocal,
    B10A8LiveLocal,
    DposS01Candidate,
    DposS02Candidate,
    /// Fee-enabled W16–W20 wallet selection on the authenticated DPoS S06 profile.
    WalletS06Local,
}
impl ClientTrustProfile {
    fn check(self, ledger: &cec_ledger::Ledger) -> Result<()> {
        #[cfg(feature = "pndr-local-network-candidate")]
        if self == Self::CurrentNamLocal {
            // A permit can only be installed by genesis-bound validation. Do
            // not promote specialized NAM/DPoS permits or bare descriptor DATA.
            return if ledger.staking().is_none()
                && !ledger.descriptor().nam_genesis().partition().is_dpos()
                && ledger.descriptor().network_admission_allowed()
                && ledger
                    .descriptor()
                    .local_pndr_authorization()
                    .is_some_and(|permit| {
                        permit.manifest()["schema_version"]
                            == "cec-nam-local-network-authorization-v1"
                    })
            {
                Ok(())
            } else {
                Err(ClientTrustError::Context)
            };
        }
        let staking = ledger.staking().ok_or(ClientTrustError::Context)?;
        let config = staking.config();
        let selected = match self {
            #[cfg(feature = "pndr-local-network-candidate")]
            Self::CurrentNamLocal => unreachable!("NAM checked before staking projection"),
            Self::S07 => {
                ledger.descriptor().dpos_s07_core()
                    && config.local_profile == cec_ledger::staking::s07_profile()
            }
            // The exact identity commits to 12000 ms and five-block epochs.
            // Genesis/native replay independently authenticate that identity
            // and cadence; this does not override their admission checks.
            Self::CurrentDpos => {
                !ledger.descriptor().dpos_b06_local()
                    && !ledger.descriptor().dpos_b04_local()
                    && ledger.descriptor().dpos_authority_continuity()
                    && config.local_profile == cec_ledger::staking::authority_continuity_profile()
                    && config.epoch_blocks() == 5
            }
            Self::B06Local => {
                ledger.descriptor().dpos_b06_local()
                    && ledger.descriptor().dpos_authority_continuity()
                    && config.local_profile == cec_ledger::staking::authority_continuity_profile()
                    && config.epoch_blocks() == 5
            }
            Self::B08Local => {
                ledger.descriptor().dpos_b08_local()
                    && ledger.descriptor().dpos_authority_continuity()
                    && config.local_profile == cec_core::pndr_dpos_b08_binding::profile()
                    && config.epoch_blocks() == 5
            }
            Self::B10IntegratedLocal => {
                ledger.descriptor().dpos_b10_integrated_local()
                    && ledger.descriptor().dpos_authority_continuity()
                    && config.local_profile == cec_core::pndr_dpos_b10_p6_binding::profile()
                    && config.epoch_blocks() == 5
            }
            Self::B10LifetimeLocal => {
                ledger.descriptor().dpos_b10_lifetime_local()
                    && ledger.descriptor().dpos_authority_continuity()
                    && config.local_profile == cec_core::pndr_dpos_b10_p7_binding::profile()
                    && config.epoch_blocks() == 5
            }
            Self::B10RetainedLocal => {
                ledger.descriptor().dpos_b10_retained_local()
                    && !ledger.descriptor().dpos_b10_retained_live_local()
                    && ledger.descriptor().dpos_authority_continuity()
                    && config.retained_history()
                    && config.epoch_blocks() == 5
            }
            Self::B10A7LiveLocal => {
                ledger.descriptor().dpos_b10_a7_live_local()
                    && config.local_profile == cec_core::pndr_dpos_b10_a7_binding::profile()
                    && config.retained_history()
                    && config.epoch_blocks() == 5
            }
            Self::B10A8LiveLocal => {
                ledger.descriptor().dpos_b10_a8_live_local()
                    && config.local_profile == cec_core::pndr_dpos_b10_a8_binding::profile()
                    && config.retained_history()
                    && config.epoch_blocks() == 5
            }
            Self::DposS01Candidate => {
                ledger.descriptor().dpos_s01_candidate()
                    && config.local_profile == cec_core::dpos_s01_candidate::profile()
                    && config.retained_history()
                    && config.epoch_blocks() == cec_core::dpos_s01_candidate::EPOCH_BLOCKS
            }
            Self::DposS02Candidate => {
                ledger.descriptor().dpos_s02_candidate()
                    && config.local_profile == cec_core::dpos_s02_candidate::profile()
                    && config.retained_history()
                    && config.epoch_blocks() == cec_core::dpos_s02_candidate::EPOCH_BLOCKS
            }
            Self::WalletS06Local => {
                #[cfg(feature = "pndr-local-network-candidate")]
                {
                    let descriptor = ledger.descriptor();
                    descriptor.nam_fee_local()
                        && descriptor.dpos_s06_local()
                        && config.local_profile
                            == cec_core::pndr_s28_capacity::DposS06Local::identity()
                        && config.epoch_blocks()
                            == cec_core::pndr_s28_capacity::DposS06Local::EPOCH_BLOCKS
                        && descriptor.local_pndr_authorization().is_some_and(|permit| {
                            cec_core::pndr_dpos_s06_binding::is_wallet_financial_schema(
                                &permit.manifest()["pndr_binding"]["schema_version"],
                            )
                        })
                }
                #[cfg(not(feature = "pndr-local-network-candidate"))]
                false
            }
            Self::B04Local => {
                ledger.descriptor().dpos_b04_local()
                    && ledger.descriptor().dpos_authority_continuity()
                    && config.local_profile == cec_ledger::staking::authority_continuity_profile()
                    && config.epoch_blocks() == 5
            }
        };
        if !selected
            || ledger.descriptor().network_admission_allowed()
                != matches!(
                    self,
                    Self::B06Local
                        | Self::B04Local
                        | Self::B08Local
                        | Self::B10IntegratedLocal
                        | Self::B10LifetimeLocal
                        | Self::B10RetainedLocal
                        | Self::B10A7LiveLocal
                        | Self::B10A8LiveLocal
                        | Self::DposS01Candidate
                        | Self::DposS02Candidate
                        | Self::WalletS06Local
                )
            || (self != Self::WalletS06Local && config.trust_seconds != TRUST_SECONDS as u64)
        {
            return Err(ClientTrustError::Context);
        }
        Ok(())
    }

    fn trust_seconds(self, ledger: &cec_ledger::Ledger) -> Result<i64> {
        if self == Self::WalletS06Local {
            // The shorter selected clock belongs to the authenticated staking config.
            let seconds = ledger
                .staking()
                .ok_or(ClientTrustError::Context)?
                .config()
                .trust_seconds;
            let seconds = i64::try_from(seconds).map_err(|_| ClientTrustError::Context)?;
            if !(1..=TRUST_SECONDS).contains(&seconds) {
                return Err(ClientTrustError::Context);
            }
            Ok(seconds)
        } else {
            Ok(TRUST_SECONDS)
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ClientTrustError {
    #[error("S07_CLIENT_INDEPENDENT_TRUST_REQUIRED")]
    IndependentTrust,
    #[error("S07_CLIENT_TRUST_CONTEXT_MISMATCH")]
    Context,
    #[error("S07_CLIENT_TRUST_CONFLICTING_PIN_OR_REWIND")]
    Pin,
    #[error("S07_CLIENT_TRUST_CLOCK_INVALID")]
    Clock,
    #[error("S07_CLIENT_TRUST_CLOCK_ROLLBACK")]
    ClockRollback,
    #[error("S07_CLIENT_TRUST_FUTURE_ANCHOR")]
    FutureAnchor,
    #[error("S07_CLIENT_TRUST_EXPIRED")]
    Expired,
    #[error("S07_CLIENT_TRUST_ACQUISITION_RETIRED")]
    Retired,
    #[error("S07_CLIENT_STAKING_PROJECTION_INVALID")]
    Staking,
    #[error(transparent)]
    Replay(#[from] ReplayError),
    #[error(transparent)]
    Guard(#[from] ClientGuardError),
}
type Result<T> = std::result::Result<T, ClientTrustError>;

/// Borrowed signed replay at the exact stopped S01 wallet cut. Construction
/// requires live guarded client trust and the stopped wallet's held read lease.
#[cfg(feature = "pndr-local-network-candidate")]
pub struct StoppedStakingInventory<'a> {
    replay: &'a VerifiedReplay,
    checked: crate::incremental::CheckedDposInventory,
}

#[cfg(feature = "pndr-local-network-candidate")]
impl<'a> StoppedStakingInventory<'a> {
    fn from_current(
        replay: &'a VerifiedReplay,
        selection: &crate::joint_head::StoppedStakingSelection,
    ) -> Result<Option<Self>> {
        let ledger = replay.ledger();
        let context = ledger.context();
        if selection.context()
            != &(crate::joint_head::Context {
                network: context.network,
                config: context.config,
                profile: context.profile,
                genesis: ledger.genesis_hash(),
            })
            || selection.engine_genesis != replay.engine_genesis_sha256()
            || selection.chain_id != ledger.chain_id()
        {
            return Err(ClientTrustError::Context);
        }
        if selection.height != ledger.height()
            || selection.state != ledger.state_hash()
            || selection.block != replay.native_tip()
            || selection.root != ledger.root()
            || selection.tree_size != ledger.tree_size()
            || selection.payment_count != ledger.payment_count()
            || Some(selection.time) != replay.consensus_time()
        {
            return Ok(None);
        }
        let checked = crate::incremental::CheckedDposInventory::for_stopped_s01(replay, selection)?;
        Ok(Some(Self { replay, checked }))
    }

    pub fn consensus_time(&self) -> Option<ConsensusTime> {
        self.replay.consensus_time()
    }

    pub fn checked_dpos_inventory(&self) -> Result<crate::incremental::CheckedDposInventory> {
        Ok(self.checked.clone())
    }

    pub fn note_tree(&self) -> Result<(Id, u64)> {
        Ok(self.checked.note_tree())
    }

    pub fn commitment(&self, position: u64) -> Result<Id> {
        Ok(self
            .replay
            .ledger()
            .commitment_checked(position)
            .map_err(ReplayError::from)?)
    }

    pub fn spend(&self, nullifier: &Id) -> Result<Option<Id>> {
        Ok(self
            .replay
            .ledger()
            .spend_checked(nullifier)
            .map_err(ReplayError::from)?)
    }

    pub fn state_hash_at(&self, height: u64) -> Result<Id> {
        if height == 0 {
            return Ok(self.replay.genesis_state_hash());
        }
        Ok(self.replay.checkpoint(height)?.2)
    }

    pub fn staking(&self) -> Result<Option<cec_ledger::staking::State>> {
        Ok(self.replay.ledger().staking().cloned())
    }

    pub fn accepted_root(&self, root: &Id) -> Result<bool> {
        Ok(self
            .replay
            .ledger()
            .accepted_root_checked(root)
            .map_err(ReplayError::from)?)
    }

    pub fn applied(&self, transaction: &Id) -> Result<Option<(u64, u32)>> {
        Ok(self
            .replay
            .ledger()
            .applied_checked(transaction)
            .map_err(ReplayError::from)?)
    }

    pub fn payment_count(&self) -> Result<u64> {
        Ok(self.checked.payment_count())
    }

    pub fn payment(&self, index: u64) -> Result<cec_ledger::paged_state::PublicPaymentRow> {
        Ok(self
            .replay
            .ledger()
            .public_payment(index)
            .map_err(ReplayError::from)?)
    }
}

/// Same checked timestamp representation, a different authority: this input is
/// LOCAL time. It never changes a consensus/economic clock. A hostile clock can
/// defeat freshness; implementing this trait is not proof of clock security.
pub trait ClientClock {
    fn now(&mut self) -> Result<ConsensusTime>;
}
pub struct SystemClock;
impl ClientClock for SystemClock {
    fn now(&mut self) -> Result<ConsensusTime> {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ClientTrustError::Clock)?;
        checked_time(ConsensusTime {
            seconds: i64::try_from(elapsed.as_secs()).map_err(|_| ClientTrustError::Clock)?,
            nanos: elapsed.subsec_nanos(),
        })
    }
}
fn checked_time(time: ConsensusTime) -> Result<ConsensusTime> {
    time.validate().map_err(|_| ClientTrustError::Clock)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChainIdentity {
    chain_id: String,
    engine_genesis_sha256: Id,
    cec_genesis_hash: Id,
    descriptor: Id,
    config_hash: Id,
    local_profile: Id,
}
impl ChainIdentity {
    #[cfg(test)]
    fn from_genesis(genesis: &ApplicationGenesis) -> Result<Self> {
        Self::from_genesis_for(genesis, ClientTrustProfile::S07)
    }
    fn from_genesis_for(genesis: &ApplicationGenesis, profile: ClientTrustProfile) -> Result<Self> {
        let ledger = genesis.ledger();
        profile.check(ledger)?;
        let local_profile = match ledger.staking() {
            Some(staking) => staking.config().local_profile,
            // NAM has no staking profile. Bind the existing identity field to
            // its actual authenticated monetary proof profile instead.
            #[cfg(feature = "pndr-local-network-candidate")]
            None if profile == ClientTrustProfile::CurrentNamLocal
                && genesis.native_power_mode() == crate::genesis::NativePowerMode::Fixed =>
            {
                ledger.context().profile
            }
            None => return Err(ClientTrustError::Context),
        };
        Ok(Self {
            chain_id: ledger.chain_id().to_owned(),
            engine_genesis_sha256: genesis.engine_sha256(),
            cec_genesis_hash: ledger.genesis_hash(),
            descriptor: genesis.initialization_trust().descriptor,
            config_hash: ledger.context().config,
            local_profile,
        })
    }
}

/// Owner-controlled expected public values, authenticated independently of the
/// history transport. Parsing does NOT authenticate their origin. Each process
/// invocation must reacquire this independent trust; no saved JSON permit exists.
#[derive(Clone, Debug)]
pub struct IndependentHeaderPin {
    identity: ChainIdentity,
    header_height: u64,
    header_hash: Id,
}
impl IndependentHeaderPin {
    pub fn load(path: &Path) -> Result<Self> {
        let metadata =
            fs::symlink_metadata(path).map_err(|_| ClientTrustError::IndependentTrust)?;
        if !metadata.is_file() || metadata.len() > 4096 {
            return Err(ClientTrustError::IndependentTrust);
        }
        let file = fs::File::open(path).map_err(|_| ClientTrustError::IndependentTrust)?;
        if !file
            .metadata()
            .map_err(|_| ClientTrustError::IndependentTrust)?
            .is_file()
        {
            return Err(ClientTrustError::IndependentTrust);
        }
        let mut bytes = Vec::new();
        file.take(4097)
            .read_to_end(&mut bytes)
            .map_err(|_| ClientTrustError::IndependentTrust)?;
        Self::from_json(&bytes)
    }
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema: String,
            chain_id: String,
            engine_genesis_sha256: String,
            cec_genesis_hash: String,
            descriptor: String,
            config_hash: String,
            local_profile: String,
            header_height: u64,
            header_hash: String,
        }
        if bytes.len() > 4096 {
            return Err(ClientTrustError::IndependentTrust);
        }
        let w: Wire =
            serde_json::from_slice(bytes).map_err(|_| ClientTrustError::IndependentTrust)?;
        let id = |value: &str| -> Result<Id> {
            if value.len() != 64
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(ClientTrustError::IndependentTrust);
            }
            hex::decode(value)
                .map_err(|_| ClientTrustError::IndependentTrust)?
                .try_into()
                .map_err(|_| ClientTrustError::IndependentTrust)
        };
        if w.schema != "cec-s07-independent-header-pin-v1"
            || w.chain_id.is_empty()
            || w.chain_id.len() > 128
            || w.header_height < 2
            || w.header_height > i64::MAX as u64
        {
            return Err(ClientTrustError::IndependentTrust);
        }
        Ok(Self {
            identity: ChainIdentity {
                chain_id: w.chain_id,
                engine_genesis_sha256: id(&w.engine_genesis_sha256)?,
                cec_genesis_hash: id(&w.cec_genesis_hash)?,
                descriptor: id(&w.descriptor)?,
                config_hash: id(&w.config_hash)?,
                local_profile: id(&w.local_profile)?,
            },
            header_height: w.header_height,
            header_hash: id(&w.header_hash)?,
        })
    }
    /// An independent historical cut pin, without a freshness/currentness claim.
    /// Only the read-only historical report uses this; ClientTrust still owns all
    /// live clock, expiry, rollback and current-observation checks unchanged.
    pub(crate) fn check_historical(
        &self,
        genesis: &ApplicationGenesis,
        successor: &BlockEvidence,
    ) -> Result<()> {
        if self.identity
            != ChainIdentity::from_genesis_for(genesis, ClientTrustProfile::CurrentDpos)?
            || self.header_height != successor.height
            || self.header_hash != successor.block_hash
        {
            return Err(ClientTrustError::Pin);
        }
        Ok(())
    }
    pub fn header_height(&self) -> u64 {
        self.header_height
    }
}

#[derive(Clone, Copy, Debug)]
struct Anchor {
    height: u64,
    hash: Id,
    state: Id,
    operator_registry_unchanged: bool,
    time: ConsensusTime,
    expires: ConsensusTime,
}

/// S01's exact signed successor, with its independently executed application
/// result and the operator fields compared at F and F+1.
#[derive(Clone, Copy, Debug)]
pub struct OperatorSignedSuccessor {
    pub height: u64,
    pub hash: Id,
    pub state: Id,
    pub registry_unchanged: bool,
}

impl Anchor {
    // Private: callers cannot turn public/serde-constructible BlockEvidence into
    // authority. Every call site obtains this header directly from the verifier.
    fn verified(header: &BlockEvidence, trust_seconds: i64) -> Result<Self> {
        let time = checked_time(header.consensus_time.ok_or(ClientTrustError::Context)?)?;
        let expires = checked_time(ConsensusTime {
            seconds: time
                .seconds
                .checked_add(trust_seconds)
                .ok_or(ClientTrustError::Clock)?,
            nanos: time.nanos,
        })?;
        Ok(Self {
            height: header.height,
            hash: header.block_hash,
            state: header.state_hash,
            operator_registry_unchanged: false,
            time,
            expires,
        })
    }
    fn usable(self, now: ConsensusTime) -> Result<()> {
        checked_time(now)?;
        if now < self.time {
            return Err(ClientTrustError::FutureAnchor);
        }
        if now >= self.expires {
            return Err(ClientTrustError::Expired);
        }
        Ok(())
    }
}

/// Public report DATA, valid at its checked time. Serialization creates no
/// spending permission or reusable trust capability; future consumers must
/// recheck the live ClientTrust boundary at each use.
#[derive(Debug, Serialize)]
pub struct CurrentObservation {
    schema: &'static str,
    status: &'static str,
    chain_id: String,
    engine_genesis_sha256: String,
    cec_genesis_hash: String,
    descriptor: String,
    config_hash: String,
    local_profile: String,
    state_height: u64,
    state_hash: String,
    root: String,
    anchor_height: u64,
    anchor_hash: String,
    anchor_time: ConsensusTime,
    evaluated_at: ConsensusTime,
    expires_at: ConsensusTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    staking_authorities: Option<staking_observation::StakingAuthorities>,
    #[serde(skip_serializing_if = "Option::is_none")]
    continuity: Option<continuity::ContinuityReceipt>,
}

impl CurrentObservation {
    pub fn state_height(&self) -> u64 {
        self.state_height
    }

    pub fn evaluated_at(&self) -> ConsensusTime {
        self.evaluated_at
    }

    pub fn expires_at(&self) -> ConsensusTime {
        self.expires_at
    }
}

/// Sealed, process-local authorization. No public fields, serde, Clone or
/// constructor accepts evidence, a caller-owned ledger or a cached report.
/// Verification happens inside bootstrap/renew/rebootstrap. Restart requires
/// fresh independent root authentication; durable anti-rollback is not claimed.
pub struct ClientTrust {
    profile: ClientTrustProfile,
    identity: ChainIdentity,
    replay: VerifiedReplay,
    anchor: Anchor,
    last_now: ConsensusTime,
    operator_duty: Option<OperatorDutyCut>,
}
impl ClientTrust {
    /// Selected header DATA only. A caller must still cross the live clock and
    /// exact-state checks before any use; this number grants no authority.
    pub fn selected_header_height(&self) -> u64 {
        self.anchor.height
    }
    pub fn bootstrap(
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        pin: IndependentHeaderPin,
        clock: &mut impl ClientClock,
        deadline: Instant,
    ) -> Result<Self> {
        Self::bootstrap_profile(
            ClientTrustProfile::S07,
            genesis,
            helper,
            engine,
            blocks,
            pin,
            clock,
            deadline,
        )
    }
    /// Process-local B06 service observation. Runtime admission and the caller's
    /// independent pin remain mandatory; this creates no durable continuity owner.
    pub fn bootstrap_b06_local(
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        pin: IndependentHeaderPin,
        clock: &mut impl ClientClock,
        deadline: Instant,
    ) -> Result<Self> {
        Self::bootstrap_profile(
            ClientTrustProfile::B06Local,
            genesis,
            helper,
            engine,
            blocks,
            pin,
            clock,
            deadline,
        )
    }
    /// Process-local B04 service observation. Runtime admission and the caller's
    /// independent pin remain mandatory; this creates no durable continuity owner.
    pub fn bootstrap_b04_local(
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        pin: IndependentHeaderPin,
        clock: &mut impl ClientClock,
        deadline: Instant,
    ) -> Result<Self> {
        Self::bootstrap_profile(
            ClientTrustProfile::B04Local,
            genesis,
            helper,
            engine,
            blocks,
            pin,
            clock,
            deadline,
        )
    }
    /// Process-local B08 service observation. Runtime admission and the caller's
    /// independent pin remain mandatory; this creates no durable continuity owner.
    pub fn bootstrap_b08_local(
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        pin: IndependentHeaderPin,
        clock: &mut impl ClientClock,
        deadline: Instant,
    ) -> Result<Self> {
        Self::bootstrap_profile(
            ClientTrustProfile::B08Local,
            genesis,
            helper,
            engine,
            blocks,
            pin,
            clock,
            deadline,
        )
    }
    /// Independently pinned P6 observation. The checked local permit and exact
    /// inactive semantics remain separate from local-clock freshness authority.
    pub fn bootstrap_b10_integrated_local(
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        pin: IndependentHeaderPin,
        clock: &mut impl ClientClock,
        deadline: Instant,
    ) -> Result<Self> {
        Self::bootstrap_profile(
            ClientTrustProfile::B10IntegratedLocal,
            genesis,
            helper,
            engine,
            blocks,
            pin,
            clock,
            deadline,
        )
    }
    /// Independently pinned P7 observation. The checked local permit and exact
    /// inactive semantics remain separate from local-clock freshness authority.
    pub fn bootstrap_b10_lifetime_local(
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        pin: IndependentHeaderPin,
        clock: &mut impl ClientClock,
        deadline: Instant,
    ) -> Result<Self> {
        Self::bootstrap_profile(
            ClientTrustProfile::B10LifetimeLocal,
            genesis,
            helper,
            engine,
            blocks,
            pin,
            clock,
            deadline,
        )
    }

    pub fn bootstrap_b10_retained_local(
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        pin: IndependentHeaderPin,
        clock: &mut impl ClientClock,
        deadline: Instant,
    ) -> Result<Self> {
        Self::bootstrap_profile(
            ClientTrustProfile::B10RetainedLocal,
            genesis,
            helper,
            engine,
            blocks,
            pin,
            clock,
            deadline,
        )
    }

    pub fn bootstrap_b10_a7_live_local(
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        pin: IndependentHeaderPin,
        clock: &mut impl ClientClock,
        deadline: Instant,
    ) -> Result<Self> {
        Self::bootstrap_profile(
            ClientTrustProfile::B10A7LiveLocal,
            genesis,
            helper,
            engine,
            blocks,
            pin,
            clock,
            deadline,
        )
    }
    pub fn bootstrap_b10_a8_live_local(
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        pin: IndependentHeaderPin,
        clock: &mut impl ClientClock,
        deadline: Instant,
    ) -> Result<Self> {
        Self::bootstrap_profile(
            ClientTrustProfile::B10A8LiveLocal,
            genesis,
            helper,
            engine,
            blocks,
            pin,
            clock,
            deadline,
        )
    }
    pub fn bootstrap_dpos_s01_candidate(
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        pin: IndependentHeaderPin,
        clock: &mut impl ClientClock,
        deadline: Instant,
    ) -> Result<Self> {
        Self::bootstrap_profile(
            ClientTrustProfile::DposS01Candidate,
            genesis,
            helper,
            engine,
            blocks,
            pin,
            clock,
            deadline,
        )
    }
    pub fn bootstrap_dpos_s02_candidate(
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        pin: IndependentHeaderPin,
        clock: &mut impl ClientClock,
        deadline: Instant,
    ) -> Result<Self> {
        Self::bootstrap_profile(
            ClientTrustProfile::DposS02Candidate,
            genesis,
            helper,
            engine,
            blocks,
            pin,
            clock,
            deadline,
        )
    }
    /// Inspect freshly verified state with live clock checks on both sides.
    /// The returned DATA cannot authorize a later asynchronous operation.
    pub fn with_current<T>(
        &mut self,
        clock: &mut impl ClientClock,
        read: impl FnOnce(&cec_ledger::Ledger) -> T,
    ) -> Result<T> {
        self.observe(clock)?;
        let data = read(self.replay.ledger());
        self.observe(clock)?;
        Ok(data)
    }
    fn bootstrap_profile(
        profile: ClientTrustProfile,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        pin: IndependentHeaderPin,
        clock: &mut impl ClientClock,
        deadline: Instant,
    ) -> Result<Self> {
        let identity = ChainIdentity::from_genesis_for(genesis, profile)?;
        if pin.identity != identity {
            return Err(ClientTrustError::Context);
        }
        let before = checked_time(clock.now()?)?;
        let (replay, anchor) =
            Self::verify_pin(profile, genesis, helper, engine, blocks, &pin, deadline)?;
        Self::finish_bootstrap(profile, identity, replay, anchor, before, clock)
    }
    // Only internally verified replay/header values reach this helper. P9 exact
    // recovery can select historical constraint DATA first, while current
    // authority still has to pass these unchanged P8 before/after time checks.
    fn finish_bootstrap(
        profile: ClientTrustProfile,
        identity: ChainIdentity,
        replay: VerifiedReplay,
        anchor: Anchor,
        before: ConsensusTime,
        clock: &mut impl ClientClock,
    ) -> Result<Self> {
        if replay
            .ledger()
            .descriptor()
            .dpos_b10_retained_frontier_local()
            && (replay.current_header_rows() > 2
                || replay.ledger().resident_history_entries() != 0
                || replay.ledger().native_history_directory().is_none())
        {
            return Err(ClientTrustError::Context);
        }
        let mut trust = Self {
            profile,
            identity,
            replay,
            anchor,
            last_now: before,
            operator_duty: None,
        };
        anchor.usable(before)?;
        let after = trust.read_clock(clock)?;
        anchor.usable(after)?;
        Ok(trust)
    }
    fn verify_pin(
        profile: ClientTrustProfile,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        pin: &IndependentHeaderPin,
        deadline: Instant,
    ) -> Result<(VerifiedReplay, Anchor)> {
        let replay = if genesis
            .ledger()
            .descriptor()
            .dpos_b10_retained_frontier_local()
        {
            VerifiedReplay::replay_current_until(
                genesis,
                helper,
                engine,
                blocks,
                pin.header_height - 1,
                deadline,
            )?
        } else {
            VerifiedReplay::replay_until(
                genesis,
                helper,
                engine,
                blocks,
                pin.header_height - 1,
                deadline,
            )?
        };
        let anchor =
            Self::verify_follow_on(profile, &replay, genesis, helper, engine, blocks, deadline)?;
        if anchor.height != pin.header_height || anchor.hash != pin.header_hash {
            return Err(ClientTrustError::Pin);
        }
        Ok((replay, anchor))
    }
    fn verify_follow_on(
        profile: ClientTrustProfile,
        replay: &VerifiedReplay,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        deadline: Instant,
    ) -> Result<Anchor> {
        let trust_seconds = profile.trust_seconds(replay.ledger())?;
        if profile == ClientTrustProfile::DposS01Candidate {
            let (block, unchanged) = replay
                .verify_operator_follow_on_until(genesis, helper, engine, blocks, deadline)?;
            return Ok(Anchor {
                operator_registry_unchanged: unchanged,
                ..Anchor::verified(&block, trust_seconds)?
            });
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if genesis.ledger().staking().is_none() {
            ClientTrustProfile::CurrentNamLocal.check(genesis.ledger())?;
            let block =
                replay.verify_nam_follow_on_until(genesis, helper, engine, blocks, deadline)?;
            return Anchor::verified(&block, trust_seconds);
        }
        let block = replay.verify_follow_on_until(genesis, helper, engine, blocks, deadline)?;
        Anchor::verified(&block, trust_seconds)
    }
    fn read_clock(&mut self, clock: &mut impl ClientClock) -> Result<ConsensusTime> {
        let now = checked_time(clock.now()?)?;
        if now < self.last_now {
            return Err(ClientTrustError::ClockRollback);
        }
        self.last_now = now;
        Ok(now)
    }
    fn same_context(&self, genesis: &ApplicationGenesis) -> Result<()> {
        if ChainIdentity::from_genesis_for(genesis, self.profile)? != self.identity {
            return Err(ClientTrustError::Context);
        }
        Ok(())
    }
    fn operator_participation(
        &mut self,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        consensus: Id,
        deadline: Instant,
    ) -> Result<OperatorParticipation> {
        if self.profile != ClientTrustProfile::DposS01Candidate {
            return Err(ClientTrustError::Context);
        }
        self.same_context(genesis)?;
        if self.operator_duty.is_none() {
            let (successor, facts) = self
                .replay
                .operator_participation_until(genesis, helper, engine, blocks, deadline)?;
            if successor.height != self.anchor.height || successor.block_hash != self.anchor.hash {
                return Err(ClientTrustError::Pin);
            }
            self.operator_duty = Some(OperatorDutyCut::check(&self.replay, &successor, facts)?);
        }
        Ok(self
            .operator_duty
            .as_ref()
            .ok_or(ClientTrustError::Staking)?
            .for_key(consensus))
    }
    pub fn observe(&mut self, clock: &mut impl ClientClock) -> Result<CurrentObservation> {
        // Finish the bounded public projection before the existing use-time
        // sample. A projection failure cannot release a partial observation.
        let ledger = self.replay.ledger();
        self.profile.check(ledger)?;
        let staking_authorities = ledger
            .staking()
            .map(|staking| staking_observation::project(staking, ledger.height()))
            .transpose()?;
        let now = self.read_clock(clock)?;
        self.anchor.usable(now)?;
        Ok(CurrentObservation {
            schema: match self.profile {
                #[cfg(feature = "pndr-local-network-candidate")]
                ClientTrustProfile::CurrentNamLocal => "cec-nam-current-client-observation-v1",
                ClientTrustProfile::S07 => "cec-s07-current-client-observation-v2",
                ClientTrustProfile::B04Local => "cec-b04-current-client-observation-v1",
                ClientTrustProfile::B08Local => "cec-b08-current-client-observation-v1",
                ClientTrustProfile::B10IntegratedLocal => {
                    "cec-b10-integrated-current-client-observation-v1"
                }
                ClientTrustProfile::B10LifetimeLocal => {
                    "cec-b10-lifetime-current-client-observation-v1"
                }
                ClientTrustProfile::B10A7LiveLocal => {
                    "cec-b10-a7-live-current-client-observation-v1"
                }
                ClientTrustProfile::B10A8LiveLocal => {
                    "cec-b10-a8-live-current-client-observation-v1"
                }
                ClientTrustProfile::DposS01Candidate => {
                    "cec-dpos-s01-current-client-observation-v1"
                }
                ClientTrustProfile::DposS02Candidate => {
                    "cec-dpos-s02-current-client-observation-v1"
                }
                ClientTrustProfile::B10RetainedLocal => {
                    "cec-b10-retained-current-client-observation-v1"
                }
                ClientTrustProfile::WalletS06Local => {
                    "cec-wallet-s06-current-client-observation-v1"
                }
                ClientTrustProfile::CurrentDpos | ClientTrustProfile::B06Local => {
                    "cec-b06-current-client-observation-v1"
                }
            },
            status: match self.profile {
                #[cfg(feature = "pndr-local-network-candidate")]
                ClientTrustProfile::CurrentNamLocal => "NAM_CLIENT_TRUST_VALID_AT_CHECKED_TIME",
                ClientTrustProfile::S07 => "S07_CLIENT_TRUST_VALID_AT_CHECKED_TIME",
                ClientTrustProfile::B04Local => "B04_CLIENT_TRUST_VALID_AT_CHECKED_TIME",
                ClientTrustProfile::B08Local => "B08_CLIENT_TRUST_VALID_AT_CHECKED_TIME",
                ClientTrustProfile::B10IntegratedLocal => {
                    "B10_INTEGRATED_CLIENT_TRUST_VALID_AT_CHECKED_TIME"
                }
                ClientTrustProfile::B10LifetimeLocal => {
                    "B10_LIFETIME_CLIENT_TRUST_VALID_AT_CHECKED_TIME"
                }
                ClientTrustProfile::B10A7LiveLocal => {
                    "B10_A7_LIVE_CLIENT_TRUST_VALID_AT_CHECKED_TIME"
                }
                ClientTrustProfile::B10A8LiveLocal => {
                    "B10_A8_LIVE_CLIENT_TRUST_VALID_AT_CHECKED_TIME"
                }
                ClientTrustProfile::DposS01Candidate => {
                    "DPOS_S01_CLIENT_TRUST_VALID_AT_CHECKED_TIME"
                }
                ClientTrustProfile::DposS02Candidate => {
                    "DPOS_S02_CLIENT_TRUST_VALID_AT_CHECKED_TIME"
                }
                ClientTrustProfile::B10RetainedLocal => {
                    "B10_RETAINED_CLIENT_TRUST_VALID_AT_CHECKED_TIME"
                }
                ClientTrustProfile::WalletS06Local => {
                    "WALLET_S06_CLIENT_TRUST_VALID_AT_CHECKED_TIME"
                }
                ClientTrustProfile::CurrentDpos | ClientTrustProfile::B06Local => {
                    "B06_CLIENT_TRUST_VALID_AT_CHECKED_TIME"
                }
            },
            chain_id: self.identity.chain_id.clone(),
            engine_genesis_sha256: hex::encode(self.identity.engine_genesis_sha256),
            cec_genesis_hash: hex::encode(self.identity.cec_genesis_hash),
            descriptor: hex::encode(self.identity.descriptor),
            config_hash: hex::encode(self.identity.config_hash),
            local_profile: hex::encode(self.identity.local_profile),
            state_height: self.replay.ledger().height(),
            state_hash: hex::encode(self.replay.ledger().state_hash()),
            root: hex::encode(self.replay.ledger().root()),
            anchor_height: self.anchor.height,
            anchor_hash: hex::encode(self.anchor.hash),
            anchor_time: self.anchor.time,
            evaluated_at: now,
            expires_at: self.anchor.expires,
            staking_authorities,
            continuity: None,
        })
    }
    /// Extend the exact authenticated prefix, while the OLD anchor remains valid
    /// before and after work. The new deadline derives only from the new header.
    pub fn renew(
        &mut self,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        header_height: u64,
        clock: &mut impl ClientClock,
        deadline: Instant,
    ) -> Result<()> {
        *self = self.renew_candidate(
            genesis,
            helper,
            engine,
            blocks,
            header_height,
            clock,
            deadline,
        )?;
        Ok(())
    }

    fn renew_candidate(
        &mut self,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        header_height: u64,
        clock: &mut impl ClientClock,
        deadline: Instant,
    ) -> Result<Self> {
        self.same_context(genesis)?;
        let before = self.read_clock(clock)?;
        self.anchor.usable(before)?;
        if header_height <= self.anchor.height || header_height > i64::MAX as u64 {
            return Err(ClientTrustError::Pin);
        }
        let work = (|| {
            let replay = self.replay.extend_until(
                genesis,
                helper,
                engine,
                blocks,
                header_height - 1,
                deadline,
            )?;
            // The previously verified F+1 header is part of this extension,
            // even though the exposed application snapshot stayed at F.
            if replay.checkpoint(self.anchor.height)?.0 != self.anchor.hash {
                return Err(ClientTrustError::Pin);
            }
            let anchor = Self::verify_follow_on(
                self.profile,
                &replay,
                genesis,
                helper,
                engine,
                blocks,
                deadline,
            )?;
            Ok((replay, anchor))
        })();
        let after = self.read_clock(clock)?;
        let (replay, anchor) = work?;
        self.anchor.usable(after)?;
        anchor.usable(after)?;
        Ok(self.replacement(replay, anchor, after))
    }
    /// Expired trust can recover only via a NEW independent expected pin and
    /// genuine verification. Keep known context, monotonic clock and fork facts.
    pub fn rebootstrap(
        &mut self,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        pin: IndependentHeaderPin,
        clock: &mut impl ClientClock,
        deadline: Instant,
    ) -> Result<()> {
        *self =
            self.rebootstrap_candidate(genesis, helper, engine, blocks, pin, clock, deadline)?;
        Ok(())
    }

    /// Verify a replacement while keeping the selected replay and anchor intact.
    /// Clock samples still belong to the existing verifier on refusal.
    fn rebootstrap_candidate(
        &mut self,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        pin: IndependentHeaderPin,
        clock: &mut impl ClientClock,
        deadline: Instant,
    ) -> Result<Self> {
        self.same_context(genesis)?;
        if pin.identity != self.identity {
            return Err(ClientTrustError::Context);
        }
        if pin.header_height < self.anchor.height
            || pin.header_height == self.anchor.height && pin.header_hash != self.anchor.hash
        {
            return Err(ClientTrustError::Pin);
        }
        let before = self.read_clock(clock)?;
        let replay_started = (before >= self.anchor.expires).then(Instant::now);
        let work = Self::verify_pin(
            self.profile,
            genesis,
            helper,
            engine,
            blocks,
            &pin,
            deadline,
        );
        if let Some(started) = replay_started {
            let result = if work.is_ok() { "verified" } else { "refused" };
            eprintln!(
                "CEC_CHAIN_TRUST_RECOVERY_REPLAY elapsed_ms={} result={result}",
                started.elapsed().as_millis()
            );
        }
        let after = self.read_clock(clock)?;
        let (replay, anchor) = work?;
        anchor.usable(before)?;
        anchor.usable(after)?;
        if anchor.height > self.anchor.height
            && replay.checkpoint(self.anchor.height)?.0 != self.anchor.hash
        {
            return Err(ClientTrustError::Pin);
        }
        Ok(self.replacement(replay, anchor, after))
    }

    fn replacement(&self, replay: VerifiedReplay, anchor: Anchor, last_now: ConsensusTime) -> Self {
        Self {
            profile: self.profile,
            identity: self.identity.clone(),
            replay,
            anchor,
            last_now,
            operator_duty: None,
        }
    }
}

#[cfg(test)]
#[path = "client_trust_tests.rs"]
mod tests;

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[path = "client_nam_trust_tests.rs"]
mod nam_tests;

#[path = "client_guard_store.rs"]
mod guard_store;
pub use guard_store::ClientGuardError;
#[path = "client_continuity.rs"]
mod continuity;
pub use continuity::{GuardMode, GuardedClientTrust, guarded_observe};

#[path = "client_staking_observation.rs"]
mod staking_observation;
