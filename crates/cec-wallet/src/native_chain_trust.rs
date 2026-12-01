//! Closed Linux native-host trust input. File parsing is never pin authentication.
//! The host acquires the expected digest and full genesis independently, before
//! reading the candidate pin/history. This boundary assumes that host is trusted.
use cec_abci::{
    client_trust::{
        ClientClock, ClientTrustError, ClientTrustProfile, CurrentObservation, GuardMode,
        GuardedClientTrust, IndependentHeaderPin, SystemClock,
    },
    genesis::ApplicationGenesis,
};
use cec_core::{Id, block_context::ConsensusTime};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Instant,
};

#[cfg(all(
    test,
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]
#[path = "native_chain_trust_tests.rs"]
mod presentation_tests;

#[derive(Debug, thiserror::Error)]
pub enum NativeTrustError {
    #[error("B06_NATIVE_SESSION_REQUIRED")]
    Session,
    #[error("B06_INDEPENDENT_EXPECTATION_REQUIRED")]
    Provisioning,
    #[error("B06_SELECTED_CHAIN_SNAPSHOT_MISMATCH")]
    Snapshot,
    #[error("B06_CHAIN_TRUST_REQUIRED")]
    Required,
    #[error(transparent)]
    Verification(#[from] ClientTrustError),
}
pub type Result<T> = std::result::Result<T, NativeTrustError>;

/// Native configuration, never an IPC/renderer DTO. `expected_pin_sha256` and
/// `acquisition` come from the owner's independent source, not this file or RPC.
/// The caller also supplies its independently selected full ApplicationGenesis.
/// Guard path/mode are retained host configuration, outside wallet backup claims.
pub struct NativeTrustInput {
    expected_pin_sha256: Id,
    acquisition: String,
    pin_file: PathBuf,
    helper: PathBuf,
    engine: PathBuf,
    blocks: PathBuf,
    pub(crate) guard: PathBuf,
    pub(crate) mode: GuardMode,
    ancestor: Option<(u64, Id)>,
    additional_ancestor: Option<(u64, Id)>,
}
impl NativeTrustInput {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        expected_pin_sha256: Id,
        acquisition: String,
        pin_file: PathBuf,
        helper: PathBuf,
        engine: PathBuf,
        blocks: PathBuf,
        guard: PathBuf,
        mode: GuardMode,
    ) -> Result<Self> {
        if expected_pin_sha256 == [0; 32]
            || acquisition.trim().is_empty()
            || acquisition.len() > 512
            || !guard.is_absolute()
        {
            return Err(NativeTrustError::Provisioning);
        }
        Ok(Self {
            expected_pin_sha256,
            acquisition,
            pin_file,
            helper,
            engine,
            blocks,
            guard,
            mode,
            ancestor: None,
            additional_ancestor: None,
        })
    }
    pub(crate) fn with_required_ancestor(mut self, height: u64, hash: Id) -> Self {
        self.ancestor = Some((height, hash));
        self
    }
    /// The operation's independently signed cut is additional replay input.
    /// The original ancestor still owns the durable path binding.
    pub(crate) fn with_additional_required_ancestor(mut self, height: u64, hash: Id) -> Self {
        self.additional_ancestor = Some((height, hash));
        self
    }
    fn pin(&self) -> Result<IndependentHeaderPin> {
        // Maintained O_NOFOLLOW/O_NONBLOCK, owner-only regular-file and
        // bounded-read checks. No source is authenticated by file permissions.
        crate::secret_store::private_dir(
            self.pin_file
                .parent()
                .ok_or(NativeTrustError::Provisioning)?,
        )
        .map_err(|_| NativeTrustError::Provisioning)?;
        let raw = crate::secret_store::read_private(&self.pin_file, 4096)
            .map_err(|_| NativeTrustError::Provisioning)?;
        let actual: Id = Sha256::digest(&raw).into();
        if actual != self.expected_pin_sha256 {
            return Err(NativeTrustError::Provisioning);
        }
        Ok(IndependentHeaderPin::from_json(&raw)?)
    }
    pub fn acquisition(&self) -> &str {
        &self.acquisition
    }
}

/// Wall time owns freshness. Monotonic elapsed time prevents a held/slow wall
/// clock from laundering expiry within this session; no OS time is changed.
#[cfg(test)]
thread_local! {
    static BOOTSTRAP_TIME: std::cell::Cell<Option<ConsensusTime>> = const { std::cell::Cell::new(None) };
}
/// Deterministic COMPONENT seam at the existing native clock boundary. Scoped
/// to the invoking test thread; a normal linked caller cannot select this input.
#[cfg(test)]
pub(crate) fn test_bootstrap_clock<T>(time: ConsensusTime, work: impl FnOnce() -> T) -> T {
    time.validate().expect("valid test native time");
    struct Reset(Option<ConsensusTime>);
    impl Drop for Reset {
        fn drop(&mut self) {
            BOOTSTRAP_TIME.with(|t| t.set(self.0));
        }
    }
    let old = BOOTSTRAP_TIME.with(|t| t.replace(Some(time)));
    let _reset = Reset(old);
    work()
}
struct NativeClock {
    origin: Option<(ConsensusTime, Instant)>,
    last_wall: Option<ConsensusTime>,
    #[cfg(test)]
    test_time: Option<ConsensusTime>,
    #[cfg(test)]
    test_samples: std::collections::VecDeque<ConsensusTime>,
}
impl NativeClock {
    fn new() -> Self {
        Self {
            origin: None,
            last_wall: None,
            #[cfg(test)]
            test_time: BOOTSTRAP_TIME.with(|t| t.get()),
            #[cfg(test)]
            test_samples: std::collections::VecDeque::new(),
        }
    }
}
impl ClientClock for NativeClock {
    fn now(&mut self) -> std::result::Result<ConsensusTime, ClientTrustError> {
        #[cfg(not(test))]
        let wall = SystemClock.now()?;
        #[cfg(test)]
        let wall = match self.test_samples.pop_front().or(self.test_time) {
            Some(time) => {
                time.validate().map_err(|_| ClientTrustError::Clock)?;
                time
            }
            None => SystemClock.now()?,
        };
        if self.last_wall.is_some_and(|old| wall < old) {
            return Err(ClientTrustError::ClockRollback);
        }
        self.last_wall = Some(wall);
        let (origin, instant) = *self.origin.get_or_insert((wall, Instant::now()));
        let elapsed = instant.elapsed();
        let nanos = u64::from(origin.nanos) + u64::from(elapsed.subsec_nanos());
        let seconds = origin
            .seconds
            .checked_add(i64::try_from(elapsed.as_secs()).map_err(|_| ClientTrustError::Clock)?)
            .and_then(|s| s.checked_add((nanos / 1_000_000_000) as i64))
            .ok_or(ClientTrustError::Clock)?;
        let monotonic = ConsensusTime {
            seconds,
            nanos: (nanos % 1_000_000_000) as u32,
        };
        monotonic.validate().map_err(|_| ClientTrustError::Clock)?;
        Ok(wall.max(monotonic))
    }
}
struct Live {
    trust: GuardedClientTrust,
    clock: NativeClock,
    #[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
    operator_history: (PathBuf, PathBuf),
}
pub(crate) struct NativeChainTrust {
    genesis: Arc<ApplicationGenesis>,
    helper: PathBuf,
    guard: PathBuf,
    live: Mutex<Live>,
}
impl NativeChainTrust {
    /// Private actor/component seam only. Production has no caller-supplied time.
    /// Removing an override never resets last_wall or a durable guard floor: the
    /// ordinary clock must have caught up or its next use refuses rollback.
    #[cfg(test)]
    pub(crate) fn set_test_time(&self, time: Option<ConsensusTime>) -> Result<()> {
        if let Some(time) = time {
            time.validate().map_err(|_| ClientTrustError::Clock)?;
        }
        let mut live = self.live.lock().map_err(|_| NativeTrustError::Required)?;
        if let (Some(time), Some(last)) = (time, live.clock.last_wall) {
            if time < last {
                return Err(ClientTrustError::ClockRollback.into());
            }
        }
        live.clock.test_time = time;
        Ok(())
    }
    pub(crate) fn bootstrap(
        genesis: Arc<ApplicationGenesis>,
        input: &NativeTrustInput,
        deadline: Instant,
    ) -> Result<Arc<Self>> {
        let pin = input.pin()?; // independent digest comparison precedes history access
        let mut clock = NativeClock::new();
        let descriptor = genesis.ledger().descriptor();
        let profile = if descriptor.dpos_s02_candidate() {
            ClientTrustProfile::DposS02Candidate
        } else if descriptor.dpos_s01_candidate() {
            ClientTrustProfile::DposS01Candidate
        } else if descriptor.dpos_b10_a8_live_local() {
            ClientTrustProfile::B10A8LiveLocal
        } else if descriptor.dpos_b10_a7_live_local() {
            ClientTrustProfile::B10A7LiveLocal
        } else if descriptor.dpos_b10_retained_local() {
            ClientTrustProfile::B10RetainedLocal
        } else if descriptor.dpos_b08_local() {
            ClientTrustProfile::B08Local
        } else if descriptor.dpos_b04_local() {
            ClientTrustProfile::B04Local
        } else if descriptor.dpos_b06_local() {
            ClientTrustProfile::B06Local
        } else {
            ClientTrustProfile::CurrentDpos
        };
        #[cfg(feature = "pndr-local-network-candidate")]
        let profile = if descriptor.dpos_s06_local()
            && descriptor.local_pndr_authorization().is_some_and(|permit| {
                cec_core::pndr_dpos_s06_binding::is_wallet_financial_schema(
                    &permit.manifest()["pndr_binding"]["schema_version"],
                )
            }) {
            ClientTrustProfile::WalletS06Local
        } else if genesis.ledger().staking().is_none() {
            // The sealed profile independently requires the exact checked NAM
            // runtime permit; absence of staking alone never grants authority.
            ClientTrustProfile::CurrentNamLocal
        } else {
            profile
        };
        let trust = match (input.ancestor, input.additional_ancestor) {
            (Some(original), Some(additional)) => GuardedClientTrust::bootstrap_with_ancestors(
                profile, &genesis, &input.helper, &input.engine, &input.blocks, pin, &mut clock,
                deadline, &input.guard, input.mode, [original, additional],
            )?,
            (Some(ancestor), None) => GuardedClientTrust::bootstrap_with_ancestor(
                profile, &genesis, &input.helper, &input.engine, &input.blocks, pin, &mut clock,
                deadline, &input.guard, input.mode, ancestor,
            )?,
            (None, None) => GuardedClientTrust::bootstrap(
                profile, &genesis, &input.helper, &input.engine, &input.blocks, pin, &mut clock,
                deadline, &input.guard, input.mode,
            )?,
            (None, Some(_)) => return Err(NativeTrustError::Provisioning),
        };
        Ok(Arc::new(Self {
            genesis,
            helper: input.helper.clone(),
            guard: input.guard.clone(),
            live: Mutex::new(Live {
                trust,
                clock,
                #[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
                operator_history: (input.engine.clone(), input.blocks.clone()),
            }),
        }))
    }
    pub(crate) fn observe(&self) -> Result<CurrentObservation> {
        let mut live = self.live.lock().map_err(|_| NativeTrustError::Required)?;
        let Live { trust, clock, .. } = &mut *live;
        Ok(trust.observe(clock)?)
    }
    /// Read the exact live native target inside the sealed trust boundary.
    /// This private tuple never comes from a serialized observation or an RPC.
    pub(crate) fn startup_snapshot(&self, genesis: &ApplicationGenesis) -> Result<(u64, Id, Id)> {
        let mut live = self.live.lock().map_err(|_| NativeTrustError::Required)?;
        let Live { trust, clock, .. } = &mut *live;
        trust.matches_genesis(genesis)?;
        Ok(trust.with_current(clock, |ledger| {
            (ledger.height(), ledger.state_hash(), ledger.root())
        })?)
    }
    /// Include the verified native block so managed scans can bind their overlap
    /// to the exact signed cut, even if their retained private state is ahead.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn startup_cut_block(
        &self,
        genesis: &ApplicationGenesis,
    ) -> Result<(u64, Id, Id, Id)> {
        let mut live = self.live.lock().map_err(|_| NativeTrustError::Required)?;
        let Live { trust, clock, .. } = &mut *live;
        trust.matches_genesis(genesis)?;
        trust
            .with_current(clock, |ledger| {
                ledger
                    .block_context()
                    .engine_hash
                    .map(|block| (ledger.height(), ledger.state_hash(), ledger.root(), block))
            })?
            .ok_or(NativeTrustError::Snapshot)
    }
    pub(crate) fn check_snapshot(
        &self,
        genesis: &ApplicationGenesis,
        height: u64,
        state: Id,
        root: Id,
    ) -> Result<()> {
        let mut live = self.live.lock().map_err(|_| NativeTrustError::Required)?;
        let Live { trust, clock, .. } = &mut *live;
        trust.matches_genesis(genesis)?;
        let matches = trust.with_current(clock, |ledger| {
            ledger.height() == height && ledger.state_hash() == state && ledger.root() == root
        })?;
        if matches {
            Ok(())
        } else {
            Err(NativeTrustError::Snapshot)
        }
    }
    /// Project public staking facts inside the independently verified replay.
    #[cfg(all(
        target_os = "linux",
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate"
    ))]
    pub(crate) fn staking_public(
        &self,
        query: &crate::native_staking_public::StakingPublicQuery,
    ) -> Result<Option<crate::native_staking_public::StakingPublicRead>> {
        query.validate()?;
        let mut live = self
            .live
            .try_lock()
            .map_err(|_| NativeTrustError::Required)?;
        let Live { trust, clock, .. } = &mut *live;
        Ok(trust.with_current(clock, |ledger| {
            crate::native_staking_public::project(ledger, query)
        })??)
    }

    #[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
    pub(crate) fn operator_registry(
        &self,
    ) -> Result<crate::native_local_node::operator_registry::OperatorRegistry> {
        let mut live = self
            .live
            .try_lock()
            .map_err(|_| NativeTrustError::Required)?;
        let Live { trust, clock, .. } = &mut *live;
        let registry = trust.with_current_operator_anchor(clock, |ledger, anchor| {
            crate::native_local_node::operator_registry::project_registry(
                ledger,
                self.genesis.engine_sha256(),
                anchor,
            )
        })??;
        Ok(registry)
    }

    #[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
    pub(crate) fn operator_metadata_receipt(
        &self,
        canonical_candidate_bytes: &[u8],
    ) -> Result<Option<crate::native_local_node::operator_registry::OperatorMetadataReceipt>> {
        let mut live = self
            .live
            .try_lock()
            .map_err(|_| NativeTrustError::Required)?;
        let Live { trust, clock, .. } = &mut *live;
        let receipt = trust.with_current_operator_anchor(clock, |ledger, anchor| {
            crate::native_local_node::operator_registry::project_metadata_receipt(
                ledger,
                self.genesis.engine_sha256(),
                anchor,
                canonical_candidate_bytes,
            )
        })??;
        Ok(receipt)
    }

    #[cfg(all(
        target_os = "linux",
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate"
    ))]
    pub(crate) fn staking_cut(&self) -> Result<crate::native_staking_public::StakingPublicCut> {
        let mut live = self
            .live
            .try_lock()
            .map_err(|_| NativeTrustError::Required)?;
        let Live { trust, clock, .. } = &mut *live;
        Ok(trust.with_current(
            clock,
            crate::native_staking_public::StakingPublicCut::from_ledger,
        )??)
    }

    #[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
    pub(crate) fn operator_staking_public(
        &self,
        consensus: Id,
        deadline: Instant,
    ) -> Result<
        Option<(
            crate::native_staking_public::StakingPublicRead,
            Option<cec_abci::participation::OperatorParticipation>,
        )>,
    > {
        let mut live = self
            .live
            .try_lock()
            .map_err(|_| NativeTrustError::Required)?;
        let Live {
            trust,
            clock,
            operator_history: (engine, blocks),
        } = &mut *live;
        let query = crate::native_staking_public::StakingPublicQuery::default();
        Ok(trust.with_current_operator_participation(
            clock,
            &self.genesis,
            &self.helper,
            engine,
            blocks,
            consensus,
            deadline,
            |ledger, duty| {
                crate::native_staking_public::project(ledger, &query)
                    .map(|read| read.map(|read| (read, duty)))
            },
        )??)
    }

    /// Reuse the signed replay as the public read owner for this stopped head.
    #[cfg(all(
        target_os = "linux",
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate"
    ))]
    pub(crate) fn read_stopped_staking<T>(
        &self,
        selection: &cec_abci::joint_head::StoppedStakingSelection,
        read: impl FnOnce(&mut cec_abci::client_trust::StoppedStakingInventory<'_>) -> T,
    ) -> Result<Option<T>> {
        let mut live = self
            .live
            .try_lock()
            .map_err(|_| NativeTrustError::Required)?;
        let Live { trust, clock, .. } = &mut *live;
        Ok(trust.with_stopped_staking_inventory(clock, selection, read)?)
    }

    /// Check the latest trusted cut immediately before publication, excluding
    /// renewal until the trusted host finishes the short publication callback.
    #[cfg(all(
        target_os = "linux",
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate"
    ))]
    pub(crate) fn with_staking_cut<T>(
        &self,
        cut: &crate::native_staking_public::StakingPublicCut,
        publish: impl FnOnce() -> T,
    ) -> Result<T> {
        let mut live = self
            .live
            .try_lock()
            .map_err(|_| NativeTrustError::Required)?;
        let Live { trust, clock, .. } = &mut *live;
        let current = trust.with_current(clock, |ledger| {
            crate::native_staking_public::StakingPublicCut::from_ledger(ledger)
        })??;
        if &current != cut {
            return Err(NativeTrustError::Snapshot);
        }
        Ok(publish())
    }
    /// The ordinary DTO cannot supply trusted ledger objects or roots. Bind its
    /// reviewed context/height to this native-owned current replay instead.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn check_ordinary_cut(
        &self,
        cut: &crate::ordinary_balances::OrdinaryBalanceCut,
    ) -> Result<()> {
        self.check_ordinary_context(cut)?;
        let mut live = self.live.lock().map_err(|_| NativeTrustError::Required)?;
        let Live { trust, clock, .. } = &mut *live;
        if !trust.with_current(clock, |ledger| ledger.height() == cut.verified_height)? {
            return Err(NativeTrustError::Snapshot);
        }
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    pub(crate) fn check_presentation_balance_cut(
        &self,
        cut: &crate::ordinary_balances::OrdinaryBalanceCut,
        nam_context: Id,
        checkpoint: &crate::pndr_api::FeeCut,
    ) -> Result<()> {
        if !self.presentation_balance_cut_is_current(cut, nam_context, checkpoint)? {
            return Err(NativeTrustError::Snapshot);
        }
        Ok(())
    }

    /// Distinguish an older managed checkpoint from a conflicting or ahead cut.
    /// A false result carries no spending or current publication authority.
    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    pub(crate) fn presentation_balance_cut_is_current(
        &self,
        cut: &crate::ordinary_balances::OrdinaryBalanceCut,
        nam_context: Id,
        checkpoint: &crate::pndr_api::FeeCut,
    ) -> Result<bool> {
        self.check_ordinary_context(cut)?;
        if nam_context != self.genesis.ledger().descriptor().nam_context().identity()
            || checkpoint.height != cut.verified_height
        {
            return Err(NativeTrustError::Snapshot);
        }
        let mut live = self
            .live
            .try_lock()
            .map_err(|_| NativeTrustError::Required)?;
        match Self::match_current_payment_cut(&mut live, checkpoint, true)? {
            Some(true) => Ok(true),
            None => Ok(false),
            Some(false) => Err(NativeTrustError::Snapshot),
        }
    }

    #[cfg(feature = "pndr-send-candidate")]
    fn check_ordinary_context(
        &self,
        cut: &crate::ordinary_balances::OrdinaryBalanceCut,
    ) -> Result<()> {
        let ledger = self.genesis.ledger();
        let context = ledger.context();
        if cut.network != context.network
            || cut.config != context.config
            || cut.profile != context.profile
            || cut.genesis != ledger.genesis_hash()
        {
            return Err(NativeTrustError::Snapshot);
        }
        Ok(())
    }
    /// Join the resident wallet's fee facts to the independently verified
    /// native public cut before exposing them through the protected selection.
    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    pub(crate) fn check_fee_cut(
        &self,
        fee: &crate::pndr_api::FeeContext,
        checkpoint: &crate::pndr_api::FeeCut,
    ) -> Result<()> {
        if fee.cut.verified_height != checkpoint.height {
            return Err(NativeTrustError::Snapshot);
        }
        let selection = cec_abci::joint_head::Context {
            network: fee.cut.network,
            config: fee.cut.config,
            profile: fee.cut.profile,
            genesis: fee.cut.genesis,
        };
        self.check_payment_cut_context(
            &selection,
            &fee.nam_context_hex,
            &fee.proof_hex,
            &fee.policy_hex,
        )?;
        let mut live = self.live.lock().map_err(|_| NativeTrustError::Required)?;
        if Self::match_current_payment_cut(&mut live, checkpoint, false)? == Some(true) {
            Ok(())
        } else {
            Err(NativeTrustError::Snapshot)
        }
    }
    /// A verified actor cut can remain historical after the current native
    /// cut advances or expires. A conflicting hash at the same height refuses.
    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    pub(crate) fn check_passive_original_cut(
        &self,
        owner: &crate::pndr_api::PassiveOriginalContext,
        checkpoint: &crate::pndr_api::FeeCut,
    ) -> Result<bool> {
        self.check_owner_payment_cut(owner, checkpoint)
    }

    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    pub(crate) fn check_owner_payment_cut(
        &self,
        owner: &crate::pndr_api::OwnerPaymentObservationContext,
        checkpoint: &crate::pndr_api::FeeCut,
    ) -> Result<bool> {
        match self.match_owner_payment_cut(owner, checkpoint, false) {
            Ok(Some(true)) => Ok(true),
            Ok(None) | Err(NativeTrustError::Verification(_)) => Ok(false),
            Ok(Some(false)) => Err(NativeTrustError::Snapshot),
            Err(error) => Err(error),
        }
    }
    /// Compare the selected Home Activity checkpoint with independent trust.
    /// Expiry or an advanced independent cut leaves an authenticated owner
    /// cut historical. A regressed or conflicting cut refuses publication.
    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    pub(crate) fn check_presentation_activity_cut(
        &self,
        owner: &crate::pndr_api::OwnerPaymentObservationContext,
        checkpoint: &crate::pndr_api::FeeCut,
    ) -> Result<bool> {
        match self.match_owner_payment_cut(owner, checkpoint, true) {
            Ok(Some(true)) => Ok(true),
            Ok(None) | Err(NativeTrustError::Verification(ClientTrustError::Expired)) => Ok(false),
            Ok(Some(false)) => Err(NativeTrustError::Snapshot),
            Err(error) => Err(error),
        }
    }

    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    fn match_owner_payment_cut(
        &self,
        owner: &crate::pndr_api::OwnerPaymentObservationContext,
        checkpoint: &crate::pndr_api::FeeCut,
        strict: bool,
    ) -> Result<Option<bool>> {
        self.check_payment_cut_context(
            &owner.selection,
            &owner.nam_context_hex,
            &owner.proof_hex,
            &owner.policy_hex,
        )?;
        // A concurrent trust renewal can own the replay for substantial work.
        // The checked owner cut remains available as historical DATA.
        let mut live = match self.live.try_lock() {
            Ok(live) => live,
            Err(std::sync::TryLockError::WouldBlock) if !strict => return Ok(None),
            Err(_) => return Err(NativeTrustError::Required),
        };
        Self::match_current_payment_cut(&mut live, checkpoint, strict)
    }

    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    fn check_payment_cut_context(
        &self,
        selection: &cec_abci::joint_head::Context,
        nam_context_hex: &str,
        proof_hex: &str,
        policy_hex: &str,
    ) -> Result<()> {
        let genesis = self.genesis.ledger();
        let context = genesis.context();
        let nam = genesis.descriptor().nam_context();
        if selection.network != context.network
            || selection.config != context.config
            || selection.profile != context.profile
            || selection.genesis != genesis.genesis_hash()
            || nam_context_hex != hex::encode(nam.identity())
            || proof_hex != hex::encode(nam.proof)
            || policy_hex != hex::encode(nam.policy)
        {
            return Err(NativeTrustError::Snapshot);
        }
        Ok(())
    }
    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    fn match_current_payment_cut(
        live: &mut Live,
        checkpoint: &crate::pndr_api::FeeCut,
        strict: bool,
    ) -> Result<Option<bool>> {
        let Live { trust, clock, .. } = live;
        Ok(trust.with_current(clock, |ledger| {
            if strict && ledger.height() < checkpoint.height {
                return Some(false);
            }
            (ledger.height() == checkpoint.height).then(|| {
                hex::encode(ledger.state_hash()) == checkpoint.state_hash_hex
                    && ledger.block_context().engine_hash.map(hex::encode)
                        == checkpoint.block_hash_hex
            })
        })?)
    }
    pub(crate) fn renew(
        &self,
        engine: &Path,
        blocks: &Path,
        height: u64,
        deadline: Instant,
    ) -> Result<()> {
        self.renew_guarded(engine, blocks, height, deadline, || true, |select| select())
    }

    pub(crate) fn renew_guarded(
        &self,
        engine: &Path,
        blocks: &Path,
        height: u64,
        deadline: Instant,
        still_current: impl Fn() -> bool,
        commit_current: impl FnOnce(
            &mut dyn FnMut() -> std::result::Result<(), ClientTrustError>,
        ) -> std::result::Result<(), ClientTrustError>,
    ) -> Result<()> {
        if !still_current() {
            return Err(NativeTrustError::Session);
        }
        let mut live = self.live.lock().map_err(|_| NativeTrustError::Required)?;
        let Live { trust, clock, .. } = &mut *live;
        trust
            .renew_guarded(
                &self.genesis,
                &self.helper,
                engine,
                blocks,
                height,
                clock,
                deadline,
                &still_current,
                commit_current,
            )
            .map_err(transition_error)?;
        #[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
        {
            live.operator_history = (engine.to_owned(), blocks.to_owned());
        }
        if still_current() {
            Ok(())
        } else {
            Err(NativeTrustError::Session)
        }
    }
    pub(crate) fn rebootstrap(&self, input: &NativeTrustInput, deadline: Instant) -> Result<()> {
        self.rebootstrap_guarded(input, deadline, || true, |select| select())
    }

    pub(crate) fn rebootstrap_guarded(
        &self,
        input: &NativeTrustInput,
        deadline: Instant,
        still_current: impl Fn() -> bool,
        commit_current: impl FnOnce(
            &mut dyn FnMut() -> std::result::Result<(), ClientTrustError>,
        ) -> std::result::Result<(), ClientTrustError>,
    ) -> Result<()> {
        if input.helper != self.helper || input.guard != self.guard {
            return Err(NativeTrustError::Provisioning);
        }
        let both;
        let ancestors = match (input.ancestor, input.additional_ancestor) {
            (Some(original), Some(additional)) => {
                both = [original, additional];
                both.as_slice()
            }
            (None, Some(_)) => return Err(NativeTrustError::Provisioning),
            (_, None) => input.ancestor.as_slice(),
        };
        let pin = input.pin()?;
        if !still_current() {
            return Err(NativeTrustError::Session);
        }
        let mut live = self.live.lock().map_err(|_| NativeTrustError::Required)?;
        let Live { trust, clock, .. } = &mut *live;
        trust
            .rebootstrap_with_ancestors(
                &self.genesis,
                &self.helper,
                &input.engine,
                &input.blocks,
                pin,
                clock,
                deadline,
                ancestors,
                &still_current,
                commit_current,
            )
            .map_err(transition_error)?;
        #[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
        {
            live.operator_history = (input.engine.clone(), input.blocks.clone());
        }
        if still_current() {
            Ok(())
        } else {
            Err(NativeTrustError::Session)
        }
    }
}

fn transition_error(error: ClientTrustError) -> NativeTrustError {
    match error {
        ClientTrustError::Retired => NativeTrustError::Session,
        error => error.into(),
    }
}

/// Chain-dependent current projections/effects need current trust. Only explicit
/// historical/original lookups, local pause and cleanup may proceed while stale.
pub(crate) fn requires_current(command: &crate::runtime_ipc::TypedRuntimeCommand) -> bool {
    use crate::runtime_ipc::TypedRuntimeCommand as T;
    match command {
        T::Status | T::Stop | T::Pause | T::CommandStatus { .. } => false,
        #[cfg(feature = "pndr-send-candidate")]
        T::Swap {
            operation:
                crate::swap_owner::Command::Timeline { .. }
                | crate::swap_owner::Command::Roster
                | crate::swap_owner::Command::NativeOriginal { .. },
        } => false,
        #[cfg(feature = "pndr-send-candidate")]
        T::ContactPayment {
            operation:
                crate::pndr_api::Command::Query { .. }
                | crate::pndr_api::Command::RepeatRecipient { .. }
                | crate::pndr_api::Command::ObserveOriginal { .. }
                | crate::pndr_api::Command::Activity { .. }
                | crate::pndr_api::Command::PassiveActivity { .. }
                | crate::pndr_api::Command::IncomingActivity { .. }
                | crate::pndr_api::Command::FixedRequestHistory { .. }
                | crate::pndr_api::Command::RequestOriginal { .. }
                | crate::pndr_api::Command::IssuerRequestOriginal { .. },
        } => false,
        #[cfg(feature = "pndr-send-candidate")]
        T::RecoveredOperationReview { .. } | T::ControlCancel { .. } | T::SnapshotCancel { .. } => {
            false
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        T::Staking {
            operation:
                crate::dpos_owner::Command::LookupDeposit { .. }
                | crate::dpos_owner::Command::LookupAdopt { .. }
                | crate::dpos_owner::Command::LookupPreparation { .. }
                | crate::dpos_owner::Command::LookupConfirmation { .. }
                | crate::dpos_owner::Command::LookupPlan { .. },
        } => false,
        _ => true,
    }
}

/// Pin-path enrollment is only a configuration binding, never a second trust
/// database. The sole accepted fork/time facts remain in ClientGuardFiles.
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) fn provision_native_chain(
    authority: &Arc<crate::interactive_authority::InteractiveAuthority>,
    session: &crate::interactive_authority::Session,
    directory: &Path,
    restored: bool,
    genesis: Arc<ApplicationGenesis>,
    input: &NativeTrustInput,
    deadline: Instant,
) -> Result<()> {
    authority
        .check_session(session)
        .map_err(|_| NativeTrustError::Session)?;
    if authority
        .chain_trust()
        .map_err(|_| NativeTrustError::Session)?
        .is_some()
    {
        return Err(NativeTrustError::Required); // use renew/rebootstrap, preserving facts
    }
    let ledger = genesis.ledger();
    let mut binding = serde_json::json!({
        "schema":"cec-b06-native-trust-path-v1", "guard":input.guard,
        "engine":hex::encode(genesis.engine_sha256()),
        "genesis":hex::encode(ledger.genesis_hash()),
        "network":hex::encode(ledger.context().network),
        "config":hex::encode(ledger.context().config),
        "profile":hex::encode(ledger.context().profile),
    });
    if let Some((height, hash)) = input.ancestor {
        binding["ancestor"] = serde_json::json!({"height":height, "hash":hex::encode(hash)});
    }
    let binding = serde_json::to_vec(&binding).map_err(|_| NativeTrustError::Provisioning)?;
    let path = directory.join("chain-trust-binding");
    match input.mode {
        GuardMode::Create => {
            if restored {
                return Err(NativeTrustError::Provisioning);
            }
            // Validate without mutating enrollment. The exclusive guard itself
            // is created only after full verification. Existing enrollment,
            // including a missing guard, cannot become another Create.
            if std::fs::symlink_metadata(&path).is_ok() {
                return Err(NativeTrustError::Provisioning);
            }
        }
        GuardMode::Open | GuardMode::Recover => {
            match std::fs::symlink_metadata(&path) {
                Err(error) if restored && error.kind() == std::io::ErrorKind::NotFound => {
                    // Destination custody may have no local path binding, but
                    // only Open/Recover of surviving independent continuity is
                    // permitted. Verify it before enrolling the destination.
                }
                _ => {
                    let saved = crate::secret_store::read_private(&path, 4096)
                        .map_err(|_| NativeTrustError::Provisioning)?;
                    if saved != binding {
                        return Err(NativeTrustError::Provisioning);
                    }
                }
            }
        }
    }
    let chain = NativeChainTrust::bootstrap(genesis, input, deadline)?;
    if input.mode == GuardMode::Create || restored && !path.exists() {
        crate::secret_store::write_new_sync(&path, &binding)
            .map_err(|_| NativeTrustError::Provisioning)?;
    }
    authority
        .install_chain(session, chain)
        .map_err(|_| NativeTrustError::Session)
}
