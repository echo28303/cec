//! Retained DATA constrains freshly verified P8 authority; it never restores it.
use super::{guard_store::ClientGuardFiles, *};

const RECORD_SCHEMA: &str = "cec-s07-client-continuity-record-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardMode {
    Create,
    Open,
    Recover,
}

/// No authority constructor consumes this decoded record. Only exact facts are
/// compared to a new private verifier result. Expiry is deliberately not stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    schema: String,
    revision: u64,
    identity: ChainIdentity,
    anchor_height: u64,
    anchor_hash: Id,
    anchor_time: ConsensusTime,
    state_height: u64,
    state_hash: Id,
    time_floor: ConsensusTime,
}
impl Record {
    fn validate(&self, identity: &ChainIdentity) -> Result<()> {
        if self.schema != RECORD_SCHEMA
            || self.revision == 0
            || self.anchor_height < 2
            || self.anchor_height > i64::MAX as u64
            || self.state_height.checked_add(1) != Some(self.anchor_height)
        {
            return Err(ClientGuardError::Corrupt.into());
        }
        if &self.identity != identity {
            return Err(ClientTrustError::Context);
        }
        checked_time(self.anchor_time).map_err(|_| ClientGuardError::Corrupt)?;
        checked_time(self.time_floor).map_err(|_| ClientGuardError::Corrupt)?;
        checked_time(ConsensusTime {
            seconds: self
                .anchor_time
                .seconds
                .checked_add(TRUST_SECONDS)
                .ok_or(ClientGuardError::Corrupt)?,
            nanos: self.anchor_time.nanos,
        })
        .map_err(|_| ClientGuardError::Corrupt)?;
        if self.time_floor < self.anchor_time {
            return Err(ClientGuardError::Corrupt.into());
        }
        Ok(())
    }
    fn decode(raw: &[u8], identity: &ChainIdentity) -> Result<Self> {
        if raw.len() > super::guard_store::MAX_PAYLOAD_BYTES {
            return Err(ClientGuardError::Limit.into());
        }
        let record: Self = serde_json::from_slice(raw).map_err(|_| ClientGuardError::Corrupt)?;
        record.validate(identity)?;
        if record.encode()?.as_slice() != raw {
            return Err(ClientGuardError::Corrupt.into());
        }
        Ok(record)
    }
    fn encode(&self) -> Result<Vec<u8>> {
        let raw = serde_json::to_vec(self).map_err(|_| ClientGuardError::Corrupt)?;
        if raw.len() > super::guard_store::MAX_PAYLOAD_BYTES {
            return Err(ClientGuardError::Limit.into());
        }
        Ok(raw)
    }
    fn from_trust(trust: &ClientTrust, revision: u64, floor: ConsensusTime) -> Result<Self> {
        let record = Self {
            schema: RECORD_SCHEMA.into(),
            revision,
            identity: trust.identity.clone(),
            anchor_height: trust.anchor.height,
            anchor_hash: trust.anchor.hash,
            anchor_time: trust.anchor.time,
            state_height: trust.replay.ledger().height(),
            state_hash: trust.replay.ledger().state_hash(),
            time_floor: floor,
        };
        record.validate(&trust.identity)?;
        Ok(record)
    }
    fn next_revision(&self) -> Result<u64> {
        self.revision
            .checked_add(1)
            .ok_or_else(|| ClientGuardError::Limit.into())
    }
    fn same_facts(&self, other: &Self) -> bool {
        self.identity == other.identity
            && self.anchor_height == other.anchor_height
            && self.anchor_hash == other.anchor_hash
            && self.anchor_time == other.anchor_time
            && self.state_height == other.state_height
            && self.state_hash == other.state_hash
    }
    /// State hash covers the complete old F state, including its tree root.
    /// Public BlockEvidence/report values never enter this private function.
    fn enforce(
        &self,
        identity: &ChainIdentity,
        replay: &VerifiedReplay,
        anchor: Anchor,
    ) -> Result<()> {
        self.validate(identity)?;
        if anchor.height < self.anchor_height {
            return Err(ClientTrustError::Pin);
        }
        if anchor.height == self.anchor_height {
            if anchor.hash != self.anchor_hash
                || anchor.time != self.anchor_time
                || replay.ledger().height() != self.state_height
                || replay.ledger().state_hash() != self.state_hash
            {
                return Err(ClientTrustError::Pin);
            }
        } else {
            let earlier = replay.checkpoint(self.anchor_height)?;
            let state = replay.checkpoint(self.state_height)?;
            if earlier.0 != self.anchor_hash
                || earlier.1 != Some(self.anchor_time)
                || state.2 != self.state_hash
            {
                return Err(ClientTrustError::Pin);
            }
        }
        Ok(())
    }
    fn check_pending(&self, pending: &Self) -> Result<()> {
        if pending.identity != self.identity
            || pending.time_floor < self.time_floor
            || pending.anchor_height < self.anchor_height
        {
            return Err(ClientGuardError::Corrupt.into());
        }
        // Exact already-selected staged bytes are a retry, not another revision.
        if self == pending {
            return Ok(());
        }
        if pending.revision != self.next_revision()? {
            return Err(ClientGuardError::Corrupt.into());
        }
        if pending.anchor_height == self.anchor_height && !self.same_facts(pending) {
            return Err(ClientGuardError::Corrupt.into());
        }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
pub(super) struct ContinuityReceipt {
    schema: &'static str,
    revision: u64,
    durable_time_floor: ConsensusTime,
}

/// Retain valid sampled progress for a completed refusal. A transient final
/// success sample is deliberately not claimed durable; its report uses committed C.
struct FloorClock<'a, C: ClientClock> {
    source: &'a mut C,
    floor: Option<ConsensusTime>,
    high: Option<ConsensusTime>,
}
impl<C: ClientClock> ClientClock for FloorClock<'_, C> {
    fn now(&mut self) -> Result<ConsensusTime> {
        let now = checked_time(self.source.now()?)?;
        if self.floor.is_some_and(|t| now < t) || self.high.is_some_and(|t| now < t) {
            return Err(ClientTrustError::ClockRollback);
        }
        self.high = Some(now);
        Ok(now)
    }
}
fn retain_clock(
    files: &mut ClientGuardFiles,
    selected: &mut Record,
    high: Option<ConsensusTime>,
) -> Result<()> {
    if let Some(time) = high {
        if time > selected.time_floor {
            let mut next = selected.clone();
            next.revision = selected.next_revision()?;
            next.time_floor = time;
            files.select(&next.encode()?)?;
            *selected = next;
        } else {
            // Re-entry can follow a selection whose directory sync was
            // uncertain. Equal floor still needs a durable acknowledgment;
            // with no stage this only resyncs the identical selected bytes.
            files.recover_exact(&selected.encode()?)?;
        }
    }
    Ok(())
}

fn require_fresh_path(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(ClientGuardError::Existing.into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ClientGuardError::Io(error).into()),
    }
}
fn refuse<T>(
    files: &mut ClientGuardFiles,
    selected: &mut Record,
    high: Option<ConsensusTime>,
    error: ClientTrustError,
) -> Result<T> {
    // A storage failure takes precedence over promising durable refusal progress.
    retain_clock(files, selected, high)?;
    Err(error)
}

/// Each call opens fresh ownership, requires an independent pin and internally
/// verifies native history. No guard bytes instantiate ClientTrust or a report.
pub fn guarded_observe(
    genesis: &ApplicationGenesis,
    helper: &Path,
    engine: &Path,
    blocks: &Path,
    pin: IndependentHeaderPin,
    clock: &mut impl ClientClock,
    deadline: Instant,
    guard_path: &Path,
    mode: GuardMode,
) -> Result<CurrentObservation> {
    open_guarded(
        ClientTrustProfile::S07,
        genesis,
        helper,
        engine,
        blocks,
        pin,
        clock,
        deadline,
        guard_path,
        mode,
        &[],
    )
    .map(|(_, report)| report)
}

/// Live sealed replay and the existing sole continuity-file ownership. A decoded
/// record or backup cannot create this object. Ordinary reopening must verify an
/// independently selected pin again; a missing/corrupt guard never becomes Create.
pub struct GuardedClientTrust {
    files: ClientGuardFiles,
    selected: Record,
    trust: ClientTrust,
}
impl GuardedClientTrust {
    pub fn bootstrap(
        profile: ClientTrustProfile,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        pin: IndependentHeaderPin,
        clock: &mut impl ClientClock,
        deadline: Instant,
        guard_path: &Path,
        mode: GuardMode,
    ) -> Result<Self> {
        open_guarded(
            profile, genesis, helper, engine, blocks, pin, clock, deadline, guard_path, mode, &[],
        )
        .map(|(trust, _)| trust)
    }

    /// Require a previously independently authenticated header in the same
    /// verified prefix as the later current pin. Check before any guard writes.
    pub fn bootstrap_with_ancestor(
        profile: ClientTrustProfile,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        pin: IndependentHeaderPin,
        clock: &mut impl ClientClock,
        deadline: Instant,
        guard_path: &Path,
        mode: GuardMode,
        ancestor: (u64, Id),
    ) -> Result<Self> {
        open_guarded(
            profile,
            genesis,
            helper,
            engine,
            blocks,
            pin,
            clock,
            deadline,
            guard_path,
            mode,
            &[ancestor],
        )
        .map(|(trust, _)| trust)
    }

    /// Both independently selected ancestors must be in ascending order and
    /// below the same verified current pin before committing any guard facts.
    pub fn bootstrap_with_ancestors(
        profile: ClientTrustProfile,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        pin: IndependentHeaderPin,
        clock: &mut impl ClientClock,
        deadline: Instant,
        guard_path: &Path,
        mode: GuardMode,
        ancestors: [(u64, Id); 2],
    ) -> Result<Self> {
        open_guarded(
            profile, genesis, helper, engine, blocks, pin, clock, deadline, guard_path, mode,
            &ancestors,
        )
        .map(|(trust, _)| trust)
    }

    /// Compare the full authenticated context without exporting a constructor or
    /// a cached permission. Freshness still belongs to observe/with_current.
    pub fn matches_genesis(&self, genesis: &ApplicationGenesis) -> Result<()> {
        self.trust.same_context(genesis)
    }

    /// Recheck the live verifier-owned state and commit sampled wall-time
    /// progress before returning current DATA. Every refusal also retains valid
    /// sampled progress. File replacement/uncertain selection remains guarded.
    pub fn observe(&mut self, clock: &mut impl ClientClock) -> Result<CurrentObservation> {
        let mut monitored = FloorClock {
            source: clock,
            floor: Some(self.selected.time_floor),
            high: None,
        };
        let mut report = match self.trust.observe(&mut monitored) {
            Ok(report) => report,
            Err(error) => {
                return refuse(&mut self.files, &mut self.selected, monitored.high, error);
            }
        };
        self.commit_trust(report.evaluated_at)?;
        // Durability itself may cross expiry. No current result escapes without
        // this final live check; valid refusal-time progress is kept on failure.
        if let Err(error) = self.trust.observe(&mut monitored) {
            return refuse(&mut self.files, &mut self.selected, monitored.high, error);
        }
        report.continuity = Some(self.receipt());
        Ok(report)
    }

    /// Read the exact verified F snapshot, checking freshness and durable floors
    /// before and after the projection. This is for read/projection and binding:
    /// returning DATA grants no reusable spending permission, and callers must
    /// independently recheck their actual asynchronous dispatch boundary.
    pub fn with_current<T>(
        &mut self,
        clock: &mut impl ClientClock,
        read: impl FnOnce(&cec_ledger::Ledger) -> T,
    ) -> Result<T> {
        self.observe(clock)?;
        let data = read(self.trust.replay.ledger());
        self.observe(clock)?;
        Ok(data)
    }

    /// Read the signed native successor of the verified ledger cut in the
    /// same freshness and continuity scope as the ledger projection.
    pub fn with_current_operator_anchor<T>(
        &mut self,
        clock: &mut impl ClientClock,
        read: impl FnOnce(&cec_ledger::Ledger, OperatorSignedSuccessor) -> T,
    ) -> Result<T> {
        if self.trust.profile != ClientTrustProfile::DposS01Candidate {
            return Err(ClientTrustError::Context);
        }
        self.observe(clock)?;
        let anchor = self.trust.anchor;
        let data = read(
            self.trust.replay.ledger(),
            OperatorSignedSuccessor {
                height: anchor.height,
                hash: anchor.hash,
                state: anchor.state,
                registry_unchanged: anchor.operator_registry_unchanged,
            },
        );
        self.observe(clock)?;
        Ok(data)
    }

    /// The S12 operator may read one authenticated duty at the same public
    /// cut as its registry. A missing duty source leaves ordinary verified
    /// staking DATA available. The currentness barrier applies to both.
    #[allow(clippy::too_many_arguments)]
    pub fn with_current_operator_participation<T>(
        &mut self,
        clock: &mut impl ClientClock,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        consensus: Id,
        deadline: Instant,
        read: impl FnOnce(&cec_ledger::Ledger, Option<crate::participation::OperatorParticipation>) -> T,
    ) -> Result<T> {
        self.observe(clock)?;
        let duty = self
            .trust
            .operator_participation(genesis, helper, engine, blocks, consensus, deadline)
            .ok();
        let data = read(self.trust.replay.ledger(), duty);
        self.observe(clock)?;
        Ok(data)
    }

    /// Read the current signed S01 replay under the stopped wallet selection.
    /// A different tip for the same chain leaves the owner cut unavailable.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn with_stopped_staking_inventory<T>(
        &mut self,
        clock: &mut impl ClientClock,
        selection: &crate::joint_head::StoppedStakingSelection,
        read: impl FnOnce(&mut StoppedStakingInventory<'_>) -> T,
    ) -> Result<Option<T>> {
        if self.trust.profile != ClientTrustProfile::DposS01Candidate {
            return Err(ClientTrustError::Context);
        }
        self.observe(clock)?;
        selection
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        let data = StoppedStakingInventory::from_current(&self.trust.replay, selection)?
            .map(|mut view| read(&mut view));
        self.observe(clock)?;
        selection
            .check_current()
            .map_err(|_| ReplayError::ProtectedState)?;
        Ok(data)
    }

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
        self.renew_guarded(
            genesis,
            helper,
            engine,
            blocks,
            header_height,
            clock,
            deadline,
            || true,
            |select| select(),
        )
    }

    pub fn renew_guarded(
        &mut self,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        header_height: u64,
        clock: &mut impl ClientClock,
        deadline: Instant,
        still_current: impl FnOnce() -> bool,
        commit_current: impl FnOnce(&mut dyn FnMut() -> Result<()>) -> Result<()>,
    ) -> Result<()> {
        self.select_candidate(
            clock,
            still_current,
            commit_current,
            true,
            |trust, monitored| {
                trust.renew_candidate(
                    genesis,
                    helper,
                    engine,
                    blocks,
                    header_height,
                    monitored,
                    deadline,
                )
            },
        )
    }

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
        self.rebootstrap_with_ancestors(
            genesis,
            helper,
            engine,
            blocks,
            pin,
            clock,
            deadline,
            &[],
            || true,
            |select| select(),
        )
    }

    /// Check installed history requirements and the owning acquisition before
    /// selecting a freshly verified anchor in the held continuity guard.
    pub fn rebootstrap_with_ancestors(
        &mut self,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        pin: IndependentHeaderPin,
        clock: &mut impl ClientClock,
        deadline: Instant,
        ancestors: &[(u64, Id)],
        still_current: impl FnOnce() -> bool,
        commit_current: impl FnOnce(&mut dyn FnMut() -> Result<()>) -> Result<()>,
    ) -> Result<()> {
        self.select_candidate(
            clock,
            still_current,
            commit_current,
            false,
            |trust, monitored| {
                let candidate = trust.rebootstrap_candidate(
                    genesis, helper, engine, blocks, pin, monitored, deadline,
                )?;
                require_ancestors(&candidate.replay, candidate.anchor, ancestors)?;
                Ok(candidate)
            },
        )
    }

    fn select_candidate<C: ClientClock>(
        &mut self,
        clock: &mut C,
        still_current: impl FnOnce() -> bool,
        commit_current: impl FnOnce(&mut dyn FnMut() -> Result<()>) -> Result<()>,
        require_old_current: bool,
        verify: impl FnOnce(&mut ClientTrust, &mut FloorClock<'_, C>) -> Result<ClientTrust>,
    ) -> Result<()> {
        let mut monitored = FloorClock {
            source: clock,
            floor: Some(self.selected.time_floor),
            high: None,
        };
        let result = (|| {
            let mut candidate = verify(&mut self.trust, &mut monitored)?;
            self.selected
                .enforce(&candidate.identity, &candidate.replay, candidate.anchor)?;
            if !still_current() {
                return Err(ClientTrustError::Retired);
            }
            let now = candidate.read_clock(&mut monitored)?;
            if require_old_current {
                self.trust.anchor.usable(now)?;
            }
            candidate.anchor.usable(now)?;
            let record = Record::from_trust(&candidate, self.selected.next_revision()?, now)?;
            Ok((candidate, record))
        })();
        let (mut candidate, record) = match result {
            Ok(value) => value,
            Err(error) => {
                return refuse(&mut self.files, &mut self.selected, monitored.high, error);
            }
        };
        let raw = record.encode()?;
        self.files.stage_candidate(&raw)?;
        let mut entered = false;
        let mut selection_checked = false;
        let mut renamed = false;
        // Prepare and synchronize the stage outside lifecycle admission. The
        // owning workspace and session protect the freshness sample and rename.
        let result = commit_current(&mut || {
            if std::mem::replace(&mut entered, true) {
                return Err(ClientTrustError::Retired);
            }
            self.files.check_candidate_current(&raw)?;
            selection_checked = true;
            let now = candidate.read_clock(&mut monitored)?;
            if require_old_current {
                self.trust.anchor.usable(now)?;
            }
            candidate.anchor.usable(now)?;
            selection_checked = false;
            self.files.rename_candidate()?;
            renamed = true;
            Ok(())
        });
        if !renamed {
            let error = result.err().unwrap_or(ClientTrustError::Retired);
            if !entered || selection_checked {
                // No rename was attempted and the exact stage is still ours.
                self.files.discard_candidate(&raw)?;
                return refuse(&mut self.files, &mut self.selected, monitored.high, error);
            }
            // A storage error preserves the exact recovery state and poisons
            // the live handle. Do not reinterpret it as a clean refusal.
            return Err(error);
        }
        self.files.confirm_candidate(&raw)?;
        self.selected = record;
        self.trust = candidate;
        if let Err(error) = result {
            return refuse(&mut self.files, &mut self.selected, monitored.high, error);
        }
        self.observe(monitored.source).map(|_| ())
    }

    fn receipt(&self) -> ContinuityReceipt {
        ContinuityReceipt {
            schema: "cec-s07-client-continuity-v1",
            revision: self.selected.revision,
            durable_time_floor: self.selected.time_floor,
        }
    }
    fn commit_trust(&mut self, floor: ConsensusTime) -> Result<()> {
        let next = Record::from_trust(&self.trust, self.selected.next_revision()?, floor)?;
        self.select_record(next)
    }
    fn select_record(&mut self, next: Record) -> Result<()> {
        // Equal facts/time still validate the named files and resync a prior
        // uncertain acknowledgment; avoid a new revision/fsync on every read.
        if self.selected.same_facts(&next) && self.selected.time_floor == next.time_floor {
            self.files.recover_exact(&self.selected.encode()?)?;
        } else {
            self.files.select(&next.encode()?)?;
            self.selected = next;
        }
        Ok(())
    }
}

fn open_guarded(
    profile: ClientTrustProfile,
    genesis: &ApplicationGenesis,
    helper: &Path,
    engine: &Path,
    blocks: &Path,
    pin: IndependentHeaderPin,
    clock: &mut impl ClientClock,
    deadline: Instant,
    guard_path: &Path,
    mode: GuardMode,
    ancestors: &[(u64, Id)],
) -> Result<(GuardedClientTrust, CurrentObservation)> {
    let identity = ChainIdentity::from_genesis_for(genesis, profile)?;
    if mode == GuardMode::Create {
        // An existing instance belongs to open/recovery, including its clock
        // frontier. Refuse create before sampling any time for that instance.
        require_fresh_path(guard_path)?;
        let mut monitored = FloorClock {
            source: clock,
            floor: None,
            high: None,
        };
        let verified: Result<(ClientTrust, CurrentObservation, Record)> = (|| {
            let mut trust = ClientTrust::bootstrap_profile(
                profile,
                genesis,
                helper,
                engine,
                blocks,
                pin,
                &mut monitored,
                deadline,
            )?;
            require_ancestors(&trust.replay, trust.anchor, ancestors)?;
            let report = trust.observe(&mut monitored)?;
            let record = Record::from_trust(&trust, 1, report.evaluated_at)?;
            Ok((trust, report, record))
        })();
        let (trust, report, record) = match verified {
            Ok(value) => value,
            Err(error) => {
                // If another creator won while verification ran, report the
                // existing-instance boundary rather than a completed trust
                // refusal whose clock was never committed to that instance.
                require_fresh_path(guard_path)?;
                return Err(error);
            }
        };
        // Exclusive creation follows all independent verification and P8 checks.
        let files = ClientGuardFiles::create(guard_path, &record.encode()?)?;
        return finish(files, record, trust, report, &mut monitored);
    }

    let mut files = ClientGuardFiles::open(guard_path)?;
    let retained = files
        .selected()
        .map(|raw| Record::decode(raw, &identity))
        .transpose()?;
    let staged = files
        .pending()
        .map(|raw| Record::decode(raw, &identity))
        .transpose()?;
    if let (Some(old), Some(pending)) = (&retained, &staged) {
        old.check_pending(pending)?;
    }
    if staged.is_some() && mode != GuardMode::Recover {
        return Err(ClientGuardError::Recovery.into());
    }
    if retained.is_none() && staged.is_none() {
        return Err(ClientGuardError::Missing.into());
    }
    if retained.is_none() && staged.as_ref().is_some_and(|r| r.revision != 1) {
        return Err(ClientGuardError::Corrupt.into());
    }
    let floor = staged
        .as_ref()
        .map(|r| r.time_floor)
        .into_iter()
        .chain(retained.as_ref().map(|r| r.time_floor))
        .max();
    let mut monitored = FloorClock {
        source: clock,
        floor,
        high: None,
    };

    let (mut selected, mut trust) = if mode == GuardMode::Recover && staged.is_some() {
        let exact = staged
            .as_ref()
            .or(retained.as_ref())
            .ok_or(ClientGuardError::Missing)?;
        if pin.identity != identity
            || pin.header_height != exact.anchor_height
            || pin.header_hash != exact.anchor_hash
        {
            return Err(ClientGuardError::Recovery.into());
        }
        let before = monitored.now()?;
        // Historical verification can resolve exact staged constraint bytes even
        // after expiry. It cannot grant current authority: finish_bootstrap and
        // observe still enforce every P8 freshness check after durable recovery.
        let verified =
            ClientTrust::verify_pin(profile, genesis, helper, engine, blocks, &pin, deadline);
        let (replay, anchor) = match verified {
            Ok(value) => value,
            Err(_) => return Err(ClientGuardError::Uncertain.into()),
        };
        require_ancestors(&replay, anchor, ancestors)?;
        if exact.enforce(&identity, &replay, anchor).is_err()
            || retained
                .as_ref()
                .is_some_and(|old| old.enforce(&identity, &replay, anchor).is_err())
        {
            return Err(ClientGuardError::Uncertain.into());
        }
        let mut selected = exact.clone();
        files.recover_exact(&selected.encode()?)?;
        let result = ClientTrust::finish_bootstrap(
            profile,
            identity,
            replay,
            anchor,
            before,
            &mut monitored,
        );
        let trust = match result {
            Ok(value) => value,
            Err(error) => return refuse(&mut files, &mut selected, monitored.high, error),
        };
        (selected, trust)
    } else {
        let mut selected = retained.ok_or(ClientGuardError::Missing)?;
        if mode == GuardMode::Recover
            && (pin.identity != identity
                || pin.header_height != selected.anchor_height
                || pin.header_hash != selected.anchor_hash)
        {
            return Err(ClientGuardError::Recovery.into());
        }
        // With no actual stage, exact recovery is a normal fresh verification
        // attempt. Its failures retain valid clock progress like normal open.
        let result = if !ancestors.is_empty() {
            // Every independently selected ancestor must be verified before
            // advancing any durable fact, including the clock floor. Once
            // proved, preserve valid clock progress even on freshness refusal.
            if pin.identity != identity {
                return Err(ClientTrustError::Context);
            }
            let before = monitored.now()?;
            let (replay, anchor) =
                ClientTrust::verify_pin(profile, genesis, helper, engine, blocks, &pin, deadline)?;
            require_ancestors(&replay, anchor, ancestors)?;
            ClientTrust::finish_bootstrap(
                profile,
                identity.clone(),
                replay,
                anchor,
                before,
                &mut monitored,
            )
        } else {
            ClientTrust::bootstrap_profile(
                profile,
                genesis,
                helper,
                engine,
                blocks,
                pin,
                &mut monitored,
                deadline,
            )
        };
        let trust = match result {
            Ok(value) => value,
            Err(error) => return refuse(&mut files, &mut selected, monitored.high, error),
        };
        if let Err(error) = selected.enforce(&identity, &trust.replay, trust.anchor) {
            return refuse(&mut files, &mut selected, monitored.high, error);
        }
        (selected, trust)
    };
    let report = match trust.observe(&mut monitored) {
        Ok(value) => value,
        Err(error) => return refuse(&mut files, &mut selected, monitored.high, error),
    };
    let next = Record::from_trust(&trust, selected.next_revision()?, report.evaluated_at)?;
    files.select(&next.encode()?)?;
    finish(files, next, trust, report, &mut monitored)
}

fn require_ancestors(
    replay: &VerifiedReplay,
    anchor: Anchor,
    ancestors: &[(u64, Id)],
) -> Result<()> {
    let mut previous = 0;
    for &(height, hash) in ancestors {
        if height <= previous
            || height >= anchor.height
            || hash == [0; 32]
            || replay.checkpoint(height)?.0 != hash
        {
            return Err(ClientTrustError::Pin);
        }
        previous = height;
    }
    Ok(())
}

fn finish<C: ClientClock>(
    mut files: ClientGuardFiles,
    mut selected: Record,
    mut trust: ClientTrust,
    mut report: CurrentObservation,
    clock: &mut FloorClock<'_, C>,
) -> Result<(GuardedClientTrust, CurrentObservation)> {
    // One transient check after durability. Its successful time is not the
    // reported/committed evaluation C and does not trigger another fsync loop.
    if let Err(error) = trust.observe(clock) {
        return refuse(&mut files, &mut selected, clock.high, error);
    }
    report.continuity = Some(ContinuityReceipt {
        schema: "cec-s07-client-continuity-v1",
        revision: selected.revision,
        durable_time_floor: selected.time_floor,
    });
    Ok((
        GuardedClientTrust {
            files,
            selected,
            trust,
        },
        report,
    ))
}

#[cfg(test)]
#[path = "client_continuity_tests.rs"]
mod tests;
