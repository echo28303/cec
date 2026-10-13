//! Single-owner scheduling for the disabled public candidate. The driver is the
//! authenticated engine/adapter boundary: this module schedules recovery only,
//! and neither treats missing evidence as absence nor authorizes an ETH send.
use crate::Hash;
pub type Address = [u8; 20];
use crate::{
    Error, Result,
    public_store::{
        PublicJournal, PublicRecord, RoleLease, SharedRoleBudget, Update, Usage, Watermark,
        WriteClass,
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    fs::{self},
    path::Path,
};

pub const NORMAL_POLL: u64 = 30;
pub const URGENT_POLL: u64 = 5;
pub const URGENT_WINDOW: u64 = 1800;
pub const HEARTBEAT_MAX: u64 = 60;
pub const PAGE_HEADERS: u16 = 256;
pub const JOB_HEADERS: u16 = 2048;
pub const RECOVERY_ALLOWANCE: u64 = 7200;
pub const ARCHIVE_OFFLINE_WINDOW: u64 = 86400;
const BACKOFF: [u64; 5] = [5, 10, 20, 30, 60];
const RESTART_BACKOFF: [u64; 5] = [1, 2, 5, 10, 30];

/// Every process operating this account (including one-shot manual commands)
/// must acquire this same lease, before opening its independently leased store.
/// Retain the file on drop: unlinking a locked inode would allow split ownership.
pub struct AccountLease {
    ownership: RoleLease,
    pub chain: u64,
    pub address: Address,
}
impl AccountLease {
    pub fn acquire(directory: &Path, chain: u64, address: Address) -> Result<Self> {
        let md = fs::symlink_metadata(directory).map_err(|_| Error::Io)?;
        if !md.is_dir() || md.file_type().is_symlink() || md.permissions().mode() & 0o077 != 0 {
            return Err(Error::Permissions);
        }
        let ownership = RoleLease::acquire(chain, address)?;
        Ok(Self {
            ownership,
            chain,
            address,
        })
    }
    pub fn from_role_lease(directory: &Path, ownership: RoleLease) -> Result<Self> {
        let md = fs::symlink_metadata(directory).map_err(|_| Error::Io)?;
        if !md.is_dir() || md.file_type().is_symlink() || md.permissions().mode() & 0o077 != 0 {
            return Err(Error::Permissions);
        }
        Ok(Self {
            chain: ownership.chain(),
            address: ownership.address(),
            ownership,
        })
    }
    pub fn role_lease(&self) -> RoleLease {
        self.ownership.clone()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EthIntentKind {
    Fund,
    Claim,
    Refund,
    Withdraw,
}
/// No funding or private claim variant exists in the scheduler's action set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RecoveryAction {
    RefundCec,
    RefundEth,
    ClaimCecPublic,
    ClaimEthPublic,
    WithdrawBeneficiary {
        destination: Address,
    },
    Replace {
        original: EthIntentKind,
        previous: Hash,
        new_total_fee: u128,
    },
    RetireNonce {
        original: EthIntentKind,
        lineage: Hash,
    },
}
impl RecoveryAction {
    fn is_cec(&self) -> bool {
        matches!(self, Self::RefundCec | Self::ClaimCecPublic)
    }
    fn needs_public_secret(&self) -> bool {
        matches!(
            self,
            Self::ClaimCecPublic
                | Self::ClaimEthPublic
                | Self::Replace {
                    original: EthIntentKind::Claim,
                    ..
                }
                | Self::RetireNonce {
                    original: EthIntentKind::Claim,
                    ..
                }
        )
    }
}

/// Persist with accepted terms. Its digest is bound into every operation;
/// changing a permission/destination creates a different authorization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPlan {
    pub swap: Hash,
    pub agreement_digest: Hash,
    pub policy_digest: Hash,
    pub chain: u64,
    pub account: Address,
    pub beneficiary: Address,
    pub cec_refund: bool,
    pub eth_refund: bool,
    pub public_protective_claims: bool,
    pub beneficiary_withdrawal: bool,
    pub bounded_replacements: bool,
    pub exact_nonce_retirement: bool,
}
impl RecoveryPlan {
    pub fn digest(&self) -> Result<Hash> {
        if self.swap == [0; 32]
            || self.agreement_digest == [0; 32]
            || self.policy_digest == [0; 32]
            || self.chain != 11155111
            || self.account == [0; 20]
            || self.beneficiary == [0; 20]
        {
            return Err(Error::Terms);
        }
        let bytes = serde_json::to_vec(self).map_err(|_| Error::Terms)?;
        let mut h = Sha256::new();
        h.update(b"CEC-ETH-PUBLIC-RECOVERY-PLAN-v1\0");
        h.update(bytes);
        Ok(h.finalize().into())
    }
    fn allows(&self, a: &RecoveryAction) -> bool {
        match a {
            RecoveryAction::RefundCec => self.cec_refund,
            RecoveryAction::RefundEth => self.eth_refund,
            RecoveryAction::ClaimCecPublic | RecoveryAction::ClaimEthPublic => {
                self.public_protective_claims
            }
            RecoveryAction::WithdrawBeneficiary { destination } => {
                self.beneficiary_withdrawal && *destination == self.beneficiary
            }
            RecoveryAction::Replace { .. } => self.bounded_replacements,
            RecoveryAction::RetireNonce { .. } => self.exact_nonce_retirement,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryCandidate {
    pub action: RecoveryAction,
    /// Exact engine operation/effect lineage, never a new id on every poll.
    pub operation_key: Hash,
    pub evidence_digest: Hash,
    pub permit_expires_at: u64,
    /// Checked by the authenticated adapter/engine, independently per chain.
    pub direct_evidence_sufficient: bool,
    pub independently_public_secret: bool,
    pub finalized_funding_expired: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduledIntent {
    pub id: Hash,
    pub plan_digest: Hash,
    pub swap: Hash,
    pub candidate: RecoveryCandidate,
}
impl ScheduledIntent {
    fn new(plan: &RecoveryPlan, c: RecoveryCandidate) -> Result<Self> {
        let plan_digest = plan.digest()?;
        // Evidence/expiry can refresh after a crash; the operation identity must
        // not. Binding action and lineage prevents payload changes under an id.
        let mut h = Sha256::new();
        h.update(b"CEC-ETH-PUBLIC-SCHEDULED-INTENT-v1\0");
        h.update(plan_digest);
        h.update(c.operation_key);
        h.update(serde_json::to_vec(&c.action).map_err(|_| Error::Intent)?);
        Ok(Self {
            id: h.finalize().into(),
            plan_digest,
            swap: plan.swap,
            candidate: c,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    pub coherent: bool,
    pub eth_available: bool,
    pub clock_healthy: bool,
    pub gas_adequate: bool,
    pub storage_adequate: bool,
    pub unmined: bool,
    pub unpaid_credit: bool,
    pub next_cutoff: Option<u64>,
    /// Absolute injected-clock not-before time, preserving exact Retry-After.
    pub retry_after: Option<u64>,
    pub eth_recovery_error: Option<OperationErrorClass>,
}
#[derive(Clone, Debug)]
pub struct CurrentObservation {
    pub health: Health,
    pub candidates: Vec<RecoveryCandidate>,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanCursor {
    pub height: u64,
    pub hash: Hash,
}
#[derive(Clone, Copy, Debug)]
pub struct ScanPage {
    pub start: ScanCursor,
    pub end: ScanCursor,
    pub headers: u16,
    pub complete: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchOutcome {
    Completed,
    Pending,
}

/// Implement with the real core engine plus policy-scoped ETH/native adapter.
/// `reconcile_current` must collect/persist independent public disclosure and
/// CEC recovery even when ETH RPC is unavailable. `dispatch` reauthorizes fresh
/// direct evidence and uses intent.id as the core engine's idempotency key.
pub trait MonitorDriver {
    fn role_budget(&self) -> Result<Option<SharedRoleBudget>> {
        Ok(None)
    }
    fn projection_basis(&self) -> Result<Option<ProjectionBasis>> {
        Ok(None)
    }
    fn reconcile_current(
        &mut self,
        now: u64,
        eth_not_before: Option<u64>,
    ) -> Result<CurrentObservation>;
    fn check_retained_receipts(&mut self, cursor: ScanCursor) -> Result<()>;
    fn catch_up_page(&mut self, cursor: ScanCursor, maximum: u16) -> Result<ScanPage>;
    fn dispatch(&mut self, intent: &ScheduledIntent) -> Result<DispatchOutcome>;
    /// Reauthorize an exact saved operation from fresh owned chain evidence.
    /// A stored intent alone never grants retry authority.
    fn refresh_pending(&mut self, _intent: &ScheduledIntent) -> Result<Option<RecoveryCandidate>> {
        Ok(None)
    }
    /// A request for evidence, not execution authorization. The scheduler must
    /// retain this exact signed-plan action before acquiring recovery evidence.
    fn recovery_observation_request(&self, _now: u64) -> Result<Option<RecoveryCandidate>> {
        Ok(None)
    }
    fn acquire_recovery_observation(
        &mut self,
        _intent: &ScheduledIntent,
        _now: u64,
    ) -> Result<Option<CurrentObservation>> {
        Ok(None)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectionBasis {
    pub baseline: Usage,
    pub accepted_at: u64,
    pub horizon_end: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulerState {
    pub version: u8,
    pub projection_basis: Option<ProjectionBasis>,
    pub plan: RecoveryPlan,
    pub cursor: ScanCursor,
    pub catchup_complete: bool,
    pub pending: Vec<ScheduledIntent>,
    pub completed: Vec<Hash>,
    pub heartbeat: Option<u64>,
    pub last_clock: Option<u64>,
    pub next_poll: u64,
    pub failure_streak: u32,
    pub health: Health,
}
impl SchedulerState {
    pub fn initial(plan: RecoveryPlan, cursor: ScanCursor) -> Result<Self> {
        plan.digest()?;
        Ok(Self {
            version: 1,
            projection_basis: None,
            plan,
            cursor,
            catchup_complete: false,
            pending: vec![],
            completed: vec![],
            heartbeat: None,
            last_clock: None,
            next_poll: 0,
            failure_streak: 0,
            health: Health::default(),
        })
    }
    fn validate(&self) -> Result<()> {
        self.plan.digest()?;
        if self
            .projection_basis
            .is_some_and(|b| b.horizon_end < b.accepted_at)
        {
            return Err(Error::Rollback);
        }
        if self.version != 1 || self.completed.len() > 4096 || self.pending.len() > 128 {
            return Err(Error::Limit);
        }
        for p in &self.pending {
            if ScheduledIntent::new(&self.plan, p.candidate.clone())? != *p {
                return Err(Error::Intent);
            }
        }
        Ok(())
    }
}
/// commit must be durable before returning. Engine and adapter stores retain
/// their own immutable signing/exposure history; this store coordinates them.
pub trait DurableMonitorStore {
    fn role_budget(&self) -> Option<SharedRoleBudget> {
        None
    }
    fn load(&self) -> Result<SchedulerState>;
    fn role_lease(&self) -> Result<RoleLease>;
    fn commit(&mut self, state: &SchedulerState, class: WriteClass) -> Result<()>;
}
pub struct EncryptedMonitorStore {
    journal: PublicJournal,
    state: SchedulerState,
}
impl EncryptedMonitorStore {
    pub fn check_current(&self) -> Result<()> {
        self.journal.check_current()
    }
    pub fn paths(&self) -> (&Path, &Path) {
        self.journal.paths()
    }
    pub fn plan(&self) -> &RecoveryPlan {
        &self.state.plan
    }
    pub fn create(
        directory: &Path,
        keyring: &Path,
        state: SchedulerState,
        budget: SharedRoleBudget,
    ) -> Result<Self> {
        state.validate()?;
        if budget.identity()?
            != (
                state.plan.chain,
                state.plan.account,
                state.plan.agreement_digest,
                state.plan.policy_digest,
            )
        {
            return Err(Error::Terms);
        }
        let bytes = serde_json::to_vec(&state).map_err(|_| Error::State)?;
        let journal = PublicJournal::create(
            directory,
            keyring,
            state.plan.policy_digest,
            &bytes,
            "PUBLIC_MONITOR_CREATED",
            budget.forecast()?,
            budget,
        )?;
        Ok(Self { journal, state })
    }
    pub fn open(
        directory: &Path,
        keyring: &Path,
        policy: Hash,
        budget: SharedRoleBudget,
    ) -> Result<Self> {
        let identity = budget.identity()?;
        let mut state = None;
        let journal = PublicJournal::open(
            directory,
            keyring,
            policy,
            |record: &PublicRecord| {
                let raw = match &record.update {
                    Update::FullSnapshot { state } => state,
                    Update::ObservationUpdate { observation } => observation,
                    Update::RetainedObject { .. } => return Err(Error::Rollback),
                };
                let next: SchedulerState =
                    serde_json::from_slice(raw).map_err(|_| Error::Rollback)?;
                next.validate()?;
                if identity
                    != (
                        next.plan.chain,
                        next.plan.account,
                        next.plan.agreement_digest,
                        next.plan.policy_digest,
                    )
                {
                    return Err(Error::Terms);
                }
                if state.as_ref().is_some_and(|old: &SchedulerState| {
                    old.plan != next.plan
                        || old.projection_basis.is_some()
                            && old.projection_basis != next.projection_basis
                }) {
                    return Err(Error::Intent);
                }
                let digest = crate::hash(raw);
                state = Some(next);
                Ok(digest)
            },
            budget,
        )?;
        Ok(Self {
            journal,
            state: state.ok_or(Error::Rollback)?,
        })
    }
}
impl DurableMonitorStore for EncryptedMonitorStore {
    fn role_budget(&self) -> Option<SharedRoleBudget> {
        Some(self.journal.budget())
    }
    fn role_lease(&self) -> Result<RoleLease> {
        self.journal.budget().role_lease()
    }
    fn load(&self) -> Result<SchedulerState> {
        self.journal.check_current()?;
        Ok(self.state.clone())
    }
    fn commit(&mut self, state: &SchedulerState, class: WriteClass) -> Result<()> {
        state.validate()?;
        if state.plan != self.state.plan {
            return Err(Error::Intent);
        }
        let coalesce = class == WriteClass::Routine
            && state == &self.state
            && state.plan.policy_digest == crate::public_policy::PolicyVersion::V1_1.digest();
        if coalesce {
            // Equality never substitutes for authenticating this original
            // store/role budget or for the existing routine quota partition.
            self.journal.check_current()?;
            let budget = self.journal.budget();
            budget.check_identity(
                state.plan.chain,
                state.plan.account,
                state.plan.agreement_digest,
            )?;
            if budget.policy_version()?.digest() != state.plan.policy_digest {
                return Err(Error::Terms);
            }
            let usage = budget.usage()?;
            usage.validate_for_policy(class, crate::public_policy::PolicyVersion::V1_1)?;
            if usage.watermark_for_policy(crate::public_policy::PolicyVersion::V1_1)?
                == Watermark::RecoveryOnly
            {
                return Err(Error::Limit);
            }
        }
        if let Some(b) = state.projection_basis {
            if self.state.projection_basis.is_some_and(|old| old != b) {
                return Err(Error::Rollback);
            }
            let now = state.last_clock.ok_or(Error::Rollback)?;
            // Engine admission retains a conservative safety upper bound
            // (including observation allowance), which may lead this local
            // scheduler clock. Until it catches up, preserve the whole original
            // forecast; independent scheduler clock rollback is checked earlier.
            let elapsed = now.saturating_sub(b.accepted_at);
            let budget = self.journal.budget();
            if elapsed > 0
                && budget
                    .usage()?
                    .watermark_for_policy(budget.policy_version()?)?
                    != Watermark::RecoveryOnly
            {
                // Actual routine exhaustion already forbids exposure. A
                // routine scheduler update cannot spend recovery metadata just
                // to restate the sticky forecast after essential work grew.
                budget.update_measured_projection(
                    b.baseline,
                    elapsed,
                    b.horizon_end.saturating_sub(now),
                )?;
            }
        } else if self.state.projection_basis.is_some() {
            return Err(Error::Rollback);
        }
        if coalesce {
            // Projection bookkeeping may have crossed the actual watermark.
            let budget = self.journal.budget();
            let usage = budget.usage()?;
            usage.validate_for_policy(class, crate::public_policy::PolicyVersion::V1_1)?;
            if usage.watermark_for_policy(crate::public_policy::PolicyVersion::V1_1)?
                == Watermark::RecoveryOnly
            {
                return Err(Error::Limit);
            }
            usage.projected(budget.forecast()?).check_disk_for_policy(
                self.journal.paths().0,
                crate::public_policy::PolicyVersion::V1_1,
            )?;
            return Ok(());
        }
        let bytes = serde_json::to_vec(state).map_err(|_| Error::State)?;
        self.journal.append_observation(
            self.journal.sequence(),
            self.journal.state_digest(),
            &bytes,
            crate::hash(&bytes),
            "PUBLIC_MONITOR_UPDATE",
            class,
        )?;
        self.state = state.clone();
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlarmClass {
    ClockUnhealthy,
    RpcUnavailable,
    ScheduleMissed,
    RecoveryAllowanceExceeded,
    ArchiveWindowExceeded,
    GasInsufficient,
    StorageInsufficient,
    CatchupIncomplete,
    RestartFailure,
    OperationFailed,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperationErrorClass {
    Deadline,
    Stale,
    Fee,
    NonceConflict,
    Persistence,
    Adapter,
    Other,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alarm {
    pub class: AlarmClass,
    pub error_class: Option<OperationErrorClass>,
    pub deadline: Option<u64>,
    pub action: Option<RecoveryAction>,
}
#[derive(Clone, Debug)]
pub struct Tick {
    pub dispatched: Option<Hash>,
    pub headers_processed: u16,
    /// A successful current reconciliation after a durable advancing complete page.
    pub post_scan_reconciled: bool,
    pub ready: bool,
    pub next_poll: u64,
    pub alarms: Vec<Alarm>,
}

/// Mutable access serializes local operations; the process lease excludes all
/// other monitor/manual owners. No operation overlaps a poll or holds a lease
/// in a retry sleep: the supervisor invokes tick only when due.
pub struct Monitor<S: DurableMonitorStore> {
    _lease: AccountLease,
    pub store: S,
    state: SchedulerState,
}
impl<S: DurableMonitorStore> Monitor<S> {
    pub fn open(lease: AccountLease, store: S) -> Result<Self> {
        let mut state = store.load()?;
        state.validate()?;
        let owner = store.role_lease()?;
        if lease.ownership.chain() != state.plan.chain
            || lease.ownership.address() != state.plan.account
            || owner.chain() != state.plan.chain
            || owner.address() != state.plan.account
            || !owner.same_owner(&lease.ownership)
        {
            return Err(Error::Network);
        }
        // A persisted heartbeat never proves that a new supervisor is alive.
        state.heartbeat = None;
        state.catchup_complete = false;
        state.next_poll = 0;
        Ok(Self {
            _lease: lease,
            store,
            state,
        })
    }
    /// Supervisor failure reporting exposes only fixed classes and operation
    /// metadata. It never formats an underlying RPC/file/request payload.
    pub fn operation_failure_alarm(&self, error: &Error) -> Alarm {
        let error_class = match error {
            Error::Deadline => OperationErrorClass::Deadline,
            Error::Stale => OperationErrorClass::Stale,
            Error::Fee => OperationErrorClass::Fee,
            Error::NonceConflict => OperationErrorClass::NonceConflict,
            Error::Persistence | Error::Rollback | Error::Io => OperationErrorClass::Persistence,
            Error::Adapter | Error::Observation => OperationErrorClass::Adapter,
            _ => OperationErrorClass::Other,
        };
        let pending = self.state.pending.last();
        Alarm {
            class: AlarmClass::OperationFailed,
            error_class: Some(error_class),
            deadline: pending.map(|p| p.candidate.permit_expires_at),
            action: pending.map(|p| p.candidate.action.clone()),
        }
    }
    pub fn state(&self) -> &SchedulerState {
        &self.state
    }
    pub fn readiness(&self, now: u64) -> bool {
        self.state
            .heartbeat
            .is_some_and(|h| now >= h && now - h <= HEARTBEAT_MAX)
            && self.state.health.clock_healthy
            && self.state.health.coherent
            && self.state.health.eth_available
            && self.state.health.gas_adequate
            && self.state.health.storage_adequate
            && self.state.health.eth_recovery_error.is_none()
            && self.state.catchup_complete
    }
    /// Exactly one current observation, and no automatic action/backlog work.
    /// This remains a one-shot manual watch/resume route, sharing ownership.
    pub fn one_shot(
        &mut self,
        now: u64,
        driver: &mut impl MonitorDriver,
    ) -> Result<CurrentObservation> {
        self.check_clock(now)?;
        self.bind_projection(driver)?;
        let obs = driver.reconcile_current(now, self.state.health.retry_after)?;
        self.state.health = obs.health.clone();
        self.state.heartbeat = Some(now);
        self.persist()?;
        Ok(obs)
    }
    fn bind_projection(&mut self, driver: &impl MonitorDriver) -> Result<()> {
        if let Some(expected) = driver.role_budget()? {
            let held = self.store.role_budget().ok_or(Error::ProductionDisabled)?;
            if !held.same_budget(&expected) {
                return Err(Error::Intent);
            }
        }

        if let Some(b) = driver.projection_basis()? {
            if b.horizon_end < b.accepted_at
                || self.state.projection_basis.is_some_and(|old| old != b)
            {
                return Err(Error::Rollback);
            }
            self.state.projection_basis = Some(b);
        } else if self.state.projection_basis.is_some() {
            return Err(Error::Rollback);
        }
        Ok(())
    }
    fn persist(&mut self) -> Result<()> {
        self.store.commit(&self.state, WriteClass::Routine)
    }
    fn check_clock(&mut self, now: u64) -> Result<()> {
        if self.state.last_clock.is_some_and(|last| now < last) {
            self.state.health.clock_healthy = false;
            self.persist()?;
            return Err(Error::Deadline);
        }
        self.state.last_clock = Some(now);
        Ok(())
    }
    fn candidate_allowed(&self, c: &RecoveryCandidate, now: u64) -> bool {
        self.state.plan.allows(&c.action)
            && c.operation_key != [0; 32]
            && c.evidence_digest != [0; 32]
            && now < c.permit_expires_at
            && c.direct_evidence_sufficient
            && (!c.action.needs_public_secret() || c.independently_public_secret)
            && (!matches!(
                c.action,
                RecoveryAction::RetireNonce {
                    original: EthIntentKind::Fund,
                    ..
                }
            ) || c.finalized_funding_expired)
            && (c.action.is_cec()
                || (self.state.health.eth_available
                    && self.state.health.retry_after.is_none_or(|t| now >= t)))
    }
    /// Reconcile current obligations/disclosure first, then at most one scheduled
    /// operation, old anchored receipts and a bounded paged backlog. Recovery
    /// never waits for unrelated scanning, full readiness or the other chain.
    pub fn tick(&mut self, now: u64, driver: &mut impl MonitorDriver) -> Result<Tick> {
        let previous_observation = self.state.last_clock;
        let original_failure_streak = self.state.failure_streak;
        let original_next_poll = self.state.next_poll;
        let coalesce_schedule =
            self.state.plan.policy_digest == crate::public_policy::PolicyVersion::V1_1.digest();
        self.check_clock(now)?;
        self.bind_projection(driver)?;
        if now < self.state.next_poll {
            return Err(Error::Busy);
        }

        let mut obs = driver.reconcile_current(now, self.state.health.retry_after)?;
        if !obs.health.eth_available
            && obs.health.clock_healthy
            && obs.health.storage_adequate
            && obs.health.retry_after.is_none_or(|until| now >= until)
        {
            // Routine watching never receives recovery storage authority. A
            // supported, unresolved protective action enters the existing
            // durable pending-intent stream before its bounded acquisition.
            let request = driver.recovery_observation_request(now)?;
            if let Some(candidate) = request {
                let intent = ScheduledIntent::new(&self.state.plan, candidate)?;
                if self.state.plan.allows(&intent.candidate.action)
                    && !intent.candidate.direct_evidence_sufficient
                    && !self.state.completed.contains(&intent.id)
                    && !self.state.pending.iter().any(|p| p.id == intent.id)
                {
                    if self.state.pending.len() >= 128 {
                        return Err(Error::Limit);
                    }
                    self.state.pending.push(intent);
                    if let Err(error) = self
                        .store
                        .commit(&self.state, WriteClass::EssentialRecovery)
                    {
                        self.state.pending.pop();
                        return Err(error);
                    }
                }
            }
            // At most one exact pending purpose obtains evidence in a tick.
            let pending = self
                .state
                .pending
                .iter()
                .filter(|p| {
                    !p.candidate.action.is_cec() && self.state.plan.allows(&p.candidate.action)
                })
                .cloned()
                .collect::<Vec<_>>();
            for intent in pending {
                if let Some(acquired) = driver.acquire_recovery_observation(&intent, now)? {
                    obs = acquired;
                    break;
                }
            }
        }
        for old in &self.state.pending {
            if let Some(candidate) = driver.refresh_pending(old)? {
                let refreshed = ScheduledIntent::new(&self.state.plan, candidate.clone())?;
                if refreshed.id != old.id || candidate.action != old.candidate.action {
                    return Err(Error::Intent);
                }
                if !obs.candidates.iter().any(|c| {
                    ScheduledIntent::new(&self.state.plan, c.clone()).is_ok_and(|i| i.id == old.id)
                }) {
                    // Independent native recovery retains first priority.
                    let before_eth = obs
                        .candidates
                        .iter()
                        .position(|c| !c.action.is_cec())
                        .unwrap_or(obs.candidates.len());
                    obs.candidates.insert(before_eth, candidate);
                }
            }
        }
        self.state.health = obs.health;
        self.state.heartbeat = Some(now);
        let mut routine_pressure = false;
        match self.store.commit(&self.state, WriteClass::Routine) {
            Ok(()) => {}
            Err(Error::Limit) => routine_pressure = true,
            Err(error) => return Err(error),
        }
        let mut result = Tick {
            dispatched: None,
            headers_processed: 0,
            post_scan_reconciled: false,
            ready: false,
            next_poll: 0,
            alarms: vec![],
        };
        if let Some(old) = previous_observation {
            let offline = now.checked_sub(old).ok_or(Error::Deadline)?;
            if offline > RECOVERY_ALLOWANCE {
                result
                    .alarms
                    .push(alarm(AlarmClass::RecoveryAllowanceExceeded, None));
            }
            if offline > ARCHIVE_OFFLINE_WINDOW {
                result
                    .alarms
                    .push(alarm(AlarmClass::ArchiveWindowExceeded, None));
            }
        }
        // A retained ETH intent cannot block independent CEC recovery. Pick
        // an eligible current operation, retaining all previously dispatched
        // pending ids; every retry refreshes evidence but preserves its id.
        let candidate = obs.candidates.into_iter().find(|c| {
            self.candidate_allowed(c, now)
                && ScheduledIntent::new(&self.state.plan, c.clone())
                    .is_ok_and(|i| !self.state.completed.contains(&i.id))
        });
        if let Some(c) = candidate {
            let intent = ScheduledIntent::new(&self.state.plan, c)?;
            let existing = self.state.pending.iter().any(|p| p.id == intent.id);
            if let Some(old) = self.state.pending.iter_mut().find(|p| p.id == intent.id) {
                *old = intent.clone();
            } else {
                if self.state.pending.len() >= 128 {
                    return Err(Error::Limit);
                }
                self.state.pending.push(intent.clone());
            }
            if existing {
                match self.persist() {
                    Ok(()) => {}
                    Err(Error::Limit) => routine_pressure = true,
                    Err(error) => return Err(error),
                }
            } else {
                // The exact id/action is durable before its first dispatch.
                // Existing ids retain that original intent across crashes;
                // refreshed observation evidence is a routine health update.
                self.store
                    .commit(&self.state, WriteClass::EssentialRecovery)?;
            }
            match driver.dispatch(&intent)? {
                DispatchOutcome::Completed => {
                    if self.state.completed.len() >= 4096 {
                        return Err(Error::Limit);
                    }
                    self.state.completed.push(intent.id);
                    self.state.pending.retain(|p| p.id != intent.id);
                    self.store
                        .commit(&self.state, WriteClass::EssentialRecovery)?;
                }
                DispatchOutcome::Pending => match self.persist() {
                    Ok(()) => {}
                    Err(Error::Limit) => routine_pressure = true,
                    Err(error) => return Err(error),
                },
            }
            result.dispatched = Some(intent.id);
        }
        let mut refresh_after_scan = false;
        if !routine_pressure
            && self.state.health.eth_available
            && self.state.health.retry_after.is_none_or(|t| now >= t)
        {
            match driver.check_retained_receipts(self.state.cursor) {
                Ok(()) => {}
                Err(Error::Limit) => routine_pressure = true,
                Err(error) => return Err(error),
            }
            while !routine_pressure && result.headers_processed < JOB_HEADERS {
                let p = match driver.catch_up_page(self.state.cursor, PAGE_HEADERS) {
                    Ok(page) => page,
                    Err(Error::Limit) => {
                        routine_pressure = true;
                        break;
                    }
                    Err(error) => return Err(error),
                };
                if p.start != self.state.cursor
                    || p.headers > PAGE_HEADERS
                    || p.end.height
                        != p.start
                            .height
                            .checked_add(u64::from(p.headers))
                            .ok_or(Error::Limit)?
                    || (p.headers == 0 && !p.complete)
                    || (p.headers > 0 && p.end.hash == [0; 32])
                {
                    return Err(Error::Observation);
                }
                result.headers_processed += p.headers;
                let old_cursor = self.state.cursor;
                let old_complete = self.state.catchup_complete;
                let old_next_poll = self.state.next_poll;
                let old_failure_streak = self.state.failure_streak;
                self.state.cursor = p.end;
                self.state.catchup_complete = p.complete;
                if p.complete && coalesce_schedule {
                    // Retain a safe due schedule with this complete cursor.
                    // Recompute from the original streak after the real refresh;
                    // unchanged health then needs no identical final record.
                    let mut provisional = result.clone();
                    if let Err(error) = self.schedule(now, &mut provisional) {
                        self.state.cursor = old_cursor;
                        self.state.catchup_complete = old_complete;
                        self.state.next_poll = old_next_poll;
                        self.state.failure_streak = old_failure_streak;
                        return Err(error);
                    }
                }
                match self.persist() {
                    Ok(()) => {}
                    Err(Error::Limit) => {
                        // No durable progress claim follows an uncommitted page.
                        // The next process starts from the original anchor.
                        self.state.cursor = old_cursor;
                        self.state.catchup_complete = old_complete;
                        self.state.next_poll = old_next_poll;
                        self.state.failure_streak = old_failure_streak;
                        routine_pressure = true;
                        break;
                    }
                    Err(error) => {
                        if coalesce_schedule {
                            self.state.cursor = old_cursor;
                            self.state.catchup_complete = old_complete;
                            self.state.next_poll = old_next_poll;
                            self.state.failure_streak = old_failure_streak;
                        }
                        return Err(error);
                    }
                }
                if p.complete {
                    refresh_after_scan = p.headers > 0;
                    break;
                }
            }
        }
        if refresh_after_scan {
            // The adapter owns scanning; the engine's first observation still
            // precedes that durable page. Reconcile its actual retained coverage
            // once before reporting health/readiness. New candidates wait for
            // the next tick, preserving the single-dispatch recovery bound.
            match driver.reconcile_current(now, self.state.health.retry_after) {
                Ok(current) => {
                    self.state.health = current.health;
                    result.post_scan_reconciled = true;
                }
                Err(Error::Limit) => routine_pressure = true,
                Err(error) => {
                    if coalesce_schedule {
                        // The complete page stays durable, but an errored tick
                        // does not publish a new live retry/backoff schedule.
                        self.state.next_poll = original_next_poll;
                        self.state.failure_streak = original_failure_streak;
                    }
                    self.state.health.coherent = false;
                    return Err(error);
                }
            }
        }
        if coalesce_schedule {
            self.state.failure_streak = original_failure_streak;
        }
        self.schedule(now, &mut result)?;
        result.ready = self.readiness(now);
        // Uncommitted health, scan progress and heartbeat may be coalesced at
        // routine pressure. Intent and effect transitions above remain strict
        // EssentialRecovery writes and never pass through these branches.
        match self.persist() {
            Ok(()) => {}
            Err(Error::Limit) => routine_pressure = true,
            Err(e) => return Err(e),
        }
        if routine_pressure {
            self.state.health.storage_adequate = false;
            result.ready = false;
            result.alarms.push(alarm(
                AlarmClass::StorageInsufficient,
                self.state.health.next_cutoff,
            ));
        }
        Ok(result)
    }
    fn schedule(&mut self, now: u64, tick: &mut Tick) -> Result<()> {
        let h = &self.state.health;
        let urgent = h.unmined
            || h.unpaid_credit
            || h.next_cutoff
                .is_some_and(|d| d <= now || d - now <= URGENT_WINDOW);
        let delay = if h.coherent {
            self.state.failure_streak = 0;
            if urgent { URGENT_POLL } else { NORMAL_POLL }
        } else {
            let i = (self.state.failure_streak as usize).min(BACKOFF.len() - 1);
            self.state.failure_streak = self.state.failure_streak.saturating_add(1);
            BACKOFF[i]
        };
        let requested = now.checked_add(delay).ok_or(Error::Deadline)?;
        let alarm_deadline = h.next_cutoff.filter(|d| *d > now);
        let bounded = alarm_deadline.map_or(requested, |d| requested.min(d));
        // ETH endpoint rate timers are independent of CEC observation/recovery.
        // The driver receives the exact not-before time and must skip ETH reads.
        self.state.next_poll = bounded;
        if h.retry_after.is_some_and(|r| r > requested)
            || alarm_deadline.is_some_and(|d| h.retry_after.is_some_and(|r| r > d))
        {
            tick.alarms
                .push(alarm(AlarmClass::ScheduleMissed, h.next_cutoff));
        }
        if !h.clock_healthy {
            tick.alarms
                .push(alarm(AlarmClass::ClockUnhealthy, h.next_cutoff));
        }
        if let Some(error) = &h.eth_recovery_error {
            tick.alarms.push(Alarm {
                class: AlarmClass::OperationFailed,
                error_class: Some(error.clone()),
                deadline: h.next_cutoff,
                action: None,
            });
        }
        if !h.eth_available {
            tick.alarms
                .push(alarm(AlarmClass::RpcUnavailable, h.next_cutoff));
        }
        if !h.gas_adequate {
            tick.alarms
                .push(alarm(AlarmClass::GasInsufficient, h.next_cutoff));
        }
        if !h.storage_adequate {
            tick.alarms
                .push(alarm(AlarmClass::StorageInsufficient, h.next_cutoff));
        }
        if !self.state.catchup_complete {
            tick.alarms
                .push(alarm(AlarmClass::CatchupIncomplete, h.next_cutoff));
        }
        tick.next_poll = self.state.next_poll;
        Ok(())
    }
}
fn alarm(class: AlarmClass, deadline: Option<u64>) -> Alarm {
    Alarm {
        class,
        deadline,
        action: None,
        error_class: None,
    }
}

/// Service restart accounting does not reset the original failure episode.
/// A successful coherent/ready tick ends it. Times are injected for finite tests.
#[derive(Clone, Debug, Default)]
pub struct RestartSupervisor {
    failures: u32,
    first_failure: Option<u64>,
}
impl RestartSupervisor {
    pub fn failed(&mut self, now: u64) -> Result<(u64, Option<Alarm>)> {
        let first = *self.first_failure.get_or_insert(now);
        let elapsed = now.checked_sub(first).ok_or(Error::Deadline)?;
        let delay = RESTART_BACKOFF[(self.failures as usize).min(RESTART_BACKOFF.len() - 1)];
        self.failures = self.failures.saturating_add(1);
        Ok((
            now.checked_add(delay).ok_or(Error::Deadline)?,
            (elapsed >= 60).then(|| alarm(AlarmClass::RestartFailure, None)),
        ))
    }
    pub fn recovered(&mut self) {
        self.failures = 0;
        self.first_failure = None;
    }
}

/// Actual public adapter hooks used by the engine bridge. Implementations honor
/// the ETH timer without suppressing native observation; catch-up validates and
/// durably retains headers/logs/receipts and orphan evidence, not just counters.
pub trait MonitorAdapter: crate::adapter::ChainAdapter {
    fn monitor_budget(&self) -> Option<SharedRoleBudget> {
        None
    }
    fn configure_eth_not_before(&mut self, now: u64, not_before: Option<u64>);
    fn monitor_retry_after(&self) -> Option<u64>;
    fn monitor_unmined(&self) -> bool;
    /// Any original preparation already owns the current nonce, including a
    /// durable preparation whose signing has not completed.
    fn monitor_nonce_occupied(&self) -> bool {
        self.monitor_unmined()
    }
    /// Only the exact current preparation, not a superseded fee version.
    fn monitor_can_retry_intent(&self, _intent: Hash) -> bool {
        false
    }
    /// Exact retained signed nonce history supports storage acquisition even
    /// when the current routine read failed. It is never execution authority.
    fn monitor_recovery_observation_intent(&self, _intent: Hash) -> Option<crate::adapter::Action> {
        None
    }
    fn monitor_account(&self) -> (u64, Address);
    fn monitor_retained_receipts(&mut self, cursor: ScanCursor) -> Result<()>;
    fn monitor_scan_page(&mut self, cursor: ScanCursor, maximum: u16) -> Result<ScanPage>;
    /// Exact fee replacements/nonce retirement are proposed from retained
    /// signing history and independently current predicates, never invented ids.
    fn monitor_extra_candidates(&self, now: u64) -> Result<Vec<RecoveryCandidate>>;
    fn monitor_operation_complete(&self, intent: &ScheduledIntent) -> Result<bool>;
}

fn automatic_operation_key(
    swap: Hash,
    action: crate::adapter::Action,
    state: Option<&crate::adapter::LegState>,
) -> Hash {
    use crate::adapter::{Action, LegState, WithdrawalState};
    let mut op = b"CEC-ETH-PUBLIC-AUTOMATIC-OP-v1\0".to_vec();
    op.extend(swap);
    op.push(action.tag());
    if let Action::WithdrawExternal { destination } = action {
        op.extend(destination);
        if let Some(LegState::WithdrawalCredit {
            withdrawal: WithdrawalState::Failed { locator },
            ..
        }) = state
        {
            op.extend(locator);
        }
    }
    crate::hash(&op)
}

/// Concrete bridge: reconciliation and dispatch run the existing SwapEngine
/// candidate paths, producing fresh opaque policy permits inside that engine.
/// Node acknowledgment completes the *scheduled operation*, never the swap.
/// Native/ETH final payment recognition remains the engine's separate job.
pub struct EngineMonitorDriver<'a, A: MonitorAdapter, P: crate::adapter::SignerProvider> {
    pub engine: &'a mut crate::engine::SwapEngine,
    pub adapter: &'a mut A,
    pub signers: &'a mut P,
    pub cec_signer: crate::adapter::SignerRef,
    pub eth_signer: crate::adapter::SignerRef,
    pub plan: RecoveryPlan,
    pub policy: crate::public_policy::PublicPolicy,
}
impl<A: MonitorAdapter, P: crate::adapter::SignerProvider> EngineMonitorDriver<'_, A, P> {
    fn observed_current(
        &mut self,
        now: u64,
        not_before: Option<u64>,
    ) -> Result<CurrentObservation> {
        use crate::{
            adapter::{Action, LegState, WithdrawalState},
            engine::DisclosureState,
            public_policy::{PermitPurpose, authorize},
        };
        let obs = self.engine.public_observation(self.plan.swap)?;
        let agreement = self.engine.agreement(self.plan.swap)?;
        if agreement.digest()? != self.plan.agreement_digest
            || crate::public_policy::PolicyVersion::from_agreement(&agreement)?.digest()
                != self.plan.policy_digest
        {
            return Err(Error::Terms);
        }
        let status = self.engine.status(self.plan.swap)?;
        let public =
            obs.public_disclosure.is_some() || status.disclosure == DisclosureState::ObservedPublic;
        let mut candidates = Vec::new();
        for (action, recovery) in [
            (Action::RefundCec, RecoveryAction::RefundCec),
            (Action::RefundExternal, RecoveryAction::RefundEth),
            (Action::ClaimCec, RecoveryAction::ClaimCecPublic),
            (Action::ClaimExternal, RecoveryAction::ClaimEthPublic),
            (
                Action::WithdrawExternal {
                    destination: self.plan.beneficiary,
                },
                RecoveryAction::WithdrawBeneficiary {
                    destination: self.plan.beneficiary,
                },
            ),
        ] {
            if !self.plan.allows(&recovery) || recovery.needs_public_secret() && !public {
                continue;
            }
            // Exact retained replacements/retirements below, and scheduler
            // pending intents, own recovery of this nonce. A fresh generic ETH
            // operation cannot compete with either unsigned or signed history.
            if !matches!(action, Action::RefundCec | Action::ClaimCec)
                && self.adapter.monitor_nonce_occupied()
            {
                continue;
            }
            let Ok(permit) = authorize(&self.policy, &agreement, status.role, action, &obs, public)
            else {
                continue;
            };
            if permit.purpose != PermitPurpose::Recovery {
                continue;
            }
            let operation_key = automatic_operation_key(
                self.plan.swap,
                action,
                obs.eth.as_ref().map(|e| &e.latest_state),
            );
            let evidence_digest = crate::hash(
                &serde_json::to_vec(&permit.evidence_refs).map_err(|_| Error::Observation)?,
            );
            candidates.push(RecoveryCandidate {
                action: recovery,
                operation_key,
                evidence_digest,
                permit_expires_at: permit.absolute_expiry,
                direct_evidence_sufficient: true,
                independently_public_secret: public,
                finalized_funding_expired: false,
            });
        }
        // A relayed credit may still be behind our unconsumed original nonce.
        // Retire that exact intent before proposing a successor withdrawal.
        // Independently valid CEC recovery stays ahead of ETH backlog work.
        let mut extras_error = None;
        let extras = if obs.eth.is_some()
            && !obs.health.endpoint_quarantined
            && not_before.is_none_or(|t| now >= t)
            && self.adapter.monitor_retry_after().is_none_or(|t| now >= t)
        {
            match self.adapter.monitor_extra_candidates(now) {
                Ok(c) => c,
                Err(e) => {
                    extras_error = Some(match e {
                        Error::Fee => OperationErrorClass::Fee,
                        Error::NonceConflict => OperationErrorClass::NonceConflict,
                        Error::Stale => OperationErrorClass::Stale,
                        Error::Deadline => OperationErrorClass::Deadline,
                        Error::Persistence | Error::Rollback | Error::Io => {
                            OperationErrorClass::Persistence
                        }
                        Error::Adapter | Error::Observation => OperationErrorClass::Adapter,
                        _ => OperationErrorClass::Other,
                    });
                    vec![]
                }
            }
        } else {
            vec![]
        };
        let before_withdrawal = candidates
            .iter()
            .position(|c| matches!(c.action, RecoveryAction::WithdrawBeneficiary { .. }))
            .unwrap_or(candidates.len());
        candidates.splice(before_withdrawal..before_withdrawal, extras);
        let next_cutoff = [
            agreement.deadlines.latest_new_exposure,
            agreement.cec_activation_cutoff,
            agreement.external_expiry,
            agreement.cec_expiry,
        ]
        .into_iter()
        .filter(|d| *d >= now)
        .min();
        let unpaid = obs
            .eth
            .as_ref()
            .is_some_and(|e| matches!(e.latest_state, LegState::WithdrawalCredit { .. }));
        let unmined = self.adapter.monitor_unmined()
            || obs.eth.as_ref().is_some_and(|e| {
                matches!(
                    e.latest_state,
                    LegState::FundingPending { .. }
                        | LegState::ClaimPending { .. }
                        | LegState::RefundPending { .. }
                ) || matches!(
                    e.latest_state,
                    LegState::WithdrawalCredit {
                        withdrawal: WithdrawalState::Pending { .. },
                        ..
                    }
                )
            });
        let health = Health {
            coherent: obs
                .eth
                .as_ref()
                .is_some_and(|e| e.coherent && e.exact_identity)
                && !obs.health.endpoint_quarantined,
            eth_available: obs.eth.is_some(),
            clock_healthy: obs.health.clock_healthy && !obs.health.clock_rollback,
            gas_adequate: obs.eth.as_ref().is_some_and(|e| e.gas_ready),
            storage_adequate: obs.health.storage_ready,
            unmined,
            unpaid_credit: unpaid,
            next_cutoff,
            retry_after: self.adapter.monitor_retry_after(),
            eth_recovery_error: extras_error,
        };
        Ok(CurrentObservation { health, candidates })
    }
}
impl<A: MonitorAdapter, P: crate::adapter::SignerProvider> MonitorDriver
    for EngineMonitorDriver<'_, A, P>
{
    fn role_budget(&self) -> Result<Option<SharedRoleBudget>> {
        let budget = self.engine.public_role_budget()?;
        if let Some(adapter_budget) = self.adapter.monitor_budget() {
            if !adapter_budget.same_budget(&budget) {
                return Err(Error::Intent);
            }
        }
        Ok(Some(budget))
    }
    fn projection_basis(&self) -> Result<Option<ProjectionBasis>> {
        let (baseline, accepted_at, horizon_end) =
            self.engine.public_projection_basis(self.plan.swap)?;
        Ok(Some(ProjectionBasis {
            baseline,
            accepted_at,
            horizon_end,
        }))
    }
    fn reconcile_current(
        &mut self,
        now: u64,
        not_before: Option<u64>,
    ) -> Result<CurrentObservation> {
        self.plan.digest()?;
        if self.adapter.monitor_account() != (self.plan.chain, self.plan.account) {
            return Err(Error::Network);
        }
        if crate::public_policy::PolicyVersion::from_digest(self.plan.policy_digest).is_err() {
            return Err(Error::Terms);
        }
        self.adapter.configure_eth_not_before(now, not_before);
        self.engine
            .reconcile(self.engine.version(), self.plan.swap, self.adapter)?;
        self.observed_current(now, not_before)
    }
    fn recovery_observation_request(&self, now: u64) -> Result<Option<RecoveryCandidate>> {
        use crate::adapter::Action;
        let observation = self.engine.public_observation(self.plan.swap)?;
        if observation.eth.is_some() || observation.health.endpoint_quarantined {
            return Ok(None);
        }
        if self.plan.exact_nonce_retirement || self.plan.bounded_replacements {
            for operation in self.engine.public_operations(self.plan.swap)? {
                if self
                    .adapter
                    .monitor_recovery_observation_intent(operation.intent)
                    != Some(operation.action)
                {
                    continue;
                }
                let public = observation.public_disclosure.is_some()
                    || self.engine.status(self.plan.swap)?.disclosure
                        == crate::engine::DisclosureState::ObservedPublic;
                let original = match operation.action {
                    Action::FundExternal
                        if self.plan.exact_nonce_retirement
                            && now >= self.engine.agreement(self.plan.swap)?.external_expiry =>
                    {
                        EthIntentKind::Fund
                    }
                    Action::ClaimExternal
                        if public
                            && (self.plan.exact_nonce_retirement
                                || now
                                    < self.engine.agreement(self.plan.swap)?.external_expiry) =>
                    {
                        EthIntentKind::Claim
                    }
                    Action::RefundExternal => EthIntentKind::Refund,
                    Action::WithdrawExternal { .. } => EthIntentKind::Withdraw,
                    _ => continue,
                };
                return Ok(Some(RecoveryCandidate {
                    // The original-fee Replace is acquisition-only: it has no
                    // fresh evidence or fee bump and never dispatches. A later
                    // current adapter proposal must supply its own valid fee/id.
                    action: if self.plan.exact_nonce_retirement {
                        RecoveryAction::RetireNonce {
                            original,
                            lineage: operation.intent,
                        }
                    } else {
                        RecoveryAction::Replace {
                            original,
                            previous: operation.payload_digest,
                            new_total_fee: operation.fee,
                        }
                    },
                    operation_key: operation.intent,
                    evidence_digest: self.plan.agreement_digest,
                    permit_expires_at: now.checked_add(30).ok_or(Error::Deadline)?,
                    direct_evidence_sufficient: false,
                    independently_public_secret: public,
                    finalized_funding_expired: false,
                }));
            }
        }
        for (action, recovery) in [
            (Action::RefundExternal, RecoveryAction::RefundEth),
            (Action::ClaimExternal, RecoveryAction::ClaimEthPublic),
            (
                Action::WithdrawExternal {
                    destination: self.plan.beneficiary,
                },
                RecoveryAction::WithdrawBeneficiary {
                    destination: self.plan.beneficiary,
                },
            ),
        ] {
            if !self.plan.allows(&recovery) || self.adapter.monitor_nonce_occupied() {
                continue;
            }
            let operation_key = automatic_operation_key(
                self.plan.swap,
                action,
                self.engine
                    .public_recovery_storage_external(self.plan.swap)?
                    .as_ref(),
            );
            if !self.engine.public_recovery_storage_eligible(
                self.plan.swap,
                action,
                operation_key,
                now,
            )? {
                continue;
            }
            return Ok(Some(RecoveryCandidate {
                action: recovery,
                operation_key,
                evidence_digest: self.plan.agreement_digest,
                permit_expires_at: now.checked_add(30).ok_or(Error::Deadline)?,
                direct_evidence_sufficient: false,
                independently_public_secret: observation.public_disclosure.is_some()
                    || self.engine.status(self.plan.swap)?.disclosure
                        == crate::engine::DisclosureState::ObservedPublic,
                finalized_funding_expired: false,
            }));
        }
        Ok(None)
    }
    fn acquire_recovery_observation(
        &mut self,
        intent: &ScheduledIntent,
        now: u64,
    ) -> Result<Option<CurrentObservation>> {
        use crate::adapter::Action;
        if intent.plan_digest != self.plan.digest()?
            || intent.swap != self.plan.swap
            || ScheduledIntent::new(&self.plan, intent.candidate.clone())?.id != intent.id
            || !self.plan.allows(&intent.candidate.action)
        {
            return Err(Error::Intent);
        }
        let action = match intent.candidate.action {
            RecoveryAction::RefundEth => Action::RefundExternal,
            RecoveryAction::ClaimEthPublic => Action::ClaimExternal,
            RecoveryAction::WithdrawBeneficiary { destination } => {
                Action::WithdrawExternal { destination }
            }
            RecoveryAction::RetireNonce { lineage, .. } => {
                if self
                    .adapter
                    .monitor_recovery_observation_intent(lineage)
                    .is_none()
                {
                    return Ok(None);
                }
                self.engine.reconcile_public_retirement_recovery(
                    self.plan.swap,
                    lineage,
                    self.adapter,
                )?;
                return Ok(Some(
                    self.observed_current(now, self.adapter.monitor_retry_after())?,
                ));
            }
            RecoveryAction::Replace {
                original, previous, ..
            } => {
                let operation = self
                    .engine
                    .public_operations(self.plan.swap)?
                    .into_iter()
                    .find(|operation| operation.payload_digest == previous);
                let Some(operation) = operation else {
                    return Ok(None);
                };
                let public = self.engine.status(self.plan.swap)?.disclosure
                    == crate::engine::DisclosureState::ObservedPublic;
                let supported = match (original, operation.action) {
                    // Funding replacements create exposure; expired funding
                    // supports only an explicitly permitted nonce retirement.
                    (EthIntentKind::Claim, Action::ClaimExternal) => {
                        public && now < self.engine.agreement(self.plan.swap)?.external_expiry
                    }
                    (EthIntentKind::Refund, Action::RefundExternal) => {
                        now >= self.engine.agreement(self.plan.swap)?.external_expiry
                    }
                    (EthIntentKind::Withdraw, Action::WithdrawExternal { .. }) => true,
                    _ => false,
                };
                if !supported
                    || self
                        .adapter
                        .monitor_recovery_observation_intent(operation.intent)
                        != Some(operation.action)
                {
                    return Ok(None);
                }
                self.engine.reconcile_public_replacement_recovery(
                    self.plan.swap,
                    operation.intent,
                    self.adapter,
                )?;
                return Ok(Some(
                    self.observed_current(now, self.adapter.monitor_retry_after())?,
                ));
            }
            _ => return Ok(None),
        };
        if self
            .engine
            .public_retained_action_matches(self.plan.swap, intent.id, action)?
            && self.adapter.monitor_recovery_observation_intent(intent.id) != Some(action)
        {
            return Ok(None);
        }
        if !self
            .engine
            .public_recovery_storage_eligible(self.plan.swap, action, intent.id, now)?
        {
            return Ok(None);
        }
        self.engine.reconcile_public_recovery(
            self.plan.swap,
            action,
            intent.id,
            now,
            self.adapter,
        )?;
        Ok(Some(self.observed_current(
            now,
            self.adapter.monitor_retry_after(),
        )?))
    }
    fn refresh_pending(&mut self, intent: &ScheduledIntent) -> Result<Option<RecoveryCandidate>> {
        use crate::{
            adapter::Action,
            engine::DisclosureState,
            public_policy::{PermitPurpose, authorize},
        };
        if intent.plan_digest != self.plan.digest()?
            || intent.swap != self.plan.swap
            || ScheduledIntent::new(&self.plan, intent.candidate.clone())?.id != intent.id
        {
            return Err(Error::Intent);
        }
        let action = match intent.candidate.action {
            RecoveryAction::RefundEth => Action::RefundExternal,
            RecoveryAction::ClaimEthPublic => Action::ClaimExternal,
            RecoveryAction::WithdrawBeneficiary { destination } => {
                Action::WithdrawExternal { destination }
            }
            _ => return Ok(None),
        };
        if !self.plan.allows(&intent.candidate.action)
            || !self.adapter.monitor_can_retry_intent(intent.id)
        {
            return Ok(None);
        }
        if !self
            .engine
            .public_retained_action_matches(self.plan.swap, intent.id, action)?
        {
            return Ok(None);
        }
        let observation = self.engine.public_retry_observation(
            self.plan.swap,
            intent.id,
            action,
            &self.eth_signer,
            self.adapter,
        )?;
        let agreement = self.engine.agreement(self.plan.swap)?;
        let status = self.engine.status(self.plan.swap)?;
        let public = observation.public_disclosure.is_some()
            || status.disclosure == DisclosureState::ObservedPublic;
        let Ok(authorization) = authorize(
            &self.policy,
            &agreement,
            status.role,
            action,
            &observation,
            public,
        ) else {
            return Ok(None);
        };
        if authorization.purpose != PermitPurpose::Recovery {
            return Ok(None);
        }
        let mut candidate = intent.candidate.clone();
        candidate.evidence_digest = crate::hash(
            &serde_json::to_vec(&authorization.evidence_refs).map_err(|_| Error::Observation)?,
        );
        candidate.permit_expires_at = authorization.absolute_expiry;
        candidate.direct_evidence_sufficient = true;
        candidate.independently_public_secret = public;
        Ok(Some(candidate))
    }
    fn check_retained_receipts(&mut self, c: ScanCursor) -> Result<()> {
        self.adapter.monitor_retained_receipts(c)
    }
    fn catch_up_page(&mut self, c: ScanCursor, max: u16) -> Result<ScanPage> {
        self.adapter.monitor_scan_page(c, max)
    }
    fn dispatch(&mut self, intent: &ScheduledIntent) -> Result<DispatchOutcome> {
        use crate::adapter::Action;
        if intent.plan_digest != self.plan.digest()?
            || intent.swap != self.plan.swap
            || !self.plan.allows(&intent.candidate.action)
        {
            return Err(Error::Intent);
        }
        let expected = self.engine.version();
        let action = match &intent.candidate.action {
            RecoveryAction::RefundCec => Action::RefundCec,
            RecoveryAction::RefundEth => Action::RefundExternal,
            RecoveryAction::ClaimCecPublic => Action::ClaimCec,
            RecoveryAction::ClaimEthPublic => Action::ClaimExternal,
            RecoveryAction::WithdrawBeneficiary { destination } => Action::WithdrawExternal {
                destination: *destination,
            },
            RecoveryAction::Replace {
                previous,
                new_total_fee,
                ..
            } => {
                // Account adapter independently checks both-field bump, lineage,
                // gas, value and its public FeeQuote before signing exact bytes.
                self.engine.replace(
                    expected,
                    intent.id,
                    intent.swap,
                    *previous,
                    *new_total_fee,
                    &self.eth_signer,
                    self.adapter,
                    self.signers,
                )?;
                return Ok(if self.adapter.monitor_operation_complete(intent)? {
                    DispatchOutcome::Completed
                } else {
                    DispatchOutcome::Pending
                });
            }
            RecoveryAction::RetireNonce { lineage, .. } => {
                self.engine.retire_public_nonce(
                    expected,
                    intent.id,
                    intent.swap,
                    *lineage,
                    self.adapter,
                )?;
                return Ok(if self.adapter.monitor_operation_complete(intent)? {
                    DispatchOutcome::Completed
                } else {
                    DispatchOutcome::Pending
                });
            }
        };
        let signer = if intent.candidate.action.is_cec() {
            &self.cec_signer
        } else {
            &self.eth_signer
        };
        self.engine.execute(
            expected,
            intent.id,
            intent.swap,
            action,
            signer,
            self.adapter,
            self.signers,
        )?;
        Ok(if self.adapter.monitor_operation_complete(intent)? {
            DispatchOutcome::Completed
        } else {
            DispatchOutcome::Pending
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::OpenOptionsExt;
    use std::{
        path::PathBuf,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };

    fn plan() -> RecoveryPlan {
        RecoveryPlan {
            swap: [1; 32],
            agreement_digest: [2; 32],
            policy_digest: crate::public_policy::policy_digest(),
            chain: 11155111,
            account: [4; 20],
            beneficiary: [5; 20],
            cec_refund: true,
            eth_refund: true,
            public_protective_claims: true,
            beneficiary_withdrawal: true,
            bounded_replacements: true,
            exact_nonce_retirement: true,
        }
    }
    fn healthy() -> Health {
        Health {
            coherent: true,
            eth_available: true,
            clock_healthy: true,
            gas_adequate: true,
            storage_adequate: true,
            ..Health::default()
        }
    }
    fn candidate(action: RecoveryAction) -> RecoveryCandidate {
        RecoveryCandidate {
            action,
            operation_key: [7; 32],
            evidence_digest: [8; 32],
            permit_expires_at: 1_000_000,
            direct_evidence_sufficient: true,
            independently_public_secret: false,
            finalized_funding_expired: false,
        }
    }
    fn fixture(name: &str) -> PathBuf {
        let root =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.local/eth-public-policy-v1");
        fs::create_dir_all(&root).unwrap();
        let dir = root.join(format!(
            "monitor-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }
    fn fixture_plan(dir: &Path) -> RecoveryPlan {
        let mut p = plan();
        p.account = crate::hash(dir.as_os_str().as_encoded_bytes())[..20]
            .try_into()
            .unwrap();
        p
    }
    fn budget(dir: &Path, create: bool, lease: &AccountLease) -> SharedRoleBudget {
        if create {
            SharedRoleBudget::create(
                dir,
                &dir.join("budget"),
                &dir.join("budget-keyring"),
                plan().policy_digest,
                Usage::default(),
                lease.role_lease(),
                plan().agreement_digest,
            )
            .unwrap()
        } else {
            SharedRoleBudget::open(
                dir,
                &dir.join("budget"),
                &dir.join("budget-keyring"),
                plan().policy_digest,
                lease.role_lease(),
                plan().agreement_digest,
            )
            .unwrap()
        }
    }
    struct MemoryStore(SchedulerState, RoleLease);
    impl DurableMonitorStore for MemoryStore {
        fn role_lease(&self) -> Result<RoleLease> {
            Ok(self.1.clone())
        }
        fn load(&self) -> Result<SchedulerState> {
            Ok(self.0.clone())
        }
        fn commit(&mut self, s: &SchedulerState, _: WriteClass) -> Result<()> {
            self.0 = s.clone();
            Ok(())
        }
    }
    struct Driver {
        health: Health,
        candidates: Vec<RecoveryCandidate>,
        target: u64,
        calls: Vec<&'static str>,
        ids: Vec<Hash>,
        fail_dispatch: bool,
        pending: bool,
        received_not_before: Option<u64>,
        pressure_on_scan: Option<SharedRoleBudget>,
        role_budget: Option<SharedRoleBudget>,
        refresh_observation: Option<CurrentObservation>,
        refresh_error: Option<Error>,
        scan_error: Option<Error>,
        reconcile_inputs: Vec<(u64, Option<u64>)>,
    }
    impl Driver {
        fn new() -> Self {
            Self {
                health: healthy(),
                candidates: vec![],
                target: 0,
                calls: vec![],
                ids: vec![],
                fail_dispatch: false,
                pending: false,
                received_not_before: None,
                pressure_on_scan: None,
                role_budget: None,
                refresh_observation: None,
                refresh_error: None,
                scan_error: None,
                reconcile_inputs: vec![],
            }
        }
    }
    impl MonitorDriver for Driver {
        fn role_budget(&self) -> Result<Option<SharedRoleBudget>> {
            Ok(self.role_budget.clone())
        }
        fn reconcile_current(
            &mut self,
            now: u64,
            not_before: Option<u64>,
        ) -> Result<CurrentObservation> {
            self.calls.push("current");
            self.received_not_before = not_before;
            self.reconcile_inputs.push((now, not_before));
            if self.reconcile_inputs.len() > 1 {
                if let Some(error) = self.refresh_error.take() {
                    return Err(error);
                }
                if let Some(observation) = self.refresh_observation.take() {
                    return Ok(observation);
                }
            }
            Ok(CurrentObservation {
                health: self.health.clone(),
                candidates: self.candidates.clone(),
            })
        }
        fn check_retained_receipts(&mut self, _: ScanCursor) -> Result<()> {
            self.calls.push("old-receipts");
            Ok(())
        }
        fn catch_up_page(&mut self, c: ScanCursor, max: u16) -> Result<ScanPage> {
            self.calls.push("page");
            if let Some(error) = self.scan_error.take() {
                return Err(error);
            }
            if let Some(budget) = self.pressure_on_scan.take() {
                budget.test_pressure_observation_records(
                    61440 - budget.usage()?.observation_records,
                )?;
            }
            let count =
                u16::try_from(self.target.saturating_sub(c.height).min(u64::from(max))).unwrap();
            let end = ScanCursor {
                height: c.height + u64::from(count),
                hash: if count > 0 { [9; 32] } else { c.hash },
            };
            Ok(ScanPage {
                start: c,
                end,
                headers: count,
                complete: end.height >= self.target,
            })
        }
        fn dispatch(&mut self, i: &ScheduledIntent) -> Result<DispatchOutcome> {
            self.calls.push("dispatch");
            self.ids.push(i.id);
            if self.fail_dispatch {
                return Err(Error::Adapter);
            }
            Ok(if self.pending {
                DispatchOutcome::Pending
            } else {
                DispatchOutcome::Completed
            })
        }
    }
    fn monitor(name: &str) -> Monitor<MemoryStore> {
        let dir = fixture(name);
        let p = fixture_plan(&dir);
        let lease = AccountLease::acquire(&dir, p.chain, p.account).unwrap();
        let role = lease.role_lease();
        Monitor::open(
            lease,
            MemoryStore(
                SchedulerState::initial(p, ScanCursor::default()).unwrap(),
                role,
            ),
        )
        .unwrap()
    }

    fn encrypted_monitor(
        name: &str,
        version: crate::public_policy::PolicyVersion,
    ) -> (Monitor<EncryptedMonitorStore>, SharedRoleBudget, PathBuf) {
        let dir = fixture(name);
        let mut p = fixture_plan(&dir);
        p.policy_digest = version.digest();
        let lease = AccountLease::acquire(&dir, p.chain, p.account).unwrap();
        let shared = SharedRoleBudget::create(
            &dir,
            &dir.join("budget"),
            &dir.join("budget-keyring"),
            version.digest(),
            Usage::default(),
            lease.role_lease(),
            p.agreement_digest,
        )
        .unwrap();
        let store = EncryptedMonitorStore::create(
            &dir.join("journal"),
            &dir.join("keyring"),
            SchedulerState::initial(p, ScanCursor::default()).unwrap(),
            shared.clone(),
        )
        .unwrap();
        (Monitor::open(lease, store).unwrap(), shared, dir)
    }

    #[test]
    fn encrypted_equal_state_coalescing_is_v1_1_only_and_routine_pressure_still_refuses() {
        use crate::public_policy::PolicyVersion;
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            let (mut monitor, shared, _) = encrypted_monitor("equal-state", version);
            let state = monitor.store.load().unwrap();
            let sequence = monitor.store.journal.sequence();
            let head = shared.head().unwrap();
            let usage = shared.usage().unwrap();
            monitor.store.commit(&state, WriteClass::Routine).unwrap();
            if version == PolicyVersion::V1_1 {
                assert_eq!(monitor.store.journal.sequence(), sequence);
                assert_eq!(shared.head().unwrap(), head);
                assert_eq!(shared.usage().unwrap(), usage);
            } else {
                assert_eq!(monitor.store.journal.sequence(), sequence + 1);
                assert_eq!(
                    shared.usage().unwrap().observation_records,
                    usage.observation_records + 1
                );
            }
            let mut changed = state.clone();
            changed.health.unpaid_credit = true;
            changed.health.next_cutoff = Some(12);
            let sequence = monitor.store.journal.sequence();
            monitor.store.commit(&changed, WriteClass::Routine).unwrap();
            assert_eq!(monitor.store.journal.sequence(), sequence + 1);
            assert_eq!(monitor.store.load().unwrap(), changed);
            if version == PolicyVersion::V1_1 {
                shared
                    .test_pressure_observation_records(
                        61440 - shared.usage().unwrap().observation_records,
                    )
                    .unwrap();
                let usage = shared.usage().unwrap();
                let head = shared.head().unwrap();
                assert_eq!(
                    monitor.store.commit(&changed, WriteClass::Routine),
                    Err(Error::Limit)
                );
                assert_eq!(shared.usage().unwrap(), usage);
                assert_eq!(shared.head().unwrap(), head);
                assert_eq!(monitor.store.journal.sequence(), sequence + 1);
            }
        }
    }

    #[test]
    fn encrypted_equal_state_coalescing_authenticates_store_and_budget_heads() {
        use crate::public_policy::PolicyVersion;
        for budget_head in [false, true] {
            let (mut monitor, shared, dir) =
                encrypted_monitor("equal-state-stale-head", PolicyVersion::V1_1);
            let state = monitor.store.load().unwrap();
            let sequence = monitor.store.journal.sequence();
            let usage = shared.usage().unwrap();
            let head = dir
                .join(if budget_head {
                    "budget-keyring"
                } else {
                    "keyring"
                })
                .join("current-head");
            let mut bytes = fs::read(&head).unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            // Disposable component corruption: retained keys/ciphertexts and
            // the original baseline stay intact; no repaired success follows.
            fs::write(&head, bytes).unwrap();
            assert_eq!(
                monitor.store.commit(&state, WriteClass::Routine),
                Err(Error::Rollback)
            );
            assert_eq!(monitor.store.journal.sequence(), sequence);
            if !budget_head {
                assert_eq!(shared.usage().unwrap(), usage);
            }
        }
    }

    #[test]
    fn encrypted_complete_cursor_retains_schedule_and_changed_health_while_backoff_advances_once() {
        use crate::public_policy::PolicyVersion;
        for (version, case) in [
            (PolicyVersion::V1, "unchanged"),
            (PolicyVersion::V1_1, "unchanged"),
            (PolicyVersion::V1_1, "urgent"),
            (PolicyVersion::V1_1, "deadline"),
            (PolicyVersion::V1_1, "backoff"),
        ] {
            let (mut monitor, shared, dir) = encrypted_monitor(case, version);
            let mut driver = Driver::new();
            driver.target = 1;
            if case == "backoff" {
                monitor.state.failure_streak = 2;
                driver.health.coherent = false;
            }
            if matches!(case, "urgent" | "deadline") {
                let mut health = healthy();
                if case == "urgent" {
                    health.unpaid_credit = true;
                }
                if case == "deadline" {
                    health.next_cutoff = Some(12);
                }
                driver.refresh_observation = Some(CurrentObservation {
                    health,
                    candidates: vec![],
                });
            }
            let usage = shared.usage().unwrap();
            let tick = monitor.tick(10, &mut driver).unwrap();
            assert!(tick.post_scan_reconciled);
            assert_eq!(driver.reconcile_inputs.len(), 2);
            assert!(driver.ids.is_empty());
            let writes = if version == PolicyVersion::V1 || matches!(case, "urgent" | "deadline") {
                3
            } else {
                2
            };
            assert_eq!(monitor.store.journal.sequence(), 1 + writes, "{case}");
            assert_eq!(
                shared.usage().unwrap().observation_records,
                usage.observation_records + writes,
                "{case}"
            );
            assert_eq!(
                tick.next_poll,
                match case {
                    "urgent" => 15,
                    "deadline" => 12,
                    "backoff" => 30,
                    _ => 40,
                },
                "{case}"
            );
            assert_eq!(
                monitor.state.failure_streak,
                if case == "backoff" { 3 } else { 0 }
            );
            let durable = monitor.store.load().unwrap();
            assert_eq!(&durable, monitor.state());
            assert!(durable.catchup_complete);
            assert_eq!(durable.cursor.height, 1);
            drop(monitor);
            let store = EncryptedMonitorStore::open(
                &dir.join("journal"),
                &dir.join("keyring"),
                version.digest(),
                shared.clone(),
            )
            .unwrap();
            assert_eq!(store.load().unwrap(), durable);
            assert_eq!(store.journal.sequence(), 1 + writes);
            let lease = AccountLease::from_role_lease(&dir, shared.role_lease().unwrap()).unwrap();
            let reopened = Monitor::open(lease, store).unwrap();
            assert!(!reopened.readiness(10));
            assert_eq!(reopened.state.next_poll, 0);
            assert_eq!(reopened.state.failure_streak, durable.failure_streak);
        }
    }

    struct RefuseCompleteStore(EncryptedMonitorStore);
    impl DurableMonitorStore for RefuseCompleteStore {
        fn role_budget(&self) -> Option<SharedRoleBudget> {
            self.0.role_budget()
        }
        fn role_lease(&self) -> Result<RoleLease> {
            self.0.role_lease()
        }
        fn load(&self) -> Result<SchedulerState> {
            self.0.load()
        }
        fn commit(&mut self, state: &SchedulerState, class: WriteClass) -> Result<()> {
            if state.catchup_complete {
                return Err(Error::Persistence);
            }
            self.0.commit(state, class)
        }
    }

    #[test]
    fn encrypted_complete_cursor_refusal_restores_provisional_schedule_and_streak() {
        use crate::public_policy::PolicyVersion;
        let (monitor, shared, dir) =
            encrypted_monitor("complete-cursor-refusal", PolicyVersion::V1_1);
        let mut monitor =
            Monitor::open(monitor._lease, RefuseCompleteStore(monitor.store)).unwrap();
        monitor.state.failure_streak = 2;
        let original = monitor.state.clone();
        let mut driver = Driver::new();
        driver.target = 1;
        driver.health.coherent = false;
        assert_eq!(
            monitor.tick(10, &mut driver).unwrap_err(),
            Error::Persistence
        );
        assert_eq!(driver.reconcile_inputs.len(), 1);
        assert_eq!(monitor.state.cursor, original.cursor);
        assert_eq!(monitor.state.catchup_complete, original.catchup_complete);
        assert_eq!(monitor.state.next_poll, original.next_poll);
        assert_eq!(monitor.state.failure_streak, original.failure_streak);
        assert!(!monitor.readiness(10));
        let durable = monitor.store.load().unwrap();
        assert_eq!(durable.cursor, original.cursor);
        assert_eq!(durable.failure_streak, 2);
        assert_eq!(monitor.store.0.journal.sequence(), 2);
        drop(monitor);
        let store = EncryptedMonitorStore::open(
            &dir.join("journal"),
            &dir.join("keyring"),
            PolicyVersion::V1_1.digest(),
            shared,
        )
        .unwrap();
        assert_eq!(store.load().unwrap(), durable);
    }

    #[test]
    fn encrypted_post_scan_error_restores_live_schedule_and_keeps_durable_complete_page() {
        use crate::public_policy::PolicyVersion;
        let (mut monitor, shared, dir) =
            encrypted_monitor("post-scan-error-schedule", PolicyVersion::V1_1);
        monitor.state.failure_streak = 2;
        let mut driver = Driver::new();
        driver.target = 1;
        driver.refresh_error = Some(Error::Adapter);
        assert_eq!(monitor.tick(10, &mut driver).unwrap_err(), Error::Adapter);
        assert_eq!(driver.reconcile_inputs.len(), 2);
        assert_eq!(monitor.state.next_poll, 0);
        assert_eq!(monitor.state.failure_streak, 2);
        assert!(monitor.state.catchup_complete);
        assert_eq!(monitor.state.cursor.height, 1);
        assert!(!monitor.state.health.coherent);
        assert!(!monitor.readiness(10));
        let durable = monitor.store.load().unwrap();
        assert!(durable.catchup_complete);
        assert_eq!(durable.cursor.height, 1);
        assert_eq!(durable.next_poll, 40);
        assert_eq!(durable.failure_streak, 0);
        assert!(durable.health.coherent);
        assert_eq!(monitor.store.journal.sequence(), 3);
        drop(monitor);
        let store = EncryptedMonitorStore::open(
            &dir.join("journal"),
            &dir.join("keyring"),
            PolicyVersion::V1_1.digest(),
            shared.clone(),
        )
        .unwrap();
        assert_eq!(store.load().unwrap(), durable);
        let lease = AccountLease::from_role_lease(&dir, shared.role_lease().unwrap()).unwrap();
        let reopened = Monitor::open(lease, store).unwrap();
        assert!(!reopened.readiness(10));
        assert_eq!(reopened.state.next_poll, 0);
    }

    #[test]
    fn encrypted_v1_1_cursor_quota_refusal_preserves_durable_schedule_without_refresh_or_reserve() {
        use crate::public_policy::PolicyVersion;
        let (mut monitor, shared, _) =
            encrypted_monitor("complete-cursor-quota", PolicyVersion::V1_1);
        monitor.state.failure_streak = 2;
        let mut driver = Driver::new();
        driver.target = 1;
        driver.health.coherent = false;
        driver.pressure_on_scan = Some(shared.clone());
        let tick = monitor.tick(10, &mut driver).unwrap();
        assert!(!tick.ready);
        assert!(!tick.post_scan_reconciled);
        assert_eq!(driver.reconcile_inputs.len(), 1);
        assert_eq!(monitor.state.cursor, ScanCursor::default());
        assert!(!monitor.state.catchup_complete);
        assert_eq!(monitor.state.failure_streak, 3);
        assert_eq!(tick.next_poll, 30);
        let durable = monitor.store.load().unwrap();
        assert_eq!(durable.cursor, ScanCursor::default());
        assert_eq!(durable.next_poll, 0);
        assert_eq!(durable.failure_streak, 2);
        assert_eq!(monitor.store.journal.sequence(), 2);
        assert_eq!(shared.usage().unwrap().observation_records, 61440);
        assert!(
            tick.alarms
                .iter()
                .any(|alarm| alarm.class == AlarmClass::StorageInsufficient)
        );
    }

    #[test]
    fn completed_advancing_scan_refreshes_health_without_second_dispatch() {
        let mut monitor = monitor("post-scan-health");
        let mut driver = Driver::new();
        driver.target = 1;
        driver.health.retry_after = Some(10);
        driver.candidates = vec![candidate(RecoveryAction::RefundCec)];
        let mut fresh = healthy();
        fresh.unpaid_credit = true;
        fresh.gas_adequate = false;
        driver.refresh_observation = Some(CurrentObservation {
            health: fresh,
            candidates: vec![candidate(RecoveryAction::RefundEth)],
        });
        let tick = monitor.tick(10, &mut driver).unwrap();
        assert_eq!(driver.reconcile_inputs, vec![(10, None), (10, Some(10))]);
        assert_eq!(
            driver.calls,
            vec!["current", "dispatch", "old-receipts", "page", "current"]
        );
        assert_eq!(driver.ids.len(), 1);
        assert!(tick.post_scan_reconciled);
        assert!(tick.dispatched.is_some());
        assert_eq!(tick.next_poll, 15);
        assert!(!tick.ready);
        assert!(monitor.state.health.unpaid_credit);
        assert!(!monitor.state.health.gas_adequate);
        assert!(
            tick.alarms
                .iter()
                .any(|a| a.class == AlarmClass::GasInsufficient)
        );
        assert_eq!(monitor.store.load().unwrap().health, monitor.state.health);
    }

    #[test]
    fn post_scan_refresh_skips_partial_zero_unavailable_backoff_and_scan_refusal() {
        for case in ["partial", "zero", "unavailable", "backoff", "scan-refusal"] {
            let mut monitor = monitor(case);
            let mut driver = Driver::new();
            driver.target = match case {
                "partial" => u64::from(JOB_HEADERS) + 1,
                "zero" => 0,
                _ => 1,
            };
            if case == "unavailable" {
                driver.health.eth_available = false;
            }
            if case == "backoff" {
                driver.health.retry_after = Some(11);
            }
            if case == "scan-refusal" {
                driver.scan_error = Some(Error::Limit);
            }
            let tick = monitor.tick(10, &mut driver).unwrap();
            assert_eq!(driver.reconcile_inputs.len(), 1, "{case}");
            assert!(!tick.post_scan_reconciled, "{case}");
            assert!(tick.dispatched.is_none(), "{case}");
            if case != "zero" {
                assert!(!tick.ready, "{case}");
            }
            if case == "scan-refusal" {
                assert!(!monitor.state.health.storage_adequate);
                assert!(
                    tick.alarms
                        .iter()
                        .any(|a| a.class == AlarmClass::StorageInsufficient)
                );
            }
        }
    }

    #[test]
    fn post_scan_refresh_limit_alarms_and_unknown_failure_never_reports_ready() {
        for limited in [true, false] {
            let mut monitor = monitor("post-scan-refusal");
            let mut driver = Driver::new();
            driver.target = 1;
            driver.refresh_error = Some(if limited {
                Error::Limit
            } else {
                Error::Adapter
            });
            let result = monitor.tick(10, &mut driver);
            assert_eq!(driver.reconcile_inputs.len(), 2);
            assert!(driver.ids.is_empty());
            assert!(monitor.store.load().unwrap().catchup_complete);
            if limited {
                let tick = result.unwrap();
                assert!(!tick.post_scan_reconciled);
                assert!(!tick.ready);
                assert!(!monitor.state.health.storage_adequate);
                assert!(
                    tick.alarms
                        .iter()
                        .any(|a| a.class == AlarmClass::StorageInsufficient)
                );
            } else {
                assert_eq!(result.unwrap_err(), Error::Adapter);
                assert!(!monitor.readiness(10));
            }
        }
    }

    /// Component adapter with an independently encrypted retained scan. Reads
    /// overlay that retained state; scanning never updates the engine itself.
    struct RetainedScanAdapter {
        inner: crate::engine::public_tests::Adapter,
        journal: PublicJournal,
        coverage: crate::public_policy::ScanCoverage,
        target: u64,
        observations: usize,
        pressure_on_refresh: bool,
    }
    impl crate::adapter::ChainAdapter for RetainedScanAdapter {
        fn external_network(&self) -> crate::terms::ExternalNetwork {
            crate::adapter::ChainAdapter::external_network(&self.inner)
        }
        fn version(&self) -> u32 {
            crate::adapter::ChainAdapter::version(&self.inner)
        }
        fn observe(&mut self, a: &crate::terms::Agreement) -> Result<crate::adapter::Observation> {
            crate::adapter::ChainAdapter::observe(&mut self.inner, a)
        }
        fn collect_public_disclosure(
            &mut self,
            a: &crate::terms::Agreement,
        ) -> Result<Option<crate::adapter::PublicDisclosure>> {
            crate::adapter::ChainAdapter::collect_public_disclosure(&mut self.inner, a)
        }
        fn observe_public(
            &mut self,
            a: &crate::terms::Agreement,
        ) -> Result<crate::public_policy::PublicObservation> {
            self.observations += 1;
            if self.observations == 2 && self.pressure_on_refresh {
                let budget = self.journal.budget();
                budget.test_pressure_observation_records(
                    61440 - budget.usage()?.observation_records,
                )?;
            }
            let mut observation = crate::adapter::ChainAdapter::observe_public(&mut self.inner, a)?;
            observation.scan_coverage = self.coverage.clone();
            Ok(observation)
        }
        fn validate_artifacts(
            &mut self,
            a: &crate::terms::Agreement,
            claim: &[u8],
            refund: &[u8],
        ) -> Result<()> {
            crate::adapter::ChainAdapter::validate_artifacts(&mut self.inner, a, claim, refund)
        }
        fn validate_lock(&mut self, a: &crate::terms::Agreement, lock: &[u8]) -> Result<()> {
            crate::adapter::ChainAdapter::validate_lock(&mut self.inner, a, lock)
        }
        fn prepare(
            &mut self,
            a: &crate::terms::Agreement,
            action: crate::adapter::Action,
            intent: Hash,
            signer: &crate::adapter::SignerRef,
            permit: Option<&crate::adapter::ExposurePermit<'_>>,
        ) -> Result<crate::adapter::PreparedEffect> {
            crate::adapter::ChainAdapter::prepare(
                &mut self.inner,
                a,
                action,
                intent,
                signer,
                permit,
            )
        }
        fn validate_effect(
            &mut self,
            a: &crate::terms::Agreement,
            effect: &crate::adapter::PreparedEffect,
        ) -> Result<()> {
            crate::adapter::ChainAdapter::validate_effect(&mut self.inner, a, effect)
        }
        fn submit(
            &mut self,
            effect: &crate::adapter::PreparedEffect,
            permit: Option<&crate::adapter::ExposurePermit<'_>>,
        ) -> Result<crate::adapter::Receipt> {
            crate::adapter::ChainAdapter::submit(&mut self.inner, effect, permit)
        }
    }
    impl MonitorAdapter for RetainedScanAdapter {
        fn monitor_budget(&self) -> Option<SharedRoleBudget> {
            Some(self.journal.budget())
        }
        fn configure_eth_not_before(&mut self, _: u64, _: Option<u64>) {}
        fn monitor_retry_after(&self) -> Option<u64> {
            None
        }
        fn monitor_unmined(&self) -> bool {
            false
        }
        fn monitor_account(&self) -> (u64, Address) {
            let lease = self.journal.budget().role_lease().unwrap();
            (lease.chain(), lease.address())
        }
        fn monitor_retained_receipts(&mut self, _: ScanCursor) -> Result<()> {
            Ok(())
        }
        fn monitor_scan_page(&mut self, start: ScanCursor, maximum: u16) -> Result<ScanPage> {
            let headers = self
                .target
                .saturating_sub(start.height)
                .min(u64::from(maximum));
            let height = start.height + headers;
            let end = if headers == 0 {
                start
            } else {
                ScanCursor {
                    height,
                    hash: crate::hash(&height.to_be_bytes()),
                }
            };
            let coverage = crate::public_policy::ScanCoverage {
                complete: height >= self.target,
                from_height: 0,
                through_height: height,
                retained_headers: height,
            };
            let bytes = serde_json::to_vec(&coverage).map_err(|_| Error::State)?;
            self.journal.append_observation(
                self.journal.sequence(),
                self.journal.state_digest(),
                &bytes,
                crate::hash(&bytes),
                "COMPONENT_RETAINED_SCAN_PAGE",
                WriteClass::Routine,
            )?;
            self.coverage = coverage;
            Ok(ScanPage {
                start,
                end,
                headers: headers as u16,
                complete: self.coverage.complete,
            })
        }
        fn monitor_extra_candidates(&self, _: u64) -> Result<Vec<RecoveryCandidate>> {
            Ok(vec![])
        }
        fn monitor_operation_complete(&self, _: &ScheduledIntent) -> Result<bool> {
            Ok(false)
        }
    }

    #[test]
    fn actual_engine_post_scan_observation_is_durable_and_routine_quota_refuses_without_reserve() {
        use crate::{
            engine::{
                SwapEngine,
                public_tests::{Adapter, Dirs, Signers, accept, bind_fixture_accounts, refs},
            },
            public_policy::{PolicyVersion, tests::fixture as policy_fixture},
            terms::Role,
        };
        for case in ["complete", "partial", "zero", "refresh-quota"] {
            let (policy, mut agreement, mut observation) = policy_fixture(1000);
            agreement.confirmation_policy = PolicyVersion::V1_1.digest();
            let fees = PolicyVersion::V1_1.action_fee();
            agreement.fees.external_funding_max = fees[0];
            agreement.fees.external_claim_max = fees[1];
            agreement.fees.external_refund_max = fees[2];
            agreement.fees.external_withdrawal_max = fees[3];
            let dirs = Dirs::new();
            bind_fixture_accounts(&dirs, &mut agreement, &mut observation);
            let shared = dirs.budget(&agreement, Role::ExternalContributor);
            let mut engine = SwapEngine::create_public_fixture(
                &dirs.journal,
                &dirs.keys,
                policy.clone(),
                shared.clone(),
            )
            .unwrap();
            let mut inner = Adapter::new(observation, &agreement);
            let swap = accept(
                &mut engine,
                agreement,
                Role::ExternalContributor,
                &mut inner,
            );
            let initial_height = inner.observation.scan_coverage.through_height;
            let initial_cursor = ScanCursor {
                height: initial_height,
                hash: inner.observation.eth.as_ref().unwrap().latest.block_hash,
            };
            let target = initial_height
                + match case {
                    "partial" => u64::from(JOB_HEADERS) + 1,
                    "zero" => 0,
                    _ => 1,
                };
            // Acceptance had complete coverage. A later tip leaves that exact
            // retained prefix incomplete without rewinding any prior history.
            inner.observation.scan_coverage.complete = case == "zero";
            if target > initial_height {
                let eth = inner.observation.eth.as_mut().unwrap();
                eth.latest.height = target;
                eth.latest.block_hash = crate::hash(&target.to_be_bytes());
            }
            engine
                .reconcile(engine.version(), swap, &mut inner)
                .unwrap();
            assert_eq!(
                engine
                    .public_observation(swap)
                    .unwrap()
                    .scan_coverage
                    .complete,
                case == "zero"
            );
            let coverage = inner.observation.scan_coverage.clone();
            let scan_bytes = serde_json::to_vec(&coverage).unwrap();
            let scan_directory = dirs.role.join("retained-scan");
            let scan_keys = dirs.role.join("retained-scan-keys");
            let journal = PublicJournal::create(
                &scan_directory,
                &scan_keys,
                PolicyVersion::V1_1.digest(),
                &scan_bytes,
                "COMPONENT_RETAINED_SCAN_CREATED",
                shared.forecast().unwrap(),
                shared.clone(),
            )
            .unwrap();
            let mut adapter = RetainedScanAdapter {
                inner,
                journal,
                coverage,
                target,
                observations: 0,
                pressure_on_refresh: case == "refresh-quota",
            };
            let mut p = plan();
            p.swap = swap;
            p.agreement_digest = swap;
            p.policy_digest = PolicyVersion::V1_1.digest();
            p.account = shared.role_lease().unwrap().address();
            p.beneficiary = p.account;
            let monitor_directory = dirs.role.join("scan-monitor");
            let monitor_keys = dirs.role.join("scan-monitor-keys");
            let store = EncryptedMonitorStore::create(
                &monitor_directory,
                &monitor_keys,
                SchedulerState::initial(p.clone(), initial_cursor).unwrap(),
                shared.clone(),
            )
            .unwrap();
            let lease =
                AccountLease::from_role_lease(&dirs.role, shared.role_lease().unwrap()).unwrap();
            let mut monitor = Monitor::open(lease, store).unwrap();
            let before = shared.usage().unwrap();
            let mut signers = Signers;
            let refs = refs();
            let tick = {
                let mut driver = EngineMonitorDriver {
                    engine: &mut engine,
                    adapter: &mut adapter,
                    signers: &mut signers,
                    cec_signer: refs[0].clone(),
                    eth_signer: refs[1].clone(),
                    plan: p,
                    policy: policy.clone(),
                };
                monitor.tick(1000, &mut driver).unwrap()
            };
            assert!(tick.dispatched.is_none(), "{case}");
            assert_eq!(adapter.inner.prepared, 0, "{case}");
            assert_eq!(adapter.inner.submitted, 0, "{case}");
            assert_eq!(
                monitor.store.journal.sequence(),
                if case == "partial" { 11 } else { 3 },
                "{case}"
            );
            assert_eq!(
                tick.post_scan_reconciled,
                matches!(case, "complete" | "refresh-quota"),
                "{case}"
            );
            assert_eq!(
                adapter.observations,
                if matches!(case, "complete" | "refresh-quota") {
                    2
                } else {
                    1
                },
                "{case}"
            );
            assert_eq!(
                tick.headers_processed,
                if case == "partial" {
                    JOB_HEADERS
                } else if case == "zero" {
                    0
                } else {
                    1
                },
                "{case}"
            );
            let observed = engine.public_observation(swap).unwrap();
            if matches!(case, "complete" | "refresh-quota") {
                assert!(observed.scan_coverage.complete, "{case}");
                assert_eq!(observed.scan_coverage.through_height, target, "{case}");
                assert_eq!(observed.scan_coverage.retained_headers, target, "{case}");
            } else {
                assert_eq!(observed.scan_coverage.complete, case == "zero", "{case}");
                assert_eq!(
                    observed.scan_coverage.through_height, initial_height,
                    "{case}"
                );
            }
            if case == "refresh-quota" {
                assert_eq!(shared.usage().unwrap().observation_records, 61440);
                assert!(!tick.ready);
                assert!(!monitor.readiness(1000));
                assert!(
                    tick.alarms
                        .iter()
                        .any(|a| a.class == AlarmClass::StorageInsufficient)
                );
            } else {
                assert!(shared.usage().unwrap().observation_records > before.observation_records);
                assert_eq!(tick.ready, case != "partial", "{case}");
            }
            let trusted_head = engine.public_durable_recovery_identity().unwrap().0;
            drop(engine);
            let engine = SwapEngine::open_public_fixture_trusted_head(
                &dirs.journal,
                &dirs.keys,
                policy,
                shared.clone(),
                trusted_head,
            )
            .unwrap();
            let durable = engine.public_observation(swap).unwrap();
            assert_eq!(
                durable.scan_coverage.complete,
                matches!(case, "complete" | "zero"),
                "{case}"
            );
            assert_eq!(
                durable.scan_coverage.through_height,
                if case == "complete" {
                    target
                } else {
                    initial_height
                },
                "{case}"
            );
            drop(adapter);
            let mut retained = None;
            let scan_journal = PublicJournal::open(
                &scan_directory,
                &scan_keys,
                PolicyVersion::V1_1.digest(),
                |record: &PublicRecord| {
                    let bytes = match &record.update {
                        Update::FullSnapshot { state } => state,
                        Update::ObservationUpdate { observation } => observation,
                        Update::RetainedObject { .. } => return Err(Error::Rollback),
                    };
                    retained = Some(
                        serde_json::from_slice::<crate::public_policy::ScanCoverage>(bytes)
                            .map_err(|_| Error::Rollback)?,
                    );
                    Ok(crate::hash(bytes))
                },
                shared,
            )
            .unwrap();
            let retained = retained.unwrap();
            assert_eq!(retained.complete, case != "partial", "{case}");
            assert_eq!(
                retained.through_height,
                initial_height + u64::from(tick.headers_processed),
                "{case}"
            );
            drop(scan_journal);
        }
    }

    #[test]
    fn automatic_exact_recovery_acquires_evidence_after_routine_refusal_and_reopen() {
        use crate::{
            adapter::{Action, ChainAdapter, PublicSubmissionAudit},
            engine::{
                SwapEngine,
                public_tests::{
                    Adapter, Dirs, Signers, accept, bind_fixture_accounts, refs, set_funded,
                },
            },
            public_policy::{PolicyVersion, tests::fixture as policy_fixture},
            terms::Role,
        };
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            for reopen in [false, true] {
                let (policy, mut agreement, mut observation) = policy_fixture(1000);
                agreement.confirmation_policy = version.digest();
                let fees = version.action_fee();
                agreement.fees.external_funding_max = fees[0];
                agreement.fees.external_claim_max = fees[1];
                agreement.fees.external_refund_max = fees[2];
                agreement.fees.external_withdrawal_max = fees[3];
                let dirs = Dirs::new();
                bind_fixture_accounts(&dirs, &mut agreement, &mut observation);
                let shared = dirs.budget(&agreement, Role::ExternalContributor);
                let mut engine = SwapEngine::create_public_fixture(
                    &dirs.journal,
                    &dirs.keys,
                    policy.clone(),
                    shared.clone(),
                )
                .unwrap();
                let mut adapter = Adapter::new(observation, &agreement);
                let swap = accept(
                    &mut engine,
                    agreement.clone(),
                    Role::ExternalContributor,
                    &mut adapter,
                );
                set_funded(&mut adapter, &agreement);
                engine
                    .reconcile(engine.version(), swap, &mut adapter)
                    .unwrap();
                // Persist an explicit healthy-framed Unknown loss. Replay must
                // retain the unresolved accepted financial obligation.
                let known = adapter.observation.clone();
                adapter.observation.eth.as_mut().unwrap().latest_state =
                    crate::adapter::LegState::Unknown;
                adapter.observation.eth.as_mut().unwrap().finalized_state =
                    crate::adapter::LegState::Unknown;
                engine
                    .reconcile(engine.version(), swap, &mut adapter)
                    .unwrap();
                if reopen {
                    let trusted_head = engine.public_durable_recovery_identity().unwrap().0;
                    drop(engine);
                    engine = SwapEngine::open_public_fixture_trusted_head(
                        &dirs.journal,
                        &dirs.keys,
                        policy.clone(),
                        shared.clone(),
                        trusted_head,
                    )
                    .unwrap();
                }
                let mut p = plan();
                p.swap = swap;
                p.agreement_digest = swap;
                p.policy_digest = version.digest();
                p.account = shared.role_lease().unwrap().address();
                p.beneficiary = p.account;
                INTEGRATED_ACCOUNT.with(|account| account.set(p.account));
                INTEGRATED_SCAN_HEIGHT.with(|height| height.set(0));
                let state = SchedulerState::initial(p.clone(), ScanCursor::default()).unwrap();
                let store = EncryptedMonitorStore::create(
                    &dirs.role.join("recovery-monitor"),
                    &dirs.role.join("recovery-monitor-keys"),
                    state,
                    shared.clone(),
                )
                .unwrap();
                let lease = AccountLease::from_role_lease(&dirs.role, shared.role_lease().unwrap())
                    .unwrap();
                let mut monitor = Monitor::open(lease, store).unwrap();
                shared
                    .test_pressure_observation_records(
                        61440 - shared.usage().unwrap().observation_records,
                    )
                    .unwrap();
                let (_, _, mut current) = policy_fixture(agreement.external_expiry);
                current.agreement_digest = swap;
                current.cec_verified.as_mut().unwrap().state = known.cec_verified.unwrap().state;
                current.eth.as_mut().unwrap().latest_state =
                    known.eth.as_ref().unwrap().latest_state.clone();
                current.eth.as_mut().unwrap().finalized_state = known.eth.unwrap().finalized_state;
                adapter.observation = current;
                adapter.routine_eth_unavailable = true;
                let before = shared.usage().unwrap();
                let mut signers = Signers;
                let refs = refs();
                let mut driver = EngineMonitorDriver {
                    engine: &mut engine,
                    adapter: &mut adapter,
                    signers: &mut signers,
                    cec_signer: refs[0].clone(),
                    eth_signer: refs[1].clone(),
                    plan: p.clone(),
                    policy: policy.clone(),
                };
                assert_eq!(
                    driver
                        .adapter
                        .public_submission_audit(Action::RefundExternal),
                    PublicSubmissionAudit::ProtectedAdapterJournal
                );
                let tick = monitor
                    .tick(agreement.external_expiry, &mut driver)
                    .unwrap();
                assert!(tick.dispatched.is_some());
                assert_eq!(driver.adapter.prepared, 1);
                assert_eq!(driver.adapter.submitted, 1);
                assert!(driver.adapter.recovery_acquisitions >= 1);
                assert!(shared.usage().unwrap().observation_records > before.observation_records);
                let acquisitions = driver.adapter.recovery_acquisitions;
                // This retained exact operation is not a generic funded
                // watcher permission for more essential evidence acquisitions.
                let next = monitor.state().next_poll;
                monitor.tick(next, &mut driver).unwrap();
                assert_eq!(driver.adapter.recovery_acquisitions, acquisitions);
            }
        }
    }

    #[test]
    fn replacement_only_plan_acquires_exact_original_evidence_without_retirement_after_reopen() {
        use crate::{
            adapter::Action,
            engine::{
                SwapEngine,
                public_tests::{
                    Adapter, Dirs, Signers, accept, bind_fixture_accounts, refs, set_funded,
                },
            },
            public_policy::{PolicyVersion, tests::fixture as policy_fixture},
            terms::Role,
        };
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            let (policy, mut agreement, mut observation) = policy_fixture(1000);
            agreement.confirmation_policy = version.digest();
            let fees = version.action_fee();
            agreement.fees.external_funding_max = fees[0];
            agreement.fees.external_claim_max = fees[1];
            agreement.fees.external_refund_max = fees[2];
            agreement.fees.external_withdrawal_max = fees[3];
            let dirs = Dirs::new();
            bind_fixture_accounts(&dirs, &mut agreement, &mut observation);
            let shared = dirs.budget(&agreement, Role::ExternalContributor);
            let mut engine = SwapEngine::create_public_fixture(
                &dirs.journal,
                &dirs.keys,
                policy.clone(),
                shared.clone(),
            )
            .unwrap();
            let mut adapter = Adapter::new(observation, &agreement);
            let swap = accept(
                &mut engine,
                agreement.clone(),
                Role::ExternalContributor,
                &mut adapter,
            );
            let (_, _, mut current) = policy_fixture(agreement.external_expiry);
            current.agreement_digest = swap;
            adapter.observation = current;
            set_funded(&mut adapter, &agreement);
            engine
                .reconcile(engine.version(), swap, &mut adapter)
                .unwrap();
            let refs = refs();
            engine
                .execute(
                    engine.version(),
                    [80; 32],
                    swap,
                    Action::RefundExternal,
                    &refs[1],
                    &mut adapter,
                    &mut Signers,
                )
                .unwrap();
            let original = engine.public_operations(swap).unwrap()[0].clone();
            // The test adapter's exact signed-current-nonce binding is a
            // component fixture, not a real Ethereum signing/receipt claim.
            adapter.recovery_nonce = Some((original.intent, original.action));
            let mut p = plan();
            p.swap = swap;
            p.agreement_digest = swap;
            p.policy_digest = version.digest();
            p.account = shared.role_lease().unwrap().address();
            p.beneficiary = p.account;
            p.cec_refund = false;
            p.eth_refund = false;
            p.public_protective_claims = false;
            p.beneficiary_withdrawal = false;
            p.bounded_replacements = true;
            p.exact_nonce_retirement = false;
            INTEGRATED_ACCOUNT.with(|account| account.set(p.account));
            INTEGRATED_SCAN_HEIGHT.with(|height| height.set(0));
            let monitor_dir = dirs.role.join("replacement-monitor");
            let monitor_keys = dirs.role.join("replacement-monitor-keys");
            let store = EncryptedMonitorStore::create(
                &monitor_dir,
                &monitor_keys,
                SchedulerState::initial(p.clone(), ScanCursor::default()).unwrap(),
                shared.clone(),
            )
            .unwrap();
            let lease =
                AccountLease::from_role_lease(&dirs.role, shared.role_lease().unwrap()).unwrap();
            let mut monitor = Monitor::open(lease, store).unwrap();
            shared
                .test_pressure_observation_records(
                    61440 - shared.usage().unwrap().observation_records,
                )
                .unwrap();
            adapter.routine_eth_unavailable = true;
            let now = agreement.external_expiry;
            let mut signers = Signers;
            let initial_acquisitions = adapter.recovery_acquisitions;
            {
                let mut driver = EngineMonitorDriver {
                    engine: &mut engine,
                    adapter: &mut adapter,
                    signers: &mut signers,
                    cec_signer: refs[0].clone(),
                    eth_signer: refs[1].clone(),
                    plan: p.clone(),
                    policy: policy.clone(),
                };
                assert!(monitor.tick(now, &mut driver).unwrap().dispatched.is_none());
            }
            let marker = monitor.state().pending[0].clone();
            assert_eq!(
                marker.candidate.action,
                RecoveryAction::Replace {
                    original: EthIntentKind::Refund,
                    previous: original.payload_digest,
                    new_total_fee: original.fee
                }
            );
            assert_eq!(marker.candidate.operation_key, original.intent);
            assert!(!marker.candidate.direct_evidence_sufficient);
            assert!(!monitor.candidate_allowed(&marker.candidate, now));
            assert!(!p.allows(&RecoveryAction::RetireNonce {
                original: EthIntentKind::Refund,
                lineage: original.intent
            }));
            assert_eq!(adapter.prepared, 1);
            assert_eq!(adapter.submitted, 1);
            // Original Refund execution already performed its independent
            // start/preparation/body observations. This tick adds exactly one
            // acquisition for the separately retained scheduler purpose.
            assert_eq!(adapter.recovery_acquisitions, initial_acquisitions + 1);
            let trusted_head = engine.public_durable_recovery_identity().unwrap().0;
            drop(monitor);
            drop(engine);
            let mut engine = SwapEngine::open_public_fixture_trusted_head(
                &dirs.journal,
                &dirs.keys,
                policy.clone(),
                shared.clone(),
                trusted_head,
            )
            .unwrap();
            let store = EncryptedMonitorStore::open(
                &monitor_dir,
                &monitor_keys,
                version.digest(),
                shared.clone(),
            )
            .unwrap();
            let lease =
                AccountLease::from_role_lease(&dirs.role, shared.role_lease().unwrap()).unwrap();
            let mut monitor = Monitor::open(lease, store).unwrap();
            assert_eq!(monitor.state().pending, vec![marker.clone()]);
            assert!(!monitor.candidate_allowed(&marker.candidate, now));
            // Only a separately proposed current higher-fee candidate can
            // dispatch. The retained original-fee acquisition is never promoted.
            let replacement = RecoveryCandidate {
                action: RecoveryAction::Replace {
                    original: EthIntentKind::Refund,
                    previous: original.payload_digest,
                    new_total_fee: original.fee + 1,
                },
                operation_key: [87; 32],
                evidence_digest: swap,
                permit_expires_at: now + 30,
                direct_evidence_sufficient: true,
                independently_public_secret: false,
                finalized_funding_expired: false,
            };
            let expected = ScheduledIntent::new(&p, replacement.clone()).unwrap().id;
            assert_ne!(expected, marker.id);
            adapter.extra_recovery_candidates = vec![replacement];
            let mut driver = EngineMonitorDriver {
                engine: &mut engine,
                adapter: &mut adapter,
                signers: &mut signers,
                cec_signer: refs[0].clone(),
                eth_signer: refs[1].clone(),
                plan: p,
                policy,
            };
            assert_eq!(
                monitor.tick(now + 5, &mut driver).unwrap().dispatched,
                Some(expected)
            );
            assert!(
                monitor
                    .state()
                    .pending
                    .iter()
                    .any(|retained| retained == &marker)
            );
            let operations = driver.engine.public_operations(swap).unwrap();
            assert_eq!(operations.len(), 2);
            assert_eq!(operations[0].intent, original.intent);
            assert_eq!(operations[1].intent, expected);
            assert_eq!(operations[1].fee, original.fee + 1);
            assert_eq!(driver.adapter.prepared, 2);
            assert_eq!(driver.adapter.submitted, 2);
            // The immutable acquisition marker for the superseded original
            // remains first. It must not hide the current exact lineage's
            // separately persisted marker at routine saturation.
            driver.adapter.extra_recovery_candidates.clear();
            driver.adapter.recovery_nonce = Some((expected, original.action));
            let acquisitions = driver.adapter.recovery_acquisitions;
            let next = monitor.state().next_poll;
            assert!(
                monitor
                    .tick(next, &mut driver)
                    .unwrap()
                    .dispatched
                    .is_none()
            );
            assert_eq!(driver.adapter.recovery_acquisitions, acquisitions + 1);
            assert_eq!(driver.adapter.prepared, 2);
            assert_eq!(driver.adapter.submitted, 2);
            assert_eq!(monitor.state().pending.first(), Some(&marker));
            assert!(monitor.state().pending.iter().any(|pending| {
                pending.candidate.operation_key == expected
                    && !pending.candidate.direct_evidence_sufficient
                    && matches!(pending.candidate.action, RecoveryAction::Replace { .. })
            }));
        }
    }

    #[test]
    fn encrypted_monitor_routine_pressure_cannot_spend_forecast_reserve() {
        use crate::public_policy::PolicyVersion;
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            let dir = fixture("routine-no-forecast-reserve");
            let mut p = fixture_plan(&dir);
            p.policy_digest = version.digest();
            let lease = AccountLease::acquire(&dir, p.chain, p.account).unwrap();
            let shared = SharedRoleBudget::create(
                &dir,
                &dir.join("budget"),
                &dir.join("budget-keyring"),
                version.digest(),
                Usage::default(),
                lease.role_lease(),
                p.agreement_digest,
            )
            .unwrap();
            let mut state = SchedulerState::initial(p, ScanCursor::default()).unwrap();
            let mut store = EncryptedMonitorStore::create(
                &dir.join("journal"),
                &dir.join("keyring"),
                state.clone(),
                shared.clone(),
            )
            .unwrap();
            state.projection_basis = Some(ProjectionBasis {
                baseline: shared.usage().unwrap(),
                accepted_at: 1000,
                horizon_end: 2000,
            });
            state.last_clock = Some(1000);
            store.commit(&state, WriteClass::Routine).unwrap();
            shared
                .test_pressure_observation_records(
                    61440 - shared.usage().unwrap().observation_records,
                )
                .unwrap();
            let usage = shared.usage().unwrap();
            let head = shared.head().unwrap();
            let forecast = shared.forecast().unwrap();
            state.last_clock = Some(1030);
            state.heartbeat = Some(1030);
            assert_eq!(
                store.commit(&state, WriteClass::Routine).err(),
                Some(Error::Limit)
            );
            assert_eq!(shared.usage().unwrap(), usage);
            assert_eq!(shared.head().unwrap(), head);
            assert_eq!(shared.forecast().unwrap(), forecast);
            // An actual durable recovery transition still has its reserved
            // observation slot; it does not renew the exposure forecast.
            state.pending.push(
                ScheduledIntent::new(&state.plan, candidate(RecoveryAction::RefundEth)).unwrap(),
            );
            store.commit(&state, WriteClass::EssentialRecovery).unwrap();
            assert_eq!(
                shared.usage().unwrap().observation_records,
                usage.observation_records + 1
            );
            assert_eq!(shared.forecast().unwrap(), forecast);
            drop(store);
            let opened = EncryptedMonitorStore::open(
                &dir.join("journal"),
                &dir.join("keyring"),
                version.digest(),
                shared,
            )
            .unwrap();
            assert_eq!(opened.load().unwrap(), state);
        }
    }

    #[test]
    fn encrypted_monitor_initial_clock_before_admission_safety_bound_preserves_forecast() {
        let dir = fixture("admission-safety-upper");
        let p = fixture_plan(&dir);
        let lease = AccountLease::acquire(&dir, p.chain, p.account).unwrap();
        let shared = budget(&dir, true, &lease);
        let mut state = SchedulerState::initial(p, ScanCursor::default()).unwrap();
        let mut store = EncryptedMonitorStore::create(
            &dir.join("journal"),
            &dir.join("keyring"),
            state.clone(),
            shared.clone(),
        )
        .unwrap();
        let declared = shared.forecast().unwrap();
        let basis = ProjectionBasis {
            baseline: shared.usage().unwrap(),
            accepted_at: 1005,
            horizon_end: 2000,
        };
        state.projection_basis = Some(basis);
        state.last_clock = Some(1000);
        store.commit(&state, WriteClass::Routine).unwrap();
        assert_eq!(shared.forecast().unwrap(), declared);
        drop(store);
        let store = EncryptedMonitorStore::open(
            &dir.join("journal"),
            &dir.join("keyring"),
            state.plan.policy_digest,
            shared.clone(),
        )
        .unwrap();
        assert_eq!(store.load().unwrap(), state);
        let mut monitor = Monitor::open(lease, store).unwrap();
        assert!(matches!(monitor.check_clock(999), Err(Error::Deadline)));
        assert_eq!(shared.forecast().unwrap(), declared);
        assert_eq!(monitor.state().projection_basis, Some(basis));
    }

    #[test]
    fn engine_and_monitor_creation_replay_preserve_nonzero_shared_forecast() {
        use crate::{
            engine::{
                SwapEngine,
                public_tests::{Dirs, bind_fixture_accounts},
            },
            public_policy::{PolicyVersion, tests::fixture as policy_fixture},
            terms::Role,
        };
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            let (policy, mut agreement, mut observation) = policy_fixture(1000);
            let dirs = Dirs::new();
            agreement.confirmation_policy = version.digest();
            let fees = version.action_fee();
            agreement.fees.external_funding_max = fees[0];
            agreement.fees.external_claim_max = fees[1];
            agreement.fees.external_refund_max = fees[2];
            agreement.fees.external_withdrawal_max = fees[3];
            bind_fixture_accounts(&dirs, &mut agreement, &mut observation);
            policy.accepts(&agreement).unwrap();
            let shared = dirs.budget(&agreement, Role::CecContributor);
            shared
                .increase_forecast(Usage {
                    native_bytes: 8 * 1024 * 1024,
                    metadata_bytes: 1024 * 1024,
                    files: 384,
                    ..Usage::default()
                })
                .unwrap();
            let forecast = shared.forecast().unwrap();
            assert_ne!(forecast, Usage::default());
            let engine = SwapEngine::create_public_fixture(
                &dirs.journal,
                &dirs.keys,
                policy.clone(),
                shared.clone(),
            )
            .unwrap();
            assert_eq!(shared.forecast().unwrap(), forecast);
            // Recovery opens the same authenticated journal writer lease.
            drop(engine);
            let engine_head = SwapEngine::capture_public_recovery(
                &dirs.journal,
                &dirs.keys,
                policy.clone(),
                shared.clone(),
            )
            .unwrap()
            .retained_head()
            .unwrap();
            let mut plan = plan();
            plan.swap = agreement.digest().unwrap();
            plan.agreement_digest = plan.swap;
            plan.policy_digest = version.digest();
            plan.account = shared.role_lease().unwrap().address();
            plan.beneficiary = plan.account;
            let mut state = SchedulerState::initial(plan, ScanCursor::default()).unwrap();
            let monitor_directory = dirs.role.join("nonzero-monitor");
            let monitor_keys = dirs.role.join("nonzero-monitor-keys");
            let mut store = EncryptedMonitorStore::create(
                &monitor_directory,
                &monitor_keys,
                state.clone(),
                shared.clone(),
            )
            .unwrap();
            assert!(store.role_budget().unwrap().same_budget(&shared));
            assert_eq!(shared.forecast().unwrap(), forecast);
            state.next_poll = 1234;
            store.commit(&state, WriteClass::Routine).unwrap();
            let usage = shared.usage().unwrap();
            let budget_head = shared.head().unwrap();
            let original_owner = shared.role_lease().unwrap();
            drop(store);
            drop(shared);
            let shared = SharedRoleBudget::open(
                &dirs.role,
                &dirs.budget_dir,
                &dirs.budget_keys,
                version.digest(),
                original_owner,
                agreement.digest().unwrap(),
            )
            .unwrap();
            assert_eq!(shared.forecast().unwrap(), forecast);
            let engine = SwapEngine::open_public_fixture_trusted_head(
                &dirs.journal,
                &dirs.keys,
                policy.clone(),
                shared.clone(),
                engine_head,
            )
            .unwrap();
            let store = EncryptedMonitorStore::open(
                &monitor_directory,
                &monitor_keys,
                version.digest(),
                shared.clone(),
            )
            .unwrap();
            assert!(engine.public_role_budget().unwrap().same_budget(&shared));
            assert!(store.role_budget().unwrap().same_budget(&shared));
            assert_eq!(store.load().unwrap(), state);
            drop(engine);
            assert_eq!(
                SwapEngine::capture_public_recovery(
                    &dirs.journal,
                    &dirs.keys,
                    policy,
                    shared.clone()
                )
                .unwrap()
                .retained_head()
                .unwrap(),
                engine_head
            );
            assert_eq!(shared.forecast().unwrap(), forecast);
            assert_eq!(shared.usage().unwrap(), usage);
            assert_eq!(shared.head().unwrap(), budget_head);
        }
    }

    #[test]
    fn encrypted_routine_pressure_preserves_scan_anchor_and_only_new_intent_or_completion_spends_reserve()
     {
        let dir = fixture("routine-pressure");
        let p = fixture_plan(&dir);
        let lease = AccountLease::acquire(&dir, p.chain, p.account).unwrap();
        let shared = budget(&dir, true, &lease);
        let store = EncryptedMonitorStore::create(
            &dir.join("journal"),
            &dir.join("keyring"),
            SchedulerState::initial(p, ScanCursor::default()).unwrap(),
            shared.clone(),
        )
        .unwrap();
        let mut monitor = Monitor::open(lease, store).unwrap();
        let mut driver = Driver::new();
        driver.target = 256;
        // Conservative authenticated quota fault injection happens after the
        // current routine health write and before an advancing scan page.
        driver.pressure_on_scan = Some(shared.clone());
        let tick = monitor.tick(10, &mut driver).unwrap();
        assert_eq!(tick.headers_processed, 256);
        assert_eq!(driver.reconcile_inputs, vec![(10, None)]);
        assert!(!tick.post_scan_reconciled);
        assert!(!tick.ready);
        assert_eq!(monitor.state.cursor, ScanCursor::default());
        assert_eq!(monitor.store.load().unwrap().cursor, ScanCursor::default());
        assert_eq!(shared.usage().unwrap().observation_records, 61440);
        driver.candidates = vec![candidate(RecoveryAction::RefundCec)];
        driver.pending = true;
        driver.health.unmined = true;
        let before = shared.usage().unwrap();
        let new = monitor.tick(40, &mut driver).unwrap();
        assert!(new.dispatched.is_some());
        let after_new = shared.usage().unwrap();
        assert_eq!(
            after_new.observation_records,
            before.observation_records + 1,
            "ONLY_NEW_STABLE_INTENT_SPENDS_ONE_RESERVED_RECORD"
        );
        assert_eq!(monitor.store.load().unwrap().pending.len(), 1);
        let head = shared.head().unwrap();
        for now in [45, 50, 55] {
            assert_eq!(
                monitor.tick(now, &mut driver).unwrap().dispatched,
                new.dispatched
            );
            assert_eq!(
                shared.usage().unwrap(),
                after_new,
                "UNCHANGED_PENDING_POLL_DOES_NOT_SPEND_RESERVE"
            );
            assert_eq!(shared.head().unwrap(), head);
        }
        // Completed is an explicit driver proof result, never inferred from ACK.
        driver.pending = false;
        monitor.tick(60, &mut driver).unwrap();
        assert_eq!(
            shared.usage().unwrap().observation_records,
            after_new.observation_records + 1
        );
        let state = monitor.store.load().unwrap();
        assert!(state.pending.is_empty());
        assert_eq!(state.completed, vec![new.dispatched.unwrap()]);
    }

    #[test]
    fn recovery_plan_exact_permissions_public_secret_and_disabled_mainnet() {
        let mut m = monitor("permissions");
        m.state.health = healthy();
        assert!(m.candidate_allowed(&candidate(RecoveryAction::RefundCec), 10));
        assert!(!m.candidate_allowed(&candidate(RecoveryAction::ClaimEthPublic), 10));
        let mut c = candidate(RecoveryAction::ClaimEthPublic);
        c.independently_public_secret = true;
        assert!(m.candidate_allowed(&c, 10));
        c.permit_expires_at = 10;
        assert!(!m.candidate_allowed(&c, 10));
        assert!(!m.candidate_allowed(
            &candidate(RecoveryAction::WithdrawBeneficiary {
                destination: [6; 20]
            }),
            10
        ));
        let mut c = candidate(RecoveryAction::RetireNonce {
            original: EthIntentKind::Fund,
            lineage: [10; 32],
        });
        assert!(!m.candidate_allowed(&c, 10));
        c.finalized_funding_expired = true;
        assert!(m.candidate_allowed(&c, 10));
        let digest = m.state.plan.digest().unwrap();
        m.state.plan.eth_refund = false;
        assert_ne!(digest, m.state.plan.digest().unwrap());
        assert!(!m.candidate_allowed(&candidate(RecoveryAction::RefundEth), 10));
        m.state.plan.chain = 1;
        assert_eq!(m.state.plan.digest(), Err(Error::Terms));
    }

    #[test]
    fn normal_and_all_urgent_triggers_and_heartbeat_boundary() {
        let mut m = monitor("polling");
        let mut d = Driver::new();
        assert_eq!(m.tick(0, &mut d).unwrap().next_poll, 30);
        assert!(m.readiness(60));
        assert!(!m.readiness(61));
        d.health.next_cutoff = Some(1831);
        assert_eq!(m.tick(30, &mut d).unwrap().next_poll, 60); // 1801 seconds
        d.health.next_cutoff = Some(1860);
        assert_eq!(m.tick(60, &mut d).unwrap().next_poll, 65); // equality 1800
        d.health.next_cutoff = None;
        d.health.unmined = true;
        assert_eq!(m.tick(65, &mut d).unwrap().next_poll, 70);
        d.health.unmined = false;
        d.health.unpaid_credit = true;
        assert_eq!(m.tick(70, &mut d).unwrap().next_poll, 75);
        d.health.gas_adequate = false;
        assert!(!m.tick(75, &mut d).unwrap().ready);
    }

    #[test]
    fn backoff_retry_after_keeps_independent_cec_recovery() {
        let mut m = monitor("backoff");
        let mut d = Driver::new();
        d.health.coherent = false;
        d.health.eth_available = false;
        let mut now = 0;
        for delay in [5, 10, 20, 30, 60, 60] {
            let t = m.tick(now, &mut d).unwrap();
            assert_eq!(t.next_poll, now + delay);
            now = t.next_poll;
        }
        d.health = healthy();
        assert_eq!(m.tick(now, &mut d).unwrap().next_poll, now + 30);
        now += 30;
        d.health.retry_after = Some(now + 301);
        d.health.unpaid_credit = true;
        d.candidates = vec![candidate(RecoveryAction::RefundEth)];
        m.tick(now, &mut d).unwrap();
        // At the second tick ETH is explicitly embargoed, while CEC is still live.
        now += 5;
        d.calls.clear();
        let mut c = candidate(RecoveryAction::RefundCec);
        c.operation_key = [11; 32];
        d.candidates = vec![c];
        let t = m.tick(now, &mut d).unwrap();
        assert_eq!(d.received_not_before, Some(now - 5 + 301));
        assert!(t.dispatched.is_some());
        assert_eq!(d.calls, vec!["current", "dispatch"]);
        assert!(
            t.alarms
                .iter()
                .any(|a| a.class == AlarmClass::ScheduleMissed)
        );
        assert_eq!(t.next_poll, now + 5);
    }

    #[test]
    fn current_recovery_precedes_old_receipts_and_bounded_catchup() {
        let mut m = monitor("catchup");
        m.state.cursor = ScanCursor {
            height: 9000,
            hash: [12; 32],
        };
        let mut d = Driver::new();
        d.target = 18000;
        d.candidates = vec![candidate(RecoveryAction::RefundCec)];
        let t = m.tick(0, &mut d).unwrap();
        assert_eq!(&d.calls[..3], &["current", "dispatch", "old-receipts"]);
        assert_eq!(d.calls.iter().filter(|s| **s == "page").count(), 8);
        assert_eq!(t.headers_processed, 2048);
        assert!(!t.ready);
        assert_eq!(m.state.cursor.height, 11048);
        assert_eq!(m.state.cursor.hash, [9; 32]);
        // Old receipt handling is independent of its distance (>8192) from tip.
        assert!(18000 - 9000 > 8192);
        while !m.state.catchup_complete {
            let now = m.state.next_poll;
            m.tick(now, &mut d).unwrap();
        }
        assert_eq!(m.state.cursor.height, 18000);
    }

    #[test]
    fn encrypted_monitor_refuses_distinct_budget_under_same_role_owner() {
        let dir = fixture("split-budget");
        let p = fixture_plan(&dir);
        let lease = AccountLease::acquire(&dir, p.chain, p.account).unwrap();
        let shared = budget(&dir, true, &lease);
        assert!(matches!(
            SharedRoleBudget::create(
                &dir,
                &dir.join("other-budget"),
                &dir.join("other-budget-keys"),
                p.policy_digest,
                Usage::default(),
                lease.role_lease(),
                p.agreement_digest,
            ),
            Err(Error::Rollback)
        ));
        assert!(shared.same_budget(&shared.clone()));
        let other_dir = fixture("split-budget-other-owner");
        let other_plan = fixture_plan(&other_dir);
        let other_lease =
            AccountLease::acquire(&other_dir, other_plan.chain, other_plan.account).unwrap();
        let other = budget(&other_dir, true, &other_lease);
        assert!(!shared.same_budget(&other));
        let store = EncryptedMonitorStore::create(
            &dir.join("monitor"),
            &dir.join("monitor-keys"),
            SchedulerState::initial(p, ScanCursor::default()).unwrap(),
            shared.clone(),
        )
        .unwrap();
        let mut monitor = Monitor::open(lease, store).unwrap();
        let before = shared.usage().unwrap();
        let mut driver = Driver::new();
        driver.role_budget = Some(other);
        assert!(matches!(
            monitor.tick(1000, &mut driver),
            Err(Error::Intent)
        ));
        assert!(driver.calls.is_empty());
        assert_eq!(shared.usage().unwrap(), before);
    }

    #[test]
    fn encrypted_restart_reissues_same_intent_and_refuses_overlap() {
        let dir = fixture("encrypted-restart");
        let p = fixture_plan(&dir);
        let journal = dir.join("journal");
        let keyring = dir.join("keyring");
        let started = Instant::now();
        let lease = AccountLease::acquire(&dir, p.chain, p.account).unwrap();
        let store = EncryptedMonitorStore::create(
            &journal,
            &keyring,
            SchedulerState::initial(p.clone(), ScanCursor::default()).unwrap(),
            budget(&dir, true, &lease),
        )
        .unwrap();
        let mut m = Monitor::open(lease, store).unwrap();
        let mut d = Driver::new();
        d.candidates = vec![candidate(RecoveryAction::RefundEth)];
        d.fail_dispatch = true;
        assert_eq!(m.tick(0, &mut d).unwrap_err(), Error::Adapter);
        let id = d.ids[0];
        let alarm = m.operation_failure_alarm(&Error::Adapter);
        assert_eq!(alarm.action, Some(RecoveryAction::RefundEth));
        assert_eq!(alarm.deadline, Some(1_000_000));
        assert_eq!(alarm.error_class, Some(OperationErrorClass::Adapter));
        assert_eq!(m.state.pending[0].id, id);
        assert!(matches!(
            AccountLease::acquire(&dir, p.chain, p.account),
            Err(Error::Busy)
        ));
        let relocated = fixture("restore-other-root");
        assert!(matches!(
            AccountLease::acquire(&relocated, p.chain, p.account),
            Err(Error::Busy)
        ));
        drop(m);
        let lease = AccountLease::acquire(&dir, p.chain, p.account).unwrap();
        // A fresh journal at a second path cannot reset this account's origin.
        assert!(matches!(
            SharedRoleBudget::create(
                &relocated,
                &relocated.join("budget"),
                &relocated.join("budget-keyring"),
                p.policy_digest,
                Usage::default(),
                lease.role_lease(),
                p.agreement_digest
            ),
            Err(Error::Rollback)
        ));
        let store = EncryptedMonitorStore::open(
            &journal,
            &keyring,
            plan().policy_digest,
            budget(&dir, false, &lease),
        )
        .unwrap();
        let mut m = Monitor::open(lease, store).unwrap();
        assert!(!m.readiness(5));
        assert_eq!(m.state.pending[0].id, id);
        d.fail_dispatch = false;
        d.candidates[0].evidence_digest = [13; 32];
        d.candidates[0].permit_expires_at += 10;
        m.tick(5, &mut d).unwrap();
        assert_eq!(d.ids, vec![id, id]);
        assert!(m.state.pending.is_empty());
        assert_eq!(m.state.completed, vec![id]);
        let now = m.state.next_poll;
        m.tick(now, &mut d).unwrap();
        assert_eq!(d.ids.len(), 2);
        let elapsed = started.elapsed();
        assert!(elapsed.as_secs() < RECOVERY_ALLOWANCE);
        // Measured timing contains no private state.
        fs::write(
            dir.join("timing.txt"),
            format!("encrypted_restart_millis={}\n", elapsed.as_millis()),
        )
        .unwrap();
    }

    #[test]
    fn pending_eth_does_not_block_cec_and_manual_stays_one_shot() {
        let mut m = monitor("pending");
        let mut d = Driver::new();
        d.pending = true;
        d.candidates = vec![candidate(RecoveryAction::RefundEth)];
        m.tick(0, &mut d).unwrap();
        let eth = m.state.pending[0].id;
        d.health.eth_available = false;
        d.health.coherent = false;
        d.pending = false;
        let mut c = candidate(RecoveryAction::RefundCec);
        c.operation_key = [14; 32];
        d.candidates = vec![c];
        let t = m.tick(30, &mut d).unwrap();
        assert!(t.dispatched.is_some());
        assert_eq!(m.state.pending[0].id, eth);
        assert_eq!(m.state.pending.len(), 1);
        d.calls.clear();
        m.one_shot(31, &mut d).unwrap();
        assert_eq!(d.calls, vec!["current"]);
        assert_eq!(m.one_shot(30, &mut d).unwrap_err(), Error::Deadline);
        assert!(!m.readiness(31));
    }

    #[test]
    fn offline_24h_archive_coverage_is_not_2h_atomic_safety() {
        let mut m = monitor("offline");
        let mut d = Driver::new();
        m.tick(0, &mut d).unwrap();
        // Emulate supervised stop/restart; retain clock and anchor, discard live heartbeat.
        m.state.heartbeat = None;
        m.state.catchup_complete = false;
        m.state.next_poll = 0;
        d.target = 5760;
        let t = m.tick(86400, &mut d).unwrap();
        assert!(
            t.alarms
                .iter()
                .any(|a| a.class == AlarmClass::RecoveryAllowanceExceeded)
        );
        assert!(
            !t.alarms
                .iter()
                .any(|a| a.class == AlarmClass::ArchiveWindowExceeded)
        );
        assert_eq!(t.headers_processed, 2048);
        assert!(!t.ready);
        assert_eq!(d.calls.iter().filter(|s| **s == "old-receipts").count(), 2);
        let mut supervisor = RestartSupervisor::default();
        for (now, delay) in [
            (0, 1),
            (1, 2),
            (3, 5),
            (8, 10),
            (18, 30),
            (48, 30),
            (78, 30),
        ] {
            let (next, alarm) = supervisor.failed(now).unwrap();
            assert_eq!(next, now + delay);
            assert_eq!(alarm.is_some(), now >= 60);
        }
        supervisor.recovered();
        assert_eq!(supervisor.failed(100).unwrap().0, 101);
    }

    std::thread_local! {static INTEGRATED_ACCOUNT:std::cell::Cell<Address>=const {std::cell::Cell::new([0;20])};}
    std::thread_local! {static INTEGRATED_SCAN_HEIGHT:std::cell::Cell<u64>=const {std::cell::Cell::new(0)};}
    impl MonitorAdapter for crate::engine::public_tests::Adapter {
        fn monitor_budget(&self) -> Option<SharedRoleBudget> {
            self.budget.clone()
        }
        fn configure_eth_not_before(&mut self, now: u64, t: Option<u64>) {
            if t.is_some_and(|t| now < t) {
                self.observation.eth = None;
            }
        }
        fn monitor_retry_after(&self) -> Option<u64> {
            None
        }
        fn monitor_nonce_occupied(&self) -> bool {
            self.reserved_intent.is_some()
        }
        fn monitor_can_retry_intent(&self, intent: Hash) -> bool {
            self.reserved_intent == Some(intent)
        }
        fn monitor_recovery_observation_intent(
            &self,
            intent: Hash,
        ) -> Option<crate::adapter::Action> {
            self.recovery_nonce
                .filter(|(retained, _)| *retained == intent)
                .map(|(_, action)| action)
        }
        fn monitor_unmined(&self) -> bool {
            self.submitted > 0
                && !self.observation.cec_verified.as_ref().is_some_and(|c| {
                    matches!(&c.state, crate::adapter::LegState::Refunded { assurance, .. }
                        if assurance.accepted())
                })
        }
        fn monitor_account(&self) -> (u64, Address) {
            (11155111, INTEGRATED_ACCOUNT.with(|a| a.get()))
        }
        fn monitor_retained_receipts(&mut self, _: ScanCursor) -> Result<()> {
            Ok(())
        }
        fn monitor_scan_page(&mut self, c: ScanCursor, max: u16) -> Result<ScanPage> {
            let target = INTEGRATED_SCAN_HEIGHT.with(|height| height.get());
            let count = target.saturating_sub(c.height).min(u64::from(max));
            let end = if count == 0 {
                c
            } else {
                let height = c.height + count;
                ScanCursor {
                    height,
                    hash: crate::hash(&height.to_be_bytes()),
                }
            };
            Ok(ScanPage {
                start: c,
                end,
                headers: count as u16,
                complete: end.height >= target,
            })
        }
        fn monitor_extra_candidates(&self, _: u64) -> Result<Vec<RecoveryCandidate>> {
            assert!(
                self.observation.eth.is_some(),
                "unavailable ETH must not query extras or abort CEC"
            );
            Ok(self.extra_recovery_candidates.clone())
        }
        fn monitor_operation_complete(&self, _: &ScheduledIntent) -> Result<bool> {
            Ok(false)
        }
    }
    #[test]
    fn actual_engine_planner_keeps_pending_refund_nonce_for_exact_lineage() {
        use crate::{
            adapter::Action,
            engine::{
                SwapEngine,
                public_tests::{
                    Adapter, Dirs, Signers, accept, bind_fixture_accounts, refs, set_funded,
                },
            },
            public_policy::{PolicyVersion, tests::fixture},
            terms::Role,
        };
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            let (policy, mut agreement, mut observation) = fixture(1000);
            agreement.confirmation_policy = version.digest();
            let fees = version.action_fee();
            agreement.fees.external_funding_max = fees[0];
            agreement.fees.external_claim_max = fees[1];
            agreement.fees.external_refund_max = fees[2];
            agreement.fees.external_withdrawal_max = fees[3];
            let dirs = Dirs::new();
            bind_fixture_accounts(&dirs, &mut agreement, &mut observation);
            let shared = dirs.budget(&agreement, Role::ExternalContributor);
            let account = shared.role_lease().unwrap().address();
            INTEGRATED_ACCOUNT.with(|a| a.set(account));
            let mut engine = SwapEngine::create_public_fixture(
                &dirs.journal,
                &dirs.keys,
                policy.clone(),
                shared,
            )
            .unwrap();
            let mut adapter = Adapter::new(observation, &agreement);
            let swap = accept(
                &mut engine,
                agreement.clone(),
                Role::ExternalContributor,
                &mut adapter,
            );
            let now = agreement.external_expiry;
            let (_, _, mut mature) = fixture(now);
            mature.agreement_digest = agreement.digest().unwrap();
            adapter.observation = mature;
            set_funded(&mut adapter, &agreement);
            let mut p = plan();
            p.swap = swap;
            p.agreement_digest = agreement.digest().unwrap();
            p.policy_digest = version.digest();
            p.account = account;
            p.beneficiary = account;
            let r = refs();
            let mut signers = Signers;
            {
                let mut driver = EngineMonitorDriver {
                    engine: &mut engine,
                    adapter: &mut adapter,
                    signers: &mut signers,
                    cec_signer: r[0].clone(),
                    eth_signer: r[1].clone(),
                    plan: p.clone(),
                    policy: policy.clone(),
                };
                let current = driver.reconcile_current(now, None).unwrap();
                assert!(
                    current
                        .candidates
                        .iter()
                        .any(|c| c.action == RecoveryAction::RefundEth)
                );
            }
            // Genuine durable engine preparation/ACK gives the component adapter
            // an unconsumed nonce; current escrow state remains Funded.
            engine
                .execute(
                    engine.version(),
                    [97; 32],
                    swap,
                    Action::RefundExternal,
                    &r[1],
                    &mut adapter,
                    &mut signers,
                )
                .unwrap();
            let retained = engine.public_operations(swap).unwrap();
            let mut driver = EngineMonitorDriver {
                engine: &mut engine,
                adapter: &mut adapter,
                signers: &mut signers,
                cec_signer: r[0].clone(),
                eth_signer: r[1].clone(),
                plan: p,
                policy,
            };
            let current = driver.reconcile_current(now, None).unwrap();
            assert!(current.health.unmined);
            assert!(
                !current
                    .candidates
                    .iter()
                    .any(|c| c.action == RecoveryAction::RefundEth)
            );
            assert_eq!(
                driver.engine.public_operations(swap).unwrap()[0].intent,
                retained[0].intent
            );
            assert_eq!(driver.adapter.prepared, 1);
        }
    }
    #[test]
    fn actual_engine_monitor_reopens_unsigned_and_signed_pending_refund_exact_intents() {
        for unsigned in [true, false] {
            reopen_pending_eth(false, unsigned);
        }
    }
    #[test]
    fn actual_engine_monitor_reopens_failed_withdrawal_pending_with_original_operation_key() {
        for unsigned in [true, false] {
            reopen_pending_eth(true, unsigned);
        }
    }
    fn reopen_pending_eth(withdrawal: bool, unsigned: bool) {
        use crate::{
            adapter::{Action, LegState, WithdrawalState},
            engine::{
                SwapEngine,
                public_tests::{
                    Adapter, Dirs, Signers, accept, bind_fixture_accounts, refs, set_funded,
                },
            },
            public_policy::{
                PolicyVersion,
                tests::{credit, fixture},
            },
            terms::Role,
        };
        let version = PolicyVersion::V1_1;
        let (policy, mut agreement, mut observation) = fixture(1000);
        agreement.confirmation_policy = version.digest();
        let fees = version.action_fee();
        agreement.fees.external_funding_max = fees[0];
        agreement.fees.external_claim_max = fees[1];
        agreement.fees.external_refund_max = fees[2];
        agreement.fees.external_withdrawal_max = fees[3];
        let dirs = Dirs::new();
        bind_fixture_accounts(&dirs, &mut agreement, &mut observation);
        let budget = dirs.budget(&agreement, Role::ExternalContributor);
        let role = budget.role_lease().unwrap();
        let account = role.address();
        INTEGRATED_ACCOUNT.with(|a| a.set(account));
        let mut engine = SwapEngine::create_public_fixture(
            &dirs.journal,
            &dirs.keys,
            policy.clone(),
            budget.clone(),
        )
        .unwrap();
        let mut adapter = Adapter::new(observation, &agreement);
        let swap = accept(
            &mut engine,
            agreement.clone(),
            Role::ExternalContributor,
            &mut adapter,
        );
        let now = agreement.external_expiry;
        let (_, _, mut mature) = fixture(now);
        mature.agreement_digest = agreement.digest().unwrap();
        adapter.observation = mature;
        set_funded(&mut adapter, &agreement);
        let r = refs();
        let mut signers = Signers;
        if withdrawal {
            let eth = adapter.observation.eth.as_mut().unwrap();
            eth.latest_state = credit(&agreement, false);
            eth.finalized_state = eth.latest_state.clone();
            let action = Action::WithdrawExternal {
                destination: account,
            };
            // Durable original effect/ACK, followed by the component adapter's
            // canonical failed-result assertion. No EVM execution is claimed.
            engine
                .execute(
                    engine.version(),
                    [104; 32],
                    swap,
                    action,
                    &r[1],
                    &mut adapter,
                    &mut signers,
                )
                .unwrap();
            adapter.failed = Some(engine.public_operations(swap).unwrap()[0].payload_digest);
            adapter.reserved_intent = None;
            let eth = adapter.observation.eth.as_mut().unwrap();
            if let LegState::WithdrawalCredit { withdrawal, .. } = &mut eth.latest_state {
                *withdrawal = WithdrawalState::Failed {
                    locator: vec![action.tag() + 1],
                };
            }
            eth.finalized_state = eth.latest_state.clone();
            eth.own_nonce = 1;
            adapter.withdrawal_preparation_overlay = true;
        }
        let mut p = plan();
        p.swap = swap;
        p.agreement_digest = agreement.digest().unwrap();
        p.policy_digest = version.digest();
        p.account = account;
        p.beneficiary = account;
        let store = EncryptedMonitorStore::create(
            &dirs.role.join("public-monitor"),
            &dirs.role.join("public-monitor-keyring"),
            SchedulerState::initial(p.clone(), ScanCursor::default()).unwrap(),
            budget.clone(),
        )
        .unwrap();
        let mut monitor = Monitor::open(
            AccountLease::from_role_lease(&dirs.role, role.clone()).unwrap(),
            store,
        )
        .unwrap();
        adapter.fail_prepare = unsigned;
        adapter.fail_submit = !unsigned;
        {
            let mut driver = EngineMonitorDriver {
                engine: &mut engine,
                adapter: &mut adapter,
                signers: &mut signers,
                cec_signer: r[0].clone(),
                eth_signer: r[1].clone(),
                plan: p.clone(),
                policy: policy.clone(),
            };
            assert!(matches!(
                monitor.tick(now, &mut driver),
                Err(Error::Adapter)
            ));
        }
        assert_eq!(monitor.state.pending.len(), 1);
        let saved = monitor.state.pending[0].clone();
        assert_eq!(monitor.store.load().unwrap().pending[0].id, saved.id);
        assert_eq!(adapter.reserved_intent, Some(saved.id));
        let before = engine.public_operations(swap).unwrap();
        let signed_before = before
            .iter()
            .find(|op| op.intent == saved.id)
            .map(|op| op.payload_digest);
        assert_eq!(signed_before.is_none(), unsigned);
        if withdrawal && !unsigned {
            assert!(matches!(
                &adapter.observation.eth.as_ref().unwrap().latest_state,
                LegState::WithdrawalCredit {
                    withdrawal: WithdrawalState::Pending { .. },
                    ..
                }
            ));
        }
        // Retain the original authenticated signing-history anchor before
        // dropping the writer. A head read from restored files cannot supply it.
        let retained_engine_head = engine.fixture_public_retained_head().unwrap();
        drop(monitor);
        drop(engine);
        engine = SwapEngine::open_public_fixture_trusted_head(
            &dirs.journal,
            &dirs.keys,
            policy.clone(),
            budget.clone(),
            retained_engine_head,
        )
        .unwrap();
        let store = EncryptedMonitorStore::open(
            &dirs.role.join("public-monitor"),
            &dirs.role.join("public-monitor-keyring"),
            version.digest(),
            budget,
        )
        .unwrap();
        monitor = Monitor::open(
            AccountLease::from_role_lease(&dirs.role, role).unwrap(),
            store,
        )
        .unwrap();
        adapter.fail_prepare = false;
        adapter.fail_submit = false;
        {
            let mut driver = EngineMonitorDriver {
                engine: &mut engine,
                adapter: &mut adapter,
                signers: &mut signers,
                cec_signer: r[0].clone(),
                eth_signer: r[1].clone(),
                plan: p,
                policy,
            };
            assert_eq!(
                monitor.tick(now + 1, &mut driver).unwrap().dispatched,
                Some(saved.id)
            );
        }
        assert_eq!(monitor.state.pending.len(), 1);
        assert_eq!(monitor.state.pending[0].id, saved.id);
        assert_eq!(
            monitor.state.pending[0].candidate.operation_key,
            saved.candidate.operation_key
        );
        let after = engine.public_operations(swap).unwrap();
        assert_eq!(after.iter().filter(|op| op.intent == saved.id).count(), 1);
        if let Some(digest) = signed_before {
            assert_eq!(
                after
                    .iter()
                    .find(|op| op.intent == saved.id)
                    .unwrap()
                    .payload_digest,
                digest
            );
        }
        assert_eq!(after.len(), before.len() + usize::from(unsigned));
        assert_eq!(adapter.reserved_intent, Some(saved.id));
    }
    #[test]
    fn actual_engine_scheduler_never_funds_or_reveals_and_recovers_cec_during_eth_outage() {
        use crate::{
            engine::{
                SwapEngine,
                public_tests::{
                    Adapter, Dirs, Signers, accept, bind_fixture_accounts, refs, set_funded,
                },
            },
            public_policy::{
                policy_digest,
                tests::{fixture, funded},
            },
            terms::Role,
        };
        let (policy, mut agreement, mut observation) = fixture(1000);
        let dirs = Dirs::new();
        bind_fixture_accounts(&dirs, &mut agreement, &mut observation);
        let shared = dirs.budget(&agreement, Role::CecContributor);
        let role = shared.role_lease().unwrap();
        let account = role.address();
        INTEGRATED_ACCOUNT.with(|a| a.set(account));
        let mut engine = SwapEngine::create_public_fixture(
            &dirs.journal,
            &dirs.keys,
            policy.clone(),
            shared.clone(),
        )
        .unwrap();
        let mut adapter = Adapter::new(observation, &agreement);
        let swap = accept(
            &mut engine,
            agreement.clone(),
            Role::CecContributor,
            &mut adapter,
        );
        let mut p = plan();
        p.swap = swap;
        p.agreement_digest = agreement.digest().unwrap();
        p.policy_digest = policy_digest();
        p.account = account;
        p.beneficiary = account;
        let state = SchedulerState::initial(p.clone(), ScanCursor::default()).unwrap();
        let store = EncryptedMonitorStore::create(
            &dirs.role.join("public-monitor"),
            &dirs.role.join("public-monitor-keyring"),
            state,
            shared.clone(),
        )
        .unwrap();
        let mut monitor = Monitor::open(
            AccountLease::from_role_lease(&dirs.role, role).unwrap(),
            store,
        )
        .unwrap();
        let r = refs();
        let mut signers = Signers;
        {
            let mut driver = EngineMonitorDriver {
                engine: &mut engine,
                adapter: &mut adapter,
                signers: &mut signers,
                cec_signer: r[0].clone(),
                eth_signer: r[1].clone(),
                plan: p.clone(),
                policy: policy.clone(),
            };
            assert!(
                monitor
                    .tick(1000, &mut driver)
                    .unwrap()
                    .dispatched
                    .is_none()
            );
        }
        assert_eq!(adapter.prepared, 0);
        assert_eq!(adapter.submitted, 0);
        let (baseline, accepted_at, horizon_end) = engine.public_projection_basis(swap).unwrap();
        let basis = ProjectionBasis {
            baseline,
            accepted_at,
            horizon_end,
        };
        assert_eq!(monitor.state.projection_basis, Some(basis));
        assert_eq!(monitor.store.load().unwrap().projection_basis, Some(basis));
        assert_eq!(horizon_end, agreement.cec_expiry + 86400);
        set_funded(&mut adapter, &agreement);
        {
            let mut driver = EngineMonitorDriver {
                engine: &mut engine,
                adapter: &mut adapter,
                signers: &mut signers,
                cec_signer: r[0].clone(),
                eth_signer: r[1].clone(),
                plan: p.clone(),
                policy: policy.clone(),
            };
            assert!(
                monitor
                    .tick(1030, &mut driver)
                    .unwrap()
                    .dispatched
                    .is_none()
            );
        }
        assert_eq!(adapter.submitted, 0, "first reveal is never scheduled");
        let (_, _, mut mature) = fixture(86400);
        mature.agreement_digest = agreement.digest().unwrap();
        mature.eth = None;
        mature.health.endpoint_quarantined = true;
        let c = mature.cec_verified.as_mut().unwrap();
        c.state = funded(&agreement, true, c.branches);
        adapter.observation = mature;
        // Explicit conservative quota fault injection authenticates the debit;
        // this is capacity-boundary evidence, not measured workload growth.
        let used = shared.usage().unwrap().observation_records;
        shared
            .test_pressure_observation_records(61440 - used)
            .unwrap();
        assert_eq!(shared.usage().unwrap().observation_records, 61440);
        {
            let mut driver = EngineMonitorDriver {
                engine: &mut engine,
                adapter: &mut adapter,
                signers: &mut signers,
                cec_signer: r[0].clone(),
                eth_signer: r[1].clone(),
                plan: p.clone(),
                policy: policy.clone(),
            };
            assert!(
                monitor
                    .tick(86400, &mut driver)
                    .unwrap()
                    .dispatched
                    .is_some()
            );
        }
        assert_eq!(adapter.prepared, 1);
        assert_eq!(adapter.submitted, 1);
        assert_eq!(
            engine.public_operations(swap).unwrap()[0].action,
            crate::adapter::Action::RefundCec
        );
        assert_eq!(
            engine.status(swap).unwrap().external,
            crate::public_policy::tests::funded(
                &agreement,
                false,
                adapter.observation.cec_verified.as_ref().unwrap().branches
            )
        );
        assert!(engine.public_observation(swap).unwrap().eth.is_none());
        assert_eq!(
            monitor.state.pending.len(),
            1,
            "ACK is not canonical completion"
        );
        // ETH becomes available while routine slots remain exhausted. Optional
        // catch-up/heartbeat cannot turn an already durable CEC recovery into
        // a failed tick or spend the reserved slots on routine scan progress.
        let (_, _, mut available) = fixture(86405);
        available.agreement_digest = agreement.digest().unwrap();
        let c = available.cec_verified.as_mut().unwrap();
        c.state = funded(&agreement, true, c.branches);
        let e = available.eth.as_mut().unwrap();
        e.latest_state = funded(&agreement, false, c.branches);
        e.finalized_state = e.latest_state.clone();
        adapter.observation = available;
        let cursor = monitor.state.cursor;
        let reserve_before = shared.usage().unwrap();
        let budget_head_before = shared.head().unwrap();
        INTEGRATED_SCAN_HEIGHT.with(|height| height.set(256));
        let mut driver = EngineMonitorDriver {
            engine: &mut engine,
            adapter: &mut adapter,
            signers: &mut signers,
            cec_signer: r[0].clone(),
            eth_signer: r[1].clone(),
            plan: p,
            policy,
        };
        let tick = monitor.tick(86405, &mut driver).unwrap();
        INTEGRATED_SCAN_HEIGHT.with(|height| height.set(0));
        assert_eq!(
            tick.headers_processed, 0,
            "ROUTINE_PRESSURE_SKIPS_OPTIONAL_SCAN"
        );
        assert!(tick.dispatched.is_some());
        assert!(!tick.ready);
        assert!(
            tick.alarms
                .iter()
                .any(|a| a.class == AlarmClass::StorageInsufficient)
        );
        assert_eq!(monitor.state.cursor, cursor);
        assert_eq!(monitor.store.load().unwrap().cursor, cursor);
        assert_eq!(
            shared.usage().unwrap(),
            reserve_before,
            "IDENTICAL_PENDING_ACK_DOES_NOT_SPEND_RESERVE"
        );
        assert_eq!(shared.head().unwrap(), budget_head_before);
    }

    /// Real engine and monitor persistence; injected typed adapter evidence is
    /// deliberately separate from genuine native proofs and ETH RPC qualification.
    #[test]
    #[ignore = "explicit L22 engine/monitor accepted-through-C+24h changing-observation workload"]
    fn l22_changing_48h_actual_engine_monitor_encrypted_replay() {
        use crate::{
            adapter::{Action, Assurance, LegState},
            engine::{
                SwapEngine,
                public_tests::{Adapter, Dirs, Signers, accept, bind_fixture_accounts, refs},
            },
            public_policy::{
                policy_digest,
                tests::{fixture, funded},
            },
            terms::Role,
        };
        let (policy, mut agreement, mut observation) = fixture(5);
        let dirs = Dirs::new();
        bind_fixture_accounts(&dirs, &mut agreement, &mut observation);
        let shared = dirs.budget(&agreement, Role::CecContributor);
        let role = shared.role_lease().unwrap();
        let account = role.address();
        INTEGRATED_ACCOUNT.with(|a| a.set(account));
        let mut engine = SwapEngine::create_public_fixture(
            &dirs.journal,
            &dirs.keys,
            policy.clone(),
            shared.clone(),
        )
        .unwrap();
        let mut adapter = Adapter::new(observation, &agreement);
        let swap = accept(
            &mut engine,
            agreement.clone(),
            Role::CecContributor,
            &mut adapter,
        );
        let mut p = plan();
        p.swap = swap;
        p.agreement_digest = agreement.digest().unwrap();
        p.policy_digest = policy_digest();
        p.account = account;
        p.beneficiary = account;
        let monitor_dir = dirs.role.join("public-monitor");
        let monitor_keys = dirs.role.join("public-monitor-keyring");
        let store = EncryptedMonitorStore::create(
            &monitor_dir,
            &monitor_keys,
            SchedulerState::initial(p.clone(), ScanCursor::default()).unwrap(),
            shared.clone(),
        )
        .unwrap();
        let mut monitor = Monitor::open(
            AccountLease::from_role_lease(&dirs.role, role).unwrap(),
            store,
        )
        .unwrap();
        let (baseline, accepted_at, horizon_end) = engine.public_projection_basis(swap).unwrap();
        assert_eq!(horizon_end, agreement.cec_expiry + 86400);
        let basis = ProjectionBasis {
            baseline,
            accepted_at,
            horizon_end,
        };
        let signer_refs = refs();
        let mut signers = Signers;
        let execution_started = Instant::now();
        let mut now = accepted_at;
        let mut polls = 0u64;
        let mut normal_polls = 0u64;
        let mut urgent_polls = 0u64;
        let mut boundary_polls = 0u64;
        let mut normal_seconds = 0u64;
        let mut urgent_seconds = 0u64;
        let mut boundary_seconds = 0u64;
        let mut dispatches = 0u64;
        let mut previous_hash = [20; 32];
        let mut previous_observation = serde_json::to_value(&adapter.observation).unwrap();
        let mut first_refund = None;
        while now < horizon_end {
            assert!(polls < 10000, "FINITE_POLL_LIMIT");
            assert!(
                execution_started.elapsed() < Duration::from_secs(900),
                "FINITE_EXECUTION_LIMIT"
            );
            let (_, _, mut observation) = fixture(now);
            observation.agreement_digest = agreement.digest().unwrap();
            let mut material = b"CEC-PUBLIC-MONITOR-L22-CURSOR-v1".to_vec();
            material.extend(polls.to_be_bytes());
            material.extend(now.to_be_bytes());
            let block = crate::hash(&material);
            let c = observation.cec_verified.as_mut().unwrap();
            c.cursor.height = 101 + polls;
            c.cursor.parent_hash = previous_hash;
            c.cursor.block_hash = block;
            c.evidence_ref = crate::hash(&block);
            if now >= agreement.cec_expiry.saturating_sub(3600) {
                c.state = if now >= agreement.cec_expiry + 1800 {
                    LegState::Refunded {
                        assurance: Assurance::CanonicalFinalized,
                        locator: vec![Action::RefundCec.tag() + 1],
                    }
                } else {
                    funded(&agreement, true, c.branches)
                };
            }
            let e = observation.eth.as_mut().unwrap();
            e.latest = c.cursor.clone();
            e.safe = c.cursor.clone();
            e.finalized = c.cursor.clone();
            e.evidence_refs = vec![crate::hash(&c.evidence_ref)];
            observation.scan_coverage.through_height = c.cursor.height;
            observation.scan_coverage.retained_headers = c.cursor.height;
            let encoded = serde_json::to_value(&observation).unwrap();
            assert_ne!(
                encoded, previous_observation,
                "CHANGING_OBSERVATIONS_REQUIRED"
            );
            previous_observation = encoded;
            previous_hash = block;
            adapter.observation = observation;
            let mut driver = EngineMonitorDriver {
                engine: &mut engine,
                adapter: &mut adapter,
                signers: &mut signers,
                cec_signer: signer_refs[0].clone(),
                eth_signer: signer_refs[1].clone(),
                plan: p.clone(),
                policy: policy.clone(),
            };
            let tick = match monitor.tick(now, &mut driver) {
                Ok(tick) => tick,
                Err(error) => {
                    let report = serde_json::json!({"schema":"cec-eth-public-l22-engine-monitor-failure-v1",
                        "status":"FAIL","polls_completed":polls,"failed_clock":now,
                        "error_class":format!("{error:?}"),"measured_role_usage":shared.usage().unwrap(),
                        "retained_role_root":dirs.role,"engine_version":engine.version()});
                    let path = dirs.role.parent().unwrap().join("failure-measurement.json");
                    use std::io::Write;
                    let mut file = fs::OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .mode(0o600)
                        .open(&path)
                        .unwrap();
                    file.write_all(&serde_json::to_vec_pretty(&report).unwrap())
                        .unwrap();
                    file.sync_all().unwrap();
                    panic!("L22_ENGINE_MONITOR_FAILURE {}", path.display());
                }
            };
            if tick.dispatched.is_some() {
                dispatches += 1;
                first_refund.get_or_insert(now);
            }
            assert!(tick.next_poll > now);
            let interval = tick.next_poll.min(horizon_end) - now;
            match tick.next_poll - now {
                NORMAL_POLL => {
                    normal_polls += 1;
                    normal_seconds += interval;
                }
                URGENT_POLL => {
                    urgent_polls += 1;
                    urgent_seconds += interval;
                }
                n => {
                    assert!(n < NORMAL_POLL);
                    boundary_polls += 1;
                    boundary_seconds += interval;
                }
            }
            polls += 1;
            now = tick.next_poll.min(horizon_end);
        }
        assert_eq!(
            normal_seconds + urgent_seconds + boundary_seconds,
            horizon_end - accepted_at
        );
        assert!(urgent_seconds + boundary_seconds <= 3 * 3600);
        assert_eq!(first_refund, Some(agreement.cec_expiry));
        assert_eq!(adapter.prepared, 1, "NO_AUTOMATIC_FUNDING_OR_FIRST_REVEAL");
        assert_eq!(
            adapter.submitted as u64, dispatches,
            "EXACT_RETAINED_OUTBOX_RETRY_CALLS"
        );
        let operations = engine.public_operations(swap).unwrap();
        assert_eq!(operations.len(), 1);
        assert_eq!(operations[0].action, Action::RefundCec);
        assert!(!engine.status(swap).unwrap().secret_exposed);
        assert_eq!(monitor.state.projection_basis, Some(basis));
        let original_monitor = serde_json::to_value(monitor.store.load().unwrap()).unwrap();
        let original_monitor_head = monitor.store.journal.head();
        let original_engine = engine.fixture_state_digest().unwrap();
        let original_version = engine.version();
        let original_observation =
            serde_json::to_value(engine.public_observation(swap).unwrap()).unwrap();
        let usage = shared.usage().unwrap();
        let head = shared.head().unwrap();
        let forecast = shared.forecast().unwrap();
        let allocations = shared.allocations().unwrap();
        let mut member_allocations = std::collections::BTreeMap::<String, Usage>::new();
        for (member, _, _, debit) in &allocations {
            let prior = member_allocations.get(member).copied().unwrap_or_default();
            member_allocations.insert(member.clone(), prior.checked_add(*debit).unwrap());
        }
        let mut retained_files = 0u64;
        let mut retained_bytes = 0u64;
        let mut directories = vec![
            dirs.role.clone(),
            dirs.keys.clone(),
            dirs.budget_keys.clone(),
        ];
        while let Some(directory) = directories.pop() {
            for entry in fs::read_dir(directory).unwrap() {
                let entry = entry.unwrap();
                let metadata = entry.path().symlink_metadata().unwrap();
                assert!(!metadata.file_type().is_symlink());
                if metadata.is_dir() {
                    directories.push(entry.path());
                } else {
                    assert!(metadata.is_file());
                    retained_files += 1;
                    retained_bytes += metadata.len();
                }
            }
        }
        usage.admission().unwrap();
        let append_ms = execution_started.elapsed().as_millis();
        // Retain the completed append prefix before expensive authentication,
        // including when the external finite supervisor interrupts replay.
        let append_report = serde_json::json!({"schema":"cec-eth-public-l22-engine-monitor-append-v1",
            "status":"APPEND_COMPLETE_REPLAY_PENDING","accepted_at":accepted_at,"horizon_end":horizon_end,
            "injected_elapsed_seconds":horizon_end-accepted_at,"polls":polls,
            "normal_polls":normal_polls,"urgent_polls":urgent_polls,"boundary_polls":boundary_polls,
            "normal_seconds":normal_seconds,"urgent_seconds":urgent_seconds,"boundary_seconds":boundary_seconds,
            "actual_append_execution_ms":append_ms,"measured_role_usage":usage,"forecast":forecast,
            "member_allocation_usage":member_allocations,"allocation_tickets":allocations.len(),
            "retained_regular_files":retained_files,"retained_regular_file_bytes":retained_bytes,
            "engine_version":original_version,"engine_state_digest":hex::encode(original_engine),
            "monitor_head":hex::encode(original_monitor_head),"budget_head_sequence":head.0,
            "budget_head":hex::encode(head.1),
            "monitor_state_digest":hex::encode(crate::hash(&serde_json::to_vec(&original_monitor).unwrap())),
            "allocation_list_digest":hex::encode(crate::hash(&serde_json::to_vec(&allocations).unwrap())),
            "automatic_funding":0,"automatic_first_reveal":0,"prepared_recovery_effects":adapter.prepared,
            "injected_adapter_submit_calls":adapter.submitted,"public_network_submissions":0,
            "native_root_classification":"MOCK_MEASURED_ROOTS_ONLY_NOT_GENUINE_ROLE_ADMISSION"});
        let append_path = dirs.role.parent().unwrap().join("append-measurement.json");
        {
            use std::io::Write;
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&append_path)
                .unwrap();
            file.write_all(&serde_json::to_vec_pretty(&append_report).unwrap())
                .unwrap();
            file.sync_all().unwrap();
        }
        println!(
            "L22_ENGINE_MONITOR_APPEND_MEASUREMENT {}",
            append_path.display()
        );
        drop(monitor);
        drop(engine);
        drop(shared);
        let restart_started = Instant::now();
        let role = RoleLease::acquire(p.chain, p.account).unwrap();
        let shared = SharedRoleBudget::open(
            &dirs.role,
            &dirs.budget_dir,
            &dirs.budget_keys,
            policy_digest(),
            role.clone(),
            p.agreement_digest,
        )
        .unwrap();
        let budget_replay_ms = restart_started.elapsed().as_millis();
        assert_eq!(shared.usage().unwrap(), usage);
        assert_eq!(shared.head().unwrap(), head);
        assert_eq!(shared.forecast().unwrap(), forecast);
        assert_eq!(shared.allocations().unwrap(), allocations);
        let engine =
            SwapEngine::open_public_fixture(&dirs.journal, &dirs.keys, policy, shared.clone())
                .unwrap();
        assert_eq!(engine.fixture_state_digest().unwrap(), original_engine);
        assert_eq!(engine.version(), original_version);
        assert_eq!(
            serde_json::to_value(engine.public_observation(swap).unwrap()).unwrap(),
            original_observation
        );
        assert_eq!(
            engine.public_projection_basis(swap).unwrap(),
            (baseline, accepted_at, horizon_end)
        );
        let store = EncryptedMonitorStore::open(
            &monitor_dir,
            &monitor_keys,
            policy_digest(),
            shared.clone(),
        )
        .unwrap();
        assert_eq!(store.journal.head(), original_monitor_head);
        assert_eq!(
            serde_json::to_value(store.load().unwrap()).unwrap(),
            original_monitor
        );
        let monitor = Monitor::open(
            AccountLease::from_role_lease(&dirs.role, role).unwrap(),
            store,
        )
        .unwrap();
        assert!(
            monitor.state.heartbeat.is_none(),
            "RESTART_INVALIDATES_LIVE_HEARTBEAT"
        );
        assert_eq!(monitor.state.projection_basis, Some(basis));
        assert_eq!(
            shared.usage().unwrap(),
            usage,
            "READONLY_REPLAY_DOES_NOT_RESET_OR_CHARGE"
        );
        let restart_ms = restart_started.elapsed().as_millis();
        let report = serde_json::json!({"schema":"cec-eth-public-l22-engine-monitor-measure-v1",
            "status":"PASS_ENGINE_MONITOR_FIXTURE_SLICE_ONLY", "accepted_at":accepted_at,
            "horizon_end":horizon_end,"injected_elapsed_seconds":horizon_end-accepted_at,
            "polls":polls,"normal_polls":normal_polls,"urgent_polls":urgent_polls,"boundary_polls":boundary_polls,
            "normal_seconds":normal_seconds,"urgent_seconds":urgent_seconds,"boundary_seconds":boundary_seconds,
            "actual_append_execution_ms":append_ms,"actual_full_authenticated_restart_ms":restart_ms,
            "actual_full_budget_replay_ms":budget_replay_ms,"measured_role_usage":usage,
            "measured_total_bytes":usage.total_bytes().unwrap(),"budget_head_sequence":head.0,
            "budget_head":hex::encode(head.1),"allocation_tickets":allocations.len(),
            "member_allocation_usage":member_allocations,"retained_regular_files":retained_files,
            "retained_regular_file_bytes":retained_bytes,
            "physical_measure_scope":"role tree plus separate engine/budget keyrings; excludes later measurement reports and global ownership registry",
            "engine_state_digest":hex::encode(original_engine),"monitor_head":hex::encode(original_monitor_head),
            "engine_and_monitor_full_state_equal":true,"budget_usage_forecast_allocation_head_equal":true,
            "first_refund_at":first_refund,"scheduler_dispatch_attempts":dispatches,
            "prepared_recovery_effects":adapter.prepared,"submitted_fixture_effects":adapter.submitted,
            "production_public_submissions":0,"automatic_funding":0,"automatic_first_reveal":0,
            "native_proof_qualification":"NOT_RUN_TYPED_FIXTURE_EVIDENCE",
            "native_root_classification":"MOCK_MEASURED_ROOTS_ONLY_NOT_GENUINE_ROLE_ADMISSION",
            "eth_adapter_rpc_and_maximum_signed_history":"NOT_RUN_IN_THIS_SELECTOR",
            "portable_v3_export_import":"NOT_RUN_IN_THIS_SELECTOR"});
        let path = dirs.role.parent().unwrap().join("measurement.json");
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(&serde_json::to_vec_pretty(&report).unwrap())
            .unwrap();
        file.sync_all().unwrap();
        println!("L22_ENGINE_MONITOR_MEASUREMENT {}", path.display());
        assert!(execution_started.elapsed() < Duration::from_secs(900));
    }

    #[test]
    #[ignore = "explicit authenticated read-only retained L22 failure inspection"]
    fn l22_retained_failed_prefix_inspection() {
        use crate::{
            engine::{
                SwapEngine,
                public_tests::{Dirs, bind_fixture_accounts},
            },
            public_policy::{policy_digest, tests::fixture},
        };
        let supplied_root = PathBuf::from(
            std::env::var_os("CEC_PUBLIC_MONITOR_RETAINED_ROOT")
                .expect("PRIVATE_RETAINED_ROOT_REQUIRED"),
        );
        // The original fixture binds its literal Dirs::new path bytes. Resolve
        // the supplied path for validation without changing those identity bytes.
        let name = supplied_root.file_name().unwrap().to_str().unwrap();
        assert_eq!(name.len(), 64);
        assert!(name.bytes().all(|b| b.is_ascii_hexdigit()));
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.local/eth-public-policy-v1/core-tests")
            .join(name);
        assert_eq!(
            root.canonicalize().unwrap(),
            supplied_root.canonicalize().unwrap()
        );
        let dirs = Dirs {
            role: root.join("role"),
            journal: root.join("role/engine"),
            keys: root.join("keys"),
            budget_dir: root.join("role/budget"),
            budget_keys: root.join("budget-keys"),
        };
        let (policy, mut agreement, mut observation) = fixture(5);
        bind_fixture_accounts(&dirs, &mut agreement, &mut observation);
        let address = agreement
            .external_claim_destination
            .as_slice()
            .try_into()
            .unwrap();
        let role = RoleLease::acquire(11155111, address).unwrap();
        let shared = SharedRoleBudget::open(
            &dirs.role,
            &dirs.budget_dir,
            &dirs.budget_keys,
            policy_digest(),
            role,
            agreement.digest().unwrap(),
        )
        .unwrap();
        let before = shared.head().unwrap();
        let engine =
            SwapEngine::open_public_fixture(&dirs.journal, &dirs.keys, policy, shared.clone())
                .unwrap();
        let swap = agreement.digest().unwrap();
        let store = EncryptedMonitorStore::open(
            &dirs.role.join("public-monitor"),
            &dirs.role.join("public-monitor-keyring"),
            policy_digest(),
            shared.clone(),
        )
        .unwrap();
        let state = store.load().unwrap();
        let report = serde_json::json!({"schema":"cec-eth-public-l22-retained-prefix-v1",
            "status":"AUTHENTICATED_FAILURE_PREFIX_ONLY", "measured_role_usage":shared.usage().unwrap(),
            "forecast":shared.forecast().unwrap(), "budget_head_sequence":before.0,
            "budget_head":hex::encode(before.1), "engine_version":engine.version(),
            "engine_full_state_digest":hex::encode(engine.fixture_state_digest().unwrap()),
            "monitor_sequence":store.journal.sequence(),"monitor_head":hex::encode(store.journal.head()),
            "last_durable_monitor_clock":state.last_clock,"next_durable_poll":state.next_poll,
            "engine_last_observation_clock":engine.public_observation(swap).unwrap().safety_now().unwrap(),
            "automatic_actions":engine.public_operations(swap).unwrap().iter().map(|o|o.action.tag()).collect::<Vec<_>>(),
            "read_only_budget_head_unchanged":shared.head().unwrap()==before});
        let output = PathBuf::from(
            std::env::var_os("CEC_PUBLIC_MONITOR_DIAGNOSTIC_REPORT")
                .expect("PRIVATE_REPORT_PATH_REQUIRED"),
        );
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(output)
            .unwrap();
        file.write_all(&serde_json::to_vec_pretty(&report).unwrap())
            .unwrap();
        file.sync_all().unwrap();
        assert_eq!(shared.head().unwrap(), before);
    }

    /// Invoked only by the bounded parent test below. Actual process termination
    /// tests OS lease release and encrypted intent durability, not a simulated drop.
    #[test]
    fn process_fixture() {
        let Some(dir) = std::env::var_os("CEC_MONITOR_TEST_PROCESS_DIR") else {
            return;
        };
        let dir = PathBuf::from(dir);
        let p = fixture_plan(&dir);
        let lease = AccountLease::acquire(&dir, p.chain, p.account).unwrap();
        let mut state = SchedulerState::initial(p.clone(), ScanCursor::default()).unwrap();
        state
            .pending
            .push(ScheduledIntent::new(&p, candidate(RecoveryAction::RefundEth)).unwrap());
        let _store = EncryptedMonitorStore::create(
            &dir.join("journal"),
            &dir.join("keyring"),
            state,
            budget(&dir, true, &lease),
        )
        .unwrap();
        fs::write(dir.join("ready"), b"ready").unwrap();
        // Parent terminates this owned child; its timeout remains finite even if
        // the parent fails. No descendants or native/network process is created.
        std::thread::sleep(Duration::from_secs(5));
        std::process::exit(19);
    }

    #[test]
    fn finite_supervisor_process_fault_releases_account_and_preserves_intent() {
        let dir = fixture("process-fault");
        let p = fixture_plan(&dir);
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "public_monitor::tests::process_fixture",
                "--nocapture",
            ])
            .env("CEC_MONITOR_TEST_PROCESS_DIR", &dir)
            .stdout(Stdio::from(
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(dir.join("child-stdout.log"))
                    .unwrap(),
            ))
            .stderr(Stdio::from(
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(dir.join("child-stderr.log"))
                    .unwrap(),
            ))
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !dir.join("ready").exists() && Instant::now() < deadline {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let ready = dir.join("ready").exists();
        let locked = matches!(
            AccountLease::acquire(&dir, p.chain, p.account),
            Err(Error::Busy)
        );
        child.kill().ok();
        let status = child.wait().unwrap(); // owned process reaped on every branch
        assert!(ready, "child failed before durability marker");
        assert!(locked);
        assert!(!status.success());
        let lease = AccountLease::acquire(&dir, p.chain, p.account).unwrap();
        let store = EncryptedMonitorStore::open(
            &dir.join("journal"),
            &dir.join("keyring"),
            plan().policy_digest,
            budget(&dir, false, &lease),
        )
        .unwrap();
        let m = Monitor::open(lease, store).unwrap();
        assert_eq!(m.state.pending.len(), 1);
        assert_eq!(
            m.state.pending[0].candidate.action,
            RecoveryAction::RefundEth
        );
        assert!(!m.readiness(0));
    }
}
