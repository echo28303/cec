//! Bounded current-owner scheduling data. Financial authority remains in the
//! original swap reservation, workflow and protected outbox, never this row.
use crate::{Id, Result, WalletError};
use cec_swap_core::nam_terms::{External, NativeContext, Role, SignedTerms};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Enabled,
    Paused,
    Revoked,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bounds {
    pub start_unix: u64,
    pub deadline_unix: u64,
    pub max_height: u64,
    pub max_ticks: u32,
    pub poll_seconds: u64,
    pub max_backoff_seconds: u64,
}
impl Bounds {
    fn valid(&self) -> bool {
        self.start_unix > 0
            && self.deadline_unix > self.start_unix
            && self.max_height > 0
            && self.max_ticks > 0
            && self.max_ticks <= 100_000
            && self.poll_seconds > 0
            && self.poll_seconds <= self.max_backoff_seconds
            && self.max_backoff_seconds <= 3600
    }
}
/// Independently selected original bindings. Enrollment cannot choose another
/// beneficiary, backend, fee or command after restart or an uncertain reply.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub trade: Id,
    pub approval: Id,
    pub owner: Id,
    pub role: Role,
    pub native: NativeContext,
    pub terms: Id,
    pub backend: External,
    pub beneficiary: Id,
    pub command: [u8; 16],
    pub fee: u64,
    pub bounds: Bounds,
}
impl Policy {
    pub fn valid(&self) -> bool {
        self.trade != [0; 32]
            && self.approval != [0; 32]
            && self.owner != [0; 32]
            && self.terms != [0; 32]
            && self.command != [0; 16]
            && self.beneficiary == self.owner
            && self.role == Role::ExternalContributor
            && self.bounds.valid()
    }
    pub(crate) fn digest(&self) -> Result<Id> {
        if !self.valid() {
            return Err(WalletError::Request);
        }
        Ok(cec_nam::digest(
            b"CEC/SWAP/monitor-policy/v1",
            &[&serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?],
        ))
    }
    pub(crate) fn check(
        &self,
        trade: &crate::wallet_store::swap_owner_store::TradeData,
    ) -> Result<()> {
        let (approval, _) = trade.restore(&self.native, self.owner)?;
        let signed = SignedTerms::from_canonical(
            &cec_api::decode(&trade.agreement, 32768).map_err(|_| WalletError::History)?,
        )
        .map_err(|_| WalletError::History)?;
        if !self.valid()
            || self.trade != trade.id
            || self.approval != trade.approval
            || self.role != trade.role
            || self.terms != approval.intent().terms
            || self.backend != signed.offer.terms.external
            || self.beneficiary != approval.intent().claim_owner.bytes()
            || self.fee > approval.intent().claim_fee_cap
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
}
/// Exact restored-writer identity obtained from the connected publication
/// authority after its retained epoch and current writer checks. The local S08
/// FENCE uses the plain pair/generation/session epoch; no S13 anchor is required.
/// This retained DATA cannot itself create publication or writer authority.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveredAuthority {
    pub wallet: Id,
    pub pair: Id,
    pub generation: u64,
    pub session: Id,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuccessorGrant {
    pub original_policy_digest: Id,
    pub original_progress_digest: Id,
    pub native_command: Id,
    pub escrow: Id,
    pub consumption: Id,
    pub fee_note: Id,
    pub fee_nullifier: Id,
    pub authority: RecoveredAuthority,
    pub supplement: Id,
    pub boot_id: String,
    pub started_monotonic_ns: u64,
    pub action_deadline_monotonic_ns: u64,
    pub bounds: Bounds,
}
impl SuccessorGrant {
    pub fn valid(&self) -> bool {
        self.bounds.valid()
            && self.bounds.deadline_unix - self.bounds.start_unix <= 6600
            && !self.boot_id.is_empty()
            && self.boot_id.len() <= 64
            && self.action_deadline_monotonic_ns > self.started_monotonic_ns
            && self.action_deadline_monotonic_ns - self.started_monotonic_ns <= 6_600_000_000_000
            && self.authority.generation > 1
            && [
                self.original_policy_digest,
                self.original_progress_digest,
                self.native_command,
                self.escrow,
                self.consumption,
                self.fee_note,
                self.fee_nullifier,
                self.authority.wallet,
                self.authority.pair,
                self.authority.session,
                self.supplement,
            ]
            .iter()
            .all(|id| *id != [0; 32])
    }
    pub(crate) fn digest(&self) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC/SWAP/monitor-successor/v1",
            &[&serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?],
        ))
    }
    pub(crate) fn local_remaining(&self) -> Option<std::time::Duration> {
        local_remaining(
            &self.boot_id,
            self.started_monotonic_ns,
            self.action_deadline_monotonic_ns,
        )
    }
    pub(crate) fn check_original(&self, original: &MonitorData) -> Result<()> {
        if !self.valid()
            || original.successor.is_some()
            || self.original_policy_digest != original.policy_digest
            || self.original_progress_digest != original.progress_digest()?
            || self.native_command != original.native_command
            || self.bounds.start_unix < original.policy.bounds.deadline_unix
            || self.bounds.max_height > original.policy.bounds.max_height
            || self.bounds.max_ticks != original.policy.bounds.max_ticks
            || self.bounds.poll_seconds != original.policy.bounds.poll_seconds
            || self.bounds.max_backoff_seconds != original.policy.bounds.max_backoff_seconds
            || original.mode == Mode::Revoked
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
}
/// Prospective completion of one already admitted request. This cannot admit
/// another monitor tick, choose inputs, or replace the original C1 history.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionGrant {
    pub c1_progress_digest: Id,
    pub c1_grant_digest: Id,
    pub request_digest: Id,
    pub intent_digest: Id,
    pub public_preimage_digest: Id,
    pub authority: RecoveredAuthority,
    pub supplement: Id,
    pub boot_id: String,
    pub started_monotonic_ns: u64,
    pub action_deadline_monotonic_ns: u64,
    pub bounds: Bounds,
}
impl CompletionGrant {
    pub(crate) fn digest(&self) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC/SWAP/completion-grant/v1",
            &[&serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?],
        ))
    }
    pub fn valid(&self) -> bool {
        self.bounds.valid()
            && self.bounds.deadline_unix - self.bounds.start_unix <= 6600
            && self.authority.generation > 1
            && !self.boot_id.is_empty()
            && self.boot_id.len() <= 64
            && self.action_deadline_monotonic_ns > self.started_monotonic_ns
            && self.action_deadline_monotonic_ns - self.started_monotonic_ns <= 6_600_000_000_000
            && [
                self.c1_progress_digest,
                self.c1_grant_digest,
                self.request_digest,
                self.intent_digest,
                self.public_preimage_digest,
                self.authority.wallet,
                self.authority.pair,
                self.authority.session,
                self.supplement,
            ]
            .iter()
            .all(|id| *id != [0; 32])
    }
    pub(crate) fn local_remaining(&self) -> Option<std::time::Duration> {
        local_remaining(
            &self.boot_id,
            self.started_monotonic_ns,
            self.action_deadline_monotonic_ns,
        )
    }
    /// A prospective clock for the exact already proved candidate. It cannot
    /// change any request, private intent, public fact or recovered authority.
    pub(crate) fn check_retained_successor(&self, previous: &Self) -> Result<()> {
        if !self.valid()
            || !previous.valid()
            || self.c1_progress_digest != previous.c1_progress_digest
            || self.c1_grant_digest != previous.c1_grant_digest
            || self.request_digest != previous.request_digest
            || self.intent_digest != previous.intent_digest
            || self.public_preimage_digest != previous.public_preimage_digest
            || self.authority != previous.authority
            || self.supplement == previous.supplement
            || self.boot_id != previous.boot_id
            || self.started_monotonic_ns <= previous.started_monotonic_ns
            || self.bounds.start_unix <= previous.bounds.start_unix
            || self.bounds.max_height > previous.bounds.max_height
            || self.bounds.max_ticks != previous.bounds.max_ticks
            || self.bounds.poll_seconds != previous.bounds.poll_seconds
            || self.bounds.max_backoff_seconds != previous.bounds.max_backoff_seconds
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    /// The one reviewed operational extension may raise only the original
    /// monitor height. Every other retained-successor binding remains exact.
    pub(crate) fn check_operational_successor(
        &self,
        previous: &Self,
        permit: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    ) -> Result<()> {
        let prior_height = permit
            .predecessor()
            .map_or(4095, |p| p.monitor_max_height());
        if previous.bounds.max_height != prior_height
            || self.bounds.max_height != permit.monitor_max_height()
            || self.authority.pair != permit.publication_pair_identity()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut same_height = self.clone();
        same_height.bounds.max_height = previous.bounds.max_height;
        same_height.check_retained_successor(previous)
    }
    pub(crate) fn check_c1(&self, c1: &MonitorData) -> Result<()> {
        let previous = c1.successor.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        if !self.valid()
            || c1.completion.is_some()
            || !c1.issued
            || c1.mode == Mode::Revoked
            || self.c1_progress_digest != c1.progress_digest()?
            || self.c1_grant_digest != previous.digest()?
            || self.authority != previous.authority
            || self.bounds.start_unix < previous.bounds.deadline_unix
            || self.bounds.max_height > previous.bounds.max_height
            || self.bounds.max_ticks != previous.bounds.max_ticks
            || self.bounds.poll_seconds != previous.bounds.poll_seconds
            || self.bounds.max_backoff_seconds != previous.bounds.max_backoff_seconds
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
}
fn local_remaining(boot_id: &str, started: u64, deadline: u64) -> Option<std::time::Duration> {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
    if boot.trim() != boot_id
        || unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } != 0
        || clock.tv_sec < 0
        || clock.tv_nsec < 0
    {
        return None;
    }
    let now = (clock.tv_sec as u64)
        .checked_mul(1_000_000_000)?
        .checked_add(clock.tv_nsec as u64)?;
    if now < started {
        return None;
    }
    deadline
        .checked_sub(now)
        .filter(|ns| *ns > 0)
        .map(std::time::Duration::from_nanos)
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Observation {
    Enrolled,
    Waiting,
    Unknown,
    OriginalOperation,
    NativeResolved,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MonitorData {
    pub schema: String,
    pub trade: Id,
    pub policy: Policy,
    pub policy_digest: Id,
    /// Existing owner-command derivation, captured before the first action.
    pub native_command: Id,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor: Option<SuccessorGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion: Option<CompletionGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_completion: Option<CompletionGrant>,
    /// Current time only for an independently checked exact retained outbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retained_completion: Option<CompletionGrant>,
    /// Distinct append-only authority lineage; the old handover is retained.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operational_completion:
        Option<crate::wallet_store::pndr_workflow_store::OperationalClaimCompletion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operational_effect_lease:
        Option<crate::wallet_store::pndr_workflow_store::OperationalEffectLease>,
    /// Run 2 remains in its original field, including in recovery snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operational_effect_lease_run3:
        Option<crate::wallet_store::pndr_workflow_store::OperationalEffectLease>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operational_effect_lease_run4:
        Option<crate::wallet_store::pndr_workflow_store::OperationalEffectLease>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operational_effect_lease_run5:
        Option<crate::wallet_store::pndr_workflow_store::OperationalEffectLease>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operational_further_leases:
        Vec<crate::wallet_store::pndr_workflow_store::OperationalEffectLease>,
    pub mode: Mode,
    pub ticks: u32,
    pub next_due_unix: u64,
    pub last_check_unix: Option<u64>,
    pub last_verified_height: Option<u64>,
    pub consecutive_failures: u32,
    /// Durable intent precedes accept_swap. An existing workflow is queried
    /// only; missing workflow after issuance retains uncertainty and refuses
    /// reconstruction rather than proving or charging another operation.
    pub issued: bool,
    pub observation: Observation,
}
impl MonitorData {
    pub(crate) fn new(policy: Policy, native_command: Id) -> Result<Self> {
        let policy_digest = policy.digest()?;
        if native_command == [0; 32] {
            return Err(WalletError::Request);
        }
        Ok(Self {
            schema: "cec-swap-monitor-v1".into(),
            trade: policy.trade,
            next_due_unix: policy.bounds.start_unix,
            policy,
            policy_digest,
            native_command,
            successor: None,
            completion: None,
            recovery_completion: None,
            retained_completion: None,
            operational_completion: None,
            operational_effect_lease: None,
            operational_effect_lease_run3: None,
            operational_effect_lease_run4: None,
            operational_effect_lease_run5: None,
            operational_further_leases: Vec::new(),
            mode: Mode::Enabled,
            ticks: 0,
            last_check_unix: None,
            last_verified_height: None,
            consecutive_failures: 0,
            issued: false,
            observation: Observation::Enrolled,
        })
    }
    pub(crate) fn check(
        &self,
        trade: &crate::wallet_store::swap_owner_store::TradeData,
    ) -> Result<()> {
        self.policy.check(trade)?;
        if let Some(grant) = &self.successor {
            if !grant.valid()
                || grant.original_policy_digest != self.policy_digest
                || grant.native_command != self.native_command
                || grant.escrow != trade.escrow
                || grant.consumption != trade.consumption
                || grant.bounds.max_ticks != self.policy.bounds.max_ticks
                || grant.bounds.max_height > self.policy.bounds.max_height
            {
                return Err(WalletError::History);
            }
        }
        if self.completion.as_ref().is_some_and(|grant| {
            !grant.valid()
                || self.successor.is_none()
                || grant.bounds.max_ticks != self.policy.bounds.max_ticks
                || grant.bounds.max_height > self.policy.bounds.max_height
        }) {
            return Err(WalletError::History);
        }
        if self.recovery_completion.as_ref().is_some_and(|grant| {
            !grant.valid()
                || self.completion.is_none()
                || grant.bounds.max_ticks != self.policy.bounds.max_ticks
                || grant.bounds.max_height > self.policy.bounds.max_height
        }) {
            return Err(WalletError::History);
        }
        if let Some(grant) = &self.retained_completion {
            grant.check_retained_successor(
                self.recovery_completion
                    .as_ref()
                    .ok_or(WalletError::History)?,
            )?;
        }
        if let Some(row) = &self.operational_completion {
            let permit = row.checked_permit()?;
            let claim = permit.original_claim();
            let context = permit.original_context();
            if self.native_command != claim.native_command
                || self.policy.command != claim.command
                || self.trade != claim.trade
                || trade.escrow != claim.escrow
                || trade.consumption != claim.consumption
                || !permit.matches_context(
                    self.policy.native.network,
                    self.policy.native.configuration,
                    self.policy.native.profile,
                    self.policy.native.nam.genesis,
                )
                || self.policy.native.engine_genesis != context.engine_genesis_sha256
                || self.policy.native.suite != context.suite
                || self.policy.native.nam.bootstrap != context.nam.bootstrap
                || self.policy.native.nam.proof != context.nam.proof
                || self.policy.native.nam.policy != context.nam.policy
            {
                return Err(WalletError::History);
            }
            row.completion.check_operational_successor(
                self.retained_completion
                    .as_ref()
                    .ok_or(WalletError::History)?,
                &permit,
            )?;
        }
        if let Some(lease) = &self.operational_effect_lease {
            if lease.run_ordinal != 2 {
                return Err(WalletError::History);
            }
            lease.check_base(
                self.operational_completion
                    .as_ref()
                    .ok_or(WalletError::History)?,
            )?;
        }
        if let Some(lease) = &self.operational_effect_lease_run3 {
            if lease.run_ordinal != 3 {
                return Err(WalletError::History);
            }
            lease.check_previous(
                self.operational_completion
                    .as_ref()
                    .ok_or(WalletError::History)?,
                self.operational_effect_lease.as_ref(),
            )?;
        }
        if let Some(lease) = &self.operational_effect_lease_run4 {
            if lease.run_ordinal != 4 {
                return Err(WalletError::History);
            }
            lease.check_previous(
                self.operational_completion
                    .as_ref()
                    .ok_or(WalletError::History)?,
                self.operational_effect_lease.as_ref(),
            )?;
        }
        if let Some(lease) = &self.operational_effect_lease_run5 {
            lease.check_run5_previous(
                self.operational_completion
                    .as_ref()
                    .ok_or(WalletError::History)?,
                self.operational_effect_lease.as_ref(),
                self.operational_effect_lease_run4.as_ref(),
            )?;
            if self.operational_effect_lease_run3.is_some() {
                return Err(WalletError::History);
            }
        }
        crate::wallet_store::pndr_workflow_store::OperationalEffectLease::check_further_collection(
            self.operational_completion.as_ref(),
            self.operational_effect_lease.as_ref(),
            self.operational_effect_lease_run3.as_ref(),
            self.operational_effect_lease_run4.as_ref(),
            self.operational_effect_lease_run5.as_ref(),
            &self.operational_further_leases,
        )?;
        if self.operational_effect_lease_run4.is_some()
            && self.operational_effect_lease_run3.is_some()
        {
            return Err(WalletError::History);
        }
        let bounds = self.action_bounds();
        // A time-only overlay preserves the actual prior recovery progress;
        // those authenticated timestamps do not become new action authority.
        let prior_operational = self
            .effect_lease()
            .and(self.operational_completion.as_ref())
            .map(|row| &row.completion);
        let prior_lease = self
            .operational_effect_lease_run5
            .as_ref()
            .or(self.operational_effect_lease_run4.as_ref())
            .or(self.operational_effect_lease_run3.as_ref())
            .and(self.operational_effect_lease.as_ref())
            .map(|row| &row.completion);
        let prior_recovery = self
            .retained_completion
            .as_ref()
            .and(self.recovery_completion.as_ref());
        if self.schema != "cec-swap-monitor-v1"
            || self.trade != self.policy.trade
            || self.policy_digest != self.policy.digest()?
            || self.native_command == [0; 32]
            || self.ticks > self.policy.bounds.max_ticks
            || ((self.next_due_unix < bounds.start_unix
                || self.next_due_unix > bounds.deadline_unix)
                && self.completion.as_ref().is_none_or(|grant| {
                    self.recovery_completion.is_none()
                        || self.next_due_unix < grant.bounds.start_unix
                        || self.next_due_unix > grant.bounds.deadline_unix
                })
                && prior_recovery.is_none_or(|grant| {
                    self.next_due_unix < grant.bounds.start_unix
                        || self.next_due_unix > grant.bounds.deadline_unix
                })
                && prior_operational.is_none_or(|grant| {
                    self.next_due_unix < grant.bounds.start_unix
                        || self.next_due_unix > grant.bounds.deadline_unix
                })
                && prior_lease.is_none_or(|grant| {
                    self.next_due_unix < grant.bounds.start_unix
                        || self.next_due_unix > grant.bounds.deadline_unix
                }))
            || self.last_check_unix.is_some_and(|t| {
                (t < self.policy.bounds.start_unix || t >= self.policy.bounds.deadline_unix)
                    && (t < bounds.start_unix || t >= bounds.deadline_unix)
                    && self.successor.as_ref().is_none_or(|grant| {
                        t < grant.bounds.start_unix || t >= grant.bounds.deadline_unix
                    })
                    && prior_recovery.is_none_or(|grant| {
                        t < grant.bounds.start_unix || t >= grant.bounds.deadline_unix
                    })
                    && prior_operational.is_none_or(|grant| {
                        t < grant.bounds.start_unix || t >= grant.bounds.deadline_unix
                    })
                    && prior_lease.is_none_or(|grant| {
                        t < grant.bounds.start_unix || t >= grant.bounds.deadline_unix
                    })
            })
            || self.last_check_unix.is_some() != self.last_verified_height.is_some()
            || self.consecutive_failures > self.ticks
        {
            return Err(WalletError::History);
        }
        Ok(())
    }
    pub(crate) fn same_enrollment(&self, other: &Self) -> bool {
        self.policy == other.policy
            && self.policy_digest == other.policy_digest
            && self.native_command == other.native_command
            && self.successor == other.successor
            && self.completion == other.completion
            && self.recovery_completion == other.recovery_completion
            && self.retained_completion == other.retained_completion
            && self.operational_completion == other.operational_completion
            && self.operational_effect_lease == other.operational_effect_lease
            && self.operational_effect_lease_run3 == other.operational_effect_lease_run3
            && self.operational_effect_lease_run4 == other.operational_effect_lease_run4
            && self.operational_effect_lease_run5 == other.operational_effect_lease_run5
            && self.operational_further_leases == other.operational_further_leases
    }
    pub(crate) fn check_original_operation(
        &self,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
        contact_root: Id,
    ) -> Result<()> {
        let plan = operation.swap().ok_or(WalletError::RecoveryGuarded)?;
        if operation.command != self.policy.command
            || operation.native_command != self.native_command
            || plan.trade != self.trade
            || plan.branch != 2
            || plan.fee != self.policy.fee
            || plan.delivery.legs.len() != 1
            || plan.delivery.legs[0].payment.root_hex != hex::encode(contact_root)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    pub(crate) fn may_issue_original(&self, existing: bool, winner: Option<Id>) -> Result<bool> {
        if existing || winner.is_some() {
            return Ok(false);
        }
        if self.issued {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(true)
    }
    pub(crate) fn progress_digest(&self) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC/SWAP/monitor-progress/v1",
            &[&serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?],
        ))
    }
    pub(crate) fn effect_lease(
        &self,
    ) -> Option<&crate::wallet_store::pndr_workflow_store::OperationalEffectLease> {
        self.operational_further_leases
            .last()
            .or(self.operational_effect_lease_run5.as_ref())
            .or(self.operational_effect_lease_run4.as_ref())
            .or(self.operational_effect_lease_run3.as_ref())
            .or(self.operational_effect_lease.as_ref())
    }
    pub(crate) fn action_bounds(&self) -> &Bounds {
        self.effect_lease()
            .map(|row| &row.completion.bounds)
            .or_else(|| {
                self.operational_completion
                    .as_ref()
                    .map(|row| &row.completion.bounds)
            })
            .or_else(|| self.retained_completion.as_ref().map(|grant| &grant.bounds))
            .or_else(|| self.recovery_completion.as_ref().map(|grant| &grant.bounds))
            .or_else(|| self.completion.as_ref().map(|grant| &grant.bounds))
            .or_else(|| self.successor.as_ref().map(|grant| &grant.bounds))
            .unwrap_or(&self.policy.bounds)
    }
    pub(crate) fn local_action_remaining(&self) -> Option<std::time::Duration> {
        if let Some(row) = self.effect_lease() {
            return row.completion.local_remaining();
        }
        if let Some(row) = &self.operational_completion {
            return row.completion.local_remaining();
        }
        if let Some(grant) = &self.retained_completion {
            return grant.local_remaining();
        }
        if let Some(grant) = &self.recovery_completion {
            return grant.local_remaining();
        }
        match (&self.completion, &self.successor) {
            (Some(grant), _) => grant.local_remaining(),
            (None, Some(grant)) => grant.local_remaining(),
            (None, None) => Some(std::time::Duration::MAX),
        }
    }
    pub(crate) fn complete_request(&self, grant: CompletionGrant) -> Result<Self> {
        grant.check_c1(self)?;
        let mut row = self.clone();
        row.next_due_unix = grant.bounds.start_unix;
        row.completion = Some(grant);
        Ok(row)
    }
    pub(crate) fn succeed(&self, grant: SuccessorGrant) -> Result<Self> {
        grant.check_original(self)?;
        let mut row = self.clone();
        row.next_due_unix = grant.bounds.start_unix;
        row.successor = Some(grant);
        Ok(row)
    }
    /// Tick count limits polling. An admitted original may finish within its
    /// unchanged action bounds, but pause/revocation forbids further dispatch.
    pub(crate) fn permits_action(&self, now: u64, height: u64) -> bool {
        self.mode == Mode::Enabled
            && self.local_action_remaining().is_some()
            && now >= self.action_bounds().start_unix
            && now < self.action_bounds().deadline_unix
            && height <= self.action_bounds().max_height
    }
    pub(crate) fn due(&self, now: u64, height: u64) -> bool {
        self.completion.is_none()
            && self.permits_action(now, height)
            && self.ticks < self.policy.bounds.max_ticks
            && now >= self.next_due_unix
    }
    /// Persist this bounded attempt before any public RPC or native dispatch.
    pub(crate) fn begin_tick(&mut self, now: u64, height: u64) -> Result<()> {
        if !self.due(now, height) {
            return Err(WalletError::Request);
        }
        self.ticks += 1;
        self.last_check_unix = Some(now);
        self.last_verified_height = Some(height);
        self.observation = Observation::Unknown;
        // Assume failure until the observation completes. This also provides
        // bounded backoff following a crash between intent and completion.
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.schedule(now);
        Ok(())
    }
    pub(crate) fn complete(&mut self, observation: Observation) {
        self.observation = observation;
        self.consecutive_failures = 0;
        self.schedule(
            self.last_check_unix
                .unwrap_or(self.action_bounds().start_unix),
        );
    }
    fn schedule(&mut self, now: u64) {
        let bounds = self.action_bounds();
        let delay = bounds
            .poll_seconds
            .saturating_mul(1u64 << self.consecutive_failures.min(16))
            .min(bounds.max_backoff_seconds);
        self.next_due_unix = now.saturating_add(delay).min(bounds.deadline_unix);
    }
    pub(crate) fn set_mode(&mut self, mode: Mode) -> Result<()> {
        if self.mode == Mode::Revoked && mode != Mode::Revoked {
            return Err(WalletError::RecoveryGuarded);
        }
        self.mode = mode;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> Policy {
        Policy {
            trade: [1; 32],
            approval: [2; 32],
            owner: [3; 32],
            role: Role::ExternalContributor,
            native: NativeContext {
                nam: cec_swap_core::nam_terms::NamContext {
                    bootstrap: [4; 32],
                    genesis: [5; 32],
                    proof: [6; 32],
                    policy: [7; 32],
                },
                network: [8; 32],
                configuration: [9; 32],
                suite: 1,
                profile: [10; 32],
                engine_genesis: [11; 32],
            },
            terms: [12; 32],
            backend: External::Bitcoin {
                genesis: [13; 32],
                script_template: [14; 32],
            },
            beneficiary: [3; 32],
            command: [15; 16],
            fee: 1,
            bounds: Bounds {
                start_unix: 100,
                deadline_unix: 1000,
                max_height: 80,
                max_ticks: 3,
                poll_seconds: 2,
                max_backoff_seconds: 8,
            },
        }
    }
    #[test]
    fn restart_keeps_exact_command_and_due_budget() {
        let mut row = MonitorData::new(policy(), [19; 32]).unwrap();
        assert!(
            !serde_json::to_value(&row)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("operational_effect_lease_run4")
        );
        assert!(
            !serde_json::to_value(&row)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("operational_effect_lease_run5")
        );
        assert!(
            !serde_json::to_value(&row)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("operational_further_leases")
        );
        row.begin_tick(100, 40).unwrap();
        row.issued = true;
        let restored: MonitorData =
            serde_json::from_slice(&serde_json::to_vec(&row).unwrap()).unwrap();
        assert!(restored == row);
        assert!(!restored.due(100, 40));
        assert!(!restored.due(103, 40));
        assert!(restored.due(104, 40));
        assert_eq!(restored.policy.command, [15; 16]);
        assert!(!restored.due(1000, 40));
        assert!(!restored.due(104, 81));
    }
    #[test]
    fn enrollment_cannot_retarget_and_revocation_is_terminal() {
        let original = MonitorData::new(policy(), [19; 32]).unwrap();
        let mut different = original.clone();
        different.policy.command = [16; 16];
        assert!(!original.same_enrollment(&different));
        different = original.clone();
        different.policy.fee = 2;
        assert!(!original.same_enrollment(&different));
        different = original.clone();
        different.policy.bounds.deadline_unix += 1;
        assert!(!original.same_enrollment(&different));
        different = original.clone();
        different.native_command = [20; 32];
        assert!(!original.same_enrollment(&different));
        different = original;
        different.set_mode(Mode::Revoked).unwrap();
        assert!(different.set_mode(Mode::Enabled).is_err());
        assert!(!different.due(100, 40));
    }
    #[test]
    fn admitted_operation_cannot_dispatch_after_expiry_pause_or_revoke() {
        let mut row = MonitorData::new(policy(), [19; 32]).unwrap();
        row.begin_tick(999, 80).unwrap();
        row.issued = true;
        assert!(row.permits_action(999, 80));
        assert!(!row.permits_action(1000, 80));
        assert!(!row.permits_action(999, 81));
        row.set_mode(Mode::Paused).unwrap();
        assert!(!row.permits_action(999, 80));
        assert!(row.issued);
        assert_eq!(row.native_command, [19; 32]);
        row.set_mode(Mode::Enabled).unwrap();
        assert!(row.permits_action(999, 80));
        row.set_mode(Mode::Revoked).unwrap();
        assert!(!row.permits_action(999, 80));
    }
    #[test]
    fn bounded_ticks_back_off_and_never_renew_deadline() {
        let mut row = MonitorData::new(policy(), [19; 32]).unwrap();
        row.begin_tick(100, 40).unwrap();
        assert_eq!(row.next_due_unix, 104);
        row.begin_tick(104, 40).unwrap();
        assert_eq!(row.next_due_unix, 112);
        row.complete(Observation::Waiting);
        assert_eq!(row.next_due_unix, 106);
        row.begin_tick(999, 40).unwrap();
        assert_eq!(row.next_due_unix, 1000);
        assert!(!row.due(999, 40));
        assert!(row.begin_tick(1000, 40).is_err());
        assert!(MonitorData::new(policy(), [0; 32]).is_err());
        let mut p = policy();
        p.bounds.max_ticks = 0;
        assert!(!p.valid());
        p = policy();
        p.role = Role::NativeContributor;
        assert!(!p.valid());
    }
    #[test]
    fn original_reconciliation_refuses_unexpected_operation_consumption_and_uncertainty() {
        use crate::pndr_api::{PaymentLeg, Quote, QuoteLeg, ServiceAllowance};
        use crate::wallet_store::pndr_workflow_store::{WorkflowIntent, WorkflowOperation};
        let row = MonitorData::new(policy(), [19; 32]).unwrap();
        let root = [21; 32];
        let quote = Quote {
            admission: None,
            quote_id: String::new(),
            legs: vec![QuoteLeg {
                payment: PaymentLeg {
                    root_hex: hex::encode(root),
                    asset_hex: hex::encode([0; 32]),
                    amount: 40,
                },
                bundle_id_hex: String::new(),
                policy_commitment_hex: String::new(),
                bundle_generation: 1,
            }],
            reviewed_changes: None,
            sender_bundle_id_hex: String::new(),
            sender_policy_commitment_hex: String::new(),
            sender_bundle_generation: 1,
            network_hex: String::new(),
            config_hex: String::new(),
            profile_hex: String::new(),
            genesis_hex: String::new(),
            fee: 1,
            memo: String::new(),
            request_id: None,
            valid_until: 1000,
            service_allowance: ServiceAllowance::Covered,
        };
        // Association validation only. This DATA is no monetary proof or policy.
        let operation = WorkflowOperation {
            request_association: None,
            command: row.policy.command,
            native_command: row.native_command,
            intent: WorkflowIntent::Swap(crate::swap_owner::SwapApproval {
                admission: None,
                reviewed_inputs: None,
                trade: row.trade,
                branch: 2,
                fee: 1,
                preimage: Some([22; 32]),
                delivery: quote,
            }),
        };
        row.check_original_operation(&operation, root).unwrap();
        for field in 0..6 {
            let mut crossed = operation.clone();
            match field {
                0 => crossed.command[0] ^= 1,
                1 => crossed.native_command[0] ^= 1,
                2 => {
                    if let WorkflowIntent::Swap(plan) = &mut crossed.intent {
                        plan.trade[0] ^= 1
                    }
                }
                3 => {
                    if let WorkflowIntent::Swap(plan) = &mut crossed.intent {
                        plan.branch = 3
                    }
                }
                4 => {
                    if let WorkflowIntent::Swap(plan) = &mut crossed.intent {
                        plan.fee = 2
                    }
                }
                _ => {
                    if let WorkflowIntent::Swap(plan) = &mut crossed.intent {
                        plan.delivery.legs[0].payment.root_hex = hex::encode([23; 32])
                    }
                }
            }
            assert!(row.check_original_operation(&crossed, root).is_err());
        }
        assert!(row.may_issue_original(false, None).unwrap());
        assert!(!row.may_issue_original(true, None).unwrap());
        assert!(!row.may_issue_original(false, Some([24; 32])).unwrap());
        let mut uncertain = row;
        uncertain.issued = true;
        assert!(uncertain.may_issue_original(false, None).is_err());
        assert!(!uncertain.may_issue_original(true, None).unwrap());
        assert!(!uncertain.may_issue_original(false, Some([24; 32])).unwrap());
    }
    #[test]
    fn completion_binds_frozen_c1_and_never_admits_another_tick() {
        let mut policy = policy();
        policy.bounds.max_ticks = 64;
        let mut original = MonitorData::new(policy, [19; 32]).unwrap();
        for now in [100, 110, 120] {
            original.begin_tick(now, 40).unwrap();
            original.complete(Observation::Waiting);
        }
        let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) },
            0
        );
        let start = clock.tv_sec as u64 * 1_000_000_000 + clock.tv_nsec as u64;
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .unwrap()
            .trim()
            .to_owned();
        let c1grant = SuccessorGrant {
            original_policy_digest: original.policy_digest,
            original_progress_digest: original.progress_digest().unwrap(),
            native_command: original.native_command,
            escrow: [20; 32],
            consumption: [21; 32],
            fee_note: [22; 32],
            fee_nullifier: [23; 32],
            authority: RecoveredAuthority {
                wallet: [24; 32],
                pair: [25; 32],
                generation: 2,
                session: [26; 32],
            },
            supplement: [27; 32],
            boot_id: boot.clone(),
            started_monotonic_ns: start,
            action_deadline_monotonic_ns: start + 6_600_000_000_000,
            bounds: Bounds {
                start_unix: 1000,
                deadline_unix: 7600,
                ..original.policy.bounds.clone()
            },
        };
        let mut c1 = original.succeed(c1grant.clone()).unwrap();
        c1.begin_tick(1000, 40).unwrap();
        c1.issued = true;
        let before = serde_json::to_vec(&c1).unwrap();
        let grant = CompletionGrant {
            c1_progress_digest: c1.progress_digest().unwrap(),
            c1_grant_digest: c1grant.digest().unwrap(),
            request_digest: [28; 32],
            intent_digest: [29; 32],
            public_preimage_digest: [30; 32],
            authority: c1grant.authority.clone(),
            supplement: [31; 32],
            boot_id: boot,
            started_monotonic_ns: start,
            action_deadline_monotonic_ns: start + 6_600_000_000_000,
            bounds: Bounds {
                start_unix: 7600,
                deadline_unix: 14200,
                ..c1grant.bounds.clone()
            },
        };
        let mut completed = c1.complete_request(grant.clone()).unwrap();
        assert_eq!(completed.ticks, 4);
        assert_eq!(original.ticks, 3);
        assert_eq!(serde_json::to_vec(&c1).unwrap(), before);
        assert!(completed.permits_action(7600, 40));
        assert!(!c1.permits_action(7600, 40));
        assert_eq!(completed.action_bounds().deadline_unix, 14200);
        assert!(!completed.due(7600, 40));
        assert!(completed.begin_tick(7600, 40).is_err());
        assert!(!completed.permits_action(14200, 40));
        completed.set_mode(Mode::Paused).unwrap();
        assert!(!completed.permits_action(7600, 40));
        completed.set_mode(Mode::Revoked).unwrap();
        assert!(completed.set_mode(Mode::Enabled).is_err());
        for field in 0..4 {
            let mut crossed = grant.clone();
            match field {
                0 => crossed.c1_progress_digest[0] ^= 1,
                1 => crossed.c1_grant_digest[0] ^= 1,
                2 => crossed.authority.session[0] ^= 1,
                _ => crossed.bounds.max_ticks += 1,
            }
            assert!(c1.complete_request(crossed).is_err());
        }
        let mut never_admitted = c1.clone();
        never_admitted.issued = false;
        assert!(never_admitted.complete_request(grant.clone()).is_err());
        assert!(original.complete_request(grant).is_err());
    }
}
