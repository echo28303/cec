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
    pub(crate) fn local_remaining(&self) -> Option<std::time::Duration> {
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
        let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
        if boot.trim() != self.boot_id
            || unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } != 0
            || clock.tv_sec < 0
            || clock.tv_nsec < 0
        {
            return None;
        }
        let now = (clock.tv_sec as u64)
            .checked_mul(1_000_000_000)?
            .checked_add(clock.tv_nsec as u64)?;
        if now < self.started_monotonic_ns {
            return None;
        }
        self.action_deadline_monotonic_ns
            .checked_sub(now)
            .filter(|ns| *ns > 0)
            .map(std::time::Duration::from_nanos)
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
        let bounds = self.action_bounds();
        if self.schema != "cec-swap-monitor-v1"
            || self.trade != self.policy.trade
            || self.policy_digest != self.policy.digest()?
            || self.native_command == [0; 32]
            || self.ticks > self.policy.bounds.max_ticks
            || self.next_due_unix < bounds.start_unix
            || self.next_due_unix > bounds.deadline_unix
            || self.last_check_unix.is_some_and(|t| {
                (t < self.policy.bounds.start_unix || t >= self.policy.bounds.deadline_unix)
                    && (t < bounds.start_unix || t >= bounds.deadline_unix)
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
    pub(crate) fn action_bounds(&self) -> &Bounds {
        self.successor
            .as_ref()
            .map_or(&self.policy.bounds, |grant| &grant.bounds)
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
            && self
                .successor
                .as_ref()
                .is_none_or(|grant| grant.local_remaining().is_some())
            && now >= self.action_bounds().start_unix
            && now < self.action_bounds().deadline_unix
            && height <= self.action_bounds().max_height
    }
    pub(crate) fn due(&self, now: u64, height: u64) -> bool {
        self.permits_action(now, height)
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
            command: row.policy.command,
            native_command: row.native_command,
            intent: WorkflowIntent::Swap(crate::swap_owner::SwapApproval {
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
}
