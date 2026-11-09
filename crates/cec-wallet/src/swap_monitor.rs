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
    pub mode: Mode,
    pub ticks: u32,
    pub next_due_unix: u64,
    pub last_check_unix: Option<u64>,
    pub last_verified_height: Option<u64>,
    pub consecutive_failures: u32,
    /// Durable intent precedes accept_swap. On a crash before workflow creation
    /// the same ID remains eligible; an existing workflow is queried only.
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
        if self.schema != "cec-swap-monitor-v1"
            || self.trade != self.policy.trade
            || self.policy_digest != self.policy.digest()?
            || self.native_command == [0; 32]
            || self.ticks > self.policy.bounds.max_ticks
            || self.next_due_unix < self.policy.bounds.start_unix
            || self.next_due_unix > self.policy.bounds.deadline_unix
            || self.last_check_unix.is_some_and(|t| {
                t < self.policy.bounds.start_unix || t >= self.policy.bounds.deadline_unix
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
    }
    /// Tick count limits polling. An admitted original may finish within its
    /// unchanged action bounds, but pause/revocation forbids further dispatch.
    pub(crate) fn permits_action(&self, now: u64, height: u64) -> bool {
        self.mode == Mode::Enabled
            && now >= self.policy.bounds.start_unix
            && now < self.policy.bounds.deadline_unix
            && height <= self.policy.bounds.max_height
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
                .unwrap_or(self.policy.bounds.start_unix),
        );
    }
    fn schedule(&mut self, now: u64) {
        let delay = self
            .policy
            .bounds
            .poll_seconds
            .saturating_mul(1u64 << self.consecutive_failures.min(16))
            .min(self.policy.bounds.max_backoff_seconds);
        self.next_due_unix = now
            .saturating_add(delay)
            .min(self.policy.bounds.deadline_unix);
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
}
