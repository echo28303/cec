//! Finite prospective lifetime selection. This does not solve the terminal
//! completion route for dormant ownership or time-dependent obligations.
use crate::Id;
use sha2::{Digest, Sha256};

pub use crate::pndr_dpos_b10_p6_binding::{
    BLOCK_INTERVAL_MS, EPOCH_BLOCKS, INITIAL_HEIGHT, MAX_ADMISSION_MARKERS, MAX_CHECKPOINT_BYTES,
    MAX_CHECKPOINT_TRANSACTIONS, MAX_CLAIM_HISTORIES, MAX_CLAIMS, MAX_CONDITIONAL_SLOTS,
    MAX_FRAME_BYTES, MAX_FRESH_WORK, MAX_JOURNAL_BATCH_ITEMS, MAX_JOURNAL_RECORD_BYTES,
    MAX_ORIGINALS, MAX_PUBLIC_BYTES, MAX_STATE_BYTES, MAX_TRANSACTION_BYTES, MAX_WORK,
    MAX_WRITER_ORIGINALS, MEMBERS, NOTE_DEPTH, NOTE_INPUTS, NOTE_OUTPUTS, QUORUM,
    RESOURCE_POLICY_ID, RESOURCE_WEIGHTS,
};
pub const DESCRIPTOR_SCHEMA: &str = "cec-network-dpos-b10-lifetime-inactive-v1";
pub const AUTHORIZATION_SCHEMA: &str = "cec-dpos-b10-lifetime-local-network-authorization-v1";
pub const RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7/lifetime-01";
pub const FIRST_WINDOW_MAX_HEIGHT: u64 = 16;
pub const STATE_CUT_HEIGHT: u64 = 14;
pub const TRANSITION_ENTRY_HEIGHT: u64 = 15;
pub const SELECTION_ANCHOR_HEIGHT: u64 = 16;
pub const SUCCESSOR_INITIAL_HEIGHT: u64 = 17;
pub const MAX_NATIVE_HEIGHT: u64 = 32;
pub const PREDECESSOR_FRESH_CUTOFF: u64 = 12;
pub const SUCCESSOR_FRESH_CUTOFF: u64 = 28;
pub const TERMINAL_LIMITATION: &str =
    "finite-stop-preserves-rights-but-does-not-guarantee-dormant-or-clock-dependent-completion";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowSchedule {
    pub state_cut: u64,
    pub transition_entry: u64,
    pub anchor: u64,
    pub predecessor_terminal: u64,
    pub successor_initial: u64,
    pub aggregate_terminal: u64,
    pub predecessor_fresh_cutoff: u64,
    pub successor_fresh_cutoff: u64,
}
impl WindowSchedule {
    pub const fn selected() -> Self {
        Self {
            state_cut: STATE_CUT_HEIGHT,
            transition_entry: TRANSITION_ENTRY_HEIGHT,
            anchor: SELECTION_ANCHOR_HEIGHT,
            predecessor_terminal: FIRST_WINDOW_MAX_HEIGHT,
            successor_initial: SUCCESSOR_INITIAL_HEIGHT,
            aggregate_terminal: MAX_NATIVE_HEIGHT,
            predecessor_fresh_cutoff: PREDECESSOR_FRESH_CUTOFF,
            successor_fresh_cutoff: SUCCESSOR_FRESH_CUTOFF,
        }
    }
    /// Only this predeclared schedule is supported; checked arithmetic rejects
    /// crossed coordinates and overflow before any selection can be used.
    pub fn validate(self) -> Result<(), &'static str> {
        if self.state_cut.checked_add(1) != Some(self.transition_entry)
            || self.transition_entry.checked_add(1) != Some(self.anchor)
            || self.anchor != self.predecessor_terminal
            || self.predecessor_terminal.checked_add(1) != Some(self.successor_initial)
            || self.predecessor_fresh_cutoff >= self.state_cut
            || self.successor_fresh_cutoff <= self.successor_initial
            || self.successor_fresh_cutoff >= self.aggregate_terminal
            || self != Self::selected()
        {
            return Err("unsupported lifetime schedule");
        }
        Ok(())
    }
}
/// This is only the height part of admission. Current authority, permanent
/// quotas, completion debt, proof, input and disk guards remain independent.
pub fn fresh_work_allowed(head: u64, successor_selected: bool) -> bool {
    if successor_selected {
        (SUCCESSOR_INITIAL_HEIGHT..SUCCESSOR_FRESH_CUTOFF).contains(&head)
    } else {
        head < PREDECESSOR_FRESH_CUTOFF
    }
}
/// A retry or window selection cannot create a new lifetime allocation.
pub fn remaining_quota(consumed: usize, maximum: usize) -> Result<usize, &'static str> {
    maximum
        .checked_sub(consumed)
        .ok_or("lifetime quota exhausted")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LifetimeBudget {
    pub accepted_operations: u64,
    pub note_leaves: u64,
    pub nullifiers: u64,
    pub applied_receipts: u64,
    pub permission_bytes: u64,
    pub checkpoint_bytes: u64,
}
/// Conservative public cardinality/encoded-checkpoint budget. This is not a
/// physical disk bound: indexes, journals, object peaks and owner originals
/// remain separately priced at their production encoders and persistence guards.
pub fn checked_lifetime_budget(
    heights: u64,
    operation_limit: u64,
    permissions: u64,
    genesis_leaves: u64,
) -> Result<LifetimeBudget, &'static str> {
    let overflow = "lifetime budget overflow";
    let operations = heights
        .checked_mul(MAX_CHECKPOINT_TRANSACTIONS as u64)
        .ok_or(overflow)?
        .min(operation_limit);
    let notes = operations
        .checked_mul(NOTE_OUTPUTS as u64)
        .ok_or(overflow)?;
    Ok(LifetimeBudget {
        accepted_operations: operations,
        note_leaves: genesis_leaves.checked_add(notes).ok_or(overflow)?,
        nullifiers: operations.checked_mul(NOTE_INPUTS as u64).ok_or(overflow)?,
        applied_receipts: operations,
        permission_bytes: permissions
            .checked_mul(40)
            .and_then(|n| n.checked_add(4))
            .ok_or(overflow)?,
        checkpoint_bytes: heights
            .checked_mul(MAX_CHECKPOINT_BYTES as u64)
            .ok_or(overflow)?,
    })
}

pub fn canonical_parameters() -> &'static [u8] {
    static BYTES: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    BYTES.get_or_init(|| {
        WindowSchedule::selected().validate().expect("fixed lifetime schedule");
        let mut value = crate::cj::parse(crate::pndr_dpos_b10_p6_binding::canonical_parameters(), 4096)
            .expect("fixed P6 resource primitives");
        value["semantic_version"] = serde_json::json!(DESCRIPTOR_SCHEMA);
        value["descriptor_schema"] = serde_json::json!(DESCRIPTOR_SCHEMA);
        value["authorization_schema"] = serde_json::json!(AUTHORIZATION_SCHEMA);
        value["max_native_height"] = serde_json::json!(MAX_NATIVE_HEIGHT);
        value["lifetime"] = serde_json::json!({
            "windows":[{"initial_height":INITIAL_HEIGHT,"terminal_height":FIRST_WINDOW_MAX_HEIGHT,"fresh_work_cutoff":PREDECESSOR_FRESH_CUTOFF},
                {"initial_height":SUCCESSOR_INITIAL_HEIGHT,"terminal_height":MAX_NATIVE_HEIGHT,"fresh_work_cutoff":SUCCESSOR_FRESH_CUTOFF}],
            "state_cut":STATE_CUT_HEIGHT,"transition_entry":TRANSITION_ENTRY_HEIGHT,
            "selection_anchor":SELECTION_ANCHOR_HEIGHT,"aggregate_terminal":MAX_NATIVE_HEIGHT,
            "quota_policy":"whole-lifetime-no-reset-or-renewal",
            "terminal_limitation":TERMINAL_LIMITATION
        });
        crate::cj::encode(&value).expect("fixed canonical lifetime parameters")
    })
}
pub fn profile() -> Id {
    Sha256::digest(canonical_parameters()).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_schedule_and_whole_lifetime_budgets_refuse_renewal_and_overflow() {
        WindowSchedule::selected().validate().unwrap();
        let mut crossed = WindowSchedule::selected();
        crossed.state_cut = u64::MAX;
        assert!(crossed.validate().is_err());
        let mut expanded = WindowSchedule::selected();
        expanded.aggregate_terminal += 1;
        assert!(expanded.validate().is_err());
        assert!(fresh_work_allowed(11, false));
        assert!(!fresh_work_allowed(12, false));
        assert!(!fresh_work_allowed(17, false));
        assert!(!fresh_work_allowed(15, true));
        assert!(!fresh_work_allowed(16, true));
        assert!(fresh_work_allowed(17, true));
        assert!(fresh_work_allowed(27, true));
        assert!(!fresh_work_allowed(28, true));
        assert!(!fresh_work_allowed(32, true));
        assert_eq!(remaining_quota(2, MAX_FRESH_WORK), Ok(0));
        assert!(remaining_quota(3, MAX_FRESH_WORK).is_err());
        let budget = checked_lifetime_budget(MAX_NATIVE_HEIGHT, u64::MAX, 8, 10).unwrap();
        assert_eq!(budget.accepted_operations, 2048);
        assert_eq!(budget.note_leaves, 14_346);
        assert_eq!(budget.nullifiers, 6144);
        assert_eq!(budget.permission_bytes, 324);
        assert_eq!(budget.checkpoint_bytes, 32 * 1_048_576);
        for args in [
            (u64::MAX, 0, 0, 0),
            (1, 64, u64::MAX, 0),
            (1, 64, 0, u64::MAX),
        ] {
            assert!(checked_lifetime_budget(args.0, args.1, args.2, args.3).is_err());
        }
    }
    #[test]
    fn lifetime_identity_is_canonical_root_independent_and_distinct() {
        let value = crate::cj::parse(canonical_parameters(), 8192).unwrap();
        assert_eq!(crate::cj::encode(&value).unwrap(), canonical_parameters());
        assert!(
            !std::str::from_utf8(canonical_parameters())
                .unwrap()
                .contains(RUN_ROOT)
        );
        assert_ne!(profile(), crate::pndr_dpos_b10_p6_binding::profile());
        assert_eq!(
            value["lifetime"]["terminal_limitation"],
            TERMINAL_LIMITATION
        );
        assert_eq!(value["max_fresh_work"], MAX_FRESH_WORK);
        assert_eq!(value["max_writer_originals"], MAX_WRITER_ORIGINALS);
    }
}
