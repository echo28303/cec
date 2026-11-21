//! Bounded, authenticated multi-pool staking for the separately authorized local profile.
//! The common ledger owns activation, issuance, fee debit and native note append.
mod accountant;
mod admission;
mod codec;
mod emergency_removal;
mod entry;
mod evidence;
mod hamilton_index;
mod history_receipt;
mod horizon;
mod lifetime;
mod live;
#[cfg(test)]
mod live_commission_tests;
#[cfg(test)]
mod live_tests;
mod monetary;
mod monetary_capacity;
mod monetary_population;
mod monetary_records;
mod monetary_retained;
mod monetary_state;
mod native_lifecycle;
mod participation;
mod pr01;
mod redelegation;
mod registry;
mod reserve;
mod retained_authority;
mod retained_blocks;
mod retained_claims;
mod retained_controls;
mod retained_evidence;
mod retained_history;
mod retained_mints;
mod retained_operations;
mod retained_work;
mod retirement;
mod rewards;
mod rotation;
mod rotation_removal;
mod scheduler;
mod target;
#[cfg(test)]
mod tests;
mod vesting;

pub use accountant::ClaimEffects;
use cec_nam::{
    Id, digest,
    dpos::{Class, Metadata, Pool, Reject, Result, Shares, Units},
    genesis::{Genesis, Trust},
    genesis_partition::{Entitlement, Role},
    note::FieldBytes,
};
pub use codec::MAX_STATE_BYTES;
pub use emergency_removal::{EmergencyRemovalReceipt, emergency_removal_profile};
pub use entry::{EntryQuote, EntryRecord, EntryResult, funded_entry_core_profile};
pub use evidence::{
    EvidenceCategory, EvidenceDisposition, EvidenceOffender, EvidenceVerdict,
    FinalizedEvidenceVerdict, MAX_EVIDENCE_OFFENDERS, SeriousAssessment, SeriousEventReference,
    s07_profile,
};
pub use history_receipt::{CheckedHistoricalRead, HISTORY_WORK_ROWS, HistoricalPreparation};
pub use live::{
    ControlReceipt, LiveCandidate, MAX_CONTROLS, MAX_LIVE_POOLS, authority_continuity_profile,
    live_registry_profile,
};
pub use monetary_state::MonetaryAssessment;
pub use native_lifecycle::native_lifecycle_profile;
pub use participation::{ParticipationSlot, ParticipationWindow};
pub use redelegation::{MoveActivation, MoveQuote, MoveRefusal, MoveResult};
pub use registry::{AuthoritySnapshot, Power};
pub use reserve::{ReserveResult, reserve_core_profile};
pub use retirement::{RetirementReceipt, pr01_h_profile, s08_profile};
pub use rewards::{
    CommissionChange, CommissionCredit, CommissionKind, CommissionTerms, commission_core_profile,
    financial_handover_core_profile,
};
pub use rotation::{
    OPERATIONAL_ENTRY_BLOCK_INTERVAL_MS, RotationReceipt, operational_entry_profile,
    rotation_profile,
};
pub use rotation_removal::{RemovalAfterRotationReceipt, rotation_removal_profile};
pub(crate) use scheduler::native_powers;
pub use scheduler::{
    BlockEffects, BlockFunding, EvidenceAssessment, EvidenceStatus, ExitDimension, ExitResult,
    ObservedEvidence, PoolAccrual as PoolFunding, TerminalHalt, TerminalHaltReason,
};
use std::collections::{BTreeMap, BTreeSet};
pub use target::{TargetSelection, select_target_units};

pub const MAX_CLAIMS: usize = 4096;
pub const MAX_BLOCKS: usize = cec_core::pndr_s28_capacity::DposI5Local::MAX_NATIVE_HEIGHT as usize;
const _: () = assert!(MAX_BLOCKS <= cec_nam::dpos::MAX_CLAIMS);
pub const EPOCH: u64 = 240;
pub const TRUST_SECONDS: u64 = 432000;
pub const EVIDENCE_SECONDS: u64 = 518400;
pub const UNBONDING_SECONDS: u64 = 604800;

/// Checked incremental provisioning for the selected retained interval. These
/// are conservative allowances, not observed bytes or exclusive reservations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetainedIntervalResources {
    pub committed_cut: u64,
    pub selected_end: u64,
    pub page_new_bytes: u64,
    pub page_peak_bytes: u64,
    pub page_new_objects: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub initial_height: u64,
    pub protocol_minimum: u64,
    pub trust_seconds: u64,
    pub evidence_seconds: u64,
    pub unbonding_seconds: u64,
    /// Explicit independently authorized local-profile identity, never a path.
    pub local_profile: Id,
}
impl Config {
    pub fn retained_history(self) -> bool {
        self.local_profile == cec_core::pndr_dpos_b10_a1_binding::profile()
            || self.retained_frontier()
    }
    /// Exact fresh v2 retained codec selection. Historical A1 pages and claims
    /// never acquire the new paged monetary/claim-root format by this predicate.
    pub fn retained_frontier(self) -> bool {
        self.local_profile == cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile()
            || self.local_profile == cec_core::pndr_dpos_b10_a7_binding::profile()
            || self.local_profile == cec_core::pndr_dpos_b10_a8_binding::profile()
            || self.local_profile == cec_core::dpos_s01_candidate::profile()
            || self.local_profile == cec_core::dpos_s02_candidate::profile()
    }

    /// Explicit finite allowlist; never infer economics from committee size.
    pub fn live_registry(self) -> bool {
        self.local_profile == live_registry_profile() || self.authority_continuity()
    }
    pub fn admission_deadlines(self) -> bool {
        self.integrated_admission()
            || self.local_profile == cec_core::pndr_dpos_b10_binding::profile()
            || self.admission_deadlines_p2()
            || self.admission_deadlines_p3()
            || self.admission_deadlines_p4()
            || self.admission_deadlines_p5()
    }
    /// Exact prospective lifetime context; never extends a used P6 instance.
    pub fn bounded_lifetime(self) -> bool {
        self.local_profile == cec_core::pndr_dpos_b10_p7_binding::profile()
    }
    pub fn integrated_admission(self) -> bool {
        self.retained_history() || self.bounded_lifetime() || self.admission_deadlines_integrated()
    }
    pub fn admission_deadlines_integrated(self) -> bool {
        self.local_profile == cec_core::pndr_dpos_b10_p6_binding::profile()
    }
    pub fn owner_claim_admission(self) -> bool {
        self.integrated_admission()
            || self.admission_deadlines_p2()
            || self.admission_deadlines_p3()
    }
    pub fn supply_vesting_admission(self) -> bool {
        self.integrated_admission() || self.admission_deadlines_p3()
    }
    pub fn native_swap_admission(self) -> bool {
        self.integrated_admission() || self.admission_deadlines_p5()
    }
    pub fn admission_deadlines_p2(self) -> bool {
        self.local_profile == cec_core::pndr_dpos_b10_p2_binding::profile()
    }
    pub fn admission_deadlines_p3(self) -> bool {
        self.local_profile == cec_core::pndr_dpos_b10_p3_binding::profile()
            || self.local_profile == cec_core::pndr_dpos_b10_p3_f1_binding::profile()
    }
    pub fn admission_deadlines_p4(self) -> bool {
        self.local_profile == cec_core::pndr_dpos_b10_p4_binding::profile()
    }
    pub fn admission_deadlines_p5(self) -> bool {
        self.local_profile == cec_core::pndr_dpos_b10_p5_binding::profile()
    }
    pub fn admission_marker_limit(self) -> usize {
        if self.bounded_lifetime() {
            cec_core::pndr_dpos_b10_p7_binding::MAX_ADMISSION_MARKERS
        } else if self.integrated_admission() {
            cec_core::pndr_dpos_b10_p6_binding::MAX_ADMISSION_MARKERS
        } else if self.admission_deadlines_p5() {
            cec_core::pndr_dpos_b10_p5_binding::MAX_ADMISSION_MARKERS
        } else if self.admission_deadlines_p4() {
            cec_core::pndr_dpos_b10_p4_binding::MAX_ADMISSION_MARKERS
        } else if self.admission_deadlines_p3() {
            cec_core::pndr_dpos_b10_p3_binding::MAX_ADMISSION_MARKERS
        } else if self.admission_deadlines_p2() {
            cec_core::pndr_dpos_b10_p2_binding::MAX_ADMISSION_MARKERS
        } else if self.admission_deadlines() {
            cec_core::pndr_dpos_b10_binding::MAX_ADMISSION_MARKERS
        } else {
            0
        }
    }
    pub fn authority_continuity(self) -> bool {
        self.local_profile == authority_continuity_profile()
            || self.local_profile == cec_core::pndr_dpos_b08_binding::profile()
            || self.admission_deadlines()
    }
    pub fn pr01_h(self) -> bool {
        self.live_registry() || pr01_h_profile(self.local_profile)
    }
    pub fn emergency_removal(self) -> bool {
        self.local_profile == emergency_removal_profile() || self.native_lifecycle()
    }
    pub fn rotation(self) -> bool {
        self.local_profile == rotation_profile()
    }
    pub fn rotation_removal(self) -> bool {
        self.local_profile == rotation_removal_profile() || self.native_lifecycle()
    }
    pub fn operational_entry(self) -> bool {
        self.local_profile == operational_entry_profile()
    }
    pub fn native_lifecycle(self) -> bool {
        self.local_profile == native_lifecycle_profile()
    }
    pub fn operational_native(self) -> bool {
        self.operational_entry() || self.native_lifecycle() || self.authority_continuity()
    }
    pub fn rotation_history(self) -> bool {
        self.rotation()
            || self.rotation_removal()
            || (self.operational_native() && !self.authority_continuity())
    }
    pub(crate) fn removal_history(self) -> bool {
        self.emergency_removal() || self.rotation_removal()
    }
    pub fn retirement(self) -> bool {
        self.local_profile == s08_profile() || self.native_lifecycle()
    }
    /// Epoch cadence is authenticated by the selected local profile identity.
    /// Selected fast profiles use five blocks; others retain 240 blocks.
    pub fn epoch_blocks(self) -> u64 {
        if self.pr01_h() {
            5
        } else if self.local_profile == cec_core::pndr_s28_capacity::SwapsS08Local::identity() {
            cec_core::pndr_s28_capacity::SwapsS08Local::EPOCH_BLOCKS
        } else if self.local_profile == cec_core::pndr_s28_capacity::SwapsS18Local::identity() {
            cec_core::pndr_s28_capacity::SwapsS18Local::EPOCH_BLOCKS
        } else if self.local_profile == cec_core::pndr_s28_capacity::SwapsS09Local::identity() {
            cec_core::pndr_s28_capacity::SwapsS09Local::EPOCH_BLOCKS
        } else if self.local_profile == cec_core::pndr_s28_capacity::SwapsS07Local::identity() {
            cec_core::pndr_s28_capacity::SwapsS07Local::EPOCH_BLOCKS
        } else if self.local_profile == cec_core::pndr_s28_capacity::SwapsS06Local::identity() {
            cec_core::pndr_s28_capacity::SwapsS06Local::EPOCH_BLOCKS
        } else if self.local_profile == cec_core::pndr_s28_capacity::DposS06Local::identity() {
            cec_core::pndr_s28_capacity::DposS06Local::EPOCH_BLOCKS
        } else {
            EPOCH
        }
    }
    pub fn funded_entry(self) -> bool {
        self.pr01_h()
            || self.local_profile == funded_entry_core_profile()
            || self.local_profile == cec_core::pndr_s28_capacity::SwapsS18Local::identity()
            || self.local_profile == cec_core::pndr_s28_capacity::DposS06Local::identity()
    }
    pub fn financial_handover(self) -> bool {
        self.local_profile == financial_handover_core_profile()
            || self.local_profile == crate::native_context::swap_core_profile()
            || self.reserve_capture()
            || self.native_financial()
    }
    pub fn reserve_capture(self) -> bool {
        self.local_profile == reserve_core_profile()
            || self.funded_entry()
            || self.native_reserve_capture()
            || self.local_profile == cec_core::pndr_s28_capacity::NamS10Local::identity()
    }
    pub fn native_financial(self) -> bool {
        self.authority_continuity()
            || self.local_profile == cec_core::pndr_s28_capacity::SwapsS08Local::identity()
            || self.local_profile == cec_core::pndr_s28_capacity::SwapsS09Local::identity()
            || self.local_profile == cec_core::pndr_s28_capacity::SwapsS07Local::identity()
            || self.local_profile == cec_core::pndr_s28_capacity::SwapsS06Local::identity()
            || self.local_profile == cec_core::pndr_s28_capacity::SwapsS05Local::identity()
            || self.local_profile == cec_core::pndr_s28_capacity::SwapsS04Local::identity()
            || self.local_profile == cec_core::pndr_s28_capacity::SwapsS18Local::identity()
            || self.local_profile == cec_core::pndr_s28_capacity::DposS06Local::identity()
            || self.local_profile == cec_core::pndr_s28_capacity::NamS12Local::identity()
            || self.local_profile == cec_core::pndr_s28_capacity::NamS10Local::identity()
            || self.local_profile == cec_core::pndr_s28_capacity::DposP5Local::identity()
            || self.local_profile == cec_core::pndr_s28_capacity::DposP6Local::identity()
            || self.native_commission_shares()
            || self.native_reserve_capture()
    }
    pub fn native_commission_shares(self) -> bool {
        self.local_profile == cec_core::pndr_s28_capacity::DposP7Local::identity()
            || self.local_profile == cec_core::pndr_s28_capacity::DposP11Local::identity()
    }
    pub fn native_reserve_capture(self) -> bool {
        self.local_profile == cec_core::pndr_s28_capacity::DposP9Local::identity()
            || self.local_profile == cec_core::pndr_s28_capacity::DposP10Local::identity()
    }
    /// Source-bound component action set; native descriptors keep their old permissions.
    pub fn reserve_withdrawal(self) -> bool {
        self.local_profile == reserve_core_profile() || self.funded_entry()
    }
    pub fn target_withdrawal(self) -> bool {
        self.operator_share_exits() && (!self.native_financial() || self.funded_entry())
    }
    pub fn operator_share_exits(self) -> bool {
        self.funded_entry()
            || self.local_profile == commission_core_profile()
            || self.local_profile == financial_handover_core_profile()
            || self.local_profile == crate::native_context::swap_core_profile()
            || self.local_profile == reserve_core_profile()
    }
    fn commission_enabled(self) -> bool {
        self.pr01_h()
            || self.local_profile == commission_core_profile()
            || self.financial_handover()
    }
    pub fn reward_only(self) -> bool {
        self.local_profile == cec_core::pndr_s28_capacity::DposP3Local::identity()
    }
    pub(crate) fn validate(self) -> Result<()> {
        if self.initial_height == 0
            || self
                .initial_height
                .checked_add(MAX_BLOCKS as u64 + 2)
                .is_none()
            || self.protocol_minimum == 0
            || (self.admission_deadlines()
                && self.initial_height != cec_core::pndr_dpos_b10_binding::INITIAL_HEIGHT)
            || (self.local_profile != cec_core::pndr_s28_capacity::DposI5Local::identity()
                && self.local_profile != commission_core_profile()
                && !self.pr01_h()
                && !self.financial_handover()
                && self.local_profile != cec_core::pndr_s28_capacity::DposP3Local::identity())
            || (self.local_profile == cec_core::pndr_s28_capacity::DposS06Local::identity()
                && cec_core::pndr_s28_capacity::S06TimingProfile::from_seconds(
                    self.trust_seconds,
                    self.evidence_seconds,
                    self.unbonding_seconds,
                )
                .is_none())
            || (self.pr01_h()
                && (self.trust_seconds != TRUST_SECONDS
                    || self.evidence_seconds != EVIDENCE_SECONDS
                    || self.unbonding_seconds != UNBONDING_SECONDS))
            || self.trust_seconds == 0
            || u128::from(self.trust_seconds) * 6 != u128::from(self.evidence_seconds) * 5
            || u128::from(self.trust_seconds) * 7 != u128::from(self.unbonding_seconds) * 5
            || self.unbonding_seconds > UNBONDING_SECONDS
        {
            return Err(Reject::Context);
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct State {
    // Immutable authenticated construction retained outside the mutable codec.
    genesis: Genesis,
    config: Config,
    operational_extension: Option<cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension>,
    binding: Id,
    lifetime_selection: Option<crate::lifetime::SelectedContinuation>,
    pools: BTreeMap<Id, PoolAccount>,
    live: BTreeMap<Id, LiveCandidate>,
    controls: BTreeMap<Id, ControlReceipt>,
    // B10 consensus permission rows are part of this canonical state. They are
    // neither payment applications nor private-writer reservation records.
    admission_permissions: BTreeMap<Id, u64>,
    retained_claims: Option<retained_claims::RetainedClaims>,
    retained_operations: Option<retained_operations::RetainedOperations>,
    retained_controls: Option<retained_controls::RetainedControls>,
    commitments: Vec<FieldBytes>,
    spent: BTreeSet<Id>,
    consumed: BTreeSet<Id>,
    reserved_slots: u32,
    completion_steps: u32,
    completion_active: u32,
    completion_unrequested: u32,
    requests: BTreeMap<Id, scheduler::Request>,
    entries: BTreeMap<Id, entry::EntryRecord>,
    retirement: Option<RetirementReceipt>,
    rotation: Option<RotationReceipt>,
    removal_after_rotation: Option<RemovalAfterRotationReceipt>,
    emergency_removal: Option<EmergencyRemovalReceipt>,
    height: u64,
    seconds: u64,
    nanos: u32,
    blocks: BTreeMap<u64, scheduler::BlockRecord>,
    retained_blocks: Option<retained_blocks::RetainedBlockHistory>,
    retained_authority: Option<retained_authority::RetainedAuthorityHistory>,
    retained_selected_end: u64,
    retained_selected_generation: u64,
    retained_funded_subsidy: u128,
    retained_funded_fees: u128,
    retained_selected_segment: Option<crate::retained_lifetime::SelectedSegment>,
    current: Vec<Power>,
    schedules: BTreeMap<u64, scheduler::Scheduled>,
    history: BTreeMap<u64, Vec<Power>>,
    retained_evidence: Option<retained_evidence::RetainedEvidence>,
    evidence: Vec<ObservedEvidence>,
    evidence_verdicts: Vec<FinalizedEvidenceVerdict>,
    serious_events: BTreeMap<Id, SeriousEventReference>,
    // The terminal identity reuses the last authenticated BlockRecord. Only the
    // reason tag is additional state; it is not a second journal or ledger.
    halted_no_eligible: bool,
    // S07's actual net economic partition. Pool totals remain checked sums;
    // no gross balance or uncollected-debt receivable is a monetary asset.
    monetary: Option<monetary::MonetaryBook>,
    monetary_debits: Vec<monetary_state::EconomicDebit>,
    in_progress: Option<BlockEffects>,
    // Proposal-only source fold; never encoded or interpreted as finalized results.
    transient_reserve_captures: BTreeMap<Id, (Id, u64, Units)>,
    transient_move_flows: BTreeMap<Id, (Id, Id, Units)>,
    transient_entry_units: BTreeMap<Id, (Id, Role, Units)>,
    // In-memory evidence for the unchanged, checked S08 reward/fee prefix.
    // Never encoded and never part of semantic State equality.
    checked_reward_history: codec::CheckedRewardHistory,
    checked_historical_reads: history_receipt::CheckedHistoryCache,
}

/// Pool-local assets and rights. Sources, claim conflicts and activation are global.
#[derive(Clone, PartialEq, Eq)]
struct PoolAccount {
    cohort: Id,
    consensus: Id,
    minimum: u64,
    initial_assets: Units,
    pool: Pool,
    operator: Shares,
    delegation: Shares,
    commission: rewards::Commission,
    held: Units,
    paid_native: u128,
    paid_by_height: BTreeMap<u64, u128>,
    funded_rewards: u128,
    funded_deposits: u128,
    unbonded: Units,
    completion_carries: [u32; 2],
}
impl PoolAccount {
    fn role_units(&self, role: Role) -> Shares {
        match role {
            Role::SelfBond => self.operator,
            Role::Delegation => self.delegation,
        }
    }
    /// One role debit for projection, effective execution and durable replay.
    fn debit_role(&mut self, role: Role, units: impl Into<Shares>) -> Result<()> {
        let current = match role {
            Role::SelfBond => &mut self.operator,
            Role::Delegation => &mut self.delegation,
        };
        *current = current.checked_sub(units)?;
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Diagnostics {
    pub backing: Units,
    pub held_reserve: Units,
    pub paid_native: u128,
    pub funded_rewards: u128,
    pub funded_deposits: u128,
    pub unbonded: Units,
    pub pending_principal: Units,
    pub effective_deposits: u128,
    pub operator_units: Shares,
    /// Historical share-unit flow, derived from immutable effective exit results.
    pub effective_operator_exited_units: u128,
    pub delegator_units: Shares,
    pub transfer_in: u128,
    pub transfer_out: u128,
    pub commission_units: Shares,
    pub commission_reserve: Units,
    pub commission_materialized_units: Shares,
    pub commission_materialized_reserve: Shares,
    pub commission_pending_reserve: Units,
    pub reserve_predecessor: u64,
    pub commission_rate_carry: u32,
    pub claim_count: usize,
    pub reserved_slots: u32,
    pub evidence: EvidenceStatus,
}
impl State {
    /// These checked queries preserve storage failures at recovery boundaries.
    pub fn claim_spent_checked(&self, id: Id) -> Result<bool> {
        match &self.retained_claims {
            Some(rows) => rows.contains(b'S', id),
            None => Ok(self.spent.contains(&id)),
        }
    }
    pub fn source_consumed_checked(&self, id: Id) -> Result<bool> {
        match &self.retained_claims {
            Some(rows) => rows.contains(b'U', id),
            None => Ok(self.consumed.contains(&id)),
        }
    }
    pub fn claim_spent(&self, id: Id) -> bool {
        assert!(!self.config.retained_frontier(), "use checked claim query");
        self.spent.contains(&id)
    }
    pub fn source_consumed(&self, id: Id) -> bool {
        assert!(!self.config.retained_frontier(), "use checked source query");
        self.consumed.contains(&id)
    }
    pub fn claim_count(&self) -> u64 {
        self.retained_claims
            .as_ref()
            .map_or(self.commitments.len() as u64, |r| r.len())
    }
    pub fn claim_position(&self, cm: FieldBytes) -> Result<Option<u64>> {
        match &self.retained_claims {
            Some(rows) => rows.position(cm),
            None => Ok(self
                .commitments
                .iter()
                .position(|c| *c == cm)
                .map(|n| n as u64)),
        }
    }
    pub fn claim_commitment(&self, position: u64) -> Result<FieldBytes> {
        match &self.retained_claims {
            Some(rows) => rows.commitment(position),
            None => self
                .commitments
                .get(usize::try_from(position).map_err(|_| Reject::Bounds)?)
                .copied()
                .ok_or(Reject::Bounds),
        }
    }
    pub fn claim_membership(&self, position: u64) -> Result<cec_nam::proof::Membership> {
        match &self.retained_claims {
            Some(rows) => rows.membership(position),
            None => cec_nam::proof::NoteTree::new(&self.commitments)
                .map_err(|_| Reject::State)?
                .membership(u32::try_from(position).map_err(|_| Reject::Bounds)?)
                .map_err(|_| Reject::State),
        }
    }
    pub(super) fn request_record(&self, id: Id) -> Result<Option<scheduler::Request>> {
        if let Some(r) = self.requests.get(&id) {
            return Ok(Some(r.clone()));
        }
        match &self.retained_operations {
            Some(rows) => rows.request(id),
            None => Ok(None),
        }
    }
    pub(super) fn archived_move_source_portion(
        &self,
        id: Id,
    ) -> Result<Option<monetary_state::EconomicPortion>> {
        match &self.retained_operations {
            Some(rows) => rows.move_source_portion(id),
            None => Ok(None),
        }
    }
    pub(super) fn archived_move_source_clearance(
        &self,
        id: Id,
    ) -> Result<Option<redelegation::MoveClearance>> {
        match &self.retained_operations {
            Some(rows) => rows.move_source_clearance(id),
            None => Ok(None),
        }
    }
    pub(super) fn request_by_result(&self, identity: Id) -> Result<Option<scheduler::Request>> {
        if let Some(rows) = &self.retained_operations {
            if let Some(r) = rows.request_by_result(identity)? {
                return Ok(Some(r));
            }
        }
        for r in self.requests.values() {
            let id = match &r.mode {
                scheduler::RequestMode::Move(m) => {
                    m.result.as_ref().map(|r| r.identity()).transpose()?
                }
                _ => r.result.as_ref().map(|r| r.identity()).transpose()?,
            };
            if id == Some(identity) {
                return Ok(Some(r.clone()));
            }
        }
        Ok(None)
    }
    pub(super) fn request_by_move_residual(
        &self,
        domain: Id,
    ) -> Result<Option<scheduler::Request>> {
        if let Some(rows) = &self.retained_operations {
            if let Some(r) = rows.request_by_move_residual(domain)? {
                return Ok(Some(r));
            }
        }
        for r in self.requests.values() {
            if let scheduler::RequestMode::Move(m) = &r.mode {
                if m.result.as_ref().map(|r| r.residual_domain()).transpose()? == Some(domain) {
                    return Ok(Some(r.clone()));
                }
            }
        }
        Ok(None)
    }
    pub(super) fn requests_settled_at(&self, height: u64) -> Result<Vec<(Id, scheduler::Request)>> {
        let mut rows = if let Some(archive) = &self.retained_operations {
            archive.requests_settled_at(height)?
        } else {
            Vec::new()
        };
        rows.extend(self.requests.iter().filter(|(_,r)|matches!(&r.mode,scheduler::RequestMode::Move(m) if m.result.as_ref().is_some_and(|r|r.settled_height==height))).map(|(id,r)|(*id,r.clone())));
        if rows.len() > MAX_CLAIMS {
            return Err(Reject::Bounds);
        }
        Ok(rows)
    }
    pub fn request_is_known(&self, id: Id) -> Result<bool> {
        Ok(self.request_record(id)?.is_some())
    }
    pub(super) fn request_records(
        &self,
    ) -> Box<dyn Iterator<Item = Result<(Id, scheduler::Request)>> + '_> {
        let live = self.requests.iter().map(|(id, r)| Ok((*id, r.clone())));
        match &self.retained_operations {
            Some(rows) => Box::new(rows.request_records().chain(live)),
            None => Box::new(live),
        }
    }
    pub(super) fn request_count(&self) -> Result<u64> {
        (self.requests.len() as u64)
            .checked_add(
                self.retained_operations
                    .as_ref()
                    .map_or(0, |r| r.requests()),
            )
            .ok_or(Reject::Bounds)
    }
    pub fn entry_record_checked(&self, id: Id) -> Result<Option<entry::EntryRecord>> {
        if let Some(r) = self.entries.get(&id) {
            return Ok(Some(r.clone()));
        }
        match &self.retained_operations {
            Some(rows) => rows.entry(id),
            None => Ok(None),
        }
    }
    pub fn entry_history_records(
        &self,
    ) -> Box<dyn Iterator<Item = Result<(Id, entry::EntryRecord)>> + '_> {
        let live = self.entries.iter().map(|(id, r)| Ok((*id, r.clone())));
        match &self.retained_operations {
            Some(rows) => Box::new(rows.entry_records().chain(live)),
            None => Box::new(live),
        }
    }
    pub(super) fn entry_count(&self) -> Result<u64> {
        (self.entries.len() as u64)
            .checked_add(self.retained_operations.as_ref().map_or(0, |r| r.entries()))
            .ok_or(Reject::Bounds)
    }
    pub(super) fn requests_at(&self, height: u64) -> Result<Vec<(Id, scheduler::Request)>> {
        let mut result = if let Some(rows) = &self.retained_operations {
            rows.requests_at(height)?
        } else {
            Vec::new()
        };
        result.extend(
            self.requests
                .iter()
                .filter(|(_, r)| r.requested_height == height)
                .map(|(id, r)| (*id, r.clone())),
        );
        if result.len() > MAX_CLAIMS {
            return Err(Reject::Bounds);
        }
        Ok(result)
    }
    pub(super) fn entries_at(&self, height: u64) -> Result<Vec<(Id, entry::EntryRecord)>> {
        let mut result = if let Some(rows) = &self.retained_operations {
            rows.entries_at(height)?
        } else {
            Vec::new()
        };
        result.extend(
            self.entries
                .iter()
                .filter(|(_, r)| r.accepted_height == height)
                .map(|(id, r)| (*id, r.clone())),
        );
        if result.len() > MAX_CLAIMS {
            return Err(Reject::Bounds);
        }
        Ok(result)
    }
    pub(super) fn entry_refunds_at(&self, height: u64) -> Result<Vec<(Id, entry::EntryRecord)>> {
        let mut rows = if let Some(archive) = &self.retained_operations {
            archive.entry_refunds_at(height)?
        } else {
            Vec::new()
        };
        rows.extend(
            self.entries
                .iter()
                .filter(|(_, r)| r.refunded_height == Some(height))
                .map(|(id, r)| (*id, r.clone())),
        );
        if rows.len() > MAX_CLAIMS {
            return Err(Reject::Bounds);
        }
        Ok(rows)
    }
    fn update_request_record(
        &mut self,
        id: Id,
        f: impl FnOnce(&mut scheduler::Request) -> Result<()>,
    ) -> Result<()> {
        if let Some(r) = self.requests.get_mut(&id) {
            return f(r);
        }
        let mut row = self
            .retained_operations
            .as_ref()
            .ok_or(Reject::Context)?
            .request(id)?
            .ok_or(Reject::Context)?;
        f(&mut row)?;
        let portion = match &row.mode {
            scheduler::RequestMode::Move(m) => {
                Some(self.move_source_portion(m.result.as_ref().ok_or(Reject::State)?)?)
            }
            _ => None,
        };
        let clearance = match &row.mode {
            scheduler::RequestMode::Move(m) => {
                Some(self.move_source_clearance(m.result.as_ref().ok_or(Reject::State)?)?)
            }
            _ => None,
        };
        let height = self.height;
        let archive = self.retained_operations.as_mut().ok_or(Reject::State)?;
        self.monetary
            .as_mut()
            .ok_or(Reject::State)?
            .with_retained_candidate_work(|work, rows| {
                archive.put_request(id, &row, height, portion, clearance, work, rows)
            })
    }
    fn update_entry_record(
        &mut self,
        id: Id,
        f: impl FnOnce(&mut entry::EntryRecord) -> Result<()>,
    ) -> Result<()> {
        if let Some(r) = self.entries.get_mut(&id) {
            return f(r);
        }
        let mut row = self
            .retained_operations
            .as_ref()
            .ok_or(Reject::Context)?
            .entry(id)?
            .ok_or(Reject::Context)?;
        f(&mut row)?;
        let archive = self.retained_operations.as_mut().ok_or(Reject::State)?;
        self.monetary
            .as_mut()
            .ok_or(Reject::State)?
            .with_retained_candidate_work(|work, rows| archive.put_entry(id, &row, work, rows))
    }
    fn archive_completed_operations(&mut self) -> Result<()> {
        if self.retained_operations.is_none() {
            return Ok(());
        }
        let requests = self
            .requests
            .iter()
            .filter(|(_, r)| r.finished() || r.realized)
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for id in requests {
            let row = self.requests.get(&id).ok_or(Reject::State)?.clone();
            let portion = match &row.mode {
                scheduler::RequestMode::Move(m) => {
                    Some(self.move_source_portion(m.result.as_ref().ok_or(Reject::State)?)?)
                }
                _ => None,
            };
            let clearance = match &row.mode {
                scheduler::RequestMode::Move(m) => {
                    Some(self.move_source_clearance(m.result.as_ref().ok_or(Reject::State)?)?)
                }
                _ => None,
            };
            let height = self.height;
            let archive = self.retained_operations.as_mut().ok_or(Reject::State)?;
            self.monetary
                .as_mut()
                .ok_or(Reject::State)?
                .with_retained_candidate_work(|work, rows| {
                    archive.put_request(id, &row, height, portion, clearance, work, rows)
                })?;
            self.requests.remove(&id);
        }
        let entries = self
            .entries
            .iter()
            .filter(|(_, r)| r.result.is_some())
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for id in entries {
            let row = self.entries.get(&id).ok_or(Reject::State)?.clone();
            let archive = self.retained_operations.as_mut().ok_or(Reject::State)?;
            self.monetary
                .as_mut()
                .ok_or(Reject::State)?
                .with_retained_candidate_work(|work, rows| {
                    archive.put_entry(id, &row, work, rows)
                })?;
            self.entries.remove(&id);
        }
        Ok(())
    }
    fn consume_source(&mut self, id: Id) -> Result<()> {
        self.charge_claim_rows(1)?;
        match &mut self.retained_claims {
            Some(rows) => rows.insert(b'U', id),
            None => {
                if !self.consumed.insert(id) {
                    return Err(Reject::Conflict);
                }
                Ok(())
            }
        }
    }
    fn spend_claim(&mut self, id: Id) -> Result<()> {
        self.charge_claim_rows(1)?;
        match &mut self.retained_claims {
            Some(rows) => rows.insert(b'S', id),
            None => {
                if !self.spent.insert(id) {
                    return Err(Reject::Conflict);
                }
                Ok(())
            }
        }
    }
    fn check_claim_append(&self, cms: &[FieldBytes]) -> Result<()> {
        if let Some(rows) = &self.retained_claims {
            return rows.check_append(cms);
        }
        let mut commitments = self.commitments.clone();
        commitments.extend(cms);
        if !commitments.is_empty() {
            cec_nam::proof::NoteTree::new(&commitments).map_err(|_| Reject::Conflict)?;
        }
        Ok(())
    }
    fn charge_claim_rows(&mut self, rows: u64) -> Result<()> {
        if self.config.retained_frontier() {
            self.monetary
                .as_mut()
                .ok_or(Reject::State)?
                .charge_retained_history_index(
                    retained_work::Charge {
                        reads: 136,
                        writes: 68,
                        new_bytes: 2 * 1024 * 1024,
                        rows: 1,
                    }
                    .checked_mul(rows)?,
                )?;
        }
        Ok(())
    }
    fn append_claims(&mut self, cms: &[FieldBytes]) -> Result<()> {
        self.charge_claim_rows(cms.len() as u64 * 2 + u64::from(!cms.is_empty()))?;
        match &mut self.retained_claims {
            Some(rows) => rows.append(cms),
            None => {
                self.commitments.extend(cms);
                Ok(())
            }
        }
    }

    pub fn initialize(genesis: &Genesis, trust: &Trust, config: Config) -> Result<Self> {
        if config.retained_history() {
            return Err(Reject::Authorization);
        }
        Self::initialize_with_history(genesis, trust, config, None)
    }
    pub fn initialize_retained(
        genesis: &Genesis,
        trust: &Trust,
        config: Config,
        directory: &std::path::Path,
        context: crate::page_store::Context,
    ) -> Result<Self> {
        if !config.retained_history() || context != Self::retained_page_context(genesis, config) {
            return Err(Reject::Context);
        }
        // Authenticate genesis before opening or creating any selected storage.
        let authenticated =
            Genesis::authenticate(genesis.bytes(), trust).map_err(|_| Reject::Authorization)?;
        if authenticated != *genesis {
            return Err(Reject::Authorization);
        }
        let store_id = Self::retained_store_identity(genesis, config);
        let history = retained_blocks::RetainedBlockHistory::open(
            directory,
            store_id,
            context,
            config.initial_height,
            None,
        )?;
        Self::initialize_with_history(genesis, trust, config, Some(history))
    }
    fn retained_store_identity(genesis: &Genesis, config: Config) -> Id {
        digest(
            b"CEC/DPoS/A1/staking-block-store/v1",
            &[
                &genesis.artifact_identity(),
                &genesis.partition().state_digest(),
                &codec::config_bytes(config),
            ],
        )
    }
    pub fn retained_page_context(genesis: &Genesis, config: Config) -> crate::page_store::Context {
        crate::page_store::Context {
            network: genesis.allocations().bootstrap().network,
            config: digest(
                b"CEC/DPoS/A1/staking-page-config/v1",
                &[&codec::config_bytes(config)],
            ),
            genesis: genesis.artifact_identity(),
            profile: config.local_profile,
        }
    }
    /// Root commitment and page generation identify selected public DATA, not
    /// canonical authority, a financial allocation or a private signing floor.
    pub fn retained_history_root(&self) -> Option<Id> {
        self.retained_blocks
            .as_ref()
            .map(|history| history.root_identity())
    }
    pub fn retained_history_generation(&self) -> Option<u64> {
        self.retained_blocks
            .as_ref()
            .map(|_| self.retained_selected_generation)
    }
    fn history_record(&self, height: u64) -> Result<Option<scheduler::BlockRecord>> {
        if let Some(row) = self.blocks.get(&height) {
            return Ok(Some(row.clone()));
        }
        match &self.retained_blocks {
            Some(history) => history.get(height),
            None => Ok(None),
        }
    }
    fn history_records(&self, from: u64, through: u64) -> retained_blocks::HistoryRecords<'_> {
        retained_blocks::HistoryRecords::new(
            self.retained_blocks.as_ref(),
            &self.blocks,
            from,
            through,
        )
    }
    fn history_count(&self) -> Result<u64> {
        let archived = self
            .retained_blocks
            .as_ref()
            .map_or(0, |history| history.count());
        let archived_end = self
            .config
            .initial_height
            .checked_add(archived)
            .ok_or(Reject::Bounds)?;
        let extra = if self.retained_blocks.is_some() {
            self.blocks.range(archived_end..).count()
        } else {
            self.blocks.len()
        };
        archived
            .checked_add(u64::try_from(extra).map_err(|_| Reject::Bounds)?)
            .ok_or(Reject::Bounds)
    }
    pub fn retained_publication_budget(
        &self,
    ) -> Result<Option<crate::page_store::PublicationBudget>> {
        self.retained_blocks
            .as_ref()
            .ok_or(Reject::Context)?
            .publication_budget()
    }
    pub fn set_retained_publication_budget(
        &self,
        budget: Option<crate::page_store::PublicationBudget>,
    ) -> Result<()> {
        self.retained_blocks
            .as_ref()
            .ok_or(Reject::Context)?
            .set_publication_budget(budget.clone())?;
        self.retained_authority
            .as_ref()
            .ok_or(Reject::Context)?
            .set_publication_budget(budget.clone())?;
        if let Some(rows) = &self.retained_claims {
            rows.set_publication_budget(budget.clone())?;
        }
        if let Some(rows) = &self.retained_operations {
            rows.set_publication_budget(budget.clone())?;
        }
        if let Some(rows) = &self.retained_evidence {
            rows.set_publication_budget(budget.clone())?;
        }
        if let Some(rows) = &self.retained_controls {
            rows.set_publication_budget(budget.clone())?;
        }

        self.monetary
            .as_ref()
            .ok_or(Reject::Context)?
            .set_retained_publication_budget(budget)
    }
    pub fn retained_directory(&self) -> Option<&std::path::Path> {
        self.retained_blocks
            .as_ref()
            .map(|history| history.directory())
    }
    pub fn retained_interval_resources(&self) -> Result<RetainedIntervalResources> {
        let (plan, _) =
            self.retained_monetary_quote(self.monetary.as_ref().ok_or(Reject::State)?)?;
        // V2 claim and monetary mutations consume the same per-height envelope.
        // Bound that interval once; summing it with the monetary allowance would
        // double-charge work already covered by the common allocation. These
        // are conservative provisioning allowances, never observed bytes.
        let (bytes, objects) = if self.config.retained_frontier() {
            (
                plan.provisioned.new_bytes.max(
                    plan.limits
                        .candidate
                        .new_bytes
                        .checked_mul(plan.remaining_native_rows)
                        .ok_or(Reject::Bounds)?,
                ),
                plan.provisioned.writes.max(
                    plan.limits
                        .candidate
                        .writes
                        .checked_mul(plan.remaining_native_rows)
                        .ok_or(Reject::Bounds)?,
                ),
            )
        } else {
            (plan.provisioned.new_bytes, plan.provisioned.writes)
        };
        Ok(RetainedIntervalResources {
            committed_cut: plan.committed_cut,
            selected_end: plan.selected_end,
            page_new_bytes: bytes,
            page_peak_bytes: bytes.checked_mul(2).ok_or(Reject::Bounds)?,
            page_new_objects: objects,
        })
    }
    pub fn retained_page_generation(&self) -> Option<u64> {
        self.retained_blocks
            .as_ref()
            .map(|history| history.generation())
    }
    pub fn retained_selection(&self) -> Option<&crate::retained_lifetime::SelectedSegment> {
        self.retained_selected_segment.as_ref()
    }
    pub fn retained_selected_end(&self) -> Option<u64> {
        self.config
            .retained_history()
            .then_some(self.retained_selected_end)
    }
    /// Called only by canonical native evaluation after the owning Ledger has
    /// checked the exact prestate/native-input/context binding. This additional
    /// state boundary checks the selected predecessor and original public rows.
    pub(crate) fn select_retained_segment(
        &mut self,
        selected: crate::retained_lifetime::SelectedSegment,
    ) -> Result<()> {
        let transition = &selected.transition;
        if !self.config.retained_history()
            || self.in_progress.is_none()
            || transition.body().is_err()
            || transition.selection_height().map_err(|_| Reject::Bounds)? != self.height
            || transition.predecessor_end != self.retained_selected_end
            || transition.generation
                != self
                    .retained_selected_generation
                    .checked_add(1)
                    .ok_or(Reject::Bounds)?
            || transition.predecessor
                != self
                    .retained_selected_segment
                    .as_ref()
                    .map(|prior| prior.transition.identity().map_err(|_| Reject::Encoding))
                    .transpose()?
                    .unwrap_or([0; 32])
            || transition.context.network != self.genesis.allocations().bootstrap().network
            || transition.context.profile != self.genesis.context().proof
            || transition.genesis != self.genesis.context().genesis
            || self.retained_history_root() != Some(transition.history_root)
            || self
                .history_record(transition.cut_height)?
                .is_none_or(|row| row.block != transition.cut_block)
            || self
                .history_record(self.height)?
                .is_none_or(|row| row.block != selected.selecting_block)
        {
            return Err(Reject::Authorization);
        }
        let previous = self.clone();
        self.retained_selected_end = transition.successor_end().map_err(|_| Reject::Bounds)?;
        self.retained_selected_generation = transition.generation;
        self.retained_selected_segment = Some(selected);
        self.validate()?;
        self.inherit_checked_reward_history(&previous)?;
        Ok(())
    }
    fn initialize_with_history(
        genesis: &Genesis,
        trust: &Trust,
        config: Config,
        retained_blocks: Option<retained_blocks::RetainedBlockHistory>,
    ) -> Result<Self> {
        config.validate()?;
        let authenticated =
            Genesis::authenticate(genesis.bytes(), trust).map_err(|_| Reject::Context)?;
        if &authenticated != genesis || !genesis.partition().is_dpos() {
            return Err(Reject::Context);
        }
        if genesis.partition().protocol_self_bond_minimum() != Some(config.protocol_minimum) {
            return Err(Reject::Context);
        }
        let pools = genesis.partition().pools();
        if pools.is_empty()
            || pools.len() > MAX_CLAIMS
            || (config.live_registry() && pools.len() > MAX_LIVE_POOLS)
            || genesis
                .partition()
                .entitlements()
                .len()
                .checked_mul(8)
                .and_then(|n| n.checked_add(pools.len() * 16))
                .is_none_or(|n| n > MAX_CLAIMS)
            || ((config.reward_only() || config.financial_handover())
                && !config.reserve_withdrawal()
                && pools.len() != cec_core::pndr_s28_capacity::DposP3Local::MEMBERS)
            || (config.reserve_withdrawal()
                && (pools.iter().filter(|p| p.selected).count()
                    != cec_core::pndr_s28_capacity::DposP3Local::MEMBERS
                    || pools.iter().any(|p| {
                        !p.selected && (!p.registration.paused || p.self_bond == 0 || p.power == 0)
                    })))
            || (!config.reward_only() && !config.commission_enabled() && pools.len() != 1)
        {
            return Err(Reject::Bounds);
        }
        if config.rotation_history()
            && (pools.len() != 4
                || pools
                    .iter()
                    .any(|p| !p.selected || p.registration.paused || p.registration.retired))
        {
            return Err(Reject::Bounds);
        }
        let binding = digest(
            b"CEC/DPoS/local-state/v1",
            &[
                &genesis.artifact_identity(),
                &genesis.partition().state_digest(),
                &codec::config_bytes(config),
            ],
        );
        if !config.live_registry() {
            codec::capacity_bytes(
                pools.len(),
                genesis.partition().entitlements().len(),
                if config.reserve_withdrawal() {
                    cec_core::pndr_s28_capacity::DposP3Local::MEMBERS
                } else {
                    pools.len().min(32)
                },
                config.epoch_blocks(),
            )?;
        }
        let mut accounts = BTreeMap::new();
        for p in pools {
            let r = &p.registration;
            if (!config.reward_only()
                && !config.commission_enabled()
                && (r.commission != 0 || r.initial_commission != 0 || r.maximum_commission != 0))
                || r.retired
                || r.sequence != 0
            {
                return Err(Reject::Authorization);
            }
            let operator =
                Units::from_atoms(u64::try_from(p.self_bond).map_err(|_| Reject::Bounds)?)?;
            let delegation =
                Units::from_atoms(u64::try_from(p.delegation).map_err(|_| Reject::Bounds)?)?;
            let total = operator.checked_add(delegation)?;
            // This bounded development domain retains funded operators for every candidate.
            if total == Units::ZERO || operator == Units::ZERO {
                return Err(Reject::Authorization);
            }
            accounts.insert(
                r.pool,
                PoolAccount {
                    cohort: digest(
                        b"CEC/DPoS/immutable-genesis-cohort/v1",
                        &[&binding, &r.pool],
                    ),
                    consensus: r.consensus,
                    minimum: config.protocol_minimum.max(r.self_bond_minimum),
                    initial_assets: total,
                    pool: Pool::new(total, total)?,
                    operator: operator.into(),
                    delegation: delegation.into(),
                    commission: rewards::Commission::default(),
                    held: Units::ZERO,
                    paid_native: 0,
                    paid_by_height: BTreeMap::new(),
                    funded_rewards: 0,
                    funded_deposits: 0,
                    unbonded: Units::ZERO,
                    completion_carries: [0; 2],
                },
            );
        }
        let live = pools
            .iter()
            .map(|p| {
                let mut row =
                    LiveCandidate::from_origin(p.registration.clone(), config.initial_height - 1);
                row.minimum = row.minimum.max(config.protocol_minimum);
                (p.registration.pool, row)
            })
            .collect();
        let current = registry::select_all(&accounts, &BTreeSet::new(), &live)?;
        for p in pools {
            if p.selected != current.iter().any(|v| v.pool == p.registration.pool)
                || (p.selected
                    && current
                        .iter()
                        .find(|v| v.pool == p.registration.pool)
                        .is_none_or(|v| u128::from(v.power) != p.power))
            {
                return Err(Reject::Context);
            }
        }
        let mut history = BTreeMap::new();
        history.insert(config.initial_height, current.clone());
        let retained_authority = if let Some(retained) = &retained_blocks {
            let mut authority = retained_authority::RetainedAuthorityHistory::open(
                &retained.directory().join("authority"),
                Self::retained_store_identity(genesis, config),
                Self::retained_page_context(genesis, config),
                config.initial_height,
                None,
            )?;
            authority.put(config.initial_height, &current)?;
            Some(authority)
        } else {
            None
        };
        let retained_evidence = if config.retained_frontier() {
            let retained = retained_blocks.as_ref().ok_or(Reject::State)?;
            Some(retained_evidence::RetainedEvidence::open(
                retained.directory(),
                Self::retained_store_identity(genesis, config),
                Self::retained_page_context(genesis, config),
            )?)
        } else {
            None
        };
        let mut state = Self {
            genesis: genesis.clone(),
            config,
            binding,
            pools: accounts,
            live,
            controls: BTreeMap::new(),
            admission_permissions: BTreeMap::new(),
            lifetime_selection: None,
            retained_claims: if config.retained_frontier() {
                let retained = retained_blocks.as_ref().ok_or(Reject::State)?;
                Some(retained_claims::RetainedClaims::open(
                    retained.directory(),
                    Self::retained_store_identity(genesis, config),
                    Self::retained_page_context(genesis, config),
                )?)
            } else {
                None
            },
            retained_operations: if config.retained_frontier() {
                let retained = retained_blocks.as_ref().ok_or(Reject::State)?;
                Some(retained_operations::RetainedOperations::open(
                    retained.directory(),
                    Self::retained_store_identity(genesis, config),
                    Self::retained_page_context(genesis, config),
                    config,
                )?)
            } else {
                None
            },
            retained_controls: if config.retained_frontier() {
                let retained = retained_blocks.as_ref().ok_or(Reject::State)?;
                Some(retained_controls::RetainedControls::open(
                    retained.directory(),
                    Self::retained_store_identity(genesis, config),
                    Self::retained_page_context(genesis, config),
                )?)
            } else {
                None
            },
            commitments: vec![],
            spent: BTreeSet::new(),
            consumed: BTreeSet::new(),
            reserved_slots: (genesis.partition().entitlements().len() * 8) as u32
                + if config.commission_enabled() {
                    16 * pools.len() as u32
                } else {
                    0
                },
            completion_steps: 0,
            completion_active: 0,
            completion_unrequested: 0,
            requests: BTreeMap::new(),
            entries: BTreeMap::new(),
            retirement: None,
            rotation: None,
            removal_after_rotation: None,
            emergency_removal: None,
            height: config.initial_height - 1,
            seconds: 0,
            nanos: 0,
            blocks: BTreeMap::new(),
            retained_blocks,
            retained_authority,
            retained_selected_end: if config.retained_history() {
                cec_core::pndr_dpos_b10_a1_binding::SEGMENT_BLOCKS
            } else {
                0
            },
            retained_selected_generation: 0,
            retained_funded_subsidy: 0,
            retained_funded_fees: 0,
            retained_selected_segment: None,
            current,
            schedules: BTreeMap::new(),
            history,
            retained_evidence,
            evidence: vec![],
            evidence_verdicts: vec![],
            serious_events: BTreeMap::new(),
            halted_no_eligible: false,
            monetary: None,
            monetary_debits: Vec::new(),
            in_progress: None,
            transient_reserve_captures: BTreeMap::new(),
            transient_move_flows: BTreeMap::new(),
            transient_entry_units: BTreeMap::new(),
            operational_extension: None,
            checked_reward_history: codec::CheckedRewardHistory::default(),
            checked_historical_reads: history_receipt::CheckedHistoryCache::default(),
        };
        if config.pr01_h() {
            state.monetary = Some(state.initial_monetary_book()?);
        }
        state.validate()?;
        state.check_initial_reward_history()?;
        Ok(state)
    }
    pub fn operational_extension(
        &self,
    ) -> Option<&cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension> {
        self.operational_extension.as_ref()
    }
    /// The aggregate allocation is reserved before the first signature. Window
    /// selection changes eligibility, never journal/dependency credit or quotas.
    pub fn lifetime_native_height(&self) -> u64 {
        if self.config.bounded_lifetime() {
            cec_core::pndr_dpos_b10_p7_binding::MAX_NATIVE_HEIGHT
        } else {
            self.max_native_height()
        }
    }
    pub fn lifetime_selection(&self) -> Option<&crate::lifetime::SelectedContinuation> {
        self.lifetime_selection.as_ref()
    }
    pub fn lifetime_fresh_work_allowed(&self) -> bool {
        !self.config.bounded_lifetime()
            || cec_core::pndr_dpos_b10_p7_binding::fresh_work_allowed(
                self.height,
                self.lifetime_selection.is_some(),
            )
    }
    pub fn max_native_height(&self) -> u64 {
        if self.config.retained_history() {
            return self.retained_selected_end;
        }
        if self.config.bounded_lifetime() {
            return if self.lifetime_selection.is_some() {
                cec_core::pndr_dpos_b10_p7_binding::MAX_NATIVE_HEIGHT
            } else {
                cec_core::pndr_dpos_b10_p7_binding::FIRST_WINDOW_MAX_HEIGHT
            };
        }
        if self.config.admission_deadlines_integrated() {
            return cec_core::pndr_dpos_b10_p6_binding::MAX_NATIVE_HEIGHT;
        }
        if self.config.admission_deadlines_p5() {
            return cec_core::pndr_dpos_b10_p5_binding::MAX_NATIVE_HEIGHT;
        }
        if self.config.admission_deadlines_p4() {
            return cec_core::pndr_dpos_b10_p4_binding::MAX_NATIVE_HEIGHT;
        }
        if self.config.admission_deadlines_p3() {
            return cec_core::pndr_dpos_b10_p3_binding::MAX_NATIVE_HEIGHT;
        }
        if self.config.admission_deadlines_p2() {
            return cec_core::pndr_dpos_b10_p2_binding::MAX_NATIVE_HEIGHT;
        }
        if self.config.local_profile == cec_core::pndr_dpos_b10_binding::profile() {
            return cec_core::pndr_dpos_b10_binding::MAX_NATIVE_HEIGHT;
        }
        if self.config.local_profile == cec_core::pndr_dpos_b08_binding::profile() {
            return cec_core::pndr_dpos_b08_binding::MAX_NATIVE_HEIGHT;
        }
        if self.config.live_registry() {
            return live::LIVE_MAX_HEIGHT;
        }
        self.operational_extension
            .as_ref()
            .map_or(MAX_BLOCKS as u64, |e| e.max_native_height())
    }
    pub fn arm_operational_extension(
        &mut self,
        extension: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    ) -> Result<()> {
        self.check_operational_extension_context(extension)?;
        if let Some(old) = &self.operational_extension {
            return if old == extension {
                Ok(())
            } else if extension.is_successor_of(old)
                && self.height == extension.anchor().height
                && self.in_progress.is_none()
            {
                self.operational_extension = Some(extension.clone());
                Ok(())
            } else {
                Err(Reject::Authorization)
            };
        }
        if self.height != extension.anchor().height || self.in_progress.is_some() {
            return Err(Reject::Authorization);
        }
        self.operational_extension = Some(extension.clone());
        Ok(())
    }
    fn check_operational_extension_context(
        &self,
        extension: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    ) -> Result<()> {
        let expected = Config {
            initial_height: 1,
            protocol_minimum: 1_000_000,
            trust_seconds: 86400,
            evidence_seconds: 103680,
            unbonding_seconds: 120960,
            local_profile: cec_core::pndr_s28_capacity::SwapsS08Local::identity(),
        };
        if self.config != expected
            || self.genesis.context() != &extension.original_context().nam.operation_context()
        {
            return Err(Reject::Authorization);
        }
        Ok(())
    }
    pub fn binding(&self) -> Id {
        self.binding
    }
    pub fn config(&self) -> Config {
        self.config
    }
    pub fn height(&self) -> u64 {
        self.height
    }
    pub fn nanos(&self) -> u32 {
        self.nanos
    }
    pub fn seconds(&self) -> u64 {
        self.seconds
    }
    /// Prospective mandatory scheduler/accountant reserve, independent of any
    /// user offer. Count the canonical logical records inspected by complete
    /// state validation and destination updates; physical page/cache layout is
    /// intentionally not an input. This reserves the worst current completion
    /// branch (all retained requests), including a snapshot/handover record.
    pub fn mandatory_fee_resources(&self) -> Result<cec_nam::fees::ResourceUsage> {
        let history_rows = if self.config.retained_history() {
            self.blocks.len()
        } else {
            usize::try_from(self.history_count()?).map_err(|_| Reject::Bounds)?
        };
        let records = self
            .pools
            .len()
            .checked_add(self.requests.len())
            .and_then(|n| n.checked_add(self.entries.len()))
            .and_then(|n| n.checked_add(self.commitments.len()))
            .and_then(|n| n.checked_add(self.spent.len()))
            .and_then(|n| n.checked_add(self.consumed.len()))
            .and_then(|n| n.checked_add(history_rows))
            .and_then(|n| n.checked_add(self.controls.len()))
            .and_then(|n| n.checked_add(self.admission_permissions.len()))
            .and_then(|n| n.checked_add(self.schedules.len()))
            .and_then(|n| n.checked_add(self.history.len()))
            .and_then(|n| n.checked_add(self.evidence.len()))
            .and_then(|n| n.checked_add(usize::from(self.retirement.is_some())))
            .and_then(|n| n.checked_add(usize::from(self.rotation.is_some())))
            .and_then(|n| n.checked_add(usize::from(self.removal_after_rotation.is_some())))
            .and_then(|n| {
                n.checked_add(
                    self.pools
                        .values()
                        .map(|p| p.paid_by_height.len())
                        .sum::<usize>(),
                )
            })
            .ok_or(Reject::Bounds)?;
        let pools = u64::try_from(self.pools.len()).map_err(|_| Reject::Bounds)?;
        let requests =
            u64::try_from(self.requests.len() + self.entries.len()).map_err(|_| Reject::Bounds)?;
        let records = u64::try_from(records).map_err(|_| Reject::Bounds)?;
        let monetary_work = if self.config.retained_history() {
            let allocation = retained_work::Limits::selected().candidate;
            // Reserve the one consumable candidate allocation. Its mutations
            // debit this shared logical envelope independently of cache hits;
            // no total-history row count or fee/subsidy lifetime is inferred.
            allocation
                .reads
                .checked_add(allocation.writes)
                .ok_or(Reject::Bounds)?
        } else {
            0
        };
        Ok(cec_nam::fees::ResourceUsage {
            auth_signatures: self.controls.values().try_fold(0u64, |n, r| {
                n.checked_add(r.request()?.authorization_signatures())
                    .ok_or(Reject::Bounds)
            })? + u64::from(self.retirement.is_some())
                + 2 * u64::from(self.rotation.is_some())
                + u64::from(self.removal_after_rotation.is_some()),
            // Fixed checkpoint framing is added by the common caller. These
            // are mandatory native authority/evidence records, not tx bytes.
            decode_items: 4u64
                .checked_add(2 * pools)
                .and_then(|n| n.checked_add(requests))
                .ok_or(Reject::Bounds)?,
            // Complete state checks plus pool read/modify/write, scheduled
            // request/result updates and source/holding/snapshot records.
            state_queries: records
                .checked_mul(2)
                .and_then(|n| n.checked_add(4 * pools))
                .and_then(|n| n.checked_add(4 * requests))
                .and_then(|n| n.checked_add(12))
                .and_then(|n| n.checked_add(monetary_work))
                .ok_or(Reject::Bounds)?,
            ..Default::default()
        })
    }
    pub fn pool_ids(&self) -> Vec<Id> {
        self.pools.keys().copied().collect()
    }
    pub fn pool_for(&self, id: Id) -> Result<Pool> {
        Ok(self.account(id)?.pool)
    }
    fn economically_pending(&self, r: &scheduler::Request) -> bool {
        !matches!(r.mode, scheduler::RequestMode::Reserve { .. })
            && !r.finished()
            && !(self.in_progress.is_some() && r.effective_height.is_some_and(|h| h <= self.height))
    }
    fn effective_operator_exits(&self, id: Id) -> Result<u128> {
        self.request_records().try_fold(0u128, |sum, row| {
            let (_, r) = row?;
            if !matches!(r.mode, scheduler::RequestMode::Reserve { .. })
                && r.pending.pool == id
                && r.pending.role == Role::SelfBond
                && !self.economically_pending(&r)
            {
                sum.checked_add(u128::from(r.pending.units.get()))
                    .ok_or(Reject::Bounds)
            } else {
                Ok(sum)
            }
        })
    }
    fn account(&self, id: Id) -> Result<&PoolAccount> {
        self.pools.get(&id).ok_or(Reject::Authorization)
    }
    fn account_mut(&mut self, id: Id) -> Result<&mut PoolAccount> {
        self.pools.get_mut(&id).ok_or(Reject::Authorization)
    }
    pub fn commitments(&self) -> &[FieldBytes] {
        assert!(
            !self.config.retained_frontier(),
            "use checked claim point/page queries"
        );
        &self.commitments
    }
    pub fn root(&self) -> Result<FieldBytes> {
        if let Some(rows) = &self.retained_claims {
            return rows.root();
        }
        // The authenticated initial state has no adopted private claims. NAM's
        // membership-tree constructor requires at least one leaf. Reuse the
        // common tree's immutable empty root instead of hashing all 32 levels
        // again at each validation; this neither adopts a claim nor uses a slot.
        if self.commitments.is_empty() {
            return FieldBytes::new(cec_crypto::CommitmentTree::default().root().to_bytes())
                .map_err(|_| Reject::State);
        }
        cec_nam::proof::NoteTree::new(&self.commitments)
            .map(|t| t.root())
            .map_err(|_| Reject::State)
    }
    /// Owner proofs remain valid while finalized blocks update rewards/time.
    pub fn checkpoint(&self) -> Id {
        if let Some(rows) = &self.retained_claims {
            return digest(
                b"CEC/DPoS/claim-anchor/a6-v2",
                &[&self.binding, &rows.anchor()],
            );
        }
        let mut b = Vec::new();
        for c in &self.commitments {
            b.extend(c.bytes());
        }
        b.extend((self.commitments.len() as u32).to_le_bytes());
        for s in [&self.spent, &self.consumed] {
            b.extend((s.len() as u32).to_le_bytes());
            for id in s {
                b.extend(id);
            }
        }
        digest(b"CEC/DPoS/claim-anchor/v1", &[&self.binding, &b])
    }
    pub fn entitlement(&self, id: Id) -> Result<&Entitlement> {
        self.genesis
            .partition()
            .entitlements()
            .iter()
            .find(|e| e.identity == id && !e.consumed)
            .ok_or(Reject::Authorization)
    }
    pub fn initial_metadata(&self, id: Id) -> Result<Metadata> {
        let e = self.entitlement(id)?;
        Ok(Metadata {
            pool: e.pool,
            role: e.role,
            class: Class::Active,
            units: Units::from_atoms(e.amount)?.into(),
            effective_height: self.config.initial_height,
            maturity_seconds: 0,
            reservation: [0; 32],
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![cec_nam::dpos::Exposure::new(
                if self.config.pr01_h() {
                    // Economic funding origin, already public in Adopt. It is
                    // distinct for separate funding, including the same owner.
                    // No owner key or future claim nullifier enters this book.
                    e.identity
                } else {
                    self.account(e.pool)?.cohort
                },
                Units::from_atoms(e.amount)?,
            )],
        })
    }
    pub fn diagnostics_for(&self, id: Id) -> Result<Diagnostics> {
        let p = self.account(id)?;
        Ok(Diagnostics {
            backing: p.pool.backing,
            held_reserve: p.held,
            paid_native: p.paid_native,
            funded_rewards: p.funded_rewards,
            funded_deposits: p.funded_deposits,
            unbonded: p.unbonded,
            pending_principal: self
                .entries
                .values()
                .filter(|r| r.pending.pool == id && r.result.is_none())
                .try_fold(Units::ZERO, |s, r| s.checked_add(r.pending.units))?,
            effective_deposits: self.entry_history_records().try_fold(0u128, |sum, row| {
                let (_, r) = row?;
                if r.pending.pool == id {
                    sum.checked_add(
                        r.result
                            .as_ref()
                            .and_then(|r| r.quote.as_ref())
                            .map_or(0, |q| u128::from(q.cost.get())),
                    )
                    .ok_or(Reject::Bounds)
                } else {
                    Ok(sum)
                }
            })?,
            operator_units: p.operator,
            effective_operator_exited_units: self.effective_operator_exits(id)?,
            delegator_units: p.delegation,
            transfer_in: self.transfer_flows(id)?.0,
            transfer_out: self.transfer_flows(id)?.1,
            commission_units: p.commission.minted,
            commission_reserve: p.commission.reserve,
            commission_materialized_units: p.commission.claimed_units,
            commission_materialized_reserve: p.commission.claimed_reserve,
            commission_pending_reserve: self.pending_reserve(id)?,
            reserve_predecessor: p.commission.reserve_predecessor,
            commission_rate_carry: p.commission.rate_carry,
            claim_count: usize::try_from(self.claim_count()).map_err(|_| Reject::Bounds)?,
            reserved_slots: self.reserved_slots,
            evidence: self.evidence_status(),
        })
    }
    /// Global asset diagnostics. Pool carries have no meaningful aggregate; query each pool.
    pub fn diagnostics(&self) -> Diagnostics {
        let mut d = self
            .diagnostics_for(*self.pools.keys().next().expect("validated pools"))
            .expect("validated pool");
        for id in self.pools.keys().skip(1) {
            let p = self.diagnostics_for(*id).expect("validated pool");
            d.backing = d.backing.checked_add(p.backing).expect("conserved assets");
            d.held_reserve = d
                .held_reserve
                .checked_add(p.held_reserve)
                .expect("conserved assets");
            d.paid_native += p.paid_native;
            d.funded_rewards += p.funded_rewards;
            d.funded_deposits += p.funded_deposits;
            d.unbonded = d
                .unbonded
                .checked_add(p.unbonded)
                .expect("conserved unbonded");
            d.pending_principal = d
                .pending_principal
                .checked_add(p.pending_principal)
                .expect("conserved pending");
            d.effective_deposits = d
                .effective_deposits
                .checked_add(p.effective_deposits)
                .expect("conserved entry");
            d.operator_units = d
                .operator_units
                .checked_add(p.operator_units)
                .expect("bounded units");
            d.effective_operator_exited_units = d
                .effective_operator_exited_units
                .checked_add(p.effective_operator_exited_units)
                .expect("bounded historical operator units");
            d.delegator_units = d
                .delegator_units
                .checked_add(p.delegator_units)
                .expect("bounded units");
            d.commission_units = d
                .commission_units
                .checked_add(p.commission_units)
                .expect("bounded units");
            d.commission_reserve = d
                .commission_reserve
                .checked_add(p.commission_reserve)
                .expect("conserved assets");
            d.commission_materialized_units = d
                .commission_materialized_units
                .checked_add(p.commission_materialized_units)
                .expect("bounded units");
            d.commission_materialized_reserve = d
                .commission_materialized_reserve
                .checked_add(p.commission_materialized_reserve)
                .expect("conserved assets");
            d.commission_pending_reserve = d
                .commission_pending_reserve
                .checked_add(p.commission_pending_reserve)
                .expect("conserved assets");
            d.transfer_in += p.transfer_in;
            d.transfer_out += p.transfer_out;
            d.reserve_predecessor = 0;
            d.commission_rate_carry = 0;
        }
        d
    }
    fn validate_fixed_members(&self, powers: &[Power]) -> Result<()> {
        self.validate_members(powers, None)
    }
    fn validate_members(&self, powers: &[Power], height: Option<u64>) -> Result<()> {
        registry::validate(powers)?;
        if self.config.live_registry() {
            for power in powers {
                let row = self.live.get(&power.pool).ok_or(Reject::Context)?;
                let mut expected = row.origin.consensus;
                if self.config.authority_continuity() {
                    if let Some(height) = height {
                        // Validate the supplied historical vector against signed
                        // administration, never against that vector itself.
                        expected = self.control_consensus_at(power.pool, height)?;
                    } else {
                        // A prospective selection uses the accepted key; its
                        // scheduler owns the later H+2 effective coordinate.
                        expected = row.consensus;
                    }
                }
                if power.consensus != expected
                    || height.is_some_and(|h| {
                        row.registered_height >= self.config.initial_height
                            && row.registered_height >= h
                    })
                {
                    return Err(Reject::Context);
                }
            }
            return Ok(());
        }
        let pools = self.genesis.partition().pools();
        if (!self.config.funded_entry()
            && powers.len() != cec_core::pndr_s28_capacity::DposP3Local::MEMBERS)
            || (self.config.funded_entry()
                && !(if self.config.pr01_h() { 1..=4 } else { 3..=4 }).contains(&powers.len()))
            || (if self.config.funded_entry() {
                pools.iter().filter(|p| p.selected).count() != 4
            } else if self.config.reserve_withdrawal() {
                pools.iter().filter(|p| p.selected).count() != powers.len()
            } else {
                pools.len() != powers.len()
            })
            || powers.iter().any(|power| {
                !pools.iter().any(|p| {
                    p.registration.pool == power.pool
                        && power.consensus
                            == height
                                .filter(|_| self.config.rotation_history())
                                .and_then(|height| {
                                    self.rotation
                                        .as_ref()
                                        .filter(|r| {
                                            r.request.pool == power.pool
                                                && r.emitted_height.is_some()
                                                && self
                                                    .routine_snapshot_including(r.accepted_height)
                                                    .is_ok_and(|h| height >= h + 2)
                                        })
                                        .map(|r| r.request.new_key)
                                })
                                .unwrap_or(p.registration.consensus)
                        && p.selected
                        && p.power > 0
                        && !p.registration.paused
                        && !p.registration.retired
                })
            })
        {
            return Err(Reject::Authorization);
        }
        Ok(())
    }
    /// Conservative common-note headroom reuses prepaid claim appends. Every
    /// future payout (including deferred carry merge) consumes at least one of
    /// these claim appends. No duplicate mutable reservation is introduced.
    pub fn native_completion_reserve(&self) -> usize {
        self.reserved_slots as usize + self.reserve_record_slots()
    }
    fn claim_reserved_slots(&self, metadata: &Metadata) -> u32 {
        if self.config.pr01_h() && metadata.class == Class::Mature && metadata.units == Units::ZERO
        {
            0
        } else {
            metadata.reserved_slots()
        }
    }
    fn validate(&self) -> Result<()> {
        self.config.validate()?;
        if self.config.retained_frontier() != self.retained_evidence.is_some() {
            return Err(Reject::State);
        }
        if let Some(archive) = &self.retained_evidence {
            if archive.last_height() > self.height
                || self.evidence.iter().any(|row| {
                    row.finalized_height != self.height
                        || row.finalized_height <= archive.last_height()
                })
                || self.evidence_verdicts.iter().any(|row| {
                    row.finalized_height != self.height
                        || row.finalized_height <= archive.last_height()
                })
            {
                return Err(Reject::State);
            }
        }
        if self.config.retained_frontier() != self.retained_controls.is_some()
            || (self.retained_controls.is_some() && !self.controls.is_empty())
        {
            return Err(Reject::State);
        }

        if self.config.retained_frontier() != self.retained_operations.is_some() {
            return Err(Reject::State);
        }
        if self.config.retained_frontier() != self.retained_claims.is_some()
            || (self.retained_claims.is_some()
                && (!self.commitments.is_empty()
                    || !self.spent.is_empty()
                    || !self.consumed.is_empty()
                    || self
                        .pools
                        .values()
                        .any(|p| !p.commission.credits.is_empty())))
        {
            return Err(Reject::State);
        }

        self.validate_admission_permissions()?;
        self.validate_lifetime_selection()?;
        self.validate_retained_selection()?;
        self.validate_live_registry()?;
        self.validate_completion_counters()?;
        if self.in_progress.is_none() && !self.halted_no_eligible {
            self.check_completion_horizon(0)?;
        }
        if self.halted_no_eligible
            && (!self.config.pr01_h()
                || self.in_progress.is_some()
                || !self.blocks.contains_key(&self.height))
        {
            return Err(Reject::State);
        }
        if self.config.retained_frontier()
            && (self.reserved_slots as usize)
                .checked_add(self.reserve_record_slots())
                .ok_or(Reject::Bounds)?
                > MAX_CLAIMS
        {
            return Err(Reject::Bounds);
        }
        if !self.config.retained_frontier()
            && self.commitments.len() + self.reserved_slots as usize + self.reserve_record_slots()
                > MAX_CLAIMS
            || self.requests.len() + self.entries.len() > MAX_CLAIMS
            || self.history_count()? > self.max_native_height()
            || self.evidence.len() > MAX_CLAIMS
        {
            return Err(Reject::State);
        }
        if self.config.reward_only() {
            if !self.commitments.is_empty()
                || !self.spent.is_empty()
                || !self.consumed.is_empty()
                || !self.requests.is_empty()
                || !self.entries.is_empty()
                || !self.evidence.is_empty()
                || self.blocks.values().any(|b| b.fee_atoms != 0)
                || self
                    .pools
                    .values()
                    .any(|p| !p.commission.credits.is_empty())
            {
                return Err(Reject::Authorization);
            }
            self.validate_fixed_members(&self.current)?;
            for powers in self.history.values() {
                self.validate_fixed_members(powers)?;
            }
            for scheduled in self.schedules.values() {
                self.validate_fixed_members(&scheduled.powers)?;
                if !scheduled.requests.is_empty() {
                    return Err(Reject::Authorization);
                }
            }
        }
        if self.config.native_financial() || self.config.reserve_withdrawal() {
            self.validate_members(&self.current, Some(self.height))?;
            for (height, powers) in &self.history {
                self.validate_members(powers, Some(*height))?;
            }
            for (height, scheduled) in &self.schedules {
                self.validate_members(&scheduled.powers, Some(*height))?;
            }
        }
        if self.config.funded_entry() && !self.config.pr01_h() {
            let mut subset = None;
            for powers in self
                .history
                .values()
                .chain(self.schedules.values().map(|s| &s.powers))
            {
                let keys = powers
                    .iter()
                    .map(|p| (p.pool, p.consensus))
                    .collect::<Vec<_>>();
                if let Some(expected) = &subset {
                    if &keys != expected {
                        return Err(Reject::Authorization);
                    }
                } else if powers.len() == 3 {
                    subset = Some(keys);
                }
            }
        }
        let mut total = 0u128;
        for (id, p) in &self.pools {
            Pool::new(p.pool.backing, p.pool.supply)?;
            let assets = u128::from(p.pool.backing.get())
                .checked_add(u128::from(p.commission.reserve.get()))
                .and_then(|v| v.checked_add(u128::from(p.held.get())))
                .and_then(|v| v.checked_add(u128::from(p.unbonded.get())))
                .and_then(|v| v.checked_add(p.paid_native))
                .ok_or(Reject::Bounds)?;
            let (transfer_in, transfer_out) = self.transfer_flows(*id)?;
            let funded = u128::from(p.initial_assets.get())
                .checked_add(p.funded_rewards)
                .and_then(|v| v.checked_add(p.funded_deposits))
                .and_then(|v| v.checked_add(transfer_in))
                .and_then(|v| v.checked_sub(transfer_out))
                .ok_or(Reject::Bounds)?;
            let outflow = self
                .monetary
                .as_ref()
                .and_then(|book| book.penalty_outflows.get(id))
                .map_or(0, |value| u128::from(value.get()));
            if (!self.config.pr01_h() && p.operator.checked_add(p.delegation)? != p.pool.supply)
                || assets.checked_add(outflow) != Some(funded)
            {
                return Err(Reject::State);
            }
            total = total
                .checked_add(assets.checked_sub(p.paid_native).ok_or(Reject::Bounds)?)
                .ok_or(Reject::Bounds)?;
            self.validate_commission(*id)?;
            self.validate_reserve(*id)?;
            for role in [Role::SelfBond, Role::Delegation] {
                let reserved = self
                    .requests
                    .values()
                    .filter(|r| {
                        self.economically_pending(r)
                            && r.pending.pool == *id
                            && r.pending.role == role
                    })
                    .try_fold(Shares::ZERO, |u, r| u.checked_add(r.pending.units))?;
                if reserved > p.role_units(role) {
                    return Err(Reject::State);
                }
            }
            let initial_operator = self
                .genesis
                .partition()
                .pools()
                .iter()
                .find(|g| g.registration.pool == *id)
                .map_or(0, |g| g.self_bond);
            let entered = self.effective_entry_units(*id, Role::SelfBond)?;
            let exited = self.effective_operator_exits(*id)?;
            if initial_operator
                .checked_mul(u128::from(cec_nam::dpos::Q))
                .and_then(|n| n.checked_add(u128::from(p.commission.minted.get())))
                .and_then(|n| n.checked_add(entered))
                .and_then(|n| n.checked_sub(exited))
                != Some(u128::from(p.operator.get()))
            {
                return Err(Reject::State);
            }
        }
        if let Some(book) = &self.monetary {
            if !self.config.pr01_h() {
                return Err(Reject::State);
            }
            book.validate()?;
            self.check_monetary_capacity(book)?;
            let mut expected = self.pools.clone();
            self.economic_sync(book, &mut expected)?;
            if expected != self.pools {
                return Err(Reject::State);
            }
            total = total
                .checked_add(u128::from(book.treasury.get()))
                .ok_or(Reject::Bounds)?;
        } else if self.config.pr01_h() {
            return Err(Reject::State);
        }
        if total > u128::from(cec_nam::dpos::MAX) {
            return Err(Reject::Bounds);
        }
        registry::validate(&self.current)?;
        self.root()?;
        Ok(())
    }
}

#[cfg(test)]
fn redelegation_fixture() -> State {
    tests::redelegation_fixture()
}

#[cfg(test)]
fn pr01_fixture() -> State {
    tests::pr01_fixture()
}
