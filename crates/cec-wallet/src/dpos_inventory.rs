//! Owner-scoped commission and share-exit DATA, shared by closed live wrappers
//! and source-bound core/S06 entry consumers. This module returns no replay or writer capability.
use super::*;
use crate::dpos_owner::lifetime_value;
use crate::restricted_holdings::{
    EconomicValue, Quanta, StakingClaimQuantity, StakingClaimSource, StakingEntryStatus,
    StakingInventory, StakingPosition, StakingPositionAction, StakingWithdrawal,
};
use cec_ledger::{
    NetworkDescriptor,
    staking::{CommissionKind, ReserveResult, State},
};
use cec_nam::{
    dpos::{Action, Artifacts, Claim, Class, Statement, Units},
    genesis_partition::Role,
};
use std::collections::{BTreeMap, BTreeSet};
#[path = "dpos_inventory_frontier.rs"]
mod frontier_inventory;

/// Retained owner history is read one authenticated page at a time. The cursor
/// remains bound to the same encrypted generation; concurrent changes refuse
/// rather than mixing private histories. Legacy contexts keep their bounded
/// historical reader.
struct PlanPages {
    rows: std::vec::IntoIter<crate::wallet_store::dpos_owner_store::PlanData>,
    next: Option<crate::indexed_store::Cursor>,
    finished: bool,
}
impl PlanPages {
    fn new(store: &mut WalletStore) -> Result<Self> {
        if store.dpos_owner_frontier_enabled()? {
            Ok(Self {
                rows: Vec::new().into_iter(),
                next: None,
                finished: false,
            })
        } else {
            Ok(Self {
                rows: store.dpos_plans()?.into_iter(),
                next: None,
                finished: true,
            })
        }
    }
    fn next(
        &mut self,
        store: &mut WalletStore,
    ) -> Result<Option<crate::wallet_store::dpos_owner_store::PlanData>> {
        if let Some(row) = self.rows.next() {
            return Ok(Some(row));
        }
        if self.finished {
            return Ok(None);
        }
        let page = store.dpos_history_page(self.next.as_ref(), 32)?;
        self.finished = page.next.is_none();
        self.next = page.next;
        self.rows = page.plans.into_iter();
        let first = self.rows.next();
        if first.is_none() && !self.finished {
            return Err(WalletError::History);
        }
        Ok(first)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum InventoryCompletion {
    /// Ordinary archive retention must preserve uncertain plans and locks.
    Retain,
    /// Unsupported uncertain or included-but-unconfirmed state stays guarded.
    Complete,
    /// Checked B04 or exact S18 recovery keeps original uncertainty and its locks/barriers.
    /// This authenticates retained dependencies, never a new effect or balance.
    PreserveOriginals,
}
#[derive(Serialize)]
pub(crate) struct InventorySummary {
    pub(crate) claims: Vec<serde_json::Value>,
    pub(crate) results: Vec<serde_json::Value>,
    pub(crate) pools: Vec<serde_json::Value>,
    #[serde(skip)]
    pub(crate) restricted: Option<crate::restricted_holdings::StakingHoldings>,
    #[serde(skip)]
    staking: Option<StakingInventory>,
    #[serde(skip)]
    staking_actions: Option<StakingActionRows>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Projection {
    None,
    Restricted,
    Staking { signed_seconds: Option<u128> },
    StakingAction,
}

impl Projection {
    fn staking(self) -> Option<StakingInventory> {
        matches!(self, Self::Staking { .. }).then(StakingInventory::default)
    }

    fn staking_actions(self) -> Option<StakingActionRows> {
        (self == Self::StakingAction).then(StakingActionRows::default)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StakingActionCut {
    pub(crate) height: u64,
    pub(crate) state_hash: Id,
    pub(crate) note_root: Id,
    pub(crate) selection: Id,
}

pub(crate) struct StakingActionCensus {
    pub(crate) cut: StakingActionCut,
    pub(crate) eligible: Vec<StakingActionClaim>,
    pub(crate) excluded: Vec<StakingActionExclusion>,
}

pub(crate) struct StakingActionClaim {
    pub(crate) position_id: Id,
    // Native command input. Display callers use position_id instead.
    pub(crate) claim: Id,
    pub(crate) pool: Id,
    pub(crate) units: u128,
    pub(crate) estimated_quanta: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StakingActionExclusionReason {
    LocalLock,
    SelfBond,
    PendingEntry,
    PendingActivation,
    Reserved,
    ExitStage,
    UnsupportedClaim,
}

pub(crate) struct StakingActionExclusion {
    pub(crate) position_id: Id,
    pub(crate) pool: Id,
    pub(crate) reason: StakingActionExclusionReason,
}

#[derive(Default)]
struct StakingActionRows {
    seen: BTreeSet<Id>,
    eligible: Vec<StakingActionClaim>,
    excluded: Vec<StakingActionExclusion>,
}

fn exit_exclusion(class: Class, role: Role, locked: bool) -> Option<StakingActionExclusionReason> {
    use StakingActionExclusionReason::*;
    if locked {
        return Some(LocalLock);
    }
    if role == Role::SelfBond {
        return Some(SelfBond);
    }
    match class {
        Class::Active => None,
        Class::PendingEntry => Some(PendingEntry),
        Class::Pending | Class::Committed => Some(PendingActivation),
        Class::Reserved | Class::TargetReserved | Class::ReserveReserved | Class::MoveReserved => {
            Some(Reserved)
        }
        Class::Exit | Class::Resolved | Class::Mature => Some(ExitStage),
        Class::BondedReserve | Class::EntryResidual => Some(UnsupportedClaim),
    }
}

impl StakingActionRows {
    fn insert_identity(&mut self, position_id: Id) -> Result<()> {
        if self.seen.len() >= cec_core::pndr_dpos_b10_a6_binding::OWNER_ACTIVE_FRONTIER {
            return Err(WalletError::Limit);
        }
        if !self.seen.insert(position_id) {
            return Err(WalletError::History);
        }
        Ok(())
    }

    fn record(
        &mut self,
        state: &State,
        position_id: Id,
        (claim, nullifier): (Id, Id),
        metadata: &cec_nam::dpos::Metadata,
        assets: Units,
        locked: bool,
    ) -> Result<()> {
        self.insert_identity(position_id)?;
        let pool = metadata.pool;
        if let Some(reason) = exit_exclusion(metadata.class, metadata.role, locked) {
            self.excluded.push(StakingActionExclusion {
                position_id,
                pool,
                reason,
            });
        } else {
            // Validate the exact full request with the same accountant as the
            // native owner. Policy/capacity or missing lineage errors guard the
            // entire census because the row cannot safely be classified.
            state
                .requested_metadata(metadata, metadata.units, nullifier)
                .map_err(|_| WalletError::RecoveryGuarded)?;
            self.eligible.push(StakingActionClaim {
                position_id,
                claim,
                pool,
                units: metadata.units.get(),
                estimated_quanta: assets.get().into(),
            });
        }
        Ok(())
    }

    fn finish(mut self, cut: StakingActionCut) -> StakingActionCensus {
        self.eligible.sort_unstable_by_key(|row| row.position_id);
        self.excluded.sort_unstable_by_key(|row| row.position_id);
        StakingActionCensus {
            cut,
            eligible: self.eligible,
            excluded: self.excluded,
        }
    }
}

impl StakingInventory {
    fn push_position(&mut self, position: StakingPosition) -> Result<()> {
        if self.positions.len() >= crate::restricted_holdings::MAX_RESTRICTED_POSITIONS {
            return Err(WalletError::Limit);
        }
        self.positions.push(position);
        Ok(())
    }

    fn pending_operation(&mut self, included: bool) -> Result<()> {
        self.pending_operations = self
            .pending_operations
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        self.included_unconfirmed = self
            .included_unconfirmed
            .checked_add(u64::from(included))
            .ok_or(WalletError::Limit)?;
        Ok(())
    }
}
#[derive(Clone, Copy)]
enum Domain {
    Shares,
    Reserve,
    MixedCore,
    FundedEntry,
}
impl Domain {
    fn select(d: &NetworkDescriptor) -> Result<Self> {
        if d.dpos_s06_local()
            || d.dpos_b04_local()
            || d.swaps_s18_local()
            || (d.staking_config().is_some_and(|c| {
                c.local_profile == cec_ledger::staking::funded_entry_core_profile() || c.pr01_h()
            }) && !d.network_admission_allowed())
        {
            return Ok(Self::FundedEntry);
        }
        if d.dpos_share_recovery() {
            return Ok(Self::Shares);
        }
        if d.dpos_reserve_recovery() {
            return Ok(Self::Reserve);
        }
        if d.staking_config()
            .is_some_and(|c| c.local_profile == cec_ledger::staking::reserve_core_profile())
            && !d.network_admission_allowed()
        {
            return Ok(Self::MixedCore);
        }
        Err(WalletError::Network)
    }
    fn allows(self, s: &Statement) -> bool {
        let share = s.action == Action::Adopt
            && s.commission_selection.is_some()
            && s.reserve_selection.is_none()
            && s.outputs.len() == 1;
        let reserve = matches!(s.action, Action::CaptureReserve | Action::RealizeReserve)
            && s.commission_selection.is_none()
            && ((s.action == Action::CaptureReserve
                && s.reserve_selection.is_some()
                && s.outputs.is_empty())
                || (s.action == Action::RealizeReserve
                    && s.reserve_selection.is_none()
                    && s.outputs.len() == 1));
        match self {
            Self::Shares => share,
            Self::Reserve => reserve,
            Self::MixedCore => share || reserve || claim_lifecycle(s),
            Self::FundedEntry => share || reserve || claim_lifecycle(s) || entry_lifecycle(s),
        }
    }
}
/// These public shapes identify the core-only lifecycle; they do not identify a
/// continuation's private owner. That requires its exact input opening below.
fn claim_lifecycle(s: &Statement) -> bool {
    let Some((_, first)) = s.outputs.first() else {
        return false;
    };
    let role = first.role;
    s.commission_selection.is_none()
        && s.reserve_selection.is_none()
        && (s.action == Action::RequestTarget) == s.target_atoms.is_some()
        && (s.action == Action::RequestMove) == s.move_destination.is_some()
        && matches!(role, Role::Delegation | Role::SelfBond)
        && s.outputs.iter().all(|(_, m)| m.role == role)
        && s.inputs.iter().all(|m| m.role == role)
        && match s.action {
            Action::Adopt => {
                s.inputs.is_empty()
                    && s.nullifiers.is_empty()
                    && s.outputs.len() == 1
                    && s.outputs[0].1.class == Class::Active
            }
            Action::Split => {
                s.inputs.len() == 1
                    && s.nullifiers.len() == 1
                    && s.inputs[0].class == Class::Active
                    && s.outputs.len() == 2
                    && s.outputs.iter().all(|(_, m)| m.class == Class::Active)
            }
            Action::RequestExit => {
                s.inputs.len() == 1
                    && s.nullifiers.len() == 1
                    && s.inputs[0].class == Class::Active
                    && matches!(s.outputs.len(), 1 | 2)
                    && s.outputs
                        .last()
                        .is_some_and(|(_, m)| m.class == Class::Reserved)
            }
            Action::RequestReserve => {
                s.inputs.len() == 1
                    && s.nullifiers.len() == 1
                    && s.inputs[0].class == Class::BondedReserve
                    && role == Role::SelfBond
                    && s.outputs.len() == 1
                    && s.outputs[0].1.class == Class::ReserveReserved
            }
            Action::RequestTarget => {
                s.inputs.len() == 1
                    && s.nullifiers.len() == 1
                    && s.inputs[0].class == Class::Active
                    && s.outputs.len() == 1
                    && s.outputs[0].1.class == Class::TargetReserved
            }
            Action::RequestMove => {
                s.inputs.len() == 1
                    && s.nullifiers.len() == 1
                    && s.inputs[0].class == Class::Active
                    && role == Role::Delegation
                    && matches!(s.outputs.len(), 1 | 2)
                    && s.outputs
                        .last()
                        .is_some_and(|(_, m)| m.class == Class::MoveReserved)
                    && (s.outputs.len() == 1 || s.outputs[0].1.class == Class::Active)
            }
            Action::RealizeMove => {
                s.inputs.len() == 1
                    && s.nullifiers.len() == 1
                    && s.inputs[0].class == Class::MoveReserved
                    && role == Role::Delegation
                    && matches!(s.outputs.len(), 1 | 2)
                    && s.outputs[0].1.class == Class::Active
                    && (s.outputs.len() == 1 || s.outputs[1].1.class == Class::Exit)
            }
            Action::RealizeTarget => {
                s.inputs.len() == 1
                    && s.nullifiers.len() == 1
                    && s.inputs[0].class == Class::TargetReserved
                    && matches!(s.outputs.len(), 1 | 2)
                    && s.outputs
                        .iter()
                        .all(|(_, m)| matches!(m.class, Class::Active | Class::Exit))
                    && (s.outputs.len() == 1
                        || (s.outputs[0].1.class == Class::Active
                            && s.outputs[1].1.class == Class::Exit))
            }
            Action::RealizeExit => {
                s.inputs.len() == 1
                    && s.nullifiers.len() == 1
                    && matches!(s.inputs[0].class, Class::Reserved | Class::ReserveReserved)
                    && s.outputs.len() == 1
                    && s.outputs[0].1.class == Class::Exit
            }
            Action::Settle => {
                s.inputs.len() == 1
                    && s.nullifiers.len() == 1
                    && s.inputs[0].class == Class::Exit
                    && s.outputs.len() == 1
                    && s.outputs[0].1.class == Class::Resolved
            }
            Action::Redeem => {
                s.inputs.len() == 1
                    && s.nullifiers.len() == 1
                    && s.inputs[0].class == Class::Resolved
                    && s.outputs.len() == 1
                    && s.outputs[0].1.class == Class::Mature
            }
            Action::Merge => {
                s.inputs.len() == 2
                    && s.nullifiers.len() == 2
                    && s.nullifiers[0] != s.nullifiers[1]
                    && s.inputs.iter().all(|m| m.class == Class::Mature)
                    && s.inputs[0].pool == s.inputs[1].pool
                    && s.outputs.len() == 1
                    && s.outputs[0].1.class == Class::Mature
            }
            _ => false,
        }
}
/// Only current funded-entry shapes are admitted; unrelated monetary operation
/// kinds and legacy live wrappers retain their existing closed domains.
fn entry_lifecycle(s: &Statement) -> bool {
    let Some((_, first)) = s.outputs.first() else {
        return false;
    };
    s.commission_selection.is_none()
        && s.reserve_selection.is_none()
        && s.target_atoms.is_none()
        && s.move_destination.is_none()
        && s.outputs
            .iter()
            .all(|(_, m)| m.role == first.role && m.pool == first.pool)
        && s.inputs
            .iter()
            .all(|m| m.role == first.role && m.pool == first.pool)
        && match s.action {
            Action::Deposit => {
                s.inputs.is_empty()
                    && s.nullifiers.is_empty()
                    && s.outputs.len() == 1
                    && first.class == Class::PendingEntry
                    && first.reservation == s.entitlement
                    && s.principal_atoms().is_ok_and(|a| a > 0)
            }
            Action::RealizeEntry => {
                s.inputs.len() == 1
                    && s.nullifiers.len() == 1
                    && s.inputs[0].class == Class::PendingEntry
                    && ((s.outputs.len() == 1
                        && matches!(first.class, Class::Active | Class::EntryResidual))
                        || (s.outputs.len() == 2
                            && first.class == Class::Active
                            && s.outputs[1].1.class == Class::EntryResidual))
            }
            Action::RefundEntry => {
                s.inputs.len() == 1
                    && s.nullifiers.len() == 1
                    && s.inputs[0].class == Class::EntryResidual
                    && s.outputs.len() == 1
                    && first.class == Class::Mature
            }
            _ => false,
        }
}
pub(super) fn supports(d: &NetworkDescriptor) -> bool {
    Domain::select(d).is_ok()
}

fn statement_pool(s: &Statement) -> Result<Id> {
    s.reserve_selection
        .map(|r| r.pool)
        .or_else(|| s.outputs.first().map(|(_, m)| m.pool))
        .ok_or(WalletError::History)
}
fn common(s: &Statement, state: &State, d: &NetworkDescriptor, domain: Domain) -> Result<Id> {
    let pool = statement_pool(s)?;
    if !domain.allows(s)
        || (s.action == Action::RequestTarget) != s.target_atoms.is_some()
        || (s.action == Action::RequestMove) != s.move_destination.is_some()
        || s.binding != state.binding()
        || s.profile != Artifacts::profile()
        || s.nam_context != d.nam_context().identity()
        || (!matches!(
            s.action,
            Action::Redeem | Action::Merge | Action::RefundEntry
        ) && (s.payout_atoms != 0 || s.payout_commitment.is_some()))
    {
        return Err(WalletError::History);
    }
    if entry_lifecycle(s) {
        if s.action == Action::Deposit
            && s.outputs[0].1.units
                != Units::from_atoms(s.principal_atoms().map_err(|_| WalletError::History)?)
                    .map_err(|_| WalletError::History)?
        {
            return Err(WalletError::History);
        }
    } else if claim_lifecycle(s) {
        if s.action == Action::Adopt {
            let e = state
                .entitlement(s.entitlement)
                .map_err(|_| WalletError::History)?;
            if e.owner != s.genesis_owner
                || e.pool != pool
                || e.role != s.outputs[0].1.role
                || state
                    .initial_metadata(s.entitlement)
                    .map_err(|_| WalletError::History)?
                    != s.outputs[0].1
            {
                return Err(WalletError::History);
            }
        }
    } else if !s.inputs.is_empty()
        || !s.nullifiers.is_empty()
        || state
            .financial_owner(pool)
            .map_err(|_| WalletError::History)?
            != s.genesis_owner
    {
        return Err(WalletError::History);
    }
    Ok(pool)
}

fn split_outputs(s: &Statement) -> Result<()> {
    let expected = cec_nam::dpos::split_metadata(&s.inputs[0], s.outputs[0].1.units)
        .map_err(|_| WalletError::History)?;
    if expected != s.outputs.iter().map(|(_, m)| m.clone()).collect::<Vec<_>>() {
        return Err(WalletError::History);
    }
    Ok(())
}
fn request_outputs(s: &Statement) -> Result<()> {
    let input = &s.inputs[0];
    let pending = &s.outputs.last().ok_or(WalletError::History)?.1;
    if pending.units == Units::ZERO || pending.units > input.units {
        return Err(WalletError::History);
    }
    let mut expected = if pending.units == input.units {
        vec![input.clone()]
    } else {
        cec_nam::dpos::split_metadata(
            input,
            input
                .units
                .checked_sub(pending.units)
                .map_err(|_| WalletError::History)?,
        )
        .map_err(|_| WalletError::History)?
    };
    let last = expected.last_mut().ok_or(WalletError::History)?;
    last.class = Class::Reserved;
    last.reservation = s.nullifiers[0].bytes();
    if expected != s.outputs.iter().map(|(_, m)| m.clone()).collect::<Vec<_>>() {
        return Err(WalletError::History);
    }
    Ok(())
}
fn reserve_request_outputs(s: &Statement, state: &State) -> Result<Id> {
    let input = s.inputs.first().ok_or(WalletError::History)?;
    let history = input.exposures.first().ok_or(WalletError::History)?.history;
    let result = state
        .reserve_result_by_identity(history)
        .map_err(|_| WalletError::History)?;
    if input.class != Class::BondedReserve
        || input.role != Role::SelfBond
        || result.realized_height.is_none()
        || result.metadata().map_err(|_| WalletError::History)? != *input
    {
        return Err(WalletError::History);
    }
    let mut expected = input.clone();
    expected.class = Class::ReserveReserved;
    expected.reservation = s.nullifiers.first().ok_or(WalletError::History)?.bytes();
    if s.outputs.len() != 1 || s.outputs[0].1 != expected {
        return Err(WalletError::History);
    }
    Ok(history)
}
/// Retain the whole-source ownership lock without treating its U as the
/// selected economic withdrawal x or consulting a changing preview quote.
fn target_request_outputs(s: &Statement) -> Result<()> {
    let mut expected = s.inputs.first().ok_or(WalletError::History)?.clone();
    expected.class = Class::TargetReserved;
    expected.reservation = s.nullifiers.first().ok_or(WalletError::History)?.bytes();
    if s.target_atoms.is_none() || s.outputs.len() != 1 || s.outputs[0].1 != expected {
        return Err(WalletError::History);
    }
    Ok(())
}
/// Retention owns the immutable proposed representation, not current readiness.
/// A prepared Settle remains locked and archivable if new evidence later blocks
/// inclusion. Accepted history separately checks the inclusion-time authority.
/// A proposed reduction cannot increase value or change the original history;
/// its exact amount is authenticated by the ledger's historical closure check.
fn settlement_output(s: &Statement) -> Result<()> {
    let input = &s.inputs[0];
    if input
        .exposures
        .iter()
        .any(|e| e.accounted != Units::ZERO || e.paid != Units::ZERO || e.debt != Units::ZERO)
    {
        return Err(WalletError::History);
    }
    let mut expected = input.clone();
    expected.class = Class::Resolved;
    expected.units = s.outputs[0].1.units;
    if expected.units > input.units || s.outputs[0].1 != expected {
        return Err(WalletError::History);
    }
    Ok(())
}
/// Immutable proposed conversion only. Current readiness belongs to inclusion;
/// retention must keep an exact exposed plan locked after a later observation.
/// A later monetary event may reduce an authentic Resolved predecessor. The
/// ledger owns the exact payout; retained DATA only preserves its upper bound.
fn redemption_output(s: &Statement) -> Result<()> {
    let input = &s.inputs[0];
    let output = &s.outputs[0].1;
    let paid = Units::from_atoms(s.payout_atoms).map_err(|_| WalletError::History)?;
    let total = paid
        .checked_add(output.units)
        .map_err(|_| WalletError::History)?;
    let mut expected = input.clone();
    expected.class = Class::Mature;
    expected.units = output.units;
    expected.maturity_seconds = 0;
    expected.reservation = [0; 32];
    expected.target_lineage = [0; 32];
    expected.move_lineage = [0; 32];
    expected.exposures.clear();
    if *output != expected
        || output.units.get() >= u128::from(cec_nam::dpos::Q)
        || total > input.units
        || s.payout_commitment.is_some() != (s.payout_atoms != 0)
    {
        return Err(WalletError::History);
    }
    Ok(())
}
/// Mature carries have no new maturity or evidence clearance. The accountant
/// owns their exact same-pool/role conversion for both retention and accepted
/// history; each input's earlier redemption is audited through its own lineage.
fn merge_output(s: &Statement, state: &State) -> Result<()> {
    let (metadata, atoms) = state
        .merged_metadata(&s.inputs[0], &s.inputs[1])
        .map_err(|_| WalletError::History)?;
    if s.outputs[0].1 != metadata
        || s.payout_atoms != atoms
        || s.payout_commitment.is_some() != (atoms != 0)
    {
        return Err(WalletError::History);
    }
    Ok(())
}
fn deposit_output(s: &Statement, state: &State, historical: bool) -> Result<()> {
    let metadata = &s.outputs[0].1;
    if historical {
        let record = state
            .entry_record_checked(s.entitlement)
            .map_err(|_| WalletError::History)?
            .ok_or(WalletError::History)?;
        if record.pending != *metadata || record.statement != entry_statement(s)? {
            return Err(WalletError::History);
        }
    } else {
        // Retention checks the immutable offered branch, not whether a changed
        // pool would admit it now. Unknown funding must keep its original lock.
        state
            .pool_for(metadata.pool)
            .map_err(|_| WalletError::History)?;
        let expected = cec_nam::dpos::Metadata {
            pool: metadata.pool,
            role: metadata.role,
            class: Class::PendingEntry,
            units: Units::from_atoms(s.principal_atoms().map_err(|_| WalletError::History)?)
                .map_err(|_| WalletError::History)?
                .into(),
            effective_height: state.config().initial_height,
            maturity_seconds: 0,
            reservation: s.entitlement,
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![cec_nam::dpos::Exposure::new(s.entitlement, metadata.units)],
        };
        if expected != *metadata {
            return Err(WalletError::History);
        }
    }
    Ok(())
}
fn entry_statement(s: &Statement) -> Result<Id> {
    Ok(cec_nam::digest(
        b"CEC/DPoS/owner-request/v1",
        &[&s.encode().map_err(|_| WalletError::Artifact)?],
    ))
}
fn entry_outputs(s: &Statement, expected: Vec<cec_nam::dpos::Metadata>) -> Result<()> {
    if expected != s.outputs.iter().map(|(_, m)| m.clone()).collect::<Vec<_>>() {
        return Err(WalletError::History);
    }
    Ok(())
}
fn refund_output(s: &Statement, expected: (cec_nam::dpos::Metadata, u64)) -> Result<()> {
    if s.outputs[0].1 != expected.0
        || s.payout_atoms != expected.1
        || s.payout_commitment.is_some() != (expected.1 != 0)
    {
        return Err(WalletError::History);
    }
    Ok(())
}
/// Validate the public effect against the accountant, including foreign owners.
/// The view already owns proof/finality authentication; private candidate proof
/// verification below owns the retained witness-to-public-statement boundary.
fn included(s: &Statement, state: &State, pool: Id, height: u64, index: u32) -> Result<()> {
    match s.action {
        Action::Deposit => {
            deposit_output(s, state, true)?;
            if state
                .entry_record_checked(s.entitlement)
                .map_err(|_| WalletError::History)?
                .is_none_or(|r| r.accepted_height != height)
                || !state
                    .source_consumed_checked(s.entitlement)
                    .map_err(|_| WalletError::History)?
            {
                return Err(WalletError::History);
            }
        }
        Action::RealizeEntry => entry_outputs(
            s,
            state
                .historical_entry_metadata(&s.inputs[0], height)
                .map_err(|_| WalletError::History)?,
        )?,
        Action::RefundEntry => refund_output(
            s,
            state
                .historical_refund_metadata(&s.inputs[0], height)
                .map_err(|_| WalletError::History)?,
        )?,
        Action::Adopt if claim_lifecycle(s) => {
            if !state
                .source_consumed_checked(s.entitlement)
                .map_err(|_| WalletError::History)?
            {
                return Err(WalletError::History);
            }
        }
        Action::Adopt => {
            let c = state
                .commission_credit_record(pool, s.entitlement)
                .map_err(|_| WalletError::History)?
                .ok_or(WalletError::History)?;
            if c.kind != CommissionKind::Shares
                || c.after_reward
                || Some(c.selection()) != s.commission_selection
                || c.applied_height != height
                || s.outputs[0].1 != c.metadata
                || c.metadata.class != Class::Active
                || c.metadata.role != cec_nam::genesis_partition::Role::SelfBond
                || c.metadata.units == Units::ZERO
                || !state
                    .source_consumed_checked(s.entitlement)
                    .map_err(|_| WalletError::History)?
            {
                return Err(WalletError::History);
            }
        }
        Action::CaptureReserve => {
            let r = state
                .reserve_result(pool, s.entitlement)
                .map_err(|_| WalletError::History)?;
            if r.applied_height != height
                || Some(cec_nam::dpos::ReserveSelection {
                    pool,
                    predecessor: r.predecessor,
                }) != s.reserve_selection
                || r.statement
                    != cec_nam::digest(
                        b"CEC/DPoS/reserve-owner-request/v1",
                        &[&s.encode().map_err(|_| WalletError::Artifact)?],
                    )
                || !state
                    .source_consumed_checked(r.source)
                    .map_err(|_| WalletError::History)?
            {
                return Err(WalletError::History);
            }
        }
        Action::RealizeReserve => {
            let r = state
                .reserve_result_by_identity(s.entitlement)
                .map_err(|_| WalletError::History)?;
            if r.pool != pool
                || r.realized_height != Some(height)
                || r.amount == Units::ZERO
                || s.outputs[0].1 != r.metadata().map_err(|_| WalletError::History)?
                || !state
                    .source_consumed_checked(r.identity)
                    .map_err(|_| WalletError::History)?
            {
                return Err(WalletError::History);
            }
        }
        Action::Split => split_outputs(s)?,
        Action::RequestExit => {
            request_outputs(s)?;
            if let Some(r) = state
                .result_checked(s.nullifiers[0].bytes())
                .map_err(|_| WalletError::History)?
            {
                let pending = &s.outputs.last().ok_or(WalletError::History)?.1;
                if r.request != s.nullifiers[0].bytes()
                    || r.statement
                        != cec_nam::digest(
                            b"CEC/DPoS/owner-request/v1",
                            &[&s.encode().map_err(|_| WalletError::Artifact)?],
                        )
                    || r.requested_units != pending.units
                    || r.metadata.pool != pool
                    || r.metadata.role != pending.role
                    || r.metadata.exposures != pending.exposures
                    || r.effective_height < height
                {
                    return Err(WalletError::History);
                }
            }
        }
        Action::RequestReserve => {
            let source = reserve_request_outputs(s, state)?;
            let request = s.nullifiers[0].bytes();
            let (statement, requested_height, original) = state
                .historical_reserve_request(request)
                .map_err(|_| WalletError::History)?;
            let r = state
                .result_checked(request)
                .map_err(|_| WalletError::History)?
                .ok_or(WalletError::History)?;
            if original != s.inputs[0]
                || requested_height != height
                || statement != r.statement
                || r.dimension != (cec_ledger::staking::ExitDimension::Reserve { result: source })
                || r.statement
                    != cec_nam::digest(
                        b"CEC/DPoS/owner-request/v1",
                        &[&s.encode().map_err(|_| WalletError::Artifact)?],
                    )
                || r.effective_height != height
                || r.requested_units != s.inputs[0].units
                || r.metadata.units != s.inputs[0].units
                || r.metadata.exposures != s.inputs[0].exposures
                || r.quote_backing != Units::ZERO
                || r.quote_supply != Units::ZERO
            {
                return Err(WalletError::History);
            }
        }
        Action::RequestTarget => {
            target_request_outputs(s)?;
            let request = s.nullifiers[0].bytes();
            let selected = state
                .historical_target_selection(request)
                .map_err(|_| WalletError::History)?;
            if selected.height != height
                || selected.operation_index != index
                || selected.source != request
                || selected.original != s.inputs[0]
                || Some(selected.target_atoms) != s.target_atoms
                || selected.original_units != s.inputs[0].units
                || state
                    .target_request_statement_checked(request)
                    .map_err(|_| WalletError::History)?
                    != Some(cec_nam::digest(
                        b"CEC/DPoS/owner-request/v1",
                        &[&s.encode().map_err(|_| WalletError::Artifact)?],
                    ))
            {
                return Err(WalletError::History);
            }
        }
        Action::RequestMove => {
            crate::wallet_store::dpos_owner_store::move_request_outputs(s)?;
            let request = s.nullifiers[0].bytes();
            let (statement, requested_height, pending, destination) = state
                .historical_move_request(request)
                .map_err(|_| WalletError::History)?;
            if requested_height != height
                || pending != s.outputs.last().ok_or(WalletError::History)?.1
                || Some(destination) != s.move_destination
                || statement
                    != cec_nam::digest(
                        b"CEC/DPoS/owner-request/v1",
                        &[&s.encode().map_err(|_| WalletError::Artifact)?],
                    )
            {
                return Err(WalletError::History);
            }
        }
        Action::RealizeMove => {
            let expected = state
                .historical_realized_move_metadata(&s.inputs[0], height)
                .map_err(|_| WalletError::History)?;
            if expected != s.outputs.iter().map(|(_, m)| m.clone()).collect::<Vec<_>>() {
                return Err(WalletError::History);
            }
        }
        Action::RealizeTarget => {
            let expected = state
                .historical_realized_target_metadata(&s.inputs[0], height)
                .map_err(|_| WalletError::History)?;
            if expected != s.outputs.iter().map(|(_, m)| m.clone()).collect::<Vec<_>>() {
                return Err(WalletError::History);
            }
        }
        Action::RealizeExit => {
            let r = state
                .result_checked(s.inputs[0].reservation)
                .map_err(|_| WalletError::History)?
                .ok_or(WalletError::History)?;
            if s.outputs[0].1 != r.metadata || r.effective_height > height {
                return Err(WalletError::History);
            }
        }
        Action::Settle => {
            settlement_output(s)?;
            if state
                .historical_closure_metadata(&s.inputs[0], height)
                .map_err(|_| WalletError::History)?
                != s.outputs[0].1
            {
                return Err(WalletError::History);
            }
        }
        Action::Redeem => {
            redemption_output(s)?;
            let (metadata, atoms) = state
                .historical_redeemed_metadata(&s.inputs[0], height)
                .map_err(|_| WalletError::History)?;
            if s.outputs[0].1 != metadata || s.payout_atoms != atoms {
                return Err(WalletError::History);
            }
        }
        Action::Merge => merge_output(s, state)?,
        _ => return Err(WalletError::History),
    }
    for nf in &s.nullifiers {
        if !state
            .claim_spent_checked(nf.bytes())
            .map_err(|_| WalletError::History)?
        {
            return Err(WalletError::History);
        }
    }
    for (cm, _) in &s.outputs {
        if state
            .claim_position(*cm)
            .map_err(|_| WalletError::History)?
            .is_none()
        {
            return Err(WalletError::History);
        }
    }
    Ok(())
}
fn pending(s: &Statement, state: &State, pool: Id) -> Result<()> {
    match s.action {
        Action::Deposit => deposit_output(s, state, false)?,
        Action::RealizeEntry => entry_outputs(
            s,
            state
                .realized_entry_metadata(&s.inputs[0])
                .map_err(|_| WalletError::History)?,
        )?,
        Action::RefundEntry => refund_output(
            s,
            state
                .entry_refund_metadata(&s.inputs[0])
                .map_err(|_| WalletError::History)?,
        )?,
        Action::Adopt if claim_lifecycle(s) => (),
        Action::Adopt => {
            let c = state
                .commission_credit_through(
                    pool,
                    s.commission_selection
                        .ok_or(WalletError::History)?
                        .through_height,
                )
                .map_err(|_| WalletError::History)?;
            if c.identity != s.entitlement
                || Some(c.selection()) != s.commission_selection
                || s.outputs[0].1 != c.metadata
            {
                return Err(WalletError::History);
            }
        }
        Action::CaptureReserve => {
            if Some(
                state
                    .reserve_selection(pool)
                    .map_err(|_| WalletError::History)?,
            ) != s.reserve_selection
                || state
                    .reserve_source(pool)
                    .map_err(|_| WalletError::History)?
                    != s.entitlement
            {
                return Err(WalletError::History);
            }
        }
        Action::RealizeReserve => {
            let r = state
                .reserve_result_by_identity(s.entitlement)
                .map_err(|_| WalletError::History)?;
            if r.pool != pool
                || r.realized_height.is_some()
                || r.metadata().map_err(|_| WalletError::History)? != s.outputs[0].1
            {
                return Err(WalletError::History);
            }
        }
        Action::Split => split_outputs(s)?,
        Action::RequestExit => request_outputs(s)?,
        Action::RequestReserve => {
            reserve_request_outputs(s, state)?;
        }
        Action::RequestTarget => target_request_outputs(s)?,
        Action::RequestMove => {
            crate::wallet_store::dpos_owner_store::move_request_outputs(s)?;
        }
        Action::RealizeMove => {
            let expected = state
                .realized_move_metadata(&s.inputs[0])
                .map_err(|_| WalletError::History)?;
            if expected != s.outputs.iter().map(|(_, m)| m.clone()).collect::<Vec<_>>() {
                return Err(WalletError::History);
            }
        }
        Action::RealizeTarget => {
            let expected = state
                .realized_target_metadata(&s.inputs[0])
                .map_err(|_| WalletError::History)?;
            if expected != s.outputs.iter().map(|(_, m)| m.clone()).collect::<Vec<_>>() {
                return Err(WalletError::History);
            }
        }
        Action::RealizeExit => {
            let r = state
                .result_checked(s.inputs[0].reservation)
                .map_err(|_| WalletError::History)?
                .ok_or(WalletError::History)?;
            if s.outputs[0].1 != r.metadata {
                return Err(WalletError::History);
            }
        }
        Action::Settle => settlement_output(s)?,
        Action::Redeem => redemption_output(s)?,
        Action::Merge => merge_output(s, state)?,
        _ => return Err(WalletError::History),
    }
    if s.action.owner_association()
        && state
            .source_consumed_checked(s.entitlement)
            .map_err(|_| WalletError::History)?
    {
        return Err(WalletError::History);
    }
    for nf in &s.nullifiers {
        if state
            .claim_spent_checked(nf.bytes())
            .map_err(|_| WalletError::History)?
        {
            return Err(WalletError::History);
        }
    }
    Ok(())
}
fn opening_summary(
    opening: &Claim,
    s: &Statement,
    output: usize,
    secret: cec_nam::note::FieldBytes,
    state: &State,
) -> Result<(serde_json::Value, Option<Units>, bool)> {
    let (cm, metadata) = s.outputs.get(output).ok_or(WalletError::Artifact)?;
    let nf = opening
        .nullifier(s.binding, s.profile, secret.field())
        .map_err(|_| WalletError::Crypto)?;
    if opening
        .commitment(s.binding, s.profile)
        .map_err(|_| WalletError::Crypto)?
        != *cm
        || opening.metadata != *metadata
        || (s.action.owner_association()
            && (((s.action != Action::Deposit || s.deposit_public_owner())
                && opening.owner() != s.genesis_owner)
                || opening.origin() != s.entitlement))
    {
        return Err(WalletError::History);
    }
    let source = crate::wallet_store::dpos_owner_store::financial_source(s)?
        .or_else(|| s.nullifiers.first().map(|nf| nf.bytes()))
        .ok_or(WalletError::History)?;
    let mut row = serde_json::json!({
        "claim":hex::encode(cm.bytes()),"opening_sha256":hex::encode(Sha256::digest(opening.encode().map_err(|_| WalletError::Artifact)?)),
        "owner_nullifier_sha256":hex::encode(Sha256::digest(nf.bytes())),"owner":hex::encode(opening.owner().bytes()),
        "pool":hex::encode(metadata.pool),"units":lifetime_value(metadata.units.get()),"class":metadata.class as u8,
        "role":metadata.role as u8,"maturity_seconds":metadata.maturity_seconds,
        "move_lineage":hex::encode(metadata.move_lineage),
        "dimension":if metadata.class == Class::TargetReserved {"MIXED_COMPONENTS"} else if matches!(metadata.class, Class::Active | Class::Reserved | Class::MoveReserved) {"SHARE_UNITS"} else {"ASSET_QUANTA"},
        "origin_height":metadata.effective_height,"source":hex::encode(source),"origin":hex::encode(opening.origin()),
        "metadata_sha256":hex::encode(Sha256::digest(metadata.encode().map_err(|_| WalletError::Artifact)?)),
        "predecessor":s.commission_selection.map(|v|v.predecessor),"through_height":s.commission_selection.map(|v|v.through_height),
        "consumed_claim_nullifiers":s.nullifiers.iter().map(|nf|hex::encode(nf.bytes())).collect::<Vec<_>>()
    });
    let monetary = state.config().pr01_h();
    let current = !state
        .claim_spent_checked(nf.bytes())
        .map_err(|_| WalletError::History)?;
    let mut current_assets = None;
    if monetary {
        // Accepted ancestors keep their original metadata and proof bytes.
        // Their buckets may have moved, paid out or closed; only current
        // private rights are valued against the current authenticated book.
        let assets = if current {
            state
                .owned_assets(metadata)
                .map_err(|_| WalletError::History)?
        } else {
            Units::ZERO
        };
        row["current_value_asset_quanta"] = assets.get().into();
        current_assets = Some(assets);
    }
    if metadata.class == Class::PendingEntry {
        let record = state
            .entry_record_checked(metadata.reservation)
            .map_err(|_| WalletError::History)?
            .ok_or(WalletError::History)?;
        if record.pending != *metadata {
            return Err(WalletError::History);
        }
        row["accepted_height"] = record.accepted_height.into();
        row["effective_entry_height"] = record.result.as_ref().map(|r| r.effective_height).into();
        row["entry_outcome"] = record
            .result
            .as_ref()
            .map(|r| {
                if r.quote.is_some() {
                    "ENTERED"
                } else {
                    "NO_ENTRY"
                }
            })
            .into();
    }
    if metadata.class == Class::TargetReserved {
        let request = metadata.reservation;
        let selected = state
            .target_selection_checked(request)
            .map_err(|_| WalletError::History)?
            .ok_or(WalletError::History)?;
        if monetary {
            row["original_locked_share_units"] = lifetime_value(selected.original_units.get());
            row["retained_share_units"] = lifetime_value(selected.retained_units.get());
            let result = state
                .result_checked(request)
                .map_err(|_| WalletError::History)?;
            row["pending_exit_share_units"] = lifetime_value(if result.is_none() {
                selected.withdrawn_units.get()
            } else {
                0
            });
            row["original_exited_asset_quanta"] = result
                .map(|r| lifetime_value(r.metadata.units.get()))
                .into();
            row["target_atoms"] = selected.target_atoms.into();
            return Ok((row, current_assets, current));
        }
        let pool = state
            .pool_for(metadata.pool)
            .map_err(|_| WalletError::History)?;
        let value = |units: cec_nam::dpos::Shares| -> Result<Units> {
            if !current || units == Units::ZERO {
                Ok(Units::ZERO)
            } else {
                pool.exit(units)
                    .map(|(_, q)| q)
                    .map_err(|_| WalletError::History)
            }
        };
        let retained = value(selected.retained_units)?;
        let result = state
            .result_checked(request)
            .map_err(|_| WalletError::History)?;
        let exited = result
            .as_ref()
            .map(|r| r.metadata.units)
            .unwrap_or(Units::ZERO.into());
        let pending = if result.is_none() {
            selected.withdrawn_units
        } else {
            cec_nam::dpos::Shares::ZERO
        };
        let pending_value = value(pending)?;
        let total = if current {
            retained
                .checked_add(exited)
                .and_then(|q| q.checked_add(pending_value))
                .map_err(|_| WalletError::History)?
        } else {
            Units::ZERO
        };
        row["original_locked_share_units"] = lifetime_value(selected.original_units.get());
        row["retained_share_units"] = lifetime_value(selected.retained_units.get());
        row["retained_value_asset_quanta"] = retained.get().into();
        row["pending_exit_share_units"] = lifetime_value(pending.get());
        row["exited_asset_quanta"] = lifetime_value(exited.get());
        row["current_value_asset_quanta"] = total.get().into();
        row["target_atoms"] = selected.target_atoms.into();
    }
    Ok((row, current_assets, current))
}

pub(crate) fn staking_position_id(secret: cec_nam::note::FieldBytes, commitment: Id) -> Result<Id> {
    let mut id = [0; 32];
    hkdf::Hkdf::<Sha256>::new(
        Some(b"CEC/W23/private-staking-position/v1"),
        &secret.bytes(),
    )
    .expand(&commitment, &mut id)
    .map_err(|_| WalletError::Crypto)?;
    Ok(id)
}

fn staking_position(
    state: &State,
    secret: cec_nam::note::FieldBytes,
    statement: &Statement,
    source: (Id, (u64, u32), usize),
    assets: Units,
    lock: (Id, bool),
    signed_seconds: Option<u128>,
) -> Result<StakingPosition> {
    let (transaction, (height, transaction_index), output_index) = source;
    let (nullifier, locked) = lock;
    let (commitment, metadata) = statement
        .outputs
        .get(output_index)
        .ok_or(WalletError::History)?;
    let class = metadata.class;
    let id = staking_position_id(secret, commitment.bytes())?;
    let units = cec_nam::amount::Atomic(metadata.units.get()).into();
    let quantity = if class.is_shares()
        || matches!(
            class,
            Class::Reserved | Class::TargetReserved | Class::MoveReserved
        ) {
        StakingClaimQuantity::Shares(units)
    } else {
        StakingClaimQuantity::AssetQuanta(Quanta(units))
    };
    // The PendingEntry metadata height is an initial-height sentinel. Only a
    // checked entry decision supplies the effective height for its conversion.
    let (pending_entry, effective_height) = if class == Class::PendingEntry {
        let entry = state
            .entry_record_checked(metadata.reservation)
            .map_err(|_| WalletError::History)?
            .ok_or(WalletError::History)?;
        if entry.pending != *metadata {
            return Err(WalletError::History);
        }
        match &entry.result {
            Some(result) if result.quote.is_some() => (
                Some(StakingEntryStatus::Accepted {
                    effective_height: result.effective_height,
                }),
                Some(result.effective_height),
            ),
            Some(result) => (
                Some(StakingEntryStatus::NoEntry {
                    effective_height: result.effective_height,
                }),
                None,
            ),
            None => (Some(StakingEntryStatus::AwaitingDecision), None),
        }
    } else {
        (None, Some(metadata.effective_height))
    };
    let maturity_seconds = (metadata.maturity_seconds != 0).then_some(metadata.maturity_seconds);
    let withdrawal = if locked {
        StakingWithdrawal::LocalLock
    } else if maturity_seconds
        .zip(signed_seconds)
        .is_some_and(|(maturity, signed)| signed < maturity)
    {
        StakingWithdrawal::BeforeMaturity
    } else if matches!(
        class,
        Class::Exit | Class::Resolved | Class::Mature | Class::EntryResidual
    ) {
        StakingWithdrawal::NotEvaluated
    } else {
        StakingWithdrawal::RestrictedClass
    };
    let action = if locked || metadata.role != Role::Delegation {
        None
    } else {
        match class {
            Class::Active
                if state
                    .requested_metadata(metadata, metadata.units, nullifier)
                    .is_ok() =>
            {
                Some(StakingPositionAction::RequestExit)
            }
            Class::PendingEntry
                if state
                    .realized_entry_metadata(metadata)
                    .is_ok_and(|outputs| !outputs.is_empty()) =>
            {
                Some(StakingPositionAction::RealizeEntry)
            }
            Class::Reserved if state.realized_metadata(metadata).is_ok() => {
                Some(StakingPositionAction::RealizeExit)
            }
            _ => None,
        }
    };
    Ok(StakingPosition {
        id,
        claim: commitment.bytes(),
        pool: metadata.pool,
        class,
        role: metadata.role,
        quantity,
        value: EconomicValue::from_units(assets),
        source: StakingClaimSource {
            transaction,
            height,
            transaction_index,
            output_index: u16::try_from(output_index).map_err(|_| WalletError::Limit)?,
            action: statement.action,
            commission_shares: statement.commission_selection.is_some(),
        },
        effective_height,
        maturity_seconds,
        pending_entry,
        locked,
        protocol_reserved: class.is_reserved(),
        withdrawal,
        action,
    })
}

pub(crate) fn audit_commission_inventory(
    store: &mut WalletStore,
    view: &mut impl DposRecoveryView,
    genesis: &cec_ledger::Ledger,
    completion: InventoryCompletion,
) -> Result<InventorySummary> {
    audit_commission_inventory_inner(store, view, genesis, completion, Projection::None)
}

fn audit_commission_inventory_inner(
    store: &mut WalletStore,
    view: &mut impl DposRecoveryView,
    genesis: &cec_ledger::Ledger,
    completion: InventoryCompletion,
    projection: Projection,
) -> Result<InventorySummary> {
    let d = genesis.descriptor();
    store.check_dpos_owner_ledger_format(genesis)?;
    if completion == InventoryCompletion::PreserveOriginals
        && !(((d.dpos_b04_local() || d.dpos_b10_retained_frontier_local())
            && d.network_admission_allowed())
            || crate::pndr_owner_backend::s18_start_descriptor_admitted(d))
    {
        return Err(WalletError::Network);
    }
    if d.dpos_b10_retained_frontier_local() {
        return frontier_inventory::audit(store, view, genesis, completion, projection);
    }
    let domain = Domain::select(d)?;
    if !matches!(domain, Domain::MixedCore | Domain::FundedEntry)
        && view.note_tree()? != (genesis.root(), genesis.tree_size())
    {
        return Err(WalletError::History);
    }
    if d.dpos_s06_local() || d.dpos_b04_local() || d.swaps_s18_local() {
        audit_export_engine(&mut store.engine)?;
        audit_joint_runtime(store)?;
        if d.dpos_b04_local() {
            crate::dpos_owner::audit_b04_submission_recovery(store)?;
        }
    } else {
        store.audit_dpos_owner()?;
        if matches!(domain, Domain::MixedCore | Domain::FundedEntry) {
            audit_export_engine(&mut store.engine)?;
            audit_joint_keys(store)?;
            store.audit_pndr_send()?;
        } else {
            store.audit_p10_empty_ordinary_rows()?;
        }
    }
    if d.swaps_s18_local() {
        // Negotiation is retained independently of the monetary approval. Its
        // protected key and signing transcript require the normal owning audit.
        store.audit_swap_offers()?;
        audit_swap_native_history(store, view, d)?;
        store.audit_swap_native_context(&crate::swap_owner::native_context_for_descriptor(d)?)?;
    }
    let state = view.staking()?.ok_or(WalletError::Network)?;
    if genesis
        .staking()
        .is_none_or(|initial| initial.binding() != state.binding())
    {
        return Err(WalletError::Network);
    }
    let secret = crate::nam_spending_secret(&*store.seed_copy()?)?;
    let owner = cec_nam::note::owner(secret.field())
        .map(cec_nam::note::FieldBytes::from_field)
        .map_err(|_| WalletError::Crypto)?;
    let m = store.metadata()?.clone();
    if m.network != genesis.context().network
        || m.profile != genesis.context().profile
        || m.binding.as_ref().is_none_or(|b| {
            b.genesis != genesis.genesis_hash() || b.config != genesis.context().config
        })
        || (!matches!(domain, Domain::MixedCore | Domain::FundedEntry)
            && d.nam_genesis()
                .partition()
                .liquid_allocations()
                .iter()
                .any(|a| a.owner == owner))
    {
        return Err(WalletError::Network);
    }
    let verifier = cec_nam::proof::Verifier::new(d.nam_context().clone(), d.nam_artifacts())
        .map_err(|_| WalletError::Artifact)?;
    // Complete public operation coverage is distinct from private claim count.
    // Captures have zero outputs; foreign claims are valid without local openings.
    let mut public = BTreeMap::new();
    let mut public_claims = BTreeSet::new();
    let mut public_sources = BTreeSet::new();
    let mut public_spends = BTreeMap::new();
    let mut public_requests = BTreeMap::new();
    let mut exit_held = BTreeMap::<Id, u128>::new();
    let mut operator_exited = BTreeMap::<Id, u128>::new();
    let mut delegation_exited = BTreeMap::<Id, u128>::new();
    let mut moved_out = BTreeMap::<Id, u128>::new();
    let mut moved_in = BTreeMap::<Id, u128>::new();
    let mut paid_quanta = BTreeMap::<Id, u128>::new();
    let mut refunded_assets = BTreeMap::<Id, u128>::new();
    let mut ordinary = BTreeMap::new();
    let mut ordinary_spends = BTreeMap::new();
    let mut native_outputs = BTreeMap::new();
    let mut next_position = genesis.tree_size();
    for position in 0..genesis.tree_size() {
        if view.commitment(position)?
            != *genesis
                .commitments()
                .get(usize::try_from(position).map_err(|_| WalletError::Limit)?)
                .ok_or(WalletError::History)?
        {
            return Err(WalletError::History);
        }
    }
    let swap_verifier = if d.swaps_s18_local() {
        Some(crate::wallet_v2::native_verifier(d)?)
    } else {
        None
    };
    let mut previous_at = None;
    for i in 0..view.payment_count()? {
        let row = view.payment(i)?;
        let c = cec_nam::operation::Candidate::decode(&row.payment)
            .map_err(|_| WalletError::Artifact)?;
        let public_control = crate::pndr_import_history::is_admitted_public_control(d, &c);
        if c.identity().map_err(|_| WalletError::Artifact)? != row.tx
            || &c.body.context != d.nam_context()
            || row.nullifiers
                != c.body
                    .nullifiers
                    .iter()
                    .map(|nf| nf.bytes())
                    .collect::<Vec<_>>()
            || row.output_positions.len() != c.body.outputs.len()
            || row.first_position != next_position
            || view.applied(&row.tx)? != Some((row.height, row.index))
            || (!public_control && !view.accepted_root(&c.body.root.bytes())?)
            || previous_at.is_some_and(|at| at >= (row.height, row.index))
        {
            return Err(WalletError::History);
        }
        previous_at = Some((row.height, row.index));
        for (index, (cm, position)) in c.body.outputs.iter().zip(&row.output_positions).enumerate()
        {
            if *position != next_position
                || view.commitment(*position)? != cm.bytes()
                || native_outputs
                    .insert(cm.bytes(), (row.tx, index as u16, *position, row.height))
                    .is_some()
            {
                return Err(WalletError::History);
            }
            next_position = next_position.checked_add(1).ok_or(WalletError::Limit)?;
        }
        let cec_nam::operation::Kind::DposClaim { statement } = &c.body.kind else {
            if public_control {
                // The full authenticated replay owns this control's historical
                // administrator signature and state transition. The canonical
                // row/context/inclusion and public index above remain checked.
                // Its canonical zero root names no note tree. Every other kind
                // retains accepted-root membership. A fee-free control creates
                // no private note, claim,
                // spend or owner-operation obligation to invent or restore.
                continue;
            }
            if !matches!(domain, Domain::MixedCore | Domain::FundedEntry)
                || !native_inventory_kind(d, &c.body.kind)
            {
                return Err(WalletError::History);
            }
            if let Some(verifier) = &swap_verifier {
                verifier
                    .verify(&row.payment)
                    .map_err(|_| WalletError::Crypto)?;
            }
            for nf in &c.body.nullifiers {
                if view.spend(&nf.bytes())? != Some(row.tx)
                    || ordinary_spends.insert(nf.bytes(), row.tx).is_some()
                {
                    return Err(WalletError::History);
                }
            }
            if ordinary
                .insert(row.tx, (c, (row.height, row.index), row.payment))
                .is_some()
            {
                return Err(WalletError::History);
            }
            continue;
        };
        let s = Statement::decode(statement).map_err(|_| WalletError::Artifact)?;
        let pool = common(&s, &state, d, domain)?;
        if c.body.root != s.native_root
            || (s.action.owner_association() && !public_sources.insert(s.entitlement))
            || public
                .insert(row.tx, (s.clone(), (row.height, row.index)))
                .is_some()
        {
            return Err(WalletError::History);
        }
        let funding = c
            .body
            .claim_funding_nullifiers(&s)
            .map_err(|_| WalletError::History)?;
        for nf in funding {
            if view.spend(&nf.bytes())? != Some(row.tx)
                || ordinary_spends.insert(nf.bytes(), row.tx).is_some()
            {
                return Err(WalletError::History);
            }
        }
        included(&s, &state, pool, row.height, row.index)?;
        if matches!(
            s.action,
            Action::Redeem | Action::Merge | Action::RefundEntry
        ) {
            let paid = paid_quanta.entry(pool).or_insert(0);
            *paid = paid
                .checked_add(u128::from(
                    Units::from_atoms(s.payout_atoms)
                        .map_err(|_| WalletError::History)?
                        .get(),
                ))
                .ok_or(WalletError::Limit)?;
        }
        if s.action == Action::RefundEntry {
            let paid = refunded_assets.entry(pool).or_insert(0);
            *paid = paid
                .checked_add(u128::from(s.inputs[0].units.get()))
                .ok_or(WalletError::Limit)?;
        }
        for nf in &s.nullifiers {
            if public_spends.insert(nf.bytes(), row.tx).is_some() {
                return Err(WalletError::History);
            }
        }
        if matches!(
            s.action,
            Action::RequestExit
                | Action::RequestTarget
                | Action::RequestReserve
                | Action::RequestMove
        ) {
            let request = s.nullifiers[0].bytes();
            if public_requests.insert(request, s.clone()).is_some() {
                return Err(WalletError::History);
            }
            if let Some(r) = state
                .result(request)
                .filter(|r| r.dimension == cec_ledger::staking::ExitDimension::Shares)
            {
                let held = exit_held.entry(pool).or_insert(0);
                *held = held
                    .checked_add(u128::from(r.metadata.units.get()))
                    .ok_or(WalletError::Limit)?;
                let role_exits = match r.metadata.role {
                    Role::SelfBond => &mut operator_exited,
                    Role::Delegation => &mut delegation_exited,
                };
                let exited = role_exits.entry(pool).or_insert(0);
                *exited = exited
                    .checked_add(u128::from(r.requested_units.get()))
                    .ok_or(WalletError::Limit)?;
            }
        }
        if s.action == Action::RequestMove {
            if let Some(result) = state.move_result(s.nullifiers[0].bytes()) {
                if let Some(quote) = &result.quote {
                    let out = moved_out.entry(result.source.pool).or_insert(0);
                    *out = out
                        .checked_add(u128::from(result.source.units.get()))
                        .ok_or(WalletError::Limit)?;
                    let incoming = moved_in.entry(result.destination).or_insert(0);
                    *incoming = incoming
                        .checked_add(u128::from(quote.destination_units.get()))
                        .ok_or(WalletError::Limit)?;
                    let held = exit_held.entry(result.source.pool).or_insert(0);
                    *held = held
                        .checked_add(u128::from(quote.residual.get()))
                        .ok_or(WalletError::Limit)?;
                }
            }
        }
        for (cm, _) in &s.outputs {
            if !public_claims.insert(cm.bytes()) {
                return Err(WalletError::History);
            }
        }
    }
    let (current_root, current_size) = view.note_tree()?;
    if next_position != current_size || !view.accepted_root(&current_root)? {
        return Err(WalletError::History);
    }
    // Each distinct public claim was checked by point membership above. Count
    // equality therefore proves complete coverage without materializing the
    // retained claim tree or treating an unsupported legacy slice as empty.
    if u64::try_from(public_claims.len()).map_err(|_| WalletError::Limit)? != state.claim_count() {
        return Err(WalletError::History);
    }
    // Every canonical accepted entry is backed by its exact public funding
    // operation. Include foreign entries when reconciling the common pool book.
    for (source, entry) in state.entry_records() {
        if !public.values().any(|(s, at)| {
            s.action == Action::Deposit
                && s.entitlement == *source
                && at.0 == entry.accepted_height
                && s.outputs[0].1 == entry.pending
                && entry_statement(s).is_ok_and(|id| id == entry.statement)
        }) {
            return Err(WalletError::History);
        }
    }
    // A realization represents an existing effective request. It contributes no
    // additional held assets and must preserve that request's exact Reserved input.
    for (s, at) in public.values() {
        if s.action == Action::RequestReserve
            && !public.values().any(|(prior, prior_at)| {
                prior.action == Action::RealizeReserve
                    && prior_at < at
                    && prior.outputs[0].1 == s.inputs[0]
            })
        {
            return Err(WalletError::History);
        }
        if matches!(
            s.action,
            Action::RealizeExit | Action::RealizeTarget | Action::RealizeMove
        ) && public_requests
            .get(&s.inputs[0].reservation)
            .is_none_or(|request| {
                request
                    .outputs
                    .last()
                    .is_none_or(|(_, m)| *m != s.inputs[0])
            })
        {
            return Err(WalletError::History);
        }
        if matches!(s.action, Action::RealizeEntry | Action::RefundEntry)
            && !public.values().any(|(prior, prior_at)| {
                prior_at < at
                    && ((s.action == Action::RealizeEntry && prior.action == Action::Deposit)
                        || (s.action == Action::RefundEntry
                            && prior.action == Action::RealizeEntry))
                    && prior.outputs.iter().any(|(_, m)| *m == s.inputs[0])
            })
        {
            return Err(WalletError::History);
        }
        // A currently realized result alone does not prove it was realized
        // before this historical Settle. Read its actual public predecessor.
        if s.action == Action::Settle
            && !public.values().any(|(prior, prior_at)| {
                matches!(
                    prior.action,
                    Action::RealizeExit | Action::RealizeTarget | Action::RealizeMove
                ) && prior_at < at
                    && prior.outputs.iter().any(|(_, m)| *m == s.inputs[0])
            })
        {
            return Err(WalletError::History);
        }
        if s.action == Action::Redeem
            && !public.values().any(|(prior, prior_at)| {
                prior.action == Action::Settle && prior_at < at && prior.outputs[0].1 == s.inputs[0]
            })
        {
            return Err(WalletError::History);
        }
    }
    // Scan positions are a separate wallet index: prove their complete
    // bijection with authenticated public operations, including zero-output
    // captures and foreign activity. Counters alone cannot hide orphan rows.
    let count = view.payment_count()?;
    if store.metadata()?.public_scan_count != count {
        return Err(WalletError::History);
    }
    let prefix = CurrentIndexKey::new(b"public-payment/")?;
    let mut after = None;
    let mut positions = BTreeSet::new();
    loop {
        let page = store.engine.prefix(
            prefix.as_bytes(),
            after.as_ref(),
            32,
            crate::indexed_store::MAX_PAGE_BYTES,
        )?;
        for (key, raw) in page.rows {
            let position: PaymentPositionData = decode(&raw)?;
            if position.global_index >= count || !positions.insert(position.global_index) {
                return Err(WalletError::History);
            }
            let row = view.payment(position.global_index)?;
            if current_key(b"public-payment/", &row.tx)?.as_bytes() != key
                || (position.height, position.index, position.first_position)
                    != (row.height, row.index, row.first_position)
            {
                return Err(WalletError::History);
            }
        }
        after = page.next;
        if after.is_none() {
            break;
        }
    }
    if positions.len() as u64 != count {
        return Err(WalletError::History);
    }
    let mut seen_tx = BTreeSet::new();
    let mut seen_share = BTreeSet::new();
    let mut seen_capture = BTreeSet::new();
    let mut seen_realize = BTreeSet::new();
    // Opening-derived nullifiers identify this owner's hidden continuations.
    // Keep all outputs, including historical ancestors, then prove every spend
    // has an exact retained accepted successor. No spent-row bypass is allowed.
    let mut owner_outputs = BTreeMap::new();
    let mut owner_inputs = Vec::new();
    // Typed immutable facts remain private until the complete owning audit passes.
    let mut restricted_claims = Vec::new();
    let mut owned_notes = BTreeMap::new();
    let mut summary = InventorySummary {
        claims: vec![],
        results: vec![],
        pools: vec![],
        restricted: None,
        staking: projection.staking(),
        staking_actions: None,
    };
    #[cfg(test)]
    let mut b04_companion_statements = Vec::new();
    let mut plans = PlanPages::new(store)?;
    while let Some(plan) = plans.next(store)? {
        let witness = plan.witness(secret)?;
        let s = &witness.statement;
        let pool = common(s, &state, d, domain)?;
        if (s.action.owner_association()
            && (s.action != Action::Deposit || s.deposit_public_owner())
            && s.genesis_owner != owner)
            || !view.accepted_root(&plan.native_root)?
        {
            return Err(WalletError::History);
        }
        let status = store.dpos_status(&plan.id)?;
        let candidate = store.dpos_candidate(&plan.id)?;
        let checked_candidate = if let Some(c) = &candidate {
            let checked = verifier
                .verify(
                    &cec_api::decode(&c.bytes, cec_nam::operation::MAX_CANDIDATE)
                        .map_err(|_| WalletError::Artifact)?,
                )
                .map_err(|_| WalletError::Crypto)?;
            let decoded = cec_nam::operation::Candidate::decode(checked.bytes())
                .map_err(|_| WalletError::Artifact)?;
            plan.check_candidate(&decoded)?;
            if checked.identity() != c.id || checked.dpos_claim().is_none_or(|v| v.statement() != s)
            {
                return Err(WalletError::History);
            }
            Some(checked)
        } else {
            None
        };
        let actual = match &candidate {
            Some(c) => view.applied(&c.id)?,
            None => None,
        };
        if let Some(inventory) = &mut summary.staking
            && status.confirmed.is_none()
        {
            inventory.pending_operation(actual.is_some())?;
        }
        if completion == InventoryCompletion::Complete && status.confirmed.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        for (input, nf) in witness.input_claims().iter().zip(&s.nullifiers) {
            owner_inputs.push((
                nf.bytes(),
                input
                    .commitment(s.binding, s.profile)
                    .map_err(|_| WalletError::Crypto)?
                    .bytes(),
                input.encode().map_err(|_| WalletError::Artifact)?.to_vec(),
                actual,
                candidate.as_ref().map(|c| c.id),
            ));
        }
        for nf in &plan.funding {
            match view.spend(nf)? {
                Some(tx) if candidate.as_ref().is_some_and(|c| c.id == tx) && actual.is_some() => {
                    ()
                }
                None if actual.is_none() => (),
                _ => return Err(WalletError::History),
            }
        }
        if d.dpos_b04_local() && status.confirmed.is_none() {
            summary.results.push(serde_json::json!({
                "kind":"GUARDED_ORIGINAL", "plan":hex::encode(plan.id),
                "action":s.action as u8, "transaction":candidate.as_ref().map(|c|hex::encode(c.id)),
                "included":actual, "proof_started":status.proof_started,
                "input_claim_nullifiers":s.nullifiers.iter().map(|nf|hex::encode(nf.bytes())).collect::<Vec<_>>(),
                "output_commitments":s.outputs.iter().map(|(cm,_)|hex::encode(cm.bytes())).collect::<Vec<_>>(),
                "funding_inputs":plan.funding.iter().map(hex::encode).collect::<Vec<_>>(),
                "status":if actual.is_some() {"INCLUDED_UNCONFIRMED"} else {"ORIGINAL_UNRESOLVED"},
                "guarded":true, "spendability_established":false
            }));
        }
        let Some(at) = actual else {
            if status.confirmed.is_some() {
                return Err(WalletError::History);
            }
            pending(s, &state, pool)?;
            continue;
        };
        let c = candidate.ok_or(WalletError::Artifact)?;
        if status.tx != Some(c.id)
            || status.confirmed.is_some_and(|v| v != at)
            || public
                .get(&c.id)
                .is_none_or(|(ps, pa)| ps != s || *pa != at)
            || !seen_tx.insert(c.id)
        {
            return Err(WalletError::History);
        }
        included(s, &state, pool, at.0, at.1)?;
        #[cfg(test)]
        b04_companion_statements.push(s.clone());
        if status.confirmed.is_some()
            && let Some((note, association)) = crate::dpos_owner::confirmed_payout_note(
                view,
                secret,
                m.network,
                genesis.genesis_hash(),
                &witness,
                checked_candidate.as_ref().ok_or(WalletError::Artifact)?,
                at,
            )?
            && owned_notes
                .insert(note.nullifier, (note, association))
                .is_some()
        {
            return Err(WalletError::History);
        }
        if status.confirmed.is_some()
            && let Some(opening) = plan.fee_change_opening()?
        {
            let (note, association) = crate::dpos_owner::confirmed_liquid_note(
                view,
                secret,
                m.network,
                genesis.genesis_hash(),
                &opening,
                u16::from(witness.payout_opening().is_some()),
                checked_candidate.as_ref().ok_or(WalletError::Artifact)?,
                at,
            )?;
            if owned_notes
                .insert(note.nullifier, (note, association))
                .is_some()
            {
                return Err(WalletError::History);
            }
        }
        match s.action {
            Action::Adopt if s.commission_selection.is_some() => {
                if !seen_share.insert((pool, s.entitlement)) {
                    return Err(WalletError::History);
                }
            }
            Action::Deposit => {
                let r = state
                    .entry_record(s.entitlement)
                    .ok_or(WalletError::History)?;
                let result = r.result.as_ref();
                summary.results.push(serde_json::json!({
                    "kind":"FUNDED_ENTRY", "source":hex::encode(s.entitlement), "pool":hex::encode(pool),
                    "role":s.outputs[0].1.role as u8,"principal_native_atoms":s.principal_atoms().map_err(|_|WalletError::History)?,
                    "accepted_height":r.accepted_height,"effective_height":result.map(|v|v.effective_height),
                    "identity":result.map(|v|v.identity().map(hex::encode)).transpose().map_err(|_|WalletError::History)?,
                    "quote_backing_asset_quanta":result.and_then(|v|v.quote.as_ref().map(|q|q.backing.get())),
                    "quote_supply_share_units":result.and_then(|v|v.quote.as_ref().map(|q|q.supply.get())),
                    "new_share_units":result.and_then(|v|v.quote.as_ref().map(|q|q.units.get())),
                    "entry_cost_asset_quanta":result.and_then(|v|v.quote.as_ref().map(|q|q.cost.get())),
                    "residual_asset_quanta":result.map(|v|v.quote.as_ref().map_or(v.pending.units,|q|q.residual.into()).get()),
                    "status":if r.refunded_height.is_some() {"REFUNDED"} else if r.realized_height.is_some() {"REALIZED"} else if result.is_some() {"DECIDED_PENDING_REALIZATION"} else {"PENDING_EFFECTIVE"}
                }));
            }
            Action::RealizeEntry => (),
            Action::RefundEntry => {
                summary.results.push(serde_json::json!({
                    "kind":"ENTRY_REFUND", "transaction":hex::encode(c.id), "pool":hex::encode(pool),
                    "inclusion_height":at.0,"inclusion_index":at.1,"payout_native_atoms":s.payout_atoms,
                    "carry_asset_quanta":s.outputs[0].1.units.get(),
                    "status":if status.confirmed.is_some() {"CONFIRMED"} else {"INCLUDED_UNCONFIRMED"}
                }));
            }
            Action::Adopt | Action::Split => (),
            Action::CaptureReserve => {
                let r = state
                    .reserve_result(pool, s.entitlement)
                    .map_err(|_| WalletError::History)?;
                if !seen_capture.insert(r.identity) {
                    return Err(WalletError::History);
                }
                if status.confirmed.is_some() {
                    let row = store.dpos_result(&r.identity)?;
                    if row.plan != plan.id
                        || row.transaction != c.id
                        || row.index != at.1
                        || !row.matches(&r)
                    {
                        return Err(WalletError::History);
                    }
                }
            }
            Action::RealizeReserve => {
                if !seen_realize.insert(s.entitlement) {
                    return Err(WalletError::History);
                }
            }
            Action::RequestExit | Action::RequestReserve => {
                let request = s.nullifiers[0].bytes();
                let reserved = witness
                    .output_claims()
                    .last()
                    .ok_or(WalletError::Artifact)?;
                let reserved_nf = reserved
                    .nullifier(s.binding, s.profile, secret.field())
                    .map_err(|_| WalletError::Crypto)?
                    .bytes();
                let result = state.result(request);
                summary.results.push(serde_json::json!({
                    "kind":if s.action == Action::RequestReserve {"RESERVE_EXIT"} else if reserved.metadata.role == Role::SelfBond {"SELF_BOND_EXIT"} else {"DELEGATION_EXIT"}, "request":hex::encode(request),
                    "pool":hex::encode(pool), "requested_height":at.0,
                    "requested_units":lifetime_value(reserved.metadata.units.get()),
                    "status":if state.claim_spent_checked(reserved_nf).map_err(|_| WalletError::History)? {"REALIZED"} else if result.is_some() {"EFFECTIVE_PENDING_REALIZATION"} else {"PENDING_EFFECTIVE"},
                    "identity":result.map(|r|r.identity().map(hex::encode)).transpose().map_err(|_| WalletError::History)?,
                    "amount_asset_quanta":result.map(|r|lifetime_value(r.metadata.units.get())),
                    "effective_height":result.map(|r|r.effective_height),
                    "effective_seconds":result.map(|r|r.effective_seconds),
                    "effective_nanos":result.map(|r|r.effective_nanos),
                    "effective_block":result.map(|r|hex::encode(r.block)),
                    "maturity_seconds":result.map(|r|r.metadata.maturity_seconds),
                    "liability_deadline":result.map(|r|r.liability_deadline)
                }));
            }
            Action::RequestTarget => {
                let request = s.nullifiers[0].bytes();
                let selected = state
                    .target_selection(request)
                    .ok_or(WalletError::History)?;
                let reserved = witness
                    .output_claims()
                    .first()
                    .ok_or(WalletError::Artifact)?;
                let nf = reserved
                    .nullifier(s.binding, s.profile, secret.field())
                    .map_err(|_| WalletError::Crypto)?
                    .bytes();
                let result = state.result(request);
                summary.results.push(serde_json::json!({
                    "kind":if selected.original.role == Role::SelfBond {"SELF_BOND_TARGET"} else {"DELEGATION_TARGET"},
                    "request":hex::encode(request),"pool":hex::encode(pool),
                    "source":hex::encode(selected.source),"target_atoms":selected.target_atoms,
                    "requested_height":selected.height,"requested_index":selected.operation_index,
                    "selection_backing_asset_quanta":selected.quote_backing.get(),
                    "selection_supply_share_units":lifetime_value(selected.quote_supply.get()),
                    "original_units":lifetime_value(selected.original_units.get()),
                    "retained_share_units":lifetime_value(selected.retained_units.get()),
                    "withdrawn_share_units":lifetime_value(selected.withdrawn_units.get()),
                    "status":if state.claim_spent_checked(nf).map_err(|_| WalletError::History)? {"REALIZED"} else if selected.withdrawn_units == Units::ZERO {"NO_EXCESS_PENDING_RETURN"} else if result.is_some() {"EFFECTIVE_PENDING_REALIZATION"} else {"PENDING_EFFECTIVE"},
                    "identity":result.map(|r|r.identity().map(hex::encode)).transpose().map_err(|_| WalletError::History)?,
                    "amount_asset_quanta":result.map(|r|lifetime_value(r.metadata.units.get())),
                    "effective_height":result.map(|r|r.effective_height),
                    "effective_seconds":result.map(|r|r.effective_seconds),
                    "effective_nanos":result.map(|r|r.effective_nanos),
                    "effective_block":result.map(|r|hex::encode(r.block)),
                    "effective_backing_asset_quanta":result.map(|r|r.quote_backing.get()),
                    "effective_supply_share_units":result.map(|r|lifetime_value(r.quote_supply.get())),
                    "maturity_seconds":result.map(|r|r.metadata.maturity_seconds),
                    "liability_deadline":result.map(|r|r.liability_deadline)
                }));
            }
            Action::RequestMove => {
                let request = s.nullifiers[0].bytes();
                let pending = witness
                    .output_claims()
                    .last()
                    .ok_or(WalletError::Artifact)?;
                let nf = pending
                    .nullifier(s.binding, s.profile, secret.field())
                    .map_err(|_| WalletError::Crypto)?
                    .bytes();
                let result = state.move_result(request);
                let activation = state
                    .move_activation(request)
                    .map_err(|_| WalletError::History)?;
                summary.results.push(serde_json::json!({
                    "kind":"DELEGATION_MOVE", "request":hex::encode(request),
                    "source_pool":hex::encode(s.inputs[0].pool),
                    "destination_pool":s.move_destination.map(hex::encode),
                    "requested_height":at.0, "requested_units":lifetime_value(pending.metadata.units.get()),
                    "identity":result.map(|r|r.identity().map(hex::encode)).transpose().map_err(|_| WalletError::History)?,
                    "outcome":result.map(|r|if r.quote.is_some() {"MOVED"} else {"NO_MOVE"}),
                    "settled_height":result.map(|r|r.settled_height),
                    "body_identity":result.map(|r|r.body_identity().map(hex::encode)).transpose().map_err(|_| WalletError::History)?,
                    "power_vector":result.map(|r|hex::encode(r.vector)),
                    "effective_height":result.map(|r|r.effective_height),
                    "effective_seconds":activation.as_ref().map(|a|a.effective_seconds),
                    "effective_nanos":activation.as_ref().map(|a|a.effective_nanos),
                    "effective_block":activation.as_ref().map(|a|hex::encode(a.block)),
                    "liability_deadline":activation.as_ref().map(|a|a.liability_deadline),
                    "maturity_seconds":activation.as_ref().map(|a|a.maturity_seconds),
                    "moved_asset_quanta":result.and_then(|r|r.quote.as_ref().map(|q|q.assets.get())),
                    "destination_share_units":result.and_then(|r|r.quote.as_ref().map(|q|q.destination_units.get())),
                    "destination_cost_asset_quanta":result.and_then(|r|r.quote.as_ref().map(|q|q.cost.get())),
                    "residual_asset_quanta":result.and_then(|r|r.quote.as_ref().map(|q|q.residual.get())),
                    "status":if state.claim_spent_checked(nf).map_err(|_| WalletError::History)? {"REALIZED"} else if result.is_some_and(|r|r.quote.is_some()) && activation.is_none() {"SETTLED_PENDING_ACTIVATION"} else if result.is_some() {"DECIDED_PENDING_REALIZATION"} else {"PENDING_SETTLEMENT"}
                }));
            }
            Action::RealizeExit | Action::RealizeTarget | Action::RealizeMove => (),
            Action::Settle => {
                summary.results.push(serde_json::json!({
                    "kind":if s.inputs[0].role == Role::SelfBond {"SELF_BOND_SETTLEMENT"} else {"DELEGATION_SETTLEMENT"}, "transaction":hex::encode(c.id),
                    "pool":hex::encode(pool), "inclusion_height":at.0,
                    "inclusion_index":at.1, "amount_asset_quanta":s.outputs[0].1.units.get(),
                    "effective_height":s.outputs[0].1.effective_height,
                    "maturity_seconds":s.outputs[0].1.maturity_seconds,
                    "status":"RESOLVED_HELD"
                }));
            }
            Action::Redeem | Action::Merge => {
                summary.results.push(serde_json::json!({
                    "kind":match (s.inputs[0].role, s.action) {
                        (Role::SelfBond, Action::Merge) => "SELF_BOND_CARRY_MERGE",
                        (Role::SelfBond, _) => "SELF_BOND_REDEMPTION",
                        (_, Action::Merge) => "DELEGATION_CARRY_MERGE",
                        _ => "DELEGATION_REDEMPTION",
                    }, "transaction":hex::encode(c.id),
                    "pool":hex::encode(pool), "inclusion_height":at.0,
                    "inclusion_index":at.1, "payout_native_atoms":s.payout_atoms,
                    "paid_asset_quanta":Units::from_atoms(s.payout_atoms).map_err(|_|WalletError::History)?.get(),
                    "carry_asset_quanta":s.outputs[0].1.units.get(),
                    "consumed_claim_nullifiers":s.nullifiers.iter().map(|nf|hex::encode(nf.bytes())).collect::<Vec<_>>(),
                    "status":if status.confirmed.is_some() {"CONFIRMED"} else {"INCLUDED_UNCONFIRMED"}
                }));
            }
            _ => return Err(WalletError::History),
        }
        for (output, opening) in witness.output_claims().iter().enumerate() {
            let (mut row, assets, current) = opening_summary(opening, s, output, secret, &state)?;
            if status.confirmed.is_some() {
                let private = store.dpos_claim(&s.outputs[output].0.bytes())?;
                if private.plan != plan.id
                    || private.binding != s.binding
                    || private.profile != s.profile
                    || private.claim != plan.outputs[output]
                {
                    return Err(WalletError::History);
                }
            }
            let nf = opening
                .nullifier(s.binding, s.profile, secret.field())
                .map_err(|_| WalletError::Crypto)?
                .bytes();
            if owner_outputs
                .insert(
                    nf,
                    (
                        s.outputs[output].0.bytes(),
                        opening
                            .encode()
                            .map_err(|_| WalletError::Artifact)?
                            .to_vec(),
                        at,
                        summary.claims.len(),
                    ),
                )
                .is_some()
            {
                return Err(WalletError::History);
            }
            if projection == Projection::Restricted {
                restricted_claims.push((nf, opening.metadata.class as u8, assets));
            }
            if let (Projection::Staking { signed_seconds }, Some(inventory)) =
                (projection, &mut summary.staking)
                && status.confirmed.is_some()
            {
                if current {
                    inventory.push_position(staking_position(
                        &state,
                        secret,
                        s,
                        (c.id, at, output),
                        assets.ok_or(WalletError::History)?,
                        (nf, store.dpos_claim_locked(&nf)?),
                        signed_seconds,
                    )?)?;
                } else {
                    inventory.spent_claims = inventory
                        .spent_claims
                        .checked_add(1)
                        .ok_or(WalletError::Limit)?;
                }
            }
            row["inclusion_height"] = at.0.into();
            row["inclusion_index"] = at.1.into();
            row["plan"] = hex::encode(plan.id).into();
            row["transaction"] = hex::encode(c.id).into();
            summary.claims.push(row);
        }
    }
    let mut linked_spends = BTreeSet::new();
    for (nf, cm, encoded, at, tx) in owner_inputs {
        let Some((source_cm, source_encoded, source_at, _)) = owner_outputs.get(&nf) else {
            return Err(WalletError::History);
        };
        if cm != *source_cm || encoded != *source_encoded || at.is_some_and(|at| at <= *source_at) {
            return Err(WalletError::History);
        }
        if at.is_some() && (!linked_spends.insert(nf) || tx != public_spends.get(&nf).copied()) {
            return Err(WalletError::History);
        }
    }
    for (nf, (_, _, _, index)) in owner_outputs {
        let spent = state
            .claim_spent_checked(nf)
            .map_err(|_| WalletError::History)?;
        let successor = public_spends.get(&nf);
        if spent != successor.is_some()
            || spent != linked_spends.contains(&nf)
            || successor.is_some_and(|tx| !seen_tx.contains(tx))
        {
            return Err(WalletError::History);
        }
        summary.claims[index]["unspent"] = (!spent).into();
        summary.claims[index]["status"] =
            (if spent { "CONSUMED_HISTORY" } else { "CURRENT" }).into();
        summary.claims[index]["successor"] = successor.map(hex::encode).into();
    }
    if public
        .iter()
        .any(|(tx, (s, _))| s.genesis_owner == owner && !seen_tx.contains(tx))
    {
        return Err(WalletError::History);
    }
    {
        audit_ordinary_inventory(
            store,
            view,
            genesis,
            completion,
            &ordinary,
            &ordinary_spends,
            &native_outputs,
            &mut owned_notes,
        )?;
    }
    let monetary = state.config().pr01_h();
    let held_penalties = state.held_penalty_outflows();
    let penalty_outflows = state.penalty_outflows();
    if monetary {
        let collected = penalty_outflows
            .values()
            .try_fold(Units::ZERO, |total, debit| total.checked_add(*debit))
            .map_err(|_| WalletError::History)?;
        if collected != state.locked_treasury() {
            return Err(WalletError::History);
        }
        summary.results.push(serde_json::json!({
            "kind":"LOCKED_TREASURY", "amount_asset_quanta":collected.get()
        }));
    }
    for pool in state.pool_ids() {
        let owned = state
            .financial_owner(pool)
            .map_err(|_| WalletError::History)?
            == owner;
        let mut cursor = state.config().initial_height - 1;
        let mut units = cec_nam::dpos::Shares::ZERO;
        let mut credits = state
            .commission_credits(pool)
            .map_err(|_| WalletError::History)?
            .values()
            .collect::<Vec<_>>();
        credits.sort_by_key(|c| c.through_height);
        for c in credits {
            if c.kind != CommissionKind::Shares
                || c.from_height != cursor.checked_add(1).ok_or(WalletError::Limit)?
                || !public_sources.contains(&c.identity)
                || (owned && !seen_share.contains(&(pool, c.identity)))
            {
                return Err(WalletError::History);
            }
            cursor = c.through_height;
            units = units
                .checked_add(c.metadata.units)
                .map_err(|_| WalletError::History)?;
        }
        let mut predecessor = 0u64;
        let mut pending_q = Units::ZERO;
        let mut realized_q = cec_nam::dpos::Shares::ZERO;
        let mut pending_count = 0;
        let mut results = state
            .reserve_results(pool)
            .map_err(|_| WalletError::History)?
            .values()
            .collect::<Vec<_>>();
        results.sort_by_key(|r| r.applied_height);
        for r in results {
            if r.predecessor != predecessor
                || !public_sources.contains(&r.source)
                || (owned && !seen_capture.contains(&r.identity))
                || (r.realized_height.is_some()
                    && (!public_sources.contains(&r.identity)
                        || (owned && !seen_realize.contains(&r.identity))))
            {
                return Err(WalletError::History);
            }
            predecessor = predecessor.checked_add(1).ok_or(WalletError::Limit)?;
            if r.realized_height.is_some() {
                realized_q = realized_q
                    .checked_add(r.amount)
                    .map_err(|_| WalletError::History)?;
            } else if r.amount != Units::ZERO {
                pending_count += 1;
                pending_q = pending_q
                    .checked_add(r.amount)
                    .map_err(|_| WalletError::History)?;
            }
            if owned {
                summary.results.push(result_summary(r));
            }
        }
        let diag = state
            .diagnostics_for(pool)
            .map_err(|_| WalletError::History)?;
        let initial = genesis
            .staking()
            .ok_or(WalletError::Network)?
            .diagnostics_for(pool)
            .map_err(|_| WalletError::History)?;
        let mut deposited_operator = 0u128;
        let mut deposited_delegation = 0u128;
        let mut funded_principal = 0u128;
        let mut unbonded = Units::ZERO;
        for (_, entry) in state
            .entry_records()
            .filter(|(_, e)| e.pending.pool == pool)
        {
            funded_principal = funded_principal
                .checked_add(u128::from(entry.pending.units.get()))
                .ok_or(WalletError::Limit)?;
            let residual = match &entry.result {
                Some(result) => {
                    if let Some(quote) = &result.quote {
                        let units = match entry.pending.role {
                            Role::SelfBond => &mut deposited_operator,
                            Role::Delegation => &mut deposited_delegation,
                        };
                        *units = units
                            .checked_add(u128::from(quote.units.get()))
                            .ok_or(WalletError::Limit)?;
                        quote.residual
                    } else {
                        entry
                            .pending
                            .units
                            .units()
                            .map_err(|_| WalletError::History)?
                    }
                }
                None => entry
                    .pending
                    .units
                    .units()
                    .map_err(|_| WalletError::History)?,
            };
            if entry.refunded_height.is_none() {
                unbonded = unbonded
                    .checked_add(residual)
                    .map_err(|_| WalletError::History)?;
            }
        }
        let exited_operator = operator_exited.get(&pool).copied().unwrap_or(0);
        let exited_delegation = delegation_exited.get(&pool).copied().unwrap_or(0);
        if u128::from(initial.operator_units.get())
            .checked_add(u128::from(diag.commission_units.get()))
            .and_then(|units| units.checked_add(deposited_operator))
            .and_then(|units| units.checked_sub(exited_operator))
            .ok_or(WalletError::Limit)?
            != u128::from(diag.operator_units.get())
            || exited_operator != diag.effective_operator_exited_units
            || u128::from(initial.delegator_units.get())
                .checked_add(deposited_delegation)
                .and_then(|units| units.checked_add(moved_in.get(&pool).copied().unwrap_or(0)))
                .and_then(|units| units.checked_sub(moved_out.get(&pool).copied().unwrap_or(0)))
                .and_then(|units| units.checked_sub(exited_delegation))
                .ok_or(WalletError::Limit)?
                != u128::from(diag.delegator_units.get())
            || diag.funded_deposits != funded_principal
            || diag.unbonded != unbonded
            || units != diag.commission_materialized_units
            || pending_q != diag.commission_pending_reserve
            || realized_q != diag.commission_materialized_reserve
            || pending_count > 1
            || diag.paid_native != paid_quanta.get(&pool).copied().unwrap_or(0)
            || u128::from(pending_q.get())
                .checked_add(u128::from(realized_q.get()))
                .and_then(|q| q.checked_add(exit_held.get(&pool).copied().unwrap_or(0)))
                .and_then(|q| q.checked_add(refunded_assets.get(&pool).copied().unwrap_or(0)))
                .ok_or(WalletError::Limit)?
                != u128::from(diag.held_reserve.get())
                    .checked_add(paid_quanta.get(&pool).copied().unwrap_or(0))
                    .and_then(|q| {
                        q.checked_add(u128::from(
                            held_penalties
                                .get(&pool)
                                .copied()
                                .unwrap_or(Units::ZERO)
                                .get(),
                        ))
                    })
                    .ok_or(WalletError::Limit)?
        {
            return Err(WalletError::History);
        }
        let outstanding = diag
            .commission_units
            .checked_sub(units)
            .map_err(|_| WalletError::History)?;
        if matches!(domain, Domain::Shares)
            && (pending_q != Units::ZERO || realized_q != Units::ZERO)
        {
            return Err(WalletError::History);
        }
        summary.pools.push(serde_json::json!({"pool":hex::encode(pool),"owned":owned,"cursor":cursor,
            "claimed_units":lifetime_value(units.get()),"minted_units":lifetime_value(diag.commission_units.get()),"unmaterialized_units":lifetime_value(outstanding.get()),
            "funded_principal_asset_quanta":lifetime_value(funded_principal),"unbonded_asset_quanta":unbonded.get(),
            "funded_operator_share_units":lifetime_value(deposited_operator),"funded_delegation_share_units":lifetime_value(deposited_delegation),
            "initial_operator_units":lifetime_value(initial.operator_units.get()),"effectively_exited_operator_units":lifetime_value(exited_operator),"current_operator_units":lifetime_value(diag.operator_units.get()),
            "initial_delegation_units":lifetime_value(initial.delegator_units.get()),"effectively_exited_delegation_units":lifetime_value(exited_delegation),"current_delegation_units":lifetime_value(diag.delegator_units.get()),
            "moved_out_share_units":lifetime_value(moved_out.get(&pool).copied().unwrap_or(0)),"moved_in_share_units":lifetime_value(moved_in.get(&pool).copied().unwrap_or(0)),
            "pending_asset_quanta":pending_q.get(),"realized_asset_quanta":lifetime_value(realized_q.get()),"exit_held_asset_quanta":lifetime_value(exit_held.get(&pool).copied().unwrap_or(0)),"held_asset_quanta":diag.held_reserve.get(),"paid_asset_quanta":lifetime_value(diag.paid_native)}));
        if monetary {
            let row = summary.pools.last_mut().ok_or(WalletError::History)?;
            row.as_object_mut()
                .ok_or(WalletError::History)?
                .remove("exit_held_asset_quanta");
            row["original_exit_inflow_asset_quanta"] =
                lifetime_value(exit_held.get(&pool).copied().unwrap_or(0));
            row["held_penalty_outflow_asset_quanta"] = held_penalties
                .get(&pool)
                .copied()
                .unwrap_or(Units::ZERO)
                .get()
                .into();
            row["penalty_outflow_asset_quanta"] = penalty_outflows
                .get(&pool)
                .copied()
                .unwrap_or(Units::ZERO)
                .get()
                .into();
            if let Some(assessment) = state.monetary_assessment(pool) {
                row["monetary_assessment"] = serde_json::json!({
                    "basis_asset_quanta":assessment.basis.get(),
                    "nominal_asset_quanta":assessment.nominal.get(),
                    "collected_asset_quanta":assessment.collected.get(),
                    "debt_asset_quanta":assessment.debt.get()
                });
            }
        }
    }
    summary.claims.sort_by_key(|r| {
        (
            r["pool"].as_str().unwrap_or("").to_owned(),
            r["through_height"].as_u64(),
        )
    });
    #[cfg(test)]
    for statement in b04_companion_statements {
        b04_core_dispatch_companion(store, d, &statement)?;
    }
    if monetary && projection == Projection::Restricted {
        use crate::restricted_holdings::{EconomicValue, RestrictedPosition, StakingHoldings};
        let mut holdings = StakingHoldings {
            positions: Vec::new(),
            spent_claims: 0,
        };
        for (nf, class, assets) in restricted_claims {
            if state
                .claim_spent_checked(nf)
                .map_err(|_| WalletError::History)?
            {
                holdings.spent_claims = holdings
                    .spent_claims
                    .checked_add(1)
                    .ok_or(WalletError::Limit)?;
                continue;
            }
            if holdings.positions.len() >= crate::restricted_holdings::MAX_RESTRICTED_POSITIONS {
                return Err(WalletError::Limit);
            }
            holdings.positions.push(RestrictedPosition {
                class,
                value: EconomicValue::from_units(assets.ok_or(WalletError::History)?),
                locked: store.dpos_claim_locked(&nf)?,
            });
        }
        summary.restricted = Some(holdings);
    }
    Ok(summary)
}

/// Read-only owning projection. Unsupported valuation is distinct from a verified
/// empty inventory; corruption in a supported source remains a hard refusal.
pub(crate) fn collect_staking_holdings(
    store: &mut WalletStore,
    view: &mut impl DposRecoveryView,
    genesis: &cec_ledger::Ledger,
) -> Result<Option<crate::restricted_holdings::StakingHoldings>> {
    if !supports(genesis.descriptor())
        || !genesis
            .staking()
            .is_some_and(|state| state.config().pr01_h())
    {
        return Ok(None);
    }
    Ok(audit_commission_inventory_inner(
        store,
        view,
        genesis,
        InventoryCompletion::Retain,
        Projection::Restricted,
    )?
    .restricted)
}

/// Selected stopped-owner staking DATA. The shared owning audit still checks all
/// applicable private history and public holdings before yielding bounded rows.
pub(crate) fn collect_staking_inventory(
    store: &mut WalletStore,
    view: &mut cec_abci::client_trust::StoppedStakingInventory<'_>,
    genesis: &cec_ledger::Ledger,
) -> Result<Option<StakingInventory>> {
    let descriptor = genesis.descriptor();
    if (!descriptor.dpos_b10_retained_frontier_local() && !supports(descriptor))
        || !genesis
            .staking()
            .is_some_and(|state| state.config().pr01_h())
    {
        return Ok(None);
    }
    let signed_seconds = view
        .consensus_time()
        .and_then(|time| u128::try_from(time.seconds).ok());
    let mut inventory = audit_commission_inventory_inner(
        store,
        view,
        genesis,
        InventoryCompletion::Retain,
        Projection::Staking { signed_seconds },
    )?
    .staking
    .ok_or(WalletError::History)?;
    inventory
        .positions
        .sort_unstable_by_key(|position| position.id);
    if inventory
        .positions
        .windows(2)
        .any(|pair| pair[0].id == pair[1].id)
    {
        return Err(WalletError::History);
    }
    Ok(Some(inventory))
}

/// Complete selected-owner RequestExit census at a verified native cut.
/// The calling session still owns admission checks, fee funding and approval.
pub(crate) fn collect_staking_action_census(
    store: &mut WalletStore,
    view: &mut cec_abci::incremental::VerifiedIncremental,
    genesis: &cec_ledger::Ledger,
) -> Result<StakingActionCensus> {
    let descriptor = genesis.descriptor();
    if !descriptor.dpos_s01_candidate()
        || !descriptor.dpos_b10_retained_frontier_local()
        || !descriptor.network_admission_allowed()
        || !genesis.staking().is_some_and(|state| state.config().pr01_h())
        || view.context() != genesis.context()
        || view.genesis_hash() != genesis.genesis_hash()
        || view.network_descriptor().bytes() != descriptor.bytes()
    {
        return Err(WalletError::Network);
    }
    let cut = StakingActionCut {
        height: view.height(),
        state_hash: view.state_hash(),
        note_root: view.root(),
        selection: view.selection_hash(),
    };
    store.check_joint_selection(cut.selection)?;
    let actions = audit_commission_inventory_inner(
        store,
        view,
        genesis,
        InventoryCompletion::Retain,
        Projection::StakingAction,
    )?
    .staking_actions
    .ok_or(WalletError::History)?;
    store.check_joint_selection(cut.selection)?;
    Ok(actions.finish(cut))
}

type OrdinaryHistory = BTreeMap<Id, (cec_nam::operation::Candidate, (u64, u32), Vec<u8>)>;
type NativeOutputs = BTreeMap<Id, (Id, u16, u64, u64)>;
type OwnedNotes = BTreeMap<Id, (NamNoteData, pndr_import::ImportAssociation)>;

/// This component join reuses the ordinary wallet's retained intent/outbox,
/// payload validator, proof verifier, note identity audit and completion state.
/// It adds no transfer arithmetic, delivery authority or writable restore port.
fn audit_ordinary_inventory(
    store: &mut WalletStore,
    view: &mut impl DposRecoveryView,
    genesis: &cec_ledger::Ledger,
    completion: InventoryCompletion,
    public: &OrdinaryHistory,
    public_spends: &BTreeMap<Id, Id>,
    native_outputs: &NativeOutputs,
    owned: &mut OwnedNotes,
) -> Result<()> {
    if genesis.descriptor().dpos_s06_local()
        || genesis.descriptor().dpos_b04_local()
        || genesis.descriptor().swaps_s18_local()
    {
        return audit_native_ordinary_inventory(
            store,
            view,
            genesis,
            completion,
            public,
            public_spends,
            native_outputs,
            owned,
        );
    }
    let metadata = store.metadata()?.clone();
    if metadata.seed_only_guard || metadata.contradiction_guard {
        return Err(WalletError::RecoveryGuarded);
    }
    // The ordinary importer owns sequence, key-ring and progress closure. A
    // self-recipient is still a recipient: its accepted delivery must also join
    // the retained sender frame below, independently of sender completion.
    audit_joint_deliveries(store)?;
    let progress = store.pndr_progress()?;
    let mut self_deliveries = BTreeSet::new();
    let secret = crate::nam_spending_secret(&*store.seed_copy()?)?;
    let owner = cec_nam::note::FieldBytes::from_field(
        cec_nam::note::owner(secret.field()).map_err(|_| WalletError::Crypto)?,
    );
    let d = genesis.descriptor();
    let verifier = cec_nam::proof::Verifier::new(d.nam_context().clone(), d.nam_artifacts())
        .map_err(|_| WalletError::Artifact)?;
    let mut commands = BTreeSet::new();
    let mut operations = BTreeMap::new();
    let mut expected_locks = BTreeSet::new();
    let mut pending_count = 0u64;
    let mut claim_funding = BTreeMap::new();
    let mut all_claim_funding = Vec::new();
    let mut plans = PlanPages::new(store)?;
    while let Some(plan) = plans.next(store)? {
        let status = store.dpos_status(&plan.id)?;
        all_claim_funding.extend(plan.funding.iter().copied());
        if status.confirmed.is_none() {
            expected_locks.extend(plan.funding.iter().copied());
        }
        if let Some(tx) = status.tx {
            claim_funding.insert(tx, plan.funding.clone());
        }
    }
    // Genuine own liquid genesis notes are independently authenticated funding,
    // never claim-unit projections or caller-supplied balances.
    for index in 0..genesis.tree_size() {
        let opening = d
            .nam_genesis()
            .opening(usize::try_from(index).map_err(|_| WalletError::Limit)?)
            .map_err(|_| WalletError::History)?;
        if opening.owner != owner {
            continue;
        }
        let nf = opening
            .nullifier(secret.field())
            .map_err(|_| WalletError::Note)?
            .bytes();
        let Some(note) = store.nam_note(&nf)? else {
            continue;
        };
        let association = store.pndr_association(&nf)?.ok_or(WalletError::Note)?;
        if note.origin != genesis.genesis_hash()
            || note.position != index
            || note.opening()? != opening
            || association.tid != genesis.genesis_hash()
            || association.position != index
            || association.accepted_height != 0
            || association.accepted_state != genesis.state_hash()
        {
            return Err(WalletError::History);
        }
        if owned.insert(nf, (note, association)).is_some() {
            return Err(WalletError::History);
        }
    }
    let mut after = None;
    loop {
        let page = store.engine.prefix(
            b"p/nam-send-request/",
            after.as_ref(),
            32,
            crate::indexed_store::MAX_PAGE_BYTES,
        )?;
        for (row_key, raw) in page.rows {
            let request: pndr_send_store::SendRequestData = decode(&raw)?;
            if row_key != key(b"p/nam-send-request/", &request.command)
                || request.kind()? != cec_nam::operation::Kind::Transfer
                || !commands.insert(request.command)
            {
                return Err(WalletError::History);
            }
            let intent = store.intent_data(&request.command)?;
            let Some(outbox) = store.pndr_outbox(&request.command)? else {
                if completion == InventoryCompletion::Complete {
                    return Err(WalletError::RecoveryGuarded);
                }
                pending_count = pending_count.checked_add(1).ok_or(WalletError::Limit)?;
                expected_locks.extend(intent.inputs.iter().copied());
                continue;
            };
            let checked = verifier
                .verify(&outbox.bytes)
                .map_err(|_| WalletError::Crypto)?;
            let op = store.operation(&outbox.tx)?.ok_or(WalletError::History)?;
            if checked.identity() != outbox.tx
                || checked.body().kind != cec_nam::operation::Kind::Transfer
                || checked.body().context != *d.nam_context()
                || !view.accepted_root(&checked.body().root.bytes())?
                || op.owned_real_inputs != intent.inputs
                || op.candidate_scope
                    != checked
                        .body()
                        .nullifiers
                        .iter()
                        .map(|n| n.bytes())
                        .collect::<Vec<_>>()
                || !store.blob_equals(&op.bytes, &outbox.bytes)?
                || operations
                    .insert(outbox.tx, op.owned_real_inputs.clone())
                    .is_some()
            {
                return Err(WalletError::History);
            }
            let status = store.state_data(&outbox.tx)?.ok_or(WalletError::History)?;
            let actual = view.applied(&outbox.tx)?;
            if let Some(at) = actual {
                if public
                    .get(&outbox.tx)
                    .is_none_or(|(_, public_at, bytes)| *public_at != at || *bytes != outbox.bytes)
                {
                    return Err(WalletError::History);
                }
            }
            if status.state != CurrentState::Checkpointed {
                if completion == InventoryCompletion::Complete {
                    return Err(WalletError::RecoveryGuarded);
                }
                pending_count = pending_count.checked_add(1).ok_or(WalletError::Limit)?;
                expected_locks.extend(intent.inputs.iter().copied());
                continue;
            }
            let at = actual.ok_or(WalletError::History)?;
            for retained in &outbox.outputs {
                let payload = cec_nam::private::Payload::decode(&retained.payload)
                    .map_err(|_| WalletError::Artifact)?;
                if payload.opening.owner != owner {
                    continue;
                }
                if !matches!(retained.role, 1 | 2) || payload.opening.asset != cec_nam::note::NATIVE
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                let cm = payload
                    .opening
                    .commitment()
                    .map_err(|_| WalletError::Note)?
                    .bytes();
                let nf = payload
                    .opening
                    .nullifier(secret.field())
                    .map_err(|_| WalletError::Note)?
                    .bytes();
                let (origin, index, position, height) =
                    native_outputs.get(&cm).ok_or(WalletError::History)?;
                if *origin != outbox.tx || *index != payload.output_index || *height != at.0 {
                    return Err(WalletError::History);
                }
                let note = NamNoteData {
                    origin: outbox.tx,
                    output_index: *index,
                    nullifier: nf,
                    commitment: cm,
                    opening: payload
                        .opening
                        .encode()
                        .map_err(|_| WalletError::Note)?
                        .to_vec(),
                    internal: retained.role == 2,
                    position: *position,
                };
                let association = pndr_import::ImportAssociation {
                    request: None,
                    network: metadata.network,
                    genesis: genesis.genesis_hash(),
                    profile: metadata.profile,
                    tid: outbox.tx,
                    output_index: *index,
                    commitment: cm,
                    nullifier: nf,
                    position: *position,
                    accepted_height: at.0,
                    accepted_state: view.state_hash_at(at.0)?,
                };
                if retained.role == 1 {
                    let leg = request
                        .legs
                        .get(retained.leg.ok_or(WalletError::Artifact)?)
                        .ok_or(WalletError::Artifact)?;
                    let frame = store
                        .pndr_frame(
                            &request.command,
                            usize::from(payload.output_index),
                            cec_crypto::pndr_nd1::Purpose::Delivery,
                        )?
                        .ok_or(WalletError::Artifact)?;
                    let sequence = store
                        .pndr_find_delivery(&frame)?
                        .ok_or(WalletError::History)?;
                    let delivered = store.pndr_delivery(sequence)?;
                    let imported = store.pndr_delivery_state(sequence)?;
                    let context = cec_crypto::pndr_nd1::Context::decode(&leg.recipient.context)
                        .map_err(|_| WalletError::Artifact)?;
                    if context.role() != 1
                        || delivered.frame != frame
                        || imported.disposition != pndr_import::ImportDisposition::Imported
                        || imported.nullifier != Some(nf)
                        || imported.next_payment
                            != store
                                .payment_position(&outbox.tx)?
                                .ok_or(WalletError::History)?
                                .global_index
                        || !store.pndr_ring()?.iter().any(|grant| {
                            grant.context == leg.recipient.context
                                && grant.seed.is_some()
                                && grant.recipient == owner.bytes()
                                && grant.delivery_key == payload.association.delivery_key
                                && grant.recovery_key == payload.association.recovery_key
                        })
                        || !self_deliveries.insert(sequence)
                    {
                        return Err(WalletError::History);
                    }
                }
                if owned.insert(nf, (note, association)).is_some() {
                    return Err(WalletError::History);
                }
            }
        }
        after = page.next;
        if after.is_none() {
            break;
        }
    }
    // This closed component admits only the fully joined self-recipient
    // deliveries above. Unexplained, pending or extra delivery records do not
    // become an archive success merely because an owned opening exists.
    if progress.delivered != self_deliveries.len() as u64
        || progress.completed != progress.delivered
        || (1..=progress.delivered).any(|sequence| !self_deliveries.contains(&sequence))
    {
        return Err(WalletError::RecoveryGuarded);
    }
    if metadata.intent_count != commands.len() as u64
        || metadata.operation_count != operations.len() as u64
        || u64::from(metadata.active_ordinary) != pending_count
    {
        return Err(WalletError::History);
    }
    // Every retained note is an exact payout, sender change or authenticated
    // self-recipient output. No foreign opening is required or added.
    let mut expected_rows = BTreeMap::new();
    for (nf, (note, association)) in owned.iter() {
        if view.commitment(note.position)? != note.commitment
            || store.nam_note(nf)?.as_ref() != Some(note)
            || store.pndr_association(nf)?.as_ref() != Some(association)
        {
            return Err(WalletError::Note);
        }
        if let Some(tx) = view.spend(nf)? {
            if public_spends.get(nf) != Some(&tx)
                || !operations
                    .get(&tx)
                    .or_else(|| claim_funding.get(&tx))
                    .is_some_and(|inputs| inputs.contains(nf))
                || (note.origin != genesis.genesis_hash()
                    && view.applied(&tx)?.ok_or(WalletError::History)?
                        <= view.applied(&note.origin)?.ok_or(WalletError::History)?)
            {
                return Err(WalletError::History);
            }
        } else if public_spends.contains_key(nf) {
            return Err(WalletError::History);
        }
        expected_rows.insert(key(b"p/nam-note/", nf), encode(note)?);
        expected_rows.insert(key(b"p/nam-commitment/", &note.commitment), encode(nf)?);
        expected_rows.insert(key(b"p/nam-note-association/", nf), encode(association)?);
        expected_rows.insert(
            sequence_key(b"p/nam-note-position/", note.position),
            encode(nf)?,
        );
    }
    // Private inputs cannot introduce an independently funded or orphaned note.
    for inputs in operations.values().chain(claim_funding.values()) {
        if inputs.iter().any(|nf| !owned.contains_key(nf)) {
            return Err(WalletError::History);
        }
    }
    if all_claim_funding.iter().any(|nf| !owned.contains_key(nf)) {
        return Err(WalletError::History);
    }
    for prefix in [b"p/nam-note".as_slice(), b"p/nam-commitment/"] {
        exact_rows(store, prefix, &expected_rows)?;
    }
    let mut expected_ids = BTreeMap::new();
    for command in &commands {
        expected_ids.insert(key(b"p/intent/", command), ());
    }
    exact_keys(store, b"p/intent/", &expected_ids)?;
    for tx in operations.keys() {
        expected_ids.insert(key(b"p/op/", tx), ());
        expected_ids.insert(current_key(b"state/", tx)?.as_bytes().to_vec(), ());
    }
    exact_keys(store, b"p/op/", &expected_ids)?;
    exact_keys(
        store,
        CurrentIndexKey::new(b"state/")?.as_bytes(),
        &expected_ids,
    )?;
    // The normal receipt decoder owns certificate authentication, resolving
    // explicit tags against the same retained staking history as execution.
    // Receipts cannot introduce another candidate or an unknown input scope.
    let state = view.staking()?.ok_or(WalletError::Network)?;
    let mut receipt_keys = BTreeMap::new();
    let mut receipt_final = BTreeMap::new();
    let mut cursor = None;
    loop {
        let page = store.history(HistoryKind::Receipts, cursor.as_ref(), 32)?;
        for item in page.items {
            let HistoryItem::Receipt(record) = item else {
                return Err(WalletError::Artifact);
            };
            if !operations.contains_key(&record.tx) {
                return Err(WalletError::History);
            }
            let op = store.operation(&record.tx)?.ok_or(WalletError::History)?;
            let mut bytes = Zeroizing::new(Vec::new());
            store.stream_blob(&record.bytes, &mut *bytes)?;
            let authority_height = view
                .applied(&record.tx)?
                .map(|at| at.0)
                .unwrap_or(state.height().checked_add(1).ok_or(WalletError::Limit)?);
            let baseline = cec_ledger::cec_roster(d, Some(&state), authority_height)
                .map_err(|_| WalletError::Receipt)?;
            let receipt = cec_core::certificate::Receipt::decode_selected_resolved(
                &bytes,
                &genesis.context(),
                &baseline,
                d.limits().max_transaction_bytes,
                d.receipt_profile(),
                |tag| {
                    if tag.effective_height > authority_height {
                        return Err(cec_core::Error::InvalidCertificate);
                    }
                    let roster = cec_ledger::cec_roster(d, Some(&state), tag.effective_height)
                        .map_err(|_| cec_core::Error::InvalidCertificate)?;
                    if roster.authority_tag() != Some(tag) {
                        return Err(cec_core::Error::InvalidCertificate);
                    }
                    Ok(roster)
                },
            )
            .map_err(|_| WalletError::Receipt)?;
            if record.candidate_scope != op.candidate_scope
                || !store.blob_equals(&op.bytes, receipt.payment)?
            {
                return Err(WalletError::History);
            }
            receipt_keys.insert(key(b"p/receipt/", &record.tx), ());
            for nf in &record.candidate_scope {
                if receipt_final
                    .insert(
                        current_key(b"receipt-final/", nf)?.as_bytes().to_vec(),
                        encode(&record.tx)?,
                    )
                    .is_some()
                {
                    return Err(WalletError::History);
                }
            }
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    if receipt_keys.len() as u64 != metadata.receipt_count {
        return Err(WalletError::History);
    }
    exact_keys(store, b"p/receipt/", &receipt_keys)?;
    exact_rows(
        store,
        CurrentIndexKey::new(b"receipt-final/")?.as_bytes(),
        &receipt_final,
    )?;
    for nf in expected_locks {
        if !owned.contains_key(&nf) {
            return Err(WalletError::History);
        }
        expected_ids.insert(current_key(b"lock/", &nf)?.as_bytes().to_vec(), ());
    }
    exact_keys(
        store,
        CurrentIndexKey::new(b"lock/")?.as_bytes(),
        &expected_ids,
    )?;
    let mut outboxes = BTreeMap::new();
    for command in &commands {
        outboxes.insert(key(b"p/nam-send-outbox/", command), ());
    }
    // An uncertain request may not yet have an outbox or frames. Required
    // completed self-delivery joins were checked above; refuse orphan rows too.
    known_keys(store, b"p/nam-send-outbox/", &outboxes)?;
    audit_sender_frame_inventory(store, &commands)?;
    for prefix in [
        b"p/note".as_slice(),
        b"p/swap-",
        b"p/s25-workflow/",
        b"p/child/",
        b"p/invalidation/",
        b"p/terminal-",
        b"p/native-control-event/",
    ] {
        exact_keys(store, prefix, &BTreeMap::new())?;
    }
    Ok(())
}

pub(crate) fn audit_sender_frame_inventory(
    store: &mut WalletStore,
    commands: &BTreeSet<Id>,
) -> Result<()> {
    use cec_crypto::pndr_nd1::Purpose;
    let mut frames = BTreeMap::new();
    for command in commands {
        if let Some(outbox) = store.pndr_outbox(command)? {
            for output in 0..outbox.outputs.len() {
                for purpose in [Purpose::Delivery, Purpose::Recovery] {
                    // Use the maintained codec and validate every existing
                    // frame; absence during preparation remains permitted.
                    store.pndr_frame(command, output, purpose)?;
                    frames.insert(pndr_send_store::frame_key(command, output, purpose)?, ());
                }
            }
        }
    }
    known_keys(store, b"p/nam-send-frames/", &frames)?;
    Ok(())
}

fn native_inventory_kind(d: &NetworkDescriptor, kind: &cec_nam::operation::Kind) -> bool {
    use cec_nam::operation::Kind;
    *kind == Kind::Transfer
        || ((d.dpos_s06_local() || d.dpos_b04_local() || d.swaps_s18_local())
            && matches!(kind, Kind::FeeContribution { .. }))
        || (d.swaps_s18_local() && matches!(kind, Kind::Swap { .. }))
}

/// Native S06, B04 and exact S18 use maintained PNDR domain audits and a monetary
/// association join against the same authenticated replay. It admits current
/// recipient intake and conditional obligations without the component fixture's
/// zero-delivery/own-change grammar. Neither private rows nor this audit create
/// discovery, inclusion, current spendability or writer authority.
fn audit_native_ordinary_inventory(
    store: &mut WalletStore,
    view: &mut impl DposRecoveryView,
    genesis: &cec_ledger::Ledger,
    completion: InventoryCompletion,
    public: &OrdinaryHistory,
    public_spends: &BTreeMap<Id, Id>,
    native_outputs: &NativeOutputs,
    claim_notes: &mut OwnedNotes,
) -> Result<()> {
    if !(genesis.descriptor().dpos_s06_local()
        || genesis.descriptor().dpos_b04_local()
        || genesis.descriptor().swaps_s18_local())
    {
        return Err(WalletError::Network);
    }
    audit_conditional_send_history(store, view)?;
    let metadata = store.metadata()?.clone();
    if metadata.seed_only_guard || metadata.contradiction_guard {
        return Err(WalletError::RecoveryGuarded);
    }
    let secret = crate::nam_spending_secret(&*store.seed_copy()?)?;
    let owner = cec_nam::note::FieldBytes::from_field(
        cec_nam::note::owner(secret.field()).map_err(|_| WalletError::Crypto)?,
    );
    let d = genesis.descriptor();
    let verifier = crate::wallet_v2::native_verifier(d)?;
    let mut operations = BTreeMap::new();
    let mut pending_inputs = BTreeSet::new();
    let mut claims = BTreeMap::new();
    let mut after = None;
    loop {
        let notes = store.nam_notes(after, 32)?;
        for note in &notes {
            let opening = note.opening()?;
            let association = store
                .pndr_association(&note.nullifier)?
                .ok_or(WalletError::Note)?;
            if let Some((candidate, _, _)) = public.get(&note.origin) {
                crate::wallet_v2::require_ordinary_native_output(
                    &candidate.body,
                    usize::from(note.output_index),
                )?;
            }
            if opening.owner != owner
                || opening
                    .nullifier(secret.field())
                    .map_err(|_| WalletError::Note)?
                    .bytes()
                    != note.nullifier
                || view.commitment(note.position)? != note.commitment
                || association.nullifier != note.nullifier
                || association.commitment != note.commitment
                || association.position != note.position
                || association.tid != note.origin
                || association.output_index != note.output_index
                || association.network != metadata.network
                || association.genesis != genesis.genesis_hash()
                || association.profile != metadata.profile
            {
                return Err(WalletError::Note);
            }
            let accepted_state = if note.origin == genesis.genesis_hash() {
                if note.internal
                    || usize::from(note.output_index) != note.position as usize
                    || association.accepted_height != 0
                    || d.nam_genesis()
                        .opening(note.position as usize)
                        .map_err(|_| WalletError::Note)?
                        != opening
                {
                    return Err(WalletError::Note);
                }
                genesis.state_hash()
            } else {
                let (origin, index, position, height) = native_outputs
                    .get(&note.commitment)
                    .ok_or(WalletError::History)?;
                if *origin != note.origin
                    || *index != note.output_index
                    || *position != note.position
                    || association.accepted_height != *height
                {
                    return Err(WalletError::Note);
                }
                view.state_hash_at(*height)?
            };
            if accepted_state != association.accepted_state {
                return Err(WalletError::History);
            }
            if let Some((expected_note, expected_association)) = claim_notes.get(&note.nullifier) {
                if expected_note != note || expected_association != &association {
                    return Err(WalletError::History);
                }
            }
            if claims
                .insert(note.nullifier, (note.clone(), association))
                .is_some()
            {
                return Err(WalletError::Note);
            }
        }
        if notes.len() < 32 {
            break;
        }
        after = notes.last().map(|note| note.nullifier);
    }
    // Confirmed claim payouts/change are mandatory even when ordinary delivery
    // discovery has not produced any additional note rows.
    if claim_notes.keys().any(|nf| !claims.contains_key(nf)) {
        return Err(WalletError::Note);
    }
    let mut cursor = None;
    loop {
        let page = store.history(HistoryKind::Operations, cursor.as_ref(), 32)?;
        for item in page.items {
            let HistoryItem::Operation(op) = item else {
                return Err(WalletError::Artifact);
            };
            let mut bytes = Zeroizing::new(Vec::new());
            store.stream_blob(&op.bytes, &mut *bytes)?;
            let candidate =
                cec_nam::operation::Candidate::decode(&bytes).map_err(|_| WalletError::Artifact)?;
            let actual = view.applied(&op.tx)?;
            if !native_inventory_kind(d, &candidate.body.kind)
                || candidate.identity().map_err(|_| WalletError::Artifact)? != op.tx
                || candidate.body.context != *d.nam_context()
                || candidate
                    .body
                    .nullifiers
                    .iter()
                    .map(|nf| nf.bytes())
                    .collect::<Vec<_>>()
                    != op.candidate_scope
                || !view.accepted_root(&candidate.body.root.bytes())?
                || operations
                    .insert(op.tx, op.owned_real_inputs.clone())
                    .is_some()
            {
                return Err(WalletError::History);
            }
            if let Some(at) = actual {
                if public
                    .get(&op.tx)
                    .is_none_or(|(_, public_at, raw)| *public_at != at || *raw != *bytes)
                {
                    return Err(WalletError::History);
                }
            } else {
                verifier.verify(&bytes).map_err(|_| WalletError::Crypto)?;
            }
            let status = store.state_data(&op.tx)?.ok_or(WalletError::History)?;
            if status.state == CurrentState::Checkpointed && actual.is_none() {
                return Err(WalletError::History);
            }
            if completion == InventoryCompletion::Complete
                && !matches!(
                    status.state,
                    CurrentState::Checkpointed | CurrentState::ConditionalRetired
                )
            {
                return Err(WalletError::RecoveryGuarded);
            }
            for nf in &op.owned_real_inputs {
                if !claims.contains_key(nf) || !op.candidate_scope.contains(nf) {
                    return Err(WalletError::Note);
                }
                if !matches!(
                    status.state,
                    CurrentState::Checkpointed | CurrentState::ConditionalRetired
                ) {
                    if store
                        .lock_data(nf)?
                        .is_none_or(|lock| lock.original != op.tx)
                    {
                        return Err(WalletError::RecoveryGuarded);
                    }
                    pending_inputs.insert(*nf);
                }
            }
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    // Normal send audit owns exact intent/outbox/frame/private-output bindings;
    // this join owns inclusion or retention of those same immutable bytes.
    for command in store.pndr_send_commands(256)? {
        let intent = store.intent_data(&command)?;
        let Some(outbox) = store.pndr_outbox(&command)? else {
            if completion == InventoryCompletion::Complete
                && !store.prepared_conditional_retired_binding(command)?
            {
                return Err(WalletError::RecoveryGuarded);
            }
            for nf in intent.inputs {
                if !claims.contains_key(&nf) {
                    return Err(WalletError::Note);
                }
                if !store.prepared_conditional_retired_binding(command)? {
                    pending_inputs.insert(nf);
                }
            }
            continue;
        };
        if operations.get(&outbox.tx) != Some(&intent.inputs) {
            return Err(WalletError::History);
        }
        if store
            .state_data(&outbox.tx)?
            .is_some_and(|status| status.state == CurrentState::Checkpointed)
        {
            for output in &outbox.outputs {
                let payload = cec_nam::private::Payload::decode(&output.payload)
                    .map_err(|_| WalletError::Artifact)?;
                if payload.opening.owner != owner {
                    continue;
                }
                let nf = payload
                    .opening
                    .nullifier(secret.field())
                    .map_err(|_| WalletError::Note)?
                    .bytes();
                let (note, _) = claims.get(&nf).ok_or(WalletError::Note)?;
                if note.origin != outbox.tx
                    || note.output_index != payload.output_index
                    || note.opening()? != payload.opening
                {
                    return Err(WalletError::Note);
                }
            }
        }
    }
    let mut funded = BTreeMap::new();
    let mut plans = PlanPages::new(store)?;
    while let Some(plan) = plans.next(store)? {
        let status = store.dpos_status(&plan.id)?;
        for nf in &plan.funding {
            if !claims.contains_key(nf) {
                return Err(WalletError::Note);
            }
        }
        if status.confirmed.is_none() {
            pending_inputs.extend(plan.funding.iter().copied());
        }
        if let Some(tx) = status.tx {
            funded.insert(tx, plan.funding.clone());
        }
    }
    let mut receipt_keys = BTreeMap::new();
    let mut receipt_final = BTreeMap::new();
    let state = view.staking()?.ok_or(WalletError::Network)?;
    let mut cursor = None;
    loop {
        let page = store.history(HistoryKind::Receipts, cursor.as_ref(), 32)?;
        for item in page.items {
            let HistoryItem::Receipt(record) = item else {
                return Err(WalletError::Artifact);
            };
            if !operations.contains_key(&record.tx) {
                return Err(WalletError::History);
            }
            let op = store.operation(&record.tx)?.ok_or(WalletError::History)?;
            let mut bytes = Zeroizing::new(Vec::new());
            store.stream_blob(&record.bytes, &mut *bytes)?;
            let raw = if cec_core::conditional::FeeGroup::is_group(&bytes) {
                view.verify_fee_group_evidence(&bytes)?;
                let group = cec_core::conditional::FeeGroup::decode(&bytes)
                    .map_err(|_| WalletError::Receipt)?;
                if cec_nam::operation::Candidate::decode(&group.target)
                    .map_err(|_| WalletError::Receipt)?
                    .identity()
                    .map_err(|_| WalletError::Receipt)?
                    == record.tx
                {
                    group.target
                } else {
                    group
                        .additions
                        .into_iter()
                        .find(|entry| entry.binding.contribution == record.tx)
                        .ok_or(WalletError::Receipt)?
                        .payment
                }
            } else {
                let authority_height = view
                    .applied(&record.tx)?
                    .map(|at| at.0)
                    .unwrap_or(state.height().checked_add(1).ok_or(WalletError::Limit)?);
                let baseline = cec_ledger::cec_roster(d, Some(&state), authority_height)
                    .map_err(|_| WalletError::Receipt)?;
                cec_core::certificate::Receipt::decode_selected_resolved(
                    &bytes,
                    &genesis.context(),
                    &baseline,
                    d.limits().max_transaction_bytes,
                    d.receipt_profile(),
                    |tag| {
                        if tag.effective_height > authority_height {
                            return Err(cec_core::Error::InvalidCertificate);
                        }
                        let roster = cec_ledger::cec_roster(d, Some(&state), tag.effective_height)
                            .map_err(|_| cec_core::Error::InvalidCertificate)?;
                        if roster.authority_tag() != Some(tag) {
                            return Err(cec_core::Error::InvalidCertificate);
                        }
                        Ok(roster)
                    },
                )
                .map_err(|_| WalletError::Receipt)?
                .payment
                .to_vec()
            };
            if record.candidate_scope != op.candidate_scope
                || !store.blob_equals(&op.bytes, &raw)?
            {
                return Err(WalletError::History);
            }
            receipt_keys.insert(key(b"p/receipt/", &record.tx), ());
            for nf in &record.candidate_scope {
                if receipt_final
                    .insert(
                        current_key(b"receipt-final/", nf)?.as_bytes().to_vec(),
                        encode(&record.tx)?,
                    )
                    .is_some()
                {
                    return Err(WalletError::History);
                }
            }
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    exact_keys(store, b"p/receipt/", &receipt_keys)?;
    exact_rows(
        store,
        CurrentIndexKey::new(b"receipt-final/")?.as_bytes(),
        &receipt_final,
    )?;
    for (nf, (note, _)) in &claims {
        if let Some(tx) = view.spend(nf)? {
            if public_spends.get(nf) != Some(&tx) {
                return Err(WalletError::History);
            }
            // An owner may restore a note already spent by a recorded ordinary
            // candidate or by one exact staking funding plan. Unknown winners
            // stay unsafe; a copied balance/opening cannot explain that spend.
            if !operations
                .get(&tx)
                .or_else(|| funded.get(&tx))
                .is_some_and(|inputs| inputs.contains(nf))
            {
                // Native funding proves this note owner also owns the pending
                // claim. A spent observation cannot replace its private graph,
                // including when the public deposit owner is a blinded tag.
                if !public.contains_key(&tx) {
                    return Err(WalletError::History);
                }
                let spent: OwnedSpendData = store
                    .optional(&key(b"p/nam-note-spent/", nf))?
                    .ok_or(WalletError::History)?;
                if spent.nullifier != *nf
                    || spent.spending_tx != tx
                    || view.applied(&tx)?.is_none_or(|at| at.0 != spent.height)
                    || view.state_hash_at(spent.height)? != spent.state_hash
                {
                    return Err(WalletError::History);
                }
            }
            if note.origin != genesis.genesis_hash()
                && view.applied(&tx)?.ok_or(WalletError::History)?
                    <= view.applied(&note.origin)?.ok_or(WalletError::History)?
            {
                return Err(WalletError::History);
            }
        } else if public_spends.contains_key(nf) {
            return Err(WalletError::History);
        }
    }
    let mut after = None;
    loop {
        let page = store.engine.prefix(
            b"p/nam-note-spent/",
            after.as_ref(),
            32,
            crate::indexed_store::MAX_PAGE_BYTES,
        )?;
        for (row, raw) in page.rows {
            let spent: OwnedSpendData = decode(&raw)?;
            if row != key(b"p/nam-note-spent/", &spent.nullifier)
                || !claims.contains_key(&spent.nullifier)
                || view.spend(&spent.nullifier)? != Some(spent.spending_tx)
                || view
                    .applied(&spent.spending_tx)?
                    .is_none_or(|at| at.0 != spent.height)
                || view.state_hash_at(spent.height)? != spent.state_hash
            {
                return Err(WalletError::History);
            }
        }
        after = page.next;
        if after.is_none() {
            break;
        }
    }
    // Ordinary delivery records may be nonempty; their maintained audit owns
    // sequence/progress closure. Every monetary index and lock still has an
    // exact validated native note or retained operation behind it.
    let mut expected = BTreeMap::new();
    for (nf, (note, association)) in &claims {
        expected.insert(key(b"p/nam-note/", nf), encode(note)?);
        expected.insert(key(b"p/nam-commitment/", &note.commitment), encode(nf)?);
        expected.insert(key(b"p/nam-note-association/", nf), encode(association)?);
        expected.insert(
            sequence_key(b"p/nam-note-position/", note.position),
            encode(nf)?,
        );
    }
    for prefix in [
        b"p/nam-note/".as_slice(),
        b"p/nam-commitment/",
        b"p/nam-note-association/",
        b"p/nam-note-position/",
    ] {
        exact_rows(store, prefix, &expected)?;
    }
    let mut locks = BTreeMap::new();
    for nf in pending_inputs {
        if !claims.contains_key(&nf) || store.lock_data(&nf)?.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        locks.insert(current_key(b"lock/", &nf)?.as_bytes().to_vec(), ());
    }
    exact_keys(store, CurrentIndexKey::new(b"lock/")?.as_bytes(), &locks)?;
    Ok(())
}

fn exact_rows(
    store: &mut WalletStore,
    prefix: &[u8],
    expected: &BTreeMap<Vec<u8>, Zeroizing<Vec<u8>>>,
) -> Result<()> {
    let mut after = None;
    let mut count = 0usize;
    loop {
        let page = store.engine.prefix(
            prefix,
            after.as_ref(),
            32,
            crate::indexed_store::MAX_PAGE_BYTES,
        )?;
        for (key, raw) in page.rows {
            if expected
                .get(&key)
                .is_none_or(|value| value.as_slice() != raw.as_slice())
            {
                return Err(WalletError::History);
            }
            count += 1;
        }
        after = page.next;
        if after.is_none() {
            break;
        }
    }
    if count != expected.keys().filter(|k| k.starts_with(prefix)).count() {
        return Err(WalletError::History);
    }
    Ok(())
}
fn known_keys(
    store: &mut WalletStore,
    prefix: &[u8],
    expected: &BTreeMap<Vec<u8>, ()>,
) -> Result<usize> {
    let mut after = None;
    let mut count = 0;
    loop {
        let page = store.engine.prefix(
            prefix,
            after.as_ref(),
            32,
            crate::indexed_store::MAX_PAGE_BYTES,
        )?;
        for (key, _) in page.rows {
            if !expected.contains_key(&key) {
                return Err(WalletError::History);
            }
            count += 1;
        }
        after = page.next;
        if after.is_none() {
            return Ok(count);
        }
    }
}
fn exact_keys(
    store: &mut WalletStore,
    prefix: &[u8],
    expected: &BTreeMap<Vec<u8>, ()>,
) -> Result<()> {
    if known_keys(store, prefix, expected)?
        != expected.keys().filter(|k| k.starts_with(prefix)).count()
    {
        return Err(WalletError::History);
    }
    Ok(())
}
/// Optional focused test companion over actual verified included statements.
/// No proof, context, result or private row is transplanted into B04. Existing
/// core tests own cryptography, economics and original-context archive audits;
/// the independently checked B04 loader selects the new action/inventory gates.
#[cfg(test)]
fn b04_core_dispatch_companion(
    store: &mut WalletStore,
    original: &NetworkDescriptor,
    statement: &Statement,
) -> Result<()> {
    if original.dpos_b04_local() {
        return Ok(());
    }
    let Some(selected) = crate::dpos_owner::b04_companion_descriptor() else {
        return Ok(());
    };
    crate::dpos_owner::check_b04_companion_statement(statement)?;
    if !Domain::select(selected)?.allows(statement) {
        return Err(WalletError::Network);
    }
    // Reuse the exact genuine witness/candidate/private-graph validation above;
    // retain the component import's writer guard instead of creating authority.
    let writer_guarded = store.check_native_writable().is_err();
    let role = statement
        .inputs
        .first()
        .or_else(|| statement.outputs.first().map(|(_, m)| m))
        .map(|m| m.role as u8)
        .unwrap_or(0);
    static SEEN: std::sync::Mutex<BTreeSet<(u8, u8, bool, bool, bool)>> =
        std::sync::Mutex::new(BTreeSet::new());
    if SEEN.lock().map_err(|_| WalletError::Artifact)?.insert((
        statement.action as u8,
        role,
        statement.commission_selection.is_some(),
        statement.reserve_selection.is_some(),
        writer_guarded,
    )) {
        eprintln!(
            "B04_CORE_DISPATCH_COMPANION action={:?} role={} commission={} reserve={} writer_guarded={} scope=checked_B04_gates_with_original_context_genuine_proof_private_closure;B04_native_inclusion_NOT_RUN",
            statement.action,
            role,
            statement.commission_selection.is_some(),
            statement.reserve_selection.is_some(),
            writer_guarded
        );
    }
    Ok(())
}

fn result_summary(r: &ReserveResult) -> serde_json::Value {
    serde_json::json!({"identity":hex::encode(r.identity),"source":hex::encode(r.source),"pool":hex::encode(r.pool),
        "predecessor":r.predecessor,"amount_asset_quanta":r.amount.get(),"origin":hex::encode(r.origin),"origin_height":r.origin_height,
        "applied_height":r.applied_height,"realized_height":r.realized_height,"status":if r.amount == Units::ZERO {"EMPTY"} else if r.realized_height.is_some(){"REALIZED"}else{"PENDING"}})
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_nam::{
        dpos::{CommissionSelection, Metadata, ReserveSelection, Witness},
        genesis_partition::Role,
        note::FieldBytes,
    };

    #[test]
    fn staking_action_exclusion_preserves_claim_class_and_local_lock() {
        use StakingActionExclusionReason::*;

        assert_eq!(exit_exclusion(Class::Active, Role::Delegation, false), None);
        assert_eq!(
            exit_exclusion(Class::Active, Role::Delegation, true),
            Some(LocalLock)
        );
        assert_eq!(
            exit_exclusion(Class::Active, Role::SelfBond, false),
            Some(SelfBond)
        );
        for (class, reason) in [
            (Class::PendingEntry, PendingEntry),
            (Class::Committed, PendingActivation),
            (Class::Reserved, Reserved),
            (Class::MoveReserved, Reserved),
            (Class::Exit, ExitStage),
            (Class::Resolved, ExitStage),
            (Class::Mature, ExitStage),
            (Class::EntryResidual, UnsupportedClaim),
        ] {
            assert_eq!(exit_exclusion(class, Role::Delegation, false), Some(reason));
        }
    }

    #[test]
    fn staking_action_identity_limit_refuses_duplicates_and_truncation() {
        let mut positions = StakingActionRows::default();
        positions.insert_identity([0; 32]).unwrap();
        assert!(matches!(
            positions.insert_identity([0; 32]),
            Err(WalletError::History)
        ));
        let limit = cec_core::pndr_dpos_b10_a6_binding::OWNER_ACTIVE_FRONTIER;
        for i in 1..limit {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            positions.insert_identity(id).unwrap();
        }
        assert!(matches!(
            positions.insert_identity([255; 32]),
            Err(WalletError::Limit)
        ));
    }
    #[test]
    fn closed_core_full_request_and_merge_keep_live_policies_closed() {
        // Shape/partition DATA only. The joined lifecycle owns genuine proofs,
        // authenticated accounting and both retained private predecessor joins.
        let field = |value| {
            let mut bytes = [0; 32];
            bytes[0] = value;
            FieldBytes::new(bytes).unwrap()
        };
        let secret = field(7);
        let active = Metadata {
            pool: [1; 32],
            role: Role::Delegation,
            class: Class::Active,
            units: Units::new(17).unwrap().into(),
            effective_height: 1,
            maturity_seconds: 0,
            reservation: [0; 32],
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![],
        };
        let mut request = Witness::adoption(
            [2; 32],
            [3; 32],
            [4; 32],
            secret.field(),
            active.clone(),
            [5; 32],
            secret,
        )
        .unwrap()
        .statement
        .clone();
        request.action = Action::RequestExit;
        request.inputs = vec![active.clone()];
        request.nullifiers = vec![secret];
        let mut reserved = active;
        reserved.class = Class::Reserved;
        reserved.reservation = secret.bytes();
        request.outputs = vec![(field(8), reserved.clone())];
        assert!(Domain::MixedCore.allows(&request));
        assert!(!Domain::Shares.allows(&request));
        assert!(!Domain::Reserve.allows(&request));
        request_outputs(&request).unwrap();
        let mut operator_request = request.clone();
        operator_request.inputs[0].role = Role::SelfBond;
        operator_request.outputs[0].1.role = Role::SelfBond;
        assert!(Domain::MixedCore.allows(&operator_request));
        assert!(!Domain::Shares.allows(&operator_request));
        assert!(!Domain::Reserve.allows(&operator_request));
        request_outputs(&operator_request).unwrap();
        let mut reserve = operator_request.clone();
        reserve.action = Action::RequestReserve;
        reserve.inputs[0].class = Class::BondedReserve;
        reserve.outputs[0].1.class = Class::ReserveReserved;
        assert!(Domain::MixedCore.allows(&reserve));
        assert!(!Domain::Shares.allows(&reserve));
        assert!(!Domain::Reserve.allows(&reserve));
        assert!(crate::dpos_owner::check_live_claim_actions(&reserve).is_err());
        reserve.inputs[0].role = Role::Delegation;
        reserve.outputs[0].1.role = Role::Delegation;
        assert!(!Domain::MixedCore.allows(&reserve));
        operator_request.outputs[0].1.role = Role::Delegation;
        assert!(!Domain::MixedCore.allows(&operator_request));
        let mut target = request.clone();
        target.action = Action::RequestTarget;
        target.target_atoms = Some(5);
        target.outputs[0].1.class = Class::TargetReserved;
        assert!(Domain::MixedCore.allows(&target));
        assert!(!Domain::Shares.allows(&target));
        assert!(!Domain::Reserve.allows(&target));
        target_request_outputs(&target).unwrap();
        let mut changed_lock = target.clone();
        changed_lock.outputs[0].1.units = Units::new(16).unwrap().into();
        assert!(target_request_outputs(&changed_lock).is_err());
        let mut missing_target = target.clone();
        missing_target.target_atoms = None;
        assert!(!Domain::MixedCore.allows(&missing_target));
        let mut realize = target.clone();
        realize.action = Action::RealizeTarget;
        realize.target_atoms = None;
        realize.inputs = vec![target.outputs[0].1.clone()];
        realize.outputs = vec![(field(9), request.inputs[0].clone())];
        assert!(Domain::MixedCore.allows(&realize));
        assert!(!Domain::Shares.allows(&realize));
        assert!(!Domain::Reserve.allows(&realize));
        realize.target_atoms = Some(5);
        assert!(!Domain::MixedCore.allows(&realize));
        // A later exit of the retained branch keeps target provenance until
        // redemption. Mature carry ends that lineage, as in the accountant.
        let mut redemption = request.clone();
        redemption.inputs[0].class = Class::Resolved;
        redemption.inputs[0].target_lineage = [42; 32];
        redemption.inputs[0].units = Units::new(17).unwrap().into();
        redemption.outputs[0].1 = redemption.inputs[0].clone();
        redemption.outputs[0].1.class = Class::Mature;
        redemption.outputs[0].1.target_lineage = [0; 32];
        redemption_output(&redemption).unwrap();
        let mut reduced_redemption = redemption.clone();
        reduced_redemption.outputs[0].1.units = Units::new(16).unwrap().into();
        redemption_output(&reduced_redemption).unwrap();
        reduced_redemption.outputs[0].1.units = Units::ZERO.into();
        redemption_output(&reduced_redemption).unwrap();
        let mut increased_redemption = redemption.clone();
        increased_redemption.outputs[0].1.units = Units::new(18).unwrap().into();
        assert!(redemption_output(&increased_redemption).is_err());
        let mut paid_redemption = redemption.clone();
        paid_redemption.inputs[0].units = Units::new(2 * cec_nam::dpos::Q + 17).unwrap().into();
        paid_redemption.payout_atoms = 1;
        paid_redemption.payout_commitment = Some(field(10));
        redemption_output(&paid_redemption).unwrap();
        paid_redemption.outputs[0].1.units = Units::new(cec_nam::dpos::Q).unwrap().into();
        assert!(redemption_output(&paid_redemption).is_err());
        redemption.outputs[0].1.target_lineage = [42; 32];
        assert!(redemption_output(&redemption).is_err());
        let mut duplicate = request.clone();
        duplicate.outputs.push((field(9), reserved));
        assert!(request_outputs(&duplicate).is_err());

        let mut mature = request.inputs[0].clone();
        mature.class = Class::Mature;
        mature.units = Units::new(3000).unwrap().into();
        let mut merge = request;
        merge.action = Action::Merge;
        merge.inputs = vec![mature.clone(), mature.clone()];
        merge.nullifiers = vec![secret, field(8)];
        mature.units = Units::new(1904).unwrap().into();
        merge.outputs = vec![(field(9), mature)];
        merge.payout_atoms = 1;
        merge.payout_commitment = Some(field(10));
        assert!(Domain::MixedCore.allows(&merge));
        assert!(!Domain::Shares.allows(&merge));
        assert!(!Domain::Reserve.allows(&merge));
        let mut duplicate = merge.clone();
        duplicate.nullifiers[1] = duplicate.nullifiers[0];
        assert!(!Domain::MixedCore.allows(&duplicate));
        let mut foreign_pool = merge.clone();
        foreign_pool.inputs[1].pool = [11; 32];
        assert!(!Domain::MixedCore.allows(&foreign_pool));
        for class in [Class::Active, Class::Reserved, Class::Exit, Class::Resolved] {
            let mut non_mature = merge.clone();
            non_mature.inputs[1].class = class;
            assert!(!Domain::MixedCore.allows(&non_mature));
        }
        let mut operator = merge;
        for input in &mut operator.inputs {
            input.role = Role::SelfBond;
        }
        operator.outputs[0].1.role = Role::SelfBond;
        assert!(Domain::MixedCore.allows(&operator));
        assert!(!Domain::Shares.allows(&operator));
        assert!(!Domain::Reserve.allows(&operator));
        operator.inputs[1].role = Role::Delegation;
        assert!(!Domain::MixedCore.allows(&operator));
    }

    #[test]
    fn narrow_policy_does_not_follow_the_inventory_shape() {
        let mut bytes = [0; 32];
        bytes[0] = 7;
        let secret = FieldBytes::new(bytes).unwrap();
        let metadata = Metadata {
            pool: [1; 32],
            role: Role::SelfBond,
            class: Class::Active,
            units: Units::new(17).unwrap().into(),
            effective_height: 1,
            maturity_seconds: 0,
            reservation: [0; 32],
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![],
        };
        let adoption = Witness::adoption(
            [2; 32],
            [3; 32],
            [4; 32],
            secret.field(),
            metadata,
            [5; 32],
            secret,
        )
        .unwrap();
        assert!(Domain::MixedCore.allows(&adoption.statement));
        assert!(!Domain::Shares.allows(&adoption.statement));
        assert!(!Domain::Reserve.allows(&adoption.statement));
        let share = adoption
            .clone()
            .with_commission_selection(CommissionSelection {
                predecessor: 0,
                through_height: 1,
            })
            .unwrap();
        let reserve = Witness::reserve_capture(
            [2; 32],
            [3; 32],
            ReserveSelection {
                pool: [1; 32],
                predecessor: 0,
            },
            secret.field(),
            [5; 32],
            secret,
        )
        .unwrap();
        assert!(Domain::Shares.allows(&share.statement));
        assert!(!Domain::Shares.allows(&reserve.statement));
        assert!(Domain::Reserve.allows(&reserve.statement));
        assert!(!Domain::Reserve.allows(&share.statement));
        assert!(Domain::MixedCore.allows(&share.statement));
        assert!(Domain::MixedCore.allows(&reserve.statement));
        let mut delegation = adoption.statement.clone();
        delegation.outputs[0].1.role = Role::Delegation;
        assert!(Domain::MixedCore.allows(&delegation));
        assert!(!Domain::Shares.allows(&delegation));
        assert!(!Domain::Reserve.allows(&delegation));

        // Shape and immutable-output DATA only; actual owner/proof/economic
        // acceptance is exercised through the common joined lifecycle.
        let mut exit = delegation.outputs[0].1.clone();
        exit.class = Class::Exit;
        exit.maturity_seconds = 604801;
        exit.exposures = vec![cec_nam::dpos::Exposure::new([8; 32], exit.units)];
        let mut resolved = exit.clone();
        resolved.class = Class::Resolved;
        let mut settle = delegation.clone();
        settle.action = Action::Settle;
        settle.inputs = vec![exit];
        settle.nullifiers = vec![secret];
        settle.outputs = vec![(secret, resolved)];
        assert!(Domain::MixedCore.allows(&settle));
        assert!(!Domain::Shares.allows(&settle));
        assert!(!Domain::Reserve.allows(&settle));
        settlement_output(&settle).unwrap();
        let mut reduced = settle.clone();
        reduced.outputs[0].1.units = reduced.inputs[0]
            .units
            .checked_sub(Units::new(1).unwrap())
            .unwrap();
        settlement_output(&reduced).unwrap();
        reduced.outputs[0].1.units = Units::ZERO.into();
        settlement_output(&reduced).unwrap();
        let mut increased = settle.clone();
        increased.outputs[0].1.units = increased.inputs[0]
            .units
            .checked_add(Units::new(1).unwrap())
            .unwrap();
        assert!(settlement_output(&increased).is_err());
        let mut changed = settle.clone();
        changed.outputs[0].1.maturity_seconds += 1;
        assert!(settlement_output(&changed).is_err());
        for field in 0..3 {
            let mut liability = settle.clone();
            let exposure = &mut liability.inputs[0].exposures[0];
            match field {
                0 => exposure.accounted = Units::new(1).unwrap(),
                1 => exposure.paid = Units::new(1).unwrap(),
                _ => exposure.debt = Units::new(1).unwrap(),
            }
            liability.outputs[0].1.exposures = liability.inputs[0].exposures.clone();
            assert!(settlement_output(&liability).is_err());
        }
        settle.inputs[0].role = Role::SelfBond;
        settle.outputs[0].1.role = Role::SelfBond;
        assert!(Domain::MixedCore.allows(&settle));
        assert!(!Domain::Shares.allows(&settle));
        assert!(!Domain::Reserve.allows(&settle));
        settle.outputs[0].1.role = Role::Delegation;
        assert!(!Domain::MixedCore.allows(&settle));
    }
}

/// Exact S18 Start DATA census. Domain readers above own meaning; this closes
/// the selected key space and binds every byte, including inactive originals.
impl WalletStore {
    pub(crate) fn recovered_s18_native_census(&mut self) -> Result<Id> {
        self.ensure_committed()?;
        let metadata = self.metadata()?;
        if metadata.seed_only_guard || metadata.contradiction_guard {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut digest = Sha256::new();
        digest.update(b"CEC-S18-RECOVERED-NATIVE-CENSUS-v1\0");
        hash_frame(&mut digest, self.engine.metadata()?);
        let mut cursor = None;
        let mut rows = 0usize;
        let mut bytes = 0usize;
        loop {
            let page = self.engine.page(cursor.as_ref(), 32)?;
            for (key, value) in page.rows {
                rows = rows.checked_add(1).ok_or(WalletError::Limit)?;
                bytes = bytes
                    .checked_add(key.len() + value.len())
                    .ok_or(WalletError::Limit)?;
                if rows > 65536 || bytes > 64 * 1024 * 1024 {
                    return Err(WalletError::Limit);
                }
                if !s18_start_row(&key) {
                    return Err(WalletError::RecoveryGuarded);
                }
                hash_frame(&mut digest, &key);
                hash_frame(&mut digest, &value);
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        Ok(digest.finalize().into())
    }
}

fn s18_start_row(key: &[u8]) -> bool {
    // No monitor, automatic continuation, alternate recovery grant, request,
    // predecessor money or unknown namespace is admitted by owning Start.
    if matches!(
        key,
        b"p/private-transport-v1/"
            | b"p/index/nam-delivery-progress/"
            | b"p/index/nam-delivery-ring/"
    ) {
        return true;
    }
    if let Some(frame) = key.strip_prefix(b"p/nam-send-frames/") {
        if frame.len() != 34 {
            return false;
        }
        let Ok(command) = <&Id>::try_from(&frame[..32]) else {
            return false;
        };
        return [
            cec_crypto::pndr_nd1::Purpose::Delivery,
            cec_crypto::pndr_nd1::Purpose::Recovery,
        ]
        .into_iter()
        .any(|purpose| {
            pndr_send_store::frame_key(command, usize::from(frame[32]), purpose)
                .is_ok_and(|expected| expected == key)
        });
    }
    for (prefix, suffix) in [
        (b"p/event/".as_slice(), 8),
        (b"p/op-seq/", 8),
        (b"p/receipt-seq/", 8),
        (b"p/intent-seq/", 8),
        (b"p/nam-delivery/", 8),
        (b"p/nam-note-position/", 8),
        (b"p/index/nam-delivery-state/", 8),
        (b"p/op/", 32),
        (b"p/receipt/", 32),
        (b"p/receipt-scope/", 64),
        (b"p/intent/", 32),
        (b"p/blob/", 32),
        (b"p/chunk/", 36),
        (b"p/credit-owner/", 32),
        (b"p/credit-assignment/", 32),
        (b"p/credit-final/", 32),
        (b"p/nam-note/", 32),
        (b"p/nam-commitment/", 32),
        (b"p/nam-note-association/", 32),
        (b"p/nam-note-spent/", 32),
        (b"p/nam-send-request/", 32),
        (b"p/nam-send-outbox/", 32),
        (b"p/nam-send-evidence/", 32),
        #[cfg(feature = "pndr-send-candidate")]
        (pndr_send_store::SUBMISSION_ACKNOWLEDGMENT, 32),
        (b"p/nam-send-retired/", 32),
        (b"p/nd1-contact-observation/", 32),
        (b"p/s25-workflow/", 32),
        (b"p/index/public-payment/", 32),
        (b"p/index/nd1-contact/", 32),
        (b"p/index/s25-contact/", 32),
        (b"p/index/s25-operation/", 16),
        (b"p/index/s25-native/", 32),
        (b"p/index/s25-proof-dispatch/", 32),
        (b"p/index/s25-initial-protection/", 32),
        (b"p/index/state/", 32),
        (b"p/index/lock/", 32),
        (b"p/index/receipt-final/", 32),
        (b"p/index/proof-intent/", 32),
        (b"p/index/active-intent/", 32),
        (b"p/index/completion/", 32),
        (b"p/dpos-plan/", 32),
        (b"p/dpos-claim/", 32),
        (b"p/dpos-candidate/", 32),
        (b"p/dpos-reserve-result/", 32),
        (b"p/index/dpos-status/", 32),
        (b"p/index/dpos-lock/", 32),
        (b"p/index/dpos-adopt/", 32),
        (b"p/swap-offer-key/", 32),
        (b"p/swap-offer-ad/", 32),
        (b"p/swap-offer-mutation/", 32),
        (b"p/swap-offer-result/", 32),
        (b"p/swap-offer-selected/", 32),
        (b"p/swap-offer-terms/", 32),
        (b"p/swap-offer-complete/", 32),
        (b"p/swap-offer-cancel/", 32),
        (b"p/swap-offer-cancelling/", 32),
        (b"p/swap-approval/", 32),
        (b"p/swap-funding/", 32),
        (b"p/swap-handoff/", 32),
        (b"p/swap-trade/", 32),
        (b"p/swap-consumption/", 32),
        (b"p/index/swap-consumption-lock/", 32),
        (b"p/swap-exposure/", 32),
        (b"p/swap-external-history/", 32),
        (b"p/swap-bitcoin-approval/", 32),
        (b"p/swap-bitcoin-reservation/", 32),
        (b"p/swap-public-preimage/", 32),
        (b"p/swap-external-recovery/", 32),
    ] {
        if key.starts_with(prefix) && key.len() == prefix.len() + suffix {
            return true;
        }
    }
    false
}

#[cfg(test)]
#[allow(dead_code, unused_imports)]
#[path = "../../cec-store/tests/nam/fixture.rs"]
mod s18_native_fixture;

#[cfg(test)]
mod s18_start_tests {
    use super::*;
    #[allow(dead_code)]
    mod financial_handover {
        use super::super::s18_native_fixture::*;
        use cec_core::{certificate::Roster, handover::Capacity};
        use cec_store::VoteOutcome;
        include!("../../cec-store/tests/nam/financial_fixture.rs");
    }
    #[allow(dead_code)]
    mod swaps {
        use super::super::s18_native_fixture::*;
        use cec_ledger::native_context::{EngineAppState, NativeGenesisBinding};
        use cec_nam::swap::{self, Branch, EscrowOpening, NativeIntent};
        use sha2::{Digest, Sha256};
        include!("../../cec-store/tests/nam/swaps_fixture.rs");
        pub(super) fn initial(f: &Fixture) -> Ledger {
            bind(f, &synthetic_genesis(f))
        }
    }

    #[test]
    fn s18_start_census_accepts_only_current_bounded_frame_keys() {
        use cec_crypto::pndr_nd1::Purpose;
        let command = [11; 32];
        for output in 0..cec_nam::note::OUTPUTS {
            for purpose in [Purpose::Delivery, Purpose::Recovery] {
                let key = pndr_send_store::frame_key(&command, output, purpose).unwrap();
                assert!(s18_start_row(&key));
                for remove in [1, 2] {
                    assert!(!s18_start_row(&key[..key.len() - remove]));
                }
                let mut extra = key.clone();
                extra.push(0);
                assert!(!s18_start_row(&extra));
                let mut wrong_output = key.clone();
                wrong_output[key.len() - 2] = cec_nam::note::OUTPUTS as u8;
                assert!(!s18_start_row(&wrong_output));
                let mut wrong_purpose = key.clone();
                wrong_purpose[key.len() - 1] = u8::MAX;
                assert!(!s18_start_row(&wrong_purpose));
                let mut foreign = key.clone();
                foreign[0] = b'q';
                assert!(!s18_start_row(&foreign));
            }
        }
    }

    #[test]
    fn s18_start_census_closes_unknown_and_automatic_domains() {
        for (prefix, length) in [
            (b"p/swap-offer-key/".as_slice(), 32),
            (b"p/swap-offer-ad/", 32),
            (b"p/swap-offer-mutation/", 32),
            (b"p/swap-offer-result/", 32),
            (b"p/swap-offer-selected/", 32),
            (b"p/swap-offer-terms/", 32),
            (b"p/swap-offer-complete/", 32),
            (b"p/swap-offer-cancel/", 32),
            (b"p/swap-offer-cancelling/", 32),
            (b"p/swap-trade/".as_slice(), 32),
            (b"p/swap-external-recovery/", 32),
            (b"p/nam-note/", 32),
            (b"p/index/s25-operation/", 16),
            (b"p/receipt-scope/", 64),
            (b"p/chunk/", 36),
        ] {
            let mut key = prefix.to_vec();
            key.extend(vec![1; length]);
            assert!(s18_start_row(&key));
            key.push(1);
            assert!(!s18_start_row(&key));
        }
        for prefix in [
            b"p/swap-monitor/".as_slice(),
            b"p/swap-unknown/",
            b"p/swap-offer-unknown/",
            b"p/index/s25-request/",
            b"p/note/",
            b"p/unknown/",
        ] {
            let mut key = prefix.to_vec();
            key.extend([1; 32]);
            assert!(!s18_start_row(&key));
        }
    }

    #[test]
    #[ignore = "one genuine S18 funding proof; component DATA only, no service or retained state"]
    fn s18_start_genuine_swap_verifier_and_encrypted_census() {
        use super::s18_native_fixture as f;
        use std::sync::Arc;
        let public = [11u8, 12, 13, 14].map(|n| {
            ed25519_dalek::SigningKey::from_bytes(&[n; 32])
                .verifying_key()
                .to_bytes()
        });
        let mut fixture = financial_handover::fixture_with_shared(
            &public,
            Arc::new(cec_nam::proof::Artifacts::derive().unwrap()),
        );
        let mut descriptor: serde_json::Value =
            serde_json::from_slice(&fixture.descriptor).unwrap();
        descriptor["schema_version"] = "cec-network-swaps-s18-local-v1".into();
        descriptor["staking"]["local_profile_hex"] =
            hex::encode(cec_core::pndr_s28_capacity::SwapsS18Local::identity()).into();
        fixture.descriptor = cec_core::cj::encode(&descriptor).unwrap();
        fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
        let initial = swaps::initial(&fixture);
        let descriptor = initial.descriptor();
        assert!(matches!(
            Domain::select(descriptor).unwrap(),
            Domain::FundedEntry
        ));
        assert!(!descriptor.network_admission_allowed());
        assert!(!crate::pndr_owner_backend::s18_start_descriptor_admitted(
            descriptor
        ));
        let escrow = swaps::escrow(&initial, cec_nam::note::NATIVE, 1000, 7);
        let choose = |secret: u64| {
            (0..fixture.genesis.commitments().len())
                .find_map(|position| {
                    let note = fixture.genesis.opening(position).unwrap();
                    (note.asset == cec_nam::note::NATIVE
                        && note.owner == f::owner(secret)
                        && note.amount > 100)
                        .then_some((position, note))
                })
                .unwrap()
        };
        let (principal_position, principal) = choose(11);
        let (fee_position, fee) = choose(77);
        let prover = cec_nam::swap::Prover::new(
            cec_nam::swap::Artifacts::shared(fixture.artifacts.clone()).unwrap(),
        )
        .unwrap();
        let candidate = prover
            .fund(
                cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                &escrow,
                swaps::spend(&initial, &principal, 11, principal_position as u64),
                vec![swaps::spend(&initial, &fee, 77, fee_position as u64)],
                Some(f::output(cec_nam::note::NATIVE, principal.amount - 100, 11)),
                &[f::output(cec_nam::note::NATIVE, fee.amount - 5, 77)],
                5,
            )
            .unwrap();
        assert!(native_inventory_kind(descriptor, &candidate.body.kind));
        let raw = candidate.encode().unwrap();
        crate::wallet_v2::native_verifier(descriptor)
            .unwrap()
            .verify(&raw)
            .unwrap();
        assert!(
            cec_nam::proof::Verifier::new(
                descriptor.nam_context().clone(),
                descriptor.nam_artifacts()
            )
            .unwrap()
            .verify(&raw)
            .is_err()
        );
        let mut altered = candidate.clone();
        altered.body.fee += 1;
        // Body/statement mismatch already refuses at canonical encoding.
        assert!(altered.encode().is_err());
        let mut corrupt_proof = raw.clone();
        *corrupt_proof.last_mut().unwrap() ^= 1;
        assert!(
            crate::wallet_v2::native_verifier(descriptor)
                .unwrap()
                .verify(&corrupt_proof)
                .is_err()
        );
        assert!(crate::wallet_v2::require_ordinary_native_output(&candidate.body, 0).is_err());
        crate::wallet_v2::require_ordinary_native_output(&candidate.body, 1).unwrap();
        assert!(!native_inventory_kind(
            descriptor,
            &cec_nam::operation::Kind::DposClaim { statement: vec![] }
        ));

        let root = crate::tests::scratch();
        let c = initial.context();
        let context = cec_abci::joint_head::Context {
            network: c.network,
            config: c.config,
            genesis: initial.genesis_hash(),
            profile: c.profile,
        };
        let metadata = Metadata {
            schema: DOMAIN.into(),
            seed: [7; 32],
            network: c.network,
            profile: c.profile,
            binding: Some(BindingData {
                config: c.config,
                genesis: initial.genesis_hash(),
            }),
            seed_only_guard: false,
            contradiction_guard: false,
            contradiction: None,
            observed_floor: None,
            private_floor: None,
            operation_count: 0,
            receipt_count: 0,
            event_count: 0,
            intent_count: 0,
            public_scan_count: 0,
            active_ordinary: 0,
            admission: Admission {
                ordinary_active: 4096,
            },
            completion: CompletionBudget::default(),
        };
        let engine = IndexedStore::component_create(
            &root.join("wallet"),
            encode(&metadata).unwrap().to_vec(),
            [51; 32],
            context,
        )
        .unwrap();
        let generation = engine.generation();
        let mut store = WalletStore {
            engine,
            metadata,
            committed_metadata: None,
            committed_generation: generation,
            dpos_owner_checked_generation: None,
            final_operation_failure: None,
            intent_reservation_failure: None,
        };
        let before = store.recovered_s18_native_census().unwrap();
        assert_eq!(before, store.recovered_s18_native_census().unwrap());
        // Exercise the actual normal identity writer and owning offer audit,
        // including retained key + mutation + result in the encrypted store.
        let native = crate::swap_owner::native_context_for_descriptor(descriptor).unwrap();
        crate::swap_offer::dispatch(
            &mut store,
            &crate::swap_offer::Command::Identity {
                command_id: "01010101010101010101010101010101".into(),
            },
            &native,
            1_700_000_000,
            true,
        )
        .unwrap();
        store.audit_swap_offers().unwrap();
        let negotiated = store.recovered_s18_native_census().unwrap();
        assert_ne!(before, negotiated);
        assert_eq!(negotiated, store.recovered_s18_native_census().unwrap());
        // A recognized key shape cannot substitute for a correctly typed row.
        // This malformed Selected record must refuse in the owning offer audit.
        let mut batch = store.batch();
        batch
            .retained(key(b"p/swap-offer-selected/", &[8; 32]), &1u8)
            .unwrap();
        store.commit(batch).unwrap();
        assert!(store.audit_swap_offers().is_err());
        let mut batch = store.batch();
        batch.retained(b"p/unknown/".to_vec(), &1u8).unwrap();
        store.commit(batch).unwrap();
        assert!(matches!(
            store.recovered_s18_native_census(),
            Err(WalletError::RecoveryGuarded)
        ));
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }
}
