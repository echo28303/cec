//! Bounded public staking DATA from the independently verified native replay.
use cec_abci::{client_trust::ClientTrustError, joint_head::Context};
use cec_core::Id;
use cec_ledger::{
    Ledger,
    staking::{
        AuthoritySnapshot, CommissionChange, EvidenceCategory, EvidenceDisposition, MAX_CLAIMS,
        SeriousAssessment, State,
    },
};
use cec_nam::{dpos::Q, genesis_partition::COMMISSION_SCALE};
use serde::{Serialize, Serializer};
use std::{cmp::Ordering, collections::BTreeMap};

pub const MAX_STAKING_POOL_PAGE: u16 = 32;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StakingPoolSort {
    #[default]
    Id,
    Status,
    PowerAscending,
    PowerDescending,
    CommissionAscending,
    CommissionDescending,
}
impl StakingPoolSort {
    fn is_financial(self) -> bool {
        !matches!(self, Self::Id | Self::Status)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StakingPublicQuery {
    pub sort: StakingPoolSort,
    pub offset: u32,
    pub limit: u16,
    /// Default to the finalized state height. An earlier block is historical.
    pub reward_height: Option<u64>,
}
impl Default for StakingPublicQuery {
    fn default() -> Self {
        Self {
            sort: StakingPoolSort::Id,
            offset: 0,
            limit: MAX_STAKING_POOL_PAGE,
            reward_height: None,
        }
    }
}
impl StakingPublicQuery {
    pub(crate) fn validate(&self) -> Result<(), ClientTrustError> {
        if self.limit == 0
            || self.limit > MAX_STAKING_POOL_PAGE
            || self.offset as usize > MAX_CLAIMS
            || self.reward_height == Some(0)
        {
            return Err(ClientTrustError::Staking);
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct StakingPublicCut {
    pub(crate) context: Context,
    pub(crate) height: u64,
    pub(crate) state: Id,
    pub(crate) root: Id,
    pub(crate) block: Id,
}
impl StakingPublicCut {
    pub(crate) fn from_ledger(ledger: &Ledger) -> Result<Self, ClientTrustError> {
        let context = ledger.context();
        let block = ledger
            .block_context()
            .engine_hash
            .ok_or(ClientTrustError::Staking)?;
        Ok(Self {
            context: Context {
                network: context.network,
                config: context.config,
                profile: context.profile,
                genesis: ledger.genesis_hash(),
            },
            height: ledger.height(),
            state: ledger.state_hash(),
            root: ledger.root(),
            block,
        })
    }
    pub(crate) fn display(&self, simple: bool) -> StakingPublicCutDisplay {
        StakingPublicCutDisplay {
            network_hex: hex::encode(self.context.network),
            config_hex: hex::encode(self.context.config),
            profile_hex: hex::encode(self.context.profile),
            genesis_hex: hex::encode(self.context.genesis),
            finalized_height: Decimal::from(self.height),
            block_hex: hex::encode(self.block),
            state_hex: (!simple).then(|| hex::encode(self.state)),
            root_hex: (!simple).then(|| hex::encode(self.root)),
        }
    }
}

/// Canonical unsigned decimal with integer ordering even above JavaScript's
/// safe numeric range. Amount, share and power dimensions remain explicit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Decimal(u128);
impl From<u64> for Decimal {
    fn from(value: u64) -> Self {
        Self(u128::from(value))
    }
}
impl Serialize for Decimal {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

#[derive(Serialize)]
pub struct StakingPublicCutDisplay {
    pub network_hex: String,
    pub config_hex: String,
    pub profile_hex: String,
    pub genesis_hex: String,
    pub finalized_height: Decimal,
    pub block_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_hex: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StakingPoolStatus {
    Active,
    NotYetEffective,
    Paused,
    Retired,
    DisabledByAcceptedControl,
    ExcludedBySeriousEvidence,
    Inactive,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StakingCandidateEligibility {
    SelectedAtEmittedSnapshot,
    IneligibleByAcceptedControl,
    ExcludedBySeriousEvidence,
    Unknown,
}

#[derive(Serialize)]
pub struct StakingAuthorityReference {
    pub queried_height: Decimal,
    pub effective_height: Decimal,
    pub snapshot_hex: String,
}
impl StakingAuthorityReference {
    fn new(queried_height: u64, snapshot: &AuthoritySnapshot) -> Self {
        Self {
            queried_height: Decimal::from(queried_height),
            effective_height: Decimal::from(snapshot.effective_height),
            snapshot_hex: hex::encode(snapshot.identity),
        }
    }
}

#[derive(Serialize)]
pub struct StakingPoolCommission {
    pub scale: u32,
    pub current_rate: u32,
    pub current_maximum: u32,
    pub current_effective_height: Decimal,
    #[serde(flatten)]
    pub chronology: Option<StakingCommissionChronology>,
}
#[derive(Serialize)]
pub struct StakingCommissionChronology {
    pub original_rate_ceiling: u32,
    pub original_rate: u32,
    pub original_maximum: u32,
    pub accepted_rate: u32,
    pub accepted_maximum: u32,
    pub current_change: Option<StakingCommissionChange>,
    pub latest_accepted_effective_height: Decimal,
    pub pending: Option<StakingCommissionChange>,
}
#[derive(Serialize)]
pub struct StakingCommissionChange {
    pub request_hex: String,
    pub accepted_height: Decimal,
    pub snapshot_height: Decimal,
    pub effective_height: Decimal,
}
impl From<CommissionChange> for StakingCommissionChange {
    fn from(change: CommissionChange) -> Self {
        Self {
            request_hex: hex::encode(change.request),
            accepted_height: Decimal::from(change.accepted_height),
            snapshot_height: Decimal::from(change.snapshot_height),
            effective_height: Decimal::from(change.effective_height),
        }
    }
}

#[derive(Serialize)]
pub struct StakingPoolAmounts {
    pub active_voting_power: Option<Decimal>,
    pub backing_quanta: Decimal,
    pub commission: Option<StakingPoolCommission>,
}

#[derive(Serialize)]
pub struct StakingPoolRow {
    pub pool_hex: String,
    pub operator_hex: Option<String>,
    pub registered_height: Option<Decimal>,
    pub status: StakingPoolStatus,
    pub candidate_eligibility: StakingCandidateEligibility,
    pub active_at_finalized_cut: bool,
    pub active_consensus_key_hex: Option<String>,
    pub emitted_consensus_key_hex: Option<String>,
    pub accepted_consensus_key_hex: Option<String>,
    pub accepted_rotation_effective_height: Option<Decimal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amounts: Option<StakingPoolAmounts>,
    pub serious_event: StakingPoolRisk,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StakingEvidenceCoverage {
    FinalizedSeriousEventsAtCut,
    UnsupportedSeriousVerdictProfile,
}
#[derive(Serialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum StakingPoolRisk {
    NoProvenEventAtCut,
    Unsupported,
    FinalizedSeriousEvent(StakingSeriousEvent),
}
#[derive(Serialize)]
pub struct StakingSeriousEvent {
    pub event_hex: String,
    pub verdict_hex: String,
    pub category: EvidenceCategory,
    pub offender_consensus_hex: String,
    pub attribution_height: Decimal,
    pub finalized_height: Decimal,
    pub finalized_block_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assessment: Option<StakingSeriousAssessment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub penalty: Option<StakingPenalty>,
    /// A public penalty does not establish the selected owner's exposure.
    pub account_impact: StakingAccountImpact,
}
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StakingAccountImpact {
    Unknown,
}
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StakingSeriousAssessment {
    AssessmentPending,
    Assessed,
    PartiallyCollected,
    FullyCollected,
    NoMonetaryEligibility,
}
impl From<SeriousAssessment> for StakingSeriousAssessment {
    fn from(value: SeriousAssessment) -> Self {
        match value {
            SeriousAssessment::AssessmentPending => Self::AssessmentPending,
            SeriousAssessment::Assessed => Self::Assessed,
            SeriousAssessment::PartiallyCollected => Self::PartiallyCollected,
            SeriousAssessment::FullyCollected => Self::FullyCollected,
            SeriousAssessment::NoMonetaryEligibility => Self::NoMonetaryEligibility,
        }
    }
}
#[derive(Serialize)]
pub struct StakingPenalty {
    pub basis_quanta: Decimal,
    pub assessed_quanta: Decimal,
    pub collected_quanta: Decimal,
    pub remaining_debt_quanta: Decimal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StakingRewardSourceSplit {
    VerifiedZero,
    SubsidyOnly,
    CollectedFeesOnly,
    CombinedAllocation,
}
#[derive(Serialize)]
pub struct StakingRewardSources {
    pub subsidy_atoms: Decimal,
    pub collected_fees_atoms: Decimal,
}
#[derive(Serialize)]
pub struct StakingRewardRounding {
    pub quote_backing_quanta: Decimal,
    pub quote_supply_units: Decimal,
    pub reserve_before_quanta: Decimal,
    pub commissioned_units: Decimal,
    pub commission_cost_quanta: Decimal,
    pub rate_carry: u32,
}
#[derive(Serialize)]
pub struct StakingPoolReward {
    pub pool_hex: String,
    pub voting_power: Decimal,
    pub gross_funded_atoms: Decimal,
    pub source_split: StakingRewardSourceSplit,
    pub effective_commission_rate: u32,
    pub commission_scale: u32,
    pub commission_quanta: Decimal,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rounding: Option<StakingRewardRounding>,
}
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StakingRewardCoverage {
    FinalizedBlockSources,
    FinalizedBlockSourcesAndPoolAllocations,
}
#[derive(Serialize)]
pub struct StakingRewardBlock {
    pub height: Decimal,
    pub coverage: StakingRewardCoverage,
    pub block_hex: String,
    pub authority_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sources: Option<StakingRewardSources>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allocations: Option<Vec<StakingPoolReward>>,
}
#[derive(Serialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum StakingRewardObservation {
    Verified(StakingRewardBlock),
    OutsideVerifiedCoverage {
        requested_height: Decimal,
        first_height: Decimal,
    },
}

#[derive(Serialize)]
pub struct StakingPublicDisplay {
    pub cut: StakingPublicCutDisplay,
    pub asset_hex: String,
    pub registered_population: usize,
    pub population_cap: usize,
    pub sort: StakingPoolSort,
    pub offset: u32,
    pub next_offset: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finalized_authority: Option<StakingAuthorityReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub emitted_authority: Option<StakingAuthorityReference>,
    pub evidence_coverage: StakingEvidenceCoverage,
    pub quanta_per_atom: u64,
    pub pools: Vec<StakingPoolRow>,
    pub reward: StakingRewardObservation,
}

/// Native intermediate. Only the visibility-filtered display value serializes.
pub(crate) struct StakingPublicRead {
    pub(crate) cut: StakingPublicCut,
    query: StakingPublicQuery,
    population_cap: usize,
    finalized_authority: StakingAuthorityReference,
    emitted_authority: StakingAuthorityReference,
    evidence_coverage: StakingEvidenceCoverage,
    pools: Vec<StakingPoolRow>,
    reward: StakingRewardObservation,
}

impl StakingPublicRead {
    /// Exact pool lookup for native monetary review, independent of UI page size.
    pub(crate) fn into_pool(self, pool: Id) -> Option<StakingPoolRow> {
        let pool = hex::encode(pool);
        self.pools.into_iter().find(|row| row.pool_hex == pool)
    }

    pub(crate) fn into_display(self, hide_amounts: bool, simple: bool) -> StakingPublicDisplay {
        let mut pools = self.pools;
        let sort = if hide_amounts && self.query.sort.is_financial() {
            StakingPoolSort::Id
        } else {
            self.query.sort
        };
        pools.sort_by(|a, b| compare_pools(a, b, sort));
        let registered_population = pools.len();
        let offset = self.query.offset as usize;
        let limit = self.query.limit as usize;
        let pools = pools
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|mut pool| {
                if hide_amounts {
                    pool.amounts = None;
                    if let StakingPoolRisk::FinalizedSeriousEvent(event) = &mut pool.serious_event {
                        event.assessment = None;
                        event.penalty = None;
                    }
                } else if simple {
                    if let Some(commission) =
                        pool.amounts.as_mut().and_then(|a| a.commission.as_mut())
                    {
                        commission.chronology = None;
                    }
                }
                pool
            })
            .collect();

        let mut reward = self.reward;
        if let StakingRewardObservation::Verified(block) = &mut reward {
            if hide_amounts {
                block.sources = None;
            }
            if simple || hide_amounts {
                block.allocations = None;
            }
            if simple {
                block.coverage = StakingRewardCoverage::FinalizedBlockSources;
            }
        }
        StakingPublicDisplay {
            cut: self.cut.display(simple),
            asset_hex: hex::encode(cec_nam::note::NATIVE),
            registered_population,
            population_cap: self.population_cap,
            sort,
            offset: self.query.offset,
            next_offset: (offset + limit < registered_population)
                .then_some(self.query.offset + u32::from(self.query.limit)),
            finalized_authority: (!simple).then_some(self.finalized_authority),
            emitted_authority: (!simple).then_some(self.emitted_authority),
            evidence_coverage: self.evidence_coverage,
            quanta_per_atom: Q,
            pools,
            reward,
        }
    }
}

fn compare_pools(a: &StakingPoolRow, b: &StakingPoolRow, sort: StakingPoolSort) -> Ordering {
    let a_power = a
        .amounts
        .as_ref()
        .and_then(|value| value.active_voting_power);
    let b_power = b
        .amounts
        .as_ref()
        .and_then(|value| value.active_voting_power);
    let rate = |row: &StakingPoolRow| {
        row.amounts
            .as_ref()
            .and_then(|value| value.commission.as_ref())
            .map(|terms| terms.current_rate)
    };
    match sort {
        StakingPoolSort::Id => Ordering::Equal,
        StakingPoolSort::Status => a.status.cmp(&b.status),
        StakingPoolSort::PowerAscending => compare_available(a_power, b_power, false),
        StakingPoolSort::PowerDescending => compare_available(a_power, b_power, true),
        StakingPoolSort::CommissionAscending => compare_available(rate(a), rate(b), false),
        StakingPoolSort::CommissionDescending => compare_available(rate(a), rate(b), true),
    }
    .then_with(|| a.pool_hex.cmp(&b.pool_hex))
}

fn compare_available<T: Ord>(a: Option<T>, b: Option<T>, descending: bool) -> Ordering {
    match (a, b) {
        (Some(a), Some(b)) if descending => b.cmp(&a),
        (Some(a), Some(b)) => a.cmp(&b),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

pub(crate) fn project(
    ledger: &Ledger,
    query: &StakingPublicQuery,
) -> Result<Option<StakingPublicRead>, ClientTrustError> {
    let Some(state) = ledger.staking() else {
        return Ok(None);
    };
    let cut = StakingPublicCut::from_ledger(ledger)?;
    let finalized_height = cut.height;
    let emitted_height = finalized_height
        .checked_add(2)
        .ok_or(ClientTrustError::Staking)?;
    if finalized_height != state.height() || finalized_height == 0 {
        return Err(ClientTrustError::Staking);
    }
    let finalized = state
        .authority_snapshot(finalized_height)
        .map_err(|_| ClientTrustError::Staking)?;
    let emitted = state
        .authority_snapshot(emitted_height)
        .map_err(|_| ClientTrustError::Staking)?;
    let ids = state.pool_ids();
    let population_cap = if state.config().live_registry() {
        cec_ledger::staking::MAX_LIVE_POOLS
    } else {
        MAX_CLAIMS
    };
    if ids.is_empty()
        || ids.len() > population_cap
        || ids.contains(&[0; 32])
        || ids.windows(2).any(|pair| pair[0] >= pair[1])
        || finalized
            .powers
            .iter()
            .chain(&emitted.powers)
            .any(|power| ids.binary_search(&power.pool).is_err())
    {
        return Err(ClientTrustError::Staking);
    }
    let checked_serious = state.config().pr01_h();
    let mut verdicts = BTreeMap::new();
    let mut current_rates = BTreeMap::new();
    let mut pools = Vec::with_capacity(ids.len());
    for id in ids {
        let candidate = state.candidate(id);
        if candidate.is_some_and(|row| row.origin.pool != id) {
            return Err(ClientTrustError::Staking);
        }
        let membership = |snapshot: &AuthoritySnapshot| {
            snapshot
                .powers
                .binary_search_by_key(&id, |power| power.pool)
                .ok()
                .map(|index| snapshot.powers[index])
        };
        let active = membership(&finalized);
        let next = membership(&emitted);
        let serious_event = serious_event(state, id, checked_serious, &mut verdicts)?;
        let excluded = matches!(serious_event, StakingPoolRisk::FinalizedSeriousEvent(_));
        let retired = candidate.is_some_and(|row| row.retired)
            || state
                .retirement_receipt()
                .is_some_and(|row| row.request.pool == id);
        let paused = candidate.is_some_and(|row| row.paused);
        let disabled = state.is_disabled(id);
        let status = if excluded {
            StakingPoolStatus::ExcludedBySeriousEvidence
        } else if retired {
            StakingPoolStatus::Retired
        } else if paused {
            StakingPoolStatus::Paused
        } else if disabled {
            StakingPoolStatus::DisabledByAcceptedControl
        } else if active.is_some() {
            StakingPoolStatus::Active
        } else if next.is_some() {
            StakingPoolStatus::NotYetEffective
        } else if candidate.is_some() {
            StakingPoolStatus::Inactive
        } else {
            StakingPoolStatus::Unavailable
        };
        let candidate_eligibility = if excluded {
            StakingCandidateEligibility::ExcludedBySeriousEvidence
        } else if paused || retired || disabled {
            StakingCandidateEligibility::IneligibleByAcceptedControl
        } else if next.is_some() {
            StakingCandidateEligibility::SelectedAtEmittedSnapshot
        } else {
            StakingCandidateEligibility::Unknown
        };
        let backing = state
            .pool_for(id)
            .map_err(|_| ClientTrustError::Staking)?
            .backing;
        let commission = candidate.map(|row| commission(state, row)).transpose()?;
        if let (Some(_), Some(terms)) = (active, &commission) {
            current_rates.insert(id, terms.current_rate);
        }
        pools.push(StakingPoolRow {
            pool_hex: hex::encode(id),
            operator_hex: candidate.map(|row| hex::encode(row.origin.operator)),
            registered_height: candidate.map(|row| Decimal::from(row.registered_height)),
            status,
            candidate_eligibility,
            active_at_finalized_cut: active.is_some(),
            active_consensus_key_hex: active.map(|power| hex::encode(power.consensus)),
            emitted_consensus_key_hex: next.map(|power| hex::encode(power.consensus)),
            accepted_consensus_key_hex: candidate.map(|row| hex::encode(row.consensus)),
            accepted_rotation_effective_height: candidate
                .filter(|row| row.consensus_effective_height != 0)
                .map(|row| Decimal::from(row.consensus_effective_height)),
            amounts: Some(StakingPoolAmounts {
                active_voting_power: active.map(|power| Decimal::from(power.power)),
                backing_quanta: Decimal::from(backing.get()),
                commission,
            }),
            serious_event,
        });
    }

    let reward_height = query.reward_height.unwrap_or(finalized_height);
    let reward = reward(
        state,
        reward_height,
        (reward_height == finalized_height).then_some((&finalized, cut.block, &current_rates)),
    )?;
    Ok(Some(StakingPublicRead {
        cut,
        query: *query,
        population_cap,
        finalized_authority: StakingAuthorityReference::new(finalized_height, &finalized),
        emitted_authority: StakingAuthorityReference::new(emitted_height, &emitted),
        evidence_coverage: if checked_serious {
            StakingEvidenceCoverage::FinalizedSeriousEventsAtCut
        } else {
            StakingEvidenceCoverage::UnsupportedSeriousVerdictProfile
        },
        pools,
        reward,
    }))
}

pub(crate) fn commission(
    state: &State,
    row: &cec_ledger::staking::LiveCandidate,
) -> Result<StakingPoolCommission, ClientTrustError> {
    let id = row.origin.pool;
    let change = state
        .effective_commission_change_at(id, state.height())
        .map_err(|_| ClientTrustError::Staking)?;
    let (current_rate, current_maximum) = change.map_or(
        (row.origin.commission, row.origin.maximum_commission),
        |change| (change.terms.current, change.terms.maximum),
    );
    let pending = state
        .pending_commission(id)
        .map_err(|_| ClientTrustError::Staking)?;
    let accepted_effective_height = if row.commission_effective_height == 0 {
        row.registered_height
    } else {
        row.commission_effective_height
    };
    Ok(StakingPoolCommission {
        scale: COMMISSION_SCALE,
        current_rate,
        current_maximum,
        current_effective_height: Decimal::from(
            change.map_or(row.registered_height, |change| change.effective_height),
        ),
        chronology: Some(StakingCommissionChronology {
            original_rate_ceiling: row.origin.initial_commission,
            original_rate: row.origin.commission,
            original_maximum: row.origin.maximum_commission,
            accepted_rate: row.accepted_commission,
            accepted_maximum: row.accepted_maximum_commission,
            current_change: change.map(Into::into),
            latest_accepted_effective_height: Decimal::from(accepted_effective_height),
            pending: pending.map(Into::into),
        }),
    })
}

fn serious_event(
    state: &State,
    id: Id,
    checked_serious: bool,
    verdicts: &mut BTreeMap<u64, Vec<cec_ledger::staking::FinalizedEvidenceVerdict>>,
) -> Result<StakingPoolRisk, ClientTrustError> {
    if !checked_serious {
        return Ok(StakingPoolRisk::Unsupported);
    }
    let Some(event) = state.serious_event(id) else {
        return Ok(StakingPoolRisk::NoProvenEventAtCut);
    };
    let records = match verdicts.entry(event.finalized_height) {
        std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
        std::collections::btree_map::Entry::Vacant(entry) => entry.insert(
            state
                .checked_evidence_verdicts_at(event.finalized_height)
                .map_err(|_| ClientTrustError::Staking)?,
        ),
    };
    let record = records
        .iter()
        .find(|row| row.verdict.identity == event.evidence)
        .ok_or(ClientTrustError::Staking)?;
    if event.finalized_height > state.height()
        || event.validator != id
        || record.verdict.disposition != EvidenceDisposition::VerifiedTimely
        || record.verdict.category != Some(event.category)
        || !record.verdict.offenders.iter().any(|offender| {
            offender.consensus == event.historical_consensus
                && offender.attribution_height == event.attribution_height
        })
    {
        return Err(ClientTrustError::Staking);
    }
    let assessment = state
        .serious_assessment(id)
        .ok_or(ClientTrustError::Staking)?;
    let penalty = state.monetary_assessment(id).map(|value| StakingPenalty {
        basis_quanta: Decimal::from(value.basis.get()),
        assessed_quanta: Decimal::from(value.nominal.get()),
        collected_quanta: Decimal::from(value.collected.get()),
        remaining_debt_quanta: Decimal::from(value.debt.get()),
    });
    Ok(StakingPoolRisk::FinalizedSeriousEvent(
        StakingSeriousEvent {
            event_hex: hex::encode(event.identity),
            verdict_hex: hex::encode(event.evidence),
            category: event.category,
            offender_consensus_hex: hex::encode(event.historical_consensus),
            attribution_height: Decimal::from(event.attribution_height),
            finalized_height: Decimal::from(event.finalized_height),
            finalized_block_hex: hex::encode(event.finalized_block),
            assessment: Some(assessment.into()),
            penalty,
            account_impact: StakingAccountImpact::Unknown,
        },
    ))
}

fn reward(
    state: &State,
    height: u64,
    finalized: Option<(&AuthoritySnapshot, Id, &BTreeMap<Id, u32>)>,
) -> Result<StakingRewardObservation, ClientTrustError> {
    let initial_height = state.config().initial_height;
    if height < initial_height || height > state.height() {
        return Ok(StakingRewardObservation::OutsideVerifiedCoverage {
            requested_height: Decimal::from(height),
            first_height: Decimal::from(initial_height),
        });
    }
    let fetched;
    let (authority, block) = match finalized {
        Some((snapshot, block, _)) => (snapshot, block),
        None => {
            fetched = state
                .authority_snapshot(height)
                .map_err(|_| ClientTrustError::Staking)?;
            let block = state
                .committed_native_context(height)
                .map_err(|_| ClientTrustError::Staking)?
                .engine_hash
                .ok_or(ClientTrustError::Staking)?;
            (&fetched, block)
        }
    };
    let funding = state
        .funding_record(height)
        .map_err(|_| ClientTrustError::Staking)?;
    if funding.authority != authority.identity
        || funding.allocations.len() != authority.powers.len()
    {
        return Err(ClientTrustError::Staking);
    }
    let mut allocations = Vec::with_capacity(funding.allocations.len());
    let mut total = 0u128;
    for power in &authority.powers {
        let accrual = funding
            .allocations
            .get(&power.pool)
            .ok_or(ClientTrustError::Staking)?;
        total = total
            .checked_add(u128::from(accrual.allocation_atoms))
            .ok_or(ClientTrustError::Staking)?;
        let source_split = match (
            accrual.allocation_atoms,
            funding.reward_atoms,
            funding.fee_atoms,
        ) {
            (0, _, _) => StakingRewardSourceSplit::VerifiedZero,
            (_, _, 0) => StakingRewardSourceSplit::SubsidyOnly,
            (_, 0, _) => StakingRewardSourceSplit::CollectedFeesOnly,
            // Consensus rounds the combined funding once. There is no
            // independently allocated per-source share in a mixed block.
            _ => StakingRewardSourceSplit::CombinedAllocation,
        };
        allocations.push(StakingPoolReward {
            pool_hex: hex::encode(power.pool),
            voting_power: Decimal::from(power.power),
            gross_funded_atoms: Decimal::from(accrual.allocation_atoms),
            source_split,
            effective_commission_rate: match finalized {
                Some((_, _, rates)) => *rates.get(&power.pool).ok_or(ClientTrustError::Staking)?,
                None => state
                    .commission_rate_at(power.pool, height)
                    .map_err(|_| ClientTrustError::Staking)?,
            },
            commission_scale: COMMISSION_SCALE,
            commission_quanta: Decimal::from(accrual.commission.get()),
            rounding: Some(StakingRewardRounding {
                quote_backing_quanta: Decimal::from(accrual.quote_backing.get()),
                quote_supply_units: Decimal::from(accrual.quote_supply.get()),
                reserve_before_quanta: Decimal::from(accrual.reserve_before.get()),
                commissioned_units: Decimal::from(accrual.minted.get()),
                commission_cost_quanta: Decimal::from(accrual.cost.get()),
                rate_carry: accrual.rate_carry,
            }),
        });
    }
    if total != u128::from(funding.reward_atoms) + u128::from(funding.fee_atoms) {
        return Err(ClientTrustError::Staking);
    }
    Ok(StakingRewardObservation::Verified(StakingRewardBlock {
        height: Decimal::from(height),
        coverage: StakingRewardCoverage::FinalizedBlockSourcesAndPoolAllocations,
        block_hex: hex::encode(block),
        authority_hex: hex::encode(authority.identity),
        sources: Some(StakingRewardSources {
            subsidy_atoms: Decimal::from(funding.reward_atoms),
            collected_fees_atoms: Decimal::from(funding.fee_atoms),
        }),
        allocations: Some(allocations),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(id: u8, power: Option<u64>) -> StakingPoolRow {
        StakingPoolRow {
            pool_hex: hex::encode([id; 32]),
            operator_hex: None,
            registered_height: Some(Decimal::from(1)),
            status: if power.is_some() {
                StakingPoolStatus::Active
            } else {
                StakingPoolStatus::Inactive
            },
            candidate_eligibility: StakingCandidateEligibility::Unknown,
            active_at_finalized_cut: power.is_some(),
            active_consensus_key_hex: None,
            emitted_consensus_key_hex: None,
            accepted_consensus_key_hex: None,
            accepted_rotation_effective_height: None,
            amounts: Some(StakingPoolAmounts {
                active_voting_power: power.map(Decimal::from),
                backing_quanta: Decimal::from(9007199254740993),
                commission: None,
            }),
            serious_event: StakingPoolRisk::NoProvenEventAtCut,
        }
    }

    fn read() -> StakingPublicRead {
        let height = 5;
        let snapshot = AuthoritySnapshot {
            effective_height: 1,
            identity: [5; 32],
            powers: Vec::new(),
        };
        StakingPublicRead {
            cut: StakingPublicCut {
                context: Context {
                    network: [1; 32],
                    config: [2; 32],
                    profile: [3; 32],
                    genesis: [4; 32],
                },
                height,
                block: [6; 32],
                state: [7; 32],
                root: [8; 32],
            },
            query: StakingPublicQuery {
                sort: StakingPoolSort::PowerDescending,
                offset: 0,
                limit: 2,
                reward_height: None,
            },
            population_cap: cec_ledger::staking::MAX_LIVE_POOLS,
            finalized_authority: StakingAuthorityReference::new(height, &snapshot),
            emitted_authority: StakingAuthorityReference::new(height + 2, &snapshot),
            evidence_coverage: StakingEvidenceCoverage::FinalizedSeriousEventsAtCut,
            pools: vec![
                row(1, None),
                row(5, Some(9007199254740992)),
                row(4, Some(9007199254740993)),
                row(3, Some(9007199254740993)),
            ],
            reward: StakingRewardObservation::Verified(StakingRewardBlock {
                height: Decimal::from(height),
                coverage: StakingRewardCoverage::FinalizedBlockSourcesAndPoolAllocations,
                block_hex: hex::encode([6; 32]),
                authority_hex: hex::encode([5; 32]),
                sources: Some(StakingRewardSources {
                    subsidy_atoms: Decimal::from(9007199254740993),
                    collected_fees_atoms: Decimal::from(0),
                }),
                allocations: Some(Vec::new()),
            }),
        }
    }

    #[test]
    fn public_order_uses_exact_integers_full_id_ties_and_unknown_last() {
        let data = serde_json::to_value(read().into_display(false, false)).unwrap();
        assert_eq!(data["registered_population"], 4);
        assert_eq!(data["next_offset"], 2);
        assert_eq!(data["pools"][0]["pool_hex"], hex::encode([3; 32]));
        assert_eq!(data["pools"][1]["pool_hex"], hex::encode([4; 32]));
        assert_eq!(
            data["pools"][0]["amounts"]["active_voting_power"],
            "9007199254740993"
        );
        assert_eq!(
            data["reward"]["sources"],
            json!({"subsidy_atoms": "9007199254740993", "collected_fees_atoms": "0"})
        );

        let mut read = read();
        read.query.offset = 2;
        let display = read.into_display(false, false);
        assert_eq!(display.pools[0].pool_hex, hex::encode([5; 32]));
        assert_eq!(display.pools[1].pool_hex, hex::encode([1; 32]));
        let unknown = display.pools[1].amounts.as_ref().unwrap();
        assert!(unknown.active_voting_power.is_none());
        assert_eq!(unknown.backing_quanta, Decimal::from(9007199254740993));
    }

    #[test]
    fn public_hidden_amounts_remove_ranking_and_financial_payload() {
        let mut read = read();
        read.pools[0].serious_event = StakingPoolRisk::FinalizedSeriousEvent(StakingSeriousEvent {
            event_hex: hex::encode([9; 32]),
            verdict_hex: hex::encode([10; 32]),
            category: EvidenceCategory::DuplicateVote,
            offender_consensus_hex: hex::encode([11; 32]),
            attribution_height: Decimal::from(1),
            finalized_height: Decimal::from(2),
            finalized_block_hex: hex::encode([12; 32]),
            assessment: Some(StakingSeriousAssessment::PartiallyCollected),
            penalty: Some(StakingPenalty {
                basis_quanta: Decimal::from(9007199254740993),
                assessed_quanta: Decimal::from(3),
                collected_quanta: Decimal::from(2),
                remaining_debt_quanta: Decimal::from(1),
            }),
            account_impact: StakingAccountImpact::Unknown,
        });
        let visible = serde_json::to_value(&read.pools[0].serious_event).unwrap();
        assert_eq!(visible["assessment"], "partially_collected");
        assert_eq!(visible["penalty"]["collected_quanta"], "2");
        let display = serde_json::to_value(read.into_display(true, false)).unwrap();
        assert_eq!(display["sort"], "id");
        assert_eq!(display["pools"][0]["pool_hex"], hex::encode([1; 32]));
        assert_eq!(display["pools"][1]["pool_hex"], hex::encode([3; 32]));
        for pool in display["pools"].as_array().unwrap() {
            assert!(pool.get("amounts").is_none());
        }
        assert_eq!(
            display["pools"][0]["serious_event"]["account_impact"],
            "unknown"
        );
        assert!(
            display["pools"][0]["serious_event"]
                .get("penalty")
                .is_none()
        );
        assert!(
            display["pools"][0]["serious_event"]
                .get("assessment")
                .is_none()
        );
        assert!(display["reward"].get("sources").is_none());
        assert!(display["reward"].get("allocations").is_none());
        assert!(!display.to_string().contains("9007199254740993"));
    }

    #[test]
    fn public_simple_keeps_cut_current_rate_and_block_sources() {
        let mut read = read();
        let commission = StakingPoolCommission {
            scale: COMMISSION_SCALE,
            current_rate: 50_000,
            current_maximum: 50_000,
            current_effective_height: Decimal::from(0),
            chronology: Some(StakingCommissionChronology {
                original_rate_ceiling: 50_000,
                original_rate: 50_000,
                original_maximum: 50_000,
                accepted_rate: 20_000,
                accepted_maximum: 30_000,
                current_change: None,
                latest_accepted_effective_height: Decimal::from(7),
                pending: None,
            }),
        };
        let advanced_commission = serde_json::to_value(&commission).unwrap();
        assert_eq!(advanced_commission["accepted_rate"], 20_000);
        assert_eq!(advanced_commission["current_rate"], 50_000);
        read.query.sort = StakingPoolSort::Id;
        read.pools[0].amounts.as_mut().unwrap().commission = Some(commission);
        let simple = serde_json::to_value(read.into_display(false, true)).unwrap();
        assert_eq!(simple["asset_hex"], hex::encode(cec_nam::note::NATIVE));
        assert_eq!(simple["cut"]["finalized_height"], "5");
        assert_eq!(simple["cut"]["block_hex"], hex::encode([6; 32]));
        assert!(simple["cut"].get("state_hex").is_none());
        assert!(simple.get("emitted_authority").is_none());
        let pricing = &simple["pools"][0]["amounts"]["commission"];
        assert_eq!(pricing["current_rate"], 50_000);
        assert!(pricing.get("accepted_rate").is_none());
        assert_eq!(simple["reward"]["coverage"], "finalized_block_sources");
        assert_eq!(simple["reward"]["sources"]["collected_fees_atoms"], "0");
        assert!(simple["reward"].get("allocations").is_none());
    }

    #[test]
    #[ignore = "explicit independently pinned public snapshots from the current B02-F1 offline writer"]
    fn retained_b02_f1_commission_and_historical_funded_reward() {
        use cec_ledger::staking::{
            Config, EVIDENCE_SECONDS, TRUST_SECONDS, UNBONDING_SECONDS, live_registry_profile,
        };
        use cec_nam::{
            dpos::admin::ControlRequest,
            genesis::{Genesis, Trust},
        };
        use sha2::{Digest, Sha256};
        use std::path::PathBuf;

        let root = PathBuf::from(
            std::env::var_os("CEC_S05_B02_PUBLIC_SNAPSHOTS")
                .expect("path to the completed current-code B02-F1 writer directory"),
        );
        // Select the expected digests independently of the directory given to
        // this reader. An older source-bound owner proof must still refuse.
        let expected_hashes = std::env::var("CEC_S05_B02_PUBLIC_SHA256S")
            .expect("six independently selected public digests in reader order");
        let mut expected_hashes = expected_hashes.split_ascii_whitespace();
        crate::secret_store::private_dir(&root).unwrap();
        let mut public = |name: &str, limit: usize| {
            let bytes = crate::secret_store::read_private(&root.join(name), limit).unwrap();
            assert_eq!(
                hex::encode(Sha256::digest(&bytes)),
                expected_hashes.next().expect("expected public digest"),
                "{name}"
            );
            bytes
        };

        let raw_genesis = public("genesis.bin", 64 * 1024);
        let pins = public("initialization-pins.txt", 512);
        let pins: Vec<Id> = std::str::from_utf8(&pins)
            .unwrap()
            .lines()
            .map(|line| hex::decode(line).unwrap().try_into().unwrap())
            .collect();
        let trust = Trust {
            artifact: pins[0],
            proof: pins[1],
            policy: pins[2],
        };
        let genesis = Genesis::authenticate(&raw_genesis, &trust).unwrap();
        let config = Config {
            initial_height: 1,
            protocol_minimum: 1,
            trust_seconds: TRUST_SECONDS,
            evidence_seconds: EVIDENCE_SECONDS,
            unbonding_seconds: UNBONDING_SECONDS,
            local_profile: live_registry_profile(),
        };
        let at_six = State::decode(
            &genesis,
            &trust,
            config,
            &public("height-6.staking", 128 * 1024),
        )
        .unwrap();
        let at_twelve = State::decode(
            &genesis,
            &trust,
            config,
            &public("final-staking.bin", 128 * 1024),
        )
        .unwrap();
        assert_eq!((at_six.height(), at_twelve.height()), (6, 12));
        let first = public("commission-R2.request", 16 * 1024);
        let second = public("commission-R10.request", 16 * 1024);
        assert!(expected_hashes.next().is_none());
        let pool = ControlRequest::decode(&first).unwrap().pool;
        assert_eq!(ControlRequest::decode(&second).unwrap().pool, pool);
        let confirms_source = |state: &State, change: &StakingCommissionChange, raw: &[u8]| {
            let request_id = hex::decode(&change.request_hex)
                .unwrap()
                .try_into()
                .unwrap();
            let receipt = state.checked_control_receipt(request_id).unwrap().unwrap();
            let request = receipt.request().unwrap().encode().unwrap();
            assert!(request.as_slice() == raw);
        };

        let pending = commission(&at_six, at_six.candidate(pool).unwrap()).unwrap();
        assert_eq!(
            (pending.current_rate, pending.current_maximum),
            (50_000, 50_000)
        );
        assert_eq!(pending.current_effective_height, Decimal::from(0));
        let pending = pending.chronology.unwrap();
        assert_eq!(
            (pending.original_rate, pending.original_maximum),
            (50_000, 50_000)
        );
        assert_eq!(
            (pending.accepted_rate, pending.accepted_maximum),
            (20_000, 30_000)
        );
        assert_eq!(pending.latest_accepted_effective_height, Decimal::from(7));
        assert!(pending.current_change.is_none());
        let pending = pending.pending.unwrap();
        assert_eq!(
            (
                pending.accepted_height,
                pending.snapshot_height,
                pending.effective_height
            ),
            (Decimal::from(2), Decimal::from(5), Decimal::from(7))
        );
        confirms_source(&at_six, &pending, &first);

        let effective = commission(&at_twelve, at_twelve.candidate(pool).unwrap()).unwrap();
        assert_eq!(
            (effective.current_rate, effective.current_maximum),
            (10_000, 10_000)
        );
        assert_eq!(effective.current_effective_height, Decimal::from(12));
        let effective = effective.chronology.unwrap();
        assert_eq!(
            (effective.accepted_rate, effective.accepted_maximum),
            (10_000, 10_000)
        );
        assert!(effective.pending.is_none());
        let effective = effective.current_change.unwrap();
        assert_eq!(
            (
                effective.accepted_height,
                effective.snapshot_height,
                effective.effective_height
            ),
            (Decimal::from(10), Decimal::from(10), Decimal::from(12))
        );
        confirms_source(&at_twelve, &effective, &second);

        let pool_hex = hex::encode(pool);
        for (height, rate) in [(6, 50_000), (7, 20_000), (11, 20_000), (12, 10_000)] {
            let StakingRewardObservation::Verified(block) =
                reward(&at_twelve, height, None).unwrap()
            else {
                panic!("missing native funding at {height}");
            };
            let allocations = block.allocations.unwrap();
            let allocation = allocations
                .iter()
                .find(|row| row.pool_hex == pool_hex)
                .unwrap();
            assert_eq!(allocation.effective_commission_rate, rate);
        }

        let funded = at_twelve.funding_record(2).unwrap();
        let StakingRewardObservation::Verified(block) = reward(&at_twelve, 2, None).unwrap() else {
            panic!("missing historical R2 funded subsidy and fee");
        };
        let sources = block.sources.unwrap();
        assert!(funded.reward_atoms > 0);
        assert_eq!(funded.fee_atoms, 7);
        assert_eq!(sources.subsidy_atoms, Decimal::from(funded.reward_atoms));
        assert_eq!(sources.collected_fees_atoms, Decimal::from(7));
        let allocations = block.allocations.unwrap();
        assert_eq!(allocations.len(), 4);
        assert_eq!(
            allocations
                .iter()
                .map(|row| row.gross_funded_atoms.0)
                .sum::<u128>(),
            u128::from(funded.reward_atoms) + 7
        );
        let expected = &funded.allocations[&pool];
        let displayed = allocations
            .iter()
            .find(|row| row.pool_hex == pool_hex)
            .unwrap();
        assert!(expected.allocation_atoms > 0);
        assert_eq!(
            displayed.gross_funded_atoms,
            Decimal::from(expected.allocation_atoms)
        );
        assert_eq!(
            displayed.source_split,
            StakingRewardSourceSplit::CombinedAllocation
        );
        assert_eq!(displayed.effective_commission_rate, 50_000);
        assert_eq!(
            displayed.commission_quanta,
            Decimal::from(expected.commission.get())
        );
        assert_eq!(
            displayed.rounding.as_ref().unwrap().rate_carry,
            expected.rate_carry
        );
    }
}
