//! Read-only projection of sealed native participation facts and verified CEC
//! authority history. This module has no file, writer, signer or control handle.
use crate::{
    client_trust::{ClientClock, IndependentHeaderPin},
    genesis::ApplicationGenesis,
    native::NativeExecutable,
    observer::{BlockEvidence, ReplayError, VerifiedReplay},
};
use cec_core::{Id, block_context::ConsensusTime};
use cec_ledger::staking::{MAX_LIVE_POOLS, ParticipationSlot, ParticipationWindow};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Instant,
};

pub(crate) const MAX_OBSERVATION_DUTIES: u64 = 4096;
const MAX_ACTIVE_ROWS: usize = 32; // Existing staking registry's native bound.
const FACT_SCHEMA: &str = "cec-native-canonical-participation-v1";

/// Only the native frame decoder constructs these crate-private facts. Their
/// authentication scope is retained by VerifiedReplay, never by report JSON.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CanonicalParticipation {
    pub schema: String,
    pub duty_height: u64,
    pub round: u32,
    pub block_hash_hex: String,
    pub validators_hash_hex: String,
    pub slots: Vec<CanonicalSlot>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CanonicalSlot {
    pub consensus_hex: String,
    pub power: u64,
    pub slot: CanonicalSlotKind,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum CanonicalSlotKind {
    Commit,
    Nil,
    Absent,
}
impl From<CanonicalSlotKind> for ParticipationSlot {
    fn from(value: CanonicalSlotKind) -> Self {
        match value {
            CanonicalSlotKind::Commit => Self::Commit,
            CanonicalSlotKind::Nil => Self::Nil,
            CanonicalSlotKind::Absent => Self::Absent,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorSlot {
    Commit,
    SignedNil,
    Absent,
    NoDuty,
}

/// One observed duty from the signed successor. This DATA has no liveness
/// enforcement, penalty or authorization semantics.
#[derive(Debug, Serialize)]
pub struct OperatorParticipation {
    pub duty_height: u64,
    pub duty_block_hex: String,
    pub successor_height: u64,
    pub successor_block_hex: String,
    pub round: u32,
    pub slot: OperatorSlot,
    pub voting_power: Option<String>,
}

pub(super) struct OperatorDutyCut {
    duty_height: u64,
    duty_block: Id,
    successor_height: u64,
    successor_block: Id,
    round: u32,
    slots: Vec<(Id, u64, CanonicalSlotKind)>,
}

impl OperatorDutyCut {
    pub(super) fn check(
        replay: &VerifiedReplay,
        successor: &BlockEvidence,
        fact: CanonicalParticipation,
    ) -> Result<Self, ReplayError> {
        let duty = replay.tip_evidence().ok_or(ReplayError::Evidence)?;
        let mut authority = replay
            .ledger()
            .staking()
            .ok_or(ReplayError::Evidence)?
            .authority_at(duty.height)
            .map_err(|_| ReplayError::Evidence)?;
        if fact.schema != FACT_SCHEMA
            || fact.duty_height != duty.height
            || duty.height.checked_add(1) != Some(successor.height)
            || fact.round > i32::MAX as u32
            || id(&fact.block_hash_hex)? != duty.block_hash
            || id(&fact.validators_hash_hex)? != duty.validator_hash
            || fact.slots.is_empty()
            || fact.slots.len() > MAX_ACTIVE_ROWS
            || fact.slots.len() != authority.len()
        {
            return Err(ReplayError::Evidence);
        }
        authority.sort_unstable_by_key(|power| power.consensus);
        let mut slots = Vec::with_capacity(authority.len());
        for (slot, power) in fact.slots.into_iter().zip(authority) {
            let key = id(&slot.consensus_hex)?;
            if key != power.consensus
                || slot.power != power.power
                || slots.last().is_some_and(|(prior, _, _)| prior >= &key)
            {
                return Err(ReplayError::Evidence);
            }
            slots.push((key, power.power, slot.slot));
        }
        Ok(Self {
            duty_height: duty.height,
            duty_block: duty.block_hash,
            successor_height: successor.height,
            successor_block: successor.block_hash,
            round: fact.round,
            slots,
        })
    }

    pub(super) fn for_key(&self, key: Id) -> OperatorParticipation {
        let slot = self
            .slots
            .iter()
            .find(|(consensus, _, _)| *consensus == key);
        OperatorParticipation {
            duty_height: self.duty_height,
            duty_block_hex: hex::encode(self.duty_block),
            successor_height: self.successor_height,
            successor_block_hex: hex::encode(self.successor_block),
            round: self.round,
            slot: match slot.map(|(_, _, slot)| slot) {
                Some(CanonicalSlotKind::Commit) => OperatorSlot::Commit,
                Some(CanonicalSlotKind::Nil) => OperatorSlot::SignedNil,
                Some(CanonicalSlotKind::Absent) => OperatorSlot::Absent,
                None => OperatorSlot::NoDuty,
            },
            voting_power: slot.map(|(_, power, _)| power.to_string()),
        }
    }
}

/// Constructed diagnostic output, deliberately not an accepted input format or
/// a trust pin. Historical verification cannot attest current runtime policy.
#[derive(Debug, Serialize)]
pub struct ObservationReport {
    schema: &'static str,
    policy: Policy,
    provenance: Provenance,
    coverage: Coverage,
    freshness: Freshness,
    local_service: LocalService,
    pools: Vec<PoolObservation>,
    warnings: Vec<&'static str>,
}
#[derive(Debug, Serialize)]
struct Policy {
    release_scope: &'static str,
    participation: &'static str,
    automatic_liveness_punishment: bool,
    runtime_enforcement: &'static str,
    grant_authority: bool,
}
#[derive(Debug, Serialize)]
struct Provenance {
    chain_id: String,
    network_id: String,
    engine_genesis_sha256: String,
    cec_genesis_hash: String,
    genesis_state_hash: String,
    configuration_id: String,
    profile_id: String,
    proof_profile_id: String,
    verifier_sha256: String,
    cut_height: u64,
    cut_block_hash: String,
    cut_state_hash: String,
    successor_height: u64,
    successor_block_hash: String,
    successor_consensus_time: ConsensusTime,
    report_time: ConsensusTime,
    verification: &'static str,
}
#[derive(Debug, Serialize)]
struct Coverage {
    first_duty_height: u64,
    last_duty_height: u64,
    covered_duty_heights: u64,
    status: &'static str,
}
#[derive(Debug, Serialize)]
struct Freshness {
    current: bool,
    status: &'static str,
    latestness: &'static str,
    current_trust: &'static str,
}
#[derive(Debug, Serialize)]
struct LocalService {
    native: &'static str,
    sync: &'static str,
    signer: &'static str,
    lifecycle: &'static str,
    financial: &'static str,
}
#[derive(Debug, Serialize)]
struct PoolObservation {
    stable_pool: String,
    registered_at_cut: bool,
    registered_height: u64,
    accepted_paused_at_cut: bool,
    retired_at_cut: bool,
    effective_duty_at_cut: bool,
    range_counts: Counts,
    eligible_observed_samples: u64,
    first_eligible_duty: Option<u64>,
    last_eligible_duty: Option<u64>,
    no_duty_samples: u64,
    no_duty_segments: u64,
    window_reset_count: u64,
    historical_key_segments: Vec<KeySegment>,
    diagnostic_window: DiagnosticWindow,
}
#[derive(Clone, Copy, Debug, Default, Serialize, PartialEq, Eq)]
struct Counts {
    commit: u64,
    nil: u64,
    absent: u64,
}
impl Counts {
    fn add(&mut self, slot: ParticipationSlot) {
        match slot {
            ParticipationSlot::Commit => self.commit += 1,
            ParticipationSlot::Nil => self.nil += 1,
            ParticipationSlot::Absent => self.absent += 1,
        }
    }
    fn total(self) -> u64 {
        self.commit + self.nil + self.absent
    }
}
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
struct KeySegment {
    first_duty_height: u64,
    last_duty_height: u64,
    /// None is authenticated no-duty, not an unknown key or a missing sample.
    consensus_key: Option<String>,
    /// Decimal strings preserve exact native powers beyond JSON's safe integer.
    effective_power: String,
}
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum WindowStatus {
    Inactive,
    WarmingUp,
    Complete,
}
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum ReferenceVerdict {
    BelowReference,
    AtOrAboveReference,
}
#[derive(Debug, Serialize)]
struct DiagnosticWindow {
    reference: &'static str,
    required_samples: usize,
    required_observed_signatures: usize,
    denominator: u64,
    first_duty_height: Option<u64>,
    last_duty_height: Option<u64>,
    counts: Counts,
    status: WindowStatus,
    reference_verdict: Option<ReferenceVerdict>,
    enforcement: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Accumulator {
    window: ParticipationWindow,
    last_height: u64,
    key: Option<Id>,
    power: u64,
    totals: Counts,
    first_eligible: Option<u64>,
    last_eligible: Option<u64>,
    no_duty_samples: u64,
    no_duty_segments: u64,
    resets: u64,
    segments: Vec<KeySegment>,
}
impl Accumulator {
    /// `None` is supplied only after the caller has checked the complete duty
    /// roster. A key without a slot is unknown history and must refuse.
    fn observe(
        &mut self,
        height: u64,
        key: Option<Id>,
        power: u64,
        slot: Option<ParticipationSlot>,
    ) -> Result<(), ReplayError> {
        if self.last_height.checked_add(1) != Some(height)
            || height > MAX_OBSERVATION_DUTIES
            || match (key, slot) {
                (None, None) => power != 0,
                (Some(key), Some(_)) => key == [0; 32] || power == 0,
                _ => true,
            }
        {
            return Err(ReplayError::Evidence);
        }
        self.window
            .observe(height, slot)
            .map_err(|_| ReplayError::Evidence)?;
        let new_segment = self.last_height == 0 || self.key != key || self.power != power;
        if new_segment {
            self.segments.push(KeySegment {
                first_duty_height: height,
                last_duty_height: height,
                consensus_key: key.map(hex::encode),
                effective_power: power.to_string(),
            });
            if key.is_none() {
                self.no_duty_segments += 1;
                // Initial inactivity is a segment, not loss of an existing window.
                self.resets += u64::from(self.key.is_some());
            }
        } else {
            self.segments
                .last_mut()
                .ok_or(ReplayError::Evidence)?
                .last_duty_height = height;
        }
        match slot {
            Some(slot) => {
                self.totals.add(slot);
                self.first_eligible.get_or_insert(height);
                self.last_eligible = Some(height);
            }
            None => self.no_duty_samples += 1,
        }
        self.last_height = height;
        self.key = key;
        self.power = power;
        Ok(())
    }
    fn diagnostic_window(&self) -> DiagnosticWindow {
        let (commit, nil, absent) = self.window.counts();
        let counts = Counts {
            commit: commit as u64,
            nil: nil as u64,
            absent: absent as u64,
        };
        let denominator = counts.total();
        let verdict = self.window.meets_observed_participation();
        DiagnosticWindow {
            reference: "HISTORICAL_1000_950_OBSERVATION_ONLY",
            required_samples: ParticipationWindow::ELIGIBLE_BLOCKS,
            required_observed_signatures: ParticipationWindow::REQUIRED_SIGNATURES,
            denominator,
            first_duty_height: (denominator != 0).then(|| self.last_height + 1 - denominator),
            last_duty_height: (denominator != 0).then_some(self.last_height),
            counts,
            status: if self.key.is_none() {
                WindowStatus::Inactive
            } else if verdict.is_none() {
                WindowStatus::WarmingUp
            } else {
                WindowStatus::Complete
            },
            reference_verdict: verdict.map(|met| {
                if met {
                    ReferenceVerdict::AtOrAboveReference
                } else {
                    ReferenceVerdict::BelowReference
                }
            }),
            enforcement: false,
        }
    }
}

fn id(value: &str) -> Result<Id, ReplayError> {
    let mut decoded = [0; 32];
    if value.len() != 64
        || hex::decode_to_slice(value, &mut decoded).is_err()
        || hex::encode(decoded) != value
    {
        return Err(ReplayError::Evidence);
    }
    Ok(decoded)
}
fn same_block(left: &BlockEvidence, right: &BlockEvidence) -> bool {
    left.height == right.height
        && left.consensus_time == right.consensus_time
        && left.block_hash == right.block_hash
        && left.block_file_sha256 == right.block_file_sha256
        && left.commit_file_sha256 == right.commit_file_sha256
        && left.data_hash == right.data_hash
        && left.validator_hash == right.validator_hash
        && left.result_hash == right.result_hash
        && left.state_hash == right.state_hash
        && left.resource_usage == right.resource_usage
        && left.fee_rates == right.fee_rates
}

/// Observe one independently pinned historical cut through the ordinary native
/// verifier and CEC replay. Reuse the verified F prefix to authenticate F+1; no
/// private state or live service is opened. This API never creates current trust.
#[allow(clippy::too_many_arguments)]
pub fn observe_history(
    genesis: &ApplicationGenesis,
    helper: &Path,
    engine_genesis: &Path,
    blocks: &Path,
    height: u64,
    pin: IndependentHeaderPin,
    clock: &mut impl ClientClock,
    deadline: Instant,
) -> Result<ObservationReport, Box<dyn std::error::Error>> {
    if height == 0
        || height > MAX_OBSERVATION_DUTIES
        || Instant::now() >= deadline
        || !genesis
            .native_executable()
            .is_some_and(|executable| executable.participation())
    {
        return Err(ReplayError::Evidence.into());
    }
    let cut = VerifiedReplay::replay_participation_until(
        genesis,
        helper,
        engine_genesis,
        blocks,
        height,
        deadline,
    )?;
    let followed = cut.extend_until(
        genesis,
        helper,
        engine_genesis,
        blocks,
        height + 1,
        deadline,
    )?;
    pin.check_historical(
        genesis,
        followed.blocks().last().ok_or(ReplayError::Evidence)?,
    )?;
    let verifier_sha256 = id(&NativeExecutable::participation_binary_sha256()?)?;
    let report_time = clock.now()?;
    if Instant::now() >= deadline {
        return Err(ReplayError::Evidence.into());
    }
    Ok(project(&cut, &followed, report_time, verifier_sha256)?)
}

/// Project the full duty range 1..=F from F+1's sealed canonical facts. The
/// caller independently selects the trusted public context/cut and owns the
/// supplied verifier identity. This result is always historical, never current.
/// No input pathname is reopened and neither borrowed replay can be mutated.
pub(crate) fn project(
    cut: &VerifiedReplay,
    followed: &VerifiedReplay,
    report_time: ConsensusTime,
    verifier_sha256: Id,
) -> Result<ObservationReport, ReplayError> {
    report_time.validate().map_err(|_| ReplayError::Evidence)?;
    let height = cut.ledger().height();
    let successor_height = height.checked_add(1).ok_or(ReplayError::Evidence)?;
    let staking = cut.ledger().staking().ok_or(ReplayError::Evidence)?;
    let followed_staking = followed.ledger().staking().ok_or(ReplayError::Evidence)?;
    let descriptor = cut.ledger().descriptor();
    if height == 0
        || height > MAX_OBSERVATION_DUTIES
        || !staking.config().authority_continuity()
        || verifier_sha256 == [0; 32]
        || followed.ledger().height() != successor_height
        || cut.blocks().len() != height as usize
        || followed.blocks().len() != successor_height as usize
        || cut.engine_genesis_sha256() != followed.engine_genesis_sha256()
        || cut.genesis_state_hash() != followed.genesis_state_hash()
        || cut.ledger().genesis_hash() != followed.ledger().genesis_hash()
        || descriptor.bytes() != followed.ledger().descriptor().bytes()
        || staking.binding() != followed_staking.binding()
        || staking.config() != followed_staking.config()
        || cut.prefix().chain_id() != followed.prefix().chain_id()
    {
        return Err(ReplayError::Evidence);
    }
    for (index, block) in followed.blocks().iter().enumerate() {
        if block.height != index as u64 + 1
            || (index < height as usize && !same_block(&cut.blocks()[index], block))
        {
            return Err(ReplayError::Evidence);
        }
    }
    let cut_block = &cut.blocks()[height as usize - 1];
    let successor = &followed.blocks()[height as usize];
    let successor_time = successor.consensus_time.ok_or(ReplayError::Evidence)?;
    successor_time
        .validate()
        .map_err(|_| ReplayError::Evidence)?;
    if cut_block.block_hash != cut.native_tip()
        || cut_block.state_hash != cut.ledger().state_hash()
        || successor.block_hash != followed.native_tip()
        || successor.state_hash != followed.ledger().state_hash()
        || report_time < successor_time
    {
        return Err(ReplayError::Evidence);
    }
    let facts = followed
        .canonical_participation()
        .ok_or(ReplayError::Evidence)?;
    if facts.len() != height as usize {
        return Err(ReplayError::Evidence);
    }
    let pools = staking.pool_ids();
    if pools.is_empty() || pools.len() > MAX_LIVE_POOLS {
        return Err(ReplayError::Evidence);
    }
    let mut accumulators: BTreeMap<_, _> = pools
        .iter()
        .map(|pool| (*pool, Accumulator::default()))
        .collect();
    for (index, fact) in facts.iter().enumerate() {
        let duty = index as u64 + 1;
        let duty_block = &followed.blocks()[index];
        if fact.schema != FACT_SCHEMA
            || fact.duty_height != duty
            || fact.round > i32::MAX as u32
            || id(&fact.block_hash_hex)? != duty_block.block_hash
            || id(&fact.validators_hash_hex)? != duty_block.validator_hash
            || fact.slots.is_empty()
            || fact.slots.len() > MAX_ACTIVE_ROWS
        {
            return Err(ReplayError::Evidence);
        }
        let authority = staking
            .authority_at(duty)
            .map_err(|_| ReplayError::Evidence)?;
        if authority.len() != fact.slots.len() || authority.len() > MAX_ACTIVE_ROWS {
            return Err(ReplayError::Evidence);
        }
        let mut by_key = BTreeMap::new();
        let mut seen_pools = BTreeSet::new();
        for power in authority {
            if power.consensus == [0; 32]
                || power.power == 0
                || !accumulators.contains_key(&power.pool)
                || !seen_pools.insert(power.pool)
                || by_key.insert(power.consensus, power).is_some()
            {
                return Err(ReplayError::Evidence);
            }
        }
        let mut observed = BTreeMap::new();
        let mut previous = None;
        for slot in &fact.slots {
            let key = id(&slot.consensus_hex)?;
            let power = by_key.get(&key).ok_or(ReplayError::Evidence)?;
            if previous.is_some_and(|old| old >= key) || slot.power != power.power {
                return Err(ReplayError::Evidence);
            }
            previous = Some(key);
            if observed
                .insert(
                    power.pool,
                    (key, slot.power, ParticipationSlot::from(slot.slot)),
                )
                .is_some()
            {
                return Err(ReplayError::Evidence);
            }
        }
        for (pool, accumulator) in &mut accumulators {
            if let Some((key, power, slot)) = observed.get(pool) {
                accumulator.observe(duty, Some(*key), *power, Some(*slot))?;
            } else {
                // Exact roster membership was authenticated above; this is
                // genuinely no duty, never missing or malformed slot data.
                accumulator.observe(duty, None, 0, None)?;
            }
        }
    }
    let mut reports = Vec::with_capacity(pools.len());
    let mut warming_up = false;
    for (pool, accumulator) in accumulators {
        let candidate = staking.candidate(pool).ok_or(ReplayError::Evidence)?;
        let diagnostic_window = accumulator.diagnostic_window();
        warming_up |= diagnostic_window.status == WindowStatus::WarmingUp;
        reports.push(PoolObservation {
            stable_pool: hex::encode(pool),
            registered_at_cut: true,
            registered_height: candidate.registered_height,
            accepted_paused_at_cut: candidate.paused,
            retired_at_cut: candidate.retired,
            effective_duty_at_cut: accumulator.key.is_some(),
            range_counts: accumulator.totals,
            eligible_observed_samples: accumulator.totals.total(),
            first_eligible_duty: accumulator.first_eligible,
            last_eligible_duty: accumulator.last_eligible,
            no_duty_samples: accumulator.no_duty_samples,
            no_duty_segments: accumulator.no_duty_segments,
            window_reset_count: accumulator.resets,
            historical_key_segments: accumulator.segments,
            diagnostic_window,
        });
    }
    let mut warnings = vec!["HISTORICAL_OR_STALE", "OBSERVED_ABSENCE_NOT_FAULT"];
    if warming_up {
        warnings.push("INSUFFICIENT_WINDOW");
    }
    Ok(ObservationReport {
        schema: "cec-dpos-participation-observation-v1",
        policy: Policy {
            release_scope: "INITIAL_SYNTHETIC_TESTNET",
            participation: "OBSERVATION_ONLY",
            automatic_liveness_punishment: false,
            runtime_enforcement: "NOT_ATTESTED",
            grant_authority: false,
        },
        provenance: Provenance {
            chain_id: cut.prefix().chain_id().to_owned(),
            network_id: hex::encode(descriptor.network_id()),
            engine_genesis_sha256: hex::encode(cut.engine_genesis_sha256()),
            cec_genesis_hash: hex::encode(cut.ledger().genesis_hash()),
            genesis_state_hash: hex::encode(cut.genesis_state_hash()),
            configuration_id: hex::encode(descriptor.configuration_id()),
            profile_id: hex::encode(staking.config().local_profile),
            proof_profile_id: hex::encode(descriptor.profile_id()),
            verifier_sha256: hex::encode(verifier_sha256),
            cut_height: height,
            cut_block_hash: hex::encode(cut.native_tip()),
            cut_state_hash: hex::encode(cut.ledger().state_hash()),
            successor_height,
            successor_block_hash: hex::encode(successor.block_hash),
            successor_consensus_time: successor_time,
            report_time,
            verification: "NATIVE_SIGNATURES_AND_CEC_REPLAY",
        },
        coverage: Coverage {
            first_duty_height: 1,
            last_duty_height: height,
            covered_duty_heights: height,
            status: "VERIFIED_COMPLETE_RANGE",
        },
        freshness: Freshness {
            current: false,
            status: "HISTORICAL",
            latestness: "NOT_ESTABLISHED",
            current_trust: "NOT_EVALUATED_FOR_CURRENT_USE",
        },
        local_service: LocalService {
            native: "NOT_OBSERVED",
            sync: "NOT_OBSERVED",
            signer: "NOT_OBSERVED",
            lifecycle: "NOT_OBSERVED",
            financial: "NOT_OBSERVED",
        },
        pools: reports,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projection_unknown_and_gaps_refuse_without_zero_filling() {
        let mut accumulator = Accumulator::default();
        for (height, key, power, slot) in [
            (0, None, 0, None),
            (2, None, 0, None),
            (1, Some([1; 32]), 10, None),
            (1, None, 0, Some(ParticipationSlot::Absent)),
            (1, Some([1; 32]), 0, Some(ParticipationSlot::Commit)),
        ] {
            assert!(matches!(
                accumulator.observe(height, key, power, slot),
                Err(ReplayError::Evidence)
            ));
            assert_eq!(accumulator, Accumulator::default());
        }
        accumulator
            .observe(1, Some([1; 32]), 10, Some(ParticipationSlot::Nil))
            .unwrap();
        let saved = accumulator.clone();
        for height in [0, 1, 3] {
            assert!(accumulator.observe(height, None, 0, None).is_err());
            assert_eq!(accumulator, saved);
        }
    }

    #[test]
    fn projection_rotation_preserves_window_and_no_duty_resets_once() {
        let mut accumulator = Accumulator::default();
        accumulator.observe(1, None, 0, None).unwrap();
        accumulator.observe(2, None, 0, None).unwrap();
        accumulator
            .observe(3, Some([1; 32]), 10, Some(ParticipationSlot::Commit))
            .unwrap();
        accumulator
            .observe(4, Some([2; 32]), 10, Some(ParticipationSlot::Nil))
            .unwrap();
        let window = accumulator.diagnostic_window();
        assert_eq!(window.status, WindowStatus::WarmingUp);
        assert_eq!(window.reference_verdict, None);
        assert_eq!(window.denominator, 2);
        assert_eq!(
            (window.first_duty_height, window.last_duty_height),
            (Some(3), Some(4))
        );
        assert_eq!(
            window.counts,
            Counts {
                commit: 1,
                nil: 1,
                absent: 0
            }
        );
        assert_eq!(accumulator.resets, 0);
        accumulator.observe(5, None, 0, None).unwrap();
        accumulator.observe(6, None, 0, None).unwrap();
        assert_eq!(
            accumulator.diagnostic_window().status,
            WindowStatus::Inactive
        );
        assert_eq!(accumulator.diagnostic_window().denominator, 0);
        accumulator
            .observe(7, Some([2; 32]), 10, Some(ParticipationSlot::Absent))
            .unwrap();
        let window = accumulator.diagnostic_window();
        assert_eq!(window.denominator, 1);
        assert_eq!(
            (window.first_duty_height, window.last_duty_height),
            (Some(7), Some(7))
        );
        assert_eq!(
            accumulator.totals,
            Counts {
                commit: 1,
                nil: 1,
                absent: 1
            }
        );
        assert_eq!(accumulator.no_duty_samples, 4);
        assert_eq!(accumulator.no_duty_segments, 2);
        assert_eq!(accumulator.resets, 1);
        assert_eq!(
            accumulator
                .segments
                .iter()
                .map(|s| (s.first_duty_height, s.last_duty_height))
                .collect::<Vec<_>>(),
            vec![(1, 2), (3, 3), (4, 4), (5, 6), (7, 7)]
        );
        assert_eq!(accumulator.segments[3].consensus_key, None);
    }

    #[test]
    fn projection_full_zero_window_is_data_without_enforcement() {
        let mut accumulator = Accumulator::default();
        for height in 1..=1000 {
            accumulator
                .observe(height, Some([1; 32]), 10, Some(ParticipationSlot::Absent))
                .unwrap();
        }
        let window = accumulator.diagnostic_window();
        assert_eq!(window.status, WindowStatus::Complete);
        assert_eq!(
            window.reference_verdict,
            Some(ReferenceVerdict::BelowReference)
        );
        assert_eq!(window.denominator, 1000);
        assert_eq!(
            window.counts,
            Counts {
                commit: 0,
                nil: 0,
                absent: 1000
            }
        );
        assert_eq!(
            (window.first_duty_height, window.last_duty_height),
            (Some(1), Some(1000))
        );
        assert!(!window.enforcement);
        // A repeated read does not advance a height or invent another absence.
        let saved = accumulator.clone();
        assert_eq!(
            serde_json::to_value(window).unwrap(),
            serde_json::to_value(accumulator.diagnostic_window()).unwrap()
        );
        assert_eq!(accumulator, saved);
    }

    #[test]
    fn projection_wire_rows_are_closed_and_slot_names_exact() {
        let valid = serde_json::json!({
            "schema": FACT_SCHEMA, "duty_height": 1, "round": 0,
            "block_hash_hex": "00".repeat(32),
            "validators_hash_hex": "00".repeat(32),
            "slots": [{"consensus_hex": "01".repeat(32), "power": 10, "slot": "NIL"}]
        });
        assert!(serde_json::from_value::<CanonicalParticipation>(valid.clone()).is_ok());
        let mut extra = valid.clone();
        extra["verified"] = true.into();
        assert!(serde_json::from_value::<CanonicalParticipation>(extra).is_err());
        let mut unknown = valid.clone();
        unknown["slots"][0]["slot"] = "UNKNOWN".into();
        assert!(serde_json::from_value::<CanonicalParticipation>(unknown).is_err());
        let mut extra_slot = valid;
        extra_slot["slots"][0]["fault"] = true.into();
        assert!(serde_json::from_value::<CanonicalParticipation>(extra_slot).is_err());
    }
}
