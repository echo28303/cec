//! A passive view of the selected Linux signer owner and independently verified
//! public staking DATA. Each source keeps its own cut and freshness.

use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use cec_abci::participation::{OperatorParticipation, OperatorSlot};
use cec_node::operator::{
    Health, NetworkContext, Observation, Phase, Resources, SignerState, SignerStatus,
};
use serde::Serialize;

use super::test_service::{refused, same_context};
use crate::{
    Result, WalletError,
    interactive_authority::Session,
    native_network::{AccountRoute, NativeNetwork},
    native_session::NativeWallet,
    native_staking_public::{
        Decimal, StakingPoolRisk, StakingPoolStatus, StakingPublicCut, StakingPublicCutDisplay,
        StakingPublicRead,
    },
};

const LOCAL_FRESH_MS: u64 = 15_000;
const PARTICIPATION_LIMIT: Duration = Duration::from_secs(5);
type RegistryRead = (
    StakingPublicCut,
    StakingPublicRead,
    Option<OperatorParticipation>,
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStatus {
    Current,
    Historical,
    Unknown,
    Unavailable,
    Guarded,
}

#[derive(Serialize)]
pub struct Evidence {
    pub source: &'static str,
    pub status: EvidenceStatus,
    pub sampled_unix_ms: Option<u64>,
    pub age_ms: Option<u64>,
    pub fresh_for_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CutAgreement {
    Same,
    SignedSuccessor,
    Crossed,
    Unknown,
}

#[derive(Serialize)]
pub struct ObservedCut {
    pub height: u64,
    pub block_hex: String,
    pub state_hex: String,
    pub control_epoch: Option<u64>,
}

#[derive(Serialize)]
pub struct ChainHealth {
    pub evidence: Evidence,
    /// Local observation. The independent signed registry cut is below.
    pub observed: Option<ObservedCut>,
    pub last_verified_local: Option<ObservedCut>,
    pub signer_agreement: CutAgreement,
}

#[derive(Serialize)]
pub struct NodeHealth {
    pub evidence: Evidence,
    pub phase: Phase,
    pub service_lifecycle: Option<String>,
    pub native_state: Option<String>,
    pub native_progress_state: Option<String>,
    pub sync_state: Option<String>,
    pub consensus_ready: Option<bool>,
    pub node_running: Option<bool>,
    pub guard_running: Option<bool>,
}

#[derive(Serialize)]
pub struct FinancialHealth {
    pub evidence: Evidence,
    pub ready: Option<bool>,
    pub signing_halted: Option<bool>,
    pub writer_height: Option<u64>,
    pub writer_state_hex: Option<String>,
    pub durable_sequence: Option<u64>,
}

#[derive(Serialize)]
pub struct PoolHealth {
    pub pool_hex: String,
    pub status: StakingPoolStatus,
    pub has_duty_at_cut: bool,
    pub voting_power: Option<Decimal>,
}

#[derive(Serialize)]
pub struct RegistryHealth {
    pub status: EvidenceStatus,
    pub cut: Option<StakingPublicCutDisplay>,
    pub registered_population: Option<usize>,
    pub pool: Option<PoolHealth>,
    pub local_agreement: CutAgreement,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SlashingEvidence {
    Unknown,
    UnsupportedAtVerifiedCut,
    NoProvenEventAtVerifiedCut,
    FinalizedSeriousEventAtVerifiedCut,
}

#[derive(Serialize)]
pub struct OperatorHealthFacts {
    pub evidence: Evidence,
    pub registry: RegistryHealth,
    /// Only independent authenticated duty history could supply observations.
    pub participation: EvidenceStatus,
    pub participation_source: &'static str,
    pub participation_sample: Option<OperatorParticipation>,
    pub participation_observation_only: bool,
    pub slashing: SlashingEvidence,
}

#[derive(Serialize)]
pub struct ResourceHealth {
    pub evidence: Evidence,
    pub facts: Resources,
    pub minimum_available_bytes: u64,
    pub minimum_available_inodes: u64,
    pub below_floor: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Attention {
    ChainObservationUnknown,
    NativeConsensusNotReady,
    SignerNotReady,
    CrossedObservationCuts,
    FinancialReadinessUnknown,
    FinancialNotReady,
    RegistryNotCurrent,
    StoppedWithDutyAtLastVerifiedCut,
    MissedDutyAtVerifiedCut,
    ResourceFloorUnknown,
    BelowResourceFloor,
}

#[derive(Serialize)]
pub struct OperatorHealth {
    pub network: NetworkContext,
    pub chain: ChainHealth,
    pub node: NodeHealth,
    pub signer_evidence: Evidence,
    pub signer: SignerStatus,
    pub financial: FinancialHealth,
    pub operator: OperatorHealthFacts,
    pub resource: ResourceHealth,
    pub attention: Vec<Attention>,
    pub sample_ms: u64,
}

impl NativeWallet {
    /// Read the already enrolled local owner under the exact selected account.
    /// A missing signer selection has no local health capability.
    pub fn local_test_operator_health(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
    ) -> Result<Option<OperatorHealth>> {
        self.check_account_capability_scope()?;
        let (pin, account, context) = network.local_node_selection(self, session, account)?;
        let started = Instant::now();
        let owner = {
            let slot = self.local_node.try_lock().map_err(|_| WalletError::Busy)?;
            slot.as_ref()
                .filter(|selected| selected.owner.s12_operator())
                .map(|selected| {
                    selected.check(true, pin, account, context)?;
                    Ok::<_, WalletError>((
                        selected.context,
                        selected.owner.signer_owner_generation(),
                        selected.owner.enrolled_signer_key(),
                    ))
                })
                .transpose()?
        };
        let chain = self.authority.chain_trust().map_err(refused)?;
        let registry_started = Instant::now();
        let registry = owner.and_then(|(_, _, key)| {
            chain
                .as_ref()?
                .operator_staking_public(key?, registry_started + PARTICIPATION_LIMIT)
                .ok()
                .flatten()
                .filter(|(registry, _)| {
                    let source = &registry.cut.context;
                    context.network == source.network
                        && context.configuration == source.config
                        && context.profile == source.profile
                        && context.genesis == source.genesis
                })
        });
        let registry_at = unix_ms();
        let registry = registry.map(|(registry, duty)| {
            let cut = registry.cut.clone();
            (cut, registry, duty)
        });
        let node_started = Instant::now();
        let sample = {
            let mut slot = self.local_node.try_lock().map_err(|_| WalletError::Busy)?;
            let selected = slot
                .as_mut()
                .filter(|selected| selected.owner.s12_operator());
            match (owner, selected) {
                (Some((native, generation, key)), Some(selected)) => {
                    selected.check(true, pin, account, context)?;
                    if selected.owner.signer_owner_generation() != generation
                        || selected.owner.enrolled_signer_key() != key
                    {
                        return Err(WalletError::Busy);
                    }
                    let observation = selected.owner.observe_health();
                    let signer_started = Instant::now();
                    let signer = selected.owner.observe_signer();
                    Some((native, generation, key, observation, signer, signer_started))
                }
                (None, None) => None,
                _ => return Err(WalletError::Busy),
            }
        };
        let _vault = crate::protected_setup::current_read_lease(&self.directory)?;
        self.authority
            .publish_session(session, || {
                let _network = network.lease_local_node_selection()?;
                let slot = self.local_node.try_lock().map_err(|_| WalletError::Busy)?;
                let selected = slot
                    .as_ref()
                    .filter(|selected| selected.owner.s12_operator());
                let Some((native, generation, key, observations, signer, signer_started)) = sample
                else {
                    return if selected.is_none() {
                        Ok(None)
                    } else {
                        Err(WalletError::Busy)
                    };
                };
                let selected = selected.ok_or(WalletError::Busy)?;
                selected.check(true, pin, account, context)?;
                if !same_context(context, &native)
                    || selected.owner.signer_owner_generation() != generation
                    || selected.owner.enrolled_signer_key() != key
                {
                    return Err(WalletError::Busy);
                }
                let mut inputs = Some((observations, signer));
                let mut publish = |registry| {
                    let (observations, signer) = inputs.take().ok_or(WalletError::Busy)?;
                    Ok(Some(project(
                        native,
                        observations,
                        signer,
                        registry,
                        started,
                        node_started,
                        signer_started,
                        registry_started,
                        registry_at,
                    )))
                };
                if let Some((cut, registry, duty)) = registry
                    && let Some(original) = chain.as_ref()
                    && let Some(current) = self.authority.chain_trust().map_err(refused)?
                    && Arc::ptr_eq(original, &current)
                    && let Ok(snapshot) = current
                        .with_staking_cut(&cut, || publish(Some((cut.clone(), registry, duty))))
                {
                    return snapshot;
                }
                publish(None)
            })
            .map_err(refused)?
    }
}

#[allow(clippy::too_many_arguments)]
fn project(
    network: NetworkContext,
    observation: Observation,
    mut signer: SignerStatus,
    registry: Option<RegistryRead>,
    started: Instant,
    node_started: Instant,
    signer_started: Instant,
    registry_started: Instant,
    registry_at: Option<u64>,
) -> OperatorHealth {
    let mut attention = Vec::new();
    let health = observation.health.as_ref();
    let sample_ms = elapsed_ms(started);
    let node_ms = elapsed_ms(node_started);
    let node_age = health
        .and_then(|health| health.observation_age_ms)
        .map(|age| age.saturating_add(node_ms));
    let node_fresh = health.zip(node_age).is_some_and(|(health, age)| {
        health.sampled_unix_ms.is_some() && age <= health.fresh_for_ms
    });
    let observed = health.filter(|_| node_fresh).and_then(local_cut);
    if observed.is_none() {
        attention.push(Attention::ChainObservationUnknown);
    }
    let consensus_ready = health.filter(|_| node_fresh).map(|h| h.consensus_ready);
    if consensus_ready != Some(true) {
        attention.push(Attention::NativeConsensusNotReady);
    }
    let source_time = health.and_then(|h| h.sampled_unix_ms);
    let node_fresh_for = health.map(|h| h.fresh_for_ms);
    let node_status = if observation.phase == Phase::Unknown
        || (observation.phase == Phase::Running && !node_fresh)
    {
        EvidenceStatus::Unknown
    } else {
        EvidenceStatus::Current
    };
    let node = NodeHealth {
        evidence: Evidence {
            source: "S11 process owner and B07 GetHealth",
            status: node_status,
            sampled_unix_ms: source_time.or(observation.resources.sampled_unix_ms),
            age_ms: node_age.or(Some(node_ms)),
            fresh_for_ms: node_fresh_for.or(Some(LOCAL_FRESH_MS)),
        },
        phase: observation.phase,
        service_lifecycle: health.map(|h| h.service_lifecycle.clone()),
        native_state: health
            .filter(|_| node_fresh)
            .map(|h| h.native_state.clone()),
        native_progress_state: health
            .filter(|_| node_fresh)
            .and_then(|h| h.native_progress_state.clone()),
        sync_state: health.filter(|_| node_fresh).map(|h| h.sync_state.clone()),
        consensus_ready,
        node_running: observation.node_actor_running,
        guard_running: observation.guard_actor_running,
    };

    let signer_age = elapsed_ms(signer_started);
    let signer_time = signer.current.as_ref().map(|cut| cut.sampled_unix_ms);
    let signer_fresh_for = signer.current.as_ref().map(|cut| cut.fresh_for_ms);
    if signer_age > signer_fresh_for.unwrap_or(LOCAL_FRESH_MS) {
        signer.state = SignerState::Unknown;
        signer.current = None;
    }
    let signer_status = match signer.state {
        SignerState::Guarded => EvidenceStatus::Guarded,
        SignerState::Unknown => EvidenceStatus::Unknown,
        SignerState::NotEnrolled => EvidenceStatus::Unavailable,
        _ => EvidenceStatus::Current,
    };
    if signer.state != SignerState::SigningReady {
        attention.push(Attention::SignerNotReady);
    }
    let signer_agreement = match (&observed, &signer.current) {
        (Some(local), Some(guard))
            if local.height == guard.committed_height
                && local.block_hex == guard.block_id_hash
                && local.state_hex == guard.app_hash =>
        {
            CutAgreement::Same
        }
        (Some(_), Some(_)) => CutAgreement::Crossed,
        _ => CutAgreement::Unknown,
    };
    let chain = ChainHealth {
        evidence: Evidence {
            source: "B07 GetHealth native monitor",
            status: if observed.is_some() {
                EvidenceStatus::Current
            } else {
                EvidenceStatus::Unknown
            },
            sampled_unix_ms: source_time,
            age_ms: node_age,
            fresh_for_ms: node_fresh_for,
        },
        observed,
        last_verified_local: observation
            .last_verified_health
            .as_ref()
            .and_then(local_cut),
        signer_agreement,
    };

    let writer_fresh = source_time.is_some() && node_ms <= LOCAL_FRESH_MS;
    let writer = health.filter(|_| writer_fresh);
    let ready = writer.and_then(|h| h.financial_ready);
    let halted = writer.map(|h| h.financial_signing_halted);
    let financial_status = match (ready, halted) {
        (_, Some(true)) => EvidenceStatus::Guarded,
        (Some(_), Some(false)) => EvidenceStatus::Current,
        (None, Some(false)) => EvidenceStatus::Unavailable,
        _ => EvidenceStatus::Unknown,
    };
    match (ready, halted) {
        (Some(false), _) | (_, Some(true)) => attention.push(Attention::FinancialNotReady),
        (None, _) => attention.push(Attention::FinancialReadinessUnknown),
        _ => {}
    }
    let financial = FinancialHealth {
        evidence: Evidence {
            source: "GetHealth current durable writer",
            status: financial_status,
            sampled_unix_ms: source_time,
            age_ms: source_time.map(|_| node_ms),
            fresh_for_ms: Some(LOCAL_FRESH_MS),
        },
        ready,
        signing_halted: halted,
        writer_height: writer.map(|h| h.writer_height),
        writer_state_hex: writer.map(|h| h.writer_state_hash_hex.clone()),
        durable_sequence: writer.map(|h| h.writer_durable_sequence),
    };

    let registry_age = elapsed_ms(registry_started);
    let (registry, slashing, participation_sample) = registry_health(
        registry.filter(|_| registry_at.is_some() && registry_age <= LOCAL_FRESH_MS),
        signer.public_key_hex.as_deref(),
        chain.observed.as_ref(),
    );
    if registry.status != EvidenceStatus::Current
        && registry.local_agreement != CutAgreement::SignedSuccessor
    {
        attention.push(Attention::RegistryNotCurrent);
    }
    if chain.signer_agreement == CutAgreement::Crossed
        || registry.local_agreement == CutAgreement::Crossed
    {
        attention.push(Attention::CrossedObservationCuts);
    }
    if observation.phase == Phase::Stopped
        && registry
            .pool
            .as_ref()
            .is_some_and(|pool| pool.has_duty_at_cut)
    {
        attention.push(Attention::StoppedWithDutyAtLastVerifiedCut);
    }
    let participation = match &participation_sample {
        Some(duty) => {
            if duty.slot == OperatorSlot::Absent {
                attention.push(Attention::MissedDutyAtVerifiedCut);
            }
            registry.status
        }
        None if registry.cut.is_some() => EvidenceStatus::Unknown,
        None => EvidenceStatus::Unavailable,
    };
    let operator = OperatorHealthFacts {
        evidence: Evidence {
            source: "S05 independently verified native signed replay",
            status: registry.status,
            sampled_unix_ms: registry_at,
            age_ms: registry_at.map(|_| registry_age),
            fresh_for_ms: Some(LOCAL_FRESH_MS),
        },
        registry,
        participation,
        participation_source: "S01 signed successor canonical LastCommit",
        participation_sample,
        participation_observation_only: true,
        slashing,
    };
    let minimum_available_bytes = observation.minimum_available_bytes;
    let minimum_available_inodes = observation.minimum_available_inodes;
    let facts = observation.resources;
    let resource_fresh = facts.sampled_unix_ms.is_some() && node_ms <= LOCAL_FRESH_MS;
    let below_floor = resource_fresh
        .then(|| disk_floor(&facts, minimum_available_bytes, minimum_available_inodes))
        .flatten();
    match below_floor {
        Some(true) => attention.push(Attention::BelowResourceFloor),
        None => attention.push(Attention::ResourceFloorUnknown),
        Some(false) => {}
    }
    let resource = ResourceHealth {
        evidence: Evidence {
            source: "Linux process and filesystem counters, bound GetMetrics",
            status: if below_floor.is_some() {
                EvidenceStatus::Current
            } else {
                EvidenceStatus::Unknown
            },
            sampled_unix_ms: facts.sampled_unix_ms,
            age_ms: facts.sampled_unix_ms.map(|_| node_ms),
            fresh_for_ms: Some(LOCAL_FRESH_MS),
        },
        facts,
        minimum_available_bytes,
        minimum_available_inodes,
        below_floor,
    };
    OperatorHealth {
        network,
        chain,
        node,
        signer_evidence: Evidence {
            source: "S11 owned guard control and signer lifecycle",
            status: signer_status,
            sampled_unix_ms: signer_time.or(resource.evidence.sampled_unix_ms),
            age_ms: Some(signer_age),
            fresh_for_ms: signer_fresh_for.or(Some(LOCAL_FRESH_MS)),
        },
        signer,
        financial,
        operator,
        resource,
        attention,
        sample_ms,
    }
}

fn local_cut(health: &Health) -> Option<ObservedCut> {
    let height = health.native_height?;
    let state_hex = health.native_app_hash_hex.as_ref()?;
    if height == 0 || height != health.writer_height || state_hex != &health.writer_state_hash_hex {
        return None;
    }
    Some(ObservedCut {
        height,
        block_hex: health.native_block_hash_hex.clone()?,
        state_hex: state_hex.clone(),
        control_epoch: health.native_control_epoch,
    })
}

fn registry_health(
    registry: Option<RegistryRead>,
    key: Option<&str>,
    observed: Option<&ObservedCut>,
) -> (
    RegistryHealth,
    SlashingEvidence,
    Option<OperatorParticipation>,
) {
    let mut output = RegistryHealth {
        status: EvidenceStatus::Unknown,
        cut: None,
        registered_population: None,
        pool: None,
        local_agreement: CutAgreement::Unknown,
    };
    let Some((cut, registry, duty)) = registry else {
        return (output, SlashingEvidence::Unknown, None);
    };
    let duty = duty.filter(|duty| {
        duty.duty_height == cut.height && duty.duty_block_hex == hex::encode(cut.block)
    });
    output.cut = Some(cut.display(false));
    let display = registry.into_display(false, false);
    if display.next_offset.is_some() || display.pools.len() != display.registered_population {
        return (output, SlashingEvidence::Unknown, duty);
    }
    output.registered_population = Some(display.registered_population);
    let Some(key) = key else {
        return (output, SlashingEvidence::Unknown, duty);
    };
    let mut matching = display.pools.into_iter().filter(|pool| {
        pool.active_consensus_key_hex.as_deref() == Some(key)
            || pool.accepted_consensus_key_hex.as_deref() == Some(key)
            || pool.emitted_consensus_key_hex.as_deref() == Some(key)
    });
    let Some(pool) = matching.next() else {
        return (output, SlashingEvidence::Unknown, duty);
    };
    if matching.next().is_some() {
        return (output, SlashingEvidence::Unknown, duty);
    }
    let has_duty_at_cut = pool.active_consensus_key_hex.as_deref() == Some(key);
    output.pool = Some(PoolHealth {
        pool_hex: pool.pool_hex,
        status: pool.status,
        has_duty_at_cut,
        voting_power: if has_duty_at_cut {
            pool.amounts.and_then(|amounts| amounts.active_voting_power)
        } else {
            None
        },
    });
    (output.status, output.local_agreement) = registry_agreement(&cut, duty.as_ref(), observed);
    let slashing = match pool.serious_event {
        StakingPoolRisk::NoProvenEventAtCut => SlashingEvidence::NoProvenEventAtVerifiedCut,
        StakingPoolRisk::Unsupported => SlashingEvidence::UnsupportedAtVerifiedCut,
        StakingPoolRisk::FinalizedSeriousEvent(_) => {
            SlashingEvidence::FinalizedSeriousEventAtVerifiedCut
        }
    };
    (output, slashing, duty)
}

fn registry_agreement(
    cut: &StakingPublicCut,
    duty: Option<&OperatorParticipation>,
    observed: Option<&ObservedCut>,
) -> (EvidenceStatus, CutAgreement) {
    let Some(local) = observed else {
        return (EvidenceStatus::Historical, CutAgreement::Unknown);
    };
    if local.height == cut.height
        && local.block_hex == hex::encode(cut.block)
        && local.state_hex == hex::encode(cut.state)
    {
        (EvidenceStatus::Current, CutAgreement::Same)
    } else if cut.height.checked_add(1) == Some(local.height)
        && duty.is_some_and(|proof| {
            proof.successor_height == local.height && proof.successor_block_hex == local.block_hex
        })
    {
        // The native tip is the exact signed successor binding this registry.
        // Power and duty still describe the independently verified prior cut.
        (EvidenceStatus::Historical, CutAgreement::SignedSuccessor)
    } else if cut.height.checked_add(1) == Some(local.height) && duty.is_some() {
        (EvidenceStatus::Unknown, CutAgreement::Crossed)
    } else if local.height > cut.height {
        (EvidenceStatus::Historical, CutAgreement::Crossed)
    } else {
        (EvidenceStatus::Unknown, CutAgreement::Crossed)
    }
}

fn disk_floor(facts: &Resources, bytes: u64, inodes: u64) -> Option<bool> {
    match (
        facts.filesystem_available_bytes,
        facts.filesystem_available_inodes,
    ) {
        (Some(available), _) if available < bytes => Some(true),
        (_, Some(available)) if available < inodes => Some(true),
        (Some(_), Some(_)) => Some(false),
        _ => None,
    }
}

fn unix_ms() -> Option<u64> {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_millis(),
    )
    .ok()
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_node::operator::SignerObservation;
    use std::time::Duration;

    #[test]
    fn operator_health_keeps_financial_readiness_and_crossed_guard_separate() {
        let snapshot = sample(Phase::Running, Instant::now());
        assert_eq!(snapshot.node.consensus_ready, Some(true));
        assert_eq!(snapshot.financial.ready, Some(false));
        assert_eq!(snapshot.signer.state, SignerState::SigningReady);
        assert_eq!(snapshot.chain.signer_agreement, CutAgreement::Crossed);
        assert_eq!(snapshot.operator.registry.status, EvidenceStatus::Unknown);
        assert_eq!(snapshot.operator.participation, EvidenceStatus::Unavailable);
        assert_eq!(snapshot.operator.slashing, SlashingEvidence::Unknown);
        assert!(snapshot.attention.contains(&Attention::FinancialNotReady));
        assert!(
            snapshot
                .attention
                .contains(&Attention::CrossedObservationCuts)
        );
    }

    #[test]
    fn operator_health_drops_stale_guard_and_keeps_stopped_chain_historical() {
        let stale = sample(Phase::Running, Instant::now() - Duration::from_secs(3));
        assert_eq!(stale.signer.state, SignerState::Unknown);
        assert!(stale.signer.current.is_none());
        assert_eq!(stale.chain.signer_agreement, CutAgreement::Unknown);

        let stopped = sample(Phase::Stopped, Instant::now());
        assert_eq!(stopped.signer.state, SignerState::Stopped);
        assert!(stopped.signer.current.is_none());
        assert!(stopped.chain.observed.is_none());
        assert_eq!(stopped.chain.last_verified_local.unwrap().height, 12);
        assert_eq!(stopped.financial.ready, None);
    }

    #[test]
    fn operator_health_joins_only_the_exact_signed_successor() {
        let cut = StakingPublicCut {
            context: cec_abci::joint_head::Context {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
                genesis: [4; 32],
            },
            height: 11,
            state: [5; 32],
            root: [6; 32],
            block: [0xaa; 32],
        };
        let duty = OperatorParticipation {
            duty_height: 11,
            duty_block_hex: hex::encode(cut.block),
            successor_height: 12,
            successor_block_hex: "bb".repeat(32),
            round: 0,
            slot: OperatorSlot::Commit,
            voting_power: Some("42".into()),
        };
        let mut local = ObservedCut {
            height: 12,
            block_hex: duty.successor_block_hex.clone(),
            state_hex: "cc".repeat(32),
            control_epoch: Some(8),
        };
        assert_eq!(
            registry_agreement(&cut, Some(&duty), Some(&local)),
            (EvidenceStatus::Historical, CutAgreement::SignedSuccessor)
        );
        local.block_hex = "dd".repeat(32);
        assert_eq!(
            registry_agreement(&cut, Some(&duty), Some(&local)),
            (EvidenceStatus::Unknown, CutAgreement::Crossed)
        );
        local.height += 1;
        assert_eq!(
            registry_agreement(&cut, Some(&duty), Some(&local)),
            (EvidenceStatus::Historical, CutAgreement::Crossed)
        );
    }

    fn sample(phase: Phase, signer_started: Instant) -> OperatorHealth {
        let network = NetworkContext {
            network: [1; 32],
            configuration: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
        };
        let running = phase == Phase::Running;
        let health = Health {
            sampled_unix_ms: Some(1000),
            consensus_ready: true,
            ready: false,
            native_state: "VERIFIED_SYNCHRONIZED".into(),
            native_progress_state: Some("RECENT_PROGRESS".into()),
            sync_state: "CONSISTENT".into(),
            signer_state: "USABLE".into(),
            financial_ready: Some(false),
            financial_signing_halted: false,
            writer_height: 12,
            writer_state_hash_hex: "aa".repeat(32),
            writer_durable_sequence: 42,
            native_height: Some(12),
            native_block_hash_hex: Some("bb".repeat(32)),
            native_app_hash_hex: Some("aa".repeat(32)),
            native_control_epoch: Some(8),
            private_signing_height: Some(13),
            complete_native_epochs: Some(2),
            incarnation: "dd".repeat(16),
            generation: 2,
            lifecycle_epoch: 1,
            service_lifecycle: "SERVING".into(),
            observation_age_ms: Some(250),
            fresh_for_ms: LOCAL_FRESH_MS,
        };
        let observation = Observation {
            phase,
            health: running.then(|| health.clone()),
            last_verified_health: Some(health),
            node_actor_running: Some(running),
            guard_actor_running: Some(running),
            resources: Resources {
                sampled_unix_ms: Some(1000),
                process_source: "test",
                cpu_clock_ticks_per_second: 100,
                allocated_scope: "test",
                filesystem_scope: "test",
                node: None,
                guard: None,
                allocated_bytes: None,
                allocated_inodes: None,
                filesystem_available_bytes: Some(1000),
                filesystem_free_bytes: Some(1000),
                filesystem_available_inodes: Some(10),
                filesystem_free_inodes: Some(10),
                cec_logical_frame_bytes_sent: None,
                cec_logical_frame_bytes_received: None,
            },
            last_stop: None,
            failure: None,
            minimum_available_bytes: 900,
            minimum_available_inodes: 9,
        };
        let signer = SignerStatus {
            state: if running {
                SignerState::SigningReady
            } else {
                SignerState::Stopped
            },
            network: Some(network),
            enrolled_profile_hex: Some(hex::encode(network.profile)),
            public_key_hex: Some("aa".repeat(32)),
            current: running.then(|| SignerObservation {
                source: "owned-native-guard",
                public_key_hex: "aa".repeat(32),
                height: 13,
                round: 0,
                step: 3,
                journal_sequence: 10,
                journal_tip_sha256: "ff".repeat(32),
                committed_height: 12,
                block_id_hash: "ee".repeat(32),
                app_hash: "aa".repeat(32),
                owner_generation: 2,
                control_epoch: 8,
                incarnation: "cc".repeat(16),
                sampled_unix_ms: 1100,
                fresh_for_ms: 2000,
            }),
            last_stop: None,
        };
        project(
            network,
            observation,
            signer,
            None,
            Instant::now(),
            Instant::now(),
            signer_started,
            Instant::now(),
            None,
        )
    }
}
