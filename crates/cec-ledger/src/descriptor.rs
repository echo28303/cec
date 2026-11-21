//! One current NAM descriptor. Genesis and proof material are independently
//! authenticated by the caller before this data can select a ledger context.
use crate::{LedgerError, Result};
use cec_core::{
    Id,
    certificate::{Certificate, Roster},
    cj,
    dpos_synthetic_candidate::SyntheticCandidate,
};
use cec_nam::{
    dpos::admin::{ControlAction, ControlRequest},
    fees::{ResourcePolicy, ResourceUsage},
    genesis::Genesis,
    proof::Artifacts,
};
use libp2p_identity::PeerId;
use serde_json::Value;
use std::{collections::BTreeSet, str::FromStr, sync::Arc};

const _: () = {
    use cec_core::pndr_dpos_b10_p6_binding as selected;
    assert!(selected::MAX_TRANSACTION_BYTES == cec_nam::operation::MAX_CANDIDATE);
    assert!(selected::MAX_CONDITIONAL_SLOTS == cec_nam::fees::MAX_CONTRIBUTIONS);
    assert!(selected::MAX_CHECKPOINT_TRANSACTIONS >= cec_nam::fees::MAX_CONTRIBUTIONS + 1);
    assert!(selected::MAX_CLAIMS == crate::staking::MAX_CLAIMS);
    assert!(selected::MAX_CLAIMS == cec_nam::dpos::MAX_CLAIMS);
    assert!(selected::MAX_CLAIM_HISTORIES == cec_nam::dpos::MAX_HISTORIES);
    assert!(selected::NOTE_INPUTS == cec_nam::note::INPUTS);
    assert!(selected::NOTE_OUTPUTS == cec_nam::note::OUTPUTS);
    assert!(selected::NOTE_DEPTH == cec_nam::note::DEPTH);
};
pub const MAX_DESCRIPTOR_BYTES: usize = 1024 * 1024;
/// Prospective P8 K12 owner-shape bound for prepaid dependency capacity.
pub const P8_OWNER_CANDIDATE_BYTES: usize = 16 * 1024;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_transaction_bytes: usize,
    pub max_frame_bytes: usize,
    pub max_checkpoint_bytes: usize,
    pub max_checkpoint_transactions: usize,
}
/// One closed current resource combination, checked before any mutable ledger exists.
pub(crate) fn check_integrated_resources(limits: Limits, policy: ResourcePolicy) -> Result<()> {
    use cec_core::pndr_dpos_b10_p6_binding as selected;
    if limits
        != (Limits {
            max_transaction_bytes: selected::MAX_TRANSACTION_BYTES,
            max_frame_bytes: selected::MAX_FRAME_BYTES,
            max_checkpoint_bytes: selected::MAX_CHECKPOINT_BYTES,
            max_checkpoint_transactions: selected::MAX_CHECKPOINT_TRANSACTIONS,
        })
        || policy.weights.terms() != selected::RESOURCE_WEIGHTS
        || policy.max_public_bytes != selected::MAX_PUBLIC_BYTES
        || policy.max_work != selected::MAX_WORK
        || policy.id().map_err(LedgerError::Nam)? != selected::RESOURCE_POLICY_ID
    {
        return Err(LedgerError::Descriptor);
    }
    Ok(())
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterMember {
    pub cec_public_key: Id,
    pub comet_public_key: Id,
    pub transport_peer_id: PeerId,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyntheticMembership {
    pub entrant_consensus_key: Id,
    pub financial_key: Id,
    pub successor_consensus_key: Id,
    pub operator_key: Id,
    pub pool: Id,
}

impl SyntheticMembership {
    fn parse(value: &Value, genesis: &Genesis, mut genesis_keys: BTreeSet<Id>) -> Result<Self> {
        let fields = cj::exact_fields(
            value,
            &[
                "entrant_consensus_key_hex",
                "financial_key_hex",
                "successor_consensus_key_hex",
                "operator_key_hex",
            ],
        )?;
        let bootstrap = genesis.allocations().bootstrap();
        genesis_keys.insert(bootstrap.admission_key);
        genesis_keys.extend(
            genesis
                .allocations()
                .tokens()
                .iter()
                .map(|token| token.issuer),
        );
        genesis_keys.extend(
            genesis
                .partition()
                .pools()
                .iter()
                .map(|pool| pool.registration.operator),
        );
        let mut distinct_key = |field: &str| -> Result<Id> {
            let key = hex_id(&fields[field])?;
            cec_nam::supply::key(key).map_err(|_| LedgerError::Descriptor)?;
            if !genesis_keys.insert(key) {
                return Err(LedgerError::Descriptor);
            }
            Ok(key)
        };
        let entrant_consensus_key = distinct_key("entrant_consensus_key_hex")?;
        let financial_key = distinct_key("financial_key_hex")?;
        let successor_consensus_key = distinct_key("successor_consensus_key_hex")?;
        let operator_key = distinct_key("operator_key_hex")?;
        Ok(Self {
            entrant_consensus_key,
            financial_key,
            successor_consensus_key,
            operator_key,
            pool: cec_nam::genesis_partition::stable_pool_id(bootstrap.network, operator_key),
        })
    }

    fn allows(self, request: &ControlRequest) -> bool {
        match &request.action {
            ControlAction::Register { registration, .. } => {
                request.pool == self.pool
                    && registration.operator == self.operator_key
                    && registration.consensus == self.entrant_consensus_key
            }
            ControlAction::FinancialEnroll { financial_key, .. } => {
                request.pool == self.pool && *financial_key == self.financial_key
            }
            ControlAction::RotateConsensus {
                old_key, new_key, ..
            } => {
                request.pool == self.pool
                    && *old_key == self.entrant_consensus_key
                    && *new_key == self.successor_consensus_key
            }
            _ => true,
        }
    }
}

#[derive(Clone)]
pub struct NetworkDescriptor {
    raw: Vec<u8>,
    pub(crate) native_genesis_sha: Option<Id>,
    swap_settlement: bool,
    dpos_b07_local: bool,
    dpos_b10_a7_live_local: bool,
    dpos_b10_a8_live_local: bool,
    synthetic_membership: Option<(SyntheticCandidate, SyntheticMembership)>,
    dpos_b08_local: bool,
    dpos_b10_integrated_local: bool,
    dpos_b10_lifetime_local: bool,
    dpos_b10_retained_local: bool,
    dpos_b10_local: bool,
    dpos_b10_owner_local: bool,
    dpos_b10_conditional_local: bool,
    dpos_b10_swap_local: bool,
    dpos_b10_supply_vesting_local: bool,
    dpos_b10_supply_vesting_f1_local: bool,
    dpos_b06_local: bool,
    dpos_b04_local: bool,
    genesis: Arc<Genesis>,
    artifacts: Arc<Artifacts>,
    policy: ResourcePolicy,
    limits: Limits,
    roster: Roster,
    members: Vec<RosterMember>,
    staking: Option<crate::staking::Config>,
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) local_authorization: Option<Arc<crate::local_authorization::LocalPndrAuthorization>>,
}
impl std::fmt::Debug for NetworkDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkDescriptor")
            .field("limits", &self.limits)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}
pub(crate) fn text(v: &Value) -> Result<&str> {
    v.as_str().ok_or(LedgerError::Descriptor)
}
pub(crate) fn hex_id(v: &Value) -> Result<Id> {
    let s = text(v)?;
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(LedgerError::Descriptor);
    }
    hex::decode(s)
        .map_err(|_| LedgerError::Descriptor)?
        .try_into()
        .map_err(|_| LedgerError::Descriptor)
}
fn positive(v: &Value) -> Result<usize> {
    usize::try_from(
        v.as_u64()
            .filter(|v| *v > 0)
            .ok_or(LedgerError::Descriptor)?,
    )
    .map_err(|_| LedgerError::Descriptor)
}
impl NetworkDescriptor {
    pub fn parse_nam(
        raw: &[u8],
        genesis: &Genesis,
        artifacts: Arc<Artifacts>,
        expected_descriptor: Id,
    ) -> Result<Self> {
        if crate::descriptor_digest(raw) != expected_descriptor {
            return Err(LedgerError::Descriptor);
        }
        let v = cj::parse(raw, MAX_DESCRIPTOR_BYTES)?;
        let core_commission = v["schema_version"] == "cec-network-dpos-s05-p2-core-v1";
        let swaps_s05 = v["schema_version"] == "cec-network-swaps-s05-local-v1";
        let swaps_s06 = v["schema_version"] == "cec-network-swaps-s06-local-v1";
        // Public signed-history readers may recognize the closed fixture. It
        // remains categorically ineligible for network admission below.
        let swaps_s08 = v["schema_version"] == "cec-network-swaps-s08-local-v1"
            || v["schema_version"] == "cec-network-swaps-freshness-component-v1";
        let swaps_s18 = v["schema_version"] == "cec-network-swaps-s18-local-v1";
        let swaps_s09 = v["schema_version"] == "cec-network-swaps-s09-local-v1";
        let swaps_s07 = v["schema_version"] == "cec-network-swaps-s07-local-v1";
        let swaps_s04 = v["schema_version"] == "cec-network-swaps-s04-local-v1";
        let swap_core = v["schema_version"] == "cec-network-swaps-s03-core-v1";
        let dpos_b10_integrated_local =
            v["schema_version"] == cec_core::pndr_dpos_b10_p6_binding::DESCRIPTOR_SCHEMA;
        let dpos_b10_lifetime_local =
            v["schema_version"] == cec_core::pndr_dpos_b10_p7_binding::DESCRIPTOR_SCHEMA;
        let dpos_b10_a7_live_local =
            v["schema_version"] == cec_core::pndr_dpos_b10_a7_binding::DESCRIPTOR_SCHEMA;
        let dpos_b10_a8_live_local =
            v["schema_version"] == cec_core::pndr_dpos_b10_a8_binding::DESCRIPTOR_SCHEMA;
        let synthetic_candidate = v["schema_version"]
            .as_str()
            .and_then(SyntheticCandidate::from_descriptor_schema);
        let dpos_b10_retained_frontier_local = dpos_b10_a7_live_local
            || dpos_b10_a8_live_local
            || synthetic_candidate.is_some()
            || v["schema_version"]
                == cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_DESCRIPTOR_SCHEMA;
        let dpos_b10_retained_local = dpos_b10_retained_frontier_local
            || v["schema_version"] == cec_core::pndr_dpos_b10_a1_binding::DESCRIPTOR_SCHEMA;
        let dpos_b10_unified_local =
            dpos_b10_integrated_local || dpos_b10_lifetime_local || dpos_b10_retained_local;
        let dpos_b10_swap_local =
            v["schema_version"] == cec_core::pndr_dpos_b10_p5_binding::DESCRIPTOR_SCHEMA;
        let swap_settlement = dpos_b10_unified_local
            || dpos_b10_swap_local
            || swap_core
            || swaps_s04
            || swaps_s05
            || swaps_s06
            || swaps_s08
            || swaps_s18
            || swaps_s09
            || swaps_s07;
        let core_handover = swap_core || v["schema_version"] == "cec-network-dpos-s05-p4-core-v1";
        let core_reserve = v["schema_version"] == "cec-network-dpos-s05-p8-core-v1";
        let dpos_b10_conditional_local =
            v["schema_version"] == cec_core::pndr_dpos_b10_p4_binding::DESCRIPTOR_SCHEMA;
        let dpos_b10_supply_vesting_f1_local =
            v["schema_version"] == cec_core::pndr_dpos_b10_p3_f1_binding::DESCRIPTOR_SCHEMA;
        let dpos_b10_supply_vesting_local = dpos_b10_supply_vesting_f1_local
            || v["schema_version"] == cec_core::pndr_dpos_b10_p3_binding::DESCRIPTOR_SCHEMA;
        let dpos_b10_owner_local =
            v["schema_version"] == cec_core::pndr_dpos_b10_p2_binding::DESCRIPTOR_SCHEMA;
        let dpos_b10_local =
            v["schema_version"] == cec_core::pndr_dpos_b10_binding::DESCRIPTOR_SCHEMA;
        let dpos_b08_local =
            v["schema_version"] == cec_core::pndr_dpos_b08_binding::DESCRIPTOR_SCHEMA;
        let dpos_b07_local =
            v["schema_version"] == cec_core::pndr_dpos_b07_binding::DESCRIPTOR_SCHEMA;
        let dpos_b06_local =
            v["schema_version"] == cec_core::pndr_dpos_b06_binding::DESCRIPTOR_SCHEMA;
        let dpos_b04_local =
            v["schema_version"] == cec_core::pndr_dpos_b04_binding::DESCRIPTOR_SCHEMA;
        let authority_continuity = dpos_b10_unified_local
            || dpos_b10_swap_local
            || dpos_b10_conditional_local
            || dpos_b10_supply_vesting_local
            || dpos_b10_owner_local
            || dpos_b10_local
            || dpos_b08_local
            || dpos_b07_local
            || dpos_b06_local
            || dpos_b04_local
            || v["schema_version"] == "cec-network-dpos-b03-authority-continuity-local-v1";
        let live_registry = authority_continuity
            || v["schema_version"] == "cec-network-dpos-b02-live-registry-core-v1";
        let core_entry = v["schema_version"] == "cec-network-dpos-s06-entry-core-v1";
        let native_lifecycle =
            v["schema_version"] == "cec-network-dpos-b01-native-lifecycle-local-v1";
        let operational_entry =
            v["schema_version"] == "cec-network-dpos-s08-operational-entry-local-v1";
        let rotation_removal_core =
            v["schema_version"] == "cec-network-dpos-s08-rotation-removal-core-v1";
        let emergency_removal_core =
            v["schema_version"] == "cec-network-dpos-s08-emergency-removal-core-v1";
        let rotation_core = v["schema_version"] == "cec-network-dpos-s08-rotation-core-v1";
        let s08_core = v["schema_version"] == "cec-network-dpos-s08-retirement-core-v1";
        let operational_native = operational_entry || native_lifecycle || authority_continuity;
        let s07_core = live_registry
            || operational_native
            || rotation_removal_core
            || emergency_removal_core
            || rotation_core
            || s08_core
            || v["schema_version"] == "cec-network-dpos-s07-core-v1";
        let reward_only = v["schema_version"] == "cec-network-dpos-s05-p3-local-v1";
        let owner_transfer = v["schema_version"] == "cec-network-dpos-s05-p6-local-v1";
        let share_recovery = v["schema_version"] == "cec-network-dpos-s05-p11-local-v1";
        let commission_share =
            share_recovery || v["schema_version"] == "cec-network-dpos-s05-p7-local-v1";
        let reserve_recovery = v["schema_version"] == "cec-network-dpos-s05-p10-local-v1";
        let reserve_capture =
            reserve_recovery || v["schema_version"] == "cec-network-dpos-s05-p9-local-v1";
        let nam_s10 = v["schema_version"] == "cec-network-nam-s10-local-v1";
        let nam_s12 = v["schema_version"] == "cec-network-nam-s12-local-v1";
        let s06 = v["schema_version"] == "cec-network-dpos-s06-local-v3";
        let nam_fee = dpos_b10_unified_local
            || dpos_b10_conditional_local
            || nam_s10
            || nam_s12
            || s06
            || swaps_s04
            || swaps_s05
            || swaps_s06
            || swaps_s08
            || swaps_s18
            || swaps_s09
            || swaps_s07;
        let native_financial = dpos_b10_swap_local
            || nam_fee
            || owner_transfer
            || commission_share
            || reserve_capture
            || v["schema_version"] == "cec-network-dpos-s05-p5-local-v1";
        let dpos = s07_core
            || core_entry
            || core_commission
            || core_handover
            || core_reserve
            || reward_only
            || native_financial
            || v["schema_version"] == "cec-network-dpos-i5-local-v1";
        let mut names = vec![
            "schema_version",
            "genesis_artifact",
            "profile_id",
            "roster",
            "consensus_limits",
            "resource_policy",
        ];
        if dpos {
            names.push("staking");
        }
        if let Some(candidate) = synthetic_candidate {
            names.push(candidate.membership_field());
        }
        let m = cj::exact_fields(&v, &names)?;
        if (!dpos && m["schema_version"] != "cec-network-nam-v1")
            || hex_id(&m["genesis_artifact"])? != genesis.artifact_identity()
            || hex_id(&m["profile_id"])? != artifacts.identity()
            || artifacts.identity() != genesis.context().proof
        {
            return Err(LedgerError::Descriptor);
        }
        if dpos_b08_local
            && (genesis.partition().protocol_self_bond_minimum()
                != Some(cec_core::pndr_dpos_b08_binding::SELF_BOND_MINIMUM)
                || genesis.partition().locked().is_none_or(|locked| {
                    locked.schedule.origin_height != cec_core::pndr_dpos_b08_binding::VESTING_ORIGIN
                        || locked.schedule.interval_blocks
                            != cec_core::pndr_dpos_b08_binding::VESTING_INTERVAL
                }))
        {
            return Err(LedgerError::Descriptor);
        }
        let staking = if dpos {
            let c = cj::exact_fields(
                &m["staking"],
                &[
                    "initial_height",
                    "protocol_minimum",
                    "trust_seconds",
                    "evidence_seconds",
                    "unbonding_seconds",
                    "local_profile_hex",
                ],
            )?;
            let number = |name: &str| c[name].as_u64().ok_or(LedgerError::Descriptor);
            let config = crate::staking::Config {
                initial_height: number("initial_height")?,
                protocol_minimum: number("protocol_minimum")?,
                trust_seconds: number("trust_seconds")?,
                evidence_seconds: number("evidence_seconds")?,
                unbonding_seconds: number("unbonding_seconds")?,
                local_profile: hex_id(&c["local_profile_hex"])?,
            };
            if (native_financial
                && !nam_fee
                && !dpos_b10_swap_local
                && (!genesis.allocations().tokens().is_empty()
                    || genesis
                        .allocations()
                        .allocations()
                        .iter()
                        .any(|a| a.asset != cec_nam::note::NATIVE)))
                || !genesis.partition().is_dpos()
                || (dpos_b08_local
                    && config.protocol_minimum
                        != cec_core::pndr_dpos_b08_binding::SELF_BOND_MINIMUM)
                || config.initial_height != 1
                || config.local_profile
                    != if swaps_s08 {
                        cec_core::pndr_s28_capacity::SwapsS08Local::identity()
                    } else if swaps_s18 {
                        cec_core::pndr_s28_capacity::SwapsS18Local::identity()
                    } else if swaps_s09 {
                        cec_core::pndr_s28_capacity::SwapsS09Local::identity()
                    } else if swaps_s07 {
                        cec_core::pndr_s28_capacity::SwapsS07Local::identity()
                    } else if swaps_s06 {
                        cec_core::pndr_s28_capacity::SwapsS06Local::identity()
                    } else if swaps_s05 {
                        cec_core::pndr_s28_capacity::SwapsS05Local::identity()
                    } else if swaps_s04 {
                        cec_core::pndr_s28_capacity::SwapsS04Local::identity()
                    } else if s06 {
                        cec_core::pndr_s28_capacity::DposS06Local::identity()
                    } else if nam_s12 {
                        cec_core::pndr_s28_capacity::NamS12Local::identity()
                    } else if nam_s10 {
                        cec_core::pndr_s28_capacity::NamS10Local::identity()
                    } else if dpos_b10_a7_live_local {
                        cec_core::pndr_dpos_b10_a7_binding::profile()
                    } else if dpos_b10_a8_live_local {
                        cec_core::pndr_dpos_b10_a8_binding::profile()
                    } else if let Some(candidate) = synthetic_candidate {
                        candidate.profile()
                    } else if dpos_b10_retained_frontier_local {
                        cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile()
                    } else if dpos_b10_retained_local {
                        cec_core::pndr_dpos_b10_a1_binding::profile()
                    } else if dpos_b10_lifetime_local {
                        cec_core::pndr_dpos_b10_p7_binding::profile()
                    } else if dpos_b10_integrated_local {
                        cec_core::pndr_dpos_b10_p6_binding::profile()
                    } else if dpos_b10_swap_local {
                        cec_core::pndr_dpos_b10_p5_binding::profile()
                    } else if dpos_b10_conditional_local {
                        cec_core::pndr_dpos_b10_p4_binding::profile()
                    } else if dpos_b10_supply_vesting_f1_local {
                        cec_core::pndr_dpos_b10_p3_f1_binding::profile()
                    } else if dpos_b10_supply_vesting_local {
                        cec_core::pndr_dpos_b10_p3_binding::profile()
                    } else if dpos_b10_owner_local {
                        cec_core::pndr_dpos_b10_p2_binding::profile()
                    } else if dpos_b10_local {
                        cec_core::pndr_dpos_b10_binding::profile()
                    } else if dpos_b08_local {
                        cec_core::pndr_dpos_b08_binding::profile()
                    } else if authority_continuity {
                        crate::staking::authority_continuity_profile()
                    } else if live_registry {
                        crate::staking::live_registry_profile()
                    } else if native_lifecycle {
                        crate::staking::native_lifecycle_profile()
                    } else if operational_entry {
                        crate::staking::operational_entry_profile()
                    } else if rotation_removal_core {
                        crate::staking::rotation_removal_profile()
                    } else if emergency_removal_core {
                        crate::staking::emergency_removal_profile()
                    } else if rotation_core {
                        crate::staking::rotation_profile()
                    } else if s08_core {
                        crate::staking::s08_profile()
                    } else if s07_core {
                        crate::staking::s07_profile()
                    } else if core_entry {
                        crate::staking::funded_entry_core_profile()
                    } else if core_reserve {
                        crate::staking::reserve_core_profile()
                    } else if swap_settlement {
                        crate::native_context::swap_core_profile()
                    } else if core_handover {
                        crate::staking::financial_handover_core_profile()
                    } else if core_commission {
                        crate::staking::commission_core_profile()
                    } else if share_recovery {
                        cec_core::pndr_s28_capacity::DposP11Local::identity()
                    } else if reserve_recovery {
                        cec_core::pndr_s28_capacity::DposP10Local::identity()
                    } else if reserve_capture {
                        cec_core::pndr_s28_capacity::DposP9Local::identity()
                    } else if commission_share {
                        cec_core::pndr_s28_capacity::DposP7Local::identity()
                    } else if owner_transfer {
                        cec_core::pndr_s28_capacity::DposP6Local::identity()
                    } else if native_financial {
                        cec_core::pndr_s28_capacity::DposP5Local::identity()
                    } else if reward_only {
                        cec_core::pndr_s28_capacity::DposP3Local::identity()
                    } else {
                        cec_core::pndr_s28_capacity::DposI5Local::identity()
                    }
            {
                return Err(LedgerError::Descriptor);
            }
            if (nam_fee || dpos_b10_swap_local)
                && cec_nam::supply::atoms(
                    cec_nam::supply::TOTAL_CEC,
                    genesis.registry().native().precision,
                )
                .map_err(LedgerError::Nam)?
                    > u64::MAX as u128
            {
                return Err(LedgerError::Descriptor);
            }
            config.validate().map_err(LedgerError::Staking)?;
            Some(config)
        } else {
            None
        };
        let l = cj::exact_fields(
            &m["consensus_limits"],
            &[
                "max_transaction_bytes",
                "max_frame_bytes",
                "max_checkpoint_bytes",
                "max_checkpoint_transactions",
            ],
        )?;
        let limits = Limits {
            max_transaction_bytes: positive(&l["max_transaction_bytes"])?,
            max_frame_bytes: positive(&l["max_frame_bytes"])?,
            max_checkpoint_bytes: positive(&l["max_checkpoint_bytes"])?,
            max_checkpoint_transactions: positive(&l["max_checkpoint_transactions"])?,
        };
        let p = cj::exact_fields(
            &m["resource_policy"],
            &["weights", "max_public_bytes", "max_work"],
        )?;
        let w = p["weights"].as_array().ok_or(LedgerError::Descriptor)?;
        if w.len() != 7 {
            return Err(LedgerError::Descriptor);
        }
        let w = w
            .iter()
            .map(|v| v.as_u64().ok_or(LedgerError::Descriptor))
            .collect::<Result<Vec<_>>>()?;
        let policy = ResourcePolicy {
            weights: ResourceUsage {
                public_bytes: w[0],
                decode_items: w[1],
                monetary_proofs: w[2],
                auth_signatures: w[3],
                state_queries: w[4],
                nullifier_writes: w[5],
                output_appends: w[6],
            },
            max_public_bytes: p["max_public_bytes"]
                .as_u64()
                .ok_or(LedgerError::Descriptor)?,
            max_work: crate::amount128(&p["max_work"])?,
        };
        if dpos_b10_unified_local {
            check_integrated_resources(limits, policy)?;
        }
        if policy.id().map_err(LedgerError::Nam)? != genesis.context().policy {
            return Err(LedgerError::Descriptor);
        }
        let mut keys = BTreeSet::new();
        let mut peers = BTreeSet::new();
        let members = m["roster"]
            .as_array()
            .ok_or(LedgerError::Descriptor)?
            .iter()
            .map(|v| {
                let r = cj::exact_fields(
                    v,
                    &[
                        "cec_public_key_hex",
                        "comet_public_key_hex",
                        "transport_peer_id",
                    ],
                )?;
                let cec_public_key = hex_id(&r["cec_public_key_hex"])?;
                let comet_public_key = hex_id(&r["comet_public_key_hex"])?;
                let peer = text(&r["transport_peer_id"])?;
                let transport_peer_id =
                    PeerId::from_str(peer).map_err(|_| LedgerError::Descriptor)?;
                if !keys.insert(cec_public_key)
                    || !keys.insert(comet_public_key)
                    || !peers.insert(transport_peer_id)
                    || transport_peer_id.to_string() != peer
                {
                    return Err(LedgerError::Descriptor);
                }
                Ok(RosterMember {
                    cec_public_key,
                    comet_public_key,
                    transport_peer_id,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        if dpos {
            let registered = genesis
                .partition()
                .pools()
                .iter()
                .map(|p| p.registration.consensus)
                .collect::<BTreeSet<_>>();
            let configured = members
                .iter()
                .map(|m| m.comet_public_key)
                .collect::<BTreeSet<_>>();
            let selected = genesis
                .partition()
                .pools()
                .iter()
                .filter(|p| p.selected)
                .map(|p| p.registration.consensus)
                .collect::<BTreeSet<_>>();
            // The source-bound Reserve CORE may retain funded paused accounts.
            // Financial authority is the authenticated selected set, joined by
            // consensus key rather than registry position. Native/live profiles
            // retain their original all-registered-equals-four restriction.
            if registered.len() != genesis.partition().pools().len()
                // Preserve consensus/financial key separation across every
                // registration, including accounts absent from the roster.
                || members.iter().any(|m| registered.contains(&m.cec_public_key))
                || (if core_reserve || core_entry {
                    selected != configured
                        || members.len() != cec_core::pndr_s28_capacity::DposP3Local::MEMBERS
                        || genesis.partition().pools().iter().any(|p| {
                            p.power == 0
                                || p.registration.retired
                                || if p.selected {
                                    p.registration.paused
                                } else {
                                    !p.registration.paused || p.self_bond == 0
                                }
                        })
                } else {
                    registered != configured
                })
                || ((reward_only || core_handover || native_financial || operational_native)
                    && (members.len() != cec_core::pndr_s28_capacity::DposP3Local::MEMBERS
                        || genesis.partition().pools().iter().any(|p| {
                            !p.selected
                                || p.power == 0
                                || p.registration.paused
                                || p.registration.retired
                        })))
                || (!s07_core
                    && !core_commission
                    && !core_handover
                    && !core_reserve
                    && !core_entry
                    && !reward_only
                    && !native_financial
                    && members.len() != 1)
            {
                return Err(LedgerError::Descriptor);
            }
        }
        let synthetic_membership = synthetic_candidate
            .map(|candidate| {
                SyntheticMembership::parse(&m[candidate.membership_field()], genesis, keys)
                    .map(|membership| (candidate, membership))
            })
            .transpose()?;
        let roster =
            Roster::from_keys(&members.iter().map(|m| m.cec_public_key).collect::<Vec<_>>())?;
        Roster::from_keys(
            &members
                .iter()
                .map(|m| m.comet_public_key)
                .collect::<Vec<_>>(),
        )?;
        let receipt = cec_nam::operation::MAX_CANDIDATE
            .checked_add(
                Certificate::max_size(&roster)?
                    .checked_mul(2)
                    .ok_or(LedgerError::Arithmetic)?,
            )
            .and_then(|n| n.checked_add(16))
            .ok_or(LedgerError::Arithmetic)?;
        if limits.max_transaction_bytes != cec_nam::operation::MAX_CANDIDATE
            || limits.max_frame_bytes < receipt + 256
            || limits.max_frame_bytes > 32 * 1024 * 1024
            || limits.max_checkpoint_bytes < receipt
            || limits.max_checkpoint_bytes > 16 * 1024 * 1024
            || limits.max_checkpoint_transactions > 1024
        {
            return Err(LedgerError::Descriptor);
        }
        if core_commission || core_handover || core_reserve || core_entry || reserve_capture {
            // Reserve both terminal credits for EVERY configured candidate,
            // plus one frozen-result realization per pool in P8. The upper
            // bound includes the 64KiB proof, bounded owner statement, envelope,
            // framing and two full certificate sets. No native quota is changed.
            let count = genesis
                .partition()
                .pools()
                .len()
                .checked_mul(if core_reserve || core_entry || reserve_capture {
                    3
                } else {
                    2
                })
                .ok_or(LedgerError::Arithmetic)?;
            let signatures = members
                .len()
                .checked_mul(2)
                .ok_or(LedgerError::Arithmetic)?;
            // Candidate encoding already bounds proof+statement+context by MAX_CANDIDATE.
            // Full framed receipts additionally contain two weighted certificates
            // (each AuthorityTag is40 bytes) and bounded receipt/list framing.
            let per_claim = cec_nam::operation::MAX_CANDIDATE
                .checked_add(
                    Certificate::max_size(&roster)?
                        .checked_mul(2)
                        .ok_or(LedgerError::Arithmetic)?,
                )
                .and_then(|n| n.checked_add(2 * cec_core::certificate::AuthorityTag::SIZE + 256))
                .ok_or(LedgerError::Arithmetic)?;
            let total = per_claim
                .checked_mul(count)
                .and_then(|n| n.checked_add(4))
                .ok_or(LedgerError::Arithmetic)?;
            if count == 0
                || count > limits.max_checkpoint_transactions
                || per_claim > limits.max_frame_bytes
                || total > limits.max_checkpoint_bytes
            {
                return Err(LedgerError::ResourceLimit);
            }
            let n = u64::try_from(count).map_err(|_| LedgerError::Arithmetic)?;
            policy
                .check_capacity(ResourceUsage {
                    public_bytes: total as u64,
                    decode_items: 1 + n * (signatures as u64 + 8),
                    monetary_proofs: n,
                    auth_signatures: n * signatures as u64,
                    state_queries: 6 + n * 6,
                    nullifier_writes: 0,
                    output_appends: 0,
                })
                .map_err(LedgerError::Nam)?;
        }
        Ok(Self {
            raw: raw.to_vec(),
            native_genesis_sha: None,
            swap_settlement,
            dpos_b07_local,
            dpos_b10_a7_live_local,
            dpos_b10_a8_live_local,
            synthetic_membership,
            dpos_b08_local,
            dpos_b10_integrated_local,
            dpos_b10_lifetime_local,
            dpos_b10_retained_local,
            dpos_b10_local,
            dpos_b10_owner_local,
            dpos_b10_conditional_local,
            dpos_b10_swap_local,
            dpos_b10_supply_vesting_local,
            dpos_b10_supply_vesting_f1_local,
            dpos_b06_local,
            dpos_b04_local,
            genesis: Arc::new(genesis.clone()),
            artifacts,
            policy,
            limits,
            roster,
            members,
            staking,
            #[cfg(feature = "pndr-local-network-candidate")]
            local_authorization: None,
        })
    }
    pub fn swaps_enabled(&self) -> bool {
        self.swap_settlement
    }
    pub fn native_genesis_sha(&self) -> Option<Id> {
        self.native_genesis_sha
    }
    pub fn swap_native_bindings(&self) -> Result<Id> {
        if !self.swap_settlement {
            return Err(LedgerError::UnsupportedKind);
        }
        Ok(cec_nam::swap::native_bindings(
            self.network_id(),
            self.configuration_id(),
            1,
            self.profile_id(),
            self.native_genesis_sha.ok_or(LedgerError::Genesis)?,
        ))
    }
    pub fn staking_config(&self) -> Option<crate::staking::Config> {
        self.staking
    }
    /// Exact isolated guarded successor-entry profile.
    pub fn dpos_operational_entry(&self) -> bool {
        self.staking
            .is_some_and(|config| config.operational_entry())
    }
    pub fn dpos_native_lifecycle(&self) -> bool {
        self.staking.is_some_and(|config| config.native_lifecycle())
    }
    pub fn dpos_authority_continuity(&self) -> bool {
        self.staking.is_some_and(|c| c.authority_continuity())
    }
    pub fn dpos_operational_native(&self) -> bool {
        self.dpos_operational_entry()
            || self.dpos_native_lifecycle()
            || self.dpos_authority_continuity()
    }
    /// Maintained-core evidence policy; this does not grant native admission.
    pub fn dpos_s07_core(&self) -> bool {
        self.staking
            .is_some_and(|c| c.pr01_h() && (!c.live_registry() || c.authority_continuity()))
    }
    pub fn retirement_context(
        &self,
        state: &crate::staking::State,
    ) -> cec_nam::dpos::admin::Context {
        cec_nam::dpos::admin::Context {
            network: self.network_id(),
            genesis: self.genesis.artifact_identity(),
            configuration: self.configuration_id(),
            profile: self.profile_id(),
            state_binding: state.binding(),
        }
    }
    pub fn emergency_removal_context(
        &self,
        state: &crate::staking::State,
    ) -> cec_nam::dpos::admin::Context {
        self.retirement_context(state)
    }
    pub fn check_emergency_removal_state(&self, state: &crate::staking::State) -> Result<()> {
        if state
            .emergency_removal_receipt()
            .is_some_and(|r| r.request.context != self.emergency_removal_context(state))
        {
            return Err(LedgerError::Descriptor);
        }
        Ok(())
    }
    pub fn rotation_removal_context(
        &self,
        state: &crate::staking::State,
    ) -> cec_nam::dpos::admin::Context {
        self.retirement_context(state)
    }
    pub fn check_rotation_removal_state(&self, state: &crate::staking::State) -> Result<()> {
        if state
            .removal_after_rotation_receipt()
            .is_some_and(|r| r.request.context != self.rotation_removal_context(state))
        {
            return Err(LedgerError::Descriptor);
        }
        self.check_rotation_state(state)
    }
    /// Immutable stable-pool -> original financial slot, derived only from the
    /// authenticated original descriptor and bootstrap registrations.
    pub fn financial_pool_slots(&self) -> Result<Vec<Id>> {
        if !self.staking.is_some_and(|c| {
            c.rotation_history() || c.emergency_removal() || c.authority_continuity()
        }) || self.members.len() != 4
            || self.genesis.partition().pools().len() != 4
        {
            return Err(LedgerError::Descriptor);
        }
        let mut seen = BTreeSet::new();
        self.members
            .iter()
            .map(|m| {
                let mut pools = self.genesis.partition().pools().iter().filter(|p| {
                    p.selected
                        && !p.registration.paused
                        && !p.registration.retired
                        && p.registration.consensus == m.comet_public_key
                });
                let pool = pools
                    .next()
                    .ok_or(LedgerError::Descriptor)?
                    .registration
                    .pool;
                if pools.next().is_some() || !seen.insert(pool) {
                    return Err(LedgerError::Descriptor);
                }
                Ok(pool)
            })
            .collect()
    }
    pub fn check_rotation_state(&self, state: &crate::staking::State) -> Result<()> {
        state
            .validate_control_context(self.retirement_context(state))
            .map_err(LedgerError::Staking)?;
        if let Some(r) = state.rotation_receipt() {
            if r.request.context != self.retirement_context(state)
                || self
                    .members
                    .iter()
                    .any(|m| m.cec_public_key == r.request.new_key)
            {
                return Err(LedgerError::Descriptor);
            }
        }
        Ok(())
    }
    pub fn dpos_enabled(&self) -> bool {
        self.staking.is_some()
    }
    /// Fixed-four handover semantics. A live P5 network also needs its own permit.
    pub fn financial_handover_enabled(&self) -> bool {
        self.staking.is_some_and(|c| c.financial_handover())
    }
    /// Distinct native financial development profile; compilation is not admission.
    pub fn dpos_native_financial(&self) -> bool {
        self.staking.is_some_and(|c| c.native_financial())
    }
    /// Exact disposable signed-history fixture namespace. Recognition grants no
    /// effects; network admission is always disabled, including normal builds.
    /// Its schema participates in the authenticated descriptor/config digest.
    pub fn swaps_freshness_component(&self) -> bool {
        cj::parse(&self.raw, MAX_DESCRIPTOR_BYTES).is_ok_and(|value| {
            value["schema_version"] == "cec-network-swaps-freshness-component-v1"
        })
    }
    pub fn swaps_s08_local(&self) -> bool {
        self.staking.is_some_and(|c| {
            c.local_profile == cec_core::pndr_s28_capacity::SwapsS08Local::identity()
        })
    }
    pub fn swaps_s18_local(&self) -> bool {
        self.staking.is_some_and(|c| {
            c.local_profile == cec_core::pndr_s28_capacity::SwapsS18Local::identity()
        })
    }
    pub fn swaps_s09_local(&self) -> bool {
        self.staking.is_some_and(|c| {
            c.local_profile == cec_core::pndr_s28_capacity::SwapsS09Local::identity()
        })
    }
    pub fn swaps_s07_local(&self) -> bool {
        self.staking.is_some_and(|c| {
            c.local_profile == cec_core::pndr_s28_capacity::SwapsS07Local::identity()
        })
    }
    pub fn swaps_s06_local(&self) -> bool {
        self.staking.is_some_and(|c| {
            c.local_profile == cec_core::pndr_s28_capacity::SwapsS06Local::identity()
        })
    }
    pub fn swaps_s05_local(&self) -> bool {
        self.staking.is_some_and(|c| {
            c.local_profile == cec_core::pndr_s28_capacity::SwapsS05Local::identity()
        })
    }
    pub fn swaps_local(&self) -> bool {
        self.swaps_s04_local()
            || self.swaps_s05_local()
            || self.swaps_s06_local()
            || self.swaps_s08_local()
            || self.swaps_s18_local()
            || self.swaps_s09_local()
            || self.swaps_s07_local()
    }
    pub fn swaps_s04_local(&self) -> bool {
        self.staking.is_some_and(|c| {
            c.local_profile == cec_core::pndr_s28_capacity::SwapsS04Local::identity()
        })
    }
    /// Exact fresh B04 owner/recovery/recipient route; never admitted by parsing alone.
    pub fn dpos_b04_local(&self) -> bool {
        self.dpos_b04_local
    }
    /// Current semantic selection; this is never an execution permit.
    pub fn dpos_b10_integrated_local(&self) -> bool {
        self.dpos_b10_integrated_local
    }
    pub fn dpos_b10_lifetime_local(&self) -> bool {
        self.dpos_b10_lifetime_local
    }
    pub fn dpos_b10_retained_local(&self) -> bool {
        self.dpos_b10_retained_local
    }
    /// Exact live-local V2 descriptor. A loaded local permit remains necessary.
    pub fn dpos_b10_a7_live_local(&self) -> bool {
        self.dpos_b10_a7_live_local
    }
    pub fn dpos_b10_a8_live_local(&self) -> bool {
        self.dpos_b10_a8_live_local
    }
    pub fn dpos_s01_candidate(&self) -> bool {
        self.synthetic_candidate() == Some(SyntheticCandidate::S01)
    }
    pub fn dpos_s02_candidate(&self) -> bool {
        self.synthetic_candidate() == Some(SyntheticCandidate::S02)
    }
    pub fn dpos_synthetic_candidate(&self) -> bool {
        self.synthetic_membership.is_some()
    }
    pub fn synthetic_candidate(&self) -> Option<SyntheticCandidate> {
        self.synthetic_membership.map(|(candidate, _)| candidate)
    }
    pub fn synthetic_membership(&self) -> Option<SyntheticMembership> {
        self.synthetic_membership.map(|(_, membership)| membership)
    }
    pub fn s01_membership(&self) -> Option<SyntheticMembership> {
        self.synthetic_membership
            .filter(|(candidate, _)| *candidate == SyntheticCandidate::S01)
            .map(|(_, membership)| membership)
    }
    pub fn dpos_b10_live_membership_local(&self) -> bool {
        self.dpos_b10_a8_live_local || self.dpos_synthetic_candidate()
    }
    pub fn dpos_b10_retained_live_local(&self) -> bool {
        self.dpos_b10_a7_live_local || self.dpos_b10_live_membership_local()
    }
    /// Fresh paged-held/claim-root codecs; never inferred from a local permit.
    pub fn dpos_b10_retained_frontier_local(&self) -> bool {
        self.dpos_b10_retained_local
            && self
                .staking
                .is_some_and(|config| config.retained_frontier())
    }
    pub fn dpos_b10_unified_local(&self) -> bool {
        self.dpos_b10_integrated_local
            || self.dpos_b10_lifetime_local
            || self.dpos_b10_retained_local
    }
    pub fn dpos_b10_unified_fresh_work_limit(&self) -> Option<usize> {
        if self.dpos_b10_retained_local {
            #[cfg(feature = "pndr-local-network-candidate")]
            return self
                .local_authorization
                .as_ref()
                .and_then(|a| a.retained_fresh_work_limit());
            #[cfg(not(feature = "pndr-local-network-candidate"))]
            return None;
        }
        if self.dpos_b10_lifetime_local {
            Some(cec_core::pndr_dpos_b10_p7_binding::MAX_FRESH_WORK)
        } else {
            self.dpos_b10_integrated_local
                .then_some(cec_core::pndr_dpos_b10_p6_binding::MAX_FRESH_WORK)
        }
    }
    /// Finite selected invocation bound, independent of retained semantics.
    pub fn retained_execution_limit(&self) -> Option<u64> {
        #[cfg(feature = "pndr-local-network-candidate")]
        return self
            .local_authorization
            .as_ref()
            .and_then(|a| a.retained_execution_limit());
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        None
    }
    /// A retained evaluator requires the checked permit even when its
    /// selected storage can grow through the native signed height domain.
    pub(crate) fn retained_evaluation_height_limit(&self) -> Option<u64> {
        if !self.dpos_synthetic_candidate() {
            return self.retained_execution_limit();
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        return self
            .local_pndr_authorization()
            .and_then(|authorization| authorization.retained_live())
            .map(|_| cec_core::dpos_s01_candidate::MAX_NATIVE_HEIGHT);
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        None
    }
    pub fn dpos_b10_integrated_fresh_work_limit(&self) -> Option<usize> {
        self.dpos_b10_integrated_local
            .then_some(cec_core::pndr_dpos_b10_p6_binding::MAX_FRESH_WORK)
    }
    pub fn native_swap_admission(&self) -> bool {
        self.dpos_b10_unified_local() || self.dpos_b10_swap_local
    }
    pub fn conditional_admission(&self) -> bool {
        self.fee_acceleration_allowed()
            && (self.dpos_b10_unified_local() || self.dpos_b10_conditional_local)
    }
    /// Public-candidate policy fence. Each historical format still requires
    /// its own existing fee-group and conditional-admission predicates.
    pub fn fee_acceleration_allowed(&self) -> bool {
        !self.dpos_s01_candidate()
    }
    pub fn supply_vesting_admission(&self) -> bool {
        self.dpos_b10_unified_local() || self.dpos_b10_supply_vesting_local
    }
    /// Closed policy-family dispatch shared by normal producers and validators.
    /// Economic authorization, branch grammar and the actual proof remain separate.
    pub fn admission_kind_supported(&self, kind: &cec_nam::operation::Kind) -> bool {
        use cec_nam::operation::Kind;
        self.admission_deadlines_enabled()
            && match kind {
                Kind::Transfer | Kind::DposAdmin { .. } => true,
                Kind::DposClaim { .. } => {
                    self.dpos_b10_unified_local()
                        || self.dpos_b10_owner_local
                        || self.dpos_b10_supply_vesting_local
                }
                Kind::FeeContribution { .. } => self.conditional_admission(),
                Kind::Register { .. }
                | Kind::Mint { .. }
                | Kind::Burn { .. }
                | Kind::Rotate { .. }
                | Kind::Vesting { .. } => self.supply_vesting_admission(),
                Kind::Swap { .. } => self.native_swap_admission(),
                Kind::NativeReward { .. } => false,
            }
    }
    /// Exact fresh NAM3 capability; parsing alone grants no operational permit.
    pub fn dpos_b10_local(&self) -> bool {
        self.dpos_b10_local
    }
    pub fn dpos_b10_owner_local(&self) -> bool {
        self.dpos_b10_owner_local
    }
    /// Exact current encrypted owner caller, shared by P2, P3 and P4.
    pub fn dpos_b10_owner_caller(&self) -> bool {
        self.dpos_b10_unified_local()
            || self.dpos_b10_owner_local
            || self.dpos_b10_supply_vesting_local
            || self.dpos_b10_conditional_local
            || self.dpos_b10_swap_local
    }
    pub fn dpos_b10_swap_local(&self) -> bool {
        self.dpos_b10_swap_local
    }
    pub fn dpos_b10_conditional_local(&self) -> bool {
        self.dpos_b10_conditional_local
    }
    pub fn dpos_b10_supply_vesting_f1_local(&self) -> bool {
        self.dpos_b10_supply_vesting_f1_local
    }
    /// The exact v1 and independently selected F1 P3 family.
    pub fn dpos_b10_supply_vesting_local(&self) -> bool {
        self.dpos_b10_supply_vesting_local
    }
    pub fn admission_deadlines_enabled(&self) -> bool {
        self.dpos_b10_unified_local()
            || self.dpos_b10_local
            || self.dpos_b10_owner_local
            || self.dpos_b10_supply_vesting_local
            || self.dpos_b10_conditional_local
            || self.dpos_b10_swap_local
    }
    pub fn dpos_b08_local(&self) -> bool {
        self.dpos_b08_local
    }
    /// Exact B07 service descriptor; admission still needs its checked permit.
    pub fn dpos_b07_local(&self) -> bool {
        self.dpos_b07_local
    }
    /// Exact fresh B06 variant; admission additionally requires its checked permit.
    pub fn dpos_b06_local(&self) -> bool {
        self.dpos_b06_local
    }
    pub fn dpos_s06_local(&self) -> bool {
        self.staking.is_some_and(|c| {
            c.local_profile == cec_core::pndr_s28_capacity::DposS06Local::identity()
        })
    }
    pub fn nam_s12_local(&self) -> bool {
        self.staking.is_some_and(|c| {
            c.local_profile == cec_core::pndr_s28_capacity::NamS12Local::identity()
        })
    }
    /// Shared optional fee-group mechanics, independently authorized profiles.
    pub fn nam_fee_local(&self) -> bool {
        self.dpos_b10_unified_local()
            || self.dpos_b10_conditional_local
            || self.nam_s10_local()
            || self.nam_s12_local()
            || self.dpos_s06_local()
            || self.swaps_s05_local()
            || self.swaps_s06_local()
            || self.swaps_s08_local()
            || self.swaps_s18_local()
            || self.swaps_s09_local()
            || self.swaps_s07_local()
            || self.swaps_s04_local()
    }
    pub fn nam_s10_local(&self) -> bool {
        self.staking.is_some_and(|c| {
            c.local_profile == cec_core::pndr_s28_capacity::NamS10Local::identity()
        })
    }
    pub fn dpos_owner_transfer(&self) -> bool {
        self.staking.is_some_and(|c| {
            c.local_profile == cec_core::pndr_s28_capacity::DposP6Local::identity()
        })
    }
    pub fn dpos_commission_share(&self) -> bool {
        self.staking.is_some_and(|c| c.native_commission_shares())
    }
    /// Exact existing-SHARE recovery admission, distinct from P7 and Reserve.
    pub fn dpos_share_recovery(&self) -> bool {
        self.staking.is_some_and(|c| {
            c.local_profile == cec_core::pndr_s28_capacity::DposP11Local::identity()
        })
    }
    /// Exact original-kit recovery admission, distinct from the P9 money class.
    pub fn dpos_reserve_recovery(&self) -> bool {
        self.staking.is_some_and(|c| {
            c.local_profile == cec_core::pndr_s28_capacity::DposP10Local::identity()
        })
    }
    pub fn dpos_reserve_capture(&self) -> bool {
        self.staking.is_some_and(|c| c.native_reserve_capture())
    }
    /// Enforced at every raw/cached verifier and evaluator entry point.
    pub(crate) fn check_payment_kind(
        &self,
        candidate: &cec_nam::operation::Candidate,
    ) -> Result<()> {
        use cec_nam::operation::{AdmissionPolicy, Kind};
        match candidate.body.admission {
            AdmissionPolicy::HistoricalNam2 if !self.admission_deadlines_enabled() => {}
            AdmissionPolicy::NoExpiration if self.admission_deadlines_enabled() => {}
            AdmissionPolicy::ThroughHeight(_)
                if self.admission_kind_supported(&candidate.body.kind) => {}
            _ => return Err(LedgerError::UnsupportedKind),
        }
        // Automatic issuance never acquires a finite owner-admission policy.
        if matches!(candidate.body.kind, Kind::NativeReward { .. })
            && self.admission_deadlines_enabled()
            && candidate.body.admission != AdmissionPolicy::NoExpiration
        {
            return Err(LedgerError::UnsupportedKind);
        }
        if self.dpos_reward_only() {
            return Err(LedgerError::UnsupportedKind);
        }
        if matches!(
            candidate.body.kind,
            cec_nam::operation::Kind::DposAdmin { .. }
        ) && !self.staking.is_some_and(|c| c.live_registry())
        {
            return Err(LedgerError::UnsupportedKind);
        }
        if let cec_nam::operation::Kind::DposAdmin { statement } = &candidate.body.kind {
            let request = ControlRequest::decode(statement).map_err(LedgerError::Nam)?;
            if self
                .synthetic_membership()
                .is_some_and(|selected| !selected.allows(&request))
            {
                return Err(LedgerError::UnsupportedKind);
            }
            if request.continuity_action() && !self.dpos_authority_continuity() {
                return Err(LedgerError::UnsupportedKind);
            }
            let new_key = match &request.action {
                ControlAction::FinancialEnroll { financial_key, .. } => Some(*financial_key),
                ControlAction::RotateConsensus { new_key, .. } => Some(*new_key),
                _ => None,
            };
            if new_key.is_some_and(|key| {
                self.members
                    .iter()
                    .any(|m| m.cec_public_key == key || m.comet_public_key == key)
            }) {
                return Err(LedgerError::UnsupportedKind);
            }
            if let ControlAction::Register { registration, .. } = request.action {
                if self
                    .members
                    .iter()
                    .any(|member| member.cec_public_key == registration.consensus)
                {
                    return Err(LedgerError::UnsupportedKind);
                }
            }
        }
        if let cec_nam::operation::Kind::Swap { statement } = &candidate.body.kind {
            let s = cec_nam::swap::Statement::decode(statement).map_err(LedgerError::Nam)?;
            if s.native_bindings != self.swap_native_bindings()? {
                return Err(LedgerError::Genesis);
            }
        }
        if let cec_nam::operation::Kind::DposClaim { statement } = &candidate.body.kind {
            if self.dpos_owner_transfer() {
                return Err(LedgerError::UnsupportedKind);
            }
            let claim =
                cec_nam::dpos::Statement::decode(statement).map_err(LedgerError::Staking)?;
            if matches!(
                claim.action,
                cec_nam::dpos::Action::RequestTarget | cec_nam::dpos::Action::RealizeTarget
            ) && !self.staking.is_some_and(|c| c.operator_share_exits())
            {
                return Err(LedgerError::UnsupportedKind);
            }
            // Captured Reserve withdrawal belongs only to the source-bound
            // core/archive profile. Sharing the claim relation never admits it
            // to native, live or historical financial profiles.
            if (matches!(
                claim.action,
                cec_nam::dpos::Action::RequestReserve
                    | cec_nam::dpos::Action::RequestMove
                    | cec_nam::dpos::Action::RealizeMove
            ) || claim.inputs.iter().any(|m| {
                matches!(
                    m.class,
                    cec_nam::dpos::Class::ReserveReserved | cec_nam::dpos::Class::MoveReserved
                ) || m.move_lineage != [0; 32]
            }) || claim.outputs.iter().any(|(_, m)| {
                matches!(
                    m.class,
                    cec_nam::dpos::Class::ReserveReserved | cec_nam::dpos::Class::MoveReserved
                ) || m.move_lineage != [0; 32]
            })) && !self.staking.is_some_and(|c| c.reserve_withdrawal())
            {
                return Err(LedgerError::UnsupportedKind);
            }
            // Operator withdrawal is a closed component action set. Existing
            // live profiles keep their original admission even when they share
            // the maintained economic reducer and private claim relation.
            if matches!(
                claim.action,
                cec_nam::dpos::Action::RequestExit
                    | cec_nam::dpos::Action::RealizeExit
                    | cec_nam::dpos::Action::Settle
                    | cec_nam::dpos::Action::Redeem
                    | cec_nam::dpos::Action::Merge
            ) && claim
                .inputs
                .iter()
                .any(|m| m.role == cec_nam::genesis_partition::Role::SelfBond)
                && !self.staking.is_some_and(|c| c.operator_share_exits())
            {
                return Err(LedgerError::UnsupportedKind);
            }
            if self.staking.is_some_and(|c| c.reserve_capture())
                && (claim.action.owner_association()
                    || matches!(
                        claim.action,
                        cec_nam::dpos::Action::RequestExit
                            | cec_nam::dpos::Action::RequestReserve
                            | cec_nam::dpos::Action::RequestTarget
                            | cec_nam::dpos::Action::RequestMove
                            | cec_nam::dpos::Action::RealizeMove
                            | cec_nam::dpos::Action::RealizeTarget
                            | cec_nam::dpos::Action::RealizeExit
                            | cec_nam::dpos::Action::Settle
                            | cec_nam::dpos::Action::Redeem
                            | cec_nam::dpos::Action::Merge
                    ))
                && candidate.encode().map_err(LedgerError::Nam)?.len() > P8_OWNER_CANDIDATE_BYTES
            {
                return Err(LedgerError::ResourceLimit);
            }
            if (matches!(
                claim.action,
                cec_nam::dpos::Action::CaptureReserve | cec_nam::dpos::Action::RealizeReserve
            ) || claim.reserve_selection.is_some())
                && !self.staking.is_some_and(|c| c.reserve_capture())
            {
                return Err(LedgerError::UnsupportedKind);
            }
        }
        if matches!(
            candidate.body.kind,
            cec_nam::operation::Kind::Vesting { .. }
        ) && !(self.dpos_b08_local() || self.supply_vesting_admission())
        {
            return Err(LedgerError::UnsupportedKind);
        }
        if self.dpos_native_financial() {
            let allowed = if self.dpos_b10_unified_local() {
                self.admission_kind_supported(&candidate.body.kind)
                    || matches!(candidate.body.kind, Kind::NativeReward { .. })
            } else if self.swaps_s18_local() {
                match &candidate.body.kind {
                    Kind::Transfer | Kind::FeeContribution { .. } | Kind::Swap { .. } => true,
                    Kind::DposClaim { statement } => {
                        let claim = cec_nam::dpos::Statement::decode(statement)
                            .map_err(LedgerError::Staking)?;
                        matches!(
                            claim.action,
                            cec_nam::dpos::Action::Adopt | cec_nam::dpos::Action::RequestExit
                        )
                    }
                    _ => false,
                }
            } else if self.swaps_local() {
                matches!(
                    &candidate.body.kind,
                    cec_nam::operation::Kind::Transfer
                        | cec_nam::operation::Kind::FeeContribution { .. }
                        | cec_nam::operation::Kind::Register { .. }
                        | cec_nam::operation::Kind::Rotate { .. }
                        | cec_nam::operation::Kind::Mint { .. }
                        | cec_nam::operation::Kind::Burn { .. }
                        | cec_nam::operation::Kind::Swap { .. }
                )
            } else if self.dpos_b10_swap_local() {
                matches!(
                    candidate.body.kind,
                    Kind::Swap { .. } | Kind::DposAdmin { .. }
                )
            } else if self.dpos_b10_conditional_local() {
                matches!(
                    candidate.body.kind,
                    Kind::Transfer | Kind::FeeContribution { .. }
                )
            } else if self.dpos_b10_supply_vesting_local() {
                matches!(
                    candidate.body.kind,
                    Kind::Transfer
                        | Kind::DposAdmin { .. }
                        | Kind::DposClaim { .. }
                        | Kind::Register { .. }
                        | Kind::Mint { .. }
                        | Kind::Burn { .. }
                        | Kind::Rotate { .. }
                        | Kind::Vesting { .. }
                )
            } else if self.dpos_b10_owner_local() {
                matches!(
                    candidate.body.kind,
                    Kind::Transfer | Kind::DposAdmin { .. } | Kind::DposClaim { .. }
                )
            } else if self.dpos_b10_local() {
                // P1 exercises only promptly completable ordinary transfers and
                // administration. Long-lived claims and locked-right delivery
                // have no selected completion envelope in this short fixture.
                matches!(candidate.body.kind, Kind::Transfer | Kind::DposAdmin { .. })
            } else if self.dpos_b08_local() {
                matches!(
                    candidate.body.kind,
                    cec_nam::operation::Kind::Transfer
                        | cec_nam::operation::Kind::DposAdmin { .. }
                        | cec_nam::operation::Kind::DposClaim { .. }
                        | cec_nam::operation::Kind::Vesting { .. }
                )
            } else if self.dpos_authority_continuity() {
                // B03 carries the B02 live registry and existing owner-claim
                // reducer through the native writer. Earlier per-claim profile,
                // owner, proof and resource checks above remain mandatory.
                matches!(
                    candidate.body.kind,
                    cec_nam::operation::Kind::Transfer
                        | cec_nam::operation::Kind::DposAdmin { .. }
                        | cec_nam::operation::Kind::Vesting { .. }
                        | cec_nam::operation::Kind::DposClaim { .. }
                )
            } else if self.dpos_s06_local() {
                match &candidate.body.kind {
                    cec_nam::operation::Kind::Transfer
                    | cec_nam::operation::Kind::FeeContribution { .. }
                    | cec_nam::operation::Kind::Register { .. }
                    | cec_nam::operation::Kind::Rotate { .. }
                    | cec_nam::operation::Kind::Mint { .. }
                    | cec_nam::operation::Kind::Burn { .. } => true,
                    cec_nam::operation::Kind::DposClaim { statement } => {
                        let claim = cec_nam::dpos::Statement::decode(statement)
                            .map_err(LedgerError::Staking)?;
                        matches!(
                            claim.action,
                            cec_nam::dpos::Action::Adopt
                                | cec_nam::dpos::Action::AdoptCommission
                                | cec_nam::dpos::Action::Split
                                | cec_nam::dpos::Action::RequestExit
                                | cec_nam::dpos::Action::RealizeExit
                                | cec_nam::dpos::Action::Settle
                                | cec_nam::dpos::Action::Redeem
                                | cec_nam::dpos::Action::Merge
                                | cec_nam::dpos::Action::CaptureReserve
                                | cec_nam::dpos::Action::RealizeReserve
                                | cec_nam::dpos::Action::RequestReserve
                                | cec_nam::dpos::Action::RequestTarget
                                | cec_nam::dpos::Action::RealizeTarget
                                | cec_nam::dpos::Action::RequestMove
                                | cec_nam::dpos::Action::RealizeMove
                                | cec_nam::dpos::Action::Deposit
                                | cec_nam::dpos::Action::RealizeEntry
                                | cec_nam::dpos::Action::RefundEntry
                        )
                    }
                    _ => false,
                }
            } else if self.nam_s12_local() {
                matches!(
                    &candidate.body.kind,
                    cec_nam::operation::Kind::Transfer
                        | cec_nam::operation::Kind::FeeContribution { .. }
                        | cec_nam::operation::Kind::Register { .. }
                        | cec_nam::operation::Kind::Rotate { .. }
                        | cec_nam::operation::Kind::Mint { .. }
                        | cec_nam::operation::Kind::Burn { .. }
                )
            } else if self.nam_s10_local() {
                match &candidate.body.kind {
                    cec_nam::operation::Kind::Transfer
                    | cec_nam::operation::Kind::FeeContribution { .. }
                    | cec_nam::operation::Kind::Register { .. }
                    | cec_nam::operation::Kind::Rotate { .. }
                    | cec_nam::operation::Kind::Mint { .. }
                    | cec_nam::operation::Kind::Burn { .. } => true,
                    cec_nam::operation::Kind::DposClaim { statement } => {
                        let claim = cec_nam::dpos::Statement::decode(statement)
                            .map_err(LedgerError::Staking)?;
                        matches!(
                            claim.action,
                            cec_nam::dpos::Action::Adopt
                                | cec_nam::dpos::Action::AdoptCommission
                                | cec_nam::dpos::Action::Split
                                | cec_nam::dpos::Action::RequestExit
                                | cec_nam::dpos::Action::RealizeExit
                                | cec_nam::dpos::Action::Settle
                                | cec_nam::dpos::Action::Redeem
                                | cec_nam::dpos::Action::Merge
                                | cec_nam::dpos::Action::CaptureReserve
                                | cec_nam::dpos::Action::RealizeReserve
                        )
                    }
                    _ => false,
                }
            } else {
                match &candidate.body.kind {
                    cec_nam::operation::Kind::Transfer => {
                        !self.dpos_commission_share()
                            && !self.dpos_reserve_capture()
                            && !candidate.body.nullifiers.is_empty()
                    }
                    cec_nam::operation::Kind::DposClaim { statement }
                        if !self.dpos_owner_transfer() =>
                    {
                        let claim = cec_nam::dpos::Statement::decode(statement)
                            .map_err(LedgerError::Staking)?;
                        if self.dpos_reserve_capture() {
                            matches!(
                                claim.action,
                                cec_nam::dpos::Action::CaptureReserve
                                    | cec_nam::dpos::Action::RealizeReserve
                            ) && candidate.body.fee == 0
                                && claim.payout_atoms == 0
                        } else if self.dpos_commission_share() {
                            claim.action == cec_nam::dpos::Action::Adopt
                                && claim.commission_selection.is_some()
                                && candidate.body.fee == 0
                                && claim.payout_atoms == 0
                                && claim.outputs.len() == 1
                                && claim.outputs[0].1.class == cec_nam::dpos::Class::Active
                                && claim.outputs[0].1.role
                                    == cec_nam::genesis_partition::Role::SelfBond
                        } else {
                            matches!(
                                claim.action,
                                cec_nam::dpos::Action::Adopt | cec_nam::dpos::Action::RequestExit
                            )
                        }
                    }
                    _ => false,
                }
            };
            if !allowed {
                return Err(LedgerError::UnsupportedKind);
            }
        }
        Ok(())
    }
    /// P3 admits native empty reward blocks only. Startup authority is separate
    /// from client financial admission, including raw evaluator entry points.
    pub fn dpos_reward_only(&self) -> bool {
        self.staking.is_some_and(|c| {
            c.local_profile == cec_core::pndr_s28_capacity::DposP3Local::identity()
        })
    }
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn network_id(&self) -> Id {
        self.genesis.allocations().bootstrap().network
    }
    pub fn boot_id(&self) -> Id {
        self.genesis.context().bootstrap
    }
    pub fn profile_id(&self) -> Id {
        self.genesis.context().proof
    }
    pub fn nam_genesis(&self) -> &Genesis {
        &self.genesis
    }
    pub fn configuration_id(&self) -> Id {
        cec_nam::digest(
            b"NAM/config",
            &[
                &self.nam_context().identity(),
                &crate::descriptor_digest(&self.raw),
            ],
        )
    }
    pub fn nam_context(&self) -> &cec_nam::operation::Context {
        self.genesis.context()
    }
    pub fn nam_artifacts(&self) -> Arc<Artifacts> {
        self.artifacts.clone()
    }
    pub fn resource_policy(&self) -> ResourcePolicy {
        self.policy
    }
    pub fn network_admission_allowed(&self) -> bool {
        if self.swaps_freshness_component() {
            return false;
        }
        if (self.dpos_s07_core() || self.staking.is_some_and(|c| c.live_registry()))
            && !self.dpos_authority_continuity()
        {
            return false;
        }
        if self.swap_settlement && !self.swaps_local() && !self.native_swap_admission() {
            return false;
        }
        if self.financial_handover_enabled() && !self.dpos_native_financial() {
            return false;
        }
        // Installed genesis rights do not provide the missing staking, rewards,
        // dynamic certificate or signing-obligation transitions. A NAM fixture
        // permit cannot turn this incomplete DPoS bootstrap into a live network.
        if self.genesis.partition().is_dpos() && !self.dpos_enabled() {
            return false;
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if self.local_authorization.is_some() {
            return true;
        }
        false
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn local_pndr_authorization(
        &self,
    ) -> Option<&crate::local_authorization::LocalPndrAuthorization> {
        self.local_authorization.as_deref()
    }
    /// Independent local configuration, never a consensus/profile change or
    /// permission supplied by a financial candidate, backup or handover report.
    pub fn b04_local_capacity_extension_pin(&self) -> Option<Id> {
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            if !self.dpos_b04_local() {
                return None;
            }
            let value = self.local_authorization.as_ref()?.manifest();
            hex_id(value.get("local_capacity_extension_sha256_hex")?).ok()
        }
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        {
            None
        }
    }
    pub fn base_profile_id(&self) -> Id {
        self.profile_id()
    }
    pub fn payment_bytes(&self) -> usize {
        cec_nam::operation::MAX_CANDIDATE
    }
    pub fn payment_id(&self, bytes: &[u8]) -> Result<Id> {
        if self.dpos_reward_only() {
            return Err(LedgerError::UnsupportedKind);
        }
        let c = cec_nam::operation::Candidate::decode(bytes).map_err(LedgerError::Nam)?;
        self.check_payment_kind(&c)?;
        if c.body.context != *self.nam_context()
            || !matches!(
                c.body.kind,
                cec_nam::operation::Kind::Transfer
                    | cec_nam::operation::Kind::Register { .. }
                    | cec_nam::operation::Kind::Mint { .. }
                    | cec_nam::operation::Kind::Burn { .. }
                    | cec_nam::operation::Kind::Rotate { .. }
                    | cec_nam::operation::Kind::DposClaim { .. }
                    | cec_nam::operation::Kind::DposAdmin { .. }
                    | cec_nam::operation::Kind::Vesting { .. }
                    | cec_nam::operation::Kind::Swap { .. }
            )
        {
            return Err(LedgerError::UnsupportedKind);
        }
        if matches!(c.body.kind, cec_nam::operation::Kind::DposClaim { .. }) && !self.dpos_enabled()
        {
            return Err(LedgerError::UnsupportedKind);
        }
        c.identity().map_err(LedgerError::Nam)
    }
    pub fn receipt_profile(&self) -> cec_core::certificate::ReceiptProfile {
        cec_core::certificate::ReceiptProfile::Nam
    }
    pub fn limits(&self) -> Limits {
        self.limits
    }
    pub fn roster(&self) -> &Roster {
        &self.roster
    }
    pub fn members(&self) -> &[RosterMember] {
        &self.members
    }
}
