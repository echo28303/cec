//! Public registry and exact original readback at an independently signed cut.
use crate::native_staking_public::{
    StakingPoolCommission, StakingPoolStatus, StakingPublicCut, commission,
};
use cec_abci::client_trust::{ClientTrustError, OperatorSignedSuccessor};
use cec_core::Id;
use cec_ledger::{Ledger, staking::MAX_LIVE_POOLS};
use cec_nam::{
    dpos::admin::{Context as ControlContext, ControlAction, ControlRequest},
    operation::{Candidate, Context as NamContext, Kind},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type Result<T> = std::result::Result<T, ClientTrustError>;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorRegistryCut {
    pub network: Id,
    pub configuration: Id,
    pub profile: Id,
    pub local_profile: Id,
    pub genesis: Id,
    pub engine_genesis_sha256: Id,
    pub proof_semantics: Id,
    pub height: u64,
    pub state: Id,
    pub root: Id,
    pub block: Id,
    pub anchor_height: u64,
    pub anchor_hash: Id,
    pub anchor_state: Id,
    pub anchor_registry_unchanged: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum OperatorActionAvailability {
    RequiresSelectedOriginalAdministrator,
    Unavailable { reason: &'static str },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperatorRegistryAction {
    Register,
    Metadata,
    Commission,
    Pause,
    Return,
    HigherMinimum,
    SelfBond,
    FinancialEnroll,
    RotateConsensus,
    Retire,
    RecoverAdministrator,
}

#[derive(Serialize)]
pub struct OperatorRegisteredPool {
    pub pool: Id,
    pub original_administrator: Id,
    pub original_consensus: Id,
    pub original_financial_owner: Id,
    pub accepted_consensus: Id,
    pub effective_consensus: Option<Id>,
    pub financial_protocol_key: Option<Id>,
    pub registered_height: u64,
    pub sequence: u64,
    pub metadata: String,
    pub status: StakingPoolStatus,
    pub retired: bool,
    pub commission: StakingPoolCommission,
}

/// Public pool visibility does not establish custody of any role.
#[derive(Serialize)]
pub struct OperatorRegistry {
    pub source: &'static str,
    pub cut: OperatorRegistryCut,
    pub pools: Vec<OperatorRegisteredPool>,
    pub register: OperatorActionAvailability,
    pub metadata_edit: OperatorActionAvailability,
    #[serde(skip)]
    pub(crate) control_context: ControlContext,
    #[serde(skip)]
    pub(crate) nam_context: NamContext,
    pub(crate) zero_fee_admin: bool,
}

impl OperatorRegistry {
    pub fn availability(&self, action: OperatorRegistryAction) -> OperatorActionAvailability {
        match action {
            OperatorRegistryAction::Register => self.register,
            OperatorRegistryAction::Metadata => self.metadata_edit,
            OperatorRegistryAction::Commission
            | OperatorRegistryAction::Pause
            | OperatorRegistryAction::Return
            | OperatorRegistryAction::HigherMinimum
            | OperatorRegistryAction::SelfBond
            | OperatorRegistryAction::FinancialEnroll
            | OperatorRegistryAction::RotateConsensus
            | OperatorRegistryAction::Retire
            | OperatorRegistryAction::RecoverAdministrator => {
                OperatorActionAvailability::Unavailable {
                    reason: "no supported original operator route",
                }
            }
        }
    }
}

/// The signed successor authenticates the ledger-owned exact control and payment.
/// Metadata takes effect at acceptance, without an authority-snapshot delay.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OperatorMetadataReceipt {
    pub cut: OperatorRegistryCut,
    pub candidate_sha256: Id,
    pub transaction: Id,
    pub request_id: Id,
    pub request_identity: Id,
    pub original_administrator: Id,
    pub pool: Id,
    pub sequence: u64,
    pub metadata: String,
    pub fee: u64,
    pub accepted_height: u64,
    pub accepted_operation: u32,
    pub payment_index: u32,
    pub effective_height: u64,
}

fn registry_cut(
    ledger: &Ledger,
    engine_genesis_sha256: Id,
    anchor: OperatorSignedSuccessor,
) -> Result<OperatorRegistryCut> {
    let cut = StakingPublicCut::from_ledger(ledger)?;
    let staking = ledger.staking().ok_or(ClientTrustError::Staking)?;
    if cut.height == 0
        || cut.height != staking.height()
        || cut.height.checked_add(1) != Some(anchor.height)
    {
        return Err(ClientTrustError::Staking);
    }
    Ok(OperatorRegistryCut {
        network: cut.context.network,
        configuration: cut.context.config,
        profile: cut.context.profile,
        local_profile: staking.config().local_profile,
        genesis: cut.context.genesis,
        engine_genesis_sha256,
        proof_semantics: ledger.descriptor().nam_context().proof,
        height: cut.height,
        state: cut.state,
        root: cut.root,
        block: cut.block,
        anchor_height: anchor.height,
        anchor_hash: anchor.hash,
        anchor_state: anchor.state,
        anchor_registry_unchanged: anchor.registry_unchanged,
    })
}

pub(crate) fn project_registry(
    ledger: &Ledger,
    engine_genesis_sha256: Id,
    anchor: OperatorSignedSuccessor,
) -> Result<OperatorRegistry> {
    let cut = registry_cut(ledger, engine_genesis_sha256, anchor)?;
    let staking = ledger.staking().ok_or(ClientTrustError::Staking)?;
    let authority = staking
        .authority_at(cut.height)
        .map_err(|_| ClientTrustError::Staking)?;
    let emitted_height = cut.height.checked_add(2).ok_or(ClientTrustError::Staking)?;
    let emitted = staking
        .authority_at(emitted_height)
        .map_err(|_| ClientTrustError::Staking)?;
    let mut pools = Vec::new();
    for (&pool, row) in staking.candidates().take(MAX_LIVE_POOLS + 1) {
        if pools.len() == MAX_LIVE_POOLS || row.origin.pool != pool {
            return Err(ClientTrustError::Staking);
        }
        let effective = authority
            .binary_search_by_key(&pool, |power| power.pool)
            .ok()
            .map(|index| authority[index].consensus);
        let retired = row.retired
            || staking
                .retirement_receipt()
                .is_some_and(|receipt| receipt.request.pool == pool);
        let status = if staking.serious_event(pool).is_some() {
            StakingPoolStatus::ExcludedBySeriousEvidence
        } else if retired {
            StakingPoolStatus::Retired
        } else if row.paused {
            StakingPoolStatus::Paused
        } else if staking.is_disabled(pool) {
            StakingPoolStatus::DisabledByAcceptedControl
        } else if effective.is_some() {
            StakingPoolStatus::Active
        } else if emitted
            .binary_search_by_key(&pool, |power| power.pool)
            .is_ok()
        {
            StakingPoolStatus::NotYetEffective
        } else {
            StakingPoolStatus::Inactive
        };
        pools.push(OperatorRegisteredPool {
            pool,
            original_administrator: row.origin.operator,
            original_consensus: row.origin.consensus,
            original_financial_owner: row.origin.financial_owner.bytes(),
            accepted_consensus: row.consensus,
            effective_consensus: effective,
            financial_protocol_key: row.financial_key,
            registered_height: row.registered_height,
            sequence: row.sequence,
            metadata: row.metadata.clone(),
            status,
            retired,
            commission: commission(staking, row)?,
        });
    }

    let descriptor = ledger.descriptor();
    // S01 admits the common NAM fee-zero DposAdmin shape. The protected
    // submission owner separately requires a checked S12 operator selection.
    let zero_fee_admin = descriptor.dpos_s01_candidate() && staking.config().live_registry();
    Ok(OperatorRegistry {
        source: "independent_signed_successor",
        cut,
        pools,
        register: OperatorActionAvailability::Unavailable {
            reason: "no supported entrant registration route",
        },
        metadata_edit: if zero_fee_admin {
            OperatorActionAvailability::RequiresSelectedOriginalAdministrator
        } else {
            OperatorActionAvailability::Unavailable {
                reason: "requires the selected S01 metadata profile",
            }
        },
        control_context: descriptor.retirement_context(staking),
        nam_context: descriptor.nam_context().clone(),
        zero_fee_admin,
    })
}

pub(crate) fn project_metadata_receipt(
    ledger: &Ledger,
    engine_genesis_sha256: Id,
    anchor: OperatorSignedSuccessor,
    canonical_candidate_bytes: &[u8],
) -> Result<Option<OperatorMetadataReceipt>> {
    let invalid = |_| ClientTrustError::Staking;
    let cut = registry_cut(ledger, engine_genesis_sha256, anchor)?;
    let staking = ledger.staking().ok_or(ClientTrustError::Staking)?;
    let descriptor = ledger.descriptor();
    if !descriptor.dpos_s01_candidate() || !staking.config().live_registry() {
        return Err(ClientTrustError::Staking);
    }
    let candidate = Candidate::decode(canonical_candidate_bytes).map_err(invalid)?;
    if candidate.encode().map_err(invalid)?.as_slice() != canonical_candidate_bytes
        || &candidate.body.context != descriptor.nam_context()
        || candidate.body.fee != 0
    {
        return Err(ClientTrustError::Staking);
    }
    let Kind::DposAdmin { statement } = &candidate.body.kind else {
        return Err(ClientTrustError::Staking);
    };
    let request = ControlRequest::decode(statement).map_err(invalid)?;
    let ControlAction::Metadata { metadata } = &request.action else {
        return Err(ClientTrustError::Staking);
    };
    let row = staking
        .candidate(request.pool)
        .ok_or(ClientTrustError::Staking)?;
    let checked = request
        .verify_candidate(
            &candidate,
            descriptor.retirement_context(staking),
            Some(&row.origin),
            request.sequence,
        )
        .map_err(invalid)?;
    let transaction = checked.candidate_identity();
    let receipt = staking
        .checked_control_receipt(transaction)
        .map_err(|_| ClientTrustError::Staking)?;
    let applied = ledger
        .applied_checked(&transaction)
        .map_err(|_| ClientTrustError::Staking)?;
    let (receipt, accepted_height, payment_index) = match (receipt, applied) {
        (None, None) => return Ok(None),
        (Some(receipt), Some((height, index))) => (receipt, height, index),
        _ => return Err(ClientTrustError::Staking),
    };
    if receipt.candidate.as_slice() != canonical_candidate_bytes
        || receipt.accepted_height != accepted_height
        || accepted_height > cut.height
        || accepted_height < row.registered_height
        || request.sequence > row.sequence
        || (request.sequence == row.sequence && metadata != &row.metadata)
    {
        return Err(ClientTrustError::Staking);
    }
    Ok(Some(OperatorMetadataReceipt {
        cut,
        candidate_sha256: Sha256::digest(canonical_candidate_bytes).into(),
        transaction,
        request_id: request.request_id,
        request_identity: request.identity().map_err(invalid)?,
        original_administrator: row.origin.operator,
        pool: request.pool,
        sequence: request.sequence,
        metadata: metadata.clone(),
        fee: candidate.body.fee,
        accepted_height,
        accepted_operation: receipt.accepted_operation,
        payment_index,
        effective_height: accepted_height,
    }))
}
