//! Bounded CEC funding DATA for a future Send review. No returned value is an
//! approval, quote, input selection, receiving readiness, or spending authority.
//! The unlocked native owner must supply a same-acquisition estimate and balance
//! cut. Public DTO validation here checks consistency, never authenticity.
use crate::{
    fee_estimator::FeeEstimate,
    native_amounts::Amount,
    ordinary_balances::{OrdinaryBalanceCut, OrdinaryBalances},
    pndr_api::{Command, PaymentLeg, debit_totals},
};
use cec_core::Id;
use cec_nam::amount::Atomic;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FundingPrerequisite {
    RequiresCurrentObservation,
    RequiresFeePolicy,
    RequiresExactFee,
    InsufficientEligibleCec,
    /// Arithmetic only: the effect owner still checks notes, protection, profile,
    /// exact approval and current authority. This never means ready to spend.
    RequiresSpendingReview,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CecFeeAdvice {
    pub prerequisite: FundingPrerequisite,
    pub cec_principal: Option<Amount>,
    pub selected_fee: Option<Amount>,
    pub required_cec: Option<Amount>,
    pub eligible_cec: Option<Amount>,
    pub shortfall: Option<Amount>,
    /// An explicit supported offer, never a promise of inclusion. None means the
    /// actual policy is unavailable; it must not be rendered as false or zero.
    pub zero_offer_allowed: Option<bool>,
}

/// Independently selected native scope, not renderer request data. Estimate and
/// balance must have been acquired from this owner at this cut; this function
/// cannot establish that provenance from serialized values.
pub struct TransferFeeSelection<'a> {
    pub wallet: Id,
    pub cut: Id,
    pub nam_context: Id,
    pub policy: Id,
    pub now: u64,
    pub legs: &'a [PaymentLeg],
    pub fee: Option<u64>,
    pub estimate: Option<&'a FeeEstimate>,
    /// Cut sampled around the owning fee acquisition, never the sample-window tip.
    pub estimate_cut: Option<&'a OrdinaryBalanceCut>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdviceError {
    InvalidIntent,
    InvalidObservation,
    ForeignScope,
    InvalidPolicy,
    Arithmetic,
}

fn unknown(reason: FundingPrerequisite, zero: Option<bool>) -> CecFeeAdvice {
    CecFeeAdvice {
        prerequisite: reason,
        cec_principal: None,
        selected_fee: None,
        required_cec: None,
        eligible_cec: None,
        shortfall: None,
        zero_offer_allowed: zero,
    }
}

/// Project the owning Transfer fee policy and S02 eligible ordinary CEC only.
/// Other tokens, reserved inputs, restricted rights, speculative change/payouts
/// and other accounts have no input to this calculation. Stale/absent inputs
/// produce an explicit unknown; contradictions refuse instead of becoming zero.
pub fn transfer_fee_advice(
    observation: Option<&OrdinaryBalances>,
    selected: TransferFeeSelection<'_>,
) -> Result<CecFeeAdvice, AdviceError> {
    if !(Command::Estimate {
        legs: selected.legs.to_vec(),
        max_age_seconds: 1,
    })
    .valid()
    {
        return Err(AdviceError::InvalidIntent);
    }
    let Some(estimate) = selected.estimate else {
        return Ok(unknown(FundingPrerequisite::RequiresFeePolicy, None));
    };
    if !estimate.valid() {
        return Err(AdviceError::InvalidPolicy);
    }
    if estimate.context_id_hex != hex::encode(selected.nam_context)
        || estimate.policy_id_hex != hex::encode(selected.policy)
    {
        return Err(AdviceError::ForeignScope);
    }
    let amounts = debit_totals(selected.legs, 0).ok_or(AdviceError::Arithmetic)?;
    if amounts.len() != estimate.amounts.len()
        || !amounts
            .iter()
            .zip(&estimate.amounts)
            .all(|((asset, n), row)| *asset == row.asset_hex && n.to_string() == row.amount)
    {
        return Err(AdviceError::InvalidIntent);
    }
    if selected.now == 0
        || selected.now < estimate.estimated_at
        || selected.now > estimate.fresh_until
    {
        return Ok(unknown(FundingPrerequisite::RequiresFeePolicy, None));
    }
    let zero = Some(estimate.zero_offer_allowed);
    let Some(balances) = observation else {
        return Ok(unknown(
            FundingPrerequisite::RequiresCurrentObservation,
            zero,
        ));
    };
    if !balances.valid() {
        return Err(AdviceError::InvalidObservation);
    }
    if !balances.valid_for(&selected.wallet, &selected.cut)
        || selected.estimate_cut != Some(&balances.cut)
        || estimate.observed_height > balances.cut.verified_height
    {
        return Err(AdviceError::ForeignScope);
    }
    let Some(fee) = selected.fee else {
        return Ok(unknown(FundingPrerequisite::RequiresExactFee, zero));
    };
    let native = hex::encode(cec_nam::note::NATIVE);
    let principal = amounts
        .iter()
        .find(|(asset, _)| asset == &native)
        .map_or(0, |(_, n)| *n);
    let eligible = balances
        .assets
        .iter()
        .find(|row| row.asset == cec_nam::note::NATIVE)
        .map_or(0, |row| row.available_at_cut.atomic().0);
    cec_funding_advice(principal, fee, eligible, zero)
}

/// Checked arithmetic shared by native same-cut input planning and the existing
/// holdings projection. The caller owns eligible-input authentication and fee
/// policy provenance. Passing this arithmetic never proves selectable capacity.
pub fn cec_funding_advice(
    principal: u128,
    fee: u64,
    eligible: u128,
    zero_offer_allowed: Option<bool>,
) -> Result<CecFeeAdvice, AdviceError> {
    let required = principal
        .checked_add(u128::from(fee))
        .ok_or(AdviceError::Arithmetic)?;
    let shortfall = if required > eligible {
        required - eligible
    } else {
        0
    };
    Ok(CecFeeAdvice {
        prerequisite: if shortfall > 0 {
            FundingPrerequisite::InsufficientEligibleCec
        } else {
            FundingPrerequisite::RequiresSpendingReview
        },
        cec_principal: Some(Atomic(principal).into()),
        selected_fee: Some(Atomic(fee.into()).into()),
        required_cec: Some(Atomic(required).into()),
        eligible_cec: Some(Atomic(eligible).into()),
        shortfall: Some(Atomic(shortfall).into()),
        zero_offer_allowed,
    })
}
