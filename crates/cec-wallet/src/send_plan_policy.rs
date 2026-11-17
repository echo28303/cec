//! Pure selection DATA for the non-spending Send owner.
//!
//! The crate-private helpers must receive the actual owning descriptor, verified
//! height and freshly acquired owner estimate. They do not authenticate DTOs,
//! create quotes, reserve notes, or confer approval. The caller owns the draft,
//! account/context, amount, resource bound, acquisition cut and publication gate.
use crate::{
    WalletAdmissionPolicy,
    fee_estimator::{Advice, FeeEstimate},
    native_amounts::Amount,
    pndr_api::Quote,
};
use cec_ledger::descriptor::NetworkDescriptor;
use cec_nam::operation::Kind;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "choice", rename_all = "snake_case", deny_unknown_fields)]
pub enum FeeChoice {
    Suggested,
    Zero,
    /// Canonical raw native CEC atoms, not a display denomination or fiat.
    Custom {
        atoms: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "choice", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeadlineChoice {
    Default,
    /// Canonical positive-u64 native height. There is no time-based grammar.
    ThroughHeight {
        height: String,
    },
    NoExpiration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnavailableReason {
    DefaultDeadlinePolicyUnavailable,
    FiniteAdmissionUnsupported,
    InvalidHeight,
    AdmissionCutoffPassed,
    FeePolicyUnavailable,
    InvalidCustomFee,
    EstimateUnavailable,
    EstimateInvalid,
    EstimateForeignPolicy,
    EstimateStale,
    FiniteResourceQualificationUnavailable,
}

/// Presentation of availability only; it cannot be imported as owner authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "availability", rename_all = "snake_case")]
pub enum Availability<T> {
    Available { value: T },
    Unavailable { reason: UnavailableReason },
}
impl<T> Availability<T> {
    fn unavailable(reason: UnavailableReason) -> Self {
        Self::Unavailable { reason }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedFee {
    pub choice: FeeChoice,
    /// Exact canonical native CEC atoms; never silently refreshed.
    pub atoms: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedAdmission {
    pub choice: DeadlineChoice,
    /// None is the supported historical NAM2 grammar, not NAM3 NoExpiration.
    pub wire: Option<WalletAdmissionPolicy>,
}

pub(crate) fn select_admission(
    descriptor: &NetworkDescriptor,
    verified_height: u64,
    choice: &DeadlineChoice,
) -> Availability<SelectedAdmission> {
    use UnavailableReason::*;
    let wire = match choice {
        // No authenticated descriptor default/calibration currently exists.
        DeadlineChoice::Default => {
            return Availability::unavailable(DefaultDeadlinePolicyUnavailable);
        }
        DeadlineChoice::ThroughHeight { height } => {
            let Some(height) = canonical_u64(height).filter(|n| *n > 0) else {
                return Availability::unavailable(InvalidHeight);
            };
            if !descriptor.admission_kind_supported(&Kind::Transfer) {
                return Availability::unavailable(FiniteAdmissionUnsupported);
            }
            // First permission needs a future committed block. Equality at D is
            // allowed by consensus, but head D cannot admit a fresh original.
            if height <= verified_height {
                return Availability::unavailable(AdmissionCutoffPassed);
            }
            Some(WalletAdmissionPolicy::ThroughHeight(height))
        }
        DeadlineChoice::NoExpiration if descriptor.admission_deadlines_enabled() => {
            Some(WalletAdmissionPolicy::NoExpiration)
        }
        DeadlineChoice::NoExpiration => None,
    };
    Availability::Available {
        value: SelectedAdmission {
            choice: choice.clone(),
            wire,
        },
    }
}

/// `estimate` must come directly from this owner's established estimator for the
/// exact planned legs and acquisition cut. DATA validation here cannot prove
/// that provenance. Manual fees remain supported when market advice is absent.
pub(crate) fn select_fee(
    descriptor: &NetworkDescriptor,
    now: u64,
    estimate: Option<&FeeEstimate>,
    choice: &FeeChoice,
    admission: &SelectedAdmission,
) -> Availability<SelectedFee> {
    use UnavailableReason::*;
    let policy = descriptor.resource_policy();
    let Ok(policy_id) = policy.id() else {
        return Availability::unavailable(FeePolicyUnavailable);
    };
    let fee = match choice {
        // Shared NAM/DPoS consensus permits zero; this promises no inclusion.
        FeeChoice::Zero => 0,
        FeeChoice::Custom { atoms } => {
            let Some(fee) = canonical_u64(atoms) else {
                return Availability::unavailable(InvalidCustomFee);
            };
            fee
        }
        FeeChoice::Suggested => {
            if matches!(
                admission.wire,
                Some(WalletAdmissionPolicy::ThroughHeight(_))
            ) {
                // The established conservative Transfer mapper currently uses
                // NoExpiration, whose NAM3 body is eight bytes shorter. Do not
                // claim its resource bound qualifies a finite candidate.
                return Availability::unavailable(FiniteResourceQualificationUnavailable);
            }
            let Some(estimate) = estimate else {
                return Availability::unavailable(EstimateUnavailable);
            };
            if !estimate.valid() {
                return Availability::unavailable(EstimateInvalid);
            }
            if estimate.context_id_hex != hex::encode(descriptor.nam_context().identity())
                || estimate.policy_id_hex != hex::encode(policy_id)
            {
                return Availability::unavailable(EstimateForeignPolicy);
            }
            if now == 0 || now < estimate.estimated_at || now > estimate.fresh_until {
                return Availability::unavailable(EstimateStale);
            }
            let Advice::Recent { suggested_fee, .. } = &estimate.advice else {
                return Availability::unavailable(EstimateUnavailable);
            };
            let Some(fee) = canonical_u64(suggested_fee) else {
                return Availability::unavailable(EstimateInvalid);
            };
            fee
        }
    };
    Availability::Available {
        value: SelectedFee {
            choice: choice.clone(),
            atoms: fee.to_string(),
        },
    }
}

/// Bind only an already selected provisional quote. Final approval and fresh
/// revalidation remain in the existing contact owner, independently of this DATA.
pub(crate) fn bind_quote(
    quote: Quote,
    descriptor: &NetworkDescriptor,
    selection: &SelectedAdmission,
) -> crate::Result<Quote> {
    crate::check_wallet_admission(selection.wire, descriptor, &Kind::Transfer)?;
    match selection.wire {
        Some(policy) => quote.with_admission_policy(policy),
        None if quote.admission.is_none() => Ok(quote),
        None => Err(crate::WalletError::Request),
    }
}

fn canonical_u64(value: &str) -> Option<u64> {
    Amount::parse_canonical(value).ok()?.fee().ok()
}
