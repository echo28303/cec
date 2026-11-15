//! Private display DATA from an authenticated owning acquisition. No action authority.
use crate::native_amounts::Amount;
use cec_nam::{amount::Atomic, dpos::Units};
use serde::{Deserialize, Serialize};

pub const MAX_RESTRICTED_POSITIONS: usize = 256;

/// Quanta have a separate dimension from payment atoms. Both use S01's strict
/// canonical decimal string codec, including for nested and optional values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Quanta(pub Amount);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EconomicValue {
    pub quanta: Quanta,
    pub atoms: Amount,
    pub carry_quanta: Quanta,
}
impl EconomicValue {
    pub fn from_units(value: Units) -> Self {
        let (atoms, carry) = value.atoms_and_carry();
        Self {
            quanta: Quanta(Atomic(u128::from(value.get())).into()),
            atoms: Atomic(u128::from(atoms)).into(),
            carry_quanta: Quanta(Atomic(u128::from(carry.get())).into()),
        }
    }
    /// Portfolio sums are checked u128, independent of the finite per-position
    /// protocol Units bound. Normalize once, after adding all exact quanta.
    pub fn from_quanta(value: u128) -> Self {
        let q = u128::from(cec_nam::dpos::Q);
        Self {
            quanta: Quanta(Atomic(value).into()),
            atoms: Atomic(value / q).into(),
            carry_quanta: Quanta(Atomic(value % q).into()),
        }
    }
    pub fn valid(&self) -> bool {
        *self == Self::from_quanta(self.quanta.0.atomic().0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FamilyCoverage {
    CompleteAtCut,
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestrictedPosition {
    /// Native claim Class discriminant, never a permission or maturity promise.
    pub class: u8,
    pub value: EconomicValue,
    pub locked: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StakingHoldings {
    /// Accepted current private claims only; pending/result rows are not added.
    pub positions: Vec<RestrictedPosition>,
    pub spent_claims: u64,
}
impl StakingHoldings {
    pub fn total(&self) -> Option<EconomicValue> {
        self.positions
            .iter()
            .try_fold(0u128, |sum, p| sum.checked_add(p.value.quanta.0.atomic().0))
            .map(EconomicValue::from_quanta)
    }
    pub fn valid(&self) -> bool {
        self.positions.len() <= MAX_RESTRICTED_POSITIONS
            && self.positions.iter().all(|p| {
                p.value.valid()
                    && u64::try_from(p.value.quanta.0.atomic().0)
                        .ok()
                        .and_then(|q| Units::new(q).ok())
                        .is_some()
                    && (1..=13).contains(&p.class)
            })
            && self.total().is_some()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestrictedHoldings {
    pub staking_claims: FamilyCoverage,
    pub staking: Option<StakingHoldings>,
    pub unadopted_rights: FamilyCoverage,
    pub swaps: FamilyCoverage,
    pub vesting: FamilyCoverage,
    pub other: FamilyCoverage,
    /// Same-cut ordinary CEC plus supported accepted claims. Never whole-wallet
    /// wealth: external discovery and the named unsupported families remain gaps.
    pub known_cec_subtotal: EconomicValue,
}
impl RestrictedHoldings {
    pub(crate) fn at_cut(staking: Option<StakingHoldings>, ordinary_cec: u128) -> Option<Self> {
        let claims = match &staking {
            Some(s) if s.valid() => s.total()?.quanta.0.atomic().0,
            Some(_) => return None,
            None => 0,
        };
        Some(Self {
            staking_claims: if staking.is_some() {
                FamilyCoverage::CompleteAtCut
            } else {
                FamilyCoverage::Unsupported
            },
            staking,
            unadopted_rights: FamilyCoverage::Unsupported,
            swaps: FamilyCoverage::Unsupported,
            vesting: FamilyCoverage::Unsupported,
            other: FamilyCoverage::Unsupported,
            known_cec_subtotal: EconomicValue::from_quanta(
                ordinary_cec
                    .checked_mul(u128::from(cec_nam::dpos::Q))?
                    .checked_add(claims)?,
            ),
        })
    }
    pub fn valid_for(&self, ordinary_cec: u128) -> bool {
        Self::at_cut(self.staking.clone(), ordinary_cec).as_ref() == Some(self)
    }
}
