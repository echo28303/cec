//! Private display DATA from an authenticated owning acquisition. No action authority.
use crate::native_amounts::Amount;
use cec_nam::{amount::Atomic, dpos::Units};
use serde::{Deserialize, Serialize};

#[cfg(feature = "pndr-local-network-candidate")]
use cec_nam::{
    Id,
    dpos::{Action, Class},
    genesis_partition::Role,
};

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

/// Native-only facts about the selected owner's current confirmed claims. The
/// display layer must apply its privacy setting before publishing any fields.
#[cfg(feature = "pndr-local-network-candidate")]
#[derive(Default, Serialize)]
pub struct StakingInventory {
    pub positions: Vec<StakingPosition>,
    pub spent_claims: u64,
    /// Locally held ordinary CEC at this same owning cut, excluding spent
    /// notes and accounting for every retained ordinary input reservation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub liquid_cec: Option<StakingLiquidCec>,
    /// Unconfirmed owner operations, including any already included on chain.
    pub pending_operations: u64,
    /// Included outputs without confirmed owner adoption are outside this inventory.
    pub included_unconfirmed: u64,
    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    #[serde(skip)]
    pub(crate) position_scope: Option<crate::native_staking::StakingPositionScope>,
}

#[cfg(feature = "pndr-local-network-candidate")]
#[derive(Serialize)]
pub struct StakingLiquidCec {
    pub held_atoms: Amount,
    pub reserved_atoms: Amount,
    pub available_atoms: Amount,
}

#[cfg(feature = "pndr-local-network-candidate")]
impl StakingInventory {
    pub fn total(&self) -> Option<EconomicValue> {
        self.positions
            .iter()
            .try_fold(0u128, |sum, position| {
                sum.checked_add(position.value.quanta.0.atomic().0)
            })
            .map(EconomicValue::from_quanta)
    }
}

#[cfg(feature = "pndr-local-network-candidate")]
#[derive(Serialize)]
pub struct StakingPosition {
    /// Keyed display identity. No raw commitment, nullifier or owner key.
    #[serde(serialize_with = "serialize_id")]
    pub id: Id,
    #[serde(serialize_with = "serialize_id")]
    pub pool: Id,
    #[serde(serialize_with = "serialize_class")]
    pub class: Class,
    #[serde(serialize_with = "serialize_role")]
    pub role: Role,
    pub quantity: StakingClaimQuantity,
    /// Current asset valuation from the ledger's native accountant.
    pub value: EconomicValue,
    pub source: StakingClaimSource,
    pub effective_height: Option<u64>,
    #[serde(serialize_with = "serialize_seconds")]
    pub maturity_seconds: Option<u128>,
    pub pending_entry: Option<StakingEntryStatus>,
    pub locked: bool,
    pub protocol_reserved: bool,
    pub withdrawal: StakingWithdrawal,
    /// A current claim transition. Fee funding, amount, admission and owner
    /// authorization are checked afresh when preparing the exact Review.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<StakingPositionAction>,
    #[serde(skip)]
    pub(crate) claim: Id,
}

#[cfg(feature = "pndr-local-network-candidate")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StakingPositionAction {
    RequestExit,
    RealizeEntry,
    RealizeExit,
}

#[cfg(feature = "pndr-local-network-candidate")]
#[derive(Serialize)]
#[serde(tag = "dimension", content = "units", rename_all = "snake_case")]
pub enum StakingClaimQuantity {
    Shares(Amount),
    AssetQuanta(Quanta),
}

#[cfg(feature = "pndr-local-network-candidate")]
#[derive(Serialize)]
pub struct StakingClaimSource {
    #[serde(serialize_with = "serialize_id")]
    pub transaction: Id,
    pub height: u64,
    pub transaction_index: u32,
    pub output_index: u16,
    #[serde(serialize_with = "serialize_action")]
    pub action: Action,
    /// The exact accepted operation materialized an operator commission prefix.
    pub commission_shares: bool,
}

#[cfg(feature = "pndr-local-network-candidate")]
#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum StakingEntryStatus {
    AwaitingDecision,
    Accepted { effective_height: u64 },
    NoEntry { effective_height: u64 },
}

#[cfg(feature = "pndr-local-network-candidate")]
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StakingWithdrawal {
    LocalLock,
    BeforeMaturity,
    /// The current class has no direct withdrawal path.
    RestrictedClass,
    /// This read establishes no complete withdrawal admission or payment.
    NotEvaluated,
}

#[cfg(feature = "pndr-local-network-candidate")]
fn serialize_id<S: serde::Serializer>(id: &Id, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&hex::encode(id))
}

#[cfg(feature = "pndr-local-network-candidate")]
fn serialize_class<S: serde::Serializer>(class: &Class, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(match class {
        Class::Pending => "pending",
        Class::Committed => "committed",
        Class::Active => "active",
        Class::Exit => "exit",
        Class::Mature => "mature",
        Class::Resolved => "resolved",
        Class::Reserved => "reserved",
        Class::BondedReserve => "bonded_reserve",
        Class::TargetReserved => "target_reserved",
        Class::ReserveReserved => "reserve_reserved",
        Class::MoveReserved => "move_reserved",
        Class::PendingEntry => "pending_entry",
        Class::EntryResidual => "entry_residual",
    })
}

#[cfg(feature = "pndr-local-network-candidate")]
fn serialize_role<S: serde::Serializer>(role: &Role, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(match role {
        Role::SelfBond => "self_bond",
        Role::Delegation => "delegation",
    })
}

#[cfg(feature = "pndr-local-network-candidate")]
fn serialize_action<S: serde::Serializer>(
    action: &Action,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_u8(*action as u8)
}

#[cfg(feature = "pndr-local-network-candidate")]
fn serialize_seconds<S: serde::Serializer>(
    seconds: &Option<u128>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match seconds {
        Some(seconds) => serializer.serialize_some(&seconds.to_string()),
        None => serializer.serialize_none(),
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
