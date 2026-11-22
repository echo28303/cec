//! Bounded asset display DATA. Authentication belongs to the resident owner,
//! managed transport and native publication; decoding these types grants none.
use crate::{
    native_amounts::Amount,
    ordinary_balances::{OrdinaryAssetBalance, OrdinaryBalances},
};
use cec_core::Id;
use cec_nam::{
    amount::Atomic,
    operation::Context,
    registry::Registry,
    supply::{NativeSupply, SupplyPolicy, TokenRecord},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_FOLLOWED_ASSETS: usize = 128;
pub const MAX_ASSET_ROWS: usize =
    1 + crate::ordinary_balances::MAX_ORDINARY_BALANCE_ASSETS + MAX_FOLLOWED_ASSETS;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetReadSelection {
    /// Strictly ordered full IDs from this installation's selected context.
    pub followed: Vec<Id>,
    /// One explicit lookup, which does not add every admitted asset to the list.
    pub detail: Option<Id>,
    /// Optional exact existing issuer review request. DATA, never approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_request: Option<crate::pndr_api::SupplyRequest>,
}
impl std::fmt::Debug for AssetReadSelection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AssetReadSelection([REDACTED])")
    }
}
impl AssetReadSelection {
    pub fn valid(&self) -> bool {
        self.followed.len() <= MAX_FOLLOWED_ASSETS
            && self.followed.windows(2).all(|w| w[0] < w[1])
            && self.issuer_request.as_ref().is_none_or(|r| {
                r.valid()
                    && !matches!(r, crate::pndr_api::SupplyRequest::Register { .. })
                    && self.detail.is_some_and(|asset| {
                        asset != [0; 32] && hex::encode(asset) == r.asset_hex()
                    })
            })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AssetPolicy {
    LifetimeCap {
        cap: Amount,
        remaining: Amount,
    },
    /// No policy cap; arithmetic is still finite checked u128.
    IssuerManaged,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AssetFacts {
    Native {
        precision: u8,
        genesis_issued: Amount,
        future_issued: Amount,
        burned: Amount,
        outstanding: Amount,
        eligible_rewards: u64,
    },
    Token {
        precision: u8,
        issuer: Id,
        policy: AssetPolicy,
        lifetime_issued: Amount,
        burned: Amount,
        outstanding: Amount,
        authority_nonce: u64,
        next_nonce: Option<u64>,
    },
    /// An intentionally followed or explicitly inspected ID absent at this cut.
    /// No precision, admission, issuer or zero holdings is invented.
    Unresolved,
}
impl AssetFacts {
    pub fn precision(&self) -> Option<u8> {
        match self {
            Self::Native { precision, .. } | Self::Token { precision, .. } => Some(*precision),
            Self::Unresolved => None,
        }
    }
    fn valid_for(&self, asset: Id) -> bool {
        match self {
            Self::Native {
                precision,
                genesis_issued,
                future_issued,
                burned,
                outstanding,
                eligible_rewards,
            } => {
                let native = NativeSupply {
                    precision: *precision,
                    genesis_issued: genesis_issued.atomic().0,
                    future_issued: future_issued.atomic().0,
                    burned: burned.atomic().0,
                    eligible_rewards: *eligible_rewards,
                };
                asset == [0; 32]
                    && *precision == 0
                    && native.validate().is_ok()
                    && native
                        .genesis_issued
                        .checked_add(native.future_issued)
                        .and_then(|n| n.checked_sub(native.burned))
                        == Some(outstanding.atomic().0)
            }
            Self::Token {
                precision,
                issuer,
                policy,
                lifetime_issued,
                burned,
                outstanding,
                authority_nonce,
                next_nonce,
            } => {
                let token = TokenRecord {
                    asset,
                    precision: *precision,
                    issuer: *issuer,
                    policy: match policy {
                        AssetPolicy::LifetimeCap { cap, .. } => {
                            SupplyPolicy::LifetimeCap(cap.atomic().0)
                        }
                        AssetPolicy::IssuerManaged => SupplyPolicy::IssuerManaged,
                    },
                    lifetime_issued: lifetime_issued.atomic().0,
                    burned: burned.atomic().0,
                    authority_nonce: *authority_nonce,
                };
                token.outstanding().ok() == Some(outstanding.atomic().0)
                    && token.next_nonce().ok() == *next_nonce
                    && match policy {
                        AssetPolicy::LifetimeCap { remaining, .. } => {
                            token.remaining().ok() == Some(Some(remaining.atomic().0))
                        }
                        AssetPolicy::IssuerManaged => token.remaining().ok() == Some(None),
                    }
            }
            Self::Unresolved => asset != [0; 32],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetMetadata {
    ProtocolCec,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetRow {
    pub asset: Id,
    pub followed: bool,
    pub held: bool,
    pub metadata: AssetMetadata,
    pub facts: AssetFacts,
    /// Absent for unresolved metadata. Admitted unheld assets have local zero
    /// only because the owning balance enumeration is complete at this cut.
    pub ordinary: Option<OrdinaryAssetBalance>,
}
impl AssetRow {
    pub fn label(&self) -> String {
        if self.asset == [0; 32] {
            "CEC".into()
        } else {
            format!("asset:{}", hex::encode(self.asset))
        }
    }
    pub fn issuer_management(&self) -> crate::asset_actions::IssuerActionAdvice {
        crate::asset_actions::issuer_management_advice(self.asset)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetSnapshot {
    /// Full runtime identity/cut, ordinary coverage and S03 restrictions.
    pub balances: OrdinaryBalances,
    /// State and signed block identity reported by the same owning read.
    /// Pure DATA and older owner replies can omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_checkpoint: Option<crate::pndr_api::FeeCut>,
    /// Digest of the distinct bootstrap/genesis/proof/policy NAM context.
    pub nam_context: Id,
    pub selection: AssetReadSelection,
    pub rows: Vec<AssetRow>,
    pub detail: Option<AssetRow>,
    /// Exact-request advice at this owning cut, never financial authorization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_advice: Option<crate::asset_actions::IssuerActionAdvice>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetFeePrerequisite {
    RequiresExactIntentAndFeeSelection,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiveCecHook {
    OpenReceivingDetails,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetError {
    InvalidSelection,
    InvalidBalances,
    ForeignContext,
    InvalidRegistry,
    Limit,
}

impl AssetSnapshot {
    /// Computation on DATA only. The native owner obtains the registry from
    /// VerifiedIncremental, captures/rechecks the balance cut, and owns trust.
    pub fn project(
        balances: OrdinaryBalances,
        registry: &Registry,
        expected: &Context,
        selection: AssetReadSelection,
    ) -> Result<Self, AssetError> {
        if !selection.valid() {
            return Err(AssetError::InvalidSelection);
        }
        if !balances.valid() {
            return Err(AssetError::InvalidBalances);
        }
        if registry.context() != expected {
            return Err(AssetError::ForeignContext);
        }
        let mut ids = BTreeSet::from([[0; 32]]);
        ids.extend(
            balances
                .assets
                .iter()
                .filter(|r| r.ordinary_held.atomic().0 > 0)
                .map(|r| r.asset),
        );
        ids.extend(selection.followed.iter().copied());
        if ids.len() > MAX_ASSET_ROWS {
            return Err(AssetError::Limit);
        }
        let row = |asset| project_row(&balances, registry, &selection, asset);
        let rows = ids.into_iter().map(row).collect::<Result<Vec<_>, _>>()?;
        let detail = selection.detail.map(row).transpose()?;
        let result = Self {
            balances,
            owner_checkpoint: None,
            nam_context: expected.identity(),
            issuer_advice: selection
                .issuer_request
                .as_ref()
                .map(|_| crate::asset_actions::IssuerActionAdvice::RequiresCurrentProtectedOwner),
            selection,
            rows,
            detail,
        };
        if !result.valid() {
            return Err(AssetError::InvalidRegistry);
        }
        Ok(result)
    }
    /// Exact fee advice requires the caller's concrete intent, selected fee and
    /// same-acquisition policy cut. This delegates S03 arithmetic unchanged.
    pub fn transfer_fee_advice(
        &self,
        selected: crate::holding_advice::TransferFeeSelection<'_>,
    ) -> Result<crate::holding_advice::CecFeeAdvice, crate::holding_advice::AdviceError> {
        if !self.valid() || selected.nam_context != self.nam_context {
            return Err(crate::holding_advice::AdviceError::ForeignScope);
        }
        crate::holding_advice::transfer_fee_advice(Some(&self.balances), selected)
    }
    /// An asset page has no concrete Transfer intent or fee selection.
    pub fn fee_prerequisite(&self) -> AssetFeePrerequisite {
        AssetFeePrerequisite::RequiresExactIntentAndFeeSelection
    }
    /// Navigation only; S07 receiving readiness is not asserted here.
    pub fn receive_cec(&self) -> ReceiveCecHook {
        ReceiveCecHook::OpenReceivingDetails
    }
    pub fn valid_for(&self, selection: &AssetReadSelection) -> bool {
        self.selection == *selection && self.valid()
    }
    pub fn valid(&self) -> bool {
        if !self.balances.valid()
            || !self.selection.valid()
            || self.owner_checkpoint.as_ref().is_some_and(|checkpoint| {
                !checkpoint.valid() || checkpoint.height != self.balances.cut.verified_height
            })
            || self.nam_context == [0; 32]
            || self.rows.len() > MAX_ASSET_ROWS
            || self.selection.issuer_request.is_some() != self.issuer_advice.is_some()
            || self.issuer_advice
                == Some(crate::asset_actions::IssuerActionAdvice::RequiresExactRequest)
            || self.issuer_advice
                == Some(crate::asset_actions::IssuerActionAdvice::NotApplicableToCec)
            || (self.issuer_advice
                == Some(crate::asset_actions::IssuerActionAdvice::CanOpenExistingReview)
                && !self
                    .detail
                    .as_ref()
                    .is_some_and(|r| matches!(r.facts, AssetFacts::Token { .. })))
        {
            return false;
        }
        let mut expected = BTreeSet::from([[0; 32]]);
        expected.extend(
            self.balances
                .assets
                .iter()
                .filter(|r| r.ordinary_held.atomic().0 > 0)
                .map(|r| r.asset),
        );
        expected.extend(self.selection.followed.iter().copied());
        if self.rows.iter().map(|r| r.asset).ne(expected) {
            return false;
        }
        let valid_row = |r: &AssetRow| {
            let source = self.balances.assets.iter().find(|b| b.asset == r.asset);
            let expected_balance = match r.facts.precision() {
                Some(precision) => Some(source.cloned().unwrap_or(OrdinaryAssetBalance {
                    asset: r.asset,
                    precision: Some(precision),
                    ordinary_held: Atomic(0).into(),
                    reserved_inputs: Atomic(0).into(),
                    available_at_cut: Atomic(0).into(),
                })),
                None => source.cloned(),
            };
            r.followed == self.selection.followed.contains(&r.asset)
                && r.held == source.is_some_and(|b| b.ordinary_held.atomic().0 > 0)
                && r.metadata
                    == if r.asset == [0; 32] {
                        AssetMetadata::ProtocolCec
                    } else {
                        AssetMetadata::Unavailable
                    }
                && r.facts.valid_for(r.asset)
                && r.ordinary == expected_balance
                && r.ordinary
                    .as_ref()
                    .is_none_or(|b| b.precision == r.facts.precision())
                && (!matches!(r.facts, AssetFacts::Unresolved)
                    || source.is_none_or(|b| b.precision.is_none()))
        };
        self.rows.iter().all(valid_row)
            && match (self.selection.detail, &self.detail) {
                (None, None) => true,
                (Some(id), Some(r)) => {
                    r.asset == id
                        && valid_row(r)
                        && self
                            .rows
                            .iter()
                            .find(|row| row.asset == id)
                            .is_none_or(|row| row == r)
                }
                _ => false,
            }
    }
}
fn project_row(
    balances: &OrdinaryBalances,
    registry: &Registry,
    selection: &AssetReadSelection,
    asset: Id,
) -> Result<AssetRow, AssetError> {
    let facts = if asset == [0; 32] {
        let n = registry.native();
        n.validate().map_err(|_| AssetError::InvalidRegistry)?;
        AssetFacts::Native {
            precision: n.precision,
            genesis_issued: Atomic(n.genesis_issued).into(),
            future_issued: Atomic(n.future_issued).into(),
            burned: Atomic(n.burned).into(),
            outstanding: Atomic(
                n.genesis_issued
                    .checked_add(n.future_issued)
                    .and_then(|v| v.checked_sub(n.burned))
                    .ok_or(AssetError::InvalidRegistry)?,
            )
            .into(),
            eligible_rewards: n.eligible_rewards,
        }
    } else if let Some(t) = registry.tokens().get(&asset) {
        if t.asset != asset {
            return Err(AssetError::InvalidRegistry);
        }
        AssetFacts::Token {
            precision: t.precision,
            issuer: t.issuer,
            policy: match t.policy {
                SupplyPolicy::LifetimeCap(cap) => AssetPolicy::LifetimeCap {
                    cap: Atomic(cap).into(),
                    remaining: Atomic(
                        t.remaining()
                            .map_err(|_| AssetError::InvalidRegistry)?
                            .ok_or(AssetError::InvalidRegistry)?,
                    )
                    .into(),
                },
                SupplyPolicy::IssuerManaged => AssetPolicy::IssuerManaged,
            },
            lifetime_issued: Atomic(t.lifetime_issued).into(),
            burned: Atomic(t.burned).into(),
            outstanding: Atomic(t.outstanding().map_err(|_| AssetError::InvalidRegistry)?).into(),
            authority_nonce: t.authority_nonce,
            next_nonce: t.next_nonce().ok(),
        }
    } else {
        AssetFacts::Unresolved
    };
    let source = balances.assets.iter().find(|r| r.asset == asset);
    let ordinary = match facts.precision() {
        Some(precision) => Some(source.cloned().unwrap_or(OrdinaryAssetBalance {
            asset,
            precision: Some(precision),
            ordinary_held: Atomic(0).into(),
            reserved_inputs: Atomic(0).into(),
            available_at_cut: Atomic(0).into(),
        })),
        None => source.cloned(),
    };
    Ok(AssetRow {
        asset,
        followed: selection.followed.contains(&asset),
        held: source.is_some_and(|r| r.ordinary_held.atomic().0 > 0),
        metadata: if asset == [0; 32] {
            AssetMetadata::ProtocolCec
        } else {
            AssetMetadata::Unavailable
        },
        facts,
        ordinary,
    })
}
