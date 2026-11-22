//! Ordinary renderer DATA. Hidden variants contain no exact payload or copy value.
//!
//! Financial reviews use their existing current native authorization owner, not
//! these passive DTOs. There is no display purpose flag that grants exact review.
use crate::{
    Id,
    assets::{AssetFacts, AssetMetadata, AssetRow},
    native_assets::NativeAssetView,
    native_balances::{BalanceAcquisition, BalanceFreshness, OrdinaryBalanceView},
    ordinary_balances::{OrdinaryAssetBalance, OrdinaryBalanceCut, OrdinaryCoverage},
    restricted_holdings::{FamilyCoverage, RestrictedHoldings},
};
use serde::Serialize;

/// Visible exact DATA supports the existing deliberate copy forms. Hidden owns
/// neither the exact value nor an alternate raw/copy/debug representation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "visibility", rename_all = "snake_case")]
pub enum DisplayValue<T> {
    Hidden,
    Visible { value: T },
}
impl<T> DisplayValue<T> {
    pub(crate) fn project(value: T, hide: bool) -> Self {
        if hide {
            Self::Hidden
        } else {
            Self::Visible { value }
        }
    }
    pub fn exact(&self) -> Option<&T> {
        match self {
            Self::Hidden => None,
            Self::Visible { value } => Some(value),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OrdinaryAssetDisplay {
    pub asset: Id,
    pub precision: Option<u8>,
    pub amounts: DisplayValue<OrdinaryAssetBalance>,
}
impl OrdinaryAssetDisplay {
    fn project(row: OrdinaryAssetBalance, hide: bool) -> Self {
        Self {
            asset: row.asset,
            precision: row.precision,
            amounts: DisplayValue::project(row, hide),
        }
    }
}

/// Coverage remains explicit when the values/positions it qualifies are hidden.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RestrictedDisplay {
    pub staking_claims: FamilyCoverage,
    pub unadopted_rights: FamilyCoverage,
    pub swaps: FamilyCoverage,
    pub vesting: FamilyCoverage,
    pub other: FamilyCoverage,
    pub values: DisplayValue<RestrictedHoldings>,
}
impl RestrictedDisplay {
    fn project(value: RestrictedHoldings, hide: bool) -> Self {
        Self {
            staking_claims: value.staking_claims,
            unadopted_rights: value.unadopted_rights,
            swaps: value.swaps,
            vesting: value.vesting,
            other: value.other,
            values: DisplayValue::project(value, hide),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OrdinaryBalanceDisplay {
    pub account: Id,
    pub freshness: BalanceFreshness,
    pub cut: Option<OrdinaryBalanceCut>,
    pub assets: Option<Vec<OrdinaryAssetDisplay>>,
    pub coverage: Option<OrdinaryCoverage>,
    pub restrictions: Option<RestrictedDisplay>,
    pub latest_acquisition: BalanceAcquisition,
}
impl OrdinaryBalanceDisplay {
    pub(crate) fn project(view: OrdinaryBalanceView, hide: bool) -> Self {
        Self {
            account: view.account,
            freshness: view.freshness,
            cut: view.cut,
            assets: view.assets.map(|rows| {
                rows.into_iter()
                    .map(|r| OrdinaryAssetDisplay::project(r, hide))
                    .collect()
            }),
            coverage: view.coverage,
            restrictions: view
                .restrictions
                .map(|r| RestrictedDisplay::project(r, hide)),
            latest_acquisition: view.latest_acquisition,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetDisplayKind {
    Native,
    Token,
    Unresolved,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AssetDisplayRow {
    pub asset: Id,
    pub followed: bool,
    pub held: bool,
    pub metadata: AssetMetadata,
    pub precision: Option<u8>,
    pub kind: AssetDisplayKind,
    pub issuer: Option<Id>,
    pub facts: DisplayValue<AssetFacts>,
    pub ordinary: Option<OrdinaryAssetDisplay>,
}
impl AssetDisplayRow {
    fn project(row: AssetRow, hide: bool) -> Self {
        Self {
            asset: row.asset,
            followed: row.followed,
            held: row.held,
            metadata: row.metadata,
            precision: row.facts.precision(),
            kind: match &row.facts {
                AssetFacts::Native { .. } => AssetDisplayKind::Native,
                AssetFacts::Token { .. } => AssetDisplayKind::Token,
                AssetFacts::Unresolved => AssetDisplayKind::Unresolved,
            },
            issuer: match &row.facts {
                AssetFacts::Token { issuer, .. } => Some(*issuer),
                _ => None,
            },
            facts: DisplayValue::project(row.facts, hide),
            ordinary: row.ordinary.map(|r| OrdinaryAssetDisplay::project(r, hide)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AssetDisplaySnapshot {
    pub balances: OrdinaryBalanceDisplay,
    pub owner_checkpoint: Option<crate::pndr_api::FeeCut>,
    pub nam_context: Id,
    pub rows: Vec<AssetDisplayRow>,
    pub detail: Option<AssetDisplayRow>,
    /// Passive DATA cannot open an issuer review. Its genuine native owner must
    /// independently check the exact request, protected owner and current cut.
    pub issuer_advice: Option<crate::asset_actions::IssuerActionAdvice>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NativeAssetDisplay {
    pub account: Id,
    pub freshness: BalanceFreshness,
    pub snapshot: Option<AssetDisplaySnapshot>,
    pub latest_acquisition: BalanceAcquisition,
}
impl NativeAssetDisplay {
    pub(crate) fn project(view: NativeAssetView, hide: bool) -> Self {
        let snapshot = view.snapshot.map(|s| {
            // Deliberately do not copy selection: issuer_request contains exact
            // command amounts/fees and does not belong to passive display.
            let balances = OrdinaryBalanceDisplay::project(
                OrdinaryBalanceView {
                    account: view.account,
                    freshness: view.freshness,
                    cut: Some(s.balances.cut),
                    assets: Some(s.balances.assets),
                    coverage: Some(s.balances.coverage),
                    restrictions: s.balances.restrictions,
                    latest_acquisition: view.latest_acquisition,
                },
                hide,
            );
            AssetDisplaySnapshot {
                balances,
                owner_checkpoint: s.owner_checkpoint,
                nam_context: s.nam_context,
                rows: s
                    .rows
                    .into_iter()
                    .map(|r| AssetDisplayRow::project(r, hide))
                    .collect(),
                detail: s.detail.map(|r| AssetDisplayRow::project(r, hide)),
                issuer_advice: s.issuer_advice.map(|advice| match advice {
                    crate::asset_actions::IssuerActionAdvice::CanOpenExistingReview => {
                        crate::asset_actions::IssuerActionAdvice::RequiresCurrentProtectedOwner
                    }
                    other => other,
                }),
            }
        });
        Self {
            account: view.account,
            freshness: view.freshness,
            snapshot,
            latest_acquisition: view.latest_acquisition,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        assets::{AssetPolicy, AssetReadSelection, AssetSnapshot},
        native_amounts::Amount,
        ordinary_balances::{DiscoveryCoverage, OrdinaryBalances},
        restricted_holdings::{EconomicValue, RestrictedPosition, StakingHoldings},
    };
    use cec_nam::amount::Atomic;

    fn amount(n: u128) -> Amount {
        Atomic(n).into()
    }
    pub(super) fn view() -> NativeAssetView {
        let cec = OrdinaryAssetBalance {
            asset: [0; 32],
            precision: Some(0),
            ordinary_held: amount(u128::from(u64::MAX) + 1),
            reserved_inputs: amount(1),
            available_at_cut: amount(u128::from(u64::MAX)),
        };
        let token = OrdinaryAssetBalance {
            asset: [81; 32],
            precision: Some(6),
            ordinary_held: amount(123456789),
            reserved_inputs: amount(1234567),
            available_at_cut: amount(122222222),
        };
        let staking = StakingHoldings {
            positions: vec![RestrictedPosition {
                class: 1,
                value: EconomicValue::from_quanta(918273645),
                locked: true,
            }],
            spent_claims: 2,
        };
        let restrictions =
            RestrictedHoldings::at_cut(Some(staking), cec.ordinary_held.atomic().0).unwrap();
        let balances = OrdinaryBalances {
            wallet_id: [82; 32],
            cut: OrdinaryBalanceCut {
                cut_id: [83; 32],
                network: [84; 32],
                config: [85; 32],
                profile: [86; 32],
                genesis: [87; 32],
                verified_height: 7,
                private_scan_height: 7,
                private_generation: 3,
                public_scan_count: 4,
            },
            assets: vec![cec.clone(), token.clone()],
            coverage: OrdinaryCoverage {
                local_enumeration_complete: true,
                scan_coherent: true,
                enumerated_notes: 8,
                spent_notes: 2,
                retained_delivered: 4,
                retained_reconciled: 3,
                retained_completed: 4,
                discovery: DiscoveryCoverage::Unknown,
                restricted_included: false,
            },
            restrictions: Some(restrictions),
        };
        assert!(balances.valid());
        let row = AssetRow {
            asset: token.asset,
            followed: true,
            held: true,
            metadata: AssetMetadata::Unavailable,
            facts: AssetFacts::Token {
                precision: 6,
                issuer: [88; 32],
                policy: AssetPolicy::LifetimeCap {
                    cap: amount(u128::MAX),
                    remaining: amount(u128::MAX - 987654321),
                },
                lifetime_issued: amount(987654321),
                burned: amount(135791113),
                outstanding: amount(851863208),
                authority_nonce: 9,
                next_nonce: Some(10),
            },
            ordinary: Some(token),
        };
        NativeAssetView {
            account: [89; 32],
            freshness: BalanceFreshness::LastVerifiedAtCut,
            latest_acquisition: BalanceAcquisition::TransientUnavailable,
            snapshot: Some(AssetSnapshot {
                owner_checkpoint: None,
                balances,
                nam_context: [90; 32],
                selection: AssetReadSelection {
                    followed: vec![[81; 32]],
                    detail: Some([81; 32]),
                    issuer_request: Some(crate::pndr_api::SupplyRequest::Burn {
                        admission: crate::WalletAdmissionPolicy::NoExpiration,
                        asset_hex: hex::encode([81; 32]),
                        amount: 246813579,
                        fee: 975319753,
                    }),
                },
                rows: vec![
                    AssetRow {
                        asset: cec.asset,
                        followed: false,
                        held: true,
                        metadata: AssetMetadata::ProtocolCec,
                        facts: AssetFacts::Native {
                            precision: 0,
                            genesis_issued: amount(111333555),
                            future_issued: amount(777999333),
                            burned: amount(555777999),
                            outstanding: amount(333554889),
                            eligible_rewards: 42,
                        },
                        ordinary: Some(cec),
                    },
                    row.clone(),
                ],
                detail: Some(row),
                issuer_advice: Some(
                    crate::asset_actions::IssuerActionAdvice::CanOpenExistingReview,
                ),
            }),
        }
    }
    #[test]
    fn hidden_nested_ordinary_assets_and_restrictions_have_no_exact_payload() {
        let original = view();
        let hidden = NativeAssetDisplay::project(original.clone(), true);
        let bytes = serde_json::to_string(&hidden).unwrap();
        let debug = format!("{hidden:?}");
        for value in [
            "18446744073709551616",
            "18446744073709551615",
            "123456789",
            "1234567",
            "122222222",
            "918273645",
            "340282366920938463463374607431768211455",
            "987654321",
            "135791113",
            "851863208",
            "246813579",
            "975319753",
            "111333555",
            "777999333",
            "555777999",
            "333554889",
        ] {
            assert!(!bytes.contains(value), "serialized leak: {value}");
            assert!(!debug.contains(value), "debug leak: {value}");
        }
        assert!(!bytes.contains("issuer_request"));
        assert!(!bytes.contains("wallet_id"));
        assert!(!bytes.contains("ordinary_held"));
        let snapshot = hidden.snapshot.unwrap();
        assert_eq!(
            snapshot.balances.coverage.as_ref().unwrap().discovery,
            DiscoveryCoverage::Unknown
        );
        assert_eq!(
            snapshot.balances.cut,
            Some(original.snapshot.as_ref().unwrap().balances.cut.clone())
        );
        assert_eq!(
            snapshot.balances.freshness,
            BalanceFreshness::LastVerifiedAtCut
        );
        assert_eq!(
            snapshot.balances.latest_acquisition,
            BalanceAcquisition::TransientUnavailable
        );
        assert_eq!(
            snapshot
                .balances
                .restrictions
                .as_ref()
                .unwrap()
                .staking_claims,
            FamilyCoverage::CompleteAtCut
        );
        assert!(
            snapshot
                .balances
                .restrictions
                .unwrap()
                .values
                .exact()
                .is_none()
        );
        assert!(
            snapshot.rows.iter().all(|r| r.facts.exact().is_none()
                && r.ordinary.as_ref().unwrap().amounts.exact().is_none())
        );
        assert!(snapshot.detail.unwrap().facts.exact().is_none());
        assert_eq!(
            snapshot.issuer_advice,
            Some(crate::asset_actions::IssuerActionAdvice::RequiresCurrentProtectedOwner)
        );
        // Native exact DATA is untouched; the hidden DTO has no back-reference.
        assert_eq!(
            original.snapshot.unwrap().balances.assets[0]
                .ordinary_held
                .atomic()
                .0,
            u128::from(u64::MAX) + 1
        );
    }
    #[test]
    fn visible_exact_copy_and_missing_observations_keep_their_meaning() {
        let original = view();
        let visible = NativeAssetDisplay::project(original.clone(), false);
        let s = visible.snapshot.unwrap();
        assert_eq!(
            s.balances.assets.as_ref().unwrap()[0].amounts.exact(),
            Some(&original.snapshot.as_ref().unwrap().balances.assets[0])
        );
        assert_eq!(
            s.detail
                .unwrap()
                .ordinary
                .unwrap()
                .amounts
                .exact()
                .unwrap()
                .ordinary_held
                .to_string(),
            "123456789"
        );
        assert!(
            serde_json::to_string(&s.rows)
                .unwrap()
                .contains("340282366920938463463374607431768211455")
        );
        let unresolved = AssetDisplayRow::project(
            AssetRow {
                asset: [91; 32],
                followed: true,
                held: false,
                metadata: AssetMetadata::Unavailable,
                facts: AssetFacts::Unresolved,
                ordinary: None,
            },
            true,
        );
        assert_eq!(unresolved.kind, AssetDisplayKind::Unresolved);
        assert!(unresolved.precision.is_none() && unresolved.ordinary.is_none());
        for hide in [false, true] {
            let missing = OrdinaryBalanceDisplay::project(
                OrdinaryBalanceView {
                    account: [1; 32],
                    freshness: BalanceFreshness::Unavailable,
                    cut: None,
                    assets: None,
                    coverage: None,
                    restrictions: None,
                    latest_acquisition: BalanceAcquisition::Refused,
                },
                hide,
            );
            assert!(
                missing.assets.is_none()
                    && missing.restrictions.is_none()
                    && missing.coverage.is_none()
            );
            let missing = NativeAssetDisplay::project(
                NativeAssetView {
                    account: [1; 32],
                    freshness: BalanceFreshness::Unavailable,
                    snapshot: None,
                    latest_acquisition: BalanceAcquisition::NotAcquired,
                },
                hide,
            );
            assert!(missing.snapshot.is_none());
        }
    }
}

#[cfg(test)]
#[path = "native_privacy_display_tests.rs"]
mod owning_tests;
