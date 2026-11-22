//! Passive presentation over the selected owner's existing Activity readers.

use crate::{
    Id,
    asset_activity::{AssetActivityAssociation, AssetActivityCoverage, AssetActivityPage},
    native_amounts::Amount,
    native_network::{
        NativeActivityCoverage, NativeActivityDates, NativeActivityDirection, NativeActivityKey,
        NativeActivityRow, NativeActivityWindow, NativeLogicalActivityKind,
        NativeLogicalActivityStatus,
    },
    native_privacy_display::DisplayValue,
    native_protection::NativeProtectionDisplay,
    native_session::PersonalRecords,
    pndr_api::{ActivityDirection, FeeCut, FinancialState, Freshness, SupplyRequest},
    runtime_client::RuntimeClient,
};
use serde::Serialize;
use std::fmt;

/// The existing opaque live or retained window and its owning reader scope.
pub struct ActivityPresentation<'a> {
    pub(in crate::native_network) client: &'a RuntimeClient,
    pub(in crate::native_network) personal: Option<&'a PersonalRecords>,
    pub(in crate::native_network) window: &'a NativeActivityWindow,
    pub(in crate::native_network) protection: Option<&'a NativeProtectionDisplay>,
}

impl<'a> ActivityPresentation<'a> {
    pub fn new(
        client: &'a RuntimeClient,
        personal: Option<&'a PersonalRecords>,
        window: &'a NativeActivityWindow,
    ) -> Self {
        Self {
            client,
            personal,
            window,
            protection: None,
        }
    }

    /// Supply a result already obtained from the existing original-protection
    /// owner. Home performs no diagnostics, provider traffic or repair.
    pub fn with_protection(mut self, protection: &'a NativeProtectionDisplay) -> Self {
        self.protection = Some(protection);
        self
    }
}

#[derive(Serialize)]
#[serde(tag = "state", content = "data", rename_all = "snake_case")]
pub enum RecentActivity {
    Available(RecentActivityPage),
    Unavailable(RecentActivityUnavailable),
}

impl fmt::Debug for RecentActivity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecentActivity([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecentActivityUnavailable {
    OwnerReadRequired,
    UnsupportedAccountRole,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecentActivitySource {
    ManagedOwner,
    StoppedRetainedOwner,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecentActivityFreshness {
    MatchedNativeCutAtPublication,
    LastVerifiedOwnerCut,
}

#[derive(Serialize)]
pub struct RecentActivityPage {
    pub source: RecentActivitySource,
    pub freshness: RecentActivityFreshness,
    pub coverage: NativeActivityCoverage,
    pub rows: Vec<RecentActivityRow>,
    /// Older rows may exist in this window. The full Activity owner handles
    /// pagination and reports any incompleteness beyond the captured window.
    pub more_in_window: bool,
}

/// Compact Home rows never carry labels, payment amounts, fees or copy
/// material. The existing full Activity owner still supplies details.
#[derive(Serialize)]
pub struct RecentActivityRow {
    pub key: NativeActivityKey,
    pub direction: NativeActivityDirection,
    pub kind: NativeLogicalActivityKind,
    pub status: NativeLogicalActivityStatus,
    pub assets: Vec<String>,
    pub dates: NativeActivityDates,
}

impl From<&NativeActivityRow> for RecentActivityRow {
    fn from(row: &NativeActivityRow) -> Self {
        Self {
            key: row.key,
            direction: row.direction,
            kind: row.kind,
            status: row.status,
            assets: row.assets.clone(),
            dates: row.dates,
        }
    }
}

/// Independently checked owner duties. Payment status alone never adds items.
#[derive(Debug, Serialize)]
pub struct VerifiedAttention {
    pub coverage: AttentionCoverage,
    pub items: Vec<VerifiedAttentionItem>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttentionCoverage {
    OwnerDutyCensusUnavailable,
    SelectedOriginalProtectionOnly,
}

#[derive(Serialize)]
pub struct VerifiedAttentionItem {
    pub original: NativeActivityKey,
    pub reason: AttentionReason,
}

impl fmt::Debug for VerifiedAttentionItem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VerifiedAttentionItem([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttentionReason {
    OriginalProtectionAssuranceElapsed,
}

impl VerifiedAttention {
    pub(in crate::native_network) fn unavailable() -> Self {
        Self {
            coverage: AttentionCoverage::OwnerDutyCensusUnavailable,
            items: Vec::new(),
        }
    }

    pub(in crate::native_network) fn original_protection_assurance_elapsed(
        original: NativeActivityKey,
    ) -> Self {
        Self {
            coverage: AttentionCoverage::SelectedOriginalProtectionOnly,
            items: vec![VerifiedAttentionItem {
                original,
                reason: AttentionReason::OriginalProtectionAssuranceElapsed,
            }],
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum AssetActivityObservation {
    /// The live legacy Activity reply supplies row observations and no
    /// independently authenticated page-level checkpoint.
    ManagedOwnerPage,
    StoppedRetainedOwner {
        checkpoint: FeeCut,
    },
}

#[derive(Serialize)]
pub struct AssetActivityDisplay {
    pub asset: Id,
    pub observation: AssetActivityObservation,
    pub coverage: AssetActivityCoverage,
    pub scanned_items: u16,
    pub limit: u16,
    pub items: Vec<AssetActivityDisplayRow>,
    pub more_in_owner: bool,
}

impl fmt::Debug for AssetActivityDisplay {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AssetActivityDisplay([REDACTED])")
    }
}

#[derive(Serialize)]
pub struct AssetActivityDisplayRow {
    pub associations: Vec<AssetActivityAssociation>,
    pub direction: ActivityDirection,
    pub financial: FinancialState,
    /// An observation from the selected Activity owner. It supplies neither a
    /// balance cut nor current eligibility outside that Activity read.
    pub owner_observed_height: u64,
    pub freshness_at_acquisition: Freshness,
    pub amounts: DisplayValue<AssetActivityAmounts>,
}

#[derive(Serialize)]
pub struct AssetActivityAmounts {
    pub selected_asset_legs: Vec<Amount>,
    pub selected_asset_burn: Option<Amount>,
    /// The original recorded outgoing fee. Collection is a separate fact.
    pub approved_fee_cec: Option<Amount>,
}

impl AssetActivityDisplay {
    pub(in crate::native_network) fn project(
        page: AssetActivityPage,
        checkpoint: Option<FeeCut>,
        hide: bool,
    ) -> Self {
        let asset_hex = hex::encode(page.asset);
        Self {
            asset: page.asset,
            observation: match checkpoint {
                Some(checkpoint) => AssetActivityObservation::StoppedRetainedOwner { checkpoint },
                None => AssetActivityObservation::ManagedOwnerPage,
            },
            coverage: page.coverage,
            limit: page.limit,
            scanned_items: page.scanned_items,
            items: page
                .items
                .into_iter()
                .map(|item| {
                    let original = item.original;
                    let amounts = if hide {
                        DisplayValue::Hidden
                    } else {
                        let selected_asset_legs = original
                            .legs
                            .into_iter()
                            .filter(|leg| leg.asset_hex == asset_hex)
                            .map(|leg| atoms(leg.amount.into()))
                            .collect();
                        let selected_asset_burn = match original.supply {
                            Some(SupplyRequest::Burn {
                                asset_hex: burn_asset,
                                amount,
                                ..
                            }) if burn_asset == asset_hex => Some(atoms(amount)),
                            _ => None,
                        };
                        DisplayValue::Visible {
                            value: AssetActivityAmounts {
                                selected_asset_legs,
                                selected_asset_burn,
                                approved_fee_cec: original.fee.map(|fee| atoms(fee.into())),
                            },
                        }
                    };
                    AssetActivityDisplayRow {
                        associations: item.associations,
                        direction: original.direction,
                        financial: original.financial,
                        owner_observed_height: original.verified_height,
                        freshness_at_acquisition: original.freshness,
                        amounts,
                    }
                })
                .collect(),
            // The raw cursor can include a private nullifier. The native paging
            // owner can continue that census without serializing the cursor.
            more_in_owner: page.next_after.is_some(),
        }
    }
}

fn atoms(value: u128) -> Amount {
    cec_nam::amount::Atomic(value).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        asset_activity::filter_asset_activity,
        pndr_api::{
            ActivityItem, Command, DeliveryState, DisplayState, InitialProtection, PaymentLeg,
            ProtectionState, Response, SenderIdentity,
        },
    };

    #[test]
    fn asset_activity_releases_only_the_selected_amounts_and_no_private_cursor() {
        let asset = [12; 32];
        let recipient_root = "ab".repeat(32);
        let cursor = format!("outgoing:{}", "34".repeat(16));
        let read = Command::Activity {
            after: None,
            limit: 1,
        };
        let original = ActivityItem {
            activity_id: cursor.clone(),
            direction: ActivityDirection::Outgoing,
            command_id: Some("34".repeat(16)),
            original_request_sha256_hex: None,
            sender_identity: SenderIdentity::Unverified,
            transaction_id_hex: None,
            legs: vec![
                PaymentLeg {
                    root_hex: recipient_root.clone(),
                    asset_hex: hex::encode(asset),
                    amount: 42385811,
                },
                PaymentLeg {
                    root_hex: recipient_root.clone(),
                    asset_hex: hex::encode([87; 32]),
                    amount: 74844571,
                },
            ],
            supply: None,
            contribution: None,
            reserve_only: false,
            fee: Some(812971),
            request_id: None,
            financial: FinancialState::IntentRetained,
            delivery: DeliveryState::NotDispatched,
            protection: ProtectionState::NotEstablished,
            initial_protection: InitialProtection::NotEstablished,
            display: DisplayState::WaitingToConnect,
            freshness: Freshness::Cached,
            verified_height: 11,
        };
        let page = filter_asset_activity(
            asset,
            &read,
            Response::Activity {
                items: vec![original],
                next_after: Some(cursor.clone()),
            },
        )
        .unwrap();
        let visible =
            serde_json::to_value(AssetActivityDisplay::project(page.clone(), None, false)).unwrap();
        assert_eq!(
            visible["items"][0]["amounts"]["value"]["selected_asset_legs"],
            serde_json::json!(["42385811"])
        );
        assert_eq!(
            visible["items"][0]["amounts"]["value"]["approved_fee_cec"],
            "812971"
        );
        let encoded = visible.to_string();
        assert!(!encoded.contains("74844571"));
        assert!(!encoded.contains(&recipient_root));
        assert!(!encoded.contains(&cursor));
        assert_eq!(visible["more_in_owner"], true);
        assert_eq!(visible["observation"]["source"], "managed_owner_page");

        let checkpoint = FeeCut {
            height: 11,
            state_hash_hex: "bc".repeat(32),
            block_hash_hex: Some("cd".repeat(32)),
        };
        let hidden =
            serde_json::to_value(AssetActivityDisplay::project(page, Some(checkpoint), true))
                .unwrap();
        assert_eq!(
            hidden["items"][0]["amounts"],
            serde_json::json!({"visibility": "hidden"})
        );
        assert_eq!(hidden["observation"]["checkpoint"]["height"], 11);
        let encoded = hidden.to_string();
        for private in ["42385811", "74844571", "812971", &recipient_root, &cursor] {
            assert!(!encoded.contains(private));
        }
    }

    #[test]
    fn empty_asset_match_keeps_the_owner_continuation_and_partial_coverage() {
        let page = AssetActivityPage {
            asset: [15; 32],
            after: None,
            limit: 2,
            scanned_items: 2,
            items: vec![],
            next_after: Some(format!("incoming:{}", "de".repeat(32))),
            coverage: AssetActivityCoverage::BoundedScannedPage,
            provenance:
                crate::asset_activity::AssetActivityProvenance::SeparateOwnerActivityAcquisition,
        };
        let summary = AssetActivityDisplay::project(page, None, false);
        assert!(summary.items.is_empty());
        assert!(summary.more_in_owner);
        assert_eq!(summary.scanned_items, 2);
        assert_eq!(summary.coverage, AssetActivityCoverage::BoundedScannedPage);
    }
}
