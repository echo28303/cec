//! Bounded asset associations over the existing owner Activity page. Filtering
//! never scans again, derives balances, or changes an operation's original data.
use crate::pndr_api::{ActivityItem, Command, Response};
use cec_core::Id;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetActivityAssociation {
    PaymentLeg,
    SupplyOperation,
    /// Only the contributor's CEC funding is visible. A target's private token
    /// inputs/outputs cannot be inferred from its opaque commitments.
    ContributionCecFunding,
    OutgoingCecFee,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetActivityItem {
    pub associations: Vec<AssetActivityAssociation>,
    /// Preserve every leg, command identity and unknown incoming fee verbatim.
    pub original: ActivityItem,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetActivityProvenance {
    /// Independently acquired Activity DATA, without a balance-cut assertion.
    SeparateOwnerActivityAcquisition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetActivityCoverage {
    /// Only this scanned source page, even if no matches or no continuation.
    BoundedScannedPage,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetActivityPage {
    pub asset: Id,
    pub after: Option<String>,
    pub limit: u16,
    pub scanned_items: u16,
    pub items: Vec<AssetActivityItem>,
    /// The original unfiltered cursor, including on an empty filtered page.
    pub next_after: Option<String>,
    pub coverage: AssetActivityCoverage,
    pub provenance: AssetActivityProvenance,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetActivityError {
    InvalidCommand,
    InvalidResponse,
}

/// Structural filtering only: neither a decoded page nor this result grants
/// trust in an owner/session. The RuntimeClient retains its owning read checks.
pub fn filter_asset_activity(
    asset: Id,
    command: &Command,
    response: Response,
) -> Result<AssetActivityPage, AssetActivityError> {
    let Command::Activity { after, limit } = command else {
        return Err(AssetActivityError::InvalidCommand);
    };
    if !command.valid() {
        return Err(AssetActivityError::InvalidCommand);
    }
    if !response.valid_for(command) {
        return Err(AssetActivityError::InvalidResponse);
    }
    let Response::Activity { items, next_after } = response else {
        return Err(AssetActivityError::InvalidResponse);
    };
    let scanned_items = items.len() as u16; // validated by MAX_ACTIVITY above
    let asset_hex = hex::encode(asset);
    let items = items
        .into_iter()
        .filter_map(|original| {
            let mut associations = Vec::new();
            if original.legs.iter().any(|leg| leg.asset_hex == asset_hex) {
                associations.push(AssetActivityAssociation::PaymentLeg);
            }
            if original
                .supply
                .as_ref()
                .is_some_and(|request| request.asset_hex() == asset_hex)
            {
                associations.push(AssetActivityAssociation::SupplyOperation);
            }
            if asset == [0; 32] {
                if original.contribution.is_some() {
                    associations.push(AssetActivityAssociation::ContributionCecFunding);
                }
                if original.fee.is_some_and(|fee| fee > 0) {
                    associations.push(AssetActivityAssociation::OutgoingCecFee);
                }
            }
            (!associations.is_empty()).then_some(AssetActivityItem {
                associations,
                original,
            })
        })
        .collect();
    Ok(AssetActivityPage {
        asset,
        after: after.clone(),
        limit: *limit,
        scanned_items,
        items,
        next_after,
        coverage: AssetActivityCoverage::BoundedScannedPage,
        provenance: AssetActivityProvenance::SeparateOwnerActivityAcquisition,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pndr_api::*;

    #[test]
    fn contribution_has_only_explicit_cec_associations_and_keeps_original_request() {
        use cec_nam::{note::FieldBytes, operation::*};
        // Canonical candidate DATA exercises the genuine codec, not a proof or
        // settlement claim. Private target commitments disclose no token IDs.
        let target = Candidate {
            body: Body {
                context: Context {
                    bootstrap: [1; 32],
                    genesis: [2; 32],
                    proof: [3; 32],
                    policy: [4; 32],
                },
                root: FieldBytes::new([1; 32]).unwrap(),
                nullifiers: vec![FieldBytes::new([2; 32]).unwrap()],
                outputs: vec![FieldBytes::new([3; 32]).unwrap()],
                fee: 1,
                admission: AdmissionPolicy::NoExpiration,
                kind: Kind::Transfer,
            },
            proof: vec![1],
            signature: None,
        };
        let contribution = ContributionRequest {
            review: None,
            admission: crate::WalletAdmissionPolicy::NoExpiration,
            target_b64: cec_api::encode(&target.encode().unwrap()),
            reserve_b64: cec_api::encode(&[1]),
            slot: 0,
            certify_only: false,
            funding: vec!["44".repeat(32)],
            fee: 3,
        };
        assert!(contribution.valid());
        let original = ActivityItem {
            original_request_sha256_hex: None,
            activity_id: format!("outgoing:{}", "12".repeat(16)),
            direction: ActivityDirection::Outgoing,
            command_id: Some("12".repeat(16)),
            sender_identity: SenderIdentity::Unverified,
            transaction_id_hex: None,
            legs: Vec::new(),
            supply: None,
            contribution: Some(contribution),
            reserve_only: false,
            fee: Some(3),
            request_id: None,
            financial: FinancialState::IntentRetained,
            delivery: DeliveryState::NotDispatched,
            protection: ProtectionState::NotEstablished,
            initial_protection: InitialProtection::NotEstablished,
            display: DisplayState::WaitingToConnect,
            freshness: Freshness::Current,
            verified_height: 0,
        };
        let command = Command::Activity {
            after: None,
            limit: 1,
        };
        let source = Response::Activity {
            items: vec![original.clone()],
            next_after: None,
        };
        let source: Response =
            serde_json::from_slice(&serde_json::to_vec(&source).unwrap()).unwrap();
        let page = filter_asset_activity([0; 32], &command, source.clone()).unwrap();
        assert_eq!(
            page.items[0].associations,
            vec![
                AssetActivityAssociation::ContributionCecFunding,
                AssetActivityAssociation::OutgoingCecFee,
            ]
        );
        assert!(page.items[0].original == original);
        assert!(
            filter_asset_activity([2; 32], &command, source)
                .unwrap()
                .items
                .is_empty()
        );
    }
}
