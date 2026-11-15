//! Normal production-library DATA consumer; this does not authenticate money or
//! acquire an owner. The owning/native integration supplies that separate proof.
#![cfg(all(
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]
use cec_wallet::{
    fee_estimator::{Advice, AssetAmount, FeeEstimate, ManualReason},
    holding_advice::{AdviceError, FundingPrerequisite, TransferFeeSelection, transfer_fee_advice},
    native_amounts::Amount,
    ordinary_balances::{
        DiscoveryCoverage, OrdinaryAssetBalance, OrdinaryBalanceCut, OrdinaryBalances,
        OrdinaryCoverage,
    },
    pndr_api::PaymentLeg,
};

fn amount(n: u128) -> Amount {
    Amount::parse_canonical(&n.to_string()).unwrap()
}
struct Fixture {
    balances: OrdinaryBalances,
    legs: Vec<PaymentLeg>,
    estimate: FeeEstimate,
}
impl Fixture {
    fn new() -> Self {
        Self {
            balances: OrdinaryBalances {
                restrictions: None,
                wallet_id: [1; 32],
                cut: OrdinaryBalanceCut {
                    cut_id: [2; 32],
                    network: [3; 32],
                    config: [4; 32],
                    profile: [5; 32],
                    genesis: [6; 32],
                    verified_height: 12,
                    private_scan_height: 12,
                    private_generation: 7,
                    public_scan_count: 9,
                },
                assets: vec![
                    OrdinaryAssetBalance {
                        asset: [0; 32],
                        precision: Some(0),
                        ordinary_held: amount(100),
                        reserved_inputs: amount(90),
                        available_at_cut: amount(10),
                    },
                    OrdinaryAssetBalance {
                        asset: [9; 32],
                        precision: Some(9),
                        ordinary_held: amount(u128::MAX),
                        reserved_inputs: amount(0),
                        available_at_cut: amount(u128::MAX),
                    },
                ],
                coverage: OrdinaryCoverage {
                    local_enumeration_complete: true,
                    scan_coherent: true,
                    enumerated_notes: 5,
                    spent_notes: 1,
                    retained_delivered: 0,
                    retained_reconciled: 0,
                    retained_completed: 0,
                    discovery: DiscoveryCoverage::Unknown,
                    restricted_included: false,
                },
            },
            legs: vec![PaymentLeg {
                root_hex: "08".repeat(32),
                asset_hex: "09".repeat(32),
                amount: 42,
            }],
            estimate: FeeEstimate {
                context_id_hex: "07".repeat(32),
                policy_id_hex: "08".repeat(32),
                amounts: vec![AssetAmount {
                    asset_hex: "09".repeat(32),
                    amount: "42".into(),
                }],
                estimated_at: 100,
                fresh_until: 110,
                observed_height: 10,
                candidate_public_bytes_upper_bound: 10,
                candidate_work_upper_bound: "10".into(),
                resource_upper_bound: [10, 0, 0, 0, 0, 0, 0],
                byte_capacity: 100,
                work_capacity: "100".into(),
                configured_nodes: 0,
                available_nodes: 0,
                corroborating_nodes: 0,
                distinct_blocks: 0,
                included_rate_samples: 0,
                maximum_byte_utilization_bps: 0,
                maximum_work_utilization_bps: 0,
                zero_offer_allowed: true,
                manual_fee_min: "0".into(),
                manual_fee_max: u64::MAX.to_string(),
                advice: Advice::Manual {
                    reason: ManualReason::NoAuthenticatedHistory,
                },
            },
        }
    }
    fn selection(&self, fee: Option<u64>) -> TransferFeeSelection<'_> {
        TransferFeeSelection {
            wallet: [1; 32],
            cut: [2; 32],
            nam_context: [7; 32],
            policy: [8; 32],
            now: 105,
            legs: &self.legs,
            fee,
            estimate: Some(&self.estimate),
            estimate_cut: Some(&self.balances.cut),
        }
    }
}

#[test]
fn cec_shortfall_excludes_tokens_reservations_and_includes_cec_principal() {
    let mut f = Fixture::new();
    let advice = transfer_fee_advice(Some(&f.balances), f.selection(Some(11))).unwrap();
    assert_eq!(
        advice.prerequisite,
        FundingPrerequisite::InsufficientEligibleCec
    );
    assert_eq!(advice.eligible_cec, Some(amount(10)));
    assert_eq!(advice.cec_principal, Some(amount(0)));
    assert_eq!(advice.shortfall, Some(amount(1)));
    f.legs.push(PaymentLeg {
        root_hex: "08".repeat(32),
        asset_hex: "00".repeat(32),
        amount: 5,
    });
    f.estimate.amounts.insert(
        0,
        AssetAmount {
            asset_hex: "00".repeat(32),
            amount: "5".into(),
        },
    );
    let advice = transfer_fee_advice(Some(&f.balances), f.selection(Some(11))).unwrap();
    assert_eq!(advice.required_cec, Some(amount(16)));
    assert_eq!(advice.shortfall, Some(amount(6)));
    let zero = transfer_fee_advice(Some(&f.balances), f.selection(Some(0))).unwrap();
    assert_eq!(zero.required_cec, Some(amount(5)));
    assert_eq!(zero.zero_offer_allowed, Some(true));
    assert_eq!(
        zero.prerequisite,
        FundingPrerequisite::RequiresSpendingReview
    );
}

#[test]
fn missing_and_stale_inputs_are_unknown_and_zero_is_explicit() {
    let f = Fixture::new();
    let mut selected = f.selection(Some(0));
    selected.estimate = None;
    let advice = transfer_fee_advice(Some(&f.balances), selected).unwrap();
    assert_eq!(advice.prerequisite, FundingPrerequisite::RequiresFeePolicy);
    assert_eq!(advice.zero_offer_allowed, None);
    assert_eq!(advice.shortfall, None);
    let mut selected = f.selection(Some(0));
    selected.now = 111;
    assert_eq!(
        transfer_fee_advice(Some(&f.balances), selected)
            .unwrap()
            .zero_offer_allowed,
        None
    );
    let missing = transfer_fee_advice(None, f.selection(Some(0))).unwrap();
    assert_eq!(
        missing.prerequisite,
        FundingPrerequisite::RequiresCurrentObservation
    );
    assert_eq!(missing.eligible_cec, None);
    let no_fee = transfer_fee_advice(Some(&f.balances), f.selection(None)).unwrap();
    assert_eq!(no_fee.prerequisite, FundingPrerequisite::RequiresExactFee);
    assert_eq!(no_fee.selected_fee, None);
    let zero = transfer_fee_advice(Some(&f.balances), f.selection(Some(0))).unwrap();
    assert_eq!(zero.selected_fee, Some(amount(0)));
    assert_eq!(zero.zero_offer_allowed, Some(true));
    // Covered empty CEC is zero; unknown observations above were absent.
    let mut no_cec = f.balances.clone();
    no_cec.assets.remove(0);
    let advice = transfer_fee_advice(Some(&no_cec), f.selection(Some(1))).unwrap();
    assert_eq!(advice.eligible_cec, Some(amount(0)));
    assert_eq!(advice.shortfall, Some(amount(1)));
}

#[test]
fn foreign_account_context_cut_policy_intent_and_invalid_data_refuse() {
    let f = Fixture::new();
    let mut selected = f.selection(Some(1));
    selected.wallet = [99; 32];
    assert_eq!(
        transfer_fee_advice(Some(&f.balances), selected),
        Err(AdviceError::ForeignScope)
    );
    let mut selected = f.selection(Some(1));
    selected.cut = [99; 32];
    assert_eq!(
        transfer_fee_advice(Some(&f.balances), selected),
        Err(AdviceError::ForeignScope)
    );
    let mut selected = f.selection(Some(1));
    selected.nam_context = [99; 32];
    assert_eq!(
        transfer_fee_advice(Some(&f.balances), selected),
        Err(AdviceError::ForeignScope)
    );
    let mut selected = f.selection(Some(1));
    selected.policy = [99; 32];
    assert_eq!(
        transfer_fee_advice(Some(&f.balances), selected),
        Err(AdviceError::ForeignScope)
    );
    let mut other_cut = f.balances.cut.clone();
    other_cut.private_generation += 1;
    let mut selected = f.selection(Some(1));
    selected.estimate_cut = Some(&other_cut);
    assert_eq!(
        transfer_fee_advice(Some(&f.balances), selected),
        Err(AdviceError::ForeignScope)
    );
    let mut invalid = f.balances.clone();
    invalid.assets[0].reserved_inputs = amount(89);
    assert_eq!(
        transfer_fee_advice(Some(&invalid), f.selection(Some(1))),
        Err(AdviceError::InvalidObservation)
    );
    let mut f = Fixture::new();
    f.estimate.zero_offer_allowed = false;
    assert_eq!(
        transfer_fee_advice(Some(&f.balances), f.selection(Some(0))),
        Err(AdviceError::InvalidPolicy)
    );
    f.estimate.zero_offer_allowed = true;
    f.estimate.amounts[0].amount = "43".into();
    assert_eq!(
        transfer_fee_advice(Some(&f.balances), f.selection(Some(1))),
        Err(AdviceError::InvalidIntent)
    );
}

#[test]
fn wide_principal_and_nested_exact_strings_remain_lossless() {
    let mut f = Fixture::new();
    f.legs = vec![
        PaymentLeg {
            root_hex: "08".repeat(32),
            asset_hex: "00".repeat(32),
            amount: u64::MAX,
        },
        PaymentLeg {
            root_hex: "09".repeat(32),
            asset_hex: "00".repeat(32),
            amount: u64::MAX,
        },
    ];
    let principal = 2 * u128::from(u64::MAX);
    f.estimate.amounts = vec![AssetAmount {
        asset_hex: "00".repeat(32),
        amount: principal.to_string(),
    }];
    let advice = transfer_fee_advice(Some(&f.balances), f.selection(Some(u64::MAX))).unwrap();
    let value = serde_json::to_value(&advice).unwrap();
    assert_eq!(value["cec_principal"], principal.to_string());
    assert_eq!(
        value["required_cec"],
        (3 * u128::from(u64::MAX)).to_string()
    );
    assert_eq!(
        value["shortfall"],
        (3 * u128::from(u64::MAX) - 10).to_string()
    );
    let nested = serde_json::json!({"advice": advice});
    assert!(nested["advice"]["selected_fee"].is_string());
    assert_eq!(nested["advice"].as_object().unwrap().len(), 7);
    let mut bad = value;
    bad["selected_fee"] = serde_json::json!(7);
    assert!(serde_json::from_value::<cec_wallet::holding_advice::CecFeeAdvice>(bad).is_err());
}
