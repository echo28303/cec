//! Normal dependency, DATA contract tests; genuine ownership is tested separately.
#[path = "wallet_holding_advice.rs"]
mod advice;
#[path = "ordinary_balances.rs"]
mod ordinary;
use cec_wallet::restricted_holdings::{
    EconomicValue, FamilyCoverage, RestrictedHoldings, RestrictedPosition, StakingHoldings,
};

fn attachment(staking: Option<StakingHoldings>, ordinary: u128) -> RestrictedHoldings {
    let claims = staking
        .as_ref()
        .map_or(0, |s| s.total().unwrap().quanta.0.atomic().0);
    RestrictedHoldings {
        staking_claims: if staking.is_some() {
            FamilyCoverage::CompleteAtCut
        } else {
            FamilyCoverage::Unsupported
        },
        staking,
        swaps: FamilyCoverage::Unsupported,
        vesting: FamilyCoverage::Unsupported,
        other: FamilyCoverage::Unsupported,
        unadopted_rights: FamilyCoverage::Unsupported,
        known_cec_subtotal: EconomicValue::from_quanta(ordinary * 4096 + claims),
    }
}

#[test]
fn exact_carry_normalizes_once_and_reservations_are_not_added_again() {
    let mut b = ordinary::balances();
    let staking = StakingHoldings {
        spent_claims: 1,
        positions: vec![
            RestrictedPosition {
                class: 5,
                value: EconomicValue::from_quanta(4095),
                locked: true,
            },
            RestrictedPosition {
                class: 5,
                value: EconomicValue::from_quanta(4095),
                locked: false,
            },
        ],
    };
    assert_eq!(staking.total().unwrap(), EconomicValue::from_quanta(8190));
    let r = attachment(Some(staking), b.ordinary_cec());
    assert_eq!(r.known_cec_subtotal.atoms.atomic().0, b.ordinary_cec() + 1);
    assert_eq!(r.known_cec_subtotal.carry_quanta.0.atomic().0, 4094);
    b.restrictions = Some(r);
    assert!(b.valid());
    let json = serde_json::to_value(&b).unwrap();
    assert!(json["restrictions"]["staking"]["positions"][0]["value"]["quanta"].is_string());
    assert!(json["restrictions"]["known_cec_subtotal"]["atoms"].is_string());
    assert_eq!(
        serde_json::from_value::<cec_wallet::ordinary_balances::OrdinaryBalances>(json.clone())
            .unwrap(),
        b
    );
    let mut numeric = json.clone();
    numeric["restrictions"]["staking"]["positions"][0]["value"]["quanta"] = 4095.into();
    assert!(
        serde_json::from_value::<cec_wallet::ordinary_balances::OrdinaryBalances>(numeric).is_err()
    );
    let fields = json["restrictions"]["staking"]["positions"][0]
        .as_object()
        .unwrap();
    assert_eq!(
        fields.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["class", "locked", "value"]
    );
    let encoded = serde_json::to_string(&b.restrictions).unwrap();
    for forbidden in [
        "nullifier",
        "opening",
        "witness",
        "owner",
        "source",
        "path",
        "grant",
        "secret",
        "plan",
        "transaction",
    ] {
        assert!(!encoded.contains(forbidden));
    }
}

#[test]
fn unsupported_is_absent_not_verified_empty_and_invalid_totals_refuse() {
    let mut b = ordinary::balances();
    b.restrictions = Some(attachment(None, b.ordinary_cec()));
    assert!(b.valid());
    let unknown = b.restrictions.as_ref().unwrap();
    assert_eq!(unknown.swaps, FamilyCoverage::Unsupported);
    assert!(unknown.staking.is_none());
    let empty = attachment(
        Some(StakingHoldings {
            positions: vec![],
            spent_claims: 0,
        }),
        b.ordinary_cec(),
    );
    assert_eq!(empty.staking_claims, FamilyCoverage::CompleteAtCut);
    b.restrictions = Some(empty);
    assert!(b.valid());
    b.restrictions.as_mut().unwrap().swaps = FamilyCoverage::CompleteAtCut;
    assert!(
        !b.valid(),
        "a signed offer/expected payout cannot promote the unsupported escrow family"
    );
    b.restrictions = Some(attachment(None, b.ordinary_cec()));
    b.restrictions.as_mut().unwrap().known_cec_subtotal = EconomicValue::from_quanta(1);
    assert!(!b.valid());
    let native_max = cec_nam::supply::TOTAL_CEC * 4096;
    let aggregate = StakingHoldings {
        spent_claims: 0,
        positions: vec![
            RestrictedPosition {
                class: 5,
                locked: false,
                value: EconomicValue::from_quanta(native_max)
            };
            2
        ],
    };
    assert!(
        aggregate.valid(),
        "portfolio sum does not inherit a per-position cap"
    );
    assert_eq!(
        aggregate.total().unwrap().quanta.0.atomic().0,
        native_max * 2
    );
    let oversized = StakingHoldings {
        spent_claims: 0,
        positions: vec![RestrictedPosition {
            class: 5,
            locked: false,
            value: EconomicValue::from_quanta(native_max + 1),
        }],
    };
    assert!(!oversized.valid());
    let wide = EconomicValue::from_quanta(u128::MAX);
    assert!(wide.valid());
    let overflow = StakingHoldings {
        spent_claims: 0,
        positions: vec![
            RestrictedPosition {
                class: 5,
                locked: false,
                value: wide,
            },
            RestrictedPosition {
                class: 5,
                locked: false,
                value: EconomicValue::from_quanta(1),
            },
        ],
    };
    assert!(!overflow.valid());
    assert!(overflow.total().is_none());
}
