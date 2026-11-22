//! Ordinary external consumer. Synthetic registry/balances are DATA fixtures;
//! the separate owning test establishes authenticated acquisition.
#[path = "wallet_asset_activity.rs"]
mod activity;
use cec_nam::{
    amount::Atomic,
    operation::Context,
    registry::Registry,
    supply::{self, NativeSupply, SupplyPolicy, TokenRecord},
};
use cec_wallet::{
    assets::*,
    native_amounts::Precision,
    ordinary_balances::*,
    runtime_ipc::{ResponseStatus, RuntimeResponse, TypedRuntimeCommand},
};
type Id = [u8; 32];
const KEY: Id = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
fn registry() -> (Registry, Context) {
    let context = Context {
        bootstrap: [1; 32],
        genesis: [2; 32],
        proof: [3; 32],
        policy: [4; 32],
    };
    let native = NativeSupply {
        precision: 0,
        genesis_issued: supply::GENESIS_CEC,
        future_issued: 0,
        burned: 0,
        eligible_rewards: 0,
    };
    let tokens: Vec<_> = (1..=3)
        .map(|n| TokenRecord {
            asset: [n; 32],
            precision: 9,
            issuer: KEY,
            policy: if n == 1 {
                SupplyPolicy::LifetimeCap(u128::MAX)
            } else {
                SupplyPolicy::IssuerManaged
            },
            lifetime_issued: u128::MAX - 10,
            burned: 123,
            authority_nonce: 7,
        })
        .collect();
    let records = supply::encode_registry(&native, &tokens).unwrap();
    let mut bytes = b"NAM-LIVE1".to_vec();
    for id in [
        context.bootstrap,
        context.genesis,
        context.proof,
        context.policy,
        KEY,
    ] {
        bytes.extend(id);
    }
    bytes.extend((records.len() as u32).to_le_bytes());
    bytes.extend(records);
    bytes.extend(0u16.to_le_bytes());
    (Registry::decode(&bytes).unwrap(), context)
}
fn balances() -> OrdinaryBalances {
    OrdinaryBalances {
        wallet_id: [5; 32],
        cut: OrdinaryBalanceCut {
            cut_id: [6; 32],
            network: [7; 32],
            config: [8; 32],
            profile: [9; 32],
            genesis: [10; 32],
            verified_height: 12,
            private_scan_height: 12,
            private_generation: 3,
            public_scan_count: 2,
        },
        assets: vec![OrdinaryAssetBalance {
            asset: [1; 32],
            precision: Some(9),
            ordinary_held: Atomic(9_007_199_254_740_993).into(),
            reserved_inputs: Atomic(8).into(),
            available_at_cut: Atomic(9_007_199_254_740_985).into(),
        }],
        coverage: OrdinaryCoverage {
            local_enumeration_complete: true,
            scan_coherent: true,
            enumerated_notes: 2,
            spent_notes: 1,
            retained_delivered: 0,
            retained_reconciled: 0,
            retained_completed: 0,
            discovery: DiscoveryCoverage::Unknown,
            restricted_included: false,
        },
        restrictions: None,
    }
}
fn snapshot() -> AssetSnapshot {
    let (r, c) = registry();
    AssetSnapshot::project(
        balances(),
        &r,
        &c,
        AssetReadSelection {
            followed: vec![[2; 32], [4; 32]],
            detail: Some([1; 32]),
            issuer_request: None,
        },
    )
    .unwrap()
}
#[test]
fn union_full_identity_metadata_and_local_zero_are_truthful() {
    let s = snapshot();
    assert!(s.valid());
    assert_eq!(
        s.rows.iter().map(|r| r.asset).collect::<Vec<_>>(),
        vec![[0; 32], [1; 32], [2; 32], [4; 32]]
    );
    assert!(!s.rows.iter().any(|r| r.asset == [3; 32]));
    assert!(!s.rows[1].followed);
    assert!(s.rows[1].held);
    assert!(
        s.rows[1]
            .ordinary
            .as_ref()
            .unwrap()
            .reserved_inputs
            .atomic()
            .0
            > 0
    );
    assert_eq!(s.rows[0].label(), "CEC");
    assert_eq!(s.rows[1].label(), format!("asset:{}", "01".repeat(32)));
    assert_eq!(s.rows[1].metadata, AssetMetadata::Unavailable);
    assert_eq!(
        s.rows[2]
            .ordinary
            .as_ref()
            .unwrap()
            .ordinary_held
            .atomic()
            .0,
        0
    );
    assert!(matches!(s.rows[3].facts, AssetFacts::Unresolved));
    assert!(s.rows[3].ordinary.is_none());
    assert_eq!(s.balances.coverage.discovery, DiscoveryCoverage::Unknown);
    assert!(s.detail.as_ref() == Some(&s.rows[1]));
}
#[test]
fn exact_supply_headroom_and_denominated_digits_survive_nested_strings() {
    let s = snapshot();
    let AssetFacts::Token {
        policy: AssetPolicy::LifetimeCap { cap, remaining },
        lifetime_issued,
        burned,
        outstanding,
        ..
    } = &s.rows[1].facts
    else {
        panic!()
    };
    assert_eq!(cap.atomic().0, u128::MAX);
    assert_eq!(remaining.atomic().0, 10);
    assert_eq!(
        outstanding.atomic().0,
        lifetime_issued.atomic().0 - burned.atomic().0
    );
    let text = Precision::new(9)
        .unwrap()
        .format(s.rows[1].ordinary.as_ref().unwrap().ordinary_held);
    assert_eq!(text.copy, "9007199.254740993");
    let v = serde_json::to_value(&s).unwrap();
    assert!(v["rows"][1]["facts"]["policy"]["cap"].is_string());
    assert!(v["rows"][0]["facts"]["genesis_issued"].is_string());
    assert_eq!(
        serde_json::from_value::<AssetSnapshot>(v.clone()).unwrap(),
        s
    );
    let mut numeric = v;
    numeric["rows"][1]["facts"]["burned"] = 123.into();
    assert!(serde_json::from_value::<AssetSnapshot>(numeric).is_err());
    assert!(matches!(
        s.rows[2].facts,
        AssetFacts::Token {
            policy: AssetPolicy::IssuerManaged,
            ..
        }
    ));
}
#[test]
fn invalid_selection_mixed_facts_and_context_refuse() {
    let (r, mut c) = registry();
    c.genesis[0] ^= 1;
    assert_eq!(
        AssetSnapshot::project(
            balances(),
            &r,
            &c,
            AssetReadSelection {
                followed: vec![],
                detail: None,
                issuer_request: None,
            }
        ),
        Err(AssetError::ForeignContext)
    );
    assert!(
        !AssetReadSelection {
            followed: vec![[1; 32]; 2],
            detail: None,
            issuer_request: None,
        }
        .valid()
    );
    assert!(
        !AssetReadSelection {
            followed: vec![[1; 32]; 129],
            detail: None,
            issuer_request: None,
        }
        .valid()
    );
    let s = snapshot();
    let mut bad = s.clone();
    bad.rows[1].asset = [3; 32];
    assert!(!bad.valid());
    let mut bad = s.clone();
    bad.rows[1].ordinary.as_mut().unwrap().precision = Some(8);
    assert!(!bad.valid());
    let mut bad = s.clone();
    bad.rows.remove(1);
    assert!(!bad.valid());
    let mut bad = s.clone();
    bad.detail.as_mut().unwrap().followed = true;
    assert!(!bad.valid());
    let mut bad = s.clone();
    bad.balances.coverage.local_enumeration_complete = false;
    assert!(!bad.valid());
    let mut bad = s.clone();
    bad.rows[3].ordinary = bad.rows[0].ordinary.clone();
    assert!(!bad.valid());
}
#[test]
fn response_is_exclusive_exact_selected_private_read() {
    let s = snapshot();
    let command = TypedRuntimeCommand::Assets {
        selection: s.selection.clone(),
    };
    assert!(command.command_id().is_none());
    let mut r = RuntimeResponse::new(ResponseStatus::Observed);
    r.assets = Some(s.clone());
    assert!(r.valid_for(&command));
    let decoded: RuntimeResponse =
        serde_json::from_slice(&serde_json::to_vec(&r).unwrap()).unwrap();
    assert!(decoded.valid_for(&command));
    r.assets.as_mut().unwrap().owner_checkpoint = Some(cec_wallet::pndr_api::FeeCut {
        height: 12,
        state_hash_hex: "be".repeat(32),
        block_hash_hex: Some("ca".repeat(32)),
    });
    assert!(r.valid_for(&command));
    r.assets.as_mut().unwrap().owner_checkpoint.as_mut().unwrap().height = 11;
    assert!(!r.valid_for(&command));
    r.assets.as_mut().unwrap().owner_checkpoint = None;
    assert!(!r.valid_for(&TypedRuntimeCommand::OrdinaryBalances));
    r.ordinary_balances = Some(s.balances.clone());
    assert!(!r.valid_for(&command));
    r.ordinary_balances = None;
    r.assets.as_mut().unwrap().selection.detail = None;
    assert!(!r.valid_for(&command));
    let encoded = serde_json::to_string(&s).unwrap();
    for private in [
        "nullifier",
        "witness",
        "secret",
        "custody",
        "credential",
        "source_path",
        "opening",
        "seed",
    ] {
        assert!(!encoded.contains(private));
    }
}
#[test]
fn explicit_lookup_and_unfollow_never_hide_held_or_admit_unknown() {
    let (r, c) = registry();
    let s = AssetSnapshot::project(
        balances(),
        &r,
        &c,
        AssetReadSelection {
            followed: vec![],
            detail: Some([3; 32]),
            issuer_request: None,
        },
    )
    .unwrap();
    assert_eq!(s.rows.len(), 2);
    assert!(s.rows[1].held);
    assert_eq!(s.detail.as_ref().unwrap().asset, [3; 32]);
    let empty = OrdinaryBalances {
        assets: vec![],
        ..balances()
    };
    let s = AssetSnapshot::project(
        empty,
        &r,
        &c,
        AssetReadSelection {
            followed: vec![],
            detail: Some([4; 32]),
            issuer_request: None,
        },
    )
    .unwrap();
    assert_eq!(s.rows.len(), 1);
    assert!(s.detail.as_ref().unwrap().ordinary.is_none());
}

#[test]
fn fee_hook_requires_concrete_same_cut_intent_and_never_auto_funds() {
    use cec_wallet::{
        holding_advice::{AdviceError, FundingPrerequisite, TransferFeeSelection},
        pndr_api::PaymentLeg,
    };
    let s = snapshot();
    assert_eq!(
        s.fee_prerequisite(),
        AssetFeePrerequisite::RequiresExactIntentAndFeeSelection
    );
    assert_eq!(s.receive_cec(), ReceiveCecHook::OpenReceivingDetails);
    let legs = [PaymentLeg {
        root_hex: "11".repeat(32),
        asset_hex: "01".repeat(32),
        amount: 1,
    }];
    let request = |context| TransferFeeSelection {
        wallet: s.balances.wallet_id,
        cut: s.balances.cut.cut_id,
        nam_context: context,
        policy: [11; 32],
        now: 1,
        legs: &legs,
        fee: None,
        estimate: None,
        estimate_cut: None,
    };
    assert_eq!(
        s.transfer_fee_advice(request(s.nam_context))
            .unwrap()
            .prerequisite,
        FundingPrerequisite::RequiresFeePolicy
    );
    assert_eq!(
        s.transfer_fee_advice(request([12; 32])),
        Err(AdviceError::ForeignScope)
    );
}

#[test]
fn exact_issuer_request_is_bound_to_detail_and_advice_is_not_authority() {
    use cec_wallet::{
        WalletAdmissionPolicy, asset_actions::IssuerActionAdvice, pndr_api::SupplyRequest,
    };
    let (registry, context) = registry();
    let request = |amount| SupplyRequest::Burn {
        admission: WalletAdmissionPolicy::NoExpiration,
        asset_hex: "01".repeat(32),
        amount,
        fee: 0,
    };
    let selection = AssetReadSelection {
        followed: vec![],
        detail: Some([1; 32]),
        issuer_request: Some(request(1)),
    };
    assert!(selection.valid());
    let mut data =
        AssetSnapshot::project(balances(), &registry, &context, selection.clone()).unwrap();
    assert_eq!(
        data.issuer_advice,
        Some(IssuerActionAdvice::RequiresCurrentProtectedOwner)
    );
    data.issuer_advice = Some(IssuerActionAdvice::CanOpenExistingReview);
    assert!(
        data.valid(),
        "well-formed DATA alone is never native authentication"
    );
    let command = TypedRuntimeCommand::Assets {
        selection: selection.clone(),
    };
    let mut response = RuntimeResponse::new(ResponseStatus::Observed);
    response.assets = Some(data.clone());
    assert!(response.valid_for(&command));
    let changed = TypedRuntimeCommand::Assets {
        selection: AssetReadSelection {
            issuer_request: Some(request(2)),
            ..selection.clone()
        },
    };
    assert!(!response.valid_for(&changed));
    data.selection.issuer_request = None;
    assert!(!data.valid());
    let mut bad = selection.clone();
    bad.detail = Some([2; 32]);
    assert!(!bad.valid());
    let mut bad = selection;
    bad.issuer_request = Some(request(0));
    assert!(!bad.valid());
}
