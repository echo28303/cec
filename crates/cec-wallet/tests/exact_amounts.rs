//! Pure external consumer checks of the production amount and existing wire APIs.
//! Registry fixtures below are validated DATA, not authenticated chain state.
use cec_nam::{
    amount::Atomic,
    operation::Context,
    registry::Registry,
    supply::{self, NativeSupply, SupplyPolicy, TokenRecord},
};
use cec_wallet::{
    WalletAdmissionPolicy,
    native_amounts::{Amount, Denomination, Precision},
    pndr_api::{self, Command, PaymentLeg},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Deserialize)]
struct Vectors {
    positive: Vec<Positive>,
    reject_display_input: Vec<Rejected>,
    wire_string_rejects: Vec<String>,
}
#[derive(Deserialize)]
struct Positive {
    atoms: String,
    precision: u8,
    display: String,
    copy: String,
}
#[derive(Deserialize)]
struct Rejected {
    input: String,
    precision: u8,
}
fn vectors() -> Vectors {
    serde_json::from_str(include_str!("fixtures/exact_amounts.json")).unwrap()
}
fn amount(atoms: u128) -> Amount {
    Atomic(atoms).into()
}

// RFC8032's public test key: public DATA only, with no signing key or runtime.
const KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
const TOKEN: [u8; 32] = [0xab; 32];

fn registry(native_precision: u8, token_precision: u8) -> (Registry, Context) {
    let context = Context {
        bootstrap: [1; 32],
        genesis: [2; 32],
        proof: [3; 32],
        policy: [4; 32],
    };
    let native = NativeSupply {
        precision: native_precision,
        genesis_issued: supply::atoms(supply::GENESIS_CEC, native_precision).unwrap(),
        future_issued: 0,
        burned: 0,
        eligible_rewards: 0,
    };
    let token = TokenRecord {
        asset: TOKEN,
        precision: token_precision,
        issuer: KEY,
        policy: SupplyPolicy::IssuerManaged,
        lifetime_issued: 0,
        burned: 0,
        authority_nonce: 0,
    };
    let records = supply::encode_registry(&native, &[token]).unwrap();
    // Supply the actual public registry decoder with its current canonical frame.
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
    bytes.extend(u32::try_from(records.len()).unwrap().to_le_bytes());
    bytes.extend(records);
    bytes.extend(0u16.to_le_bytes());
    (Registry::decode(&bytes).unwrap(), context)
}

#[test]
fn independent_fixed_vectors_preserve_every_decimal_digit() {
    let cases = vectors();
    assert!(cases.positive.len() >= 60);
    for row in cases.positive {
        let precision = Precision::new(row.precision).unwrap();
        let value = Amount::parse_canonical(&row.atoms).unwrap();
        let text = precision.format(value);
        assert_eq!(text.display, row.display);
        assert_eq!(text.copy, row.copy);
        assert_eq!(
            precision.parse(&text.display).unwrap().atomic(),
            value.atomic()
        );
        assert_eq!(
            precision.parse(&text.copy).unwrap().atomic(),
            value.atomic()
        );
    }
}

#[test]
fn bounded_all_precision_roundtrips_cover_totals_and_decimal_boundaries() {
    for p in 0..=supply::MAX_PRECISION {
        let precision = Precision::new(p).unwrap();
        let scale = 10u128.pow(u32::from(p));
        for atoms in [
            0,
            1,
            scale - 1,
            scale,
            scale + 1,
            1000 * scale + 1,
            (1u128 << 53) + 1,
            u128::from(u64::MAX),
            u128::from(u64::MAX) + 1,
            u128::MAX,
        ] {
            let value = amount(atoms);
            let text = precision.format(value);
            assert!(!text.copy.contains(','));
            assert_eq!(
                precision.parse(&text.display).unwrap().atomic(),
                Atomic(atoms)
            );
            assert_eq!(precision.parse(&text.copy).unwrap().atomic(), Atomic(atoms));
        }
        if p > 0 {
            assert_eq!(precision.parse("1.0").unwrap().atomic(), Atomic(scale));
            assert_eq!(precision.format(amount(scale)).copy, "1");
        }
    }
}

#[test]
fn strict_display_grammar_and_bounded_errors_refuse_private_bad_inputs() {
    for row in vectors().reject_display_input {
        if let Ok(precision) = Precision::new(row.precision) {
            assert!(precision.parse(&row.input).is_err());
        } else {
            assert!(row.precision > supply::MAX_PRECISION);
        }
    }
    for p in 10..=u8::MAX {
        assert!(Precision::new(p).is_err());
    }
    let private = "private-input-must-not-be-echoed".repeat(4);
    let error = Precision::new(9).unwrap().parse(&private).unwrap_err();
    assert!(!format!("{error:?} {error}").contains("private-input"));
    assert!(format!("{error:?} {error}").len() < 256);
    assert!(Precision::new(0).unwrap().parse(&"1".repeat(65)).is_err());
}

#[test]
fn zero_field_caps_and_checked_overflow_are_distinct() {
    let p0 = Precision::new(0).unwrap();
    let p9 = Precision::new(9).unwrap();
    assert_eq!(p0.format(amount(0)).display, "0");
    assert!(amount(0).note().is_err());
    assert_eq!(amount(0).fee().unwrap(), 0);
    assert_eq!(amount(u128::from(u64::MAX)).note().unwrap(), u64::MAX);
    assert_eq!(amount(u128::from(u64::MAX)).fee().unwrap(), u64::MAX);
    assert!(amount(u128::from(u64::MAX) + 1).note().is_err());
    assert!(amount(u128::from(u64::MAX) + 1).fee().is_err());
    assert_eq!(p0.parse_note(&u64::MAX.to_string()).unwrap(), u64::MAX);
    assert!(p0.parse_note("18446744073709551616").is_err());
    assert!(p0.parse_note("0").is_err());
    assert_eq!(p9.parse_note("18446744073.709551615").unwrap(), u64::MAX);
    assert!(p9.parse_note("18446744073.709551616").is_err());
    // Multiplication and final addition overflow independently; no partial value.
    assert!(p9.parse(&u128::MAX.to_string()).is_err());
    assert!(
        Precision::new(1)
            .unwrap()
            .parse("34028236692093846346337460743176821145.6")
            .is_err()
    );
    assert!(
        p9.parse("340282366920938463463374607431.768211456")
            .is_err()
    );
    assert!(p0.parse("340282366920938463463374607431768211456").is_err());
}

#[test]
fn native_selection_crosschecks_context_asset_and_fee_units() {
    let (registry, context) = registry(0, 9);
    let cec = Denomination::select(&registry, &context, [0; 32]).unwrap();
    let token = Denomination::select(&registry, &context, TOKEN).unwrap();
    assert_eq!(cec.asset(), [0; 32]);
    assert!(cec.context() == &context);
    assert_eq!(cec.project(amount(1000)).copy_with_asset, "1000 CEC");
    assert_eq!(
        token.project(amount(1_000_000_001)).copy_with_asset,
        format!("1.000000001 asset:{}", "ab".repeat(32))
    );
    assert_eq!(
        token.parse("1.000000001").unwrap().atomic(),
        Atomic(1_000_000_001)
    );
    assert_eq!(token.parse_note("0.000000001").unwrap(), 1);
    assert!(token.parse_cec_fee("1").is_err());
    assert_eq!(cec.parse_cec_fee("0").unwrap(), 0);
    assert_eq!(cec.parse_cec_fee(&u64::MAX.to_string()).unwrap(), u64::MAX);
    assert!(cec.parse_cec_fee("18446744073709551616").is_err());
    assert!(cec.parse("1.0").is_err());
    assert!(Denomination::select(&registry, &context, [0xcd; 32]).is_err());
    for field in 0..4 {
        let mut wrong = context.clone();
        match field {
            0 => wrong.bootstrap[0] ^= 1,
            1 => wrong.genesis[0] ^= 1,
            2 => wrong.proof[0] ^= 1,
            _ => wrong.policy[0] ^= 1,
        }
        assert!(Denomination::select(&registry, &wrong, TOKEN).is_err());
        assert!(Denomination::select(&registry, &wrong, [0; 32]).is_err());
    }
    let (conflicting, context) = self::registry(1, 9);
    assert!(Denomination::select(&conflicting, &context, [0; 32]).is_err());
}

#[test]
fn new_nested_projection_uses_only_canonical_monetary_strings() {
    #[derive(Serialize)]
    struct Nested {
        maximum: Amount,
        unavailable: Option<Amount>,
    }
    let (registry, context) = registry(0, 9);
    let token = Denomination::select(&registry, &context, TOKEN).unwrap();
    let projection = token.project(amount(u128::MAX));
    let boundary = json!({
        "balance": projection,
        "nested": Nested { maximum: amount(u128::MAX), unavailable: None },
        "height": 42,
    });
    for value in [
        &boundary["balance"]["atoms"],
        &boundary["nested"]["maximum"],
    ] {
        assert_eq!(value.as_str(), Some(u128::MAX.to_string().as_str()));
        assert_eq!(
            Atomic::parse(value.as_str().unwrap()).unwrap(),
            Atomic(u128::MAX)
        );
        assert_eq!(
            serde_json::from_value::<Amount>(value.clone())
                .unwrap()
                .atomic(),
            Atomic(u128::MAX)
        );
    }
    assert_eq!(boundary["nested"]["unavailable"], Value::Null);
    assert_eq!(boundary["balance"]["precision"], 9);
    assert_eq!(boundary["height"], 42);
    assert_eq!(
        boundary["balance"]["presentation"]["copy"],
        "340282366920938463463374607431.768211455"
    );
    assert!(
        Amount::parse_canonical(
            boundary["balance"]["presentation"]["copy"]
                .as_str()
                .unwrap()
        )
        .is_err()
    );
    for invalid in [
        json!(1),
        json!(1.0),
        json!(true),
        Value::Null,
        json!([]),
        json!({}),
    ] {
        assert!(serde_json::from_value::<Amount>(invalid).is_err());
    }
}

#[test]
fn canonical_atomic_wire_stays_stricter_than_display_input() {
    for invalid in vectors().wire_string_rejects {
        assert!(Amount::parse_canonical(&invalid).is_err());
        assert!(serde_json::from_value::<Amount>(json!(invalid)).is_err());
    }
    let p9 = Precision::new(9).unwrap();
    assert!(p9.parse("1,000").is_ok());
    assert!(p9.parse("1.0").is_ok());
    for atoms in [0, 1, (1u128 << 53) + 1, u128::from(u64::MAX) + 1, u128::MAX] {
        let encoded = serde_json::to_string(&amount(atoms)).unwrap();
        assert_eq!(encoded, format!("\"{atoms}\""));
        assert_eq!(
            serde_json::from_str::<Amount>(&encoded).unwrap().atomic(),
            Atomic(atoms)
        );
    }
}

fn payment() -> PaymentLeg {
    PaymentLeg {
        root_hex: "11".repeat(32),
        asset_hex: "ab".repeat(32),
        amount: u64::MAX,
    }
}
fn decode_command(value: &Value) -> Result<Command, serde_json::Error> {
    // Command's real lossless RawValue decoder owns the nested boundary.
    serde_json::from_slice(&serde_json::to_vec(value).unwrap())
}

#[test]
fn unchanged_public_payment_command_codecs_keep_note_and_fee_semantics() {
    let command = Command::Quote {
        legs: vec![payment()],
        memo: String::new(),
        request_id: None,
        fee: u64::MAX,
    };
    let mut wire = serde_json::to_value(&command).unwrap();
    assert_eq!(wire["legs"][0]["amount"], u64::MAX.to_string());
    assert_eq!(wire["fee"], u64::MAX.to_string());
    assert!(decode_command(&wire).unwrap() == command);
    for bad in [
        json!(0),
        json!(1.0),
        json!(true),
        Value::Null,
        json!("0"),
        json!("18446744073709551616"),
        json!("01"),
    ] {
        let mut altered = wire.clone();
        altered["legs"][0]["amount"] = bad;
        assert!(decode_command(&altered).is_err());
    }
    for bad in [
        json!(0),
        json!(1.0),
        json!(true),
        Value::Null,
        json!("18446744073709551616"),
        json!("00"),
    ] {
        let mut altered = wire.clone();
        altered["fee"] = bad;
        assert!(decode_command(&altered).is_err());
    }
    wire["fee"] = json!("0");
    assert!(matches!(
        decode_command(&wire).unwrap(),
        Command::Quote { fee: 0, .. }
    ));
    // Value-only public note codec enforces the same contract without dispatch.
    assert!(
        serde_json::from_value::<PaymentLeg>(wire["legs"][0].clone())
            .unwrap()
            .valid()
    );
    wire["legs"][0]["amount"] = json!("0");
    assert!(serde_json::from_value::<PaymentLeg>(wire["legs"][0].clone()).is_err());
}

#[test]
fn unchanged_public_supply_codecs_keep_nested_u128_and_raw_lexemes() {
    let request = pndr_api::SupplyRequest::Burn {
        admission: WalletAdmissionPolicy::NoExpiration,
        asset_hex: "ab".repeat(32),
        amount: u128::MAX,
        fee: 0,
    };
    let command = Command::Supply {
        command_id: "11".repeat(16),
        request: request.clone(),
    };
    let wire = serde_json::to_value(&command).unwrap();
    assert_eq!(wire["request"]["amount"], u128::MAX.to_string());
    assert!(decode_command(&wire).unwrap() == command);
    assert!(
        serde_json::from_value::<pndr_api::SupplyRequest>(wire["request"].clone()).unwrap()
            == request
    );
    let policy = pndr_api::SupplyPolicy::LifetimeCap { cap: u128::MAX };
    let policy_wire = serde_json::to_value(&policy).unwrap();
    assert_eq!(policy_wire["cap"], u128::MAX.to_string());
    assert!(serde_json::from_value::<pndr_api::SupplyPolicy>(policy_wire).unwrap() == policy);
    for replacement in [
        "340282366920938463463374607431768211455",
        "1.0",
        "true",
        "null",
        "\"340282366920938463463374607431768211456\"",
    ] {
        let bytes = serde_json::to_string(&command)
            .unwrap()
            .replace(&format!("\"{}\"", u128::MAX), replacement);
        assert!(serde_json::from_str::<Command>(&bytes).is_err());
    }
    let duplicate = serde_json::to_string(&command)
        .unwrap()
        .replace("\"amount\":", "\"amount\":\"1\",\"amount\":");
    assert!(serde_json::from_str::<Command>(&duplicate).is_err());
    let duplicate_policy = format!(
        r#"{{"policy":"lifetime_cap","cap":"1","cap":"{}"}}"#,
        u128::MAX
    );
    assert!(serde_json::from_str::<pndr_api::SupplyPolicy>(&duplicate_policy).is_err());
}

#[test]
fn unchanged_optional_fee_codec_keeps_unavailable_distinct_from_zero() {
    let item = pndr_api::ActivityItem {
        original_request_sha256_hex: None,
        activity_id: format!("incoming:{}", "12".repeat(32)),
        direction: pndr_api::ActivityDirection::Incoming,
        command_id: None,
        sender_identity: pndr_api::SenderIdentity::Unverified,
        transaction_id_hex: Some("34".repeat(32)),
        legs: vec![payment()],
        supply: None,
        contribution: None,
        reserve_only: false,
        fee: None,
        request_id: None,
        financial: pndr_api::FinancialState::Available,
        delivery: pndr_api::DeliveryState::Retrieved,
        protection: pndr_api::ProtectionState::NotEstablished,
        initial_protection: pndr_api::InitialProtection::NotEstablished,
        display: pndr_api::DisplayState::Available,
        freshness: pndr_api::Freshness::Current,
        verified_height: 3,
    };
    let mut wire = serde_json::to_value(&item).unwrap();
    assert!(item.valid());
    assert_eq!(wire["fee"], Value::Null);
    assert!(
        serde_json::from_value::<pndr_api::ActivityItem>(wire.clone())
            .unwrap()
            .fee
            .is_none()
    );
    for (text, expected) in [("0".to_string(), 0), (u64::MAX.to_string(), u64::MAX)] {
        wire["fee"] = json!(text);
        assert_eq!(
            serde_json::from_value::<pndr_api::ActivityItem>(wire.clone())
                .unwrap()
                .fee,
            Some(expected)
        );
    }
    for bad in [
        json!(0),
        json!(1.0),
        json!(true),
        json!("00"),
        json!("18446744073709551616"),
    ] {
        wire["fee"] = bad;
        assert!(serde_json::from_value::<pndr_api::ActivityItem>(wire.clone()).is_err());
    }
    wire.as_object_mut().unwrap().remove("fee");
    // Whether absent optional DATA is accepted or refused, it must never be zero.
    if let Ok(decoded) = serde_json::from_value::<pndr_api::ActivityItem>(wire) {
        assert!(decoded.fee.is_none());
    }
}
