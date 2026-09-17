use cec_core::{
    Error, cj,
    wire::{self, Context, Phase, Reader},
};
use proptest::prelude::*;
use serde_json::{Value, json};

fn id(hex: &Value) -> [u8; 32] {
    hex::decode(hex.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn independent_original_vectors() {
    let v: Value =
        serde_json::from_str(include_str!("../../../fixtures/outer-wire-vectors.json")).unwrap();
    for item in v["hash_vectors"].as_array().unwrap() {
        let fields = item["fields_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| hex::decode(x.as_str().unwrap()).unwrap())
            .collect::<Vec<_>>();
        let fields = fields.iter().map(Vec::as_slice).collect::<Vec<_>>();
        assert_eq!(
            wire::hash(item["tag"].as_str().unwrap(), &fields).unwrap(),
            id(&item["digest_hex"])
        );
    }
    let canonical = cj::encode(&v["canonical_json"]["input"]).unwrap();
    assert_eq!(
        hex::encode(&canonical),
        v["canonical_json"]["canonical_hex"].as_str().unwrap()
    );
    assert_eq!(
        wire::hash("BOOT", &[&canonical]).unwrap(),
        id(&v["canonical_json"]["digest_hex"])
    );
    let p = &v["public_inputs"];
    let context = Context {
        network: id(&p["network_hex"]),
        config: id(&p["config_hex"]),
        profile: id(&p["profile_hex"]),
    };
    assert_eq!(
        hex::encode(context.header(0)),
        v["header_zero_fee_hex"].as_str().unwrap()
    );
    for (phase, name) in [
        (Phase::Reserve, "reserve_vote_hex"),
        (Phase::Publish, "publish_vote_hex"),
    ] {
        assert_eq!(
            hex::encode(context.statement(phase, id(&p["transaction_id_hex"]))),
            v[name].as_str().unwrap()
        );
    }
}

#[test]
fn canonical_json_rejects_ambiguous_or_unbounded_input() {
    for raw in [
        "{\"a\":1,\"a\":2}",
        "{\"b\":{},\"a\":[]}",
        "{\"a\": 1}",
        "[1.0]",
        "1e0",
        "NaN",
        "-0",
        "01",
        "\"\\u0061\"",
        "\"\\u00e9\"",
        "9007199254740992",
        "{\"a\":{\"b\":1,\"b\":2}}",
    ] {
        assert!(cj::parse(raw.as_bytes(), 1024).is_err(), "accepted {raw}");
    }
    assert!(cj::parse(b"[]", 1).is_err());
    assert_eq!(
        cj::parse(b"9007199254740991", 64).unwrap(),
        json!(cj::MAX_INTEGER)
    );
    assert!(cj::exact_fields(&json!({"a":1,"extra":true}), &["a"]).is_err());
    assert_eq!(
        cj::encode(&json!("\0\x08\t\n\x0c\r\"\\\x7f")).unwrap(),
        b"\"\\u0000\\b\\t\\n\\f\\r\\\"\\\\\x7f\""
    );
    let deeply_nested = format!("{}0{}", "[".repeat(100), "]".repeat(100));
    assert!(cj::parse(deeply_nested.as_bytes(), 1024).is_err());
    for value in [
        "",
        "00",
        "01",
        "-1",
        "+1",
        " 1",
        "1.0",
        "18446744073709551616",
    ] {
        assert!(cj::decimal_amount(value, u64::MAX).is_err());
    }
}

#[test]
fn header_checks_all_context_and_truncation() {
    let context = Context {
        network: [1; 32],
        config: [2; 32],
        profile: [3; 32],
    };
    let bytes = context.header(7);
    let mut reader = Reader::new(&bytes, 115).unwrap();
    context.check_header(&mut reader, 7).unwrap();
    reader.finish().unwrap();
    for offset in [0, 2, 34, 66, 98, 106, 114] {
        let mut changed = bytes;
        changed[offset] ^= 8;
        assert!(
            context
                .check_header(&mut Reader::new(&changed, 115).unwrap(), 7)
                .is_err()
        );
    }
    for end in 0..115 {
        assert!(
            context
                .check_header(&mut Reader::new(&bytes[..end], 115).unwrap(), 7)
                .is_err()
        );
    }
    assert_eq!(
        Reader::new(&[0xff; 4], 4).unwrap().bytes(1024),
        Err(Error::LimitExceeded)
    );
    assert!(wire::hash("TX_ID", &[]).is_err());
    assert_ne!(
        wire::hash("TX-ID", &[]).unwrap(),
        wire::hash("TX-ID", &[b""]).unwrap()
    );
    assert_ne!(
        wire::hash("TX-ID", &[b"ab", b"c"]).unwrap(),
        wire::hash("TX-ID", &[b"a", b"bc"]).unwrap()
    );
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(proptest::test_runner::FileFailurePersistence::Direct(
            concat!(env!("CARGO_MANIFEST_DIR"), "/proptest-regressions/encoding.txt")
        ))),
        ..ProptestConfig::with_cases(256)
    })]
    #[test]
    fn canonical_ascii_roundtrip(s in "[\\x00-\\x7f]{0,200}", n in -(1i64<<52)..(1i64<<52)) {
        let value = json!({"a":s,"z":[true,false,null,n]});
        let bytes = cj::encode(&value).unwrap();
        prop_assert_eq!(cj::parse(&bytes, 4096).unwrap(), value);
    }
    #[test]
    fn hostile_frame_never_panics(raw in proptest::collection::vec(any::<u8>(),0..1024)) {
        let context=Context{network:[1;32],config:[2;32],profile:[3;32]};
        let _ = wire::Frame::decode(&raw, &context, 512);
    }
}
