//! Ordinary library consumer: no cfg(test) wallet internals, custody or services.
#![cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]

use cec_nam::note::FieldBytes;
use cec_wallet::pregenesis_development::{
    AuthorityStatus, DevelopmentDescription, DevelopmentExpectations, DevelopmentFields,
    EnrollmentStatus, Error, MAX_ENCODED_BYTES,
};

// Independent wire specification: literal bytes and SHA256 calculated with
// Python struct.pack/hashlib, never the tested Rust encoder. These are public
// synthetic fields; destination 7 has no claimed known spending preimage.
const VECTOR_HEX: &str = concat!(
    "4345432d50524547454e455349532d444556454c4f504d454e542d4f4e4c5900",
    "0100",
    "01",
    "1111111111111111111111111111111111111111111111111111111111111111",
    "2222222222222222222222222222222222222222222222222222222222222222",
    "3333333333333333333333333333333333333333333333333333333333333333",
    "4444444444444444444444444444444444444444444444444444444444444444",
    "04030201",
    "5555555555555555555555555555555555555555555555555555555555555555",
    "01",
    "0700000000000000000000000000000000000000000000000000000000000000",
    "0100",
    "6666666666666666666666666666666666666666666666666666666666666666",
    "01",
    "7777777777777777777777777777777777777777777777777777777777777777",
    "01",
    "8888888888888888888888888888888888888888888888888888888888888888",
);
const COMMITMENT_HEX: &str = "ee82f0f6c9beb38c82160e99b2b44132a8584f3872fdda5c155162256cb82fc9";

fn destination(value: u8) -> FieldBytes {
    let mut bytes = [0; 32];
    bytes[0] = value;
    FieldBytes::new(bytes).unwrap()
}

// Chosen independently from the submitted vector, never populated by decode.
fn expected_fields() -> DevelopmentFields {
    DevelopmentFields {
        intended_launch: [0x11; 32],
        derivation_contract: [0x22; 32],
        synthetic_namespace: [0x33; 32],
        program: [0x44; 32],
        program_version: 0x01020304,
        terms: [0x55; 32],
        destination: destination(7),
        delivery_contract_version: 1,
        delivery_commitment: [0x66; 32],
        control_contract: [0x77; 32],
        participation: Some([0x88; 32]),
    }
}

#[test]
fn fixed_vector_roundtrip_matches_independent_development_expectations() {
    let wire = hex::decode(VECTOR_HEX).unwrap();
    assert_eq!(wire.len(), 332);
    let description = DevelopmentDescription::decode(&wire).unwrap();
    assert_eq!(description.encode(), wire);
    assert_eq!(description.fields(), &expected_fields());
    assert_eq!(hex::encode(description.commitment()), COMMITMENT_HEX);
    let expected = DevelopmentExpectations::new(expected_fields()).unwrap();
    let data = description.validate(&expected).unwrap();
    assert_eq!(data.description(), &description);
    assert_eq!(
        DevelopmentDescription::new(expected_fields())
            .unwrap()
            .encode(),
        wire
    );
}

#[test]
fn another_destination_and_explicit_absence_are_data_not_a_fixture_allowlist() {
    let mut input = expected_fields();
    input.destination = destination(19);
    input.participation = None;
    let wire = DevelopmentDescription::new(input).unwrap().encode();
    assert_eq!(wire.len(), 300);
    assert_eq!(wire[299], 0);
    let decoded = DevelopmentDescription::decode(&wire).unwrap();
    let mut independently_selected = expected_fields();
    independently_selected.destination = destination(19);
    independently_selected.participation = None;
    decoded
        .validate(&DevelopmentExpectations::new(independently_selected).unwrap())
        .unwrap();
    assert_eq!(decoded.encode(), wire);
    assert_eq!(
        decoded
            .validate(&DevelopmentExpectations::new(expected_fields()).unwrap())
            .unwrap_err(),
        Error::ExpectationsMismatch,
    );
    assert_ne!(hex::encode(decoded.commitment()), COMMITMENT_HEX);
}

#[test]
fn every_meaning_bearing_binding_is_compared_and_committed() {
    let expected = DevelopmentExpectations::new(expected_fields()).unwrap();
    let changes: &[fn(&mut DevelopmentFields)] = &[
        |f| f.intended_launch[0] ^= 1,
        |f| f.derivation_contract[0] ^= 1,
        |f| f.synthetic_namespace[0] ^= 1,
        |f| f.program[0] ^= 1,
        |f| f.program_version += 1,
        |f| f.terms[0] ^= 1,
        |f| f.destination = destination(8),
        |f| f.delivery_commitment[0] ^= 1,
        |f| f.control_contract[0] ^= 1,
        |f| f.participation = Some([0x89; 32]),
        |f| f.participation = None,
    ];
    for change in changes {
        let mut fields = expected_fields();
        change(&mut fields);
        let wire = DevelopmentDescription::new(fields).unwrap().encode();
        let altered = DevelopmentDescription::decode(&wire).unwrap();
        assert_eq!(
            altered.validate(&expected).unwrap_err(),
            Error::ExpectationsMismatch
        );
        assert_ne!(hex::encode(altered.commitment()), COMMITMENT_HEX);
    }
}

#[test]
fn purpose_versions_canonical_fields_and_closed_grammar_refuse() {
    let wire = hex::decode(VECTOR_HEX).unwrap();
    for (offset, value, error) in [
        (0, b'P', Error::UnsupportedPurpose), // foreign/permanent magic
        (34, 2, Error::UnsupportedPurpose),   // no permanent purpose
        (32, 2, Error::UnsupportedVersion),
        (33, 1, Error::UnsupportedVersion), // wrong u16 width/order
        (199, 2, Error::UnsupportedVersion), // destination format
        (232, 2, Error::UnsupportedVersion), // delivery contract version
        (266, 0, Error::UnsupportedVersion), // cannot waive control requirement
        (266, 2, Error::UnsupportedVersion),
        (299, 2, Error::Encoding), // unknown association tag/field
    ] {
        let mut altered = wire.clone();
        altered[offset] = value;
        assert_eq!(DevelopmentDescription::decode(&altered).unwrap_err(), error);
    }
    let mut noncanonical = wire.clone();
    noncanonical[200..232].fill(0xff); // >= Pasta Fp modulus; never reduced
    assert_eq!(
        DevelopmentDescription::decode(&noncanonical).unwrap_err(),
        Error::InvalidField
    );
    for (start, end) in [
        (35, 67),
        (67, 99),
        (99, 131),
        (131, 163),
        (163, 167),
        (167, 199),
        (200, 232),
        (234, 266),
        (267, 299),
        (300, 332),
    ] {
        let mut zero = wire.clone();
        zero[start..end].fill(0);
        assert_eq!(
            DevelopmentDescription::decode(&zero).unwrap_err(),
            Error::InvalidField
        );
    }
    let mut wrong_width = wire.clone();
    wrong_width.insert(163, 0); // no alternate integer encoding
    assert!(DevelopmentDescription::decode(&wrong_width).is_err());
    let mut fields = expected_fields();
    fields.delivery_contract_version = 2;
    assert_eq!(
        DevelopmentDescription::new(fields.clone()).unwrap_err(),
        Error::UnsupportedVersion
    );
    assert_eq!(
        DevelopmentExpectations::new(fields).unwrap_err(),
        Error::UnsupportedVersion
    );
}

#[test]
fn every_truncation_trailing_fields_and_real_encoded_cap_refuse() {
    let wire = hex::decode(VECTOR_HEX).unwrap();
    for end in 0..wire.len() {
        assert!(DevelopmentDescription::decode(&wire[..end]).is_err());
    }
    for size in [333, MAX_ENCODED_BYTES] {
        let mut trailing = wire.clone();
        trailing.resize(size, 0);
        assert_eq!(
            DevelopmentDescription::decode(&trailing).unwrap_err(),
            Error::Encoding
        );
    }
    assert_eq!(MAX_ENCODED_BYTES, 4096);
    let mut oversized = wire;
    oversized.resize(MAX_ENCODED_BYTES + 1, 0);
    assert_eq!(
        DevelopmentDescription::decode(&oversized).unwrap_err(),
        Error::Oversized
    );
    // The cap precedes even magic/version checks.
    oversized[0] = 0;
    assert_eq!(
        DevelopmentDescription::decode(&oversized).unwrap_err(),
        Error::Oversized
    );
}

#[test]
fn positive_data_is_non_enrollable_unestablished_and_debug_redacted() {
    let fields = expected_fields();
    let expected = DevelopmentExpectations::new(fields.clone()).unwrap();
    let description = DevelopmentDescription::decode(&hex::decode(VECTOR_HEX).unwrap()).unwrap();
    let data = description.validate(&expected).unwrap();
    assert_eq!(data.enrollment_status(), EnrollmentStatus::NonEnrollable);
    assert_eq!(data.control_status(), AuthorityStatus::Unestablished);
    assert_eq!(data.launch_status(), AuthorityStatus::Unestablished);
    assert_eq!(data.financial_status(), AuthorityStatus::Unestablished);
    assert_eq!(format!("{fields:?}"), "DevelopmentFields([REDACTED])");
    assert_eq!(
        format!("{description:?}"),
        "DevelopmentDescription([REDACTED])"
    );
    assert_eq!(
        format!("{expected:?}"),
        "DevelopmentExpectations([REDACTED])"
    );
    assert_eq!(format!("{data:?}"), "ConsistentDevelopmentData([REDACTED])");
    assert_eq!(
        Error::ExpectationsMismatch.to_string(),
        "independent development expectations differ"
    );
}
