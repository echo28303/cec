//! Exact prospective child setup contract. Only predicate booleans are emitted.
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Serialize)]
pub(crate) struct OriginalSetupPredicates {
    pub prepare_kind: bool,
    pub required_change_draw: bool,
    pub internal_counter_one: bool,
    pub external_counter_two: bool,
    pub exactly_one_owned_input: bool,
    pub original_reservation_owned: bool,
    pub authenticated_input_unspent: bool,
    pub transaction_identity_present: bool,
    pub outbox_identity_present: bool,
    pub exact_request_payload: bool,
}
impl OriginalSetupPredicates {
    pub(crate) fn accepted(&self) -> bool {
        self.prepare_kind
            && self.required_change_draw
            && self.internal_counter_one
            && self.external_counter_two
            && self.exactly_one_owned_input
            && self.original_reservation_owned
            && self.authenticated_input_unspent
            && self.transaction_identity_present
            && self.outbox_identity_present
            && self.exact_request_payload
    }
}
fn hash_id(value: &Value) -> bool {
    value.as_str().is_some_and(|x| {
        x.len() == 64
            && x.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
pub(crate) fn counter_digest(value: u8, external: bool) -> String {
    let mut hash = Sha256::new();
    hash.update(if external {
        b"CEC-WALLET-EXTERNAL-COUNTER-v1\0".as_slice()
    } else {
        b"CEC-WALLET-INTERNAL-COUNTER-v1\0".as_slice()
    });
    let mut counter = [0u8; 11];
    counter[0] = value;
    hash.update(counter);
    hex::encode(hash.finalize())
}
pub(crate) fn original_setup_predicates(
    value: &Value,
    expected_payload: Option<&str>,
) -> OriginalSetupPredicates {
    OriginalSetupPredicates {
        prepare_kind: value["kind"] == "prepare",
        // Produced only after production inspection authenticates selected
        // input value, retained request, fee and change-index conservation.
        // Missing old DTOs fail closed; zero change requires a separate case.
        required_change_draw: value["ordinary_change_draw"].as_bool() == Some(true),
        internal_counter_one: value["internal_counter_digest"] == counter_digest(1, false),
        external_counter_two: value["external_counter_digest"] == counter_digest(2, true),
        exactly_one_owned_input: value["owned_input_count"].as_u64() == Some(1),
        original_reservation_owned: value["reservation_owned_count"].as_u64() == Some(1),
        authenticated_input_unspent: value["authenticated_spent_count"].as_u64() == Some(0),
        transaction_identity_present: hash_id(&value["transaction_id_hex"]),
        outbox_identity_present: hash_id(&value["outbox_sha256"]),
        exact_request_payload: expected_payload
            .is_none_or(|expected| value["payload_sha256"] == expected),
    }
}
