//! This target also runs with ordinary (no candidate) features. It reads only
//! the explicitly designated S14 public vectors and uses the active native API.
use cec_crypto::{CryptoError, NativeCrypto, PaymentContext, unverified_anchor_hint};
use std::path::Path;

#[test]
fn active_parser_refuses_frozen_public_candidates() {
    let native = NativeCrypto::checked_new().expect("CHECKED_BASE_STARTUP");
    for name in ["vector-1.json", "vector-2.json"] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../artifacts/pndr-public-v1")
            .join(name);
        let v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).expect("PUBLIC_VECTOR_READ"))
                .expect("PUBLIC_VECTOR_JSON");
        let bytes = hex::decode(v["public_candidate_hex"].as_str().expect("PUBLIC_BYTES"))
            .expect("PUBLIC_HEX");
        let field = |name: &str| -> [u8; 32] {
            hex::decode(v[name].as_str().expect("PUBLIC_CONTEXT"))
                .expect("PUBLIC_CONTEXT_HEX")
                .try_into()
                .expect("PUBLIC_CONTEXT_LENGTH")
        };
        let context = PaymentContext {
            network_id: field("network_hex"),
            config_hash: field("config_hex"),
            profile_id: field("profile_hex"),
            fee: v["fee"].as_u64().expect("PUBLIC_FEE"),
        };
        assert!(matches!(
            unverified_anchor_hint(&bytes, &context),
            Err(CryptoError::Malformed("payment length"))
        ));
        assert!(matches!(
            native.verify_payment(&bytes, &context, &[field("trusted_root_hex")]),
            Err(CryptoError::Malformed("payment length"))
        ));
    }
}
