use sha2::{Digest, Sha256};

fn main() {
    let crypto_source_sha256: std::collections::BTreeMap<_, _> = [
        (
            "crates/cec-crypto/src/lib.rs",
            include_bytes!("../src/lib.rs").as_slice(),
        ),
        (
            "crates/cec-crypto/src/anchor_hint.rs",
            include_bytes!("../src/anchor_hint.rs").as_slice(),
        ),
        (
            "crates/cec-crypto/src/timings.rs",
            include_bytes!("../src/timings.rs").as_slice(),
        ),
        (
            "crates/cec-crypto/src/tree.rs",
            include_bytes!("../src/tree.rs").as_slice(),
        ),
        (
            "crates/cec-crypto/src/tree_pages.rs",
            include_bytes!("../src/tree_pages.rs").as_slice(),
        ),
        (
            "crates/cec-crypto/src/swap.rs",
            include_bytes!("../src/swap.rs").as_slice(),
        ),
        (
            "crates/cec-crypto/src/verification.rs",
            include_bytes!("../src/verification.rs").as_slice(),
        ),
        (
            "crates/cec-crypto/Cargo.toml",
            include_bytes!("../Cargo.toml").as_slice(),
        ),
        (
            "crates/cec-crypto/examples/profile_facts.rs",
            include_bytes!("profile_facts.rs").as_slice(),
        ),
    ]
    .into_iter()
    .map(|(name, bytes)| (name, hex::encode(Sha256::digest(bytes))))
    .collect();
    println!(
        "{}",
        serde_json::json!({
            "schema": "cec-native-profile-facts-v1",
            "crypto_source_sha256": crypto_source_sha256,
            "cargo_lock_sha256": hex::encode(Sha256::digest(include_bytes!("../../../Cargo.lock"))),
            "executable_sha256": hex::encode(Sha256::digest(std::fs::read(std::env::current_exe().unwrap()).unwrap())),
            "profile_name": cec_crypto::PROFILE_NAME,
            "profile_schema_version": cec_crypto::PROFILE_SCHEMA_VERSION,
            "lock_schema_version": cec_crypto::LOCK_SCHEMA_VERSION,
            "bundle_selector": cec_crypto::BUNDLE_SELECTOR,
            "value_pool": format!("{:?}", cec_crypto::VERSION.value_pool()),
            "protocol_version": format!("{:?}", cec_crypto::VERSION.protocol_version()),
            "note_version": format!("{:?}", cec_crypto::VERSION.note_version()),
            "circuit_version": format!("{:?}", cec_crypto::VERSION.circuit_version()),
            "payment_flags": cec_crypto::PAYMENT_FLAGS.to_byte(cec_crypto::VERSION)
                .expect("fixed Ironwood payment flags are representable"),
            "genesis_flags": cec_crypto::GENESIS_FLAGS.to_byte(cec_crypto::VERSION)
                .expect("fixed Ironwood genesis flags are representable"),
            "verification_key_fingerprint_method": cec_crypto::VK_FINGERPRINT_METHOD,
            "wire_revision": 0,
            "native_empty_root_hex": hex::encode(cec_crypto::Anchor::empty_tree().to_bytes()),
            "proof_length_bytes": cec_crypto::PROOF_BYTES,
            "tree_depth": cec_crypto::TREE_DEPTH,
            "actions_per_payment": cec_crypto::ACTIONS,
            "header_bytes": cec_crypto::HEADER_BYTES,
            "payment_bytes": cec_crypto::PAYMENT_BYTES,
            "genesis_bytes": cec_crypto::GENESIS_BYTES,
        })
    );
}
