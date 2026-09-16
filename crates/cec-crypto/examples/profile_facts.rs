fn main() {
    println!(
        "{}",
        serde_json::json!({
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
