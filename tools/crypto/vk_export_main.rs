use orchard::circuit::VerifyingKey;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, io::{Read, Write}};

include!("source_bindings.rs");

const CORE: [&str; 6] = [
    "genesis.bin", "payment.bin", "respend.bin", "merge.bin",
    "duplicate-nullifier.bin", "roundtrip.json",
];

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 3, "usage: cec-vk-exporter vector-directory output-vk-file");
    let source_raw = include_bytes!("../source-manifest.json");
    let source: serde_json::Value = serde_json::from_slice(source_raw).unwrap();
    assert_eq!(source["schema"], "cec-ironwood-vk-exporter-source-v1");
    assert_eq!(source["profile_name"], cec_crypto::PROFILE_NAME);
    // Hashes describe bytes included at compilation, not runtime rereads of files
    // which might have changed after the binary was built.
    let prepared = compiled_prepared_files();
    let runtime = compiled_runtime_inputs();
    assert_eq!(source["prepared_file_sha256"], serde_json::to_value(&prepared).unwrap(),
               "PREPARED_SOURCE_CHANGED_BEFORE_BUILD");
    assert_eq!(source["runtime_inputs_sha256"], serde_json::to_value(&runtime).unwrap(),
               "RUNTIME_SOURCE_CHANGED_BEFORE_BUILD");
    let lock_sha = hex::encode(Sha256::digest(include_bytes!("../Cargo.lock")));
    assert_eq!(source["cargo_lock_sha256"], lock_sha);

    let dir = std::path::Path::new(&args[1]);
    let vectors: BTreeMap<_, _> = CORE.into_iter().map(|name| {
        let path = dir.join(name);
        let file = std::fs::File::open(path).unwrap();
        let metadata = file.metadata().unwrap();
        assert!(metadata.is_file() && metadata.len() <= 65536, "PUBLIC_VECTOR_BOUND");
        let mut data = Vec::new();
        file.take(65537).read_to_end(&mut data).unwrap();
        assert!(data.len() <= 65536, "PUBLIC_VECTOR_BOUND");
        (name, data)
    }).collect();
    let meta: serde_json::Value = serde_json::from_slice(&vectors["roundtrip.json"]).unwrap();
    let array = |key: &str| -> [u8; 32] {
        hex::decode(meta[key].as_str().unwrap()).unwrap().try_into().unwrap()
    };
    let crypto = cec_crypto::NativeCrypto::new();
    let context = cec_crypto::PaymentContext {
        network_id: array("network_id"), config_hash: array("config_hash"),
        profile_id: array("profile_id"), fee: meta["fee"].as_u64().unwrap(),
    };
    let roots = [array("genesis_root"), array("payment_root"), array("respend_root")];
    // Same public runtime-produced vectors must verify with this exact additive
    // build. No private material is imported and no signer startup is bypassed.
    crypto.verify_genesis(&vectors["genesis.bin"], &array("boot_id"), 0,
                          meta["issued"].as_u64().unwrap()).unwrap();
    for name in ["payment.bin", "respend.bin", "merge.bin"] {
        crypto.verify_payment(&vectors[name], &context, &roots).unwrap();
    }
    let vk = VerifyingKey::build(cec_crypto::VERSION.circuit_version());
    let bytes = vk.cec_canonical_vk_v1();
    let public_vector_sha256: BTreeMap<_, _> = vectors.iter().map(|(name, data)|
        (*name, hex::encode(Sha256::digest(data)))).collect();
    let executable_sha256 = hex::encode(Sha256::digest(
        std::fs::read(std::env::current_exe().unwrap()).unwrap()));
    let mut output = std::fs::OpenOptions::new().write(true).create_new(true)
        .open(&args[2]).unwrap();
    output.write_all(&bytes).unwrap();
    output.sync_all().unwrap();
    println!("{}", serde_json::json!({
        "schema": "cec-native-vk-export-v1",
        "method": cec_crypto::VK_FINGERPRINT_METHOD,
        "sha256": hex::encode(Sha256::digest(&bytes)), "bytes": bytes.len(),
        "runtime_vectors_verified": 4,
        "circuit": format!("{:?}", cec_crypto::VERSION.circuit_version()),
        "bundle_selector": cec_crypto::BUNDLE_SELECTOR, "profile_name": cec_crypto::PROFILE_NAME,
        "value_pool": format!("{:?}", cec_crypto::VERSION.value_pool()),
        "note_version": format!("{:?}", cec_crypto::VERSION.note_version()),
        "public_vector_sha256": public_vector_sha256,
        "source_manifest_sha256": hex::encode(Sha256::digest(source_raw)),
        "exporter_cargo_lock_sha256": lock_sha,
        "executable_sha256": executable_sha256,
        "compiled_inputs_verified": true,
        "prepared_files": prepared.len(), "runtime_inputs": runtime.len(),
    }));
}
