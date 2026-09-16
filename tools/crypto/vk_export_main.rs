use orchard::circuit::{OrchardCircuitVersion,VerifyingKey};
use sha2::{Digest,Sha256};
fn main() {
    let args:Vec<_>=std::env::args().collect();
    assert_eq!(args.len(),3,"usage: cec-vk-exporter vector-directory output-vk-file");
    let dir=std::path::Path::new(&args[1]);
    let meta:serde_json::Value=serde_json::from_slice(&std::fs::read(dir.join("roundtrip.json")).unwrap()).unwrap();
    let array=|key:&str|-> [u8;32] {hex::decode(meta[key].as_str().unwrap()).unwrap().try_into().unwrap()};
    let crypto=cec_crypto::NativeCrypto::new();
    let context=cec_crypto::PaymentContext {network_id:array("network_id"),config_hash:array("config_hash"),profile_id:array("profile_id"),fee:meta["fee"].as_u64().unwrap()};
    let roots=[array("genesis_root"),array("payment_root"),array("respend_root")];
    // Same public runtime-produced vectors must verify with the exact additive
    // exporter build; no private material is imported here.
    crypto.verify_genesis(&std::fs::read(dir.join("genesis.bin")).unwrap(),&array("boot_id"),0,meta["issued"].as_u64().unwrap()).unwrap();
    crypto.verify_payment(&std::fs::read(dir.join("payment.bin")).unwrap(),&context,&roots).unwrap();
    crypto.verify_payment(&std::fs::read(dir.join("respend.bin")).unwrap(),&context,&roots).unwrap();
    crypto.verify_payment(&std::fs::read(dir.join("merge.bin")).unwrap(),&context,&roots).unwrap();
    let vk=VerifyingKey::build(OrchardCircuitVersion::FixedPostNu6_2);
    let bytes=vk.cec_canonical_vk_v1();
    std::fs::write(&args[2],&bytes).unwrap();
    println!("{}",serde_json::json!({"method":"sha256-cec-orchard-vk-canonical-v1","sha256":hex::encode(Sha256::digest(&bytes)),"bytes":bytes.len(),"runtime_vectors_verified":4,"circuit":"FixedPostNu6_2"}));
}
