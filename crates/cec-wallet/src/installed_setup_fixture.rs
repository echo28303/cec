//! Provisioning-only selector. It has no wallet, credential or Catalog input.

use crate::wallet_w04_w05_s01b_native::{self as base, NativeFixture};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
#[ignore = "explicit S13 installed desktop public-network provisioning only"]
fn prepare_empty_installation_network() {
    let route = cec_core::pndr_wallet_w06_s10_binding::ROUTES[0];
    let root = Path::new(route.root);
    crate::protected_worker::require_tmpfs(root).unwrap();
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
    assert!(!root.join("source").exists() && !root.join("native").exists());
    let installed = root.join("desktop");
    assert!(fs::read_dir(&installed).unwrap().next().is_none());
    let signer = std::env::var("CEC_S13_ADMISSION_PUBLIC_KEY").unwrap();
    let public_key: [u8; 32] = hex::decode(signer).unwrap().try_into().unwrap();
    ed25519_dalek::VerifyingKey::from_bytes(&public_key).unwrap();
    let clock = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let roles = base::selected_roles("cec-wallet-gui-s13-artifacts-v1");
    let fixture = NativeFixture::build_gui_s13(roles, public_key, clock);
    assert!(!root.join("source").exists());
    assert!(fs::read_dir(&installed).unwrap().next().is_none());
    let public = root.join("public-retained");
    let digest = |path: &Path| hex::encode(Sha256::digest(fs::read(path).unwrap()));
    let manifest = public.join("history/manifest.json");
    let history: Value = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    let tip = &history["checkpoints"][9]["replay"]["engine_block_hash_hex"];
    assert_eq!(history["archived_height"], 10);
    let selection = public.join("installation.json");
    base::save(
        &selection,
        &json!({
            "schema": "cec-isolated-linux-setup-installation-v1",
            "bootstrap_permit_sha256": digest(&public.join("pndr-local-authorization.json")),
            "history_manifest_sha256": digest(&manifest),
            "history_tip_hash": tip,
            "history_helper": fixture.roles["helper"],
            "admission_public_key": hex::encode(public_key),
            "clock_seconds": clock,
        }),
    );
    fs::set_permissions(selection, fs::Permissions::from_mode(0o400)).unwrap();
    let mut plan = b"PNDRW03STAGE\x01".to_vec();
    plan.push(1);
    for path in [root, &root.join("clock"), &fixture.roles["archive"].path] {
        base::path_blob(&mut plan, path);
    }
    plan.extend(hex::decode(&fixture.roles["archive"].sha256_hex).unwrap());
    plan.extend([1, 0]);
    base::write(&root.join("services.plan"), &plan);
}
