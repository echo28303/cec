//! Read-only regression over the original F1 public record and signed history.
use super::*;
use crate::{
    cli::NamProfileFiles,
    genesis::ApplicationGenesis,
    observer::{NativePrefix, VerifiedReplay},
};
use std::{
    io::Read,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

fn env_path(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).expect("explicit original F1 public input required"))
}
fn selected_id(text: &str) -> Hash {
    assert_eq!(text.len(), 64);
    let id: Hash = hex::decode(text).unwrap().try_into().unwrap();
    assert_eq!(hex::encode(id), text);
    id
}
fn read_input(path: &Path, mode: u32, limit: usize) -> Vec<u8> {
    let file = open_file(path, false, mode, limit as u64).unwrap();
    let mut raw = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut raw).unwrap();
    assert!(raw.len() <= limit);
    raw
}

#[test]
#[ignore = "read-only original F1 v7 object and independently pinned helper required; no fixture creation"]
fn retained_genuine_b06_keyed_prefix_roundtrip_and_refusals() {
    let deadline = Instant::now() + Duration::from_secs(60);
    let object = env_path("CEC_B06_F1_REPLAY_RECORD");
    let expected = selected_id(&std::env::var("CEC_B06_F1_REPLAY_RECORD_SHA256").unwrap());
    let raw = read_input(&object, 0o400, MAX_RECORD);
    assert_eq!(
        hash(&raw),
        expected,
        "original selected object pin before parsing"
    );
    let record: ReplayRecord = decode(&raw, MAX_RECORD).unwrap();
    record.validate().unwrap();
    assert_eq!(record.version, 7);
    assert_eq!(record.public_kind, 2);

    let native = Path::new(cec_core::pndr_dpos_b06_binding::RUN_ROOT).join("native");
    let authorization = read_input(
        &native.join("pndr-local-authorization.json"),
        0o600,
        MAX_RECORD,
    );
    let permit: serde_json::Value = serde_json::from_slice(&authorization).unwrap();
    assert_eq!(
        permit["schema_version"],
        cec_core::pndr_dpos_b06_binding::AUTHORIZATION_SCHEMA
    );
    let helper = env_path("CEC_B06_F1_HELPER");
    let metadata = fs::symlink_metadata(&helper).unwrap();
    assert!(metadata.is_file() && !metadata.file_type().is_symlink());
    assert_eq!(metadata.uid(), owner());
    assert_eq!(metadata.mode() & 0o222, 0);
    assert!(metadata.len() <= 256 * 1024 * 1024);
    assert_eq!(
        hash(&fs::read(&helper).unwrap()),
        selected_id(
            permit["native_artifacts"]["observer_sha256_hex"]
                .as_str()
                .unwrap()
        )
    );
    let profile = NamProfileFiles::load(&native.join("profile")).unwrap();
    let engine = native.join("engine-genesis.json");
    let genesis = ApplicationGenesis::load_dpos_b06_local_with_cancel(
        &helper,
        &engine,
        selected_id(permit["engine_genesis_sha256_hex"].as_str().unwrap()),
        selected_id(permit["config_hash_hex"].as_str().unwrap()),
        profile.artifacts(),
        profile.trust(),
        &authorization,
        Arc::new(AtomicBool::new(false)),
        deadline,
    )
    .unwrap();
    assert!(genesis.ledger().descriptor().dpos_b06_local());
    assert!(genesis.ledger().descriptor().network_admission_allowed());
    let replay = VerifiedReplay::replay_until(
        &genesis,
        &helper,
        &engine,
        &native.join("public/blocks"),
        record.height,
        deadline,
    )
    .unwrap();
    let retained = record.retained_data();
    let prefix = NativePrefix::from_retained(&retained, &genesis).unwrap();
    assert!(
        prefix == *replay.prefix(),
        "full signed prefix including all historical used keys"
    );
    assert_eq!(record.app_hash, replay.ledger().state_hash());
    let reopened: ReplayRecord =
        decode(&canonical(&record, MAX_RECORD).unwrap(), MAX_RECORD).unwrap();
    assert!(reopened == record);
    assert!(NativePrefix::from_retained(&reopened.retained_data(), &genesis).unwrap() == prefix);

    let mut missing = record.clone();
    missing.b06_keyed_prefix = None;
    assert_eq!(missing.validate(), Err(Error::Codec));
    assert!(NativePrefix::from_retained(&missing.retained_data(), &genesis).is_err());
    let mut historical = record.clone();
    historical.version = 6;
    assert_eq!(historical.validate(), Err(Error::Codec));
    let mut positional = record.clone();
    positional.current_powers.push(1);
    assert_eq!(positional.validate(), Err(Error::Codec));
    for (field, value) in [
        ("previous_validators", serde_json::json!([])),
        ("next_validators", serde_json::json!([])),
        ("rotation_used_keys_hex", serde_json::json!([])),
        ("genesis_sha256", serde_json::json!("00".repeat(32))),
        ("chain_id", serde_json::json!("crossed-original")),
    ] {
        let mut crossed = serde_json::to_value(&record).unwrap();
        crossed["b06_keyed_prefix"][field] = value;
        let crossed: ReplayRecord = serde_json::from_value(crossed).unwrap();
        assert_eq!(crossed.validate(), Err(Error::Codec), "{field}");
        assert!(NativePrefix::from_retained(&crossed.retained_data(), &genesis).is_err());
    }
    let mut crossed_context = record.retained_data();
    crossed_context.context.config[0] ^= 1;
    assert!(NativePrefix::from_retained(&crossed_context, &genesis).is_err());
    println!(
        "B06_KEYED_PREFIX_ROUNDTRIP_PASS height={} historical_v6_unchanged=true",
        record.height
    );
}
