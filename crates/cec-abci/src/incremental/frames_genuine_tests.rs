use super::*;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    time::Duration,
};

// Exercises the real native and common CEC constructors; no protected selection
// is minted by this unselected replay comparison.
#[test]
#[ignore = "owned signed public fixture and exact immutable observer pair required"]
fn genuine_v2_full_suffix_memory_and_paged_replay() {
    let fixture = PathBuf::from(std::env::var_os("CEC_PHASE3_SIGNED_PUBLIC_ROOT").unwrap());
    let helper = PathBuf::from(std::env::var_os("CEC_PHASE3_OBSERVER").unwrap());
    let engine = fixture.join("engine-genesis.json");
    let input = fixture.join("nine");
    let metadata: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.join("cec-fixture.json")).unwrap()).unwrap();
    let config = hex::decode(metadata["config_hash_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let expected: Id = hex::decode(metadata["final_state_hash_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let genesis = ApplicationGenesis::load(
        &helper,
        &engine,
        Sha256::digest(fs::read(&engine).unwrap()).into(),
        config,
        cec_crypto::ProfileArtifacts::embedded(),
    )
    .unwrap();
    if let Some(old) = std::env::var_os("CEC_PHASE3_OLD_OBSERVER") {
        let mut work = crate::native::VerifierPinWork::default();
        assert!(matches!(
            crate::native::NativeProcess::spawn_accounted(Path::new(&old), &[], None, &mut work),
            Err(crate::native::NativeError::BinaryPin)
        ));
        assert_eq!(work.files, 1);
        assert!(work.bytes > 0);
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local/efficiency-phase3/native-replay")
        .join(format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let root = root.canonicalize().unwrap();
    let suffix = root.join("suffix-only");
    fs::DirBuilder::new().mode(0o700).create(&suffix).unwrap();
    for kind in ["block", "commit"] {
        fs::copy(
            input.join(format!("{kind}-3.json")),
            suffix.join(format!("{kind}-3.json")),
        )
        .unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(120);
    let full =
        observer::VerifiedReplay::replay_until(&genesis, &helper, &engine, &input, 3, deadline)
            .unwrap();
    let prefix =
        observer::VerifiedReplay::replay_until(&genesis, &helper, &engine, &input, 2, deadline)
            .unwrap();
    let extended = prefix
        .qualification_extend_until(&genesis, &helper, &engine, &suffix, 3, deadline)
        .unwrap();
    assert_eq!(full.ledger().state_hash(), expected);
    assert_eq!(extended.ledger().state_hash(), expected);
    assert_eq!(
        serde_json::to_vec(full.blocks()).unwrap(),
        serde_json::to_vec(extended.blocks()).unwrap()
    );
    assert_eq!(
        serde_json::to_vec(full.prefix()).unwrap(),
        serde_json::to_vec(extended.prefix()).unwrap()
    );
    let basis = || ReplayBasis {
        selection_hash: [0; 32],
        public_record_hash: None,
        height: 0,
        app_hash: genesis.ledger().state_hash(),
        context: genesis.ledger().context(),
        genesis_hash: genesis.ledger().genesis_hash(),
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let paged_full_dir = root.join("paged-full");
    let paged_suffix_dir = root.join("paged-suffix");
    for directory in [&paged_full_dir, &paged_suffix_dir] {
        fs::DirBuilder::new().mode(0o700).create(directory).unwrap();
    }
    let mut paged_full = full_from_genesis(
        &genesis,
        &paged_full_dir,
        &helper,
        &engine,
        &input,
        3,
        basis(),
        cancel.clone(),
        deadline,
        None,
        None,
    )
    .unwrap();
    let prefix = full_from_genesis(
        &genesis,
        &paged_suffix_dir,
        &helper,
        &engine,
        &input,
        2,
        basis(),
        cancel.clone(),
        deadline,
        None,
        None,
    )
    .unwrap();
    let mut paged_suffix = complete(
        &genesis,
        &paged_suffix_dir,
        &helper,
        &engine,
        &suffix,
        3,
        prefix.basis,
        prefix.ledger,
        prefix.prefix,
        prefix.evidence,
        prefix.evidence_root,
        prefix.previous_app_hash,
        cancel,
        deadline,
    )
    .unwrap();
    for replay in [&mut paged_full, &mut paged_suffix] {
        assert_eq!(replay.app_hash(), expected);
        assert_eq!(replay.height(), 3);
        assert_eq!(replay.root(), full.ledger().root());
        assert_eq!(replay.tree_size(), full.ledger().tree_size());
        assert_eq!(
            serde_json::to_vec(&replay.prefix).unwrap(),
            serde_json::to_vec(full.prefix()).unwrap()
        );
        assert_eq!(replay.evidence_root.count(), 3);
        for block in full.blocks() {
            let observed =
                evidence_at(&mut replay.evidence, &replay.evidence_root, block.height).unwrap();
            assert_eq!(
                serde_json::to_vec(&observed).unwrap(),
                serde_json::to_vec(block).unwrap()
            );
        }
    }
    // Same ordered checkpoints yield exactly the same physical output as well.
    assert_eq!(paged_full.paged_descriptor, paged_suffix.paged_descriptor);
    // Evidence publication uses one generation for the full batch and two for
    // prefix + suffix. Only this existing batching generation differs.
    let mut full_evidence: serde_json::Value =
        serde_json::from_slice(&paged_full.block_evidence_descriptor).unwrap();
    let mut suffix_evidence: serde_json::Value =
        serde_json::from_slice(&paged_suffix.block_evidence_descriptor).unwrap();
    assert_eq!(
        full_evidence.as_object_mut().unwrap().remove("generation"),
        Some(1.into())
    );
    assert_eq!(
        suffix_evidence
            .as_object_mut()
            .unwrap()
            .remove("generation"),
        Some(2.into())
    );
    assert_eq!(full_evidence, suffix_evidence);
    let result = serde_json::json!({"schema":"cec-efficiency-phase3-native-replay-v1","status":"PASS","signed_heights":3,"full_memory":true,"suffix_memory":true,"full_paged":true,"suffix_paged":true,"suffix_old_files_absent":true,"state_hash_hex":hex::encode(expected),"helper_sha256":hex::encode(Sha256::digest(fs::read(&helper).unwrap())),"selection":"NOT_PERFORMED"});
    fs::write(
        root.join("results.json"),
        serde_json::to_vec_pretty(&result).unwrap(),
    )
    .unwrap();
    println!("retained native replay evidence {}", root.display());
}
