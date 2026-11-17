//! The same A1 original at its exact pre-financial H10 cut. This loader grants
//! no execution authority: the controller must supply a separately reviewed,
//! finite supplemental permit and its independent digest.
use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn private_file(path: &Path, maximum: usize) -> Vec<u8> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .expect("retained private file");
    let before = file.metadata().unwrap();
    assert!(before.is_file());
    assert_eq!(before.uid(), unsafe { libc::geteuid() });
    assert_eq!(before.mode() & 0o777, 0o600);
    assert_eq!(before.nlink(), 1);
    assert!(before.len() <= u64::try_from(maximum).unwrap());
    let mut bytes = Vec::with_capacity(usize::try_from(before.len()).unwrap());
    (&mut file)
        .take(u64::try_from(maximum).unwrap() + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    let after = file.metadata().unwrap();
    assert!(bytes.len() <= maximum);
    assert_eq!(u64::try_from(bytes.len()).unwrap(), before.len());
    assert_eq!(after.len(), before.len());
    assert_eq!(after.mtime_nsec(), before.mtime_nsec());
    assert_eq!(after.mtime(), before.mtime());
    assert_eq!(after.ctime_nsec(), before.ctime_nsec());
    assert_eq!(after.ctime(), before.ctime());
    bytes
}

pub(super) fn window(permit: &Value, now: u64) -> u64 {
    assert_eq!(permit["schema"], "cec-dpos-b10-a1-h10-continuation-v1");
    assert_eq!(permit["run_root"], a1::RUN_ROOT);
    let begin = permit["not_before_unix"].as_u64().unwrap();
    let work_end = permit["work_expires_unix"].as_u64().unwrap();
    let absolute_end = permit["expires_unix"].as_u64().unwrap();
    assert!(begin <= now && now < work_end);
    assert!((1..=1500).contains(&work_end.checked_sub(begin).unwrap()));
    assert_eq!(absolute_end.checked_sub(work_end), Some(300));
    work_end - now
}

#[test]
fn retained_h10_continuation_requires_a_separate_finite_window() {
    let selected = json!({"schema":"cec-dpos-b10-a1-h10-continuation-v1",
        "run_root":a1::RUN_ROOT,"not_before_unix":100,"work_expires_unix":1600,
        "expires_unix":1900});
    assert_eq!(window(&selected, 101), 1499);
    for (field, value) in [
        ("not_before_unix", 102),
        ("work_expires_unix", 101),
        ("work_expires_unix", 1601),
        ("expires_unix", 1901),
    ] {
        let mut invalid = selected.clone();
        invalid[field] = json!(value);
        assert!(std::panic::catch_unwind(|| window(&invalid, 101)).is_err());
    }
}

pub(super) async fn run() {
    let started = Instant::now();
    let root = PathBuf::from(std::env::var_os("CEC_B10_A1_AREA").unwrap());
    assert_eq!(root, Path::new(a1::RUN_ROOT));
    assert_eq!(root.canonicalize().unwrap(), root);
    let metadata = fs::symlink_metadata(&root).unwrap();
    assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(metadata.mode() & 0o777, 0o700);
    let permit_path = root.join("continuation-h10-01.json");
    let bytes = private_file(&permit_path, 64 * 1024);
    let expected_permit: [u8; 32] =
        hex::decode(std::env::var("CEC_B10_A1_CONTINUATION_PERMIT_SHA256").unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(<[u8; 32]>::from(Sha256::digest(&bytes)), expected_permit);
    let permit: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(cec_core::cj::encode(&permit).unwrap() == bytes);
    assert_eq!(permit["local_profile_hex"], hex::encode(a1::profile()));
    for (field, expected) in [
        ("height", 10u64),
        ("original_started_unix", 1794778327),
        ("original_work_expires_unix", 1794779827),
        ("original_expires_unix", 1794780127),
        ("max_native_height", 64),
        ("max_fresh_work", 2),
        ("max_originals", 12),
        ("max_admission_markers", 8),
        ("max_handovers", 8),
    ] {
        assert_eq!(permit[field], expected);
    }
    let original_execution = private_file(&root.join("EXECUTION-STARTED.json"), 64 * 1024);
    assert_eq!(
        permit["original_execution_sha256"],
        hex::encode(Sha256::digest(&original_execution))
    );
    let permit = signed::a1_effective_execution_permit(&root, &permit, expected_permit);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let remaining = window(&permit, now.as_secs());
    // Subtract the already elapsed fraction rather than rounding the supplemental
    // window up. The producer independently checks the absolute work deadline.
    let budget = Duration::from_secs(remaining)
        .checked_sub(Duration::from_nanos(u64::from(now.subsec_nanos())))
        .unwrap();
    WORK_END.set(Instant::now() + budget).unwrap();
    let executed_source: [u8; 20] =
        hex::decode(std::env::var("CEC_B10_A1_CONTINUATION_SOURCE_COMMIT").unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    match std::env::var("CEC_B10_A1_H10_CORRECTION_SHA256") {
        Err(std::env::VarError::NotPresent) => {
            assert!(std::env::var_os("CEC_B10_A1_H10_CORRECTION_SEQUENCE").is_none());
            assert_eq!(permit["source_commit"], hex::encode(executed_source));
        }
        Ok(expected) => {
            let sequence = match std::env::var("CEC_B10_A1_H10_CORRECTION_SEQUENCE") {
                Err(std::env::VarError::NotPresent) => 1u8,
                Ok(raw) => {
                    let sequence = raw.parse::<u8>().unwrap();
                    assert!((1..=10).contains(&sequence));
                    assert_eq!(raw, sequence.to_string());
                    sequence
                }
                _ => panic!("invalid H10 correction sequence"),
            };
            let correction_bytes = private_file(
                &root.join(format!("continuation-h10-01-correction-{sequence:02}.json")),
                8192,
            );
            assert_eq!(hex::encode(Sha256::digest(&correction_bytes)), expected);
            let correction: Value = serde_json::from_slice(&correction_bytes).unwrap();
            assert!(cec_core::cj::encode(&correction).unwrap() == correction_bytes);
            assert_eq!(correction.as_object().unwrap().len(), 8);
            assert_eq!(
                correction["schema"],
                "cec-dpos-b10-a1-h10-continuation-correction-v1"
            );
            assert_eq!(correction["run_root"], a1::RUN_ROOT);
            assert_eq!(correction["permit_sha256"], hex::encode(expected_permit));
            assert_eq!(
                correction["authority_source_commit"],
                permit["source_commit"]
            );
            assert_eq!(
                correction["executed_source_commit"],
                hex::encode(executed_source)
            );
            assert_eq!(correction["work_expires_unix"], permit["work_expires_unix"]);
            assert_eq!(correction["expires_unix"], permit["expires_unix"]);
            let pending = private_file(
                &root.join("driver-decisions/0011-request.json"),
                64 * 1024 * 1024,
            );
            assert_eq!(
                correction["pending_request_sha256"],
                hex::encode(Sha256::digest(&pending))
            );
        }
        _ => panic!("unsupported H10 correction selection"),
    }
    for absent in [
        "owner",
        "claimant",
        "custody/target-output.opening",
        "RESULT.json",
    ] {
        assert!(
            !root.join(absent).exists(),
            "exact pre-financial H10 cut required"
        );
    }
    for empty in ["requests", "controls"] {
        assert_eq!(fs::read_dir(root.join(empty)).unwrap().count(), 0);
    }
    let _ = workers(&root);
    let helper = PathBuf::from(std::env::var_os("CEC_B10_A1_HELPER").unwrap());
    let producer = PathBuf::from(std::env::var_os("CEC_B10_A1_FIXTURE_BIN").unwrap());
    let material = cec_abci::cli::NamProfileFiles::load(&root.join("proof-profile")).unwrap();
    let trust = *material.trust();
    let authorization = private_file(&root.join("authorization.json"), 64 * 1024);
    assert_eq!(
        permit["authorization_sha256"],
        hex::encode(Sha256::digest(&authorization))
    );
    let authorization_value: Value = serde_json::from_slice(&authorization).unwrap();
    let address = |i: usize| {
        let selected = authorization_value["nodes"][i]["api_address"]
            .as_str()
            .unwrap()
            .parse::<SocketAddr>()
            .unwrap();
        assert!(selected.ip().is_loopback());
        selected
    };
    // Rebind the original operational addresses. A conflict refuses rather
    // than rewriting the original authorization or selecting another context.
    let api = TcpListener::bind(address(0)).unwrap();
    let _proxy = TcpListener::bind(address(1)).unwrap();
    let init: Value = serde_json::from_slice(&private_file(
        &root.join("native-init-result.json"),
        64 * 1024,
    ))
    .unwrap();
    let engine = root.join("engine/config/genesis.json");
    let blocks = root.join("public/blocks");
    let engine_bytes = fs::read(&engine).unwrap();
    assert!(engine_bytes == fs::read(root.join("public/engine-genesis.json")).unwrap());
    assert_eq!(
        permit["engine_genesis_sha256"],
        hex::encode(Sha256::digest(&engine_bytes))
    );
    assert_eq!(permit["engine_genesis_sha256"], init["genesis_sha256"]);
    let observed: Value =
        serde_json::from_slice(&private_file(&root.join("observed-H10.json"), 64 * 1024)).unwrap();
    assert_eq!(observed["height"], 10);
    assert_eq!(permit["tip_block_hash_hex"], observed["block"]);
    let mut loaded = ApplicationGenesis::load_b10_retained_local(
        &helper,
        &engine,
        &blocks,
        id(&init["genesis_sha256"]),
        id(&authorization_value["config_hash_hex"]),
        material.artifacts(),
        &trust,
        &authorization,
        &root,
    )
    .unwrap();
    let rpc = signed::PublicRpc::new(blocks.clone());
    loaded
        .bind_b10_local_rpc(&engine, id(&init["genesis_sha256"]), &rpc.url())
        .unwrap();
    let replay = loaded.ledger().replay_history_verifier(&blocks).unwrap();
    let genesis = Arc::new(loaded);
    // These owning openers authenticate the complete original private history
    // and reconcile each original DB. Public replay cannot supply exclusions.
    let writers = (0..4)
        .map(|i| {
            Arc::new(
                DurableWriter::open_nam_with_limits_and_replay_history(
                    config(&root, i),
                    genesis.ledger().clone(),
                    limits(),
                    &replay,
                )
                .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let state = writers[0].snapshot().unwrap();
    assert_eq!(state.height(), 10);
    assert_eq!(state.state_hash(), id(&observed["state"]));
    for writer in &writers {
        assert_eq!(writer.snapshot().unwrap().state_hash(), state.state_hash());
        let status = writer.financial_handover_status().unwrap();
        assert!(status.ready && status.lifetime_known_originals == 0);
    }
    for height in [1, 5, 10] {
        let gate: Value = serde_json::from_slice(&private_file(
            &root.join(format!("basic-H{height}.json")),
            64 * 1024,
        ))
        .unwrap();
        assert_eq!(gate["height"], height);
        assert!(gate["elapsed_seconds"].as_f64().unwrap() < 180.0);
    }
    work_budget();
    let remaining = lifetime_work_deadline()
        .saturating_duration_since(Instant::now())
        .as_secs();
    assert!(remaining > 0);
    let driver = signed::Driver::with_a1_h10_continuation(
        &producer,
        &root.join("public"),
        &permit_path,
        expected_permit,
        executed_source,
        Duration::from_secs(remaining),
        &writers,
    );
    let h = A1History {
        current: Default::default(),
        inner: History {
            root: root.clone(),
            engine,
            helper,
            genesis,
            rpc,
            driver,
            writers,
        },
    };
    preflight(&h);
    let custody = root.join("custody");
    let metadata = fs::symlink_metadata(&custody).unwrap();
    assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(metadata.mode() & 0o777, 0o700);
    let seed = |name: &str| -> [u8; 32] {
        let bytes = zeroize::Zeroizing::new(private_file(&custody.join(name), 32));
        // A malformed seed must not appear in an unwrap's error formatting.
        assert_eq!(bytes.len(), 32);
        let mut seed = [0; 32];
        seed.copy_from_slice(&bytes);
        seed
    };
    work_budget();
    run_trace(
        h,
        seed("owner.seed"),
        SigningKey::from_bytes(&seed("finalizer.seed")),
        SigningKey::from_bytes(&seed("issuer.seed")),
        seed("target-owner.seed"),
        started,
        api,
    )
    .await;
}
