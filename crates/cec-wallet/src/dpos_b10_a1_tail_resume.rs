//! Resume only the unstarted commission tail after the original payment settled.
use super::resume::{private_file, window};
use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) async fn run() {
    let started = Instant::now();
    let root = PathBuf::from(std::env::var_os("CEC_B10_A1_AREA").unwrap());
    assert_eq!(root, Path::new(a1::RUN_ROOT));
    assert_eq!(root.canonicalize().unwrap(), root);
    let metadata = fs::symlink_metadata(&root).unwrap();
    assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(metadata.mode() & 0o777, 0o700);
    let permit_path = root.join("continuation-h22-01.json");
    let bytes = private_file(&permit_path, 8192);
    let expected: [u8; 32] = hex::decode(std::env::var("CEC_B10_A1_H22_PERMIT_SHA256").unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(<[u8; 32]>::from(Sha256::digest(&bytes)), expected);
    let permit: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(cec_core::cj::encode(&permit).unwrap() == bytes);
    assert_eq!(permit["schema"], "cec-dpos-b10-a1-h22-continuation-v1");
    assert_eq!(permit["run_root"], a1::RUN_ROOT);
    assert_eq!(permit["height"], 22);
    assert_eq!(permit["local_profile_hex"], hex::encode(a1::profile()));
    let source: [u8; 20] =
        hex::decode(std::env::var("CEC_B10_A1_CONTINUATION_SOURCE_COMMIT").unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    match std::env::var("CEC_B10_A1_H22_CORRECTION_SHA256") {
        Err(std::env::VarError::NotPresent) => {
            assert!(std::env::var_os("CEC_B10_A1_H22_CORRECTION_SEQUENCE").is_none());
            assert_eq!(permit["source_commit"], hex::encode(source));
        }
        Ok(expected_correction) => {
            let raw_sequence = std::env::var("CEC_B10_A1_H22_CORRECTION_SEQUENCE").unwrap();
            let sequence = raw_sequence.parse::<u8>().unwrap();
            assert!((1..=10).contains(&sequence));
            assert_eq!(raw_sequence, sequence.to_string());
            let correction_bytes = private_file(
                &root.join(format!("continuation-h22-01-correction-{sequence:02}.json")),
                8192,
            );
            assert_eq!(
                hex::encode(Sha256::digest(&correction_bytes)),
                expected_correction
            );
            let correction: Value = serde_json::from_slice(&correction_bytes).unwrap();
            assert!(cec_core::cj::encode(&correction).unwrap() == correction_bytes);
            assert_eq!(correction.as_object().unwrap().len(), 8);
            assert_eq!(
                correction["schema"],
                "cec-dpos-b10-a1-h22-continuation-correction-v1"
            );
            assert_eq!(correction["run_root"], a1::RUN_ROOT);
            assert_eq!(correction["permit_sha256"], hex::encode(expected));
            assert_eq!(
                correction["authority_source_commit"],
                permit["source_commit"]
            );
            assert_eq!(correction["executed_source_commit"], hex::encode(source));
            assert_eq!(correction["work_expires_unix"], permit["work_expires_unix"]);
            assert_eq!(correction["expires_unix"], permit["expires_unix"]);
            let pending = private_file(
                &root.join("driver-decisions/0024-request.json"),
                64 * 1024 * 1024,
            );
            assert_eq!(
                correction["pending_request_sha256"],
                hex::encode(Sha256::digest(&pending))
            );
        }
        _ => panic!("invalid H22 source correction"),
    }
    let original_bytes = private_file(&root.join("continuation-h10-01.json"), 8192);
    let original_sha: [u8; 32] = Sha256::digest(&original_bytes).into();
    assert_eq!(
        permit["original_h10_permit_sha256"],
        hex::encode(original_sha)
    );
    assert_eq!(
        permit["execution_reset_sha256"],
        std::env::var("CEC_B10_A1_EXECUTION_RESET_SHA256").unwrap()
    );
    let original: Value = serde_json::from_slice(&original_bytes).unwrap();
    let lease = signed::a1_effective_execution_permit(&root, &original, original_sha);
    for field in [
        "not_before_unix",
        "work_expires_unix",
        "expires_unix",
        "max_native_height",
        "max_fresh_work",
        "max_originals",
        "max_admission_markers",
        "max_handovers",
    ] {
        assert_eq!(permit[field], lease[field]);
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let remaining = window(&lease, now.as_secs());
    let budget = Duration::from_secs(remaining)
        .checked_sub(Duration::from_nanos(u64::from(now.subsec_nanos())))
        .unwrap();
    WORK_END.set(Instant::now() + budget).unwrap();
    for name in ["owner", "claimant"] {
        let m = fs::symlink_metadata(root.join(name)).unwrap();
        assert!(m.is_dir() && !m.file_type().is_symlink());
        assert_eq!(m.uid(), unsafe { libc::geteuid() });
        assert_eq!(m.mode() & 0o777, 0o700);
    }
    assert!(!root.join("RESULT.json").exists());
    let target_bytes = private_file(
        &root.join("requests/target.candidate"),
        cec_nam::operation::MAX_CANDIDATE,
    );
    let target = Candidate::decode(&target_bytes)
        .unwrap()
        .identity()
        .unwrap();
    assert_eq!(permit["target_tx_hex"], hex::encode(target));
    let target_receipt = private_file(&root.join("requests/target.receipt"), 2 * 1024 * 1024);
    assert_eq!(
        permit["target_receipt_sha256"],
        hex::encode(Sha256::digest(&target_receipt))
    );
    let helper = PathBuf::from(std::env::var_os("CEC_B10_A1_HELPER").unwrap());
    let producer = PathBuf::from(std::env::var_os("CEC_B10_A1_FIXTURE_BIN").unwrap());
    let material = cec_abci::cli::NamProfileFiles::load(&root.join("proof-profile")).unwrap();
    let trust = *material.trust();
    let authorization = private_file(&root.join("authorization.json"), 64 * 1024);
    assert_eq!(
        lease["authorization_sha256"],
        hex::encode(Sha256::digest(&authorization))
    );
    let authorization_value: Value = serde_json::from_slice(&authorization).unwrap();
    let address = |i: usize| {
        let address = authorization_value["nodes"][i]["api_address"]
            .as_str()
            .unwrap()
            .parse::<SocketAddr>()
            .unwrap();
        assert!(address.ip().is_loopback());
        address
    };
    let api = TcpListener::bind(address(0)).unwrap();
    let _proxy = TcpListener::bind(address(1)).unwrap();
    let init: Value = serde_json::from_slice(&private_file(
        &root.join("native-init-result.json"),
        64 * 1024,
    ))
    .unwrap();
    assert_eq!(permit["engine_genesis_sha256"], init["genesis_sha256"]);
    let engine = root.join("engine/config/genesis.json");
    let blocks = root.join("public/blocks");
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
    assert_eq!(state.height(), 22);
    assert_eq!(hex::encode(state.state_hash()), permit["state_hash_hex"]);
    assert_eq!(state.applied().len(), 1);
    assert_eq!(state.applied().get(&target).unwrap().0, 21);
    for writer in &writers {
        assert_eq!(writer.snapshot().unwrap().state_hash(), state.state_hash());
        let status = writer.financial_handover_status().unwrap();
        assert!(status.ready && status.lifetime_known_originals == 1);
    }
    // The A1 fixture retained the original opening in this protected intent,
    // never in a separate plaintext native-custody file. Its normal owning
    // opener authenticates the saved wallet before the producer can restore.
    let mut target_owner = caller::Caller::open(
        &root.join("claimant"),
        &genesis,
        workers(&root),
        1_800_000_000,
    );
    let retained_target = target_owner.lookup_transfer([6; 16]);
    assert!(retained_target.bytes == target_bytes);
    assert_eq!(retained_target.tx, target);
    assert_eq!(retained_target.openings().len(), 1);
    work_budget();
    let remaining = lifetime_work_deadline()
        .saturating_duration_since(Instant::now())
        .as_secs();
    assert!(remaining > 0);
    let driver = signed::Driver::with_a1_h22_continuation(
        &producer,
        &root.join("public"),
        &permit_path,
        expected,
        source,
        Duration::from_secs(remaining),
        &writers,
    );
    let mut h = A1History {
        current: Default::default(),
        inner: History {
            root: root.clone(),
            engine,
            helper,
            genesis: genesis.clone(),
            rpc,
            driver,
            writers,
        },
    };
    let mut caller =
        caller::Caller::open(&root.join("owner"), &genesis, workers(&root), 1_800_000_000);
    assert!(
        caller.wallet.store.dpos_plans().unwrap().is_empty(),
        "H22 first commission preparation must still be unstarted"
    );
    let mut owner = CurrentWallet {
        wallet: caller.wallet,
        view: caller.view,
        config: crate::cli::Config {
            wallet_dir: root.join("owner/wallet"),
            api_address: api.local_addr().unwrap(),
            native_observer: h.inner.helper.clone(),
            engine_genesis_file: h.inner.engine.clone(),
            history_cache: blocks,
            public_pages_v2: Some(root.join("owner/public-pages")),
        },
        genesis: genesis.clone(),
    };
    owner
        .advance_to_until(&NativeCrypto::new(), 21, None, lifetime_work_deadline())
        .unwrap();
    let pool = state
        .descriptor()
        .nam_genesis()
        .partition()
        .pools()
        .iter()
        .find(|p| {
            p.registration.financial_owner.bytes() == owner.wallet.nam_owner().unwrap().bytes()
        })
        .unwrap()
        .registration
        .pool;
    run_commission_tail(&mut h, &mut owner, pool, lifetime_work_deadline()).await;
    let final_state = h.inner.writers[0].snapshot().unwrap();
    for i in 0..4 {
        h.inner.reopen(i);
        assert_eq!(
            h.inner.writers[i].snapshot().unwrap().state_hash(),
            final_state.state_hash()
        );
    }
    h.inner.driver.finish();
    retain_json(
        &root.join("RESULT.json"),
        &json!({"status":"A1_FINANCIAL_TRACE_COMPLETED_REQUIRES_JOINED_AUDIT","F":final_state.height(),"target":hex::encode(target),"original_deadline":11,"target_settlement":21,"component_time_only":true,"resumed_from":22,"seconds":started.elapsed().as_secs_f64()}),
    );
}
