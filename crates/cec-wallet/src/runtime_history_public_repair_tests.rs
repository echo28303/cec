//! Real signed PUBLIC fixture only. This test opens no original wallet or
//! private retained run, starts no validator and obtains no financial authority.
use super::*;
use cec_api::http::{ServerResponse, serve_blocking_for_local_fault};
use sha2::{Digest, Sha256};
use std::{
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    sync::atomic::AtomicUsize,
};

fn scratch() -> PathBuf {
    let mut nonce = [0; 16];
    OsRng.try_fill_bytes(&mut nonce).unwrap();
    let path = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cec-s02-public-repair-{}", hex::encode(nonce)));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    path
}
fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
#[ignore = "genuine bounded public replay; set CEC_S02_PUBLIC_FIXTURE and CEC_S02_PUBLIC_HELPER"]
fn public_commit_repair_genuine_replay_and_persistent_refusals() {
    let fixture = PathBuf::from(std::env::var_os("CEC_S02_PUBLIC_FIXTURE").unwrap());
    let helper = PathBuf::from(std::env::var_os("CEC_S02_PUBLIC_HELPER").unwrap());
    let permit_bytes = fs::read(fixture.join("pndr-local-authorization.json")).unwrap();
    let permit: serde_json::Value = serde_json::from_slice(&permit_bytes).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(fs::read(&helper).unwrap())),
        permit["native_artifacts"]["observer_sha256_hex"]
            .as_str()
            .unwrap()
    );
    let profile = cec_abci::cli::NamProfileFiles::load(&fixture.join("profile")).unwrap();
    let engine = fixture.join("engine-genesis.json");
    let deadline = Instant::now() + Duration::from_secs(240);
    // This retained Wallet S01B fixture uses its narrowly bound S06-profile
    // loader, as NativeFixture::load_retained does. The generic CLI dispatcher
    // intentionally does not accept Wallet-specific authorization schemas.
    // Select the reviewed existing loader without changing any permit bytes,
    // helper pin, binding, deadline or production dispatch allowlist.
    assert_eq!(
        permit["schema_version"],
        "cec-wallet-w04-w05-s01b-local-network-authorization-v1"
    );
    let genesis = cec_abci::genesis::ApplicationGenesis::load_dpos_s06_local_with_cancel(
        &helper,
        &engine,
        cec_api::id(permit["engine_genesis_sha256_hex"].as_str().unwrap()).unwrap(),
        cec_api::id(permit["config_hash_hex"].as_str().unwrap()).unwrap(),
        profile.artifacts(),
        profile.trust(),
        &permit_bytes,
        Arc::new(AtomicBool::new(false)),
        deadline,
    )
    .unwrap();
    // A retained historical profile is replayed unchanged; no new chain or
    // reinterpretation of its signed time/epoch bindings is involved.
    let original = fixture.join("history");
    let genuine = cec_abci::observer::VerifiedReplay::replay_until(
        &genesis, &helper, &engine, &original, 2, deadline,
    )
    .unwrap();
    let expected = PublicRepairCheckpoint::from_replay(&genuine);
    let block = fs::read(original.join("block-1.json")).unwrap();
    let commit = fs::read(original.join("commit-1.json")).unwrap();
    let response_bytes = Arc::new(std::sync::Mutex::new((block.clone(), commit.clone())));
    let selected_response = response_bytes.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let server = serve_blocking_for_local_fault(
        "127.0.0.1:0".parse().unwrap(),
        4096,
        1,
        move |request, _| {
            let selected_response = selected_response.clone();
            let seen = seen.clone();
            async move {
                match request {
                    Request::StreamCheckpoints {
                        from_height: 1,
                        limit: 1,
                    } => {
                        seen.fetch_add(1, Ordering::SeqCst);
                        let (block, commit) = selected_response.lock().unwrap().clone();
                        ServerResponse::Checkpoints {
                            operation: cec_api::checkpoints::Operation::Stream {
                                from_height: 1,
                                limit: 1,
                            },
                            result: Ok(Page {
                                tip_height: 2,
                                next_height: 2,
                                checkpoints: vec![cec_api::checkpoints::Checkpoint {
                                    height: 1,
                                    block: block.into(),
                                    commit: commit.into(),
                                    // Deliberately unrelated downloader metadata cannot
                                    // substitute for the independent expected checkpoint.
                                    replay: cec_api::checkpoints::Replay {
                                        state_hash: [0; 32],
                                        root: [0; 32],
                                        tree_size: 0,
                                        engine_block_hash: [0; 32],
                                    },
                                }],
                            }),
                        }
                    }
                    _ => ServerResponse::Json(cec_api::Response::error(Code::Malformed)),
                }
            }
        },
    )
    .unwrap();
    let root = scratch();
    let make_cache = |name: &str| {
        let cache = root.join(name);
        fs::DirBuilder::new().mode(0o700).create(&cache).unwrap();
        // Exactly one missing public leaf; every other original byte retained.
        for name in ["block-1.json", "block-2.json", "commit-2.json"] {
            write(&cache.join(name), &fs::read(original.join(name)).unwrap());
        }
        for height in 1..=3 {
            let name = format!("validators-{height}.json");
            if original.join(&name).exists() {
                write(&cache.join(&name), &fs::read(original.join(name)).unwrap());
            }
        }
        HistoryConfig {
            address: server.address(),
            private_network: None,
            cache,
            request_timeout: Duration::from_secs(3),
        }
    };
    let repair = |config: &HistoryConfig, expected: &PublicRepairCheckpoint| {
        repair_missing_public_commit(
            config,
            &genesis,
            &helper,
            &engine,
            expected,
            1,
            Arc::new(AtomicBool::new(false)),
            deadline,
            None,
        )
    };
    let good = make_cache("good");
    let before = fs::metadata(good.cache.join("block-1.json")).unwrap();
    write(
        &good.cache.join("private-unknown.age"),
        b"opaque private evidence must be unchanged",
    );
    let result = repair(&good, &expected).ok().unwrap();
    assert_eq!(result.replay.native_tip(), genuine.native_tip());
    assert_eq!(
        result.replay.ledger().state_hash(),
        genuine.ledger().state_hash()
    );
    assert_eq!(
        (result.work.requests_attempted, result.work.files_written),
        (1, 2)
    );
    assert!(matches!(acquire(&good), Err(HistoryError::Busy)));
    drop(result);
    let after = fs::metadata(good.cache.join("block-1.json")).unwrap();
    assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
    assert_eq!(fs::read(good.cache.join("block-1.json")).unwrap(), block);
    assert_eq!(fs::read(good.cache.join("commit-1.json")).unwrap(), commit);
    assert_eq!(
        fs::read(good.cache.join("private-unknown.age")).unwrap(),
        b"opaque private evidence must be unchanged"
    );

    let bad = make_cache("invalid-signature");
    // Keep the genuine signed header and complete commit shape; corrupt one
    // real native signature, so JSON shape alone cannot establish refusal.
    let mut invalid: serde_json::Value = serde_json::from_slice(&commit).unwrap();
    let signature = invalid["signed_header"]["commit"]["signatures"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|value| value["signature"].as_str().is_some_and(|s| !s.is_empty()))
        .unwrap();
    let mut encoded = signature["signature"].as_str().unwrap().as_bytes().to_vec();
    encoded[0] = if encoded[0] == b'A' { b'B' } else { b'A' };
    signature["signature"] = String::from_utf8(encoded).unwrap().into();
    let invalid_commit = serde_json::to_vec(&invalid).unwrap();
    response_bytes.lock().unwrap().1 = invalid_commit.clone();
    let failure = repair(&bad, &expected).err().unwrap();
    assert_eq!(failure.error, HistoryError::Evidence);
    assert_eq!(failure.work.requests_attempted, 1);
    let retained_bad = fs::read(bad.cache.join("commit-1.json")).unwrap();
    assert_eq!(retained_bad, invalid_commit);
    // Reopen through a new config, no in-memory retry state. A corrected
    // network response cannot silently renew this failed automatic allowance.
    response_bytes.lock().unwrap().1 = commit.clone();
    let restarted = HistoryConfig {
        cache: bad.cache.clone(),
        ..good.clone()
    };
    assert_eq!(
        repair(&restarted, &expected)
            .err()
            .unwrap()
            .work
            .requests_attempted,
        0
    );
    assert_eq!(
        fs::read(bad.cache.join("commit-1.json")).unwrap(),
        retained_bad
    );
    let missing = make_cache("block-mismatch");
    response_bytes.lock().unwrap().0 = b"foreign block".to_vec();
    assert_eq!(
        repair(&missing, &expected)
            .err()
            .unwrap()
            .work
            .requests_attempted,
        1
    );
    assert!(!missing.cache.join("commit-1.json").exists());
    response_bytes.lock().unwrap().0 = block.clone();
    assert_eq!(
        repair(&missing, &expected)
            .err()
            .unwrap()
            .work
            .requests_attempted,
        0
    );

    let conflict = make_cache("conflict");
    write(&conflict.cache.join("commit-1.json"), b"malformed original");
    assert_eq!(
        repair(&conflict, &expected)
            .err()
            .unwrap()
            .work
            .requests_attempted,
        0
    );
    assert_eq!(
        fs::read(conflict.cache.join("commit-1.json")).unwrap(),
        b"malformed original"
    );
    let alias = make_cache("alias");
    std::os::unix::fs::symlink(root.join("outside"), alias.cache.join("commit-1.json")).unwrap();
    assert_eq!(
        repair(&alias, &expected)
            .err()
            .unwrap()
            .work
            .requests_attempted,
        0
    );
    assert!(
        fs::symlink_metadata(alias.cache.join("commit-1.json"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let hardlink = make_cache("hardlink");
    fs::hard_link(
        hardlink.cache.join("block-1.json"),
        root.join("block-alias"),
    )
    .unwrap();
    assert_eq!(
        repair(&hardlink, &expected)
            .err()
            .unwrap()
            .work
            .requests_attempted,
        0
    );
    let stale = make_cache("stale-context");
    let mut wrong = PublicRepairCheckpoint::from_replay(&genuine);
    wrong.context.config[0] ^= 1;
    assert_eq!(
        repair(&stale, &wrong)
            .err()
            .unwrap()
            .work
            .requests_attempted,
        0
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    drop(server);
    fs::remove_dir_all(root).unwrap();
}
