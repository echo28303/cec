//! Exact signed native release plus genuine common CEC replay/evaluator paths.
//! Public workers only; no wallet or validator signing state is opened here.
use super::*;
use crate::observer::VerifiedReplay;
use sha2::{Digest, Sha256};
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};
#[test]
#[ignore = "fresh signed public S2 fixture and exact pinned observer required"]
fn genuine_signed_swap_full_paged_suffix_and_cache_reconstruction() {
    let root = PathBuf::from(std::env::var_os("CEC_S2_SIGNED_PUBLIC_ROOT").unwrap());
    let helper = PathBuf::from(std::env::var_os("CEC_S2_OBSERVER").unwrap());
    let engine = root.join("engine-genesis.json");
    let blocks = root.join("blocks");
    let metadata: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("cec-fixture.json")).unwrap()).unwrap();
    let engine_hash: Id = Sha256::digest(fs::read(&engine).unwrap()).into();
    let config: Id = hex::decode(metadata["config_hash_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let genesis = ApplicationGenesis::load(
        &helper,
        &engine,
        engine_hash,
        config,
        cec_crypto::ProfileArtifacts::embedded(),
    )
    .unwrap();
    let expected: Id = hex::decode(metadata["final_app_hash_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let oracle = VerifiedReplay::replay(&genesis, &helper, &engine, &blocks, 3).unwrap();
    assert_eq!(oracle.ledger().state_hash(), expected);
    assert_eq!(
        oracle.consensus_time(),
        Some(cec_core::block_context::ConsensusTime {
            seconds: 102,
            nanos: 123
        })
    );
    let basis = || ReplayBasis {
        selection_hash: [0; 32],
        public_record_hash: None,
        height: 0,
        app_hash: genesis.ledger().state_hash(),
        context: genesis.ledger().context(),
        genesis_hash: genesis.ledger().genesis_hash(),
    };
    let work = root.join(format!(
        "replay-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&work).unwrap();
    let directory = work.join("paged-prefix");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    let prefix = full_from_genesis(
        &genesis,
        &directory,
        &helper,
        &engine,
        &blocks,
        2,
        basis(),
        Arc::new(AtomicBool::new(false)),
        Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        None,
        None,
    )
    .unwrap();
    assert_eq!(prefix.swap_release_count(), 0);
    assert_eq!(
        prefix.consensus_time(),
        Some(cec_core::block_context::ConsensusTime {
            seconds: 101,
            nanos: 123
        })
    );
    let mut suffix = complete(
        &genesis,
        &directory,
        &helper,
        &engine,
        &blocks,
        3,
        prefix.basis,
        prefix.ledger,
        prefix.prefix,
        prefix.evidence,
        prefix.evidence_root,
        prefix.previous_app_hash,
        Arc::new(AtomicBool::new(false)),
        Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
    )
    .unwrap();
    assert_eq!(suffix.app_hash(), expected);
    assert_eq!(suffix.swap_release_count(), 1);
    let row = suffix.swap_release(0).unwrap();
    assert_eq!(row.height, 3);
    assert_eq!(row.index, 0);
    assert_eq!(row.first_position, genesis.ledger().tree_size());
    assert_eq!(row.branch, cec_crypto::swap::SwapBranch::Claim);
    assert_eq!(
        suffix.commitment(row.first_position).unwrap(),
        *oracle
            .ledger()
            .commitments()
            .get(row.first_position as usize)
            .unwrap()
    );
    assert_eq!(
        suffix.commitment(row.first_position + 1).unwrap(),
        *oracle
            .ledger()
            .commitments()
            .get(row.first_position as usize + 1)
            .unwrap()
    );
    assert!(suffix.swap_release(1).is_err());
    assert_eq!(suffix.consensus_time(), oracle.consensus_time());
    let cursor = suffix.authenticated_native_cursor().unwrap();
    assert_eq!(cursor.0, oracle.blocks()[2].block_hash);
    assert_eq!(cursor.1, oracle.blocks()[1].block_hash);
    let descriptor = PagedStateDescriptor::decode(&suffix.paged_descriptor).unwrap();
    let mut reopened = PagedLedger::open(
        &directory,
        genesis.ledger().descriptor().bytes(),
        &descriptor,
    )
    .unwrap();
    assert_eq!(reopened.swap_release_count(), 1);
    assert_eq!(reopened.swap_release(0).unwrap().lock, row.lock);
    assert_eq!(
        reopened.block_context(),
        cec_core::block_context::BlockContext {
            engine_hash: None,
            height: 3,
            time: oracle.consensus_time()
        }
    );
    drop(reopened);
    // Remove only this owned cache's directory reference, retaining every
    // original immutable page under a distinct fault-evidence directory.
    // Shared object aliases and the signed source remain unchanged.
    fs::rename(
        directory.join("swaps/objects"),
        directory.join("swap-objects-before-fault"),
    )
    .unwrap();
    match PagedLedger::open(
        &directory,
        genesis.ledger().descriptor().bytes(),
        &descriptor,
    ) {
        Ok(mut missing) => assert!(missing.swap_release(0).is_err()),
        Err(_) => (),
    }
    // Explicit cache repair uses this same from-genesis worker. Reconstruct into
    // fresh owned public storage; original cache/evidence bytes remain retained.
    let repair = work.join("reconstructed-cache");
    fs::DirBuilder::new().mode(0o700).create(&repair).unwrap();
    let mut rebuilt = full_from_genesis(
        &genesis,
        &repair,
        &helper,
        &engine,
        &blocks,
        3,
        basis(),
        Arc::new(AtomicBool::new(false)),
        Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        None,
        None,
    )
    .unwrap();
    assert_eq!(rebuilt.app_hash(), suffix.app_hash());
    assert_eq!(rebuilt.root(), suffix.root());
    assert_eq!(rebuilt.consensus_time(), suffix.consensus_time());
    assert_eq!(rebuilt.authenticated_native_cursor().unwrap(), cursor);
    assert_eq!(rebuilt.swap_release(0).unwrap().lock, row.lock);
    let rebuilt_descriptor = PagedStateDescriptor::decode(&rebuilt.paged_descriptor).unwrap();
    for (left, right) in rebuilt_descriptor
        .index_roots()
        .iter()
        .zip(descriptor.index_roots())
    {
        assert!(same_root_content(left, right).unwrap());
    }
    assert!(same_root_content(&rebuilt.evidence_root, &suffix.evidence_root).unwrap());
    println!(
        "S2_SIGNED_REPLAY_COMPONENT_PASS full=3 paged_prefix=2 suffix=1 missing_cache_rejected=1 cache_reconstruction=3 released_branches=1 exact_nanos=123 root_cursor=1"
    );
}

trait Cec18Required<T> {
    fn cec18_required(self, class: &'static str) -> T;
}
impl<T> Cec18Required<T> for Option<T> {
    fn cec18_required(self, class: &'static str) -> T {
        self.unwrap_or_else(|| panic!("{class}"))
    }
}
impl<T, E> Cec18Required<T> for Result<T, E> {
    fn cec18_required(self, class: &'static str) -> T {
        self.unwrap_or_else(|_| panic!("{class}"))
    }
}

// Retained native history join: pure public inputs, fresh paged output only.
// No private wallet/head, node API, signing key, network, or second full oracle.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Cec18JoinRequest {
    schema: String,
    engine_genesis_file: PathBuf,
    engine_genesis_sha256: String,
    observer_file: PathBuf,
    observer_sha256: String,
    config_hash_hex: String,
    full_oracle_file: PathBuf,
    full_oracle_sha256: String,
    blocks_directory: PathBuf,
    height: u64,
    expected_validators: u64,
    output_directory: PathBuf,
    wait_seconds: u64,
}
fn cec18_read(path: &std::path::Path, maximum: u64, executable: bool) -> Vec<u8> {
    use std::{
        io::Read,
        os::unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    };
    assert!(
        path.is_absolute() && fs::canonicalize(path).ok().as_deref() == Some(path),
        "CEC18_INPUT_PATH"
    );
    // Linux O_NOFOLLOW; immutable/public owner-local files only.
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(0x20000)
        .open(path)
        .cec18_required("CEC18_INPUT_OPEN");
    let before = file.metadata().cec18_required("CEC18_INPUT_METADATA");
    let owner = fs::metadata("/proc/self")
        .cec18_required("CEC18_OWNER")
        .uid();
    assert!(
        before.is_file()
            && before.uid() == owner
            && before.len() <= maximum
            && before.mode() & 0o077 == 0,
        "CEC18_INPUT_BOUND"
    );
    if executable {
        assert!(before.mode() & 0o777 == 0o500, "CEC18_EXECUTABLE_MODE");
    }
    let mut raw = Vec::new();
    file.by_ref()
        .take(maximum + 1)
        .read_to_end(&mut raw)
        .cec18_required("CEC18_INPUT_READ");
    let after = file.metadata().cec18_required("CEC18_INPUT_METADATA");
    let named = fs::symlink_metadata(path).cec18_required("CEC18_INPUT_METADATA");
    assert!(
        raw.len() as u64 == before.len()
            && before.ino() == after.ino()
            && before.dev() == after.dev()
            && before.len() == after.len()
            && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec()
            && named.ino() == before.ino()
            && named.dev() == before.dev()
            && !named.file_type().is_symlink(),
        "CEC18_INPUT_CHANGED"
    );
    assert!(
        !path.as_os_str().as_bytes().contains(&0),
        "CEC18_INPUT_PATH"
    );
    raw
}
fn cec18_sha(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}
fn cec18_id(text: &str) -> Id {
    let raw = hex::decode(text).cec18_required("CEC18_HASH_ENCODING");
    assert!(hex::encode(&raw) == text, "CEC18_HASH_ENCODING");
    raw.try_into().cec18_required("CEC18_HASH_LENGTH")
}
#[test]
#[ignore = "exact retained public native prefix/full oracle and fresh output request required"]
fn retained_native_full_oracle_paged_prefix_suffix_time_and_effects_join() {
    use std::{
        io::Write,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        time::Duration,
    };
    let request_path =
        PathBuf::from(std::env::var_os("CEC18_JOIN_REQUEST").cec18_required("CEC18_REQUEST"));
    let request_raw = cec18_read(&request_path, 64 * 1024, false);
    let request: Cec18JoinRequest =
        serde_json::from_slice(&request_raw).cec18_required("CEC18_REQUEST_SCHEMA");
    assert!(
        request.schema == "cec18-retained-prefix-join-v1"
            && (2..=4096).contains(&request.height)
            && (4..=9).contains(&request.expected_validators)
            && (1..=300).contains(&request.wait_seconds),
        "CEC18_REQUEST_BOUND"
    );
    let deadline = Instant::now() + Duration::from_secs(request.wait_seconds);
    let cancel = Arc::new(AtomicBool::new(false));
    let output = &request.output_directory;
    let parent = output.parent().cec18_required("CEC18_OUTPUT_PATH");
    assert!(
        output.is_absolute()
            && !output.exists()
            && fs::canonicalize(parent).ok().as_deref() == Some(parent),
        "CEC18_FRESH_OUTPUT_PATH"
    );
    let meta = fs::symlink_metadata(parent).cec18_required("CEC18_OUTPUT_PARENT");
    assert!(
        meta.is_dir()
            && meta.mode() & 0o777 == 0o700
            && meta.uid() == fs::metadata("/proc/self").unwrap().uid(),
        "CEC18_PRIVATE_OUTPUT_PARENT"
    );
    assert!(
        fs::symlink_metadata(output).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
        "CEC18_FRESH_OUTPUT_PATH"
    );
    let engine = cec18_read(&request.engine_genesis_file, 8 * 1024 * 1024, false);
    let helper = cec18_read(&request.observer_file, 512 * 1024 * 1024, true);
    let oracle_raw = cec18_read(&request.full_oracle_file, 1024 * 1024, false);
    assert!(
        cec18_sha(&engine) == request.engine_genesis_sha256
            && cec18_sha(&helper) == request.observer_sha256
            && cec18_sha(&oracle_raw) == request.full_oracle_sha256,
        "CEC18_INPUT_PIN"
    );
    drop(helper);
    let oracle: serde_json::Value =
        serde_json::from_slice(&oracle_raw).cec18_required("CEC18_ORACLE_ENCODING");
    let summary = &oracle["verified"];
    assert!(
        oracle["status"] == "PASS"
            && oracle["height"].as_u64() == Some(request.height)
            && oracle["validators"].as_u64() == Some(request.expected_validators)
            && summary["status"] == "VERIFIED_SIGNED_FULL_REPLAY"
            && summary["height"].as_u64() == Some(request.height)
            && summary["verified_blocks"].as_u64() == Some(request.height)
            && summary["engine_genesis_sha256"] == request.engine_genesis_sha256,
        "CEC18_ORACLE_SCOPE"
    );
    let commands = oracle["commands"]
        .as_array()
        .cec18_required("CEC18_ORACLE_COMMANDS");
    assert!(
        commands.len() as u64 == request.expected_validators,
        "CEC18_ORACLE_COMMAND_COUNT"
    );
    let capture_parent = request
        .blocks_directory
        .parent()
        .cec18_required("CEC18_CAPTURE_PATH");
    for (index, command) in commands.iter().enumerate() {
        let log = cec18_read(
            &capture_parent.join(format!("v{index:03}-observer.log")),
            1024 * 1024,
            false,
        );
        assert!(
            command["exit_code"] == 0 && command["log_sha256"] == cec18_sha(&log),
            "CEC18_ORACLE_LOG_PIN"
        );
        let value: serde_json::Value =
            serde_json::from_slice(&log).cec18_required("CEC18_ORACLE_LOG_ENCODING");
        assert!(&value == summary, "CEC18_ORACLE_NODE_AGREEMENT");
    }
    let mut files = Vec::new();
    let mut total = 0u64;
    let mut header_times = Vec::new();
    for height in 1..=request.height {
        for kind in ["block", "commit"] {
            let path = request
                .blocks_directory
                .join(format!("{kind}-{height}.json"));
            let raw = cec18_read(&path, 8 * 1024 * 1024, false);
            total = total
                .checked_add(raw.len() as u64)
                .cec18_required("CEC18_CAPTURE_BOUND");
            assert!(total <= 64 * 1024 * 1024, "CEC18_CAPTURE_BOUND");
            if kind == "block" {
                let value: serde_json::Value =
                    serde_json::from_slice(&raw).cec18_required("CEC18_BLOCK_ENCODING");
                let body = value.get("result").unwrap_or(&value);
                let timestamp: tendermint_proto::google::protobuf::Timestamp =
                    serde_json::from_value(body["block"]["header"]["time"].clone())
                        .cec18_required("CEC18_HEADER_TIME_ENCODING");
                let time = cec_core::block_context::ConsensusTime {
                    seconds: timestamp.seconds,
                    nanos: u32::try_from(timestamp.nanos).cec18_required("CEC18_HEADER_TIME_BOUND"),
                };
                assert!(time.validate().is_ok(), "CEC18_HEADER_TIME_BOUND");
                header_times.push(time);
            }
            files.push((height, kind, path, cec18_sha(&raw)));
        }
    }
    let genesis = ApplicationGenesis::load(
        &request.observer_file,
        &request.engine_genesis_file,
        cec18_id(&request.engine_genesis_sha256),
        cec18_id(&request.config_hash_hex),
        cec_crypto::ProfileArtifacts::embedded(),
    )
    .cec18_required("CEC18_GENESIS_AUTHENTICATION");
    assert!(
        genesis.ledger().descriptor().members().len() as u64 == request.expected_validators
            && genesis.ledger().descriptor().swaps_enabled(),
        "CEC18_GENESIS_SCOPE"
    );
    fs::DirBuilder::new()
        .mode(0o700)
        .create(output)
        .cec18_required("CEC18_OUTPUT_CREATE");
    let paged = output.join("paged");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&paged)
        .cec18_required("CEC18_OUTPUT_CREATE");
    let basis = ReplayBasis {
        selection_hash: [0; 32],
        public_record_hash: None,
        height: 0,
        app_hash: genesis.ledger().state_hash(),
        context: genesis.ledger().context(),
        genesis_hash: genesis.ledger().genesis_hash(),
    };
    let prefix = full_from_genesis(
        &genesis,
        &paged,
        &request.observer_file,
        &request.engine_genesis_file,
        &request.blocks_directory,
        request.height - 1,
        basis,
        cancel.clone(),
        deadline,
        None,
        None,
    )
    .cec18_required("CEC18_PAGED_PREFIX");
    let mut joined = complete(
        &genesis,
        &paged,
        &request.observer_file,
        &request.engine_genesis_file,
        &request.blocks_directory,
        request.height,
        prefix.basis,
        prefix.ledger,
        prefix.prefix,
        prefix.evidence,
        prefix.evidence_root,
        prefix.previous_app_hash,
        cancel.clone(),
        deadline,
    )
    .cec18_required("CEC18_SUFFIX");
    assert!(
        joined.app_hash()
            == cec18_id(
                summary["state_hash_hex"]
                    .as_str()
                    .cec18_required("CEC18_ORACLE_STATE")
            )
            && joined.root()
                == cec18_id(
                    summary["root_hex"]
                        .as_str()
                        .cec18_required("CEC18_ORACLE_ROOT")
                )
            && Some(joined.tree_size()) == summary["tree_size"].as_u64(),
        "CEC18_STATE_ROOT_EFFECT_EQUALITY"
    );
    let cursor = joined
        .authenticated_native_cursor()
        .cec18_required("CEC18_NATIVE_CURSOR");
    assert!(
        cursor.0
            == cec18_id(
                summary["native_tip_hex"]
                    .as_str()
                    .cec18_required("CEC18_ORACLE_TIP")
            ),
        "CEC18_ORACLE_NATIVE_TIP_EQUALITY"
    );
    assert!(
        joined.consensus_time() == header_times.last().copied(),
        "CEC18_AUTHENTICATED_HEADER_TIME_EQUALITY"
    );
    let mut evidence_hashes = Vec::new();
    for height in 1..=request.height {
        let evidence = evidence_at(&mut joined.evidence, &joined.evidence_root, height)
            .cec18_required("CEC18_AUTHENTICATED_EVIDENCE");
        assert!(
            evidence.consensus_time == Some(header_times[height as usize - 1]),
            "CEC18_HISTORY_TIME_EQUALITY"
        );
        for (kind, actual) in [
            ("block", evidence.block_file_sha256),
            ("commit", evidence.commit_file_sha256),
        ] {
            let (_, _, _, expected) = files
                .iter()
                .find(|(h, k, _, _)| *h == height && *k == kind)
                .cec18_required("CEC18_CAPTURE_COVERAGE");
            assert!(
                hex::encode(actual) == *expected,
                "CEC18_AUTHENTICATED_FILE_EQUALITY"
            );
            evidence_hashes.push(expected.clone());
        }
        if height == request.height - 1 {
            assert!(
                evidence.block_hash == cursor.1,
                "CEC18_AUTHENTICATED_PARENT_EQUALITY"
            );
        }
    }
    let descriptor =
        PagedStateDescriptor::decode(&joined.paged_descriptor).cec18_required("CEC18_DESCRIPTOR");
    let values: serde_json::Value = serde_json::from_slice(&descriptor.encode().unwrap())
        .cec18_required("CEC18_DESCRIPTOR_ENCODING");
    for (field, oracle_field) in [
        ("issued", "issued_atomic"),
        ("fees", "collected_fees_atomic"),
        ("spent_count", "spent_count"),
    ] {
        assert!(
            values[field] == summary[oracle_field],
            "CEC18_ACCOUNTING_EQUALITY"
        );
    }
    let mut reopened =
        PagedLedger::open(&paged, genesis.ledger().descriptor().bytes(), &descriptor)
            .cec18_required("CEC18_PUBLIC_REOPEN");
    assert!(
        reopened.state_hash() == joined.app_hash()
            && reopened.root() == joined.root()
            && reopened.tree_size() == joined.tree_size()
            && reopened.block_context().time == joined.consensus_time()
            && reopened.swap_release_count() == joined.swap_release_count(),
        "CEC18_PUBLIC_REOPEN_EQUALITY"
    );
    for index in 0..joined.swap_release_count() {
        let left = joined
            .swap_release(index)
            .cec18_required("CEC18_RELEASE_ROW");
        let right = reopened
            .swap_release(index)
            .cec18_required("CEC18_RELEASE_ROW");
        assert!(
            left.height == right.height
                && left.index == right.index
                && left.first_position == right.first_position
                && left.lock == right.lock
                && left.branch == right.branch
                && left.lock_id == right.lock_id
                && left.seal_id == right.seal_id,
            "CEC18_RELEASE_REOPEN_EQUALITY"
        );
        assert!(
            joined
                .swap_record(&left.lock_id)
                .cec18_required("CEC18_SWAP_RECORD")
                .map(|r| r.encode().cec18_required("CEC18_SWAP_RECORD_ENCODING"))
                == reopened
                    .swap_record(&left.lock_id)
                    .cec18_required("CEC18_SWAP_RECORD")
                    .map(|r| r.encode().cec18_required("CEC18_SWAP_RECORD_ENCODING")),
            "CEC18_SWAP_RECORD_REOPEN_EQUALITY"
        );
    }
    for (_, _, path, sha) in &files {
        assert!(
            cec18_sha(&cec18_read(path, 8 * 1024 * 1024, false)) == *sha,
            "CEC18_CAPTURE_CHANGED"
        );
    }
    assert!(
        cec18_sha(&cec18_read(&request.full_oracle_file, 1024 * 1024, false))
            == request.full_oracle_sha256
            && cec18_read(&request_path, 64 * 1024, false) == request_raw,
        "CEC18_REQUEST_OR_ORACLE_CHANGED"
    );
    crate::native::check_control(&cancel, deadline).cec18_required("CEC18_DEADLINE");
    let receipt = serde_json::json!({"schema":"cec18-retained-prefix-join-result-v1","status":"PASS","scope":"PUBLIC_RETAINED_NATIVE_HISTORY_NO_PRIVATE_WALLET_NO_NETWORK_NO_NEW_FINANCIAL_ATTEMPT","height":request.height,"validators":request.expected_validators,"request_sha256":cec18_sha(&request_raw),"engine_genesis_sha256":request.engine_genesis_sha256,"observer_sha256":request.observer_sha256,"full_oracle_sha256":request.full_oracle_sha256,"authenticated_evidence_files":files.len(),"authenticated_files_ordered_digest":cec18_sha(&serde_json::to_vec(&evidence_hashes).unwrap()),"state_hash_hex":hex::encode(joined.app_hash()),"root_hex":hex::encode(joined.root()),"native_tip_hex":hex::encode(cursor.0),"native_parent_hex":hex::encode(cursor.1),"exact_header_time_equal":true,"state_root_tree_effects_accounting_equal":true,"full_oracle_nodes_equal":true,"paged_reopen_equal":true,"all_history_file_hashes_equal":true,"paged_prefix_checkpoints":request.height-1,"suffix_checkpoints":1,"test_source_sha256":cec18_sha(include_bytes!("swap_replay_tests.rs"))});
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(output.join("join-result.json"))
        .cec18_required("CEC18_RESULT_CREATE");
    file.write_all(&serde_json::to_vec_pretty(&receipt).unwrap())
        .cec18_required("CEC18_RESULT_WRITE");
    file.sync_all().cec18_required("CEC18_RESULT_SYNC");
    fs::File::open(output)
        .unwrap()
        .sync_all()
        .cec18_required("CEC18_DIRECTORY_SYNC");
    println!(
        "CEC18_RETAINED_PREFIX_JOIN_PASS height={} validators={} files={} exact_time=1 state_effects_equal=1 reopened=1 no_private_wallet=1 native_network=0",
        request.height,
        request.expected_validators,
        files.len()
    );
}
