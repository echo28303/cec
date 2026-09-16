//! Direct wire-dispatch policy checks over a genuine initialized application.
//! The fixture becomes application-only before any direct checkpoint call.
use super::{dispatch, read_request};
use crate::{
    application::CecApplication,
    cli::{CliResult, NodeOptions, ProfileFiles},
    native::NativeProcess,
};
use cec_store::DurableWriter;
use prost::Message;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs::{self, OpenOptions},
    io::{Cursor, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};
use tendermint_proto::v0_38::abci::{
    request::Value as RequestValue, response::Value as ResponseValue, *,
};

fn read_json(path: &Path, limit: u64) -> CliResult<Value> {
    let meta = fs::symlink_metadata(path)?;
    assert!(meta.is_file() && meta.len() <= limit);
    assert_eq!(meta.permissions().mode() & 0o077, 0);
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn write_new(path: &Path, value: &Value) -> CliResult<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    fs::File::open(path.parent().expect("fixture parent"))?.sync_all()?;
    Ok(())
}

fn round_trip(app: &CecApplication, value: RequestValue, limit: usize) -> ResponseValue {
    let request = Request { value: Some(value) };
    let frame = request.encode_length_delimited_to_vec();
    let decoded = read_request(Cursor::new(frame), limit)
        .expect("bounded request frame")
        .expect("present request");
    let response = dispatch(app, decoded).expect("actual application dispatch");
    let frame = response.encode_length_delimited_to_vec();
    assert!(frame.len() <= limit);
    Response::decode_length_delimited(frame.as_slice())
        .expect("native response protobuf")
        .value
        .expect("present response")
}

fn disabled_methods(app: &CecApplication, writer: &DurableWriter, limit: usize) {
    let before = writer.committed_head().unwrap();
    let sequence = writer.status().unwrap().durable_sequence;
    match round_trip(
        app,
        RequestValue::ListSnapshots(RequestListSnapshots {}),
        limit,
    ) {
        ResponseValue::ListSnapshots(value) => assert!(value.snapshots.is_empty()),
        _ => panic!("wrong list-snapshots response variant"),
    }
    for request in [
        RequestLoadSnapshotChunk::default(),
        RequestLoadSnapshotChunk {
            height: before.height,
            format: 1,
            chunk: 0,
        },
        RequestLoadSnapshotChunk {
            height: u64::MAX,
            format: u32::MAX,
            chunk: u32::MAX,
        },
    ] {
        match round_trip(app, RequestValue::LoadSnapshotChunk(request), limit) {
            ResponseValue::LoadSnapshotChunk(value) => assert!(value.chunk.is_empty()),
            _ => panic!("wrong load-snapshot response variant"),
        }
    }
    for request in [
        RequestOfferSnapshot::default(),
        RequestOfferSnapshot {
            snapshot: Some(Snapshot {
                height: before.height,
                format: 1,
                chunks: 1,
                hash: vec![0x51; 32].into(),
                metadata: b"public synthetic snapshot metadata".to_vec().into(),
            }),
            app_hash: before.state_hash.to_vec().into(),
        },
    ] {
        match round_trip(app, RequestValue::OfferSnapshot(request), limit) {
            ResponseValue::OfferSnapshot(value) => {
                assert_eq!(value.result, response_offer_snapshot::Result::Reject as i32);
            }
            _ => panic!("wrong offer-snapshot response variant"),
        }
    }
    for request in [
        RequestApplySnapshotChunk::default(),
        RequestApplySnapshotChunk {
            index: 1,
            chunk: b"public synthetic untrusted snapshot chunk".to_vec().into(),
            sender: "synthetic-snapshot-peer".to_owned(),
        },
    ] {
        match round_trip(app, RequestValue::ApplySnapshotChunk(request), limit) {
            ResponseValue::ApplySnapshotChunk(value) => {
                assert_eq!(
                    value.result,
                    response_apply_snapshot_chunk::Result::Abort as i32
                );
                assert!(value.refetch_chunks.is_empty() && value.reject_senders.is_empty());
            }
            _ => panic!("wrong apply-snapshot response variant"),
        }
    }
    for request in [
        RequestExtendVote::default(),
        RequestExtendVote {
            height: i64::try_from(before.height).unwrap() + 1,
            hash: vec![0x52; 32].into(),
            txs: vec![b"public synthetic nonpayment bytes".to_vec().into()],
            ..Default::default()
        },
    ] {
        match round_trip(app, RequestValue::ExtendVote(request), limit) {
            ResponseValue::ExtendVote(value) => assert!(value.vote_extension.is_empty()),
            _ => panic!("wrong extend-vote response variant"),
        }
    }
    for extension in [Vec::new(), b"public synthetic extension".to_vec()] {
        let request = RequestVerifyVoteExtension {
            height: i64::try_from(before.height).unwrap() + 1,
            hash: vec![0x52; 32].into(),
            validator_address: vec![0x53; 20].into(),
            vote_extension: extension.into(),
        };
        match round_trip(app, RequestValue::VerifyVoteExtension(request), limit) {
            ResponseValue::VerifyVoteExtension(value) => {
                assert_eq!(
                    value.status,
                    response_verify_vote_extension::VerifyStatus::Reject as i32
                );
            }
            _ => panic!("wrong verify-extension response variant"),
        }
    }
    let after = writer.committed_head().unwrap();
    assert_eq!(after.height, before.height);
    assert_eq!(after.state_hash, before.state_hash);
    assert_eq!(after.root, before.root);
    assert_eq!(after.tree_size, before.tree_size);
    assert_eq!(after.history, before.history);
    assert_eq!(writer.status().unwrap().durable_sequence, sequence);
}

#[test]
#[ignore = "requires a fresh genuine lab fixture in CEC_ABCI_DISPATCH_RUN; keeps its application-only history"]
fn genuine_native_dispatch_disabled_features() -> CliResult<()> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let supplied =
        PathBuf::from(std::env::var_os("CEC_ABCI_DISPATCH_RUN").expect("explicit private fixture"));
    let run = supplied.canonicalize()?;
    assert_eq!(supplied, run, "fixture path must be absolute and canonical");
    assert!(run.starts_with(root.join(".local").canonicalize()?));
    assert_eq!(fs::metadata(&run)?.permissions().mode() & 0o077, 0);
    let sentinel = read_json(&run.join("RUN-SENTINEL.json"), 65536)?;
    let manifest = read_json(&run.join("manifest.json"), 4 * 1024 * 1024)?;
    let manifest_hash = hex::encode(Sha256::digest(fs::read(run.join("manifest.json"))?));
    assert_eq!(
        fs::read_to_string(run.join("manifest.sha256"))?.trim(),
        manifest_hash
    );
    assert_eq!(sentinel["schema"], "cec-lab-run-v0");
    assert_eq!(sentinel["canonical_path"], run.to_str().unwrap());
    assert_eq!(manifest["schema"], "cec-lab-manifest-v0");
    assert_eq!(manifest["run_id"], sentinel["run_id"]);
    assert_eq!(
        manifest["sentinel_sha256"],
        hex::encode(Sha256::digest(fs::read(run.join("RUN-SENTINEL.json"))?))
    );
    let processes = read_json(&run.join("processes.json"), 65536)?;
    assert_eq!(processes["manifest_sha256"], manifest_hash);
    assert_eq!(processes["run_id"], sentinel["run_id"]);
    assert!(
        processes["processes"].as_array().unwrap().is_empty(),
        "fixture must never have started any process"
    );
    let validators = manifest["validators"].as_array().unwrap();
    assert_eq!(validators.len(), 1);
    assert_eq!(validators[0]["operator_id"], "v000");
    // This durable marker precedes direct application mutations. The normal lab
    // driver refuses all future native launches for this fixture.
    write_new(
        &run.join("LOCAL-APP-TEST.json"),
        &json!({
            "schema":"cec-direct-abci-policy-test-v0", "run_id":sentinel["run_id"],
            "manifest_sha256":manifest_hash, "scope":"direct dispatch only; no native consensus or finality",
        }),
    )?;
    let helper = run.join("bin/cec-engine-observer");
    let genesis_file = run.join("engine-genesis.json");
    let expected_hash = manifest["engine_genesis_sha256"].as_str().unwrap();
    let options = NodeOptions::parse(
        [
            "--native-helper".to_owned(),
            helper.to_str().unwrap().to_owned(),
            "--genesis".to_owned(),
            genesis_file.to_str().unwrap().to_owned(),
            "--genesis-sha256".to_owned(),
            expected_hash.to_owned(),
            "--config-hash".to_owned(),
            manifest["config_hash_hex"].as_str().unwrap().to_owned(),
            "--store".to_owned(),
            run.join("validators/v000/cec-data")
                .to_str()
                .unwrap()
                .to_owned(),
            "--identity".to_owned(),
            run.join("validators/v000/identity")
                .to_str()
                .unwrap()
                .to_owned(),
        ]
        .into_iter(),
    )?;
    let profile = ProfileFiles::load(&run.join("profile"))?;
    let genesis = options.load_genesis(&profile)?;
    let writer = options.load_writer(&genesis, &profile)?;
    assert_eq!(writer.committed_head()?.height, 0);
    let app = CecApplication::new(Arc::clone(&writer), Arc::clone(&genesis))?;
    assert!(!app.handshake_observed());
    let limit = genesis.transport_frame_bytes();
    // Obtain the exact InitChain protobuf from the independently pinned helper,
    // rather than inventing an alternate native genesis encoding in this test.
    let mut native = NativeProcess::spawn(
        &helper,
        &[
            OsStr::new("--inspect-genesis"),
            OsStr::new("--genesis"),
            genesis_file.as_os_str(),
            OsStr::new("--genesis-sha256"),
            OsStr::new(expected_hash),
        ],
    )?;
    let contract: Value = native.line()?;
    native.finish()?;
    let request = RequestInitChain::decode(
        hex::decode(contract["request_init_chain_proto_hex"].as_str().unwrap())?.as_slice(),
    )
    .expect("pinned helper InitChain protobuf");
    assert!(!request.validators.is_empty());
    assert_eq!(
        request
            .consensus_params
            .as_ref()
            .unwrap()
            .abci
            .as_ref()
            .unwrap()
            .vote_extensions_enable_height,
        0
    );
    match round_trip(&app, RequestValue::InitChain(request), limit) {
        ResponseValue::InitChain(value) => {
            assert!(value.validators.is_empty() && value.consensus_params.is_none());
            assert_eq!(
                value.app_hash.as_ref(),
                genesis.ledger().state_hash().as_slice()
            );
        }
        _ => panic!("wrong InitChain response variant"),
    }
    assert!(app.handshake_observed());
    disabled_methods(&app, &writer, limit);
    for height in 1_i64..=2 {
        let before = writer.committed_head()?;
        let result = round_trip(
            &app,
            RequestValue::FinalizeBlock(RequestFinalizeBlock {
                height,
                hash: vec![u8::try_from(height).unwrap(); 32].into(),
                ..Default::default()
            }),
            limit,
        );
        let expected_app_hash = match result {
            ResponseValue::FinalizeBlock(value) => {
                assert!(value.validator_updates.is_empty());
                assert!(value.consensus_param_updates.is_none());
                assert!(value.tx_results.is_empty());
                value.app_hash
            }
            _ => panic!("wrong FinalizeBlock response variant"),
        };
        assert_eq!(writer.committed_head()?.height, before.height);
        match round_trip(&app, RequestValue::Commit(RequestCommit {}), limit) {
            ResponseValue::Commit(value) => assert_eq!(value.retain_height, 0),
            _ => panic!("wrong Commit response variant"),
        }
        let head = writer.committed_head()?;
        assert_eq!(head.height, u64::try_from(height).unwrap());
        assert_eq!(head.state_hash.as_slice(), expected_app_hash.as_ref());
        disabled_methods(&app, &writer, limit);
    }
    write_new(
        &run.join("evidence/direct-abci-policy.json"),
        &json!({
            "schema":"cec-direct-abci-policy-result-v0", "status":"PASS", "run_id":sentinel["run_id"],
            "manifest_sha256":manifest_hash, "mode":manifest["mode"],
            "scope":"genuine crypto/durable application, direct protobuf dispatch; no native engine or signed finality",
            "policy_rounds_at_heights":[0,1,2], "list_snapshots":"EMPTY", "load_snapshot_chunk":"EMPTY",
            "offer_snapshot":"REJECT", "apply_snapshot_chunk":"ABORT", "extend_vote":"EMPTY",
            "verify_vote_extension":"REJECT", "init_chain_validator_updates":0,
            "finalize_block_validator_updates":[0,0], "disabled_methods_changed_durable_sequence":false,
        }),
    )?;
    Ok(())
}
