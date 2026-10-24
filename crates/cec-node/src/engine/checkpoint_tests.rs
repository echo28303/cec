//! Focused exact-size and paging checks. All size oracles serialize actual
//! public Values; no network, signer state, or fabricated length is used.
use super::*;
use std::future::ready;

fn record(height: u64, tree_size: u64) -> cec_store::CheckpointRecord {
    cec_store::CheckpointRecord {
        height,
        time: None,
        input_hash: [1; 32],
        previous_hash: [2; 32],
        state_hash: [3; 32],
        root: [4; 32],
        history: [5; 32],
        tree_size,
        engine_block_hash: [6; 32],
        entries: vec![],
        committed: true,
    }
}

fn replay(record: &cec_store::CheckpointRecord) -> Value {
    json!({"state_hash_hex":hex::encode(record.state_hash),"root_hex":hex::encode(record.root),"tree_size":record.tree_size,"engine_block_hash_hex":hex::encode(record.engine_block_hash)})
}

fn assert_wire(height: u64, tree_size: u64, block: &[u8], commit: &[u8]) {
    let expected = json!({"height":height,"block_json_b64":cec_api::encode(block),"commit_json_b64":cec_api::encode(commit)});
    let checkpoint = Checkpoint::from_rpc(height, block, commit).unwrap();
    assert_eq!(
        checkpoint.encoded_len(),
        serde_json::to_vec(&expected).unwrap().len()
    );
    assert_eq!(checkpoint.raw.clone().into_json(), expected);
    let record = record(height, tree_size);
    let mut expected = expected;
    expected["replay"] = replay(&record);
    let checkpoint = checkpoint.with_replay(&record).unwrap();
    assert_eq!(
        checkpoint.encoded_len(),
        serde_json::to_vec(&expected).unwrap().len()
    );
    let actual = checkpoint.into_value();
    assert_eq!(actual, expected);
    assert_eq!(
        serde_json::to_vec(&actual).unwrap(),
        serde_json::to_vec(&expected).unwrap()
    );
    assert_eq!(
        actual.as_object().unwrap().len(),
        4,
        "no public size metadata"
    );
}

#[test]
fn checkpoint_tracked_lengths_match_serialization_and_original_wire() {
    let block = br#"{"result":{"block":{"height":"9","data":{"txs":[]}}}}"#;
    let commit = br#"{"error":null,"result":{"signed_header":{"commit":{"signatures":[]}}}}"#;
    for height in [1, 9, 10, 99, 100, 999, 1000, u64::MAX] {
        for tree_size in [0, 9, 10, 99, 100, 999, 1000, u64::MAX] {
            for block_padding in 0..3 {
                for commit_padding in 0..3 {
                    // Trailing JSON whitespace is retained byte-for-byte in the
                    // envelope and covers all three raw/base64 residue classes.
                    let mut block = block.to_vec();
                    block.resize(block.len() + block_padding, b' ');
                    let mut commit = commit.to_vec();
                    commit.resize(commit.len() + commit_padding, b'\n');
                    assert_wire(height, tree_size, &block, &commit);
                }
            }
        }
    }
    let block = serde_json::to_vec(
        &json!({"result":{"block":{"data":{"payload":"x".repeat(1024 * 1024)}}}}),
    )
    .unwrap();
    assert_wire(10, 1000, &block, commit);

    let checkpoint = Checkpoint::from_rpc(1, br#"{"result":{}}"#, br#"{"result":{}}"#)
        .unwrap()
        .with_replay(&record(1, 1))
        .unwrap();
    assert_eq!(
        checkpoint.with_replay(&record(1, 1)).err(),
        Some(Code::Malformed)
    );
}

#[test]
fn checkpoint_rpc_bound_and_validation_precedence_are_unchanged() {
    let valid = br#"{"result":{}}"#;
    let malformed = b"{";
    let not_found = br#"{"error":{"code":-1},"result":{}}"#;
    for (block, commit, expected) in [
        (malformed.as_slice(), not_found.as_slice(), Code::Malformed),
        (not_found.as_slice(), malformed.as_slice(), Code::NotFound),
        (
            br#"{"result":null}"#.as_slice(),
            malformed.as_slice(),
            Code::NotFound,
        ),
        (br#"{}"#.as_slice(), valid.as_slice(), Code::NotFound),
        (valid.as_slice(), malformed.as_slice(), Code::Malformed),
        (valid.as_slice(), not_found.as_slice(), Code::NotFound),
        (
            valid.as_slice(),
            br#"{"result":null}"#.as_slice(),
            Code::NotFound,
        ),
        (
            br#"{"error":false,"result":{}}"#.as_slice(),
            valid.as_slice(),
            Code::NotFound,
        ),
    ] {
        assert_eq!(Checkpoint::from_rpc(1, block, commit).err(), Some(expected));
    }
    // Preserve the original non-null result predicate, without requiring an
    // object or otherwise widening this optimization into RPC validation.
    assert_wire(1, 1, br#"{"result":false}"#, br#"{"result":0}"#);

    let raw = vec![b' '; MAX_BLOCK_COMMIT_BYTES + 1];
    assert_eq!(Checkpoint::from_rpc(1, &raw, b"").err(), Some(Code::Busy));
    assert_eq!(
        Checkpoint::from_rpc(1, &raw[..MAX_BLOCK_COMMIT_BYTES], b"").err(),
        Some(Code::Malformed)
    );
    // The combined raw-byte bound also precedes an otherwise earlier block
    // NOT_FOUND, because it is checked before either response is parsed.
    assert_eq!(
        Checkpoint::from_rpc(1, not_found, &raw).err(),
        Some(Code::Busy)
    );
}

fn small_checkpoint(height: u64) -> Checkpoint {
    Checkpoint::from_rpc(height, br#"{"result":{}}"#, br#"{"result":{}}"#)
        .unwrap()
        .with_replay(&record(height, height))
        .unwrap()
}

// The aggregator consumes already-created checkpoints. Construct schema-shaped
// synthetic payloads for its 64 MiB boundary without RPC or proof fixtures. The
// base64 strings are valid, and each stored length is independently serialized.
fn sized_checkpoint(height: u64, target: usize) -> Checkpoint {
    for tree_size in [1, 10, 100, 1000] {
        let mut value = json!({"height":height,"block_json_b64":"","commit_json_b64":"","replay":replay(&record(height, tree_size))});
        let overhead = serde_json::to_vec(&value).unwrap().len();
        if target >= overhead && (target - overhead) % 4 == 0 {
            value["block_json_b64"] = json!("A".repeat(target - overhead));
            let encoded_len = serde_json::to_vec(&value).unwrap().len();
            assert_eq!(encoded_len, target);
            let raw = cec_api::checkpoints::Checkpoint {
                height,
                block: vec![0; (target - overhead) / 4 * 3].into(),
                commit: Vec::new().into(),
                replay: Some(cec_api::checkpoints::Replay {
                    state_hash: [3; 32],
                    root: [4; 32],
                    tree_size,
                    engine_block_hash: [6; 32],
                }),
            };
            assert_eq!(raw.clone().into_json(), value);
            return Checkpoint { raw, encoded_len };
        }
    }
    panic!("target cannot fit checkpoint schema");
}

#[tokio::test]
async fn checkpoint_page_preserves_bounds_tip_limit_and_checked_height() {
    let engine = Engine {
        address: "127.0.0.1:0".parse().unwrap(),
        max_response: 1,
        expected_chain_id: String::new(),
        expected_node_id: String::new(),
    };
    let refused: Result<Value> = engine.checkpoint(0).await;
    assert_eq!(refused, Err(Code::Malformed));
    for (from, limit) in [(0, 1), (1, 0), (1, 17)] {
        let mut fetched = false;
        assert_eq!(
            checkpoint_page(from, limit, 100, |_| {
                fetched = true;
                ready(Ok(small_checkpoint(1)))
            })
            .await,
            Err(Code::Malformed)
        );
        assert!(!fetched);
    }
    let mut calls = Vec::new();
    let page = checkpoint_page(3, 16, 2, |height| {
        calls.push(height);
        ready(Ok(small_checkpoint(height)))
    })
    .await
    .unwrap();
    assert!(calls.is_empty());
    assert_eq!(
        page,
        json!({"checkpoints":[],"next_height":3,"tip_height":2})
    );

    let page = checkpoint_page(4, 2, 9, |height| {
        calls.push(height);
        ready(Ok(small_checkpoint(height)))
    })
    .await
    .unwrap();
    assert_eq!(calls, [4, 5]);
    assert_eq!(page["checkpoints"].as_array().unwrap().len(), 2);
    assert_eq!(page["next_height"], 6);
    assert_eq!(page["tip_height"], 9);
    assert_eq!(page["checkpoints"][0], small_checkpoint(4).into_value());
    assert_eq!(page["checkpoints"][1], small_checkpoint(5).into_value());

    calls.clear();
    let page = checkpoint_page(9, 16, 9, |height| {
        calls.push(height);
        ready(Ok(small_checkpoint(height)))
    })
    .await
    .unwrap();
    assert_eq!(calls, [9]);
    assert_eq!(page["next_height"], 10);
    assert_eq!(page["tip_height"], 9);
    assert_eq!(
        checkpoint_page(u64::MAX, 1, u64::MAX, |height| ready(Ok(small_checkpoint(
            height
        ))))
        .await,
        Err(Code::Malformed)
    );
}

#[tokio::test]
async fn checkpoint_page_exact_and_one_over_keep_unconsumed_next() {
    let maximum = MAX_CHECKPOINT_PAGE_BYTES - CHECKPOINT_METADATA_BYTES;
    let first_size = 512;
    let second_size = maximum - first_size - 2;
    let mut calls = Vec::new();
    let page = checkpoint_page(1, 2, 2, |height| {
        calls.push(height);
        ready(Ok(sized_checkpoint(
            height,
            if height == 1 { first_size } else { second_size },
        )))
    })
    .await
    .unwrap();
    assert_eq!(calls, [1, 2]);
    assert_eq!(page["checkpoints"].as_array().unwrap().len(), 2);
    assert_eq!(page["next_height"], 3);
    assert_eq!(page["tip_height"], 2);
    assert_eq!(
        page["checkpoints"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| serde_json::to_vec(value).unwrap().len() + 1)
            .sum::<usize>(),
        maximum
    );
    drop(page);

    calls.clear();
    let page = checkpoint_page(1, 2, 2, |height| {
        calls.push(height);
        ready(Ok(sized_checkpoint(
            height,
            if height == 1 {
                first_size
            } else {
                second_size + 1
            },
        )))
    })
    .await
    .unwrap();
    assert_eq!(calls, [1, 2]);
    assert_eq!(page["checkpoints"].as_array().unwrap().len(), 1);
    assert_eq!(page["checkpoints"][0]["height"], 1);
    assert_eq!(
        page["next_height"], 2,
        "overflowed entry remains unconsumed"
    );
    assert_eq!(page["tip_height"], 2);
    assert_eq!(
        checkpoint_page(1, 1, 1, |height| ready(Ok(sized_checkpoint(
            height, maximum
        ))))
        .await,
        Err(Code::Busy)
    );
}

#[tokio::test]
async fn checkpoint_page_fetch_errors_propagate_after_accepted_entries() {
    for error in [
        Code::Busy,
        Code::NotFound,
        Code::Malformed,
        Code::Unavailable,
    ] {
        let mut calls = Vec::new();
        let response = checkpoint_page(1, 3, 3, |height| {
            calls.push(height);
            ready(if height == 1 {
                Ok(small_checkpoint(height))
            } else {
                Err(error)
            })
        })
        .await;
        assert_eq!(response, Err(error));
        assert_eq!(calls, [1, 2], "fetch errors do not become partial success");
    }
}

#[tokio::test]
async fn raw_page_retains_lexical_bytes_and_legacy_admission_for_binary() {
    let block = b" \n{\"result\":{\"z\":1,\"a\":\"\\u0061\"}}\n";
    let commit = b"{\"result\": {}}  ";
    let fetch = |height| {
        ready(
            Checkpoint::from_rpc(height, block, commit)
                .and_then(|c| c.with_replay(&record(height, 3))),
        )
    };
    let raw = checkpoint_page_raw(1, 2, 3, fetch).await.unwrap();
    assert_eq!(raw.checkpoints[0].block.as_ref(), block);
    assert_eq!(raw.checkpoints[0].commit.as_ref(), commit);
    let binary = cec_api::checkpoints::encode(
        cec_api::checkpoints::Operation::Stream {
            from_height: 1,
            limit: 2,
        },
        Ok(raw),
    )
    .unwrap();
    assert_eq!(binary.len(), 32 + 2 * (120 + block.len() + commit.len()));
    let decoded = cec_api::checkpoints::decode(
        binary.into(),
        cec_api::checkpoints::Operation::Stream {
            from_height: 1,
            limit: 2,
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        decoded
            .into_json(cec_api::checkpoints::Operation::Stream {
                from_height: 1,
                limit: 2
            })
            .unwrap(),
        checkpoint_page(1, 2, 3, fetch).await.unwrap()
    );
    let maximum = MAX_CHECKPOINT_PAGE_BYTES - CHECKPOINT_METADATA_BYTES;
    for over in [0, 1] {
        let first = 512;
        let second = maximum - first - 2 + over;
        let raw = checkpoint_page_raw(1, 2, 2, |height| {
            ready(Ok(sized_checkpoint(
                height,
                if height == 1 { first } else { second },
            )))
        })
        .await
        .unwrap();
        assert_eq!(raw.checkpoints.len(), if over == 0 { 2 } else { 1 });
        assert_eq!(raw.next_height, if over == 0 { 3 } else { 2 });
        assert!(
            cec_api::checkpoints::encode(
                cec_api::checkpoints::Operation::Stream {
                    from_height: 1,
                    limit: 2
                },
                Ok(raw)
            )
            .unwrap()
            .len()
                <= MAX_CHECKPOINT_PAGE_BYTES
        );
    }
}
