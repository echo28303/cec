//! Exact binary sizing/paging and original RPC DATA checks; no signer fixture.
use super::*;
use cec_api::checkpoints::{
    Checkpoint, HEADER_BYTES, MAX_BLOCK, MAX_BODY, MAX_COMMIT, Operation, Page, RECORD_BYTES,
    decode, encode,
};
use std::future::ready;

fn record(height: u64, tree_size: u64) -> cec_store::CheckpointRecord {
    cec_store::CheckpointRecord {
        native_input: None,
        validator_update: None,
        terminal_halt: None,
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
fn small_checkpoint(height: u64) -> Checkpoint {
    RawPair::from_rpc(height, br#"{"result":{}}"#, br#"{"result":{}}"#)
        .unwrap()
        .with_replay(&record(height, height))
}
// Actual raw buffers, sized within the independent per-file caps.
fn sized_checkpoint(height: u64, raw_bytes: usize) -> Checkpoint {
    let mut checkpoint = small_checkpoint(height);
    checkpoint.block = vec![b' '; raw_bytes.min(MAX_BLOCK)].into();
    checkpoint.commit = vec![b' '; raw_bytes.saturating_sub(MAX_BLOCK)].into();
    checkpoint
}

#[test]
fn checkpoint_current_frame_preserves_original_rpc_bytes_and_committed_metadata() {
    let block = b" \n{\"result\":{\"z\":1,\"a\":\"\\u0061\"}}\n";
    let commit = b"{\"result\": {}}  ";
    for height in [1, 9, 10, 999, u64::MAX] {
        for tree_size in [0, 1000, u64::MAX] {
            let checkpoint = RawPair::from_rpc(height, block, commit)
                .unwrap()
                .with_replay(&record(height, tree_size));
            let operation = Operation::Get { height };
            let bytes = encode(operation, Ok(Page::get(checkpoint.clone()))).unwrap();
            assert_eq!(
                bytes.len(),
                HEADER_BYTES + RECORD_BYTES + block.len() + commit.len()
            );
            let actual = decode(bytes.into(), operation)
                .unwrap()
                .unwrap()
                .checkpoints
                .remove(0);
            assert_eq!(actual, checkpoint);
            assert_eq!(actual.block.as_ref(), block);
            assert_eq!(actual.commit.as_ref(), commit);
            assert_eq!(actual.replay.state_hash, [3; 32]);
            assert_eq!(actual.replay.root, [4; 32]);
            assert_eq!(actual.replay.tree_size, tree_size);
            assert_eq!(actual.replay.engine_block_hash, [6; 32]);
        }
    }
}
#[test]
fn checkpoint_current_bounds_precede_rpc_validation() {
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
            br#"{"error":false,"result":{}}"#.as_slice(),
            valid.as_slice(),
            Code::NotFound,
        ),
    ] {
        assert_eq!(RawPair::from_rpc(1, block, commit).err(), Some(expected));
    }
    assert!(RawPair::from_rpc(1, br#"{"result":false}"#, br#"{"result":0}"#).is_ok());
    for (maximum, is_block) in [(MAX_BLOCK, true), (MAX_COMMIT, false)] {
        let raw = vec![b' '; maximum + 1];
        let pair = if is_block {
            RawPair::from_rpc(1, &raw, not_found)
        } else {
            RawPair::from_rpc(1, not_found, &raw)
        };
        assert_eq!(pair.err(), Some(Code::Busy));
        let pair = if is_block {
            RawPair::from_rpc(1, &raw[..maximum], valid)
        } else {
            RawPair::from_rpc(1, valid, &raw[..maximum])
        };
        assert_eq!(pair.err(), Some(Code::Malformed));
    }
}
#[tokio::test]
async fn checkpoint_page_preserves_bounds_tip_limit_and_checked_height() {
    let engine = Engine {
        address: "127.0.0.1:0".parse().unwrap(),
        max_response: 1,
        expected_chain_id: String::new(),
        expected_node_id: String::new(),
    };
    assert_eq!(engine.checkpoint_raw(0).await.err(), Some(Code::Malformed));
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
    let empty = checkpoint_page(3, 16, 2, |_| async { panic!("past tip") })
        .await
        .unwrap();
    assert!(empty.checkpoints.is_empty());
    assert_eq!((empty.next_height, empty.tip_height), (3, 2));
    let mut calls = Vec::new();
    let page = checkpoint_page(4, 2, 9, |height| {
        calls.push(height);
        ready(Ok(small_checkpoint(height)))
    })
    .await
    .unwrap();
    assert_eq!(calls, [4, 5]);
    assert_eq!((page.next_height, page.tip_height), (6, 9));
    assert_eq!(
        page.checkpoints,
        vec![small_checkpoint(4), small_checkpoint(5)]
    );
    assert_eq!(
        checkpoint_page(u64::MAX, 1, u64::MAX, |height| ready(Ok(small_checkpoint(
            height
        ))))
        .await,
        Err(Code::Malformed)
    );
}
#[tokio::test]
async fn checkpoint_page_exact_binary_limit_and_unconsumed_candidate() {
    let first = 32 * 1024 * 1024;
    let second = MAX_BODY - HEADER_BYTES - 2 * RECORD_BYTES - first;
    for over in [0, 1] {
        let mut calls = Vec::new();
        let page = checkpoint_page(1, 2, 2, |height| {
            calls.push(height);
            ready(Ok(sized_checkpoint(
                height,
                if height == 1 { first } else { second + over },
            )))
        })
        .await
        .unwrap();
        assert_eq!(calls, [1, 2]);
        assert_eq!(page.checkpoints.len(), if over == 0 { 2 } else { 1 });
        assert_eq!(page.next_height, if over == 0 { 3 } else { 2 });
        assert_eq!(page.tip_height, 2);
        let bytes = encode(
            Operation::Stream {
                from_height: 1,
                limit: 2,
            },
            Ok(page),
        )
        .unwrap();
        assert_eq!(
            bytes.len(),
            if over == 0 {
                MAX_BODY
            } else {
                HEADER_BYTES + RECORD_BYTES + first
            }
        );
    }
    // A structurally impossible first record is refused, never empty success.
    assert_eq!(
        checkpoint_page(1, 1, 1, |height| ready(Ok(sized_checkpoint(
            height,
            MAX_BLOCK + MAX_COMMIT + 1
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
        let result = checkpoint_page(1, 3, 3, |height| {
            calls.push(height);
            ready(if height == 1 {
                Ok(small_checkpoint(height))
            } else {
                Err(error)
            })
        })
        .await;
        assert_eq!(result, Err(error));
        assert_eq!(calls, [1, 2]);
    }
}

#[tokio::test]
async fn checkpoint_page_invalid_later_file_propagates_instead_of_partial_success() {
    let result = checkpoint_page(1, 2, 2, |height| {
        ready(Ok(if height == 1 {
            small_checkpoint(height)
        } else {
            sized_checkpoint(height, MAX_BLOCK + MAX_COMMIT + 1)
        }))
    })
    .await;
    assert_eq!(result, Err(Code::Busy));
}
