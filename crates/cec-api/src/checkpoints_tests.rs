use super::*;

fn record(height: u64) -> Checkpoint {
    Checkpoint {
        height,
        block: Bytes::from_static(b"\0\xffx"),
        commit: Bytes::from_static(b"\n "),
        replay: Replay {
            state_hash: [0x11; 32],
            root: [0x22; 32],
            tree_size: 0x0102030405060708,
            engine_block_hash: [0x33; 32],
        },
    }
}
fn golden() -> Vec<u8> {
    // Independent literal format oracle: all big-endian words, including the
    // 32-byte header and 120-byte prefix; payload is deliberately not UTF-8.
    hex::decode(concat!(
        "43454343484b3100",
        "0100000100000000",
        "0000000000000000",
        "0000000000000000",
        "0102030405060708",
        "00000003",
        "00000002",
        "1111111111111111111111111111111111111111111111111111111111111111",
        "2222222222222222222222222222222222222222222222222222222222222222",
        "0102030405060708",
        "3333333333333333333333333333333333333333333333333333333333333333",
        "00ff78",
        "0a20"
    ))
    .unwrap()
}
#[test]
fn independent_binary_golden_and_strict_frame_boundaries() {
    let op = Operation::Get {
        height: 0x0102030405060708,
    };
    let expected = golden();
    assert_eq!(expected.len(), 32 + 120 + 3 + 2);
    assert_eq!(
        encode(op, Ok(Page::get(record(0x0102030405060708)))).unwrap(),
        expected
    );
    assert_eq!(
        decode(expected.clone().into(), op).unwrap().unwrap(),
        Page::get(record(0x0102030405060708))
    );
    for n in 0..expected.len() {
        assert!(
            decode(Bytes::copy_from_slice(&expected[..n]), op).is_err(),
            "truncation {n}"
        );
    }
    for offset in [0, 7, 8, 9, 10, 11, 12, 14, 15, 16, 24, 32, 40, 44] {
        let mut bad = expected.clone();
        bad[offset] ^= 0x80;
        assert!(decode(bad.into(), op).is_err(), "offset {offset}");
    }
    let mut trailing = expected.clone();
    trailing.push(0);
    assert!(decode(trailing.into(), op).is_err());
    for n in 1..=23 {
        let code = Code::try_from(n).unwrap();
        let bytes = encode(op, Err(code)).unwrap();
        assert_eq!(bytes.len(), 32);
        assert_eq!(decode(bytes.into(), op).unwrap(), Err(code));
    }
    for code in [0u16, 24, u16::MAX] {
        let mut bad = encode(op, Err(Code::Busy)).unwrap();
        bad[12..14].copy_from_slice(&code.to_be_bytes());
        assert!(decode(bad.into(), op).is_err());
    }
    assert!(
        decode(
            expected.into(),
            Operation::Stream {
                from_height: 1,
                limit: 1
            }
        )
        .is_err()
    );
}
#[test]
fn stream_counts_order_cursors_and_empty_distinctions() {
    let op = Operation::Stream {
        from_height: 7,
        limit: 2,
    };
    let page = Page {
        checkpoints: vec![record(7), record(8)],
        next_height: 9,
        tip_height: 10,
    };
    let encoded = encode(op, Ok(page)).unwrap();
    assert_eq!(encoded.len(), 32 + 2 * (120 + 5));
    let decoded = decode(encoded.clone().into(), op).unwrap().unwrap();
    assert_eq!(
        decoded
            .checkpoints
            .iter()
            .map(|r| r.height)
            .collect::<Vec<_>>(),
        [7, 8]
    );
    assert_eq!(decoded.checkpoints[0].block, decoded.checkpoints[1].block);
    for (next, tip, count) in [(8, 10, 2), (9, 7, 2), (7, 10, 0)] {
        let records = (0..count).map(|n| record(7 + n)).collect();
        assert!(
            encode(
                op,
                Ok(Page {
                    checkpoints: records,
                    next_height: next,
                    tip_height: tip
                })
            )
            .is_err()
        );
    }
    let empty = Page {
        checkpoints: vec![],
        next_height: 7,
        tip_height: 6,
    };
    assert!(
        decode(encode(op, Ok(empty)).unwrap().into(), op)
            .unwrap()
            .unwrap()
            .checkpoints
            .is_empty()
    );
    assert!(
        decode(
            encoded.into(),
            Operation::Stream {
                from_height: 7,
                limit: 1
            }
        )
        .is_err()
    );
    assert!(
        encode(
            Operation::Stream {
                from_height: u64::MAX,
                limit: 1
            },
            Ok(Page {
                checkpoints: vec![record(u64::MAX)],
                next_height: 0,
                tip_height: u64::MAX
            })
        )
        .is_err()
    );
}
#[test]
fn sole_media_type_and_explicit_old_response_refusal() {
    let mut headers = hyper::HeaderMap::new();
    assert_eq!(validate_response_headers(&headers), Err(Code::Malformed));
    for value in [
        "application/json",
        "Application/JSON; Charset=UTF-8",
        "application/octet-stream",
        "application/vnd.cec.checkpoints.v2+octet-stream",
        "application/vnd.cec.checkpoints.v1+octet-stream; charset=utf-8",
    ] {
        headers.insert("content-type", value.parse().unwrap());
        assert_eq!(validate_response_headers(&headers), Err(Code::Malformed));
    }
    headers.insert("content-type", MEDIA_TYPE.parse().unwrap());
    assert_eq!(validate_response_headers(&headers), Ok(()));
    headers.append("content-type", MEDIA_TYPE.parse().unwrap());
    assert_eq!(validate_response_headers(&headers), Err(Code::Malformed));
    headers.remove("content-type");
    headers.insert("content-type", MEDIA_TYPE.parse().unwrap());
    headers.insert("content-encoding", "gzip".parse().unwrap());
    assert_eq!(validate_response_headers(&headers), Err(Code::Malformed));
    headers.insert("content-encoding", "identity".parse().unwrap());
    assert_eq!(validate_response_headers(&headers), Ok(()));
    for raw in [
        br#"{"ok":true,"code":null,"data":{"height":7,"block_json_b64":"","commit_json_b64":""}}"#
            .as_slice(),
        br#"{"ok":false,"code":"BUSY","data":null}"#,
    ] {
        assert_eq!(
            decode_response(Bytes::copy_from_slice(raw), Operation::Get { height: 7 }).unwrap_err(),
            Code::Malformed
        );
    }
}
#[test]
fn current_error_frames_preserve_codes_for_invalid_operations() {
    for operation in [
        Operation::Get { height: 0 },
        Operation::Stream {
            from_height: 0,
            limit: 0,
        },
    ] {
        for code in [Code::NotFound, Code::Malformed] {
            let decoded =
                decode_response(encode(operation, Err(code)).unwrap().into(), operation).unwrap();
            assert_eq!(decoded.result, Err(code));
            assert_eq!(decoded.body_bytes, 32);
        }
    }
}
#[test]
fn exact_size_arithmetic_has_no_outer_json_reserve() {
    assert_eq!(
        checked_page_len(32, MAX_BLOCK, MAX_COMMIT),
        Ok(32 + 120 + MAX_BLOCK + MAX_COMMIT)
    );
    assert_eq!(checked_page_len(MAX_BODY - 120, 0, 0), Ok(MAX_BODY));
    assert_eq!(checked_page_len(MAX_BODY - 119, 0, 0), Err(Code::Busy));
    assert_eq!(checked_page_len(usize::MAX, 0, 0), Err(Code::Busy));
    for (block, commit) in [
        (MAX_BLOCK + 1, 0),
        (0, MAX_COMMIT + 1),
        (usize::MAX, 0),
        (0, usize::MAX),
    ] {
        assert_eq!(checked_page_len(32, block, commit), Err(Code::Busy));
    }
}
#[test]
fn exact_raw_file_bounds_and_one_over_remain_independent() {
    let operation = Operation::Get { height: 1 };
    for (block, commit) in [(MAX_BLOCK, 0), (0, MAX_COMMIT)] {
        let mut record = record(1);
        record.block = vec![0; block].into();
        record.commit = vec![0; commit].into();
        let bytes = encode(operation, Ok(Page::get(record))).unwrap();
        assert_eq!(bytes.len(), 32 + 120 + block + commit);
        let page = decode(bytes.into(), operation).unwrap().unwrap();
        assert_eq!(page.checkpoints[0].block.len(), block);
        assert_eq!(page.checkpoints[0].commit.len(), commit);
    }
    for (block, commit) in [(MAX_BLOCK + 1, 0), (0, MAX_COMMIT + 1)] {
        let mut r = record(1);
        r.block = vec![0; block].into();
        r.commit = vec![0; commit].into();
        assert_eq!(encode(operation, Ok(Page::get(r))), Err(Code::Busy));
    }
    for (offset, limit) in [(40, MAX_BLOCK), (44, MAX_COMMIT)] {
        let mut bytes = golden();
        bytes[offset..offset + 4].copy_from_slice(&u32::try_from(limit + 1).unwrap().to_be_bytes());
        assert!(
            decode(
                bytes.into(),
                Operation::Get {
                    height: 0x0102030405060708
                }
            )
            .is_err()
        );
    }
}

#[test]
fn final_binary_body_ceiling_is_exact() {
    let operation = Operation::Stream {
        from_height: 1,
        limit: 2,
    };
    let make = |extra| {
        let mut first = record(1);
        first.block = vec![0; 32 * 1024 * 1024].into();
        first.commit = Bytes::new();
        let mut second = record(2);
        second.block = vec![0; MAX_BODY - 32 - 240 - first.block.len() + extra].into();
        second.commit = Bytes::new();
        Page {
            checkpoints: vec![first, second],
            next_height: 3,
            tip_height: 2,
        }
    };
    let body = encode(operation, Ok(make(0))).unwrap();
    assert_eq!(body.len(), MAX_BODY);
    assert_eq!(
        decode(body.into(), operation)
            .unwrap()
            .unwrap()
            .checkpoints
            .len(),
        2
    );
    assert_eq!(encode(operation, Ok(make(1))), Err(Code::Busy));
}
