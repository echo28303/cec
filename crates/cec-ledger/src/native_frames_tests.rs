// Byte goldens are independently spelled; no production writer is used.
#[test]
fn replay_build_lock_requires_current_schema_protocol_and_engine_binding() {
    let original: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../../artifacts/abci-observer-lock.json"))
            .unwrap();
    serde_json::from_value::<BuildLock>(original.clone())
        .unwrap()
        .validate()
        .unwrap();
    let mut missing = original.clone();
    missing.as_object_mut().unwrap().remove("replay_protocol");
    assert!(serde_json::from_value::<BuildLock>(missing).is_err());
    for (key, value) in [
        ("schema", "cec-native-observer-build-v0"),
        ("replay_protocol", "cec-native-observer-v1"),
        ("engine_lock_sha256", "wrong"),
        ("status", "unverified"),
    ] {
        let mut bad = original.clone();
        bad[key] = value.into();
        assert!(matches!(
            serde_json::from_value::<BuildLock>(bad).unwrap().validate(),
            Err(NativeError::BinaryPin)
        ));
    }
}

fn output(raw: &[u8], tail: &str, wait: Duration) -> NativeProcess {
    let octal = raw.iter().map(|v| format!("\\{v:03o}")).collect::<String>();
    child(
        &format!("printf '{octal}'; {tail}"),
        Arc::new(AtomicBool::new(false)),
        wait,
    )
}
fn literal_block() -> Vec<u8> {
    hex::decode(
        "4345434f42533200020000000000001a000000027b7d000000030000000200ff000000000000000200ff",
    )
    .unwrap()
}
fn start(raw: &[u8]) -> Vec<u8> {
    let mut bytes = b"CECOBS2\0\x01\0\0\0".to_vec();
    bytes.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    bytes.extend_from_slice(raw);
    bytes
}
#[test]
fn independent_frame_golden_preserves_raw_order_empty_and_duplicates() {
    let mut process = output(&literal_block(), "exit 0", Duration::from_secs(2));
    let mut frame = process.frame(2).unwrap();
    let metadata: serde_json::Value = frame.metadata().unwrap();
    assert_eq!(metadata, serde_json::json!({}));
    let (entries, bytes) = frame.entries(3, 4).unwrap();
    assert_eq!(entries, [vec![0, 255], vec![], vec![0, 255]]);
    assert_eq!(bytes, 4);
    process.finish().unwrap();
    for (hex, expected) in [
        (
            "4345434f42533200020000000000000a000000027b7d00000000",
            Vec::<Vec<u8>>::new(),
        ),
        (
            "4345434f42533200020000000000000e000000027b7d0000000100000000",
            vec![vec![]],
        ),
    ] {
        let mut process = output(&hex::decode(hex).unwrap(), "exit 0", Duration::from_secs(2));
        let mut frame = process.frame(2).unwrap();
        let _: serde_json::Value = frame.metadata().unwrap();
        assert_eq!(frame.entries(1, 0).unwrap().0, expected);
        process.finish().unwrap();
    }
}
#[test]
fn frames_refuse_header_lengths_truncation_profile_bounds_and_metadata() {
    for offset in [0, 6, 8, 9, 10, 11] {
        let mut bad = literal_block();
        bad[offset] ^= 1;
        let mut process = output(&bad, "exit 0", Duration::from_secs(2));
        assert!(matches!(process.frame(2), Err(NativeError::Protocol)));
    }
    for length in 0..literal_block().len() {
        let raw = literal_block();
        let mut process = output(&raw[..length], "exit 0", Duration::from_secs(2));
        let result = (|| {
            let mut frame = process.frame(2)?;
            let _: serde_json::Value = frame.metadata()?;
            frame.entries(3, 4)
        })();
        assert!(result.is_err());
    }
    for (count, bytes) in [(2, 4), (3, 3)] {
        let mut process = output(&literal_block(), "exit 0", Duration::from_secs(2));
        let mut frame = process.frame(2).unwrap();
        let _: serde_json::Value = frame.metadata().unwrap();
        assert!(matches!(
            frame.entries(count, bytes),
            Err(NativeError::Limit)
        ));
    }
    for offset in [12, 16, 22, 26] {
        let mut bad = literal_block();
        bad[offset..offset + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        let mut process = output(&bad, "exit 0", Duration::from_secs(2));
        let result = (|| {
            let mut frame = process.frame(2)?;
            let _: serde_json::Value = frame.metadata()?;
            frame.entries(3, 4)
        })();
        assert!(result.is_err());
    }
    let mut bad = literal_block();
    bad[15] += 1;
    bad.push(0);
    let mut process = output(&bad, "exit 0", Duration::from_secs(2));
    let mut frame = process.frame(2).unwrap();
    let _: serde_json::Value = frame.metadata().unwrap();
    assert!(matches!(frame.entries(3, 4), Err(NativeError::Protocol)));
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Metadata {
        height: u64,
    }
    for raw in [
        b"{}".as_slice(),
        b"{\"height\":1,\"extra\":2}",
        b"{\"height\":1,\"height\":2}",
        b"{\"height\":1} {}",
        b"\xff",
    ] {
        let mut process = output(&start(raw), "exit 0", Duration::from_secs(2));
        assert!(matches!(
            process.frame_json::<Metadata>(1),
            Err(NativeError::Encoding(_))
        ));
    }
    let mut process = output(&start(b"{\"height\":1}"), "exit 0", Duration::from_secs(2));
    assert_eq!(process.frame_json::<Metadata>(1).unwrap().height, 1);
    process.finish().unwrap();
}
#[test]
fn frame_io_keeps_absolute_deadline_cancellation_eof_and_exit_ownership() {
    let complete = b"CECOBS2\0\x03\0\0\0\0\0\0\x02{}";
    for tail in [
        "exec sleep 30",
        "exec 1>&-; exec sleep 30",
        "printf x",
        "exit 7",
    ] {
        let mut process = output(complete, tail, Duration::from_millis(100));
        let pid = process.child.id();
        let _: serde_json::Value = process.frame_json(3).unwrap();
        assert!(process.finish().is_err());
        reaped(pid);
    }
    for raw in [b"CECOBS".as_slice(), &literal_block()[..29]] {
        let mut process = output(raw, "exec sleep 30", Duration::from_millis(80));
        let pid = process.child.id();
        let result = (|| {
            let mut frame = process.frame(2)?;
            let _: serde_json::Value = frame.metadata()?;
            frame.entries(3, 4)
        })();
        assert!(matches!(result, Err(NativeError::Timeout)));
        drop(process);
        reaped(pid);
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let mut process = child("exec sleep 30", cancel.clone(), Duration::from_secs(2));
    let pid = process.child.id();
    let worker = thread::spawn(move || {
        thread::sleep(Duration::from_millis(25));
        cancel.store(true, Ordering::Release);
    });
    assert!(matches!(process.frame(1), Err(NativeError::Cancelled)));
    drop(process);
    worker.join().unwrap();
    reaped(pid);
    let mut process = output(&start(b"{}"), "exit 0", Duration::from_secs(2));
    let pid = process.child.id();
    let _: serde_json::Value = process.frame_json(1).unwrap();
    assert!(matches!(
        process.frame_json::<serde_json::Value>(3),
        Err(NativeError::Incomplete)
    ));
    drop(process);
    reaped(pid);
}

#[test]
fn schema_looking_transaction_never_becomes_a_complete_frame() {
    let entry = br#"{"schema":"cec-native-observer-complete-v2","verified_height":99}"#;
    let mut raw =
        hex::decode("4345434f425332000200000000000000000000027b7d0000000100000000").unwrap();
    raw[12..16].copy_from_slice(&u32::try_from(14 + entry.len()).unwrap().to_be_bytes());
    raw[26..30].copy_from_slice(&u32::try_from(entry.len()).unwrap().to_be_bytes());
    raw.extend_from_slice(entry);
    let mut process = output(&raw, "exit 0", Duration::from_secs(2));
    let pid = process.child.id();
    let mut frame = process.frame(2).unwrap();
    let _: serde_json::Value = frame.metadata().unwrap();
    assert_eq!(
        frame.entries(1, entry.len()).unwrap().0,
        vec![entry.to_vec()]
    );
    assert!(matches!(
        process.frame_json::<serde_json::Value>(3),
        Err(NativeError::Incomplete)
    ));
    drop(process);
    reaped(pid);
}
