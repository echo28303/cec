use super::*;
use crate::codec::Record;
use sha2::{Digest, Sha256};
use std::os::unix::fs::DirBuilderExt;

fn directory() -> PathBuf {
    let parent =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/efficiency-phase2/guards");
    fs::create_dir_all(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    let path = parent.join(format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    path
}

// Independent copies of the frozen byte framing, not calls to the live encoder.
fn digest(domain: &[u8], fields: &[&[u8]]) -> Id {
    let mut h = Sha256::new();
    h.update(domain);
    for field in fields {
        h.update((field.len() as u64).to_le_bytes());
        h.update(field);
    }
    h.finalize().into()
}
fn records_bytes(records: &[Record]) -> Vec<u8> {
    let mut raw = vec![1];
    raw.extend((records.len() as u32).to_le_bytes());
    for record in records {
        raw.push(record.family);
        for field in [&record.key, &record.value] {
            raw.extend((field.len() as u32).to_le_bytes());
            raw.extend(field);
        }
    }
    raw
}
fn prepare(seq: u64, previous: Id, raw: &[u8]) -> (Vec<u8>, Id) {
    let hash = digest(b"CEC-GUARD-EVENT-1", &[&seq.to_le_bytes(), &previous, raw]);
    let mut body = vec![1];
    body.extend(seq.to_le_bytes());
    body.extend(previous);
    body.extend(hash);
    body.extend((raw.len() as u32).to_le_bytes());
    body.extend(raw);
    (body, hash)
}
fn commit(seq: u64, hash: Id) -> Vec<u8> {
    let mut body = vec![2];
    body.extend(seq.to_le_bytes());
    body.extend(hash);
    body
}
fn frame(body: &[u8]) -> Vec<u8> {
    let mut raw = (body.len() as u32).to_le_bytes().to_vec();
    raw.extend(body);
    raw.extend(digest(b"CEC-GUARD-FRAME-1", &[body]));
    raw
}

#[test]
fn shared_payload_live_bytes_and_independent_disk_replay() {
    let root = directory();
    let path = root.join("guard.bin");
    let mut guard = Guard::create(&path, [1; 32], [2; 32]).unwrap();
    let records = vec![
        Record::new("meta", b"first", vec![3; 65]),
        Record::new("tx", b"second", vec![4; 257]),
    ];
    let key = records[0].key.as_ptr();
    let value = records[0].value.as_ptr();
    let checked = CheckedRecords::new(records).unwrap();
    assert_eq!(checked.records()[0].key.as_ptr(), key);
    assert_eq!(checked.records()[0].value.as_ptr(), value);
    let raw = records_bytes(checked.records());
    assert_eq!(raw.len() as u64, checked.encoded_len());
    let (body, hash) = prepare(1, [0; 32], &raw);
    let mut expected = fs::read(&path).unwrap();
    expected.extend(frame(&body));
    codec::RECORD_DECODES.with(|n| n.set(0));
    let returned = guard.prepare(&checked).unwrap();
    assert_eq!(returned.hash, hash);
    for records in [&returned.records, &guard.pending.as_ref().unwrap().records] {
        assert!(std::ptr::eq(records.records(), checked.records()));
        assert_eq!(records.records()[0].value.as_ptr(), value);
    }
    assert_eq!(fs::read(&path).unwrap(), expected);
    assert!(matches!(
        guard.prepare(&checked),
        Err(StoreError::Integrity)
    ));
    assert_eq!(fs::read(&path).unwrap(), expected);
    guard.commit().unwrap();
    expected.extend(frame(&commit(1, hash)));
    assert!(std::ptr::eq(
        guard.batches[0].records.records(),
        checked.records()
    ));
    assert_eq!(
        guard.len().unwrap(),
        HEADER_LEN + checked.encoded_len() + 190
    );
    assert_eq!(fs::read(&path).unwrap(), expected);
    assert_eq!(codec::RECORD_DECODES.with(|n| n.get()), 0);
    // A second chained batch also shares its owner and preserves the predecessor.
    let second = CheckedRecords::new(vec![]).unwrap();
    let (body2, hash2) = prepare(2, hash, &records_bytes(second.records()));
    guard.prepare(&second).unwrap();
    guard.commit().unwrap();
    expected.extend(frame(&body2));
    expected.extend(frame(&commit(2, hash2)));
    assert_eq!(fs::read(&path).unwrap(), expected);
    drop(guard);
    let (reopened, ()) = Guard::open_checked(&path, |_| Ok(())).unwrap();
    assert_eq!(codec::RECORD_DECODES.with(|n| n.get()), 2);
    assert_eq!(reopened.committed_seq, 2);
    assert_eq!(reopened.committed_hash, hash2);
    assert!(reopened.pending.is_none());
    assert_eq!(reopened.batches[0].records, checked);
    assert_eq!(reopened.batches[1].records, second);
    assert!(!std::ptr::eq(
        reopened.batches[0].records.records(),
        checked.records()
    ));
    assert_ne!(
        reopened.batches[0].records.records()[0].value.as_ptr(),
        value
    );
}

#[test]
fn disk_parser_refuses_authenticated_malformed_frames() {
    let root = directory();
    let path = root.join("guard.bin");
    drop(Guard::create(&path, [1; 32], [2; 32]).unwrap());
    let header = fs::read(&path).unwrap();
    let raw = records_bytes(&[Record::new("meta", b"key", b"value")]);
    let (good, hash) = prepare(1, [0; 32], &raw);
    let mut invalid_family = raw.clone();
    invalid_family[5] = u8::MAX;
    let mut trailing = raw.clone();
    trailing.push(0);
    let mut wrong_hash = good.clone();
    wrong_hash[41] ^= 1;
    let mut bad_checksum = frame(&good);
    *bad_checksum.last_mut().unwrap() ^= 1;
    let mut unknown_kind = good.clone();
    unknown_kind[0] = 3;
    let good_then = |body: Vec<u8>| {
        let mut bytes = frame(&good);
        bytes.extend(frame(&body));
        bytes
    };
    for damaged in [
        frame(&prepare(1, [0; 32], &invalid_family).0),
        frame(&prepare(1, [0; 32], &trailing).0),
        frame(&prepare(2, [0; 32], &raw).0),
        frame(&prepare(1, [9; 32], &raw).0),
        frame(&wrong_hash),
        frame(&unknown_kind),
        bad_checksum,
        good_then(commit(2, hash)),
        good_then(commit(1, [9; 32])),
        good_then(good.clone()),
    ] {
        let mut bytes = header.clone();
        bytes.extend(damaged);
        fs::write(&path, &bytes).unwrap();
        assert!(Guard::open_checked(&path, |_| Ok(())).is_err());
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
}
