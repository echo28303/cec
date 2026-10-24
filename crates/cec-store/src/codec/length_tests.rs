//! Exact sizing oracle: the persisted encoder remains the reference, including
//! its record-count, family, key, then value error precedence.
use super::*;

fn outcome<T>(result: Result<T, StoreError>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

fn equivalent(records: Vec<Record>) -> Result<usize, String> {
    // Drop the actual encoded buffer before checking ownership. Even the limit
    // cases retain only bounded records plus one temporary encoder output.
    let expected = outcome(encode_records(&records)).map(|encoded| encoded.len());
    assert_eq!(outcome(encoded_records_len(&records)), expected);
    let count = records.len();
    match (CheckedRecords::new(records), &expected) {
        (Ok(checked), Ok(length)) => {
            assert_eq!(checked.records().len(), count);
            assert_eq!(checked.encoded_len(), *length as u64);
            assert_eq!(encoded_records_len(checked.records()).unwrap(), *length);
        }
        (Err(error), Err(expected)) => assert_eq!(format!("{error:?}"), *expected),
        (Ok(_), Err(error)) => panic!("checked batch accepted encoder error {error}"),
        (Err(error), Ok(length)) => {
            panic!("checked batch rejected encoder length {length}: {error:?}")
        }
    }
    expected
}

fn record(family: u8, key: Vec<u8>, value: Vec<u8>) -> Record {
    Record { family, key, value }
}

#[test]
fn encoded_record_lengths_match_encoder_bounded_corpus() {
    assert_eq!(equivalent(vec![]), Ok(5));
    assert_eq!(equivalent(vec![record(0, vec![], vec![])]), Ok(14));
    assert!(COLUMN_FAMILIES.len() < usize::from(u8::MAX));
    for family in 0..COLUMN_FAMILIES.len() {
        for key_length in [0, 1, 3, 127, 128, 255] {
            for value_length in [0, 1, 4, 127, 128, 256] {
                assert_eq!(
                    equivalent(vec![record(
                        family as u8,
                        vec![0x80; key_length],
                        vec![0xff; value_length],
                    )]),
                    Ok(14 + key_length + value_length)
                );
            }
        }
    }

    // Deterministic small batches vary family, record count, byte content, and
    // key/value boundaries without adding a randomized test dependency.
    let mut state = 0x31_63_16_01u32;
    for count in 0..64 {
        let mut records = Vec::new();
        let mut length = 5;
        for _ in 0..count {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let key_length = (state as usize >> 8) % 129;
            let value_length = (state as usize >> 16) % 257;
            let family = state as usize % COLUMN_FAMILIES.len();
            records.push(record(
                family as u8,
                vec![state as u8; key_length],
                vec![(state >> 24) as u8; value_length],
            ));
            length += 9 + key_length + value_length;
        }
        assert_eq!(equivalent(records), Ok(length));
    }
}

#[test]
fn checked_records_retains_the_validated_batch_and_exact_length() {
    let records = COLUMN_FAMILIES
        .iter()
        .enumerate()
        .map(|(index, family)| {
            Record::new(family, vec![index as u8, 0, 0xff], vec![0xfe, index as u8])
        })
        .collect::<Vec<_>>();
    let encoded = encode_records(&records).unwrap();
    let checked = CheckedRecords::new(records.clone()).unwrap();
    assert_eq!(checked.records(), records.as_slice());
    assert_eq!(checked.encoded_len(), encoded.len() as u64);
    assert_eq!(encode_records(checked.records()).unwrap(), encoded);
}

#[test]
fn encoded_record_lengths_preserve_limits_and_mixed_error_order() {
    assert_eq!(MAX_RECORD_BYTES, 64 * 1024 * 1024);
    assert_eq!(MAX_BATCH_ITEMS, 1_000_000);
    let invalid = || record(u8::MAX, vec![], vec![]);

    // Count validation wins even when the first family is invalid. Empty
    // payloads keep this million-record boundary finite, without GiB fixtures.
    let mut records = vec![record(0, vec![], vec![]); MAX_BATCH_ITEMS + 1];
    records[0] = invalid();
    assert_eq!(equivalent(records), Err("Limit".into()));

    assert_eq!(
        equivalent(vec![record(0, vec![], vec![0; MAX_RECORD_BYTES - 14])]),
        Ok(MAX_RECORD_BYTES)
    );
    // A full preceding record does not suppress the next family's validation.
    assert_eq!(
        equivalent(vec![
            record(0, vec![], vec![0; MAX_RECORD_BYTES - 14]),
            invalid(),
        ]),
        Err("Integrity".into())
    );
    assert_eq!(
        equivalent(vec![record(0, vec![], vec![0; MAX_RECORD_BYTES - 13])]),
        Err("Limit".into())
    );
    assert_eq!(
        equivalent(vec![record(0, vec![0; MAX_RECORD_BYTES - 14], vec![])]),
        Ok(MAX_RECORD_BYTES)
    );
    // Key contribution alone exceeds the aggregate bound, despite remaining
    // below the per-field cap. A later invalid family must not win.
    assert_eq!(
        equivalent(vec![
            record(0, vec![0; MAX_RECORD_BYTES - 9], vec![]),
            invalid(),
        ]),
        Err("Limit".into())
    );
    // The same key refusal also applies with an oversized value. Both defects
    // yield Limit; source review establishes that value sizing is not visited.
    assert_eq!(
        equivalent(vec![record(
            0,
            vec![0; MAX_RECORD_BYTES - 9],
            vec![0; MAX_RECORD_BYTES + 1],
        )]),
        Err("Limit".into())
    );
    // The current family's validation wins over its own oversized key.
    assert_eq!(
        equivalent(vec![record(u8::MAX, vec![0; MAX_RECORD_BYTES + 1], vec![])]),
        Err("Integrity".into())
    );
    // An earlier oversized key or value wins over a later invalid family.
    assert_eq!(
        equivalent(vec![
            record(0, vec![0; MAX_RECORD_BYTES + 1], vec![]),
            invalid(),
        ]),
        Err("Limit".into())
    );
    assert_eq!(
        equivalent(vec![
            record(0, vec![], vec![0; MAX_RECORD_BYTES - 13]),
            invalid(),
        ]),
        Err("Limit".into())
    );
}
