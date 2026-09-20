#![no_main]

mod common;

use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use std::sync::LazyLock;

const PUBLIC_SEED: &[u8] = include_bytes!("../public-corpus/native_field_adapter/public-seed");

static SEED_BINDING: LazyLock<(u32, u64)> = LazyLock::new(|| {
    let metadata: Value = serde_json::from_slice(common::GENESIS_METADATA)
        .expect("committed public genesis metadata must parse");
    let entries = metadata["entries"]
        .as_array()
        .expect("committed public genesis entries must be an array");
    assert_eq!(
        entries.len(),
        1,
        "expected one committed public genesis entry"
    );
    let entry = &entries[0];
    let index = u32::try_from(
        entry["index"]
            .as_u64()
            .expect("committed public genesis index must be an unsigned integer"),
    )
    .expect("committed public genesis index must fit u32");
    assert_eq!(
        index, 0,
        "first committed public genesis index must be zero"
    );
    let issued = entry["issued_atomic"]
        .as_str()
        .expect("committed public issued amount must be decimal text")
        .parse::<u64>()
        .expect("committed public issued amount must fit u64");
    let issued_total = metadata["issued_total_atomic"]
        .as_str()
        .expect("committed public issued total must be decimal text")
        .parse::<u128>()
        .expect("committed public issued total must fit u128");
    assert_eq!(
        u128::from(issued),
        issued_total,
        "public issued total mismatch"
    );

    let encoded = common::GENESIS_BUNDLES;
    let count = u32::from_le_bytes(
        encoded
            .get(..4)
            .expect("committed public genesis count must be present")
            .try_into()
            .expect("genesis count has fixed width"),
    );
    assert_eq!(count, 1, "expected one committed public genesis bundle");
    let length = u32::from_le_bytes(
        encoded
            .get(4..8)
            .expect("committed public genesis length must be present")
            .try_into()
            .expect("genesis length has fixed width"),
    ) as usize;
    let end = 8usize
        .checked_add(length)
        .expect("committed public genesis length must not overflow");
    assert_eq!(
        end,
        encoded.len(),
        "committed public genesis has trailing data"
    );
    assert_eq!(
        encoded
            .get(8..end)
            .expect("committed public genesis bundle must be complete"),
        PUBLIC_SEED,
        "native-field public seed must be the exact committed first bundle"
    );
    common::CRYPTO
        .verify_genesis(
            PUBLIC_SEED,
            &common::LEDGER.descriptor().boot_id(),
            index,
            issued,
        )
        .expect("native-field public seed must verify successfully");
    eprintln!(
        "CEC_FUZZ_SEED_ORACLE target=native_field_adapter index={index} issued={issued} bytes={} status=ok",
        PUBLIC_SEED.len()
    );
    (index, issued)
});

fuzz_target!(|data: &[u8]| {
    // verify_genesis enters the production native bundle adapter directly:
    // exact flags, field/point encodings, proof length, action count,
    // canonical re-encoding, signatures, and proof verification.
    let &(index, issued) = &*SEED_BINDING;
    let _ =
        common::CRYPTO.verify_genesis(data, &common::LEDGER.descriptor().boot_id(), index, issued);
});
