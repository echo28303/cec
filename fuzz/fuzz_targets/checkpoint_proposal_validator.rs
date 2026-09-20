#![no_main]

mod common;

use cec_core::wire::Reader;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = common::LEDGER.descriptor().limits();
    let Ok(mut reader) = Reader::new(data, limits.max_checkpoint_bytes) else {
        return;
    };
    let Ok(count) = reader.u8() else {
        return;
    };
    let count = usize::from(count);
    if count > limits.max_checkpoint_transactions {
        return;
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let Ok(entry) = reader.bytes(limits.max_checkpoint_bytes) else {
            return;
        };
        entries.push(entry.to_vec());
    }
    if reader.finish().is_err() {
        return;
    }

    // CecApplication::process_proposal delegates its consensus decision to
    // this exact production validator. Check two immutable snapshots agree on
    // acceptance and, when accepted, on every consensus-result identity.
    let first = common::LEDGER.prepare(&common::CRYPTO, 1, &entries);
    let second = common::LEDGER.clone().prepare(&common::CRYPTO, 1, &entries);
    assert_eq!(
        first.is_ok(),
        second.is_ok(),
        "proposal acceptance divergence"
    );
    if let (Ok(a), Ok(b)) = (first, second) {
        assert_eq!(a.state_hash(), b.state_hash(), "proposal state divergence");
        assert_eq!(a.input_hash(), b.input_hash(), "proposal input divergence");
        assert_eq!(a.root(), b.root(), "proposal root divergence");
        assert_eq!(a.history(), b.history(), "proposal history divergence");
    }
});
