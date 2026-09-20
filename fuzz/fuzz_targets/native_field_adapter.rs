#![no_main]

mod common;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // verify_genesis enters the production native bundle adapter directly:
    // exact flags, field/point encodings, proof length, action count,
    // canonical re-encoding, signatures, and proof verification.
    let _ = common::CRYPTO.verify_genesis(data, &common::LEDGER.descriptor().boot_id(), 0, 100);
});
