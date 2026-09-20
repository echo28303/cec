#![no_main]

use cec_core::cj;
use cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = cj::parse(data, MAX_DESCRIPTOR_BYTES);
});
