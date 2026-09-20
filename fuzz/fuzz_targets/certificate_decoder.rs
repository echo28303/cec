#![no_main]

mod common;

use cec_core::certificate::Certificate;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = Certificate::decode(data, common::LEDGER.descriptor().roster());
});
