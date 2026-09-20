#![no_main]

mod common;

use cec_core::certificate::Receipt;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = Receipt::decode(
        data,
        &common::LEDGER.context(),
        common::LEDGER.descriptor().roster(),
        common::LEDGER.descriptor().limits().max_transaction_bytes,
    );
});
