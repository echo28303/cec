#![no_main]

mod common;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = common::CRYPTO.verify_payment(
        data,
        &common::LEDGER.payment_context(),
        common::LEDGER.accepted_roots(),
    );
});
