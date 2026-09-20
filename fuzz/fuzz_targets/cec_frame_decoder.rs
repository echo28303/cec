#![no_main]

mod common;

use cec_core::wire::Frame;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = Frame::decode(
        data,
        &common::LEDGER.context(),
        common::LEDGER.descriptor().limits().max_frame_bytes,
    );
});
