#![allow(dead_code)]

use cec_crypto::NativeCrypto;
use cec_ledger::Ledger;
use std::sync::LazyLock;

pub const NETWORK_DESCRIPTOR: &[u8] =
    include_bytes!("../../../artifacts/ledger-vectors/network-descriptor.json");
pub const GENESIS_METADATA: &[u8] =
    include_bytes!("../../../artifacts/ledger-vectors/genesis-metadata.json");
pub const GENESIS_BUNDLES: &[u8] =
    include_bytes!("../../../artifacts/ledger-vectors/genesis-bundles.bin");

pub static CRYPTO: LazyLock<NativeCrypto> = LazyLock::new(NativeCrypto::new);
pub static LEDGER: LazyLock<Ledger> = LazyLock::new(|| {
    Ledger::initialize(
        &CRYPTO,
        NETWORK_DESCRIPTOR,
        GENESIS_METADATA,
        GENESIS_BUNDLES,
    )
    .expect("committed public synthetic ledger vectors must initialize")
});
