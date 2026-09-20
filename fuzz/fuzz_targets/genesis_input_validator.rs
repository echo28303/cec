#![no_main]

mod common;

use cec_abci::genesis::{EngineAppState, GenesisLimits, MAX_APPLICATION_FRAME_BYTES};
use cec_crypto::ProfileArtifacts;
use cec_lab::Plan;
use cec_ledger::{MAX_BOOTSTRAP_BYTES, descriptor::MAX_DESCRIPTOR_BYTES};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The owner-editable experiment input is one original genesis source.
    // Exercise both strict Serde shape and all explicit Plan limits.
    if let Ok(plan) = serde_json::from_slice::<Plan>(data) {
        let _ = plan.validate();
    }

    // The native engine app-state is the other production genesis input.
    // If its bounded wrapper is sound, continue into the actual descriptor,
    // allocation metadata, native bundle, total-supply, and tree validator.
    let profile = ProfileArtifacts::embedded()
        .profile
        .expect("embedded public profile is required");
    if let Ok(state) = EngineAppState::decode(
        data,
        profile,
        GenesisLimits {
            app_state_bytes: MAX_APPLICATION_FRAME_BYTES,
            descriptor_bytes: MAX_DESCRIPTOR_BYTES,
            metadata_bytes: MAX_BOOTSTRAP_BYTES,
            bundle_bytes: MAX_BOOTSTRAP_BYTES,
        },
    ) {
        let _ = cec_ledger::Ledger::initialize(
            &common::CRYPTO,
            &state.network_descriptor,
            &state.genesis_metadata,
            &state.genesis_bundles,
        );
    }
});
