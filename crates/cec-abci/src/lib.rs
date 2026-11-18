//! CEC native ABCI boundary and independently verified checkpoint replay.
//!
//! The P0 synthetic lifecycle probe remains separate from the CEC application.

pub mod application;
pub mod audit;
pub mod b08_snapshot;
pub mod callback_metrics;
mod candidate_cache;
pub mod cli;
pub mod client_trust;
pub mod genesis;
pub mod incremental;
pub mod joint_head;
pub mod local_custody;
mod native;
pub mod observer;
pub mod participation;
pub mod pndr_archive;
pub mod pndr_publication;
pub mod pndr_transport;
pub mod probe;
pub mod recovery_history;
pub mod transport;
pub use probe::{ProbeApplication, ProbeCrash, ProbeStore, verify_snapshot};
// Expose the selected native application interface to independent composition
// targets without requiring another version of the ABCI wire dependencies.
pub use tendermint_abci::Application as NativeApplication;
pub use tendermint_proto::v0_38::abci as native_messages;

// Reuse the maintained genuine genesis/certificate/store fixture machinery.
#[cfg(test)]
mod nam_fixtures;
#[cfg(test)]
mod s07_evidence_tests;
#[cfg(test)]
mod swaps_native_tests;

#[cfg(test)]
mod s07_h01_component_tests;
#[cfg(test)]
mod s07_native_tests;
#[cfg(test)]
mod s07_terminal_tests;

#[cfg(test)]
mod b01_native_lifecycle_tests;
#[cfg(any(
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
pub mod pndr_call_metrics;
#[cfg(test)]
mod s08_operational_entry_tests;

#[cfg(test)]
mod b03_native_tests;
#[cfg(test)]
mod b03_proposal_tests;

#[cfg(test)]
mod b03_finalization_tests;

#[cfg(test)]
mod b05_finalization_tests;
#[cfg(test)]
mod b05_native_tests;
#[cfg(test)]
mod b05_terminal_tests;

#[cfg(test)]
mod b05_f1_owner_tests;

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod b07_service_tests;

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod b08_native_tests;

#[cfg(test)]
mod b09_participation_tests;

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod b10_a7_fixture;
