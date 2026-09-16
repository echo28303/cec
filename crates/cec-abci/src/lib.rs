//! CEC native ABCI boundary and independently verified checkpoint replay.
//!
//! The P0 synthetic lifecycle probe remains separate from the CEC application.

pub mod application;
pub mod cli;
pub mod generation;
pub mod genesis;
mod native;
pub mod observer;
pub mod probe;
pub mod transport;
pub use probe::{ProbeApplication, ProbeCrash, ProbeStore, verify_snapshot};
