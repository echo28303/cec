//! Component-only tests for the pending native synchronization integration.
//! This target does not establish a production trigger or a synchronized root.
#[path = "../src/anchor_sync/admission.rs"]
mod admission;
#[path = "../src/anchor_sync/control.rs"]
mod control;
#[path = "../src/anchor_sync/peer_hint.rs"]
mod peer_hint;
#[path = "../src/anchor_sync/schedule.rs"]
mod schedule;
