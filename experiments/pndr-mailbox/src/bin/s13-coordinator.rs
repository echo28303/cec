//! Explicit opt-in owner coordinator. Historical S12 plans are never dispatched
//! as S13; provider state, routes and credentials come from the original kit.
#[allow(dead_code)]
#[path = "s12h-coordinator.rs"]
mod legacy;
fn main() {
    legacy::s13_main();
}
