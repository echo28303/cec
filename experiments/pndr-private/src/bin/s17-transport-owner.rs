//! S17-only path-scoped adapter for the maintained authenticated hybrid owner
//! archive transport. The original S13 wire protocol and strict decoders remain
//! unchanged; this binary cannot access the sealed historical S13 root.
#[path = "s13-transport-owner.rs"]
mod owner;

fn main() {
    owner::main();
}
