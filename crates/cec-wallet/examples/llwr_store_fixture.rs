//! Unactivated production-store fixture. Does not start a native network.
pub use cec_wallet::{Result, WalletError};
#[path = "../src/indexed_store.rs"]
mod indexed_store;

fn main() {
    // The prototype is exercised with `cargo test --example llwr_store_fixture`.
    // It has no operational wallet migration or replay authority.
    println!("LLWR_INDEXED_STORE_UNACTIVATED");
}
