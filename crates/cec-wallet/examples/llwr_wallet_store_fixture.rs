//! Inactive domain fixture: no native network or financial authority.
pub use cec_wallet::{Result, WalletError};
#[path = "../src/indexed_store.rs"]
mod indexed_store;
#[path = "../src/wallet_store.rs"]
mod wallet_store;
fn main() {
    println!("LLWR_WALLET_DOMAIN_STORE_UNACTIVATED");
}
