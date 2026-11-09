//! Native ETH escrow, restricted to a pinned local Anvil deployment. `latest`
//! is a local qualification assumption; no public Ethereum finality is asserted.
pub mod public_account;
pub mod public_adapter;
pub mod public_evidence;
pub mod public_monitor;
#[cfg(test)]
mod public_policy;
pub mod public_rpc;
pub use cec_swap_base::nam;
pub use cec_swap_base::native_eth::*;
#[cfg(test)]
use cec_swap_core::Error;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod public_adapter_qualification;
