//! Fresh B08 synthetic scope. No public configuration or retained permit is selected.
use crate::Id;
pub const RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b08/native-01";
pub const DESCRIPTOR_SCHEMA: &str = "cec-network-dpos-b08-synthetic-local-v1";
pub const AUTHORIZATION_SCHEMA: &str = "cec-dpos-b08-synthetic-local-network-authorization-v1";
pub const BLOCK_INTERVAL_MS: u64 = 12_000;
pub const EPOCH_BLOCKS: u64 = 5;
pub const INITIAL_HEIGHT: u64 = 1;
pub const SELF_BOND_MINIMUM: u64 = 10;
pub const VESTING_ORIGIN: u64 = 0;
pub const VESTING_INTERVAL: u64 = 1;
pub const MAX_NATIVE_HEIGHT: u64 = 64;
/// Twelve epoch cuts through height 60 plus four reserved slots. Payment limits
/// remain 16 per origin and 512 globally; no B04 exception is inherited.
pub const MAX_TRANSITIONS: u8 = crate::pndr_s28_capacity::handover_limits::B08_MAX_TRANSITIONS;
/// SHA256 of the explicit B08 semantic selection string; source identity is
/// separately pinned in each executable/artifact. Historical identities stay fixed.
pub fn profile() -> Id {
    [
        255, 228, 34, 19, 190, 47, 174, 39, 151, 165, 91, 110, 22, 92, 176, 124, 79, 192, 206, 74,
        50, 140, 5, 140, 104, 202, 11, 109, 229, 31, 125, 227,
    ]
}
