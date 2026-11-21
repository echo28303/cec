//! Semantic identity of the inactive, synthetic-only D07 successor.

use crate::dpos_s01_candidate as s01;
use sha2::{Digest, Sha256};
use std::{path::Path, sync::OnceLock};

pub const DESCRIPTOR_SCHEMA: &str = "cec-network-dpos-s02-synthetic-candidate-v1";
pub const AUTHORIZATION_SCHEMA: &str = "cec-dpos-s02-isolated-authorization-v1";
pub const ROOT_NAMESPACE: &str = "dpos-s02";
pub const BLOCK_INTERVAL_MS: u64 = s01::BLOCK_INTERVAL_MS;
pub const EPOCH_BLOCKS: u64 = s01::EPOCH_BLOCKS;

pub fn parameters() -> &'static [u8] {
    static PARAMETERS: OnceLock<Vec<u8>> = OnceLock::new();
    PARAMETERS.get_or_init(|| {
        crate::cj::encode(&serde_json::json!({
            "semantic_version": DESCRIPTOR_SCHEMA,
            "authorization_schema": AUTHORIZATION_SCHEMA,
            "base_profile_hex": hex::encode(s01::profile()),
            "activation": "inactive",
            "transport": "local-native-live-only",
            "genesis_inventory": "synthetic-only",
            "downtime": "observation-only",
            "quorum_recovery": "original-authorized-custody-only",
            "fee_acceleration": true,
            "fee_acceleration_target": "transfer",
            "fee_acceleration_approval": "manual-per-contribution",
            "block_interval_ms": BLOCK_INTERVAL_MS,
            "epoch_blocks": EPOCH_BLOCKS,
        }))
        .expect("fixed S02 candidate parameters")
    })
}

pub fn profile() -> crate::Id {
    static PROFILE: OnceLock<crate::Id> = OnceLock::new();
    *PROFILE.get_or_init(|| Sha256::digest(parameters()).into())
}

pub fn checked_run_root(root: &Path) -> bool {
    crate::pndr_dpos_b10_a7_binding::checked_namespace(root, ROOT_NAMESPACE)
}

#[cfg(test)]
mod tests {
    #[test]
    fn profile_matches_native_consumers() {
        assert_eq!(
            hex::encode(super::profile()),
            "cc84e4fa9855750ce4595327b35b96ad388183a94cb120fccc14502d6eb01ef4",
        );
        assert_eq!(super::BLOCK_INTERVAL_MS, 12_000);
        assert_eq!(super::EPOCH_BLOCKS, 5);
    }
}
