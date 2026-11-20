//! Semantic identity of the inactive, synthetic-only S01 candidate.

use crate::pndr_dpos_b10_a7_binding as live;
use sha2::{Digest, Sha256};
use std::{path::Path, sync::OnceLock};

pub const DESCRIPTOR_SCHEMA: &str = "cec-network-dpos-s01-synthetic-candidate-v1";
pub const AUTHORIZATION_SCHEMA: &str = "cec-dpos-s01-isolated-authorization-v1";
pub const ROOT_NAMESPACE: &str = "dpos-s01";
pub const BLOCK_INTERVAL_MS: u64 = live::BLOCK_INTERVAL_MS;
pub const EPOCH_BLOCKS: u64 = live::EPOCH_BLOCKS;
/// The signed native coordinate's i64 range, with checked successor headroom.
pub const MAX_NATIVE_HEIGHT: u64 = i64::MAX as u64 - 7;

pub fn parameters() -> &'static [u8] {
    static PARAMETERS: OnceLock<Vec<u8>> = OnceLock::new();
    PARAMETERS.get_or_init(|| {
        crate::cj::encode(&serde_json::json!({
            "semantic_version": DESCRIPTOR_SCHEMA,
            "authorization_schema": AUTHORIZATION_SCHEMA,
            "base_profile_hex": hex::encode(crate::pndr_dpos_b10_a8_binding::profile()),
            "activation": "inactive",
            "transport": "local-native-live-only",
            "genesis_inventory": "synthetic-only",
            "downtime": "observation-only",
            "quorum_recovery": "original-authorized-custody-only",
            "fee_acceleration": false,
            "block_interval_ms": BLOCK_INTERVAL_MS,
            "epoch_blocks": EPOCH_BLOCKS,
        }))
        .expect("fixed S01 candidate parameters")
    })
}

pub fn profile() -> crate::Id {
    static PROFILE: OnceLock<crate::Id> = OnceLock::new();
    *PROFILE.get_or_init(|| Sha256::digest(parameters()).into())
}

pub fn checked_run_root(root: &Path) -> bool {
    live::checked_namespace(root, ROOT_NAMESPACE)
}

#[cfg(test)]
mod tests {
    #[test]
    fn profile_matches_native_consumers() {
        assert_eq!(
            hex::encode(super::profile()),
            "78234d4a98243889157f164ec6a870e1adf4c071a0a485a3ad8f792fcd0ce412",
        );
    }
}
