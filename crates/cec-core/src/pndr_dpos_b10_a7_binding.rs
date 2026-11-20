//! A distinct live-local execution context for the V2 retained-state semantics.
//! Service configuration, leases and custody never enter this profile identity.

use sha2::{Digest, Sha256};
use std::{path::Path, sync::OnceLock};

pub const DESCRIPTOR_SCHEMA: &str = "cec-network-dpos-b10-retained-frontier-live-local-v1";
pub const AUTHORIZATION_SCHEMA: &str = "cec-dpos-b10-a7-live-local-authorization-v1";
pub const ROOT_NAMESPACE: &str = "dpos-b10-p7-a7";
pub const CAPABILITY: &str = "inactive-live-local-only";
pub const BLOCK_INTERVAL_MS: u64 = crate::pndr_dpos_b10_a1_binding::BLOCK_INTERVAL_MS;
pub const EPOCH_BLOCKS: u64 = crate::pndr_dpos_b10_a1_binding::EPOCH_BLOCKS;
pub const MEMBERS: usize = crate::pndr_dpos_b10_p6_binding::MEMBERS;

pub fn parameters() -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES.get_or_init(|| retained_live_parameters(DESCRIPTOR_SCHEMA, AUTHORIZATION_SCHEMA))
}

pub(crate) fn retained_live_parameters(
    descriptor_schema: &str,
    authorization_schema: &str,
) -> Vec<u8> {
    crate::cj::encode(&serde_json::json!({
        "semantic_version": descriptor_schema,
        "descriptor_schema": descriptor_schema,
        "authorization_schema": authorization_schema,
        "base_profile_hex": hex::encode(crate::pndr_dpos_b10_a6_binding::owner_frontier_profile()),
        "activation": "inactive",
        "transport": "local-native-live-only",
        "block_interval_ms": BLOCK_INTERVAL_MS,
        "epoch_blocks": EPOCH_BLOCKS,
    }))
    .expect("fixed retained live-local parameters")
}

pub fn profile() -> crate::Id {
    static PROFILE: OnceLock<crate::Id> = OnceLock::new();
    *PROFILE.get_or_init(|| Sha256::digest(parameters()).into())
}

/// Run roots are direct children of the ignored A7 namespace. The caller
/// supplies its independently selected root and checks private path ownership.
pub fn checked_run_root(root: &Path) -> bool {
    checked_namespace(root, ROOT_NAMESPACE)
}

pub(crate) fn checked_namespace(root: &Path, namespace: &str) -> bool {
    let Some(area) = root.parent() else {
        return false;
    };
    root.is_absolute()
        && area.ends_with(Path::new(".local").join(namespace))
        && root.canonicalize().ok().as_deref() == Some(root)
}

#[cfg(test)]
mod tests {
    #[test]
    fn live_identity_commits_both_clocks_and_the_v2_base() {
        assert_eq!(
            hex::encode(super::profile()),
            "8d26f3fd8679320a0e91d7235f2c262850f97962466099051e824f848fbad03d"
        );
        assert_eq!(super::BLOCK_INTERVAL_MS, 12_000);
        assert_eq!(super::EPOCH_BLOCKS, 5);
    }
}
