//! Independently selected fresh B10-P3 F1 local run. Original P3 remains exact.
use crate::Id;

pub const RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p3/supply-vesting-02";
pub const DESCRIPTOR_SCHEMA: &str = "cec-network-dpos-b10-supply-vesting-admission-local-f1-v1";
pub const AUTHORIZATION_SCHEMA: &str =
    "cec-dpos-b10-supply-vesting-admission-local-network-authorization-f1-v1";
pub use crate::pndr_dpos_b10_p3_binding::{
    BLOCK_INTERVAL_MS, EPOCH_BLOCKS, INITIAL_HEIGHT, MAX_ADMISSION_MARKERS, MAX_NATIVE_HEIGHT,
    MAX_ORIGINALS, MEMBERS, QUORUM,
};

/// SHA256 of the exact fresh selection; the family bounds remain unchanged.
pub fn profile() -> Id {
    // CEC/DPoS/B10-P3/local-supply-vesting-admission/f1/v1;fresh-root-supply-vesting-02;NAM3;explicit-no-expiration-or-through-committed-height;Transfer-DposAdmin-DposClaim-Register-Mint-Burn-Rotate-Vesting-only;canonical-staking-permission-map-v1;B03-authority-continuity-and-prepaid-completion;12000ms;five-block-epochs;initial-height1;max-height32;four-validators-quorum3;max-originals12;max-admission-markers8;no-public-admission
    [
        225, 152, 37, 19, 193, 192, 71, 150, 229, 247, 88, 96, 171, 37, 225, 165, 92, 68, 87, 255,
        163, 89, 248, 37, 147, 8, 27, 243, 202, 253, 209, 70,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn f1_has_distinct_selection_and_unchanged_bounds() {
        assert_ne!(profile(), crate::pndr_dpos_b10_p3_binding::profile());
        assert_ne!(
            DESCRIPTOR_SCHEMA,
            crate::pndr_dpos_b10_p3_binding::DESCRIPTOR_SCHEMA
        );
        assert_ne!(
            AUTHORIZATION_SCHEMA,
            crate::pndr_dpos_b10_p3_binding::AUTHORIZATION_SCHEMA
        );
        assert_ne!(RUN_ROOT, crate::pndr_dpos_b10_p3_binding::RUN_ROOT);
        assert_eq!((BLOCK_INTERVAL_MS, EPOCH_BLOCKS), (12_000, 5));
        assert_eq!((INITIAL_HEIGHT, MAX_NATIVE_HEIGHT), (1, 32));
        assert_eq!((MAX_ORIGINALS, MAX_ADMISSION_MARKERS), (12, 8));
        assert_eq!((MEMBERS, QUORUM), (4, 3));
    }
}
