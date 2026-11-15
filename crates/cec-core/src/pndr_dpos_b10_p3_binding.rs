//! Fresh bounded B10-P3 supply/vesting capability. P1/P2 stay exact.
use crate::Id;

pub const RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p3/supply-vesting-01";
pub const DESCRIPTOR_SCHEMA: &str = "cec-network-dpos-b10-supply-vesting-admission-local-v1";
pub const AUTHORIZATION_SCHEMA: &str =
    "cec-dpos-b10-supply-vesting-admission-local-network-authorization-v1";
pub const BLOCK_INTERVAL_MS: u64 = 12_000;
pub const EPOCH_BLOCKS: u64 = 5;
pub const INITIAL_HEIGHT: u64 = 1;
pub const MAX_NATIVE_HEIGHT: u64 = 32;
pub const MEMBERS: usize = 4;
pub const QUORUM: usize = 3;
/// Selected fresh trace bounds; no change to existing completion reservations.
pub const MAX_ORIGINALS: usize = 12;
pub const MAX_ADMISSION_MARKERS: usize = 8;

/// SHA256 of the exact selection below; proof artifacts bind current source.
pub fn profile() -> Id {
    // CEC/DPoS/B10-P3/local-supply-vesting-admission/v1;NAM3;explicit-no-expiration-or-through-committed-height;Transfer-DposAdmin-DposClaim-Register-Mint-Burn-Rotate-Vesting-only;canonical-staking-permission-map-v1;B03-authority-continuity-and-prepaid-completion;12000ms;five-block-epochs;initial-height1;max-height32;four-validators-quorum3;max-originals12;max-admission-markers8;no-public-admission
    [
        215, 11, 241, 73, 139, 111, 247, 4, 26, 157, 185, 237, 66, 27, 163, 128, 217, 252, 90, 179,
        202, 46, 180, 221, 233, 239, 86, 5, 35, 245, 133, 66,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn p3_is_a_distinct_bounded_supply_vesting_selection() {
        for old in [
            crate::pndr_dpos_b10_binding::profile(),
            crate::pndr_dpos_b10_p2_binding::profile(),
        ] {
            assert_ne!(profile(), old);
        }
        assert_eq!((BLOCK_INTERVAL_MS, EPOCH_BLOCKS), (12_000, 5));
        assert_eq!(
            (MAX_NATIVE_HEIGHT, MAX_ORIGINALS, MAX_ADMISSION_MARKERS),
            (32, 12, 8)
        );
        assert_eq!((MEMBERS, QUORUM), (4, 3));
    }
}
