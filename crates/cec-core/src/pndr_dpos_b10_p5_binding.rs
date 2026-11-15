//! Fresh bounded B10-P5 native-Swap capability. Historical pins stay exact.
use crate::Id;

pub const RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p5/native-swap-01";
pub const DESCRIPTOR_SCHEMA: &str = "cec-network-dpos-b10-swap-admission-local-v1";
pub const AUTHORIZATION_SCHEMA: &str = "cec-dpos-b10-swap-admission-local-network-authorization-v1";
pub const BLOCK_INTERVAL_MS: u64 = 12_000;
pub const EPOCH_BLOCKS: u64 = 5;
pub const INITIAL_HEIGHT: u64 = 1;
pub const MAX_NATIVE_HEIGHT: u64 = 32;
pub const MEMBERS: usize = 4;
/// Fixture signature count; certificates still enforce authenticated weighted power.
pub const QUORUM: usize = 3;
pub const MAX_ORIGINALS: usize = 12;
pub const MAX_ADMISSION_MARKERS: usize = 8;

pub fn profile() -> Id {
    // CEC/DPoS/B10-P5/local-native-swap-admission/v1;fresh-root-native-swap-01;NAM3;explicit-no-expiration-or-through-committed-height;Swap-Fund-Claim-Refund-and-existing-admin-handover-only;exact-native-only-owner-permit;canonical-staking-permission-map-v1;B03-authority-continuity-and-prepaid-completion;12000ms;five-block-epochs;initial-height1;max-height32;four-validators-weighted-quorum;max-originals12;max-admission-markers8;no-public-external-admission
    [
        151, 5, 235, 201, 35, 172, 87, 60, 111, 66, 178, 35, 121, 156, 126, 38, 27, 181, 28, 32,
        193, 206, 196, 215, 31, 47, 240, 242, 255, 20, 69, 198,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn p5_has_distinct_selection_and_bounded_context() {
        for old in [
            crate::pndr_dpos_b10_binding::profile(),
            crate::pndr_dpos_b10_p2_binding::profile(),
            crate::pndr_dpos_b10_p3_binding::profile(),
            crate::pndr_dpos_b10_p3_f1_binding::profile(),
            crate::pndr_dpos_b10_p4_binding::profile(),
        ] {
            assert_ne!(profile(), old);
        }
        assert_eq!((BLOCK_INTERVAL_MS, EPOCH_BLOCKS), (12_000, 5));
        assert_eq!((INITIAL_HEIGHT, MAX_NATIVE_HEIGHT), (1, 32));
        assert_eq!((MAX_ORIGINALS, MAX_ADMISSION_MARKERS), (12, 8));
        assert_eq!((MEMBERS, QUORUM), (4, 3));
    }
}
