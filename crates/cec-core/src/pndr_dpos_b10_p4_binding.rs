//! Fresh bounded B10-P4 conditional-fee capability. Historical pins stay exact.
use crate::Id;

pub const RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p4/conditional-01";
pub const DESCRIPTOR_SCHEMA: &str = "cec-network-dpos-b10-conditional-admission-local-v1";
pub const AUTHORIZATION_SCHEMA: &str =
    "cec-dpos-b10-conditional-admission-local-network-authorization-v1";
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
    // CEC/DPoS/B10-P4/local-conditional-fee-admission/v1;fresh-root-conditional-01;NAM3;explicit-no-expiration-or-through-committed-height;Transfer-FeeContribution-only;contextual-target-Reserve-and-exclusion;canonical-staking-permission-map-v1;B03-authority-continuity-and-prepaid-completion;12000ms;five-block-epochs;initial-height1;max-height32;four-validators-weighted-quorum;max-originals12;max-admission-markers8;no-public-admission
    [
        137, 111, 226, 225, 69, 55, 253, 197, 253, 239, 143, 242, 72, 32, 46, 198, 139, 62, 179,
        117, 39, 206, 194, 161, 155, 0, 83, 70, 84, 3, 201, 20,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn p4_has_distinct_selection_and_bounded_context() {
        for old in [
            crate::pndr_dpos_b10_binding::profile(),
            crate::pndr_dpos_b10_p2_binding::profile(),
            crate::pndr_dpos_b10_p3_binding::profile(),
            crate::pndr_dpos_b10_p3_f1_binding::profile(),
        ] {
            assert_ne!(profile(), old);
        }
        assert_eq!((BLOCK_INTERVAL_MS, EPOCH_BLOCKS), (12_000, 5));
        assert_eq!((INITIAL_HEIGHT, MAX_NATIVE_HEIGHT), (1, 32));
        assert_eq!((MAX_ORIGINALS, MAX_ADMISSION_MARKERS), (12, 8));
        assert_eq!((MEMBERS, QUORUM), (4, 3));
    }
}
