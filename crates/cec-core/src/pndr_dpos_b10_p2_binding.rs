//! Fresh bounded B10-P2 owner-claim capability. Historical P1 stays exact.
use crate::Id;

pub const RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p2/owner-admission-01";
pub const DESCRIPTOR_SCHEMA: &str = "cec-network-dpos-b10-owner-admission-local-v1";
pub const AUTHORIZATION_SCHEMA: &str =
    "cec-dpos-b10-owner-admission-local-network-authorization-v1";
pub const BLOCK_INTERVAL_MS: u64 = 12_000;
pub const EPOCH_BLOCKS: u64 = 5;
pub const INITIAL_HEIGHT: u64 = 1;
pub const MAX_NATIVE_HEIGHT: u64 = 32;
pub const MEMBERS: usize = 4;
pub const QUORUM: usize = 3;
/// Trace envelope including the separately refused original. Existing B03
/// claim/native completion reservations remain authoritative and unchanged.
pub const MAX_ORIGINALS: usize = 3;
pub const MAX_ADMISSION_MARKERS: usize = 1;

/// SHA256 of the exact selection below; new proof artifacts bind current source.
pub fn profile() -> Id {
    // CEC/DPoS/B10-P2/local-owner-admission/v1;NAM3;explicit-no-expiration-or-through-committed-height;Transfer-DposAdmin-DposClaim-only;canonical-staking-permission-map-v1;B03-authority-continuity-and-prepaid-completion;12000ms;five-block-epochs;initial-height1;max-height32;four-validators-quorum3;max-originals3;max-admission-markers1;no-public-admission
    [
        153, 255, 234, 218, 109, 149, 252, 237, 172, 224, 189, 248, 42, 227, 212, 130, 235, 135,
        170, 0, 155, 166, 149, 72, 213, 237, 89, 196, 63, 225, 79, 209,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn p2_is_a_distinct_bounded_owner_selection() {
        assert_ne!(profile(), crate::pndr_dpos_b10_binding::profile());
        assert_ne!(
            DESCRIPTOR_SCHEMA,
            crate::pndr_dpos_b10_binding::DESCRIPTOR_SCHEMA
        );
        assert_ne!(
            AUTHORIZATION_SCHEMA,
            crate::pndr_dpos_b10_binding::AUTHORIZATION_SCHEMA
        );
        assert_eq!((BLOCK_INTERVAL_MS, EPOCH_BLOCKS), (12_000, 5));
        assert_eq!(
            (MAX_NATIVE_HEIGHT, MAX_ADMISSION_MARKERS, MAX_ORIGINALS),
            (32, 1, 3)
        );
        assert_eq!((MEMBERS, QUORUM), (4, 3));
    }
}
