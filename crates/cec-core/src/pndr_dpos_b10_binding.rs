//! Fresh bounded B10-P1 component capability. No public profile is selected.
use crate::Id;

pub const RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p1/admission-01";
pub const DESCRIPTOR_SCHEMA: &str = "cec-network-dpos-b10-admission-local-v1";
pub const AUTHORIZATION_SCHEMA: &str = "cec-dpos-b10-admission-local-network-authorization-v1";
pub const BLOCK_INTERVAL_MS: u64 = 12_000;
pub const EPOCH_BLOCKS: u64 = 5;
pub const INITIAL_HEIGHT: u64 = 1;
pub const MAX_NATIVE_HEIGHT: u64 = 32;
pub const MEMBERS: usize = 4;
pub const QUORUM: usize = 3;
/// Selected component trace envelope (including the refused original), not a
/// replacement for the existing financial reservation/capacity accounting.
pub const MAX_ORIGINALS: usize = 4;
pub const MAX_ADMISSION_MARKERS: usize = 2;

/// SHA256 of the explicit selection below. Proof artifacts independently bind
/// current grammar/source; historical local identities keep their old meanings.
pub fn profile() -> Id {
    // CEC/DPoS/B10-P1/local-admission/v1;NAM3;explicit-no-expiration-or-through-committed-height;Transfer-and-DposAdmin-only;canonical-staking-permission-map-v1;B03-authority-continuity;12000ms;five-block-epochs;initial-height1;max-height32;four-validators-quorum3;max-originals4;max-admission-markers2;no-public-admission
    [
        233, 144, 170, 143, 251, 145, 115, 252, 127, 150, 127, 245, 136, 143, 80, 79, 91, 199, 90,
        169, 12, 147, 216, 83, 252, 103, 76, 67, 153, 130, 86, 158,
    ]
}
