//! Dependency-free fixed-four H01 limits shared by profile hashing and protocol parsing.
//! Keep these values in one source so dependency-light PNDR workers need no
//! financial signing or certificate implementation merely to select capacity.
pub const SIGNERS: usize = 4;
pub const MAX_LOCAL_PAYMENTS: usize = 64;
pub const MAX_PAYMENTS: usize = SIGNERS * MAX_LOCAL_PAYMENTS;
pub const MAX_TRANSITIONS: u8 = 8;
pub const MAX_DEPENDENCY_BYTES: usize = 1024 * 1024;
pub const MAX_REPORT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_MANIFEST_BYTES: usize = SIGNERS * MAX_REPORT_BYTES + 4096;
pub const MAX_COMPLETION_BYTES: usize = MAX_MANIFEST_BYTES + 4096;

// Replacement experimental S06 v2 only. Earlier profiles retain every bound above.
pub const S06_MAX_TRANSITIONS: u8 = 18;
pub const S06_MAX_INTENTS: usize = MAX_PAYMENTS * 3 * (S06_MAX_TRANSITIONS as usize + 1);
pub const S06_LOCAL_DEPENDENCY_BYTES: usize = 1024 * 1024;
pub const S06_GLOBAL_DEPENDENCY_BYTES: usize = SIGNERS * S06_LOCAL_DEPENDENCY_BYTES;
pub const S06_MAX_PROJECTION_BYTES: usize = 4 * 1024 * 1024;
// Independent field-count upper bound; the structural byte ceiling stays 4MiB.
pub const S06_MAX_PROJECTION_ENCODED_BYTES: usize = b"CEC-HANDOVER-SAFETY-v3\0".len()
    + 8
    + 8
    + 1
    + 4 * 4
    + MAX_PAYMENTS * (32 + 1 + 3 * 32 + 1 + 41 + 1)
    + MAX_PAYMENTS * 64 * 75
    + S06_MAX_INTENTS * 73
    + MAX_PAYMENTS * 129;
pub const S06_MAX_REPORT_BYTES: usize = 13 * 1024 * 1024 / 2;
pub const S06_MAX_MANIFEST_BYTES: usize = SIGNERS * S06_MAX_REPORT_BYTES + 4096;
pub const S06_MAX_COMPLETION_BYTES: usize = S06_MAX_MANIFEST_BYTES + 4096;
pub const S06_EPOCH_BLOCKS: u64 = 240;
pub const S06_MAX_NATIVE_HEIGHT: u64 = 4096;
// Original stable four-slot certificate, even after one slot is retired.
pub const S06_MAX_CERTIFICATE_BYTES: usize = 41 + 40 + 1 + SIGNERS * 64;
