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

// Replacement experimental S06 fast profile only. Earlier profiles retain
// every bound above. Fifty completed cuts cover the bounded dispatch-time
// workflow, not a handover at each native epoch in the 4096-block domain.
pub const S06_MAX_TRANSITIONS: u8 = 50;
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
// Fixed report/transition/signature framing plus all 256 dependency lengths.
// Derive this envelope rather than rounding to 8MiB: two rounded completion
// records would exceed the existing 64MiB checked-batch ceiling.
pub const S06_REPORT_FRAMING_BYTES: usize = 1690;
pub const S06_MAX_REPORT_BYTES: usize =
    S06_MAX_PROJECTION_ENCODED_BYTES + S06_GLOBAL_DEPENDENCY_BYTES + S06_REPORT_FRAMING_BYTES;
pub const S06_MAX_MANIFEST_BYTES: usize = SIGNERS * S06_MAX_REPORT_BYTES + 4096;
pub const S06_MAX_COMPLETION_BYTES: usize = S06_MAX_MANIFEST_BYTES + 4096;
pub const S06_EPOCH_BLOCKS: u64 = 5;
pub const S06_BLOCK_INTERVAL_MS: u64 = 12_000;
pub const S06_MAX_NATIVE_HEIGHT: u64 = 4096;
// Original stable four-slot certificate, even after one slot is retired.
pub const S06_MAX_CERTIFICATE_BYTES: usize = 41 + 40 + 1 + SIGNERS * 64;

// B03 is a separate finite closed lane. No old envelope or wire is widened.
// 32 lifetime financial slots are independent of 128 registered candidates.
pub const B03_MAX_SLOTS: usize = 32;
pub const B03_MAX_ACTIVE: usize = 32;
pub const B03_MAX_LOCAL_PAYMENTS: usize = 16;
pub const B03_MAX_PAYMENTS: usize = B03_MAX_SLOTS * B03_MAX_LOCAL_PAYMENTS;
pub const B03_MAX_TRANSITIONS: u8 = 8;
pub const B03_MAX_INTENTS: usize = B03_MAX_PAYMENTS * 3 * (B03_MAX_TRANSITIONS as usize + 1);
pub const B03_MAX_ORIGIN_DEPENDENCY_BYTES: usize = 512 * 1024;
pub const B03_MAX_DEPENDENCY_UNION_BYTES: usize = B03_MAX_SLOTS * B03_MAX_ORIGIN_DEPENDENCY_BYTES;
pub const B03_MAX_PROJECTION_BYTES: usize = b"CEC-HANDOVER-SAFETY-v3\0".len()
    + 8
    + 8
    + 1
    + 4 * 4
    + B03_MAX_PAYMENTS * (32 + 1 + 3 * 32 + 1 + 41 + 1)
    + B03_MAX_PAYMENTS * 64 * 75
    + B03_MAX_INTENTS * 73
    + B03_MAX_PAYMENTS * 129;
pub const B03_MAX_TRANSITION_BYTES: usize =
    b"CEC-HANDOVER-TRANSITION-v3\0".len() + 96 + 2 * (40 + 4 + B03_MAX_SLOTS * 40) + 32;
// A standalone report signs its complete original projection and dependencies.
pub const B03_MAX_REPORT_BYTES: usize = b"CEC-HANDOVER-REPORT-v3\0".len()
    + 4
    + B03_MAX_TRANSITION_BYTES
    + 4
    + 8
    + 4
    + B03_MAX_PROJECTION_BYTES
    + 4
    + 4 * B03_MAX_PAYMENTS
    + B03_MAX_DEPENDENCY_UNION_BYTES
    + 64;
// Manifest v3 interns projection primitives and complete dependency bytes once.
// Each report keeps original counters, sorted primitive bitmaps and ordered
// dependency indices. Unused bitmap bits must be zero; dictionary sizes fix lengths.
// decoding reconstructs the exact signed report, never an inferred signature.
pub const B03_MAX_REPORT_INDEX_BYTES: usize = b"CEC-HANDOVER-REPORT-v3\0".len()
    + 4
    + B03_MAX_TRANSITION_BYTES
    + 4
    + 8
    + 4
    + 128
    + 4
    + 64
    + 8
    + 8
    + 1
    + 4
    + 4 * B03_MAX_PAYMENTS
    + B03_MAX_PAYMENTS.div_ceil(8)
    + (B03_MAX_PAYMENTS * 64).div_ceil(8)
    + B03_MAX_INTENTS.div_ceil(8)
    + B03_MAX_PAYMENTS.div_ceil(8);
pub const B03_MAX_MANIFEST_BYTES: usize = b"CEC-HANDOVER-MANIFEST-v3\0".len()
    + 1
    + 4
    + B03_MAX_PROJECTION_BYTES
    + 4
    + 4 * B03_MAX_PAYMENTS
    + B03_MAX_DEPENDENCY_UNION_BYTES
    + B03_MAX_ACTIVE * (4 + B03_MAX_REPORT_INDEX_BYTES);
pub const B03_MAX_ACK_BYTES: usize =
    b"CEC-HANDOVER-INSTALL-v3\0".len() + 4 + B03_MAX_TRANSITION_BYTES + 32 + 4 + 64;
pub const B03_MAX_COMPLETION_BYTES: usize = b"CEC-HANDOVER-COMPLETE-v3\0".len()
    + 4
    + B03_MAX_MANIFEST_BYTES
    + 1
    + B03_MAX_ACTIVE * (4 + B03_MAX_ACK_BYTES);

// B08-only envelope: recompute every dependent byte limit from sixteen cuts.
pub const B08_MAX_TRANSITIONS: u8 = 16;
pub const B08_MAX_INTENTS: usize = B03_MAX_PAYMENTS * 3 * (B08_MAX_TRANSITIONS as usize + 1);
pub const B08_MAX_PROJECTION_BYTES: usize = b"CEC-HANDOVER-SAFETY-v3\0".len()
    + 8
    + 8
    + 1
    + 4 * 4
    + B03_MAX_PAYMENTS * (32 + 1 + 3 * 32 + 1 + 41 + 1)
    + B03_MAX_PAYMENTS * 64 * 75
    + B08_MAX_INTENTS * 73
    + B03_MAX_PAYMENTS * 129;
pub const B08_MAX_REPORT_BYTES: usize = b"CEC-HANDOVER-REPORT-v3\0".len()
    + 4
    + B03_MAX_TRANSITION_BYTES
    + 4
    + 8
    + 4
    + B08_MAX_PROJECTION_BYTES
    + 4
    + 4 * B03_MAX_PAYMENTS
    + B03_MAX_DEPENDENCY_UNION_BYTES
    + 64;
pub const B08_MAX_REPORT_INDEX_BYTES: usize = b"CEC-HANDOVER-REPORT-v3\0".len()
    + 4
    + B03_MAX_TRANSITION_BYTES
    + 4
    + 8
    + 4
    + 128
    + 4
    + 64
    + 8
    + 8
    + 1
    + 4
    + 4 * B03_MAX_PAYMENTS
    + B03_MAX_PAYMENTS.div_ceil(8)
    + (B03_MAX_PAYMENTS * 64).div_ceil(8)
    + B08_MAX_INTENTS.div_ceil(8)
    + B03_MAX_PAYMENTS.div_ceil(8);
pub const B08_MAX_MANIFEST_BYTES: usize = b"CEC-HANDOVER-MANIFEST-v3\0".len()
    + 1
    + 4
    + B08_MAX_PROJECTION_BYTES
    + 4
    + 4 * B03_MAX_PAYMENTS
    + B03_MAX_DEPENDENCY_UNION_BYTES
    + B03_MAX_ACTIVE * (4 + B08_MAX_REPORT_INDEX_BYTES);
pub const B08_MAX_COMPLETION_BYTES: usize = b"CEC-HANDOVER-COMPLETE-v3\0".len()
    + 4
    + B08_MAX_MANIFEST_BYTES
    + 1
    + B03_MAX_ACTIVE * (4 + B03_MAX_ACK_BYTES);
