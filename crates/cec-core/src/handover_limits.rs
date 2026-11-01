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
