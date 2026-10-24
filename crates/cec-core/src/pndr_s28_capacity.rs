//! One prospectively selected finite local S28 service envelope.
//!
//! This DATA is shared by owner, archive worker and provider source graphs.
//! Selection still requires their independently authenticated enrollment/grants.
//! It changes neither ordinary payment bytes nor any earlier profile identity.
use sha2::{Digest, Sha256};

pub struct S28Local;
impl S28Local {
    pub const RAW_ARCHIVE_BYTES: u64 = 32 * 1024 * 1024;
    pub const CIPHERTEXT_ANCESTRY_BYTES: u64 = 28 * 1024 * 1024;
    pub const INITIAL_CIPHERTEXT_BYTES: u64 = 4 * 1024 * 1024;
    pub const GENERATION_GROWTH_BYTES: u64 = 256 * 1024;
    pub const INITIAL_CIPHERTEXT_OBJECTS: u64 = 16384;
    pub const GENERATION_GROWTH_OBJECTS: u64 = 512;
    pub const MAX_SEND_GENERATIONS: u64 = 32;
    pub const MAX_SEND_PUBLICATIONS: usize = 32;
    pub const SEALED_ARCHIVE_BYTES: u64 = 36 * 1024 * 1024;
    pub const ARCHIVE_CHUNK_BYTES: usize = 1024 * 1024;
    pub const MAX_PUBLICATIONS: usize = 64;
    pub const MAX_MEMBERS: usize = 2500;
    pub const MAX_SETS: usize = 400;
    pub const MAX_STATEMENT_BYTES: usize = 1024 * 1024;
    pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
    pub const MAX_OBJECT_BYTES: usize = 8 * 1024 * 1024;
    pub const CONTROL_PLAINTEXT_BYTES: usize = 1024 * 1024;
    pub const CONTROL_SEALED_BYTES: usize = 8 * 1024 * 1024;
    pub const METADATA_BYTES: usize = 512 * 1024 * 1024;
    pub const PROTECTED_BYTES: u64 = 3 * 1024 * 1024 * 1024;
    pub const MAX_INVENTORY_BYTES: usize = 8 * 1024 * 1024 * 1024 + 32 * 1024 * 1024;
    pub const MAX_CATALOG_EVENTS: usize = 4096;
    pub const COMPLETION_RECORDS: usize = 800;
    pub const COMPLETION_BYTES: u64 = 256 * 1024 * 1024;
    pub const COMPLETION_OBJECTS: u64 = 512;
    pub const MAX_EXPORT_MARKS: usize = 65536;
    pub const MAX_PRIVATE_GENERATIONS: usize = 96;
    pub const MAX_NATIVE_HEIGHT: u64 = 128;
    pub const FUNDED_SECONDS: u64 = 604800;
    pub const COMPLETION_SECONDS: u64 = 3600;
    pub const MONETARY_ADMISSION_MARGIN: u64 = 86400;

    pub fn identity() -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-PNDR-S28-LOCAL-COMPLETE-WORKFLOW-v1\0");
        for value in [
            Self::RAW_ARCHIVE_BYTES,
            Self::CIPHERTEXT_ANCESTRY_BYTES,
            Self::INITIAL_CIPHERTEXT_BYTES,
            Self::GENERATION_GROWTH_BYTES,
            Self::INITIAL_CIPHERTEXT_OBJECTS,
            Self::GENERATION_GROWTH_OBJECTS,
            Self::MAX_SEND_GENERATIONS,
            Self::MAX_SEND_PUBLICATIONS as u64,
            Self::SEALED_ARCHIVE_BYTES,
            Self::ARCHIVE_CHUNK_BYTES as u64,
            Self::MAX_PUBLICATIONS as u64,
            Self::MAX_MEMBERS as u64,
            Self::MAX_SETS as u64,
            Self::MAX_STATEMENT_BYTES as u64,
            Self::MAX_BODY_BYTES as u64,
            Self::MAX_OBJECT_BYTES as u64,
            Self::CONTROL_PLAINTEXT_BYTES as u64,
            Self::CONTROL_SEALED_BYTES as u64,
            Self::METADATA_BYTES as u64,
            Self::PROTECTED_BYTES,
            Self::MAX_INVENTORY_BYTES as u64,
            Self::MAX_CATALOG_EVENTS as u64,
            Self::COMPLETION_RECORDS as u64,
            Self::COMPLETION_BYTES,
            Self::COMPLETION_OBJECTS,
            Self::MAX_EXPORT_MARKS as u64,
            Self::MAX_PRIVATE_GENERATIONS as u64,
            Self::MAX_NATIVE_HEIGHT,
            Self::FUNDED_SECONDS,
            Self::COMPLETION_SECONDS,
            Self::MONETARY_ADMISSION_MARGIN,
        ] {
            hash.update(value.to_be_bytes());
        }
        hash.finalize().into()
    }
}

// Private graph aliases keep the transport implementation dependency-light.
pub const RAW_ARCHIVE: usize = S28Local::RAW_ARCHIVE_BYTES as usize;
pub const SEALED_ARCHIVE: usize = S28Local::SEALED_ARCHIVE_BYTES as usize;
pub const CONTROL_PLAINTEXT: usize = S28Local::CONTROL_PLAINTEXT_BYTES;
pub const CONTROL_SEALED: usize = S28Local::CONTROL_SEALED_BYTES;
