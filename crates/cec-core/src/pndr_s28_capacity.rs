//! One prospectively selected finite local S28 service envelope.
//!
//! This DATA is shared by owner, archive worker and provider source graphs.
//! Selection still requires their independently authenticated enrollment/grants.
//! It changes neither ordinary payment bytes nor any earlier profile identity.
// This module is also included by dependency-light PNDR workers. Keep the
// shared H01 constants independent of crate-root financial protocol modules.
#[path = "handover_limits.rs"]
pub(crate) mod handover_limits;

use sha2::{Digest, Sha256};

pub struct S28Local;
impl S28Local {
    // Nine issuer commands reserve the existing per-command allowance. Retain
    // 96 setup/import/history generations and 64 base publications. Generation
    // reservation uses a strict upper bound, so 384 planned generations need 385.
    pub const MAX_PRIVATE_GENERATIONS: usize = 9 * Self::MAX_SEND_GENERATIONS as usize + 96 + 1;
    pub const MAX_PUBLICATIONS: usize = 9 * Self::MAX_SEND_PUBLICATIONS + 64;
    pub const RAW_ARCHIVE_BYTES: u64 = 207 * 1024 * 1024 / 2;
    pub const CIPHERTEXT_ANCESTRY_BYTES: u64 = Self::INITIAL_CIPHERTEXT_BYTES
        + Self::MAX_PRIVATE_GENERATIONS as u64 * Self::GENERATION_GROWTH_BYTES;
    pub const INITIAL_CIPHERTEXT_BYTES: u64 = 4 * 1024 * 1024;
    pub const GENERATION_GROWTH_BYTES: u64 = 256 * 1024;
    pub const INITIAL_CIPHERTEXT_OBJECTS: u64 = 16384;
    pub const GENERATION_GROWTH_OBJECTS: u64 = 512;
    pub const MAX_SEND_GENERATIONS: u64 = 32;
    pub const MAX_SEND_PUBLICATIONS: usize = 32;
    // The 103.5MiB stream includes more than 3MiB of fixed export metadata.
    // Existing sealed framing fits 112MiB. Eight-MiB archive chunks retain the
    // existing object ceiling while keeping the full closure's control intent
    // within its unchanged u8 count of 7000-byte plaintext pieces.
    pub const SEALED_ARCHIVE_BYTES: u64 = 112 * 1024 * 1024;
    pub const ARCHIVE_CHUNK_BYTES: usize = Self::MAX_OBJECT_BYTES;
    pub const MAX_MEMBERS: usize = Self::MAX_PUBLICATIONS
        * ((Self::SEALED_ARCHIVE_BYTES as usize).div_ceil(Self::ARCHIVE_CHUNK_BYTES) + 2)
        + 4;
    pub const MAX_SETS: usize = Self::MAX_PUBLICATIONS
        * (((Self::SEALED_ARCHIVE_BYTES as usize).div_ceil(Self::ARCHIVE_CHUNK_BYTES) + 1)
            .div_ceil(8)
            + 1)
        + 2;
    pub const MAX_STATEMENT_BYTES: usize = 1_750_000;
    pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
    pub const MAX_OBJECT_BYTES: usize = 8 * 1024 * 1024;
    pub const CONTROL_PLAINTEXT_BYTES: usize = 255 * 7000;
    pub const CONTROL_SEALED_BYTES: usize = 8 * 1024 * 1024;
    pub const METADATA_BYTES: usize = 1024 * 1024 * 1024;
    pub const PROTECTED_BYTES: u64 = 42 * 1024 * 1024 * 1024;
    pub const MAX_INVENTORY_BYTES: usize = 2 * Self::PROTECTED_BYTES as usize + 32 * 1024 * 1024;
    pub const MAX_CATALOG_EVENTS: usize =
        Self::MAX_MEMBERS + Self::MAX_SETS + Self::COMPLETION_RECORDS;
    pub const COMPLETION_RECORDS: usize = 2 * Self::MAX_SETS;
    pub const COMPLETION_BYTES: u64 = 256 * 1024 * 1024;
    pub const COMPLETION_OBJECTS: u64 = 512;
    pub const NAMESPACE_OBJECTS: u32 =
        8 + Self::MAX_MEMBERS as u32 + Self::COMPLETION_OBJECTS as u32;
    pub const NAMESPACE_BYTES: u64 =
        8 * Self::MAX_OBJECT_BYTES as u64 + Self::PROTECTED_BYTES + Self::COMPLETION_BYTES;
    // Distinct delivery, archive and control grants. Each remains constrained
    // by the independently enforced shared namespace and funded policy totals.
    pub const PUT_BYTES: [u64; 3] = [
        384 * 1024 * 1024,
        Self::MAX_PUBLICATIONS as u64 * Self::SEALED_ARCHIVE_BYTES,
        (Self::MAX_PUBLICATIONS as u64 + 1) * Self::CONTROL_SEALED_BYTES as u64,
    ];
    pub const PUT_OBJECTS: [u32; 3] = [
        (Self::MAX_PUBLICATIONS * 8 + 8) as u32,
        (Self::MAX_PUBLICATIONS
            * (Self::SEALED_ARCHIVE_BYTES as usize).div_ceil(Self::ARCHIVE_CHUNK_BYTES))
            as u32,
        (Self::MAX_PUBLICATIONS + 1) as u32,
    ];
    pub const MAX_EXPORT_MARKS: usize = Self::INITIAL_CIPHERTEXT_OBJECTS as usize
        + Self::MAX_PRIVATE_GENERATIONS * Self::GENERATION_GROWTH_OBJECTS as usize;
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
            Self::NAMESPACE_OBJECTS as u64,
            Self::NAMESPACE_BYTES,
            Self::PUT_BYTES[0],
            Self::PUT_BYTES[1],
            Self::PUT_BYTES[2],
            Self::PUT_OBJECTS[0] as u64,
            Self::PUT_OBJECTS[1] as u64,
            Self::PUT_OBJECTS[2] as u64,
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

/// Separate prospective I5 development profile. Every storage, funding and
/// per-command bound is the unchanged S28 envelope; only the authenticated
/// native replay horizon differs. Selecting these DATA grants no authority.
pub struct DposI5Local;
impl DposI5Local {
    pub const MAX_NATIVE_HEIGHT: u64 = 4096;

    pub fn identity() -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-PNDR-DPOS-I5-LOCAL-COMPLETE-WORKFLOW-v1\0");
        hash.update(S28Local::identity());
        hash.update(Self::MAX_NATIVE_HEIGHT.to_be_bytes());
        hash.finalize().into()
    }
}

/// Fixed-four-member native consensus and reward-only development profile.
/// This identity grants no client financial, PNDR or membership authority.
/// The native history horizon remains the existing bounded local horizon.
pub struct DposP3Local;
impl DposP3Local {
    pub const MEMBERS: usize = 4;
    pub const MAX_NATIVE_HEIGHT: u64 = DposI5Local::MAX_NATIVE_HEIGHT;

    pub fn identity() -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-DPOS-S05-P3-LOCAL-REWARD-ONLY-v1\0");
        hash.update((Self::MEMBERS as u64).to_be_bytes());
        hash.update(Self::MAX_NATIVE_HEIGHT.to_be_bytes());
        hash.finalize().into()
    }
}

/// Exact fixed-four native financial development contract. The distinct
/// identity binds the existing native horizon and all-four handover domain;
/// selecting these data alone grants no startup or signing authority.
pub struct DposP5Local;
impl DposP5Local {
    pub const MEMBERS: usize = DposP3Local::MEMBERS;
    pub const MAX_NATIVE_HEIGHT: u64 = DposP3Local::MAX_NATIVE_HEIGHT;

    pub fn identity() -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-DPOS-S05-P5-LOCAL-NATIVE-FINANCIAL-v1\0");
        hash.update(DposP3Local::identity());
        for bound in [
            handover_limits::MAX_LOCAL_PAYMENTS as u64,
            handover_limits::MAX_PAYMENTS as u64,
            handover_limits::MAX_TRANSITIONS as u64,
            handover_limits::MAX_DEPENDENCY_BYTES as u64,
            handover_limits::MAX_REPORT_BYTES as u64,
            handover_limits::MAX_MANIFEST_BYTES as u64,
            handover_limits::MAX_COMPLETION_BYTES as u64,
        ] {
            hash.update(bound.to_be_bytes());
        }
        hash.finalize().into()
    }
}

/// Native fixed-four owner-payment profile. This identity is deliberately
/// separate from both P5 native and P6 PNDR capacity; data grants no authority.
pub struct DposP6Local;
impl DposP6Local {
    pub const MEMBERS: usize = DposP5Local::MEMBERS;
    pub const MAX_NATIVE_HEIGHT: u64 = DposP5Local::MAX_NATIVE_HEIGHT;

    pub fn identity() -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-DPOS-S05-P6-LOCAL-OWNER-NATIVE-TRANSFER-v1\0");
        hash.update(DposP5Local::identity());
        hash.finalize().into()
    }
}

/// Fixed-four native finalized-prefix commission SHARE materialization only.
/// All handover, storage and native-height bounds remain the existing P5 domain.
/// This data identity grants neither startup nor owner signing authority.
pub struct DposP7Local;
impl DposP7Local {
    pub const MEMBERS: usize = DposP5Local::MEMBERS;
    pub const MAX_NATIVE_HEIGHT: u64 = DposP5Local::MAX_NATIVE_HEIGHT;

    pub fn identity() -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-DPOS-S05-P7-LOCAL-PREFIX-COMMISSION-SHARES-v1\0");
        hash.update(DposP5Local::identity());
        hash.finalize().into()
    }
}

/// Fixed-four native commission Reserve capture and delayed realization only.
/// Shares P8's finite completion envelope without changing any earlier identity.
pub struct DposP9Local;
impl DposP9Local {
    pub const MEMBERS: usize = DposP5Local::MEMBERS;
    pub const MAX_NATIVE_HEIGHT: u64 = DposP5Local::MAX_NATIVE_HEIGHT;

    pub fn identity() -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-DPOS-S05-P9-LOCAL-CAPTURE-REALIZE-RESERVE-v1\0");
        hash.update(DposP5Local::identity());
        hash.finalize().into()
    }
}

/// Fixed-four original-kit Reserve recovery using the same original provider pair.
/// Monetary operations and finite bounds are unchanged; this distinct identity
/// does not grant validator recovery, provider replacement or weighted recovery.
pub struct DposP10Local;
impl DposP10Local {
    pub const MEMBERS: usize = DposP9Local::MEMBERS;
    pub const MAX_NATIVE_HEIGHT: u64 = DposP9Local::MAX_NATIVE_HEIGHT;

    pub fn identity() -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-DPOS-S05-P10-LOCAL-ORIGINAL-KIT-RESERVE-RECOVERY-v1\0");
        hash.update(DposP9Local::identity());
        hash.finalize().into()
    }
}

/// Existing commission SHARE opening recovery, then disjoint prefix continuation.
/// Reuses the fixed-four P7 monetary and completion envelope; no public authority.
pub struct DposP11Local;
impl DposP11Local {
    pub const MEMBERS: usize = DposP7Local::MEMBERS;
    pub const MAX_NATIVE_HEIGHT: u64 = DposP7Local::MAX_NATIVE_HEIGHT;

    pub fn identity() -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-DPOS-S05-P11-LOCAL-ORIGINAL-KIT-SHARE-RECOVERY-v1\0");
        hash.update(DposP7Local::identity());
        hash.finalize().into()
    }
}

/// Fresh fixed-four NAM shared-fee integration. This identity grants no public
/// admission and preserves the existing native financial/handover bounds.
pub struct NamS10Local;
impl NamS10Local {
    pub const MEMBERS: usize = DposP5Local::MEMBERS;
    pub const MAX_NATIVE_HEIGHT: u64 = DposP5Local::MAX_NATIVE_HEIGHT;

    pub fn identity() -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-NAM-S10-LOCAL-SHARED-FEES-v1\0");
        hash.update(DposP5Local::identity());
        hash.finalize().into()
    }
}

/// Fresh current NAM money, shared fees and original-pair recovery. The
/// service envelope stays I5; this identity grants no S28 replacement authority.
pub struct NamS12Local;
impl NamS12Local {
    pub const MEMBERS: usize = DposP5Local::MEMBERS;
    pub const MAX_NATIVE_HEIGHT: u64 = DposP5Local::MAX_NATIVE_HEIGHT;
    pub fn identity() -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-NAM-S12-LOCAL-ORIGINAL-PAIR-SHARED-FEES-v1\0");
        hash.update(DposP5Local::identity());
        hash.update(DposI5Local::identity());
        hash.finalize().into()
    }
}

/// S06 native format and stable original key slots. The selected clock is
/// separately encoded in the authenticated descriptor; this identity is data,
/// never startup, financial-signing or public admission authority.
pub struct DposS06Local;
impl DposS06Local {
    pub const MEMBERS: usize = 4;
    pub const MIN_ACTIVE_MEMBERS: usize = 3;
    pub const MAX_NATIVE_HEIGHT: u64 = handover_limits::S06_MAX_NATIVE_HEIGHT;
    pub const EPOCH_BLOCKS: u64 = handover_limits::S06_EPOCH_BLOCKS;
    pub const BLOCK_INTERVAL_MS: u64 = handover_limits::S06_BLOCK_INTERVAL_MS;
    pub const MAX_HANDOVER_TRANSITIONS: u8 = handover_limits::S06_MAX_TRANSITIONS;
    pub const MAX_HANDOVER_INTENTS: usize = handover_limits::S06_MAX_INTENTS;
    pub const MAX_HANDOVER_PROJECTION_BYTES: usize = handover_limits::S06_MAX_PROJECTION_BYTES;
    pub const MAX_HANDOVER_ENCODED_PROJECTION_BYTES: usize =
        handover_limits::S06_MAX_PROJECTION_ENCODED_BYTES;
    pub const MAX_HANDOVER_REPORT_BYTES: usize = handover_limits::S06_MAX_REPORT_BYTES;
    pub const MAX_HANDOVER_MANIFEST_BYTES: usize = handover_limits::S06_MAX_MANIFEST_BYTES;
    pub const MAX_HANDOVER_COMPLETION_BYTES: usize = handover_limits::S06_MAX_COMPLETION_BYTES;
    pub const MAX_HANDOVER_CERTIFICATE_BYTES: usize = handover_limits::S06_MAX_CERTIFICATE_BYTES;
    pub fn identity() -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-DPOS-S06-LOCAL-FAST12S-E5-SUBSET-RECOVERY-v3\0");
        hash.update(NamS12Local::identity());
        hash.update((Self::MEMBERS as u64).to_be_bytes());
        hash.update((Self::MIN_ACTIVE_MEMBERS as u64).to_be_bytes());
        for bound in [
            Self::MAX_HANDOVER_TRANSITIONS as u64,
            Self::MAX_HANDOVER_INTENTS as u64,
            Self::MAX_HANDOVER_PROJECTION_BYTES as u64,
            Self::MAX_HANDOVER_REPORT_BYTES as u64,
            Self::MAX_HANDOVER_MANIFEST_BYTES as u64,
            Self::MAX_HANDOVER_COMPLETION_BYTES as u64,
            handover_limits::S06_LOCAL_DEPENDENCY_BYTES as u64,
            handover_limits::S06_GLOBAL_DEPENDENCY_BYTES as u64,
            handover_limits::S06_MAX_CERTIFICATE_BYTES as u64,
            Self::MAX_NATIVE_HEIGHT,
            Self::EPOCH_BLOCKS,
            Self::BLOCK_INTERVAL_MS,
        ] {
            hash.update(bound.to_be_bytes());
        }
        hash.update(b"CEC-DPOS-S06-PROSPECTIVE-5:6:7-CLOCK-v1\0");
        hash.finalize().into()
    }
}

/// Distinct S18-P2 closed profile; reuses bounded H01 sizes, never S06 authority.
pub struct SwapsS18Local;
impl SwapsS18Local {
    pub const MEMBERS: usize = 4;
    pub const MAX_NATIVE_HEIGHT: u64 = handover_limits::S06_MAX_NATIVE_HEIGHT;
    pub const EPOCH_BLOCKS: u64 = handover_limits::S06_EPOCH_BLOCKS;
    pub const BLOCK_INTERVAL_MS: u64 = handover_limits::S06_BLOCK_INTERVAL_MS;
    pub const MAX_HANDOVER_TRANSITIONS: u8 = handover_limits::S06_MAX_TRANSITIONS;
    pub const MAX_HANDOVER_INTENTS: usize = handover_limits::S06_MAX_INTENTS;
    pub const MAX_HANDOVER_PROJECTION_BYTES: usize = handover_limits::S06_MAX_PROJECTION_BYTES;
    pub const MAX_HANDOVER_ENCODED_PROJECTION_BYTES: usize =
        handover_limits::S06_MAX_PROJECTION_ENCODED_BYTES;
    pub const MAX_HANDOVER_REPORT_BYTES: usize = handover_limits::S06_MAX_REPORT_BYTES;
    pub const MAX_HANDOVER_MANIFEST_BYTES: usize = handover_limits::S06_MAX_MANIFEST_BYTES;
    pub const MAX_HANDOVER_COMPLETION_BYTES: usize = handover_limits::S06_MAX_COMPLETION_BYTES;
    pub const MAX_HANDOVER_CERTIFICATE_BYTES: usize = handover_limits::S06_MAX_CERTIFICATE_BYTES;
    pub fn identity() -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-SWAPS-S18-P2-LOCAL-FIXED4-12S-E5-BTC-HANDOVER-RECOVERY-v1\0");
        hash.update(NamS12Local::identity());
        hash.update((Self::MEMBERS as u64).to_be_bytes());
        for bound in [
            Self::MAX_HANDOVER_TRANSITIONS as u64,
            Self::MAX_HANDOVER_INTENTS as u64,
            Self::MAX_HANDOVER_PROJECTION_BYTES as u64,
            Self::MAX_HANDOVER_REPORT_BYTES as u64,
            Self::MAX_HANDOVER_MANIFEST_BYTES as u64,
            Self::MAX_HANDOVER_COMPLETION_BYTES as u64,
            handover_limits::S06_LOCAL_DEPENDENCY_BYTES as u64,
            handover_limits::S06_GLOBAL_DEPENDENCY_BYTES as u64,
            handover_limits::S06_MAX_CERTIFICATE_BYTES as u64,
            Self::MAX_NATIVE_HEIGHT,
            Self::EPOCH_BLOCKS,
            Self::BLOCK_INTERVAL_MS,
        ] {
            hash.update(bound.to_be_bytes());
        }
        hash.finalize().into()
    }
}

/// Exact fixed-committee S04 wallet/native development identity. Services keep
/// their original finite I5 capacity; this identity grants no startup authority.
pub struct SwapsS04Local;
impl SwapsS04Local {
    pub const MEMBERS: usize = 4;
    pub const MAX_NATIVE_HEIGHT: u64 = DposI5Local::MAX_NATIVE_HEIGHT;
    pub const BLOCK_INTERVAL_MS: u64 = 12_000;
    pub fn identity() -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-SWAPS-S04-LOCAL-FIXED4-12S-ORIGINAL-RECOVERY-v1\0");
        hash.update(NamS12Local::identity());
        hash.update((Self::MEMBERS as u64).to_be_bytes());
        hash.update(Self::BLOCK_INTERVAL_MS.to_be_bytes());
        hash.finalize().into()
    }
}

/// Independently selected current-NAM/local-EVM development profile. This
/// preserves the fixed-four clock and epoch rules; admission needs its own permit.
pub struct SwapsS05Local;
impl SwapsS05Local {
    pub const MEMBERS: usize = 4;
    pub const MAX_NATIVE_HEIGHT: u64 = DposI5Local::MAX_NATIVE_HEIGHT;
    pub const BLOCK_INTERVAL_MS: u64 = 12_000;
    pub const EPOCH_BLOCKS: u64 = 240;
    pub fn identity() -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-SWAPS-S05-LOCAL-FIXED4-12S-NAM-EVM-v1\0");
        hash.update(NamS12Local::identity());
        hash.update((Self::MEMBERS as u64).to_be_bytes());
        hash.update(Self::BLOCK_INTERVAL_MS.to_be_bytes());
        hash.update(Self::EPOCH_BLOCKS.to_be_bytes());
        hash.finalize().into()
    }
}

/// Fresh ETH/current-NAM local profile; no retained permit is converted.
pub struct SwapsS06Local;
impl SwapsS06Local {
    pub const MEMBERS: usize = 4;
    pub const MAX_NATIVE_HEIGHT: u64 = DposI5Local::MAX_NATIVE_HEIGHT;
    pub const BLOCK_INTERVAL_MS: u64 = 12_000;
    pub const EPOCH_BLOCKS: u64 = 5;
    pub fn identity() -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-SWAPS-S06-LOCAL-FIXED4-12S-NAM-ETH-EVM-v1\0");
        hash.update(NamS12Local::identity());
        hash.update((Self::MEMBERS as u64).to_be_bytes());
        hash.update(Self::BLOCK_INTERVAL_MS.to_be_bytes());
        hash.update(Self::EPOCH_BLOCKS.to_be_bytes());
        hash.finalize().into()
    }
}

/// Fresh Bitcoin/current-NAM local profile; historical permits remain separate.
pub struct SwapsS09Local;
impl SwapsS09Local {
    pub const MEMBERS: usize = 4;
    pub const MAX_NATIVE_HEIGHT: u64 = DposI5Local::MAX_NATIVE_HEIGHT;
    pub const BLOCK_INTERVAL_MS: u64 = 12_000;
    pub const EPOCH_BLOCKS: u64 = 5;
    pub fn identity() -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-SWAPS-S09-LOCAL-FIXED4-12S-NAM-BTC-OFFER-v1\0");
        hash.update(NamS12Local::identity());
        hash.update((Self::MEMBERS as u64).to_be_bytes());
        hash.update(Self::BLOCK_INTERVAL_MS.to_be_bytes());
        hash.update(Self::EPOCH_BLOCKS.to_be_bytes());
        hash.finalize().into()
    }
}

pub struct SwapsS07Local;
impl SwapsS07Local {
    pub const MEMBERS: usize = 4;
    pub const MAX_NATIVE_HEIGHT: u64 = DposI5Local::MAX_NATIVE_HEIGHT;
    pub const BLOCK_INTERVAL_MS: u64 = 12_000;
    pub const EPOCH_BLOCKS: u64 = 5;
    pub fn identity() -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-SWAPS-S07-LOCAL-FIXED4-12S-NAM-BTC-v1\0");
        hash.update(NamS12Local::identity());
        hash.update((Self::MEMBERS as u64).to_be_bytes());
        hash.update(Self::BLOCK_INTERVAL_MS.to_be_bytes());
        hash.update(Self::EPOCH_BLOCKS.to_be_bytes());
        hash.finalize().into()
    }
}

/// Fresh monitored-recovery Bitcoin/current-NAM local profile; historical permits remain separate.
pub struct SwapsS08Local;
impl SwapsS08Local {
    pub const MEMBERS: usize = 4;
    pub const MAX_NATIVE_HEIGHT: u64 = DposI5Local::MAX_NATIVE_HEIGHT;
    pub const BLOCK_INTERVAL_MS: u64 = 12_000;
    pub const EPOCH_BLOCKS: u64 = 5;
    pub fn identity() -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-SWAPS-S08-LOCAL-FIXED4-12S-NAM-BTC-v1\0");
        hash.update(NamS12Local::identity());
        hash.update((Self::MEMBERS as u64).to_be_bytes());
        hash.update(Self::BLOCK_INTERVAL_MS.to_be_bytes());
        hash.update(Self::EPOCH_BLOCKS.to_be_bytes());
        hash.finalize().into()
    }
}

/// Prospective accelerated local clock. Choosing a value does not authorize
/// enrollment; it must be selected after preflight and frozen in genesis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct S06TimingProfile {
    pub unit_seconds: u64,
}
impl S06TimingProfile {
    pub fn from_seconds(trust: u64, evidence: u64, unbonding: u64) -> Option<Self> {
        let unit = trust.checked_div(5)?;
        (unit > 0
            && unit <= 86400
            && trust == unit * 5
            && evidence == unit * 6
            && unbonding == unit * 7)
            .then_some(Self { unit_seconds: unit })
    }
    pub fn seconds(self) -> Option<[u64; 3]> {
        Self::from_seconds(
            self.unit_seconds.checked_mul(5)?,
            self.unit_seconds.checked_mul(6)?,
            self.unit_seconds.checked_mul(7)?,
        )?;
        Some([
            self.unit_seconds * 5,
            self.unit_seconds * 6,
            self.unit_seconds * 7,
        ])
    }
}

// Private graph aliases keep the transport implementation dependency-light.
pub const RAW_ARCHIVE: usize = S28Local::RAW_ARCHIVE_BYTES as usize;
pub const SEALED_ARCHIVE: usize = S28Local::SEALED_ARCHIVE_BYTES as usize;
pub const CONTROL_PLAINTEXT: usize = S28Local::CONTROL_PLAINTEXT_BYTES;
pub const CONTROL_SEALED: usize = S28Local::CONTROL_SEALED_BYTES;

#[cfg(test)]
mod native_identity_tests {
    use super::*;
    // This module is also source-included by the dependency-light mailbox.
    fn encode_hex(bytes: impl AsRef<[u8]>) -> String {
        bytes
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
    #[test]
    fn swaps_s18_identity_binds_distinct_bounded_handover_profile() {
        assert_eq!(
            encode_hex(SwapsS18Local::identity()),
            "d1b58f1df4d45fd4967b7395e7c0889c58e214aac68b75152603285a41a9498c"
        );
        assert_ne!(SwapsS18Local::identity(), DposS06Local::identity());
        assert_ne!(SwapsS18Local::identity(), SwapsS09Local::identity());
        assert_eq!(
            (
                SwapsS18Local::MEMBERS,
                SwapsS18Local::BLOCK_INTERVAL_MS,
                SwapsS18Local::EPOCH_BLOCKS,
                SwapsS18Local::MAX_NATIVE_HEIGHT,
                SwapsS18Local::MAX_HANDOVER_TRANSITIONS
            ),
            (4, 12000, 5, 4096, 50)
        );
        assert!(
            include_str!("../../../tools/engine-guard/dpos_p3.go").contains(&format!(
                "const swapsS18Profile = \"{}\"",
                encode_hex(SwapsS18Local::identity())
            ))
        );
    }
    #[test]
    fn swaps_s09_identity_authenticates_fresh_purpose_cadence_and_epoch() {
        assert_eq!(
            encode_hex(SwapsS09Local::identity()),
            "521fd373c0903c6a294e3ae419e004184982722bd6401b195ee6113031771d6c"
        );
        assert_ne!(SwapsS09Local::identity(), SwapsS07Local::identity());
        assert_ne!(SwapsS09Local::identity(), SwapsS08Local::identity());
        assert_eq!(
            (
                SwapsS09Local::MEMBERS,
                SwapsS09Local::BLOCK_INTERVAL_MS,
                SwapsS09Local::EPOCH_BLOCKS
            ),
            (4, 12000, 5)
        );
        assert!(
            include_str!("../../../tools/engine-guard/dpos_p3.go").contains(&format!(
                "const swapsS09Profile = \"{}\"",
                encode_hex(SwapsS09Local::identity())
            ))
        );
    }
    #[test]
    fn swaps_s08_identity_matches_native_guard_and_stays_separate() {
        assert_ne!(SwapsS08Local::identity(), SwapsS07Local::identity());
        assert_eq!(
            encode_hex(SwapsS08Local::identity()),
            "e6df6597b8fd4d34868f0cb7f3ea49d1a657bf1d8c052f9d3b80e3531c10b1fc"
        );
        assert_eq!(
            (
                SwapsS08Local::MEMBERS,
                SwapsS08Local::BLOCK_INTERVAL_MS,
                SwapsS08Local::EPOCH_BLOCKS
            ),
            (4, 12_000, 5)
        );
        // Retained S07 domains and native guard selection must stay unchanged.
        assert_eq!(
            encode_hex(SwapsS07Local::identity()),
            "d628f4560eb3a8e7a7b58b1f917ec23c96f5775f86f87b1bd6fbef79fd1d24ee"
        );
        assert!(
            include_str!("../../../tools/engine-guard/dpos_p3.go").contains(&format!(
                "const swapsS08Profile = \"{}\"",
                encode_hex(SwapsS08Local::identity())
            ))
        );
    }
    #[test]
    fn swaps_s04_identity_matches_native_guard_and_stays_separate() {
        assert_eq!(
            SwapsS04Local::identity(),
            [
                0x96, 0x8a, 0x4e, 0x68, 0x73, 0x8f, 0x47, 0x7c, 0x14, 0xda, 0xef, 0xef, 0xb0, 0xb3,
                0xdd, 0xdc, 0x33, 0x8f, 0xb4, 0xbe, 0x1d, 0x32, 0xc2, 0x0e, 0x9c, 0x81, 0xbc, 0x20,
                0x91, 0xc8, 0x9d, 0x55,
            ]
        );
        assert_ne!(SwapsS07Local::identity(), SwapsS06Local::identity());
        assert_eq!(
            encode_hex(SwapsS07Local::identity()),
            "d628f4560eb3a8e7a7b58b1f917ec23c96f5775f86f87b1bd6fbef79fd1d24ee"
        );
        assert_eq!(SwapsS07Local::MEMBERS, 4);
        assert_eq!(SwapsS07Local::BLOCK_INTERVAL_MS, 12_000);
        assert_eq!(SwapsS07Local::EPOCH_BLOCKS, 5);
        assert_ne!(SwapsS06Local::identity(), SwapsS05Local::identity());
        assert_eq!(
            SwapsS06Local::identity()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            "344dc8d471487a508df1fb98355dd1c8fc5779611635ef60c959b5a1d1e03fec"
        );
        assert_eq!(SwapsS06Local::MEMBERS, 4);
        assert_eq!(SwapsS06Local::BLOCK_INTERVAL_MS, 12_000);
        assert_eq!(SwapsS06Local::EPOCH_BLOCKS, 5);
        assert_ne!(SwapsS05Local::identity(), SwapsS04Local::identity());
        assert_ne!(SwapsS05Local::identity(), DposS06Local::identity());
        assert_eq!(SwapsS05Local::MEMBERS, 4);
        assert_eq!(SwapsS05Local::BLOCK_INTERVAL_MS, 12_000);
        assert_eq!(SwapsS05Local::EPOCH_BLOCKS, 240);
        assert_ne!(SwapsS04Local::identity(), DposS06Local::identity());
        assert_ne!(SwapsS04Local::identity(), NamS12Local::identity());
        assert_eq!(SwapsS04Local::MEMBERS, 4);
        assert_eq!(SwapsS04Local::BLOCK_INTERVAL_MS, 12_000);
    }
    #[test]
    fn s06_identity_and_prospective_clock_are_distinct() {
        assert_eq!(
            DposS06Local::identity(),
            [
                0x7a, 0x2a, 0xe7, 0x62, 0x20, 0xe9, 0x5f, 0x0c, 0xa9, 0x1a, 0xd3, 0xcd, 0x62, 0x34,
                0xb6, 0x97, 0xed, 0x0b, 0x53, 0xa5, 0x50, 0x2e, 0x4d, 0xc3, 0x70, 0x4b, 0xa5, 0xe6,
                0xbd, 0xab, 0xff, 0xde,
            ]
        );
        assert_eq!(DposS06Local::EPOCH_BLOCKS, 5);
        assert_eq!(DposS06Local::BLOCK_INTERVAL_MS, 12_000);
        assert_eq!(DposS06Local::MAX_NATIVE_HEIGHT, 4096);
        assert_eq!(DposS06Local::MAX_HANDOVER_TRANSITIONS, 50);
        // The retired S06v2 identity cannot select this replacement envelope.
        assert_ne!(
            DposS06Local::identity(),
            [
                0xe2, 0xd7, 0xf7, 0x28, 0x4f, 0xf7, 0x46, 0x37, 0x51, 0x7c, 0xa7, 0x1a, 0xfc, 0x0c,
                0x3a, 0x00, 0xb3, 0x94, 0xa8, 0x03, 0x05, 0x41, 0x65, 0x9b, 0x59, 0x27, 0x53, 0xdf,
                0x0f, 0x2b, 0x82, 0xb2,
            ]
        );
        assert_ne!(DposS06Local::identity(), NamS12Local::identity());
        assert_ne!(DposS06Local::identity(), DposP11Local::identity());
        for unit in [1, 100, 600, 86400] {
            let clock = S06TimingProfile::from_seconds(5 * unit, 6 * unit, 7 * unit).unwrap();
            assert_eq!(clock.seconds(), Some([5 * unit, 6 * unit, 7 * unit]));
            assert!(S06TimingProfile::from_seconds(5 * unit, 6 * unit + 1, 7 * unit).is_none());
        }
        for clock in [
            [0, 0, 0],
            [6, 7, 8],
            [432005, 518406, 604807],
            [u64::MAX; 3],
        ] {
            assert!(S06TimingProfile::from_seconds(clock[0], clock[1], clock[2]).is_none());
        }
    }
    #[test]
    fn s12_native_identity_is_distinct_and_matches_native_guard() {
        assert_eq!(
            NamS12Local::identity(),
            [
                0xc8, 0xbd, 0xc8, 0x69, 0x27, 0xbd, 0x1b, 0xbb, 0x08, 0xe2, 0x2e, 0x8a, 0x62, 0x9e,
                0x4b, 0x5a, 0x5f, 0xa9, 0x2c, 0x21, 0x5a, 0x54, 0x6c, 0xf5, 0xb8, 0x25, 0xea, 0x83,
                0x2f, 0x99, 0xa8, 0x66
            ]
        );
        assert_ne!(NamS12Local::identity(), NamS10Local::identity());
        assert_ne!(NamS12Local::identity(), DposI5Local::identity());
        assert_ne!(NamS12Local::identity(), S28Local::identity());
    }
    #[test]
    fn p5_p6_native_identity_bytes_remain_stable() {
        assert_eq!(
            DposP5Local::identity(),
            [
                0x8d, 0xd8, 0xe7, 0xba, 0xb4, 0xef, 0xbf, 0x02, 0x63, 0x8f, 0x72, 0xee, 0x13, 0x99,
                0xfc, 0x65, 0x9e, 0x89, 0xda, 0x2c, 0x8c, 0xb8, 0xc6, 0x02, 0xc6, 0xbb, 0x49, 0xb8,
                0x1d, 0x0f, 0x3e, 0xae
            ]
        );
        assert_eq!(
            DposP6Local::identity(),
            [
                0x84, 0x2c, 0xdc, 0xaa, 0x19, 0x6b, 0x43, 0xe8, 0x86, 0x6d, 0xd0, 0xb2, 0xdb, 0x1c,
                0xb6, 0x5c, 0x30, 0x21, 0xd8, 0x10, 0x5d, 0x04, 0xd1, 0xbb, 0x2b, 0x45, 0x2f, 0x27,
                0xc1, 0xc1, 0x97, 0x6e
            ]
        );
    }
}
