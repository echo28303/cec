//! Private W03 development catalog: metadata, durable allocation, checked metadata
//! checkpoints. No financial root, credentials, owner runtime or recovery package.
//! See `docs/wallet-keys/CATALOG.md` for the supported Linux filesystem contract.

#[cfg(not(target_os = "linux"))]
compile_error!("cec-wallet-catalog currently supports Linux local filesystems only");

mod envelope;
mod files;
mod lineage;
mod model;
mod store;

pub use lineage::{StagedCandidate, StagedResolution};
pub use model::*;
pub use store::{Catalog, ImportedSnapshot, LaterAccounts};

/// Maximum complete encrypted metadata-checkpoint size, including its envelope
/// and authentication tag. Aggregate readers can reject a nested length before
/// allocating its buffer; authentication and model validation remain mandatory.
pub const MAX_CHECKPOINT_CIPHERTEXT_BYTES: usize = envelope::MAX_CIPHERTEXT;

/// Independent caller-supplied developer storage key. Not a financial root/leaf.
/// No Debug, serialization, cloning or key-file API is provided. The owned array
/// zeroizes on drop; caller/compiler/cipher-internal copies are not all covered.
pub struct StorageKey(zeroize::Zeroizing<[u8; 32]>);

impl StorageKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(zeroize::Zeroizing::new(bytes))
    }
}

/// Deliberately content-free failures: no label, path, identity or credential dump.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("CATALOG_IO")]
    Io,
    #[error("CATALOG_PERMISSIONS")]
    Permissions,
    #[error("CATALOG_LIMIT")]
    Limit,
    #[error("CATALOG_INVALID")]
    Invalid,
    #[error("CATALOG_AUTHENTICATION")]
    Authentication,
    #[error("CATALOG_ENTROPY")]
    Entropy,
    #[error("CATALOG_BUSY")]
    Busy,
    #[error("CATALOG_LOCK")]
    Lock,
    #[error("CATALOG_CONFLICT")]
    Conflict,
    #[error("CATALOG_STALE")]
    Stale,
    #[error("CATALOG_EXHAUSTED")]
    Exhausted,
    /// Selection may have occurred. Drop, reopen and reconcile the original ID.
    #[error("CATALOG_UNCERTAIN_REOPEN_ORIGINAL_REQUEST")]
    Uncertain,
    #[error("CATALOG_POISONED_REOPEN_ORIGINAL_REQUEST")]
    Poisoned,
    #[error("CATALOG_UNSUPPORTED")]
    Unsupported,
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod fault;
#[cfg(test)]
mod tests;
