//! Versioned local-only durable orchestration. Chain adapters remain responsible
//! for independent consensus/receipt validation; RPC assertions are not evidence.
pub mod adapter;
mod amount;
pub mod engine;
pub mod nam_intent;
pub mod nam_offer;
pub mod nam_terms;
pub mod private_io;
#[cfg(feature = "local-fault-tests")]
pub mod local_fault;
pub mod public_monitor;
pub mod public_policy;
pub mod public_store;
pub mod quote;
pub mod store;
pub mod terms;

pub type Hash = [u8; 32];
pub type Result<T> = std::result::Result<T, Error>;

/// Fixed, secret-safe errors. Underlying RPC/file contents are never formatted.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("SWAP_INVALID_TERMS")]
    Terms,
    #[error("SWAP_INVALID_SIGNATURE")]
    Signature,
    #[error("SWAP_LIMIT")]
    Limit,
    #[error("SWAP_IO")]
    Io,
    #[error("SWAP_PRIVATE_PERMISSIONS")]
    Permissions,
    #[error("SWAP_WRITER_BUSY")]
    Busy,
    #[error("SWAP_JOURNAL_ROLLBACK")]
    Rollback,
    #[error("SWAP_PERSISTENCE_UNCERTAIN")]
    Persistence,
    #[error("SWAP_ENCRYPTION")]
    Encryption,
    #[error("SWAP_ENTROPY")]
    Entropy,
    #[error("SWAP_CAS_CONFLICT")]
    Cas,
    #[error("SWAP_INTENT_CONFLICT")]
    Intent,
    #[error("SWAP_UNKNOWN")]
    Unknown,
    #[error("SWAP_WRONG_NETWORK_OR_ADAPTER")]
    Network,
    #[error("SWAP_PRODUCTION_DISABLED")]
    ProductionDisabled,
    #[error("SWAP_STALE_OBSERVATION")]
    Stale,
    #[error("SWAP_UNSAFE_DEADLINE")]
    Deadline,
    #[error("SWAP_TRUSTED_SIGNING_HISTORY_REQUIRED")]
    SigningHistory,
    #[error("SWAP_UNSUPPORTED_SIGNER")]
    Signer,
    #[error("SWAP_INSUFFICIENT_FEE_RESERVE")]
    Fee,
    #[error("SWAP_INVALID_STATE")]
    State,
    #[error("SWAP_OBSERVATION_INVALID")]
    Observation,
    #[error("SWAP_CAPABILITY_UNSUPPORTED")]
    CapabilityUnsupported,
    #[error("SWAP_ADAPTER_FAILURE")]
    Adapter,
    #[error("SWAP_EXTERNAL_NONCE_CONFLICT")]
    NonceConflict,
}

pub(crate) fn hash(bytes: &[u8]) -> Hash {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// No Debug, no Display. The caller must deliberately access secret bytes.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct Secret([u8; 32]);
impl Secret {
    pub fn generate() -> Result<Self> {
        use rand_core::RngCore;
        let mut bytes = [0; 32];
        rand_core::OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| Error::Entropy)?;
        Ok(Self(bytes))
    }
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub fn hashlock(&self) -> Hash {
        hash(&self.0)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
impl Drop for Secret {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}
