//! Canonical CEC encoding and deterministic protocol transitions.

pub mod block_context;
pub mod certificate;
pub mod conditional;
mod certificate_cache;
pub mod cj;
pub mod handover;
#[cfg(target_os = "linux")]
pub mod local_socket;
pub mod pndr_arrangement;
pub mod pndr_authority_renewal;
pub mod pndr_directory;
pub mod pndr_nam_binding;
pub mod pndr_nam_s10_binding;
pub mod pndr_p10_binding;
pub mod pndr_p11_binding;
pub mod pndr_p6_binding;
pub mod pndr_p7_binding;
pub mod pndr_p9_binding;
pub mod pndr_private_intent;
pub mod pndr_private_routes;
#[cfg(feature = "pndr-ledger-candidate")]
pub mod pndr_public_framing;
pub mod pndr_publication;
pub use pndr_publication::s28_capacity as pndr_s28_capacity;
pub mod pndr_s28_grant;
pub mod pndr_send_protection;
pub mod pndr_terminal;
pub mod protocol;
pub mod recovery;
pub mod recovery_v2;
pub mod swap;
pub mod wire;

pub type Id = [u8; 32];
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("MALFORMED")]
    Malformed,
    #[error("LIMIT_EXCEEDED")]
    LimitExceeded,
    #[error("WRONG_NETWORK")]
    WrongNetwork,
    #[error("WRONG_PROFILE")]
    WrongProfile,
    #[error("WRONG_EPOCH")]
    WrongEpoch,
    #[error("INVALID_AUTHORIZATION")]
    InvalidAuthorization,
    #[error("INVALID_FEE")]
    InvalidFee,
    #[error("DUPLICATE_NULLIFIER")]
    DuplicateNullifier,
    #[error("UNKNOWN_ANCHOR")]
    UnknownAnchor,
    #[error("ALREADY_CHECKPOINTED")]
    AlreadyCheckpointed,
    #[error("RESERVATION_CONFLICT")]
    ReservationConflict,
    #[error("CERTIFIED_CONFLICT")]
    CertifiedConflict,
    #[error("CAPACITY_EXHAUSTED")]
    CapacityExhausted,
    #[error("RECOVERY_GUARDED")]
    RecoveryGuarded,
    #[error("SAFETY_HALT")]
    SafetyHalt,
    #[error("INVALID_ROSTER")]
    InvalidRoster,
    #[error("INVALID_CERTIFICATE")]
    InvalidCertificate,
    #[error("INVALID_STATE")]
    InvalidState,
}
