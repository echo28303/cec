//! Canonical CEC encoding and deterministic protocol transitions.

pub mod block_context;
pub mod certificate;
mod certificate_cache;
pub mod cj;
pub mod conditional;
pub mod handover;
#[cfg(target_os = "linux")]
pub mod local_socket;
pub mod pndr_arrangement;
pub mod pndr_authority_renewal;
pub mod pndr_directory;
pub mod pndr_dpos_b04_binding;
pub mod pndr_dpos_b04_capacity;
pub mod pndr_dpos_b06_binding;
pub mod pndr_dpos_s02_binding;
pub mod pndr_dpos_s06_binding;
pub mod pndr_nam_binding;
pub mod pndr_nam_s10_binding;
pub mod pndr_nam_s12_binding;
pub mod pndr_p10_binding;
pub mod pndr_p11_binding;
pub mod pndr_p6_binding;
pub mod pndr_p7_binding;
pub mod pndr_p9_binding;
pub mod pndr_private_intent;
pub mod pndr_private_routes;
pub mod pndr_publication;
pub mod pndr_swaps_s04_binding;
pub mod pndr_swaps_s05_binding;
pub mod pndr_swaps_s06_binding;
pub mod pndr_swaps_s07_binding;
pub mod pndr_swaps_s08_binding;
pub mod pndr_swaps_s08_extension;
pub mod pndr_swaps_s09_binding;
pub mod pndr_swaps_s18_binding;
pub mod pndr_wallet_s01b_binding;
pub mod pndr_wallet_s02_binding;
pub mod pndr_wallet_s05b_binding;
pub mod pndr_wallet_gui_s11_binding;
pub mod pndr_wallet_gui_s25_binding;
pub mod pndr_wallet_installed_binding;
pub mod pndr_wallet_s07r1_binding;
pub mod pndr_wallet_s08_binding;
pub mod pndr_wallet_s09_binding;
pub mod pndr_wallet_s10_binding;
pub mod pndr_wallet_w06_s06_binding;
pub mod pndr_wallet_w06_s06_r2_binding;
pub mod pndr_wallet_w06_s09_binding;
pub mod pndr_wallet_w06_s10_binding;
pub use pndr_publication::s28_capacity as pndr_s28_capacity;
pub mod pndr_in_process;
pub mod pndr_s28_grant;
pub mod pndr_send_protection;
pub mod pndr_terminal;
pub mod protocol;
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

/// Authenticated private master Catalog lineage (separate from account FENCE).
pub mod pndr_catalog_authority;

pub mod dpos_s01_candidate;
pub mod dpos_s02_candidate;
pub mod dpos_synthetic_candidate;
pub mod pndr_dpos_b07_binding;
pub mod pndr_dpos_b08_binding;
pub mod pndr_dpos_b10_a1_binding;
pub mod pndr_dpos_b10_a2_binding;
pub mod pndr_dpos_b10_a3_binding;
pub mod pndr_dpos_b10_a4_binding;
pub mod pndr_dpos_b10_a5_binding;
pub mod pndr_dpos_b10_a6_binding;
pub mod pndr_dpos_b10_a7_binding;
pub mod pndr_dpos_b10_a8_binding;
pub mod pndr_dpos_b10_binding;
pub mod pndr_dpos_b10_p2_binding;
pub mod pndr_dpos_b10_p3_binding;
pub mod pndr_dpos_b10_p3_f1_binding;
pub mod pndr_dpos_b10_p4_binding;
pub mod pndr_dpos_b10_p5_binding;
pub mod pndr_dpos_b10_p6_binding;
pub mod pndr_dpos_b10_p7_binding;
