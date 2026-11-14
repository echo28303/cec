//! Public error vocabulary. Never expose storage paths or secret diagnostics.
use cec_api::Code;
pub fn core(e: cec_core::Error) -> Code {
    use cec_core::Error as E;
    match e {
        E::Malformed | E::LimitExceeded | E::InvalidRoster | E::InvalidState => Code::Malformed,
        E::WrongNetwork => Code::WrongNetwork,
        E::WrongProfile => Code::WrongProfile,
        E::WrongEpoch => Code::WrongEpoch,
        E::InvalidAuthorization => Code::InvalidAuthorization,
        E::InvalidFee => Code::InvalidFee,
        E::DuplicateNullifier => Code::DuplicateNullifier,
        E::UnknownAnchor => Code::UnknownAnchor,
        E::AlreadyCheckpointed => Code::AlreadyCheckpointed,
        E::ReservationConflict => Code::ReservationConflict,
        E::CertifiedConflict => Code::CertifiedConflict,
        E::RecoveryGuarded => Code::RecoveryGuarded,
        E::CapacityExhausted => Code::CapacityExhausted,
        E::SafetyHalt => Code::SafetyHalt,
        E::InvalidCertificate => Code::InvalidCertificate,
    }
}
pub fn crypto(e: cec_crypto::CryptoError) -> Code {
    use cec_crypto::CryptoError as E;
    match e {
        E::Malformed(_) | E::Witness => Code::Malformed,
        E::WrongContext => Code::WrongNetwork,
        E::Nam(error) => match error {
            cec_nam::Reject::Proof => Code::InvalidProof,
            cec_nam::Reject::Authorization => Code::InvalidAuthorization,
            cec_nam::Reject::Context => Code::WrongNetwork,
            cec_nam::Reject::Artifact => Code::SafetyHalt,
            cec_nam::Reject::Encoding
            | cec_nam::Reject::Bounds
            | cec_nam::Reject::Shape
            | cec_nam::Reject::Overflow => Code::Malformed,
        },
        E::UnknownAnchor => Code::UnknownAnchor,
        E::TreeFull => Code::CapacityExhausted,
        E::VerificationBusy => Code::Busy,
        E::VerificationExecution => Code::SafetyHalt,
    }
}
pub fn ledger(e: cec_ledger::LedgerError) -> Code {
    use cec_ledger::LedgerError as E;
    match e {
        E::Core(e) => core(e),
        E::Crypto(e) => crypto(e),
        E::Nam(e) => crypto(cec_crypto::CryptoError::Nam(e)),
        E::Spent => Code::AlreadyCheckpointed,
        E::Capacity => Code::CapacityExhausted,
        E::ResourceLimit => Code::Busy,
        E::AdmissionExpired => Code::InvalidAuthorization,
        E::AdmissionRequired => Code::NotReady,
        _ => Code::Malformed,
    }
}
pub fn store(e: cec_store::StoreError) -> Code {
    use cec_store::StoreError as E;
    match e {
        E::Core(e) => core(e),
        E::Crypto(e) => crypto(e),
        E::Ledger(e) => ledger(e),
        E::Busy | E::Limit => Code::Busy,
        E::FastPathDisabled => Code::FastPathDisabled,
        E::NotFound => Code::NotFound,
        E::SigningHalted | E::HistoryUnavailable | E::Integrity | E::ReplayMismatch => {
            Code::SafetyHalt
        }
        _ => Code::StorageFailure,
    }
}
pub fn network(e: cec_network::fixed::NetworkError) -> Code {
    use cec_network::fixed::NetworkError as E;
    match e {
        E::Busy => Code::Busy,
        E::UnsupportedFormat => Code::FastPathDisabled,
        E::Frame | E::Configuration | E::Peer => Code::Malformed,
        E::Timeout | E::Unavailable => Code::Unavailable,
    }
}

#[cfg(test)]
#[test]
fn current_nam_artifact_failure_remains_local_safety_fault() {
    assert_eq!(
        ledger(cec_ledger::LedgerError::Nam(cec_nam::Reject::Artifact)),
        Code::SafetyHalt
    );
    assert_eq!(
        ledger(cec_crypto::CryptoError::Nam(cec_nam::Reject::Artifact).into()),
        Code::SafetyHalt
    );
    assert_eq!(
        ledger(cec_crypto::CryptoError::Nam(cec_nam::Reject::Proof).into()),
        Code::InvalidProof
    );
}
