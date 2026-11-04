//! Bounded JSON envelopes and binary checkpoint DATA; never signed CEC objects.
//! This crate has no wallet keys, proof witnesses, database, or signing API.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub mod checkpoints;
pub mod dpos_p10;
pub mod dpos_p11;
pub mod dpos_p5;
pub mod dpos_p6;
pub mod dpos_p7;
pub mod dpos_p9;
pub mod http;
pub mod private_transport;

/// Existing public native-export DATA allowance; this carries no authority.
pub const MAX_NATIVE_VALIDATORS: usize = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[repr(u16)]
pub enum Code {
    #[error("MALFORMED")]
    Malformed = 1,
    #[error("WRONG_NETWORK")]
    WrongNetwork = 2,
    #[error("WRONG_PROFILE")]
    WrongProfile = 3,
    #[error("WRONG_EPOCH")]
    WrongEpoch = 4,
    #[error("INVALID_PROOF")]
    InvalidProof = 5,
    #[error("INVALID_AUTHORIZATION")]
    InvalidAuthorization = 6,
    #[error("INVALID_FEE")]
    InvalidFee = 7,
    #[error("DUPLICATE_NULLIFIER")]
    DuplicateNullifier = 8,
    #[error("UNKNOWN_ANCHOR")]
    UnknownAnchor = 9,
    #[error("ALREADY_CHECKPOINTED")]
    AlreadyCheckpointed = 10,
    #[error("RESERVATION_CONFLICT")]
    ReservationConflict = 11,
    #[error("CERTIFIED_CONFLICT")]
    CertifiedConflict = 12,
    #[error("BUSY")]
    Busy = 13,
    #[error("CAPACITY_EXHAUSTED")]
    CapacityExhausted = 14,
    #[error("STORAGE_FAILURE")]
    StorageFailure = 15,
    #[error("SAFETY_HALT")]
    SafetyHalt = 16,
    #[error("INVALID_CERTIFICATE")]
    InvalidCertificate = 17,
    #[error("NOT_FOUND")]
    NotFound = 18,
    #[error("UNAVAILABLE")]
    Unavailable = 19,
    #[error("NOT_READY")]
    NotReady = 20,
    #[error("FAST_PATH_DISABLED")]
    FastPathDisabled = 21,
    #[error("LOCAL_AUTH_REQUIRED")]
    LocalAuthRequired = 22,
    #[error("RECOVERY_GUARDED")]
    RecoveryGuarded = 23,
}
impl TryFrom<u16> for Code {
    type Error = Code;
    fn try_from(n: u16) -> Result<Self> {
        Ok(match n {
            1 => Self::Malformed,
            2 => Self::WrongNetwork,
            3 => Self::WrongProfile,
            4 => Self::WrongEpoch,
            5 => Self::InvalidProof,
            6 => Self::InvalidAuthorization,
            7 => Self::InvalidFee,
            8 => Self::DuplicateNullifier,
            9 => Self::UnknownAnchor,
            10 => Self::AlreadyCheckpointed,
            11 => Self::ReservationConflict,
            12 => Self::CertifiedConflict,
            13 => Self::Busy,
            14 => Self::CapacityExhausted,
            15 => Self::StorageFailure,
            16 => Self::SafetyHalt,
            17 => Self::InvalidCertificate,
            18 => Self::NotFound,
            19 => Self::Unavailable,
            20 => Self::NotReady,
            21 => Self::FastPathDisabled,
            22 => Self::LocalAuthRequired,
            23 => Self::RecoveryGuarded,
            _ => return Err(Self::Malformed),
        })
    }
}
pub type Result<T> = std::result::Result<T, Code>;

#[cfg(test)]
mod swap_envelope_tests {
    use super::*;

    #[test]
    fn claim_request_never_formats_secret_and_remains_strict() {
        let raw = br#"{"operation":"claim_swap","lock_id_hex":"id","secret_b64":"PRIVATE_CANARY"}"#;
        let request: Request = serde_json::from_slice(raw).unwrap();
        assert!(!format!("{request:?}").contains("PRIVATE_CANARY"));
        assert!(matches!(request, Request::ClaimSwap { .. }));
        assert!(serde_json::from_slice::<Request>(br#"{"operation":"claim_swap","lock_id_hex":"id","secret_b64":"one","secret_b64":"two"}"#).is_err());
        assert!(
            serde_json::from_slice::<Request>(
                br#"{"operation":"refund_swap","lock_id_hex":"id","destination":"other"}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_slice::<Request>(
                br#"{"operation":"get_swap_capabilities","secret":"extra"}"#
            )
            .is_err()
        );
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    Payment,
    ReservationCertificate,
    PublishVote,
    RecoverVote,
    Receipt,
}

#[derive(Clone, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum Request {
    GetSwapCapabilities,
    SubmitSwapSeal {
        lock_b64: String,
    },
    FundSwap {
        seal_id_hex: String,
    },
    ClaimSwap {
        lock_id_hex: String,
        secret_b64: String,
    },
    RefundSwap {
        lock_id_hex: String,
    },
    GetSwap {
        lock_id_hex: String,
    },
    GetSwapReport {
        seal_id_hex: String,
    },
    DposP5Control {
        action: dpos_p5::Action,
    },
    DposP6Control {
        action: dpos_p6::Action,
    },
    NamS10Control {
        action: dpos_p6::Action,
    },
    NamS10FeeWindow {
        height: Option<u64>,
    },
    DposP7Control {
        action: dpos_p7::Action,
    },
    DposP9Control {
        action: dpos_p9::Action,
    },
    DposP11Control {
        action: dpos_p11::Action,
    },
    DposP10Control {
        action: dpos_p10::Action,
    },
    GetNetwork,
    SubmitPayment {
        payment_b64: String,
    },
    ReservePayment {
        payment_b64: String,
    },
    SubmitFeeContribution {
        target_b64: String,
        reserve_b64: String,
        payment_b64: String,
        slot: u8,
    },
    CertifyFeeContribution {
        target_b64: String,
        reserve_b64: String,
        payment_b64: String,
        slot: u8,
    },
    SubmitFeeGroup {
        group_b64: String,
    },
    GetFeeContribution {
        tx_id_hex: String,
    },
    GetFeeGroup {
        target_id_hex: String,
    },
    SubmitRecovery {
        payment_b64: String,
    },
    ResolveRecovery {
        seal_id_hex: String,
    },
    GetRecoveryWork {
        after_seal_id_hex: Option<String>,
        limit: u16,
    },
    GetRecoveryReport {
        seal_id_hex: String,
    },
    DryRun {
        payment_b64: String,
    },
    GetPaymentStatus {
        tx_id_hex: String,
    },
    GetArtifact {
        tx_id_hex: String,
        kind: ArtifactKind,
    },
    GetCheckpoint {
        height: u64,
    },
    GetNativeValidators {
        height: u64,
    },
    StreamCheckpoints {
        from_height: u64,
        limit: u16,
    },
    GetHealth,
    GetMetrics,
}
impl Request {
    /// The exact protocol operation, used to constrain a selected private route.
    pub fn operation_name(&self) -> &'static str {
        match self {
            Self::GetSwapCapabilities => "get_swap_capabilities",
            Self::SubmitSwapSeal { .. } => "submit_swap_seal",
            Self::FundSwap { .. } => "fund_swap",
            Self::ClaimSwap { .. } => "claim_swap",
            Self::RefundSwap { .. } => "refund_swap",
            Self::GetSwap { .. } => "get_swap",
            Self::GetSwapReport { .. } => "get_swap_report",
            Self::DposP5Control { .. } => "dpos_p5_control",
            Self::DposP6Control { .. } => "dpos_p6_control",
            Self::DposP7Control { .. } => "dpos_p7_control",
            Self::DposP9Control { .. } => "dpos_p9_control",
            Self::DposP11Control { .. } => "dpos_p11_control",
            Self::DposP10Control { .. } => "dpos_p10_control",
            Self::GetNetwork => "get_network",
            Self::SubmitPayment { .. } => "submit_payment",
            Self::ReservePayment { .. } => "reserve_payment",
            Self::SubmitFeeContribution { .. } => "submit_fee_contribution",
            Self::CertifyFeeContribution { .. } => "certify_fee_contribution",
            Self::SubmitFeeGroup { .. } => "submit_fee_group",
            Self::GetFeeContribution { .. } => "get_fee_contribution",
            Self::GetFeeGroup { .. } => "get_fee_group",
            Self::NamS10Control { .. } => "nam_s10_control",
            Self::NamS10FeeWindow { .. } => "nam_s10_fee_window",
            Self::SubmitRecovery { .. } => "submit_recovery",
            Self::ResolveRecovery { .. } => "resolve_recovery",
            Self::GetRecoveryWork { .. } => "get_recovery_work",
            Self::GetRecoveryReport { .. } => "get_recovery_report",
            Self::DryRun { .. } => "dry_run",
            Self::GetPaymentStatus { .. } => "get_payment_status",
            Self::GetArtifact { .. } => "get_artifact",
            Self::GetCheckpoint { .. } => "get_checkpoint",
            Self::GetNativeValidators { .. } => "get_native_validators",
            Self::StreamCheckpoints { .. } => "stream_checkpoints",
            Self::GetHealth => "get_health",
            Self::GetMetrics => "get_metrics",
        }
    }
}
impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Request(REDACTED)")
    }
}
// Empty struct variants retain unknown-field rejection; Serde's unit variants
// intentionally discard extra fields even on a deny_unknown_fields enum.
#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum StrictRequest {
    GetSwapCapabilities {},
    SubmitSwapSeal {
        lock_b64: String,
    },
    FundSwap {
        seal_id_hex: String,
    },
    ClaimSwap {
        lock_id_hex: String,
        secret_b64: String,
    },
    RefundSwap {
        lock_id_hex: String,
    },
    GetSwap {
        lock_id_hex: String,
    },
    GetSwapReport {
        seal_id_hex: String,
    },
    DposP5Control {
        action: dpos_p5::Action,
    },
    DposP6Control {
        action: dpos_p6::Action,
    },
    NamS10Control {
        action: dpos_p6::Action,
    },
    NamS10FeeWindow {
        height: Option<u64>,
    },
    DposP7Control {
        action: dpos_p7::Action,
    },
    DposP9Control {
        action: dpos_p9::Action,
    },
    DposP11Control {
        action: dpos_p11::Action,
    },
    DposP10Control {
        action: dpos_p10::Action,
    },
    GetNetwork {},
    SubmitPayment {
        payment_b64: String,
    },
    ReservePayment {
        payment_b64: String,
    },
    SubmitFeeContribution {
        target_b64: String,
        reserve_b64: String,
        payment_b64: String,
        slot: u8,
    },
    CertifyFeeContribution {
        target_b64: String,
        reserve_b64: String,
        payment_b64: String,
        slot: u8,
    },
    SubmitFeeGroup {
        group_b64: String,
    },
    GetFeeContribution {
        tx_id_hex: String,
    },
    GetFeeGroup {
        target_id_hex: String,
    },
    SubmitRecovery {
        payment_b64: String,
    },
    ResolveRecovery {
        seal_id_hex: String,
    },
    GetRecoveryWork {
        after_seal_id_hex: Option<String>,
        limit: u16,
    },
    GetRecoveryReport {
        seal_id_hex: String,
    },
    DryRun {
        payment_b64: String,
    },
    GetPaymentStatus {
        tx_id_hex: String,
    },
    GetArtifact {
        tx_id_hex: String,
        kind: ArtifactKind,
    },
    GetCheckpoint {
        height: u64,
    },
    GetNativeValidators {
        height: u64,
    },
    StreamCheckpoints {
        from_height: u64,
        limit: u16,
    },
    GetHealth {},
    GetMetrics {},
}
impl<'de> Deserialize<'de> for Request {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        Ok(match StrictRequest::deserialize(deserializer)? {
            StrictRequest::GetSwapCapabilities {} => Self::GetSwapCapabilities,
            StrictRequest::SubmitSwapSeal { lock_b64 } => Self::SubmitSwapSeal { lock_b64 },
            StrictRequest::FundSwap { seal_id_hex } => Self::FundSwap { seal_id_hex },
            StrictRequest::ClaimSwap {
                lock_id_hex,
                secret_b64,
            } => Self::ClaimSwap {
                lock_id_hex,
                secret_b64,
            },
            StrictRequest::RefundSwap { lock_id_hex } => Self::RefundSwap { lock_id_hex },
            StrictRequest::GetSwap { lock_id_hex } => Self::GetSwap { lock_id_hex },
            StrictRequest::GetSwapReport { seal_id_hex } => Self::GetSwapReport { seal_id_hex },
            StrictRequest::DposP5Control { action } => Self::DposP5Control { action },
            StrictRequest::DposP6Control { action } => Self::DposP6Control { action },
            StrictRequest::DposP7Control { action } => Self::DposP7Control { action },
            StrictRequest::DposP9Control { action } => Self::DposP9Control { action },
            StrictRequest::DposP11Control { action } => Self::DposP11Control { action },
            StrictRequest::DposP10Control { action } => Self::DposP10Control { action },
            StrictRequest::GetNetwork {} => Self::GetNetwork,
            StrictRequest::SubmitPayment { payment_b64 } => Self::SubmitPayment { payment_b64 },
            StrictRequest::ReservePayment { payment_b64 } => Self::ReservePayment { payment_b64 },
            StrictRequest::SubmitFeeContribution {
                target_b64,
                reserve_b64,
                payment_b64,
                slot,
            } => Self::SubmitFeeContribution {
                target_b64,
                reserve_b64,
                payment_b64,
                slot,
            },
            StrictRequest::CertifyFeeContribution {
                target_b64,
                reserve_b64,
                payment_b64,
                slot,
            } => Self::CertifyFeeContribution {
                target_b64,
                reserve_b64,
                payment_b64,
                slot,
            },
            StrictRequest::SubmitFeeGroup { group_b64 } => Self::SubmitFeeGroup { group_b64 },
            StrictRequest::GetFeeContribution { tx_id_hex } => {
                Self::GetFeeContribution { tx_id_hex }
            }
            StrictRequest::GetFeeGroup { target_id_hex } => Self::GetFeeGroup { target_id_hex },
            StrictRequest::NamS10Control { action } => Self::NamS10Control { action },
            StrictRequest::NamS10FeeWindow { height } => Self::NamS10FeeWindow { height },
            StrictRequest::SubmitRecovery { payment_b64 } => Self::SubmitRecovery { payment_b64 },
            StrictRequest::ResolveRecovery { seal_id_hex } => Self::ResolveRecovery { seal_id_hex },
            StrictRequest::GetRecoveryWork {
                after_seal_id_hex,
                limit,
            } => Self::GetRecoveryWork {
                after_seal_id_hex,
                limit,
            },
            StrictRequest::GetRecoveryReport { seal_id_hex } => {
                Self::GetRecoveryReport { seal_id_hex }
            }
            StrictRequest::DryRun { payment_b64 } => Self::DryRun { payment_b64 },
            StrictRequest::GetPaymentStatus { tx_id_hex } => Self::GetPaymentStatus { tx_id_hex },
            StrictRequest::GetArtifact { tx_id_hex, kind } => Self::GetArtifact { tx_id_hex, kind },
            StrictRequest::GetCheckpoint { height } => Self::GetCheckpoint { height },
            StrictRequest::GetNativeValidators { height } => Self::GetNativeValidators { height },
            StrictRequest::StreamCheckpoints { from_height, limit } => {
                Self::StreamCheckpoints { from_height, limit }
            }
            StrictRequest::GetHealth {} => Self::GetHealth,
            StrictRequest::GetMetrics {} => Self::GetMetrics,
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub ok: bool,
    pub code: Option<Code>,
    pub data: Option<Value>,
}
impl Response {
    pub fn success(data: Value) -> Self {
        Self {
            ok: true,
            code: None,
            data: Some(data),
        }
    }
    pub fn error(code: Code) -> Self {
        Self {
            ok: false,
            code: Some(code),
            data: None,
        }
    }
    pub fn into_result(self) -> Result<Value> {
        match (self.ok, self.code, self.data) {
            (true, None, Some(data)) => Ok(data),
            (false, Some(code), None) => Err(code),
            _ => Err(Code::Malformed),
        }
    }
}
pub fn encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}
pub fn decode(value: &str, max: usize) -> Result<Vec<u8>> {
    let bound = max
        .checked_add(2)
        .and_then(|n| n.checked_div(3))
        .and_then(|n| n.checked_mul(4))
        .ok_or(Code::Malformed)?;
    if value.len() > bound {
        return Err(Code::Malformed);
    }
    // Pinned base64 0.22.1 STANDARD requires canonical padding and zero trailing
    // bits, so a successful decode already establishes canonical encoding.
    let bytes = STANDARD.decode(value).map_err(|_| Code::Malformed)?;
    if bytes.len() > max {
        return Err(Code::Malformed);
    }
    Ok(bytes)
}
pub fn id(value: &str) -> Result<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Code::Malformed);
    }
    hex::decode(value)
        .map_err(|_| Code::Malformed)?
        .try_into()
        .map_err(|_| Code::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selected_route_operation_matches_wire_tag() {
        for request in [
            Request::GetHealth,
            Request::SubmitPayment {
                payment_b64: "AA==".into(),
            },
            Request::StreamCheckpoints {
                from_height: 1,
                limit: 1,
            },
            Request::GetNativeValidators { height: 242 },
            Request::GetArtifact {
                tx_id_hex: "00".repeat(32),
                kind: ArtifactKind::Receipt,
            },
        ] {
            let wire = serde_json::to_value(&request).unwrap();
            assert_eq!(wire["operation"].as_str(), Some(request.operation_name()));
        }
    }

    #[test]
    fn native_validators_request_is_exact_read_only_data() {
        let raw = r#"{"operation":"get_native_validators","height":242}"#;
        let request: Request = serde_json::from_str(raw).unwrap();
        assert!(matches!(
            request,
            Request::GetNativeValidators { height: 242 }
        ));
        assert_eq!(request.operation_name(), "get_native_validators");
        assert_eq!(
            serde_json::to_value(request).unwrap(),
            serde_json::from_str::<Value>(raw).unwrap()
        );
        for raw in [
            r#"{"operation":"get_native_validators"}"#,
            r#"{"operation":"get_native_validators","height":"242"}"#,
            r#"{"operation":"get_native_validators","height":-1}"#,
            r#"{"operation":"get_native_validators","height":1.5}"#,
            r#"{"operation":"get_native_validators","height":18446744073709551616}"#,
            r#"{"operation":"get_native_validators","height":242,"height":243}"#,
            r#"{"operation":"get_native_validators","height":242,"url":"http://127.0.0.1"}"#,
            r#"{"operation":"get_native_validators","height":242,"page":2}"#,
        ] {
            assert!(serde_json::from_str::<Request>(raw).is_err());
        }
        assert_eq!(MAX_NATIVE_VALIDATORS, 1024 * 1024);
    }

    #[test]
    fn recovery_envelope_is_exact_and_guard_error_is_stable() {
        let request: Request =
            serde_json::from_str(r#"{"operation":"submit_recovery","payment_b64":"AA=="}"#)
                .unwrap();
        assert!(matches!(request, Request::SubmitRecovery { .. }));
        assert_eq!(
            serde_json::to_value(request).unwrap(),
            serde_json::json!({"operation":"submit_recovery","payment_b64":"AA=="})
        );
        for raw in [
            r#"{"operation":"submit_recovery","payment_b64":"AA==","unlock":true}"#,
            r#"{"operation":"submit_recovery","payment_b64":"a","payment_b64":"b"}"#,
            r#"{"operation":"submit_recovery"}"#,
        ] {
            assert!(serde_json::from_str::<Request>(raw).is_err());
        }
        assert_eq!(Code::try_from(23), Ok(Code::RecoveryGuarded));
        assert_eq!(
            serde_json::to_string(&Code::RecoveryGuarded).unwrap(),
            "\"RECOVERY_GUARDED\""
        );
    }
    #[test]
    fn recovery_v2_routes_reject_extra_duplicate_and_missing_fields() {
        for raw in [
            r#"{"operation":"resolve_recovery","seal_id_hex":"00"}"#,
            r#"{"operation":"get_recovery_report","seal_id_hex":"00"}"#,
            r#"{"operation":"get_recovery_work","after_seal_id_hex":null,"limit":8}"#,
        ] {
            let parsed: Request = serde_json::from_str(raw).unwrap();
            assert_eq!(
                serde_json::to_value(parsed).unwrap(),
                serde_json::from_str::<Value>(raw).unwrap()
            );
        }
        for raw in [
            r#"{"operation":"resolve_recovery","seal_id_hex":"00","unlock":true}"#,
            r#"{"operation":"resolve_recovery","seal_id_hex":"00","seal_id_hex":"11"}"#,
            r#"{"operation":"get_recovery_report"}"#,
            r#"{"operation":"get_recovery_work","limit":8,"private_inputs":[]}"#,
            r#"{"operation":"get_recovery_work","limit":65536}"#,
        ] {
            assert!(serde_json::from_str::<Request>(raw).is_err());
        }
    }
    #[test]
    fn strict_envelopes_and_binary_bounds() {
        fn old_decode(value: &str, max: usize) -> Result<Vec<u8>> {
            let bound = max
                .checked_add(2)
                .and_then(|n| n.checked_div(3))
                .and_then(|n| n.checked_mul(4))
                .ok_or(Code::Malformed)?;
            if value.len() > bound {
                return Err(Code::Malformed);
            }
            let bytes = STANDARD.decode(value).map_err(|_| Code::Malformed)?;
            if bytes.len() > max || STANDARD.encode(&bytes) != value {
                return Err(Code::Malformed);
            }
            Ok(bytes)
        }
        let mut corpus: Vec<String> = [
            "", "A", "AA", "AAA", "AAAA", "AA=", "AA===", "AAAA=", "=AAA", "A=AA", "AA==AA==",
            "AB==", "AAB=", " AA==", "AA==\n", "AA\t==", "AA\r\n==", "-w==", "_w==", "!!!!",
            "é===",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        for len in 0..=12 {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 71 + 255) as u8).collect();
            corpus.push(encode(&bytes));
        }
        for value in &corpus {
            for max in (0..=13).chain([
                usize::MAX / 4 * 3,
                usize::MAX / 4 * 3 + 1,
                usize::MAX - 1,
                usize::MAX,
            ]) {
                assert_eq!(
                    decode(value, max),
                    old_decode(value, max),
                    "{value:?}, {max}"
                );
            }
        }
        assert_eq!(decode("", 0), Ok(vec![]));
        assert_eq!(decode("", usize::MAX), Err(Code::Malformed));
        assert!(
            serde_json::from_str::<Request>(
                r#"{"operation":"get_network","viewing_key":"unused"}"#
            )
            .is_err()
        );
        assert!(serde_json::from_str::<Request>(r#"{"operation":"unlock"}"#).is_err());
        assert!(
            serde_json::from_str::<Request>(
                r#"{"operation":"submit_payment","payment_b64":"a","payment_b64":"b"}"#
            )
            .is_err()
        );
        for bytes in [vec![], vec![0], vec![0, 1], vec![0, 1, 2]] {
            let encoded = encode(&bytes);
            assert_eq!(decode(&encoded, bytes.len()).unwrap(), bytes);
            if !bytes.is_empty() {
                assert!(decode(&encoded, bytes.len() - 1).is_err());
            }
        }
        assert!(decode("AA", 1).is_err());
        assert!(decode("AB==", 1).is_err());
        assert!(id(&"A".repeat(64)).is_err());
        assert!(
            Response {
                ok: true,
                code: Some(Code::Malformed),
                data: Some(Value::Null)
            }
            .into_result()
            .is_err()
        );
        for code in 1..=23 {
            assert_eq!(Code::try_from(code).unwrap() as u16, code);
        }
        assert!(Code::try_from(0).is_err());
    }
}
