//! Nonfinancial H01 control for the independently admitted P6 owner network.
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Status {},
    CandidateStatus {
        tx_id_hex: String,
    },
    Seal {},
    /// Available only for the authenticated S06 descriptor at dispatch.
    Transition {},
    SealTransition {
        transition_b64: String,
    },
    Upload {
        record: crate::dpos_p5::RecordKind,
        sha256_hex: String,
        total_bytes: u32,
        offset: u32,
        chunk_b64: String,
    },
    Install {
        sha256_hex: String,
    },
    Release {
        sha256_hex: String,
    },
    LearnReservation {
        payment_b64: String,
        reservation_b64: String,
    },
}
impl From<Action> for crate::dpos_p5::Action {
    fn from(value: Action) -> Self {
        match value {
            Action::Status {} => Self::Status {},
            Action::CandidateStatus { tx_id_hex } => Self::CandidateStatus { tx_id_hex },
            Action::Seal {} => Self::Seal {},
            Action::Transition {} => Self::Transition {},
            Action::SealTransition { transition_b64 } => Self::SealTransition { transition_b64 },
            Action::Upload {
                record,
                sha256_hex,
                total_bytes,
                offset,
                chunk_b64,
            } => Self::Upload {
                record,
                sha256_hex,
                total_bytes,
                offset,
                chunk_b64,
            },
            Action::Install { sha256_hex } => Self::Install { sha256_hex },
            Action::Release { sha256_hex } => Self::Release { sha256_hex },
            Action::LearnReservation {
                payment_b64,
                reservation_b64,
            } => Self::LearnReservation {
                payment_b64,
                reservation_b64,
            },
        }
    }
}
impl std::fmt::Debug for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DposP6Action(REDACTED)")
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn p6_control_cannot_vote_publish_or_assert_readiness() {
        for action in [
            r#"{"kind":"vote","phase":"reserve","payment_b64":"AA==","reservation_b64":null,"continuation":false}"#,
            r#"{"kind":"learn_receipt","receipt_b64":"AA=="}"#,
            r#"{"kind":"status","ready":true}"#,
            r#"{"kind":"recover"}"#,
        ] {
            let raw = format!(r#"{{"operation":"dpos_p6_control","action":{action}}}"#);
            assert!(serde_json::from_str::<crate::Request>(&raw).is_err());
        }
        let request: crate::Request =
            serde_json::from_str(r#"{"operation":"dpos_p6_control","action":{"kind":"status"}}"#)
                .unwrap();
        assert_eq!(request.operation_name(), "dpos_p6_control");
        assert!(
            serde_json::from_str::<crate::Request>(&serde_json::to_string(&request).unwrap())
                .is_ok()
        );
    }
    #[test]
    fn s06_fixed_transition_control_is_closed_and_conversion_preserves_bytes() {
        for raw in [
            r#"{"operation":"nam_s10_control","action":{"kind":"transition"}}"#,
            r#"{"operation":"nam_s10_control","action":{"kind":"seal_transition","transition_b64":"AA=="}}"#,
        ] {
            let request: crate::Request = serde_json::from_str(raw).unwrap();
            assert_eq!(request.operation_name(), "nam_s10_control");
            assert!(
                serde_json::from_str::<crate::Request>(&serde_json::to_string(&request).unwrap())
                    .is_ok()
            );
        }
        for raw in [
            r#"{"kind":"transition","target_height":5}"#,
            r#"{"kind":"seal_transition"}"#,
            r#"{"kind":"seal_transition","transition_b64":"AA==","reference":"caller-root"}"#,
            r#"{"kind":"seal_transition","transition_b64":"AA==","transition_b64":"AQ=="}"#,
        ] {
            assert!(serde_json::from_str::<super::Action>(raw).is_err());
        }
        let action: crate::dpos_p5::Action = super::Action::SealTransition {
            transition_b64: "AA==".into(),
        }
        .into();
        assert!(
            matches!(action, crate::dpos_p5::Action::SealTransition { transition_b64 } if transition_b64 == "AA==")
        );
        assert!(matches!(
            crate::dpos_p5::Action::from(super::Action::Transition {}),
            crate::dpos_p5::Action::Transition {}
        ));
    }

    #[test]
    fn learned_reservation_control_has_only_exact_public_evidence_fields() {
        let valid = r#"{"operation":"nam_s10_control","action":{"kind":"learn_reservation","payment_b64":"AA==","reservation_b64":"AA=="}}"#;
        assert!(serde_json::from_str::<crate::Request>(valid).is_ok());
        for invalid in [
            valid.replace(
                "\"reservation_b64\":\"AA==\"",
                "\"reservation_b64\":\"AA==\",\"ready\":true",
            ),
            valid.replace(",\"reservation_b64\":\"AA==\"", ""),
            valid.replace(
                "\"payment_b64\":\"AA==\"",
                "\"payment_b64\":\"AA==\",\"payment_b64\":\"AA==\"",
            ),
        ] {
            assert!(serde_json::from_str::<crate::Request>(&invalid).is_err());
        }
    }
}
