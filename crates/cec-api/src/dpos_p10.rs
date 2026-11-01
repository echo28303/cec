//! Nonfinancial H01 control for the independently admitted P10 owner network.
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Status {},
    CandidateStatus {
        tx_id_hex: String,
    },
    Seal {},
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
}
impl From<Action> for crate::dpos_p5::Action {
    fn from(value: Action) -> Self {
        match value {
            Action::Status {} => Self::Status {},
            Action::CandidateStatus { tx_id_hex } => Self::CandidateStatus { tx_id_hex },
            Action::Seal {} => Self::Seal {},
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
        }
    }
}
impl std::fmt::Debug for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DposP10Action(REDACTED)")
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn p10_control_cannot_vote_publish_or_assert_readiness() {
        for action in [
            r#"{"kind":"vote","phase":"reserve","payment_b64":"AA==","reservation_b64":null,"continuation":false}"#,
            r#"{"kind":"learn_receipt","receipt_b64":"AA=="}"#,
            r#"{"kind":"status","ready":true}"#,
            r#"{"kind":"recover"}"#,
        ] {
            let raw = format!(r#"{{"operation":"dpos_p10_control","action":{action}}}"#);
            assert!(serde_json::from_str::<crate::Request>(&raw).is_err());
        }
        let request: crate::Request =
            serde_json::from_str(r#"{"operation":"dpos_p10_control","action":{"kind":"status"}}"#)
                .unwrap();
        assert_eq!(request.operation_name(), "dpos_p10_control");
        assert!(
            serde_json::from_str::<crate::Request>(&serde_json::to_string(&request).unwrap())
                .is_ok()
        );
    }
}
