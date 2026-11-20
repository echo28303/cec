//! Data-only owner control envelope for the distinctly admitted P5 local profile.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    Manifest,
    Completion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Reserve,
    Publish,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Status {},
    CandidateStatus {
        tx_id_hex: String,
    },
    Seal {},
    /// S06 only: select one authenticated cut, or return the unfinished cut.
    Transition {},
    /// Selected A8 originals only: save native Stage frames for the entry floor.
    ExportEnrollment {
        floor_height: u64,
    },
    /// S06 only: every old participant must seal these same canonical bytes.
    SealTransition {
        transition_b64: String,
    },
    /// A single bounded staging slot; hashes bind complete canonical records.
    Upload {
        record: RecordKind,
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
    Vote {
        phase: Phase,
        payment_b64: String,
        reservation_b64: Option<String>,
        continuation: bool,
    },
    LearnReceipt {
        receipt_b64: String,
    },
    LearnReservation {
        payment_b64: String,
        reservation_b64: String,
    },
}

impl std::fmt::Debug for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DposP5Action(REDACTED)")
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn owner_control_has_a_strict_closed_action_envelope() {
        for raw in [
            r#"{"operation":"dpos_p5_control","action":{"kind":"status","ready":true}}"#,
            r#"{"operation":"dpos_p5_control","action":{"kind":"set_weight","weight":70}}"#,
            r#"{"operation":"dpos_p5_control","action":{"kind":"seal","reference":"caller-root"}}"#,
            r#"{"operation":"dpos_p5_control","action":{"kind":"transition","target_height":5}}"#,
            r#"{"operation":"dpos_p5_control","action":{"kind":"seal_transition"}}"#,
            r#"{"operation":"dpos_p5_control","action":{"kind":"seal_transition","transition_b64":"AA==","reference":"caller-root"}}"#,
            r#"{"operation":"dpos_p5_control","action":{"kind":"vote","phase":"recover","payment_b64":"AA==","reservation_b64":null,"continuation":false}}"#,
        ] {
            assert!(serde_json::from_str::<crate::Request>(raw).is_err());
        }
        let request: crate::Request =
            serde_json::from_str(r#"{"operation":"dpos_p5_control","action":{"kind":"status"}}"#)
                .unwrap();
        assert_eq!(request.operation_name(), "dpos_p5_control");
        assert!(
            serde_json::from_str::<crate::Request>(&serde_json::to_string(&request).unwrap())
                .is_ok()
        );
    }
}
