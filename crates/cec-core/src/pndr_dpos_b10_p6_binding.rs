//! Current inactive semantics. Operational roots and actors never enter this identity.
use crate::Id;
use sha2::{Digest, Sha256};

pub const DESCRIPTOR_SCHEMA: &str = "cec-network-dpos-b10-integrated-inactive-v1";
pub const AUTHORIZATION_SCHEMA: &str = "cec-dpos-b10-integrated-local-network-authorization-v1";
/// Selected execution location only; never part of canonical semantic parameters.
pub const RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p6/integrated-01";
pub const BLOCK_INTERVAL_MS: u64 = 12_000;
pub const EPOCH_BLOCKS: u64 = 5;
pub const INITIAL_HEIGHT: u64 = 1;
pub const MAX_NATIVE_HEIGHT: u64 = 32;
pub const MEMBERS: usize = 4;
pub const QUORUM: usize = 3;
pub const MAX_ORIGINALS: usize = 12;
pub const MAX_ADMISSION_MARKERS: usize = 8;
pub const MAX_FRESH_WORK: usize = 2;
pub const MAX_WRITER_ORIGINALS: usize = 16;
pub const MAX_CONDITIONAL_SLOTS: usize = 8;
/// Existing permanent completion bounds remain unchanged.
pub const MAX_STATE_BYTES: usize = 16 * 1024 * 1024;
const _: () =
    assert!(MAX_WRITER_ORIGINALS == crate::handover::Capacity::DposB03Local.max_local_payments());

// Snapshots of downstream primitive bounds are checked against their owning
// implementations by ledger/store compile-time assertions, never alternate guards.
pub const MAX_TRANSACTION_BYTES: usize = 67_000;
pub const MAX_FRAME_BYTES: usize = 131_072;
pub const MAX_CHECKPOINT_BYTES: usize = 1_048_576;
pub const MAX_CHECKPOINT_TRANSACTIONS: usize = 64;
pub const RESOURCE_WEIGHTS: [u64; 7] = [1; 7];
pub const MAX_PUBLIC_BYTES: u64 = 1_048_576;
pub const MAX_WORK: u128 = 2_000_000;
pub const RESOURCE_POLICY_ID: Id = [
    214, 144, 178, 44, 159, 117, 183, 105, 185, 107, 71, 51, 57, 26, 75, 80, 151, 153, 75, 162, 77,
    51, 194, 128, 105, 28, 44, 41, 204, 70, 235, 30,
];
pub const MAX_CLAIMS: usize = 4096;
pub const MAX_CLAIM_HISTORIES: usize = 2;
pub const NOTE_INPUTS: usize = 3;
pub const NOTE_OUTPUTS: usize = 7;
pub const NOTE_DEPTH: usize = 32;
pub const MAX_JOURNAL_RECORD_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_JOURNAL_BATCH_ITEMS: usize = 1_000_000;

/// Canonical current semantics derive completion ceilings from their existing owner.
/// No caller can deserialize a different supported configuration into this value.
pub fn canonical_parameters() -> &'static [u8] {
    static BYTES: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    BYTES.get_or_init(|| {
        let capacity = crate::handover::Capacity::DposB03Local;
        crate::cj::encode(&serde_json::json!({
            "activation":"inactive", "block_interval_ms":BLOCK_INTERVAL_MS, "epoch_blocks":EPOCH_BLOCKS,
            "initial_height":INITIAL_HEIGHT,"max_native_height":MAX_NATIVE_HEIGHT,"members":MEMBERS,
            "max_originals":MAX_ORIGINALS,"max_admission_markers":MAX_ADMISSION_MARKERS,
            "max_fresh_work":MAX_FRESH_WORK,"max_writer_originals":MAX_WRITER_ORIGINALS,
            "max_conditional_slots":MAX_CONDITIONAL_SLOTS,
            "operations":["transfer","fee_contribution","dpos_admin","dpos_claim","register","mint","burn","rotate","vesting","swap"],
            "policy":"explicit-no-expiration-or-through-height","semantic_version":"cec-dpos-b10-integrated-inactive-v1","transport":"local-native-only",
            "resource_policy_id":hex::encode(RESOURCE_POLICY_ID),
            "consensus_limits":{"transaction_bytes":MAX_TRANSACTION_BYTES,"frame_bytes":MAX_FRAME_BYTES,"checkpoint_bytes":MAX_CHECKPOINT_BYTES,"checkpoint_transactions":MAX_CHECKPOINT_TRANSACTIONS},
            "state_limits":{"bytes":MAX_STATE_BYTES,"claims":MAX_CLAIMS,"claim_histories":MAX_CLAIM_HISTORIES,"note_inputs":NOTE_INPUTS,"note_outputs":NOTE_OUTPUTS,"note_depth":NOTE_DEPTH,"journal_record_bytes":MAX_JOURNAL_RECORD_BYTES,"journal_batch_items":MAX_JOURNAL_BATCH_ITEMS},
            "completion_limits":{"slots":capacity.max_slots(),"active":capacity.max_active(),"payments":capacity.max_payments(),"transitions":capacity.max_transitions(),"intents":capacity.max_intents(),"projection_bytes":capacity.max_projection_bytes(),"origin_dependency_bytes":capacity.max_origin_dependency_bytes(),"local_dependency_bytes":capacity.local_dependency_bytes(),"global_dependency_bytes":capacity.global_dependency_bytes(),"transition_bytes":capacity.max_transition_bytes(),"ack_bytes":capacity.max_ack_bytes(),"report_bytes":capacity.max_report_bytes(),"manifest_bytes":capacity.max_manifest_bytes(),"completion_bytes":capacity.max_completion_bytes()}
        })).expect("fixed inactive semantic parameters are canonical")
    })
}
pub fn profile() -> Id {
    Sha256::digest(canonical_parameters()).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn current_semantics_are_canonical_and_root_independent() {
        let value = crate::cj::parse(canonical_parameters(), 4096).unwrap();
        assert_eq!(
            hex::encode(profile()),
            "0851eef052b6e2c69c24ea8f9b102a3c64a7903399970fe7f34d28fcd14785a2"
        );
        assert_eq!(crate::cj::encode(&value).unwrap(), canonical_parameters());
        assert!(
            !std::str::from_utf8(canonical_parameters())
                .unwrap()
                .contains(RUN_ROOT)
        );
        assert_eq!(value["max_fresh_work"], MAX_FRESH_WORK);
        assert_eq!(value["max_writer_originals"], MAX_WRITER_ORIGINALS);
        assert_eq!(value["max_conditional_slots"], MAX_CONDITIONAL_SLOTS);
        for old in [
            crate::pndr_dpos_b10_binding::profile(),
            crate::pndr_dpos_b10_p2_binding::profile(),
            crate::pndr_dpos_b10_p3_binding::profile(),
            crate::pndr_dpos_b10_p3_f1_binding::profile(),
            crate::pndr_dpos_b10_p4_binding::profile(),
            crate::pndr_dpos_b10_p5_binding::profile(),
        ] {
            assert_ne!(profile(), old);
        }
    }
}
