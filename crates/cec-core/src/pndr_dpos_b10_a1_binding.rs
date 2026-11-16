//! Future inactive retained-history semantics. Storage intervals are repeatable;
//! execution permits are finite and never enter the semantic profile identity.
use crate::Id;
use sha2::{Digest, Sha256};

pub const DESCRIPTOR_SCHEMA: &str = "cec-network-dpos-b10-retained-inactive-v1";
pub const AUTHORIZATION_SCHEMA: &str = "cec-dpos-b10-retained-local-authorization-v1";
pub const BLOCK_INTERVAL_MS: u64 = 12_000;
pub const EPOCH_BLOCKS: u64 = 5;
pub const INITIAL_HEIGHT: u64 = 1;
/// An authenticated storage/provisioning interval, never a terminal height.
pub const SEGMENT_BLOCKS: u64 = 20;
pub const HISTORY_STEP_ROWS: usize = 64;
// Resident operation resources, independent of total retained history. A
// candidate must fit this working allocation before effects; exhaustion keeps
// the same rights and originals and does not select a new execution allowance.
pub const MONETARY_COMPLEX_ORIGINS: usize = 64;
pub const MONETARY_RESIDENT_BRANCHES: usize = 256;
pub const MONETARY_WEIGHT_CLASSES: usize = 64;
pub const MONETARY_COUNT_QUERIES: usize = 256 * 2 * MONETARY_WEIGHT_CLASSES;
pub const MONETARY_READS: u64 = 1_000_000;
pub const MONETARY_WRITES: u64 = 200_000;
pub const MONETARY_NEW_BYTES: u64 = 512 * 1024 * 1024;

// These belong to the single selected local invocation, not chain semantics.
pub const RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a1/retained-01";
pub const PRIMARY_MAX_HEIGHT: u64 = 64;
pub const PRIMARY_WORK_SECONDS: u64 = 1_500;
pub const PRIMARY_CLEANUP_SECONDS: u64 = 300;
pub const PRIMARY_MAX_FRESH_WORK: usize = 2;
pub const PRIMARY_MAX_ORIGINALS: usize = 12;
pub const PRIMARY_MAX_ADMISSION_MARKERS: usize = 8;

/// End of the next provisioned interval after a committed head. At an exact
/// boundary a successor is necessary; neither a retry nor this calculation
/// selects one or renews any execution permission or financial allocation.
pub fn interval_end(head: u64) -> Result<u64, &'static str> {
    head.checked_div(SEGMENT_BLOCKS)
        .and_then(|n| n.checked_add(1))
        .and_then(|n| n.checked_mul(SEGMENT_BLOCKS))
        .ok_or("retained-history coordinate exhausted")
}

pub fn canonical_parameters() -> &'static [u8] {
    static BYTES: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    BYTES.get_or_init(|| {
        // Reuse the unchanged money/proof/checkpoint resource primitives, not
        // P6's terminal height or whole-lifetime operational quota policy.
        let mut value = crate::cj::parse(
            crate::pndr_dpos_b10_p6_binding::canonical_parameters(),
            8192,
        )
        .expect("fixed primitive resource parameters");
        let fields = value.as_object_mut().expect("fixed object");
        for key in [
            "max_native_height",
            "max_originals",
            "max_admission_markers",
            "max_fresh_work",
            "max_writer_originals",
        ] {
            fields.remove(key);
        }
        fields.insert(
            "semantic_version".into(),
            serde_json::json!(DESCRIPTOR_SCHEMA),
        );
        fields.insert(
            "descriptor_schema".into(),
            serde_json::json!(DESCRIPTOR_SCHEMA),
        );
        fields.insert(
            "authorization_schema".into(),
            serde_json::json!(AUTHORIZATION_SCHEMA),
        );
        fields.insert(
            "state_limits".into(),
            serde_json::json!({
                "page_bytes":1_048_576,"step_rows":HISTORY_STEP_ROWS,
                "paid_height_coordinates":"checked-u64",
                "claim_tree_leaves":crate::pndr_dpos_b10_p6_binding::MAX_CLAIMS,
                "claim_histories":crate::pndr_dpos_b10_p6_binding::MAX_CLAIM_HISTORIES,
                "note_inputs":crate::pndr_dpos_b10_p6_binding::NOTE_INPUTS,
                "note_outputs":crate::pndr_dpos_b10_p6_binding::NOTE_OUTPUTS,
                "note_depth":crate::pndr_dpos_b10_p6_binding::NOTE_DEPTH,
                "journal_record_bytes":crate::pndr_dpos_b10_p6_binding::MAX_JOURNAL_RECORD_BYTES,
                "journal_batch_items":crate::pndr_dpos_b10_p6_binding::MAX_JOURNAL_BATCH_ITEMS
            }),
        );
        fields.insert(
            "history".into(),
            serde_json::json!({
                "representation":"exact-retained-segments-v1",
                "segment_blocks":SEGMENT_BLOCKS,
                "step_rows":HISTORY_STEP_ROWS,
                "retention":"complete-public-private-owner-history-no-pruning",
                "progress":"resource-and-data-availability-conditioned",
                "validation":"independent-genesis-replay-and-current-canonical-trust",
                "coordinate_exhaustion":"checked-hard-refusal",
                "economics":"unchanged-exact-prefix-origins-liability-and-clocks"
            }),
        );
        fields.insert(
            "monetary_work".into(),
            serde_json::json!({
                "representation":"paged-exact-hamilton-simple-and-bounded-complex-v1",
                "complex_origins":MONETARY_COMPLEX_ORIGINS,
                "resident_branches":MONETARY_RESIDENT_BRANCHES,
                "weight_classes":MONETARY_WEIGHT_CLASSES,
                "count_queries":MONETARY_COUNT_QUERIES,
                "candidate_reads":MONETARY_READS,
                "candidate_writes":MONETARY_WRITES,
                "candidate_new_bytes":MONETARY_NEW_BYTES,
                "exhaustion":"refuse-before-effects-retain-rights-and-originals"
            }),
        );
        crate::cj::encode(&value).expect("fixed retained semantic parameters")
    })
}

pub fn profile() -> Id {
    Sha256::digest(canonical_parameters()).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retained_intervals_repeat_without_a_terminal_or_operational_identity() {
        for (head, end) in [(0, 20), (19, 20), (20, 40), (40, 60), (4096, 4100)] {
            assert_eq!(interval_end(head), Ok(end));
        }
        assert!(interval_end(u64::MAX - 15).is_err());
        assert!(interval_end(u64::MAX).is_err());
        let parameters = crate::cj::parse(canonical_parameters(), 8192).unwrap();
        assert_eq!(
            crate::cj::encode(&parameters).unwrap(),
            canonical_parameters()
        );
        assert!(parameters.get("max_native_height").is_none());
        let text = std::str::from_utf8(canonical_parameters()).unwrap();
        assert!(!text.contains(RUN_ROOT));
        assert!(!text.contains("primary_max_height"));
        assert_eq!(parameters["block_interval_ms"], BLOCK_INTERVAL_MS);
        assert_eq!(parameters["epoch_blocks"], EPOCH_BLOCKS);
        println!("A1_PROFILE={}", hex::encode(profile()));
        assert_ne!(profile(), crate::pndr_dpos_b10_p7_binding::profile());
        assert_ne!(profile(), crate::pndr_dpos_b10_p6_binding::profile());
    }
}
