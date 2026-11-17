//! A6 selections. V1 keeps the historical A1 semantic identity. Fresh V2 binds
//! distinct paged monetary/claim formats and an explicit private owner format.
//! Execution roots and finite actor bounds never enter either semantic identity.
//! Only height/fresh-work support narrower owning admission limits. The selected
//! original/marker counts and work/cleanup durations are exact trace/launcher
//! shape assertions; they do not install lower runtime quotas or actor clocks.
pub use crate::pndr_dpos_b10_a1_binding::{
    PRIMARY_CLEANUP_SECONDS, PRIMARY_MAX_ADMISSION_MARKERS, PRIMARY_MAX_FRESH_WORK,
    PRIMARY_MAX_HEIGHT, PRIMARY_MAX_ORIGINALS, PRIMARY_WORK_SECONDS,
};
pub const AUTHORIZATION_SCHEMA: &str = "cec-dpos-b10-a6-inactive-local-authorization-v1";
/// Fresh owner-frontier format enrollment only. This does not upgrade a v1
/// permit, used owner store, signing identity or retained execution in place.
pub const OWNER_FRONTIER_AUTHORIZATION_SCHEMA: &str =
    "cec-dpos-b10-a6-owner-frontier-local-authorization-v2";
/// Operational current-history route; not a new semantic profile.
pub const OWNER_FRONTIER_FINANCIAL_HISTORY_SCHEMA: &str =
    "cec-dpos-b10-retained-frontier-financial-history-v2";

/// Fresh consensus/state-codec selection, disjoint from every used A1/V1 context.
pub const OWNER_FRONTIER_DESCRIPTOR_SCHEMA: &str =
    "cec-network-dpos-b10-retained-frontier-inactive-v2";
pub const OWNER_ACTIVE_FRONTIER: usize = 32;

/// The base profile authenticates unchanged money, proofs, cadence, resources,
/// retained-history and completion primitives. Only the named format components
/// below are replaced. No execution path, actor key or public D05 value is added.
pub fn owner_frontier_parameters() -> &'static [u8] {
    static BYTES: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    BYTES.get_or_init(|| {
        let capacity = crate::handover::Capacity::DposB03Local;
        crate::cj::encode(&serde_json::json!({
            "semantic_version":OWNER_FRONTIER_DESCRIPTOR_SCHEMA,
            "descriptor_schema":OWNER_FRONTIER_DESCRIPTOR_SCHEMA,
            "authorization_schema":OWNER_FRONTIER_AUTHORIZATION_SCHEMA,
            "base_profile_hex":hex::encode(crate::pndr_dpos_b10_a1_binding::profile()),
            "activation":"inactive", "transport":"local-native-only",
            "block_interval_ms":crate::pndr_dpos_b10_a1_binding::BLOCK_INTERVAL_MS,
            "epoch_blocks":crate::pndr_dpos_b10_a1_binding::EPOCH_BLOCKS,
            "monetary_codec":{
                "descriptor_magic_hex":hex::encode(b"CECRMON2"),
                "version":2,
                "paged_held_branch_flag":true,
                "representation":"exact-paged-held-per-pool-and-reserved-paged-origin-total",
                "records":"pool-domain-index-and-exact-per-request-paged-exit-manifests-v2"
            },
            "claim_history_codec":{
                "descriptor_magic_hex":hex::encode(b"DPCLMV2\0"),
                "version":2,
                "staking_magic_hex":hex::encode(b"CECSTK\x1f\0"),
                "commitment_depth":32,
                "commitment_leaf_limit":1u64 << 32,
                "commitment_index":"u32",
                "map_counters":"checked-u64",
                "append_batch":16,
                "base_4096_limit_scope":"current-request-entry-evidence-reservations-only",
                "representation":"paged-commitment-tree-and-authenticated-map-roots",
                "maps":["spent","consumed","commission-credits"]
            },
            "financial_history":{
                "format":"cec-retained-financial-history-v1",
                "transition_provision":capacity.max_transitions(),
                "transition_counter_bits":64,
                "projection":"retained-predecessor-bound-intent-delta-v1",
                "predecessor_domain_hex":hex::encode(b"CEC-RETAINED-FINANCIAL-REFERENCE-v1\0"),
                "completed_tip_domain_hex":hex::encode(b"CEC-RETAINED-FINANCIAL-COMPLETIONS-v1\0"),
                "membership_format":"cec-financial-history-pages-v1",
                "signed_report_manifest_version":3,
                "local_originals":capacity.max_local_payments(),
                "global_originals":capacity.max_payments(),
                "origin_dependency_bytes":capacity.max_origin_dependency_bytes(),
                "union_dependency_bytes":capacity.global_dependency_bytes()
            },
            "owner_format":{
                "version":2,
                "representation":"immutable-history-with-bounded-active-frontier",
                "active_frontier":OWNER_ACTIVE_FRONTIER,
                "enrollment":"fresh-verified-v2-capability-and-actual-owner-context"
            },
            "compatibility":"exact-selected-format-only-no-conversion"
        }))
        .expect("fixed v2 retained semantic parameters")
    })
}

pub fn owner_frontier_profile() -> crate::Id {
    use sha2::{Digest, Sha256};
    Sha256::digest(owner_frontier_parameters()).into()
}

pub const PRIMARY_MAX_HANDOVERS: usize = 8;
/// Original v1 primary remains immutable and available only to its own reader.
pub const FIRST_RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a6/target-01";
pub const RUN_ROOT: &str = FIRST_RUN_ROOT;
/// Fresh v2 execution selection; no v1 original was created in this namespace.
pub const OWNER_FRONTIER_RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a6/target-02";
/// Fresh current-authority composition. The used target-02 namespace and its
/// original reader remain unchanged; this new actor selection has no migration.
pub const CURRENT_AUTHORITY_RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a6/target-03";
/// Fresh selection after the current-history source correction. The used
/// target-03 signed prefix and its original reader remain unchanged.
pub const CURRENT_HISTORY_RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a6/target-04";
/// Fresh selection after the shared full-replay source correction. All used
/// target namespaces retain their original readers and signed histories.
pub const CURRENT_REPLAY_RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a6/target-05";
/// Fresh selection after the protected owner history gate correction. Used
/// target namespaces retain their original readers and signed histories.
pub const OWNER_HISTORY_RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a6/target-06";
/// Independent finite wide-family execution; does not enter semantic parameters.
pub const WIDE_RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a6/wide-01";
pub const WIDE_MAX_HEIGHT: u64 = 96;
pub const WIDE_MAX_HANDOVERS: usize = 16;
/// Independent closed enrollment witness; does not alter public fee/admission policy.
pub const ENROLLMENT_RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a6/enrollment-01";
pub const ENROLLMENT_MAX_FRESH_WORK: usize = 3;

#[cfg(test)]
mod tests {
    #[test]
    fn owner_frontier_binds_distinct_state_formats_without_changing_base_economics() {
        assert_ne!(
            super::OWNER_FRONTIER_AUTHORIZATION_SCHEMA,
            super::AUTHORIZATION_SCHEMA
        );
        assert_ne!(
            super::OWNER_FRONTIER_AUTHORIZATION_SCHEMA,
            crate::pndr_dpos_b10_a1_binding::AUTHORIZATION_SCHEMA
        );
        let parameters = crate::cj::parse(super::owner_frontier_parameters(), 8192).unwrap();
        assert_eq!(
            crate::cj::encode(&parameters).unwrap(),
            super::owner_frontier_parameters()
        );
        assert_eq!(
            parameters["base_profile_hex"],
            hex::encode(crate::pndr_dpos_b10_a1_binding::profile())
        );
        assert_eq!(parameters["block_interval_ms"], 12000);
        assert_eq!(parameters["epoch_blocks"], 5);
        assert_eq!(
            parameters["monetary_codec"]["descriptor_magic_hex"],
            hex::encode(b"CECRMON2")
        );
        assert_eq!(
            parameters["claim_history_codec"]["descriptor_magic_hex"],
            hex::encode(b"DPCLMV2\0")
        );
        assert_ne!(
            super::owner_frontier_profile(),
            crate::pndr_dpos_b10_a1_binding::profile()
        );
        assert_eq!(
            hex::encode(super::owner_frontier_profile()),
            "8fbeeda83152f64ff5b0d0aa40bf593f490dfb700be0dcd3dec204cf96eb1e98"
        );
        let text = std::str::from_utf8(super::owner_frontier_parameters()).unwrap();
        assert!(!text.contains(super::RUN_ROOT));
        assert!(!text.contains(super::OWNER_FRONTIER_RUN_ROOT));
        assert!(!text.contains(super::CURRENT_AUTHORITY_RUN_ROOT));
        assert!(!text.contains(super::CURRENT_HISTORY_RUN_ROOT));
        assert!(!text.contains(super::CURRENT_REPLAY_RUN_ROOT));
        assert!(!text.contains(super::OWNER_HISTORY_RUN_ROOT));
        println!(
            "A6_V2_PROFILE={}",
            hex::encode(super::owner_frontier_profile())
        );
    }
}
