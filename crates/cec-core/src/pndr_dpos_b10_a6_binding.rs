//! A6 inactive synthetic execution selection. The retained semantic profile and
//! unchanged monetary limits are independent of these finite actor bounds.
//! Only height/fresh-work support narrower owning admission limits. The selected
//! original/marker counts and work/cleanup durations are exact trace/launcher
//! shape assertions; they do not install lower runtime quotas or actor clocks.
pub use crate::pndr_dpos_b10_a1_binding::{
    PRIMARY_CLEANUP_SECONDS, PRIMARY_MAX_ADMISSION_MARKERS, PRIMARY_MAX_FRESH_WORK,
    PRIMARY_MAX_HEIGHT, PRIMARY_MAX_ORIGINALS, PRIMARY_WORK_SECONDS,
};
pub const AUTHORIZATION_SCHEMA: &str = "cec-dpos-b10-a6-inactive-local-authorization-v1";
pub const PRIMARY_MAX_HANDOVERS: usize = 8;
pub const RUN_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a6/target-01";
