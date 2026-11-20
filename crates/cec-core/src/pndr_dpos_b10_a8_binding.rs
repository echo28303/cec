//! Inactive live membership selection with the retained V2 economics.
//! The ordered permit rows bind local process roles, while committed history
//! and private custody independently govern membership and signing.

use crate::pndr_dpos_b10_a7_binding::{checked_namespace, retained_live_parameters};
use sha2::{Digest, Sha256};
use std::{path::Path, sync::OnceLock};

pub const DESCRIPTOR_SCHEMA: &str = "cec-network-dpos-b10-retained-frontier-live-membership-v1";
pub const AUTHORIZATION_SCHEMA: &str = "cec-dpos-b10-a8-live-membership-authorization-v1";
pub const ROOT_NAMESPACE: &str = "dpos-b10-p7-a8";
pub const FINANCIAL_SLOT: usize = crate::pndr_dpos_b10_a7_binding::MEMBERS;
const ROLE_HOMES: [&str; 6] = ["v0", "v1", "v2", "v3", "v4", "v4-successor"];
pub const ROLE_COUNT: usize = ROLE_HOMES.len();
/// Private writer provisioning for the selected executable. This is neither
/// a consensus parameter nor a change to the signed B03 envelope.
pub const LOCAL_FINANCIAL_FACTS: usize = 19;

pub fn role_home(index: usize) -> Option<&'static str> {
    ROLE_HOMES.get(index).copied()
}

pub fn profile() -> crate::Id {
    static PROFILE: OnceLock<crate::Id> = OnceLock::new();
    *PROFILE.get_or_init(|| {
        Sha256::digest(retained_live_parameters(
            DESCRIPTOR_SCHEMA,
            AUTHORIZATION_SCHEMA,
        ))
        .into()
    })
}

pub fn checked_run_root(root: &Path) -> bool {
    checked_namespace(root, ROOT_NAMESPACE)
}

#[cfg(test)]
mod tests {
    #[test]
    fn live_membership_profile_matches_native_consumer() {
        assert_eq!(
            hex::encode(super::profile()),
            "7f16e0ef3d711c0673e38c0b6e3ac44dd1d2cb30ab11999b80aac0b14dafab10"
        );
    }
}
