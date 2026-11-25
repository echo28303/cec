//! Exact purpose for the isolated GUI S11 setup-only recovery fixture.
use crate::{Result, pndr_wallet_s05b_binding};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub const RUN_ROOT: &str = crate::pndr_s28_grant::WALLET_GUI_S11_ROOT;
pub const OWNER_ROOT: &str = "/run/user/1000/cec-tauri-s11-v2/a/vault/account";
pub const RESTORED_OWNER_ROOT: &str = "/run/user/1000/cec-tauri-s11-v2/c/recovered";
pub const PROFILE: &str = "wallet-gui-s11-local-v2";
pub const AUTHORIZATION_SCHEMA: &str = "cec-wallet-gui-s11-local-network-authorization-v2";
pub const SCHEMA: &str = "cec-wallet-gui-s11-binding-v2";
pub const HISTORY_SCHEMA: &str = "cec-wallet-gui-s11-history-source-v2";

pub fn is_fixture_root(root: &Path) -> bool {
    root.as_os_str() == Path::new(RUN_ROOT).as_os_str()
}

pub fn restored_owner_root(root: &Path) -> Option<PathBuf> {
    is_fixture_root(root).then(|| PathBuf::from(RESTORED_OWNER_ROOT))
}

pub fn verify(value: &Value) -> Result<pndr_wallet_s05b_binding::Binding> {
    pndr_wallet_s05b_binding::verify_layout_at(
        value,
        SCHEMA,
        RUN_ROOT,
        OWNER_ROOT,
        RESTORED_OWNER_ROOT,
    )
}
