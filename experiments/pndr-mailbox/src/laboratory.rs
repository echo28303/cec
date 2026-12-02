//! Current local provider composition. Private files keep authority out of argv.
use super::{
    Error, Metrics, Result, admission as a, catalog as c, journal as j, protocol as p,
    publication as v,
    store::{Limits, Store},
};
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
pub const PRIVATE_NAM_S07: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S07/run-03";
pub const PRIVATE_NAM_S08: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-01";
pub const PRIVATE_NAM_S08_SECOND: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-02";
pub const PRIVATE_NAM_S09: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S09/run-01";
pub const PRIVATE_NAM_S10_PREFLIGHT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S10/preflight-03";
pub const PRIVATE_NAM_S10: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S10/run-01";
pub const PRIVATE_NAM_S12_PREFLIGHT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S12/preflight-04";
pub const PRIVATE_NAM_S12: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S12/run-01";
pub use crate::pndr_s28_grant::SWAPS_S04_ROOTS as PRIVATE_SWAPS_S04_ROOTS;
pub use crate::pndr_s28_grant::SWAPS_S05_ROOTS as PRIVATE_SWAPS_S05_ROOTS;
pub use crate::pndr_s28_grant::SWAPS_S06_ROOTS as PRIVATE_SWAPS_S06_ROOTS;
pub use crate::pndr_s28_grant::SWAPS_S07_ROOTS as PRIVATE_SWAPS_S07_ROOTS;
pub use crate::pndr_s28_grant::SWAPS_S08_ROOTS as PRIVATE_SWAPS_S08_ROOTS;
pub use crate::pndr_s28_grant::SWAPS_S09_ROOTS as PRIVATE_SWAPS_S09_ROOTS;
pub use crate::pndr_s28_grant::SWAPS_S18_ROOTS as PRIVATE_SWAPS_S18_ROOTS;
pub const PRIVATE_SWAPS_S04: &str = crate::pndr_s28_grant::SWAPS_S04_ROOTS[0];
pub const PRIVATE_SWAPS_S04_PREFLIGHT: &str = crate::pndr_s28_grant::SWAPS_S04_ROOTS[1];
pub const PRIVATE_SWAPS_S04_R2: &str = crate::pndr_s28_grant::SWAPS_S04_ROOTS[2];
pub const PRIVATE_DPOS_S06_PREFLIGHT: &str = crate::pndr_s28_grant::S06_ROOTS[1];
pub const PRIVATE_DPOS_S06: &str = crate::pndr_s28_grant::S06_ROOTS[0];
pub const PRIVATE_DPOS_I5: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-r3-01";
pub const PRIVATE_DPOS_P6: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P6/run-01";
pub const PRIVATE_DPOS_P7: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P7/run-01";
pub const PRIVATE_DPOS_P10: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P10/run-04";
pub const PRIVATE_DPOS_P11: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P11/run-01";
pub const PRIVATE_DPOS_P9: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P9/run-01";
pub const PRIVATE_S28: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-01";
pub const PRIVATE_S29: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S29/run-01";
pub const PRIVATE_S30: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/run-01";
pub const PRIVATE_S29_SECOND: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S29/run-02";

pub fn is_current_nam_root(path: &Path) -> bool {
    [
        PRIVATE_NAM_S07,
        PRIVATE_NAM_S08,
        PRIVATE_NAM_S08_SECOND,
        PRIVATE_NAM_S09,
        PRIVATE_NAM_S10_PREFLIGHT,
        PRIVATE_NAM_S10,
        PRIVATE_NAM_S12_PREFLIGHT,
        PRIVATE_NAM_S12,
    ]
    .into_iter()
    .chain(crate::pndr_s28_grant::W16_W20_FINANCIAL_ROOTS)
    .any(|root| path.as_os_str() == Path::new(root).as_os_str())
}

/// The two closed S10 fixtures select the existing finite DPoS DATA capacity.
/// This routing predicate grants no enrollment, signer or service authority.
pub fn is_nam_s10_root(path: &Path) -> bool {
    [PRIVATE_NAM_S10_PREFLIGHT, PRIVATE_NAM_S10]
        .into_iter()
        .any(|root| path.as_os_str() == Path::new(root).as_os_str())
}

/// Closed current NAM fixtures, with independently authenticated I5 grants.
pub fn is_nam_s12_root(path: &Path) -> bool {
    [PRIVATE_NAM_S12_PREFLIGHT, PRIVATE_NAM_S12]
        .into_iter()
        .any(|root| path.as_os_str() == Path::new(root).as_os_str())
}

/// One fresh protected owner. Static routing does not authenticate enrollment,
/// current service authority or the native permit.
pub fn is_wallet_s01b_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(crate::pndr_s28_grant::WALLET_W04_W05_S01B_ROOT).as_os_str()
}
/// Exact B04 routing DATA; native permit, enrollment and live writer checks
/// independently authenticate each owner selection.
pub fn is_dpos_b04_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(crate::pndr_s28_grant::DPOS_B04_ROOT).as_os_str()
}
/// Historical B06 F1 route, kept distinct from B04.
pub fn is_dpos_b06_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(crate::pndr_s28_grant::DPOS_B06_ROOT).as_os_str()
}
pub use crate::pndr_s28_grant::dpos_s02_checked_run_root as is_dpos_s02_root;
pub fn is_wallet_s09_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(crate::pndr_s28_grant::WALLET_W04_W05_S09_ROOT).as_os_str()
}
pub fn is_wallet_w06_s06_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(crate::pndr_s28_grant::WALLET_W06_W10_S06_ROOT).as_os_str()
        || crate::pndr_s28_grant::WALLET_W06_W10_S06_R2_ROOTS
            .iter()
            .chain(std::iter::once(
                &crate::pndr_s28_grant::WALLET_W06_W10_S06_R3_ROOT,
            ))
            .chain(
                crate::pndr_s28_grant::WALLET_W06_W10_S06_R4_ROUTES
                    .iter()
                    .map(|r| &r.root),
            )
            .chain(
                crate::pndr_s28_grant::WALLET_W06_W10_S06_R5_ROUTES
                    .iter()
                    .map(|r| &r.root),
            )
            .any(|r| path.as_os_str() == Path::new(r).as_os_str())
}
/// Closed S09 routing DATA; real permits/custody/current writer are independent.
pub fn is_wallet_w06_s09_root(path: &Path) -> bool {
    crate::pndr_s28_grant::WALLET_W06_W10_S09_ROUTES
        .into_iter()
        .any(|route| path.as_os_str() == Path::new(route.root).as_os_str())
}
/// Exact unfunded onboarding setup routing, without recovery or writer admission.
pub fn is_wallet_w06_s10_root(path: &Path) -> bool {
    crate::pndr_s28_grant::WALLET_W06_W10_S10_ROUTES
        .into_iter()
        .any(|route| path.as_os_str() == Path::new(route.root).as_os_str())
}
/// Exact original-account setup for the inactive S07-R1 import fixture.
/// This route carries no recovery takeover or payment authorization.
pub fn is_wallet_s07r1_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(crate::pndr_s28_grant::WALLET_W06_W10_S07R1_ROOT).as_os_str()
}
pub fn is_wallet_gui_s11_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(crate::pndr_s28_grant::WALLET_GUI_S11_ROOT).as_os_str()
}
pub fn is_wallet_gui_s25_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(crate::pndr_s28_grant::WALLET_GUI_S25_ROOT).as_os_str()
}

pub fn is_wallet_installed_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(crate::pndr_s28_grant::WALLET_INSTALLED_ROOT).as_os_str()
}

fn wallet_installed_local_root(path: &Path) -> Option<&'static Path> {
    let root = Path::new(crate::pndr_s28_grant::WALLET_INSTALLED_ROOT);
    if is_wallet_installed_root(path) {
        return Some(root);
    }
    let suffix = path.to_str()?.strip_prefix(crate::pndr_s28_grant::WALLET_INSTALLED_ROOT)?;
    let suffix = suffix.strip_prefix('/')?;
    if suffix.split('/').any(|part| matches!(part, "" | "." | "..")) {
        return None;
    }
    Some(root)
}

fn path_is_tmpfs(path: &Path) -> bool {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut info: libc::statfs = unsafe { std::mem::zeroed() };
    unsafe { libc::statfs(path.as_ptr(), &mut info) == 0 && info.f_type == libc::TMPFS_MAGIC }
}

fn wallet_installed_namespace() -> bool {
    !Path::new("/home").exists()
        && path_is_tmpfs(Path::new("/"))
        && std::fs::read_to_string("/proc/net/dev").is_ok_and(|raw| {
            raw.lines().skip(2).map(|line| line.split(':').next().map(str::trim))
                .eq([Some("lo")])
        })
}

/// Provider stores are durable, but its original owner staging remains private
/// tmpfs. The desktop's read-only projection does not use this startup grant.
pub fn require_wallet_installed_provider_namespace(root: &Path) -> Result<()> {
    let staging = root.join("w");
    need(is_wallet_installed_root(root) && wallet_installed_namespace() && path_is_tmpfs(&staging))?;
    crate::private_root(&staging)?;
    Ok(())
}

fn gui_s25_local_root(path: &Path) -> Option<&'static Path> {
    let root = Path::new(crate::pndr_s28_grant::WALLET_GUI_S25_ROOT);
    if is_wallet_gui_s25_root(path) {
        return Some(root);
    }
    let suffix = path.to_str()?.strip_prefix(crate::pndr_s28_grant::WALLET_GUI_S25_ROOT)?;
    let suffix = suffix.strip_prefix('/')?;
    if suffix.split('/').any(|part| matches!(part, "" | "." | "..")) {
        return None;
    }
    let relative = Path::new(suffix);
    let scoped = [
        "p", "q", "r", "w/p", "w/q", "w/r", "custody/p/account", "custody/r/account",
        "desktop/source/account", "desktop/destination/recovered",
    ]
    .iter()
    .any(|scope| relative.starts_with(scope));
    let control_file = matches!(suffix,
        "clock" | "funding-origin" | "provider-setup-plan" | "provider-setup-inputs"
        | "provider-0.plan" | "provider-1.plan" | "service-a" | "service-b" | "domain-a"
        | "domain-b" | "session-a" | "session-b" | "session-c"
        | "recovery-inputs" | "recovery-inputs/catalog-provider-enrollment"
    );
    let provider_exit = ["provider-0-", "provider-1-"].into_iter().any(|prefix| {
        suffix.strip_prefix(prefix)
            .and_then(|capture| capture.strip_suffix(".exit"))
            .is_some_and(|nonce| {
                nonce.len() == 64
                    && nonce.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
    });
    (scoped || control_file || provider_exit).then_some(root)
}
pub fn is_wallet_s05b_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(crate::pndr_s28_grant::WALLET_W06_W10_S05B_ROOT).as_os_str()
}
pub fn is_wallet_s10_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(crate::pndr_s28_grant::WALLET_W04_W05_S10_ROOT).as_os_str()
}
pub fn is_wallet_s08_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(crate::pndr_s28_grant::WALLET_W04_W05_S08_ROOT).as_os_str()
}
/// Exact files emitted by the two staged provider children. Plans name their
/// request digest; captures and exit records use a fresh 32-byte random nonce.
fn is_wallet_s01b_provider_file(path: &Path, root: &Path) -> bool {
    if path.parent() != Some(root) {
        return false;
    }
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let Some(rest) = name.strip_prefix("provider-") else {
        return false;
    };
    let Some((domain, rest)) = rest.split_once('-') else {
        return false;
    };
    let Some((hash, suffix)) = rest.split_once('.') else {
        return false;
    };
    matches!(domain, "0" | "1")
        && hash.len() == 64
        && hash
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        && matches!(suffix, "plan" | "stdout" | "stderr" | "exit")
}

fn dpos_s02_local_root(path: &Path) -> Option<&Path> {
    if !path
        .to_str()?
        .split('/')
        .skip(1)
        .all(|part| !matches!(part, "" | "." | ".."))
    {
        return None;
    }
    let root = path.ancestors().find(|root| {
        root.parent()
            .is_some_and(|parent| parent.ends_with(".local/dpos-s02"))
    })?;
    if !is_dpos_s02_root(root) {
        return None;
    }
    let allowed = path.as_os_str() == root.as_os_str()
        || path.starts_with(root.join("p"))
        || [
            "w/p/original",
            "w/p/recovery-backend",
            "w/p/receive-key.cipher",
            "w/p/change-key.cipher",
            "services.plan",
            "clock",
            "funding-origin",
            "service-a",
            "service-b",
            "domain-a",
            "domain-b",
            "session-a",
            "provider-setup-plan-p",
            "provider-setup-inputs-p",
            "catalog-provider-enrollment",
        ]
        .into_iter()
        .any(|name| path.as_os_str() == root.join(name).as_os_str())
        || is_wallet_s01b_provider_file(path, root);
    allowed.then_some(root)
}

fn wallet_local_root(path: &Path) -> Option<&'static Path> {
    let Some(text) = path.to_str() else {
        return None;
    };
    if text
        .split('/')
        .skip(1)
        .any(|part| matches!(part, "" | "." | ".."))
    {
        return None;
    }
    for base in [
        crate::pndr_s28_grant::WALLET_W04_W05_S01B_ROOT,
        crate::pndr_s28_grant::WALLET_W04_W05_S08_ROOT,
        crate::pndr_s28_grant::WALLET_W04_W05_S09_ROOT,
        crate::pndr_s28_grant::DPOS_B04_ROOT,
        crate::pndr_s28_grant::DPOS_B06_ROOT,
        crate::pndr_s28_grant::WALLET_W04_W05_S10_ROOT,
        crate::pndr_s28_grant::WALLET_W06_W10_S05B_ROOT,
        crate::pndr_s28_grant::WALLET_GUI_S11_ROOT,
        crate::pndr_s28_grant::WALLET_W06_W10_S07R1_ROOT,
        crate::pndr_s28_grant::WALLET_W06_W10_S06_ROOT,
        crate::pndr_s28_grant::WALLET_W06_W10_S06_R2_ROOTS[0],
        crate::pndr_s28_grant::WALLET_W06_W10_S06_R2_ROOTS[1],
        crate::pndr_s28_grant::WALLET_W06_W10_S06_R3_ROOT,
    ]
    .into_iter()
    .chain(crate::pndr_s28_grant::WALLET_W06_W10_S06_R4_ROUTES.map(|r| r.root))
    .chain(crate::pndr_s28_grant::WALLET_W06_W10_S06_R5_ROUTES.map(|r| r.root))
    .chain(crate::pndr_s28_grant::WALLET_W06_W10_S09_ROUTES.map(|r| r.root))
    .chain(crate::pndr_s28_grant::WALLET_W06_W10_S10_ROUTES.map(|r| r.root))
    {
        let root = Path::new(base);
        let local_scope: &[&str] = if is_wallet_w06_s09_root(root) {
            &["a/vault/account", "c/owner", "protected-worker"]
        } else if is_wallet_s07r1_root(root) || is_wallet_w06_s10_root(root) {
            &["source/account", "protected-worker"]
        } else if is_wallet_s01b_root(root) {
            &["retained/v/account", "restored/p", "protected-worker"]
        } else if is_dpos_b04_root(root) {
            &[
                "vault/account",
                "recovered/account",
                "recipient/account",
                "protected-worker",
                "recovered-protected-worker",
                "recipient-protected-worker",
                "imports/p/originals",
                "imports/q/originals",
                "q",
                "w/q",
            ]
        } else if is_dpos_b06_root(root) {
            &["vault/account", "recovered/account", "protected-worker"]
        } else if is_wallet_s09_root(root)
            || is_wallet_s10_root(root)
            || is_wallet_s05b_root(root)
            || is_wallet_gui_s11_root(root)
            || is_wallet_w06_s06_root(root)
            || is_wallet_w06_s09_root(root)
        {
            &["a/vault/account", "c/recovered", "protected-worker"]
        } else {
            &["a/account", "b/shared", "a/shared"]
        };
        if crate::pndr_s28_grant::wallet_w06_s09_shared_destination(path)
            .is_some_and(|route| root.as_os_str() == Path::new(route.root).as_os_str())
            || path.as_os_str() == root.as_os_str()
            || ["p", "w/p", "native"]
                .into_iter()
                .chain(local_scope.iter().copied())
                .any(|scope| path.starts_with(root.join(scope)))
            || [
                "services.plan",
                "clock",
                "funding-origin",
                "service-a",
                "service-b",
                "domain-a",
                "domain-b",
                "session-a",
                "provider-setup-plan-p",
                "provider-setup-inputs-p",
            ]
            .into_iter()
            .any(|name| path.as_os_str() == root.join(name).as_os_str())
            || ((is_dpos_b04_root(root)
                || is_dpos_b06_root(root)
                || is_wallet_s09_root(root)
                || is_wallet_s10_root(root)
                || is_wallet_s05b_root(root)
                || is_wallet_gui_s11_root(root)
                || is_wallet_w06_s10_root(root)
                || is_wallet_s07r1_root(root)
                || is_wallet_w06_s06_root(root)
                || is_wallet_w06_s09_root(root))
                && (path.as_os_str() == root.join("catalog-provider-enrollment").as_os_str()
                    || (is_dpos_b04_root(root)
                        && path.as_os_str()
                            == root.join("catalog-provider-enrollment-q").as_os_str())))
            || (is_dpos_b04_root(root)
                && [
                    "session-b",
                    "provider-setup-plan-q",
                    "provider-setup-inputs-q",
                ]
                .into_iter()
                .any(|name| path.as_os_str() == root.join(name).as_os_str()))
            || is_wallet_s01b_provider_file(path, root)
        {
            return Some(root);
        }
    }
    None
}

/// Fresh S06 routing only; native permission and original grants authenticate
/// independently. Retained DPoS/NAM roots never inherit this selection.
pub fn is_dpos_s06_root(path: &Path) -> bool {
    [PRIVATE_DPOS_S06_PREFLIGHT, PRIVATE_DPOS_S06]
        .into_iter()
        .chain(crate::pndr_s28_grant::w16_w20_dpos_financial_roots())
        .chain(crate::pndr_s28_grant::VIEW_S03_ROOTS)
        .chain(crate::pndr_s28_grant::VIEW_S07_ROOTS)
        .chain(crate::pndr_s28_grant::WALLET_W03_S03_ROOTS)
        .chain(crate::pndr_s28_grant::WALLET_W03_S05_ROOTS)
        .chain(crate::pndr_s28_grant::WALLET_W03_S07_ROOTS)
        .chain(crate::pndr_s28_grant::WALLET_W03_S08_ROOTS)
        .any(|root| path.as_os_str() == Path::new(root).as_os_str())
}
pub fn is_swaps_s04_root(path: &Path) -> bool {
    crate::pndr_s28_grant::SWAPS_S04_ROOTS
        .into_iter()
        .any(|root| path.as_os_str() == Path::new(root).as_os_str())
}
pub fn is_swaps_s08_root(path: &Path) -> bool {
    PRIVATE_SWAPS_S08_ROOTS
        .into_iter()
        .any(|root| path.as_os_str() == Path::new(root).as_os_str())
}
pub fn is_swaps_s09_root(path: &Path) -> bool {
    PRIVATE_SWAPS_S09_ROOTS
        .into_iter()
        .any(|root| path.as_os_str() == Path::new(root).as_os_str())
}
pub fn is_swaps_s18_root(path: &Path) -> bool {
    PRIVATE_SWAPS_S18_ROOTS
        .into_iter()
        .any(|root| path.as_os_str() == Path::new(root).as_os_str())
}
/// Fixed owner namespaces; the fourth belongs only to the exact S18 fixture.
pub fn current_owner_names(root: &Path) -> &'static [&'static str] {
    if is_dpos_s02_root(root) {
        &["p"]
    } else if is_swaps_s18_root(root) {
        &["p", "q", "r", "validator3"]
    } else {
        &["p", "q", "r"]
    }
}
fn is_swaps_s09_path(path: &Path, root: &Path) -> bool {
    !path.starts_with(root.join("restored"))
        && path.to_str().is_some_and(|text| {
            text.split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | ".."))
        })
}
pub fn is_swaps_s07_root(path: &Path) -> bool {
    PRIVATE_SWAPS_S07_ROOTS
        .into_iter()
        .any(|root| path.as_os_str() == Path::new(root).as_os_str())
}
pub fn is_swaps_s06_root(path: &Path) -> bool {
    PRIVATE_SWAPS_S06_ROOTS
        .into_iter()
        .any(|root| path.as_os_str() == Path::new(root).as_os_str())
}
pub fn is_swaps_s05_root(path: &Path) -> bool {
    PRIVATE_SWAPS_S05_ROOTS
        .into_iter()
        .any(|root| path.as_os_str() == Path::new(root).as_os_str())
}
pub fn is_swaps_local_root(path: &Path) -> bool {
    is_swaps_s04_root(path)
        || is_swaps_s05_root(path)
        || is_swaps_s06_root(path)
        || is_swaps_s08_root(path)
        || is_swaps_s07_root(path)
        || is_swaps_s18_root(path)
}
pub fn is_bob_same_pair_recovery_root(path: &Path) -> bool {
    is_nam_s12_root(path) || is_dpos_s06_root(path) || is_swaps_local_root(path)
}
pub fn is_current_same_pair_recovery_root(path: &Path) -> bool {
    is_bob_same_pair_recovery_root(path)
        || is_dpos_same_pair_recovery_root(path)
        || is_dpos_s02_root(path)
        || is_wallet_s01b_root(path)
        || is_dpos_b04_root(path)
        || is_dpos_b06_root(path)
        || is_wallet_s09_root(path)
        || is_wallet_s10_root(path)
        || is_wallet_s05b_root(path)
        || is_wallet_gui_s11_root(path)
        || is_wallet_gui_s25_root(path)
        || is_wallet_w06_s06_root(path)
        || is_wallet_w06_s09_root(path)
}

pub fn is_dpos_p6_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(PRIVATE_DPOS_P6).as_os_str()
}
pub fn is_dpos_p7_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(PRIVATE_DPOS_P7).as_os_str()
}
pub fn is_dpos_p9_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(PRIVATE_DPOS_P9).as_os_str()
}
pub fn is_dpos_p10_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(PRIVATE_DPOS_P10).as_os_str()
}
pub fn is_dpos_p11_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(PRIVATE_DPOS_P11).as_os_str()
}
/// Routing only: both profiles independently authenticate the original pair,
/// kit/enrollment and signed writer ancestry before recovery authority opens.
pub fn is_dpos_same_pair_recovery_root(path: &Path) -> bool {
    is_dpos_p10_root(path) || is_dpos_p11_root(path)
}
pub fn is_dpos_original_operator_root(path: &Path) -> bool {
    is_dpos_p7_root(path) || is_dpos_p9_root(path) || is_dpos_same_pair_recovery_root(path)
}
/// Existing finite 4096 DATA envelope. Original authority is checked separately.
pub fn uses_dpos_local_capacity(path: &Path) -> bool {
    if crate::in_process::component_active() {
        return crate::in_process::component_root(path).is_some();
    }

    is_nam_s10_root(path)
        || is_nam_s12_root(path)
        || is_dpos_s06_root(path)
        || is_wallet_installed_root(path)
        || is_dpos_s02_root(path)
        || is_wallet_s01b_root(path)
        || is_dpos_b04_root(path)
        || is_dpos_b06_root(path)
        || is_wallet_s09_root(path)
        || is_wallet_s10_root(path)
        || is_wallet_s05b_root(path)
        || is_wallet_gui_s11_root(path)
        || is_wallet_gui_s25_root(path)
        || is_wallet_w06_s10_root(path)
        || is_wallet_s07r1_root(path)
        || is_wallet_w06_s06_root(path)
        || is_wallet_w06_s09_root(path)
        || is_wallet_s08_root(path)
        || is_swaps_local_root(path)
        || is_swaps_s09_root(path)
        || is_dpos_i5_root(path)
        || is_dpos_p6_root(path)
        || is_dpos_original_operator_root(path)
}
pub fn is_dpos_i5_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(PRIVATE_DPOS_I5).as_os_str()
}

fn is_dpos_p6_path(path: &Path) -> bool {
    path.to_str().is_some_and(|text| {
        (text == PRIVATE_DPOS_P6
            || text
                .strip_prefix(PRIVATE_DPOS_P6)
                .is_some_and(|tail| tail.starts_with('/')))
            && text
                .split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | ".."))
    })
}
fn is_dpos_p7_path(path: &Path) -> bool {
    path.to_str().is_some_and(|text| {
        (text == PRIVATE_DPOS_P7
            || text
                .strip_prefix(PRIVATE_DPOS_P7)
                .is_some_and(|tail| tail.starts_with('/')))
            && text
                .split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | ".."))
    })
}
fn is_dpos_p9_path(path: &Path) -> bool {
    path.to_str().is_some_and(|text| {
        (text == PRIVATE_DPOS_P9
            || text
                .strip_prefix(PRIVATE_DPOS_P9)
                .is_some_and(|tail| tail.starts_with('/')))
            && text
                .split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | ".."))
    })
}
fn is_dpos_recovery_path(path: &Path, root: &Path) -> bool {
    if is_swaps_local_root(root)
        && path.starts_with(root.join("restored"))
        && !path.starts_with(root.join("restored/bob"))
    {
        return false;
    }
    path.to_str()
        .zip(root.to_str())
        .is_some_and(|(text, root)| {
            (text == root
                || text
                    .strip_prefix(root)
                    .is_some_and(|tail| tail.starts_with('/')))
                && text
                    .split('/')
                    .skip(1)
                    .all(|part| !matches!(part, "" | "." | ".."))
        })
}
fn is_dpos_i5_path(path: &Path) -> bool {
    path.to_str().is_some_and(|text| {
        (text == PRIVATE_DPOS_I5
            || text
                .strip_prefix(PRIVATE_DPOS_I5)
                .is_some_and(|tail| tail.starts_with('/')))
            && text
                .split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | ".."))
    })
}

/// Storage allocation only. Original enrollment and the selected native
/// descriptor/permit must independently agree on the distinct I5 profile.
pub fn is_current_local_owner_root(path: &Path) -> bool {
    is_current_nam_root(path) || uses_dpos_local_capacity(path)
}

/// Finite fresh-fixture delivery grant selection. Existing signed grants are
/// never expanded or converted on reopen.
pub fn delivery_object_allowance(path: &Path) -> u32 {
    if current_local_root(path).is_some_and(|run| is_current_local_owner_root(&run)) {
        8
    } else {
        3
    }
}

/// Current fresh local lifecycle allocation; no historical state is admitted.
pub fn current_local_root(path: &Path) -> Option<PathBuf> {
    if crate::in_process::component_active() {
        return crate::in_process::component_root(path);
    }
    if let Some(root) = gui_s25_local_root(path) {
        return Some(root.to_path_buf());
    }
    if let Some(root) = wallet_installed_local_root(path) {
        return Some(root.to_path_buf());
    }
    if let Some(root) = dpos_s02_local_root(path) {
        return Some(root.to_path_buf());
    }
    if let Some(root) = wallet_local_root(path) {
        return Some(root.to_path_buf());
    }
    if !path.is_absolute()
        || !path.components().all(|part| {
            matches!(
                part,
                std::path::Component::Normal(_) | std::path::Component::RootDir
            )
        })
    {
        return None;
    }
    let parent = Path::new(PRIVATE_S28).parent()?;
    [
        "run-01",
        "run-02",
        "run-03",
        "run-04",
        "capacity-recovery-01/offline",
    ]
    .into_iter()
    .map(|name| parent.join(name))
    .chain([
        PathBuf::from(PRIVATE_NAM_S07),
        PathBuf::from(PRIVATE_NAM_S08),
        PathBuf::from(PRIVATE_NAM_S08_SECOND),
        PathBuf::from(PRIVATE_NAM_S09),
        PathBuf::from(PRIVATE_NAM_S10_PREFLIGHT),
        PathBuf::from(PRIVATE_NAM_S10),
        PathBuf::from(PRIVATE_NAM_S12_PREFLIGHT),
        PathBuf::from(PRIVATE_NAM_S12),
        PathBuf::from(PRIVATE_DPOS_S06_PREFLIGHT),
        PathBuf::from(PRIVATE_DPOS_S06),
        PathBuf::from(crate::pndr_s28_grant::VIEW_S03_ROOTS[0]),
        PathBuf::from(crate::pndr_s28_grant::VIEW_S03_ROOTS[1]),
        PathBuf::from(crate::pndr_s28_grant::VIEW_S07_ROOTS[0]),
        PathBuf::from(crate::pndr_s28_grant::VIEW_S07_ROOTS[1]),
        PathBuf::from(crate::pndr_s28_grant::WALLET_W03_S03_ROOTS[0]),
        PathBuf::from(crate::pndr_s28_grant::WALLET_W03_S03_ROOTS[1]),
        PathBuf::from(crate::pndr_s28_grant::WALLET_W03_S05_ROOTS[0]),
        PathBuf::from(crate::pndr_s28_grant::WALLET_W03_S05_ROOTS[1]),
        PathBuf::from(crate::pndr_s28_grant::WALLET_W03_S07_ROOTS[0]),
        PathBuf::from(crate::pndr_s28_grant::WALLET_W03_S07_ROOTS[1]),
        PathBuf::from(crate::pndr_s28_grant::WALLET_W03_S08_ROOTS[0]),
        PathBuf::from(PRIVATE_DPOS_I5),
        PathBuf::from(PRIVATE_DPOS_P6),
        PathBuf::from(PRIVATE_DPOS_P7),
        PathBuf::from(PRIVATE_DPOS_P9),
        PathBuf::from(PRIVATE_DPOS_P10),
        PathBuf::from(PRIVATE_DPOS_P11),
        PathBuf::from(PRIVATE_S29),
        PathBuf::from(PRIVATE_S29_SECOND),
        PathBuf::from(PRIVATE_S30),
        PathBuf::from("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-b-absent-02"),
        PathBuf::from("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-r2-01"),
    ])
    .chain(crate::pndr_s28_grant::w16_w20_dpos_financial_roots().map(PathBuf::from))
    .chain(
        crate::pndr_s28_grant::W16_W20_FINANCIAL_ROOTS
            .into_iter()
            .map(PathBuf::from),
    )
    .chain(PRIVATE_SWAPS_S04_ROOTS.into_iter().map(PathBuf::from))
    .chain(PRIVATE_SWAPS_S05_ROOTS.into_iter().map(PathBuf::from))
    .chain(PRIVATE_SWAPS_S06_ROOTS.into_iter().map(PathBuf::from))
    .chain(PRIVATE_SWAPS_S08_ROOTS.into_iter().map(PathBuf::from))
    .chain(PRIVATE_SWAPS_S09_ROOTS.into_iter().map(PathBuf::from))
    .chain(PRIVATE_SWAPS_S18_ROOTS.into_iter().map(PathBuf::from))
    .chain(PRIVATE_SWAPS_S07_ROOTS.into_iter().map(PathBuf::from))
    .find(|root| {
        path.starts_with(root)
            && (!is_swaps_s09_root(root) || is_swaps_s09_path(path, root))
            && (!is_nam_s10_root(root) || is_dpos_recovery_path(path, root))
            && (!is_bob_same_pair_recovery_root(root) || is_dpos_recovery_path(path, root))
            && (!is_dpos_i5_root(root) || is_dpos_i5_path(path))
            && (!is_dpos_p6_root(root) || is_dpos_p6_path(path))
            && (!is_dpos_p7_root(root) || is_dpos_p7_path(path))
            && (!is_dpos_p9_root(root) || is_dpos_p9_path(path))
            && (!is_dpos_same_pair_recovery_root(root) || is_dpos_recovery_path(path, root))
    })
}
pub fn is_s28_capacity_path(path: &Path) -> bool {
    if crate::in_process::component_active() {
        return crate::in_process::component_root(path).is_some();
    }
    if wallet_local_root(path).is_some() {
        return true;
    }
    if dpos_s02_local_root(path).is_some() {
        return true;
    }
    if gui_s25_local_root(path).is_some() {
        return true;
    }
    if wallet_installed_local_root(path).is_some() {
        return true;
    }
    let parent = Path::new(PRIVATE_S28).parent().expect("fixed root");
    path.is_absolute()
        && [
            PathBuf::from(PRIVATE_NAM_S07),
            PathBuf::from(PRIVATE_NAM_S08),
            PathBuf::from(PRIVATE_NAM_S08_SECOND),
            PathBuf::from(PRIVATE_NAM_S09),
            PathBuf::from(PRIVATE_NAM_S10_PREFLIGHT),
            PathBuf::from(PRIVATE_NAM_S10),
            PathBuf::from(PRIVATE_NAM_S12_PREFLIGHT),
            PathBuf::from(PRIVATE_NAM_S12),
            PathBuf::from(PRIVATE_DPOS_S06_PREFLIGHT),
            PathBuf::from(PRIVATE_DPOS_S06),
            PathBuf::from(crate::pndr_s28_grant::VIEW_S03_ROOTS[0]),
            PathBuf::from(crate::pndr_s28_grant::VIEW_S03_ROOTS[1]),
            PathBuf::from(crate::pndr_s28_grant::VIEW_S07_ROOTS[0]),
            PathBuf::from(crate::pndr_s28_grant::VIEW_S07_ROOTS[1]),
            PathBuf::from(crate::pndr_s28_grant::WALLET_W03_S03_ROOTS[0]),
            PathBuf::from(crate::pndr_s28_grant::WALLET_W03_S03_ROOTS[1]),
            PathBuf::from(crate::pndr_s28_grant::WALLET_W03_S05_ROOTS[0]),
            PathBuf::from(crate::pndr_s28_grant::WALLET_W03_S05_ROOTS[1]),
            PathBuf::from(crate::pndr_s28_grant::WALLET_W03_S07_ROOTS[0]),
            PathBuf::from(crate::pndr_s28_grant::WALLET_W03_S07_ROOTS[1]),
            PathBuf::from(crate::pndr_s28_grant::WALLET_W03_S08_ROOTS[0]),
            PathBuf::from(PRIVATE_DPOS_I5),
            PathBuf::from(PRIVATE_DPOS_P6),
            PathBuf::from(PRIVATE_DPOS_P7),
            PathBuf::from(PRIVATE_DPOS_P9),
            PathBuf::from(PRIVATE_DPOS_P10),
            PathBuf::from(PRIVATE_DPOS_P11),
            parent.join("run-03"),
            parent.join("run-04"),
            parent.join("capacity-recovery-01/offline"),
            PathBuf::from(PRIVATE_S29),
            PathBuf::from(PRIVATE_S29_SECOND),
            PathBuf::from(PRIVATE_S30),
            PathBuf::from(
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-b-absent-02",
            ),
            PathBuf::from("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-r2-01"),
        ]
        .into_iter()
        .chain(crate::pndr_s28_grant::w16_w20_dpos_financial_roots().map(PathBuf::from))
        .chain(
            crate::pndr_s28_grant::W16_W20_FINANCIAL_ROOTS
                .into_iter()
                .map(PathBuf::from),
        )
        .chain(PRIVATE_SWAPS_S04_ROOTS.into_iter().map(PathBuf::from))
        .chain(PRIVATE_SWAPS_S05_ROOTS.into_iter().map(PathBuf::from))
        .chain(PRIVATE_SWAPS_S06_ROOTS.into_iter().map(PathBuf::from))
        .chain(PRIVATE_SWAPS_S08_ROOTS.into_iter().map(PathBuf::from))
        .chain(PRIVATE_SWAPS_S09_ROOTS.into_iter().map(PathBuf::from))
        .chain(PRIVATE_SWAPS_S18_ROOTS.into_iter().map(PathBuf::from))
        .chain(PRIVATE_SWAPS_S07_ROOTS.into_iter().map(PathBuf::from))
        .any(|root| {
            path.starts_with(&root)
                && (!is_swaps_s09_root(&root) || is_swaps_s09_path(path, &root))
                && (!is_nam_s10_root(&root) || is_dpos_recovery_path(path, &root))
                && (!is_bob_same_pair_recovery_root(&root) || is_dpos_recovery_path(path, &root))
                && (!is_dpos_i5_root(&root) || is_dpos_i5_path(path))
                && (!is_dpos_p6_root(&root) || is_dpos_p6_path(path))
                && (!is_dpos_p7_root(&root) || is_dpos_p7_path(path))
                && (!is_dpos_p9_root(&root) || is_dpos_p9_path(path))
                && (!is_dpos_same_pair_recovery_root(&root) || is_dpos_recovery_path(path, &root))
        })
        && path.components().all(|part| {
            matches!(
                part,
                std::path::Component::Normal(_) | std::path::Component::RootDir
            )
        })
}
/// The S01B private channel is usable only inside its deliberately empty
/// tmpfs fixture, never from a normal workstation merely naming /dev/shm.
fn is_wallet_s01b_channel(path: &Path) -> bool {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let Some(parent) = path.parent() else {
        return false;
    };
    if parent.parent() != Some(Path::new("/dev/shm"))
        || !parent
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| {
                ["cec-protected-", "cec-s01b-worker-"]
                    .into_iter()
                    .any(|prefix| {
                        name.strip_prefix(prefix).is_some_and(|nonce| {
                            !nonce.is_empty()
                                && nonce.len() <= 64
                                && nonce.bytes().all(|b| b.is_ascii_hexdigit())
                        })
                    })
            })
        || !path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| {
                !name.is_empty()
                    && name.len() <= 100
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                    && !matches!(name, "." | "..")
            })
        || Path::new("/home").exists()
    {
        return false;
    }
    let fixture = [
        crate::pndr_s28_grant::WALLET_W04_W05_S01B_ROOT,
        crate::pndr_s28_grant::WALLET_W04_W05_S08_ROOT,
        crate::pndr_s28_grant::WALLET_W04_W05_S09_ROOT,
        crate::pndr_s28_grant::DPOS_B04_ROOT,
        crate::pndr_s28_grant::DPOS_B06_ROOT,
        crate::pndr_s28_grant::WALLET_W04_W05_S10_ROOT,
        crate::pndr_s28_grant::WALLET_W06_W10_S05B_ROOT,
        crate::pndr_s28_grant::WALLET_GUI_S11_ROOT,
        crate::pndr_s28_grant::WALLET_W06_W10_S07R1_ROOT,
        crate::pndr_s28_grant::WALLET_W06_W10_S06_ROOT,
        crate::pndr_s28_grant::WALLET_W06_W10_S06_R2_ROOTS[0],
        crate::pndr_s28_grant::WALLET_W06_W10_S06_R2_ROOTS[1],
        crate::pndr_s28_grant::WALLET_W06_W10_S06_R3_ROOT,
    ]
    .into_iter()
    .chain(crate::pndr_s28_grant::WALLET_W06_W10_S06_R4_ROUTES.map(|r| r.root))
    .chain(crate::pndr_s28_grant::WALLET_W06_W10_S06_R5_ROUTES.map(|r| r.root))
    .chain(crate::pndr_s28_grant::WALLET_W06_W10_S09_ROUTES.map(|r| r.root))
    .chain(crate::pndr_s28_grant::WALLET_W06_W10_S10_ROUTES.map(|r| r.root))
    .map(Path::new)
    .find(|root| root.exists());
    let Some(fixture) = fixture else {
        return false;
    };
    if Path::new("/run").exists()
        && !(is_wallet_gui_s11_root(fixture)
            && crate::pndr_s28_grant::wallet_gui_s11_isolated_run_tree())
    {
        return false;
    }

    for probe in [Path::new("/"), fixture, parent] {
        let Ok(name) = CString::new(probe.as_os_str().as_bytes()) else {
            return false;
        };
        let mut info: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(name.as_ptr(), &mut info) } != 0
            || info.f_type != libc::TMPFS_MAGIC
        {
            return false;
        }
    }
    std::fs::read_to_string("/proc/net/dev").is_ok_and(|raw| {
        raw.lines().skip(2).all(|line| {
            line.split(':')
                .next()
                .is_some_and(|name| name.trim() == "lo")
        })
    })
}
pub fn is_s28_path(path: &Path) -> bool {
    if is_wallet_s01b_channel(path) {
        return true;
    }
    path.is_absolute()
        && current_local_root(path).is_some()
        && path.components().all(|part| {
            matches!(
                part,
                std::path::Component::Normal(_) | std::path::Component::RootDir
            )
        })
}

thread_local! {
    static S23_REQUEST_DEADLINE: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}
/// The synchronous current coordinator owns this scope; nested work cannot widen it.
pub struct S23RequestScope(Option<Instant>, std::marker::PhantomData<std::rc::Rc<()>>);
impl Drop for S23RequestScope {
    fn drop(&mut self) {
        S23_REQUEST_DEADLINE.set(self.0);
    }
}
pub fn s23_request_scope(deadline: Instant) -> S23RequestScope {
    let previous = S23_REQUEST_DEADLINE.get();
    S23_REQUEST_DEADLINE.set(Some(previous.map_or(deadline, |old| old.min(deadline))));
    S23RequestScope(previous, std::marker::PhantomData)
}
pub fn s23_scoped_deadline(deadline: Instant) -> Instant {
    S23_REQUEST_DEADLINE
        .get()
        .map_or(deadline, |parent| parent.min(deadline))
}

/// The caller selects the retained financial P or original-only cold S listener.
/// Probe listeners (including j3) retain their independently measured budgets.

// Best-effort unit diagnostics; never format the I/O error's arbitrary text.
fn exchange_failure(stage: &'static str, class: Error, error: Option<&std::io::Error>) -> Error {
    let _ = writeln!(
        std::io::stderr().lock(),
        "PNDR_LOCAL_EXCHANGE_FAILURE stage={stage} class={class:?} kind={:?} errno={:?}",
        error.map(std::io::Error::kind),
        error.and_then(std::io::Error::raw_os_error),
    );
    class
}
/// The gateway framing carries no deadline. Admit its unchanged full allowance
/// before dispatch, rather than cancel a child still permitted to send bytes.

pub(crate) fn write_exchange_request(stream: &mut UnixStream, mut request: &[u8]) -> Result<()> {
    if S23_REQUEST_DEADLINE.get().is_none() {
        return stream.write_all(request).map_err(|error| {
            exchange_failure("WRITE_REQUEST", Error::PersistenceUncertain, Some(&error))
        });
    }
    let deadline = s23_scoped_deadline(Instant::now() + Duration::from_secs(10));
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    while !request.is_empty() {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| exchange_failure("WRITE_DEADLINE", Error::PersistenceUncertain, None))?;
        // SO_SNDTIMEO does not bound a large blocking write when a peer keeps
        // making progress. Per-call nonblocking send preserves this socket's
        // mode and the exact unsent suffix; no application mutation is replayed.
        let sent = unsafe {
            libc::send(
                fd,
                request.as_ptr().cast(),
                request.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if sent > 0 {
            request = &request[sent as usize..];
            continue;
        }
        if sent == 0 {
            return Err(exchange_failure(
                "WRITE_ZERO",
                Error::PersistenceUncertain,
                None,
            ));
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() != std::io::ErrorKind::WouldBlock {
            return Err(exchange_failure(
                "WRITE_REQUEST",
                Error::PersistenceUncertain,
                Some(&error),
            ));
        }
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| exchange_failure("WRITE_DEADLINE", Error::PersistenceUncertain, None))?;
        let millis = remaining
            .as_millis()
            .saturating_add(1)
            .min(i32::MAX as u128) as i32;
        let mut descriptor = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut descriptor, 1, millis) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(exchange_failure(
                "WRITE_POLL",
                Error::PersistenceUncertain,
                Some(&error),
            ));
        }
        if descriptor.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(exchange_failure(
                "WRITE_POLL_EVENTS",
                Error::PersistenceUncertain,
                None,
            ));
        }
    }
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .map(|_| ())
        .ok_or_else(|| exchange_failure("WRITE_DEADLINE", Error::PersistenceUncertain, None))
}

pub fn need(b: bool) -> Result<()> {
    if b { Ok(()) } else { Err(Error::Invalid) }
}
pub fn random() -> Result<p::Id> {
    let mut id = [0; 32];
    getrandom::fill(&mut id).map_err(|_| Error::StorageUnavailable)?;
    Ok(id)
}
pub fn inside(path: &Path) -> Result<()> {
    if crate::in_process::component_active() {
        return need(crate::in_process::component_root(path).is_some());
    }

    need(is_s28_path(path)
        && (wallet_installed_local_root(path).is_none() || wallet_installed_namespace()))
}
pub fn require_protected_local_namespace(root: &Path) -> Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    for path in [Path::new("/"), root] {
        let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| Error::Denied)?;
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        need(
            unsafe { libc::statfs(path.as_ptr(), &mut stat) } == 0
                && stat.f_type == libc::TMPFS_MAGIC,
        )?;
    }
    need(
        !Path::new("/home").exists()
            && (!Path::new("/run").exists()
                || (is_wallet_gui_s11_root(root)
                    && crate::pndr_s28_grant::wallet_gui_s11_isolated_run_tree())),
    )?;
    let interfaces = std::fs::read_to_string("/proc/net/dev").map_err(|_| Error::Denied)?;
    need(interfaces.lines().skip(2).all(|line| {
        line.split(':')
            .next()
            .is_some_and(|name| name.trim() == "lo")
    }))
}
pub fn read(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    inside(path)?;
    super::private_read(
        path.parent().ok_or(Error::Denied)?,
        path.file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::Denied)?,
        max,
    )
}
pub fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    inside(path)?;
    super::private_write(
        path.parent().ok_or(Error::Denied)?,
        path.file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::Denied)?,
        bytes,
        &Metrics::default(),
    )
}

pub fn blob(v: &mut Vec<u8>, b: &[u8]) -> Result<()> {
    v.extend(
        u32::try_from(b.len())
            .map_err(|_| Error::Invalid)?
            .to_be_bytes(),
    );
    v.extend(b);
    Ok(())
}
pub struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}
impl<'a> Cursor<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self { b, at: 0 }
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Error::Invalid)?;
        let b = self.b.get(self.at..end).ok_or(Error::Invalid)?;
        self.at = end;
        Ok(b)
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Invalid)
    }
    pub fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    pub fn blob(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        need(n <= max)?;
        self.take(n)
    }
    pub fn path(&mut self) -> Result<PathBuf> {
        let p = PathBuf::from(std::str::from_utf8(self.blob(1000)?).map_err(|_| Error::Invalid)?);
        inside(&p)?;
        Ok(p)
    }
    pub fn tag(&mut self, b: &[u8]) -> Result<()> {
        need(self.take(b.len())? == b)
    }
    pub fn end(&self) -> Result<()> {
        need(self.at == self.b.len())
    }
}
pub struct LogicalClock(pub PathBuf);
impl a::Clock for LogicalClock {
    fn seconds(&self) -> Result<u64> {
        let b = read(&self.0, 8)?;
        Ok(u64::from_be_bytes(
            b.as_slice().try_into().map_err(|_| Error::Invalid)?,
        ))
    }
}
pub struct Original {
    pub root: PathBuf,
    pub catalog: c::Enrollment,
    pub enrollment: j::Enrollment,
    pub credentials: j::Credentials,
    pub puts: Vec<p::Capability>,
    pub permissions: Vec<a::Permission>,
}
pub(crate) fn catalog_from_config(
    root: &Path,
    policy: &a::Policy,
    pin: p::Pin,
    read: p::Capability,
    m: &Metrics,
) -> Result<c::Enrollment> {
    let raw = read_config(root)?;
    let mut outer = Cursor::new(&raw);
    outer.tag(b"PNDRJ12F\x01")?;
    let mut base = Cursor::new(outer.blob(j::MAX_CONFIG12)?);
    base.tag(b"PNDRS11N\x01")?;
    base.blob(j::MAX_CONFIG12)?;
    base.blob(j::MAX_CONFIG12)?;
    let mut cat = Cursor::new(base.blob(j::MAX_CONFIG12)?);
    cat.tag(b"PNDRS11F\x01")?;
    let id = cat.array()?;
    let max = u64::from_be_bytes(cat.array()?);
    let _reserved = cat.array::<8>()?;
    let discover = c::Discover::parse(cat.take(243)?, &pin, m)?;
    cat.end()?;
    c::Enrollment::new(
        pin,
        read.grant().namespace,
        id,
        p::hash(&raw, m),
        max,
        policy.account,
        policy.id,
        policy.generation,
        discover,
        read,
        m,
    )
}
fn read_config(root: &Path) -> Result<Zeroizing<Vec<u8>>> {
    super::private_read(root, "config", j::MAX_CONFIG12)
}
/// Authenticate existing finite funding from the exact original signed catalog
/// digest. This opens only the public configuration; no database or seed.
pub fn original_funding_policy(root: &Path, original: &c::Enrollment) -> Result<a::Policy> {
    need(is_s28_path(root))?;
    let raw = read_config(root)?;
    let policy = original_funding_policy_bytes(&raw, original)?;
    need(read_config(root)?.as_slice() == raw.as_slice())?;
    Ok(policy)
}
pub(crate) fn original_funding_policy_bytes(
    raw: &[u8],
    original: &c::Enrollment,
) -> Result<a::Policy> {
    Ok(original_funded_config_bytes(raw, original)?.policy)
}
fn original_funded_config_bytes(raw: &[u8], original: &c::Enrollment) -> Result<a::FundedConfig> {
    let m = Metrics::default();
    need(p::hash(raw, &m) == *original.config_digest())?;
    let base11 = j::config_sections(raw)?.0;
    original_funded_base_bytes(base11, original)
}
/// Current replacement funding DATA, authenticated by the original signed
/// journal enrollment and scoped READ capability, without a provider WRITER.
pub fn s30_original_funding_policy(
    base11: &[u8],
    original: &c::Enrollment,
    enrollment: &j::Enrollment,
    read: &j::Capability12,
) -> Result<a::Policy> {
    let m = Metrics::default();
    let checked = j::Enrollment::parse(&enrollment.encode(), original.pin(), &m)?;
    let cap = j::Capability12::parse(read.bytes(), original.pin(), &m)?;
    let fields = cap.fields();
    need(
        checked.namespace == *original.namespace()
            && checked.account == *original.account()
            && checked.policy == *original.policy()
            && fields.namespace == checked.namespace
            && fields.account == checked.account
            && fields.policy == checked.policy
            && fields.lane == checked.lane.lane
            && fields.config == checked.lane.config
            && fields.grant == checked.lane.read_grant
            && fields.right == j::READ
            && fields.generation == 0
            && fields.session == [0; 32],
    )?;
    let mut framed = b"CEC-PNDR-S12E-HASH\x01".to_vec();
    framed.push(3);
    framed.extend((base11.len() as u32).to_be_bytes());
    framed.extend(base11);
    need(p::hash(&framed, &m) == checked.base_digest)?;
    Ok(original_funded_base_bytes(base11, original)?.policy)
}
/// Export only the original public funding base. Delivery namespaces have one
/// PUT grant and must not pass through the native archive's three-PUT codec.
/// The signed enrollment and READ capability independently bind this base;
/// the exported bytes contain no journal WRITER or owner RECOVERY capability.
pub fn s30_public_funding_base(
    raw: &[u8],
    original: &c::Enrollment,
    enrollment: &j::Enrollment,
    read: &j::Capability12,
) -> Result<Vec<u8>> {
    need(p::hash(raw, &Metrics::default()) == *original.config_digest())?;
    let (base, journal) = j::config_sections(raw)?;
    need(
        journal.len() == 444 + 3 * j::CAP_LEN12
            && journal[..444] == enrollment.encode()
            && journal[444 + j::CAP_LEN12..444 + 2 * j::CAP_LEN12] == *read.bytes(),
    )?;
    s30_original_funding_policy(base, original, enrollment, read)?;
    Ok(base.to_vec())
}
fn original_funded_base_bytes(base11: &[u8], original: &c::Enrollment) -> Result<a::FundedConfig> {
    let m = Metrics::default();
    let (base, funding, _) = c::config_sections(base11)?;
    let (capacity, offset) = super::store::namespace_config_capacity(base)?;
    need(capacity == original.read().grant().capacity)?;
    let mut r = Cursor::new(&base[offset..]);
    need(r.array::<32>()? == *original.pin().network())?;
    need(r.array::<32>()? == *original.namespace())?;
    need(r.array::<32>()? == *original.pin().public_key())?;
    let limits = Limits {
        objects: u32::from_be_bytes(r.array()?),
        bytes: u64::from_be_bytes(r.array()?),
    };
    limits.validate_for_capacity(capacity)?;
    let count = usize::from(r.byte()?);
    need((2..=8).contains(&count))?;
    let mut grants = Vec::new();
    for _ in 0..count {
        let grant =
            p::Capability::parse_for_capacity(r.take(p::CAP_LEN)?, original.pin(), &m, capacity)?;
        need(grant.grant().namespace == *original.namespace())?;
        grants.push(grant);
    }
    r.end()?;
    let funded = a::FundedConfig::parse_with_pin(funding, original.pin(), &grants, limits, &m)?;
    need(
        funded.encode() == funding
            && funded.policy.capacity == capacity
            && funded.policy.account == *original.account()
            && funded.policy.id == *original.policy(),
    )?;
    Ok(funded)
}
/// Offline typed renewal-authority audit. Reads authenticated configuration,
/// never opens the provider DB or issuer seed and exports only scalar counts.
pub fn original_renewal_match_counts(
    root: &Path,
    original: &c::Enrollment,
    set_requests: &[p::Id],
) -> Result<(u64, u64)> {
    need(is_s28_path(root))?;
    let raw = read_config(root)?;
    let funded = original_funded_config_bytes(&raw, original)?;
    let grants: Vec<_> = funded
        .permissions
        .iter()
        .filter(|permission| permission.fields().right == 3)
        .collect();
    let matching = set_requests
        .iter()
        .filter(|request| {
            grants
                .iter()
                .any(|grant| grant.fields().set_request == **request)
        })
        .count();
    need(read_config(root)?.as_slice() == raw.as_slice())?;
    Ok((grants.len() as u64, matching as u64))
}

fn provision_domain(
    root: &Path,
    network: p::Id,
    session: p::Id,
    m: Arc<Metrics>,
    clock: Arc<LogicalClock>,
    service_seed: Option<&[u8; 32]>,
    delivery_only: bool,
    capacity: v::wire::Capacity,
) -> Result<Original> {
    inside(root)?;
    let i5 = current_local_root(root).is_some_and(|run| uses_dpos_local_capacity(&run));
    need(i5 == (capacity == v::wire::Capacity::DposI5LocalV1))?;
    need(is_s28_capacity_path(root))?;
    let delivery_objects = delivery_object_allowance(root);
    let run = current_local_root(root).ok_or(Error::Denied)?;
    let path = run.join("funding-origin");
    if !path.exists() {
        write(&path, &a::Clock::seconds(clock.as_ref())?.to_be_bytes())?;
    }
    let raw = read(&path, 8)?;
    let origin = u64::from_be_bytes(raw.as_slice().try_into().map_err(|_| Error::Invalid)?);
    need(origin > 0 && origin <= a::Clock::seconds(clock.as_ref())?)?;
    provision_domain_core(
        root,
        network,
        session,
        m,
        clock,
        service_seed,
        delivery_only,
        delivery_objects,
        capacity,
        origin,
    )
}

/// Fresh standalone archive provisioning with the existing finite local policy.
/// The caller supplies an isolated absent root and a clock within that policy;
/// this does not authorize a laboratory run, a listener, or public admission.
#[allow(clippy::too_many_arguments)]
pub fn provision_archive_domain(
    root: &Path,
    network: p::Id,
    session: p::Id,
    origin: u64,
    capacity: v::wire::Capacity,
    m: Arc<Metrics>,
    clock: Arc<dyn a::Clock>,
    service_seed: Option<&[u8; 32]>,
) -> Result<Original> {
    provision_domain_core(
        root,
        network,
        session,
        m,
        clock,
        service_seed,
        false,
        0,
        capacity,
        origin,
    )
}

/// Fresh delivery scope with the maintained profile-selected finite grant.
#[allow(clippy::too_many_arguments)]
pub fn provision_delivery_domain(
    root: &Path,
    network: p::Id,
    session: p::Id,
    origin: u64,
    capacity: v::wire::Capacity,
    m: Arc<Metrics>,
    clock: Arc<dyn a::Clock>,
    service_seed: Option<&[u8; 32]>,
) -> Result<Original> {
    provision_domain_core(
        root,
        network,
        session,
        m,
        clock,
        service_seed,
        true,
        delivery_object_allowance(root),
        capacity,
        origin,
    )
}

#[allow(clippy::too_many_arguments)]
fn provision_domain_core(
    root: &Path,
    network: p::Id,
    session: p::Id,
    m: Arc<Metrics>,
    clock: Arc<dyn a::Clock>,
    service_seed: Option<&[u8; 32]>,
    delivery_only: bool,
    delivery_objects: u32,
    capacity: v::wire::Capacity,
    origin: u64,
) -> Result<Original> {
    let i5 = capacity == v::wire::Capacity::DposI5LocalV1;
    let namespace = random()?;
    let stages = [random()?, random()?, random()?];
    let mut grants = Vec::new();
    let stage_count = if delivery_only { 1 } else { 3 };
    for (slot, stage) in stages[..stage_count].iter().copied().enumerate() {
        grants.push(p::Grant {
            capacity,
            namespace,
            id: stage,
            right: 1,
            max_object: if !delivery_only {
                capacity.max_object() as u32
            } else {
                65536
            },
            max_bytes: if !delivery_only {
                v::wire::S28Local::PUT_BYTES[slot]
            } else {
                u64::from(delivery_objects) * 65536
            },
            max_objects: if !delivery_only {
                v::wire::S28Local::PUT_OBJECTS[slot]
            } else {
                delivery_objects
            },
            generation: 1,
        });
    }
    grants.push(p::Grant {
        capacity,
        namespace,
        id: random()?,
        right: 2,
        max_object: if !delivery_only {
            capacity.max_object() as u32
        } else {
            65536
        },
        max_bytes: if delivery_only {
            u64::from(delivery_objects) * 65536
        } else {
            v::wire::S28Local::NAMESPACE_BYTES
        },
        max_objects: if delivery_only {
            delivery_objects
        } else {
            v::wire::S28Local::NAMESPACE_OBJECTS
        },
        generation: 1,
    });
    let policy = if i5 {
        a::Policy::dpos_i5_local(random()?, random()?, origin)?
    } else {
        a::Policy::s28_local(random()?, random()?, origin)?
    };
    let now = a::Clock::seconds(clock.as_ref())?;
    need(origin > 0 && origin <= now && now < policy.new_admission_until)?;
    let mut fields = Vec::new();
    for right in [1, 2] {
        for stage in stages[..stage_count].iter().copied() {
            fields.push(a::PermissionFields {
                namespace,
                grant: if right == 1 { stage } else { random()? },
                account: policy.account,
                policy: policy.id,
                stage,
                set_request: [0; 32],
                generation: 1,
                right,
            });
        }
    }
    fields.push(a::PermissionFields {
        namespace,
        grant: random()?,
        account: policy.account,
        policy: policy.id,
        stage: stages[stage_count - 1],
        set_request: random()?,
        generation: 1,
        right: 3,
    });
    let discover = c::DiscoverFields::new(namespace, random()?, random()?, 1, 2)?;
    let lane_id = random()?;
    let lane = j::LaneFields {
        lane: lane_id,
        config: capacity.config_binding(namespace, policy.account, policy.id, lane_id),
        writer_generation: 1,
        writer_session: session,
        writer_grant: random()?,
        read_grant: random()?,
        recovery_grant: random()?,
    };
    let (funded, enrollment, credentials) = Store::provision_journal_service(
        root,
        network,
        namespace,
        Limits {
            objects: v::wire::S28Local::NAMESPACE_OBJECTS,
            bytes: v::wire::S28Local::NAMESPACE_BYTES,
        },
        grants,
        policy.clone(),
        fields,
        discover,
        c::reserved_metadata(&policy)?,
        lane,
        service_seed,
        m.clone(),
    )?;
    let readcap = funded
        .legacy
        .capabilities
        .iter()
        .find(|c| c.grant().right == 2)
        .ok_or(Error::Invalid)?
        .clone();
    let catalog = catalog_from_config(root, &policy, funded.legacy.pin.clone(), readcap, &m)?;
    let s = Store::open_with_clock(root, m, clock)?;
    s.authorize_catalog_access(catalog.discover().bytes(), c::Access::Discover)?;
    Ok(Original {
        root: root.to_path_buf(),
        catalog,
        enrollment,
        credentials,
        puts: funded
            .legacy
            .capabilities
            .into_iter()
            .filter(|c| c.grant().right == 1)
            .collect(),
        permissions: funded.permissions,
    })
}

/// Bounded owner-local transport; authentic fixed responses are parsed by callers.
pub fn exchange(endpoint: &Path, request: &[u8], max: usize) -> Result<Zeroizing<Vec<u8>>> {
    exchange_with_response_deadline(endpoint, request, max, None)
}
/// Selected S04 control publication only. The absolute allowance starts before
/// dispatch and cannot extend an inherited request parent. A missing reply is
/// still uncertain; this performs exactly one exchange.
pub fn exchange_s04_publication(
    work: &Path,
    capacity: v::wire::Capacity,
    endpoint: &Path,
    request: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let deadline = s04_publication_deadline(work, capacity, request)?;
    let _scope = s23_request_scope(deadline);
    exchange_with_response_deadline(
        endpoint,
        request,
        v::MAX_WIRE,
        Some(Duration::from_secs(120)),
    )
}
pub(crate) fn s04_publication_deadline(
    work: &Path,
    capacity: v::wire::Capacity,
    request: &[u8],
) -> Result<Instant> {
    need(
        current_local_root(work).is_some_and(|root| is_swaps_local_root(&root))
            && capacity == v::wire::Capacity::DposI5LocalV1
            && request.len() >= 4 + v::HEADER
            && request.len() <= v::MAX_WIRE
            && request.get(4..13) == Some(b"PNDRPUBQ\x01")
            && (v::PREPARE..=v::GET_BATCH).contains(&request[13])
            && u32::from_be_bytes(request[..4].try_into().map_err(|_| Error::Invalid)?) as usize
                == request.len() - 4
            && u32::from_be_bytes(
                request[v::HEADER..4 + v::HEADER]
                    .try_into()
                    .map_err(|_| Error::Invalid)?,
            ) as usize
                == request.len() - 4 - v::HEADER
            && request.len() - 4 - v::HEADER <= capacity.max_body(),
    )?;
    let now = Instant::now();
    let deadline = s23_scoped_deadline(now + Duration::from_secs(120));
    need(deadline > now)?;
    Ok(deadline)
}
fn publication_prepare_response_budget(request: &[u8]) -> Result<Duration> {
    need(
        request.len() >= 4 + v::HEADER
            && request.len() <= v::MAX_WIRE
            && u32::from_be_bytes(request[..4].try_into().map_err(|_| Error::Invalid)?) as usize
                == request.len() - 4
            && &request[4..13] == b"PNDRPUBQ\x01"
            && request[13] == v::PREPARE
            && u32::from_be_bytes(
                request[4 + v::HEADER - 4..4 + v::HEADER]
                    .try_into()
                    .map_err(|_| Error::Invalid)?,
            ) as usize
                == request.len() - 4 - v::HEADER,
    )?;
    Ok(Duration::from_secs(120))
}
/// PREPARE includes a fresh physical audit and durable preparation.
/// Use one bounded response deadline across length and body, rather than the
/// ordinary ten-second per-read timeout. Any lexical parent still wins; the
/// owner deadline is not transmitted here. Writes and all other operations
/// retain their limits, and a lost reply remains PersistenceUncertain.
pub fn exchange_publication_prepare(endpoint: &Path, request: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let budget = publication_prepare_response_budget(request)?;
    exchange_with_response_deadline(endpoint, request, v::MAX_WIRE, Some(budget))
}
/// Current provider startup readiness only: a complete authenticated catalog
/// HEAD request, bounded by the existing common startup deadline.
pub fn exchange_catalog_head_until(
    endpoint: &Path,
    request: &[u8],
    deadline: Instant,
) -> Result<Zeroizing<Vec<u8>>> {
    need(
        request.len() == 4 + c::HEADER
            && request.get(4..13) == Some(b"PNDRS11Q\x01")
            && request.get(13) == Some(&1)
            && request[request.len() - 4..] == [0; 4],
    )?;
    let budget = deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(Error::Invalid)?;
    let _scope = s23_request_scope(deadline);
    exchange_with_response_deadline(
        endpoint,
        request,
        c::MAX_RESPONSE11,
        Some(budget.min(Duration::from_secs(10))),
    )
}
/// Explicit injected PREPARE only: the provider barrier is bounded at 120s.
/// This adds the normal 10s response allowance, never decision authority.
#[cfg(any(test, feature = "s12h-coordinator"))]
pub fn exchange_s12h_prelock(
    endpoint: &Path,
    request: &[u8],
    max: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    need(
        request.len() >= 4 + v::HEADER
            && request.len() <= v::MAX_WIRE
            && u32::from_be_bytes(request[..4].try_into().map_err(|_| Error::Invalid)?) as usize
                == request.len() - 4
            && &request[4..13] == b"PNDRPUBQ\x01"
            && request[13] == v::PREPARE,
    )?;
    exchange_with_response_deadline(endpoint, request, max, Some(Duration::from_secs(130)))
}
fn read_exchange_response(
    stream: &mut UnixStream,
    buffer: &mut [u8],
    deadline: Option<std::time::Instant>,
) -> Result<()> {
    let Some(deadline) = deadline else {
        return stream.read_exact(buffer).map_err(|error| {
            exchange_failure("READ_RESPONSE", Error::PersistenceUncertain, Some(&error))
        });
    };
    let mut remaining = buffer;
    while !remaining.is_empty() {
        let left = deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| exchange_failure("READ_DEADLINE", Error::PersistenceUncertain, None))?;
        stream.set_read_timeout(Some(left)).map_err(|error| {
            exchange_failure(
                "READ_TIMEOUT_OPTION",
                Error::StorageUnavailable,
                Some(&error),
            )
        })?;
        match stream.read(remaining) {
            Ok(0) => {
                return Err(exchange_failure(
                    "READ_EOF",
                    Error::PersistenceUncertain,
                    None,
                ));
            }
            Ok(n) => remaining = &mut remaining[n..],
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => (),
            Err(error) => {
                return Err(exchange_failure(
                    "READ_RESPONSE",
                    Error::PersistenceUncertain,
                    Some(&error),
                ));
            }
        }
    }
    Ok(())
}
fn exchange_with_response_deadline(
    endpoint: &Path,
    request: &[u8],
    max: usize,
    response_budget: Option<Duration>,
) -> Result<Zeroizing<Vec<u8>>> {
    if let Some(result) = crate::in_process::component_exchange(endpoint, request, max) {
        return result;
    }
    exchange_connected(exchange_socket(endpoint)?, request, max, response_budget)
}
fn exchange_socket(endpoint: &Path) -> Result<UnixStream> {
    inside(endpoint)?;
    super::private_root(endpoint.parent().ok_or(Error::Denied)?)?;
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(endpoint).map_err(|error| {
        exchange_failure("SOCKET_METADATA", Error::StorageUnavailable, Some(&error))
    })?;
    need(meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o777 == 0o600)?;
    let address = super::local_socket::PinnedSocketPath::new(endpoint)
        .map_err(|error| exchange_failure("PIN_SOCKET", Error::StorageUnavailable, Some(&error)))?;
    address.check_current().map_err(|error| {
        exchange_failure(
            "PIN_BEFORE_CONNECT",
            Error::StorageUnavailable,
            Some(&error),
        )
    })?;
    let connected = UnixStream::connect(address.kernel_path());
    address.check_current().map_err(|error| {
        exchange_failure("PIN_AFTER_CONNECT", Error::StorageUnavailable, Some(&error))
    })?;
    let stream = connected
        .map_err(|error| exchange_failure("CONNECT", Error::StorageUnavailable, Some(&error)))?;
    let current = std::fs::symlink_metadata(endpoint).map_err(|error| {
        exchange_failure(
            "CONNECTED_SOCKET_METADATA",
            Error::StorageUnavailable,
            Some(&error),
        )
    })?;
    need(meta.dev() == current.dev() && meta.ino() == current.ino())?;
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    use std::os::fd::AsRawFd;
    need(
        unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut peer as *mut _ as *mut _,
                &mut len,
            )
        } == 0
            && peer.uid == unsafe { libc::geteuid() },
    )?;
    Ok(stream)
}
/// One explicit current-local startup observation. No provisional result is
/// exposed, and the existing parent deadline can only shorten its finite bound.
pub fn exchange_startup_inventory(
    endpoint: &Path,
    enrollment: &c::Enrollment,
    publication: &j::Capability12,
    pair: &v::wire::Pair,
    metrics: &Metrics,
) -> Result<p::StartupInventory> {
    need(is_s28_path(endpoint))?;
    let query = random()?;
    let request = p::startup_inventory_request(enrollment, publication, pair, query)?;
    let mut stream = exchange_socket(endpoint)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| Error::StorageUnavailable)?;
    let deadline = s23_scoped_deadline(Instant::now() + Duration::from_secs(120));
    need(Instant::now() < deadline)?;
    write_exchange_request(&mut stream, &request)?;
    p::read_startup_inventory(
        || {
            let mut length = [0; 4];
            read_exchange_response(&mut stream, &mut length, Some(deadline))?;
            let length = u32::from_be_bytes(length) as usize;
            need((p::INVENTORY_FRAME_FIXED - 4..=p::INVENTORY_FRAME_MAX - 4).contains(&length))?;
            let mut frame = Zeroizing::new(vec![0; length + 4]);
            frame[..4].copy_from_slice(&(length as u32).to_be_bytes());
            read_exchange_response(&mut stream, &mut frame[4..], Some(deadline))?;
            Ok(frame)
        },
        enrollment,
        pair,
        query,
        metrics,
    )
}
// The validated socket and disposable genuine-provider tests share the exact
// request/response implementation; socket path and peer checks stay above.
pub(crate) fn exchange_connected(
    mut stream: UnixStream,
    request: &[u8],
    max: usize,
    response_budget: Option<Duration>,
) -> Result<Zeroizing<Vec<u8>>> {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|error| {
            exchange_failure(
                "READ_TIMEOUT_OPTION",
                Error::StorageUnavailable,
                Some(&error),
            )
        })?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|error| {
            exchange_failure(
                "WRITE_TIMEOUT_OPTION",
                Error::StorageUnavailable,
                Some(&error),
            )
        })?;
    write_exchange_request(&mut stream, request)?;
    let deadline = response_budget.map(|d| s23_scoped_deadline(Instant::now() + d));
    let mut size = [0; 4];
    read_exchange_response(&mut stream, &mut size, deadline).inspect_err(|error| {
        exchange_failure("READ_LENGTH", *error, None);
    })?;
    let size = u32::from_be_bytes(size) as usize;
    need(size <= max)?;
    let mut response = Zeroizing::new(vec![0; size]);
    read_exchange_response(&mut stream, &mut response, deadline).inspect_err(|error| {
        exchange_failure("READ_BODY", *error, None);
    })?;
    let mut framed = Zeroizing::new((size as u32).to_be_bytes().to_vec());
    framed.extend_from_slice(&response);
    Ok(framed)
}
/// Read-only observation distinguishes an absent peer BEFORE request dispatch.
/// Disk/config/setup faults and post-dispatch ambiguity keep their old classes.
#[derive(Debug, PartialEq, Eq)]
pub enum ObservationExchangeError {
    Unavailable,
    Fault(Error),
}
fn unavailable_connect(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
    )
}
pub fn observation_exchange(
    endpoint: &Path,
    request: &[u8],
    max: usize,
) -> std::result::Result<Zeroizing<Vec<u8>>, ObservationExchangeError> {
    use ObservationExchangeError::{Fault, Unavailable};
    if let Some(result) = crate::in_process::component_exchange(endpoint, request, max) {
        return result.map_err(Fault);
    }

    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    inside(endpoint).map_err(Fault)?;
    super::private_root(endpoint.parent().ok_or(Fault(Error::Denied))?).map_err(Fault)?;
    let meta = match std::fs::symlink_metadata(endpoint) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Unavailable),
        Err(_) => return Err(Fault(Error::StorageUnavailable)),
    };
    need(
        meta.file_type().is_socket()
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o777 == 0o600,
    )
    .map_err(Fault)?;
    let address = super::local_socket::PinnedSocketPath::new(endpoint)
        .map_err(|_| Fault(Error::StorageUnavailable))?;
    address
        .check_current()
        .map_err(|_| Fault(Error::StorageUnavailable))?;
    let connected = UnixStream::connect(address.kernel_path());
    address
        .check_current()
        .map_err(|_| Fault(Error::StorageUnavailable))?;
    let mut stream = match connected {
        Ok(stream) => stream,
        Err(e) if unavailable_connect(&e) => return Err(Unavailable),
        Err(_) => return Err(Fault(Error::StorageUnavailable)),
    };
    let current =
        std::fs::symlink_metadata(endpoint).map_err(|_| Fault(Error::StorageUnavailable))?;
    need(meta.dev() == current.dev() && meta.ino() == current.ino()).map_err(Fault)?;
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    use std::os::fd::AsRawFd;
    need(
        unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut peer as *mut libc::ucred).cast(),
                &mut len,
            )
        } == 0
            && len as usize == std::mem::size_of::<libc::ucred>()
            && peer.uid == unsafe { libc::geteuid() },
    )
    .map_err(Fault)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| Fault(Error::StorageUnavailable))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| Fault(Error::StorageUnavailable))?;
    write_exchange_request(&mut stream, request).map_err(Fault)?;
    let deadline = S23_REQUEST_DEADLINE.get();
    let mut size = [0; 4];
    read_exchange_response(&mut stream, &mut size, deadline).map_err(Fault)?;
    let size = u32::from_be_bytes(size) as usize;
    need(size <= max).map_err(Fault)?;
    let mut response = Zeroizing::new(vec![0; size]);
    read_exchange_response(&mut stream, &mut response, deadline).map_err(Fault)?;
    let mut framed = Zeroizing::new((size as u32).to_be_bytes().to_vec());
    framed.extend_from_slice(&response);
    Ok(framed)
}
#[cfg(test)]
mod observation_error_tests {
    use super::*;
    #[test]
    fn s04_publication_batch_request_keeps_signed_framing_and_parent_deadline() -> Result<()> {
        let metrics = Arc::new(Metrics::default());
        let signer = p::ServiceSigner::from_seed(&[1; 32], [2; 32], metrics.clone())?;
        let capacity = v::wire::Capacity::DposI5LocalV1;
        let read = signer.journal_capability(j::CapabilityFields {
            namespace: [3; 32],
            account: [4; 32],
            policy: [5; 32],
            lane: [6; 32],
            config: capacity.config_binding([3; 32], [4; 32], [5; 32], [6; 32]),
            grant: [7; 32],
            session: [0; 32],
            generation: 0,
            right: j::READ,
        })?;
        // Use the same body/request builders as Coordinator::get_many, then
        // cross the S04 transport gate and the real signed provider parser.
        let body = v::get_batch_body(&[[8; 32], [9; 32]])?;
        let request = v::request_for_capacity(v::GET_BATCH, &read, [10; 32], &body, capacity)?;
        let work = Path::new(PRIVATE_SWAPS_S04_ROOTS[13]).join("p/send");
        {
            let parent = Instant::now() + Duration::from_secs(30);
            let _scope = s23_request_scope(parent);
            assert_eq!(s04_publication_deadline(&work, capacity, &request)?, parent);
            let header = v::Header::parse_for_capacity(
                request.len() - 4,
                &request[4..4 + v::HEADER],
                &signer.pin,
                &metrics,
                capacity,
            )?;
            assert_eq!(header.op, v::GET_BATCH);
            assert!(header.capability.bytes() == read.bytes());
            assert_eq!(header.query, [10; 32]);
            assert_eq!(header.length, body.len());
        }
        for (selected, selected_capacity) in [
            (Path::new(PRIVATE_DPOS_S06).join("p/send"), capacity),
            (work.clone(), v::wire::Capacity::S28LocalV1),
            (
                PathBuf::from(format!("{}-other/p/send", PRIVATE_SWAPS_S04_ROOTS[13])),
                capacity,
            ),
        ] {
            assert!(matches!(
                s04_publication_deadline(&selected, selected_capacity, &request),
                Err(Error::Invalid)
            ));
        }
        for op in [v::GET_BATCH + 1, 255] {
            let mut unsupported = request.to_vec();
            unsupported[13] = op;
            assert!(matches!(
                s04_publication_deadline(&work, capacity, &unsupported),
                Err(Error::Invalid)
            ));
        }
        assert!(matches!(
            s04_publication_deadline(&work, capacity, &request[..request.len() - 1]),
            Err(Error::Invalid)
        ));
        let _expired = s23_request_scope(Instant::now() - Duration::from_millis(1));
        assert!(matches!(
            s04_publication_deadline(&work, capacity, &request),
            Err(Error::Invalid)
        ));
        Ok(())
    }
    fn prepare_transport_request() -> Vec<u8> {
        // Framing only; authentic capability/statement checks remain at the
        // provider and are covered by the genuine publication tests.
        let mut request = vec![0; 4 + v::HEADER];
        request[..4].copy_from_slice(&(v::HEADER as u32).to_be_bytes());
        request[4..13].copy_from_slice(b"PNDRPUBQ\x01");
        request[13] = v::PREPARE;
        request
    }
    #[test]
    fn publication_prepare_response_survives_the_ordinary_ten_second_read_limit() {
        let request = prepare_transport_request();
        let budget = publication_prepare_response_budget(&request).unwrap();
        let (mut client, mut peer) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let worker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(11));
            peer.write_all(&[0, 0, 0, 1, 42]).unwrap();
        });
        let deadline = Some(s23_scoped_deadline(Instant::now() + budget));
        let mut length = [0; 4];
        read_exchange_response(&mut client, &mut length, deadline).unwrap();
        assert_eq!(u32::from_be_bytes(length), 1);
        let mut body = [0];
        read_exchange_response(&mut client, &mut body, deadline).unwrap();
        assert_eq!(body, [42]);
        worker.join().unwrap();
    }
    #[test]
    fn publication_prepare_partial_reply_keeps_one_shorter_parent_deadline() {
        let request = prepare_transport_request();
        let budget = publication_prepare_response_budget(&request).unwrap();
        let (mut client, mut peer) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            peer.write_all(&[0, 0, 0, 2, 42]).unwrap();
            std::thread::sleep(Duration::from_millis(200));
            let _ = peer.write_all(&[43]);
        });
        let started = Instant::now();
        let parent = started + Duration::from_millis(250);
        let _scope = s23_request_scope(parent);
        let deadline = Some(s23_scoped_deadline(started + budget));
        assert_eq!(deadline, Some(parent));
        let mut length = [0; 4];
        read_exchange_response(&mut client, &mut length, deadline).unwrap();
        let mut body = [0; 2];
        assert_eq!(
            read_exchange_response(&mut client, &mut body, deadline),
            Err(Error::PersistenceUncertain)
        );
        assert_eq!(body[0], 42);
        worker.join().unwrap();
    }
    #[test]
    fn publication_prepare_response_budget_refuses_other_operations_and_bad_framing() {
        let original = prepare_transport_request();
        for op in v::COMMIT..=v::GET_BATCH {
            let mut request = original.clone();
            request[13] = op;
            assert_eq!(
                publication_prepare_response_budget(&request),
                Err(Error::Invalid)
            );
        }
        for index in [0, 4, 4 + v::HEADER - 1] {
            let mut request = original.clone();
            request[index] ^= 1;
            assert_eq!(
                publication_prepare_response_budget(&request),
                Err(Error::Invalid)
            );
        }
        assert_eq!(
            publication_prepare_response_budget(&[]),
            Err(Error::Invalid)
        );
        assert_eq!(
            publication_prepare_response_budget(&original[..13]),
            Err(Error::Invalid)
        );
    }
    #[test]
    fn s23_scoped_write_backpressure_obeys_absolute_deadline_without_replaying_bytes() {
        use super::*;
        use std::os::fd::AsRawFd;
        let (mut client, mut peer) = UnixStream::pair().unwrap();
        let send_buffer = 4096i32;
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    client.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&send_buffer as *const i32).cast(),
                    std::mem::size_of_val(&send_buffer) as libc::socklen_t,
                )
            },
            0
        );
        peer.set_nonblocking(true).unwrap();
        let drainer = std::thread::spawn(move || {
            let end = Instant::now() + Duration::from_millis(400);
            let mut offset = 0usize;
            while Instant::now() < end {
                let mut bytes = [0u8; 2048];
                match peer.read(&mut bytes) {
                    Ok(0) => break,
                    Ok(count) => {
                        for (index, byte) in bytes[..count].iter().enumerate() {
                            assert_eq!(*byte, ((offset + index) % 251) as u8);
                        }
                        offset += count;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => (),
                    Err(error) => panic!("COMPONENT_DRAIN_FAILED: {:?}", error.kind()),
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            offset
        });
        let request = (0..1024 * 1024)
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>();
        let started = Instant::now();
        let _scope = s23_request_scope(started + Duration::from_millis(80));
        let result = write_exchange_request(&mut client, &request);
        let elapsed = started.elapsed();
        assert_eq!(result, Err(Error::PersistenceUncertain));
        let received = drainer.join().unwrap();
        assert!(received > 0 && received < request.len());
        assert!(
            elapsed < Duration::from_millis(250),
            "COMPONENT_ABSOLUTE_WRITE_DEADLINE"
        );
    }
    #[test]
    fn nested_request_scope_cannot_extend_parent_deadline() {
        let now = Instant::now();
        let parent = now + Duration::from_secs(10);
        assert_eq!(s23_scoped_deadline(parent), parent);
        {
            let _scope = s23_request_scope(parent);
            let _nested = s23_request_scope(now + Duration::from_secs(20));
            assert_eq!(s23_scoped_deadline(now + Duration::from_secs(30)), parent);
            {
                let earlier = now + Duration::from_secs(5);
                let _shorter = s23_request_scope(earlier);
                assert_eq!(s23_scoped_deadline(parent), earlier);
            }
            assert_eq!(s23_scoped_deadline(now + Duration::from_secs(30)), parent);
        }
        assert_eq!(
            s23_scoped_deadline(now + Duration::from_secs(30)),
            now + Duration::from_secs(30)
        );
    }
}

/// Projection under the independently authenticated prospective capacity.
/// Existing receipts and protected bytes remain charged for their full lifetime.
pub fn schedule_preflight_for_capacity(
    prefix: &c::VerifiedCatalogPrefix,
    planned: &[(p::Id, p::Id, Vec<u32>)],
    new_reservations: u64,
    capacity: v::wire::Capacity,
) -> Result<[u64; 4]> {
    let mut sets = prefix.retained_sets().len() as u64;
    let mut members = 0u64;
    let mut bytes = 0u64;
    for protected in prefix.retained_sets() {
        members = members
            .checked_add(protected.fields().members.len() as u64)
            .ok_or(Error::Invalid)?;
        for member in &protected.fields().members {
            bytes = bytes
                .checked_add(u64::from(member.length))
                .ok_or(Error::Invalid)?;
        }
    }
    let mut identities = std::collections::BTreeSet::new();
    for (grant, request, lengths) in planned {
        need(
            identities.insert((*grant, *request))
                && !lengths.is_empty()
                && lengths.len() <= 8
                && lengths
                    .iter()
                    .all(|n| *n > 0 && *n as usize <= capacity.max_object()),
        )?;
        if let Some(existing) = prefix.retained_sets().iter().find(|p| {
            p.fields().original_grant == *grant && p.fields().original_request == *request
        }) {
            let mut actual = existing
                .fields()
                .members
                .iter()
                .map(|m| m.length)
                .collect::<Vec<_>>();
            let mut expected = lengths.clone();
            actual.sort();
            expected.sort();
            need(actual == expected)?;
            continue;
        }
        sets = sets.checked_add(1).ok_or(Error::Invalid)?;
        members = members
            .checked_add(lengths.len() as u64)
            .ok_or(Error::Invalid)?;
        for length in lengths {
            bytes = bytes
                .checked_add(u64::from(*length))
                .ok_or(Error::Invalid)?;
        }
    }
    let reservations = (prefix.objects().len() as u64)
        .checked_add(new_reservations)
        .ok_or(Error::Invalid)?;
    need(
        sets <= capacity.max_sets() as u64
            && members <= capacity.max_members() as u64
            && bytes <= v::wire::S28Local::PROTECTED_BYTES
            && reservations <= capacity.max_members() as u64
            && prefix
                .renewal_count()
                .checked_add(16)
                .is_some_and(|n| n <= capacity.max_catalog_events() as u64),
    )?;
    Ok([sets, members, bytes, reservations])
}

/// Bind explicit lab instrumentation to the actual original store service pin.
#[cfg(any(test, feature = "s12h-coordinator"))]
pub fn configure_prepare_pause(
    root: &Path,
    clock: &Path,
    endpoint: PathBuf,
    request: p::Id,
) -> Result<()> {
    inside(root)?;
    inside(clock)?;
    let store = Store::open_with_clock(
        root,
        Arc::new(Metrics::default()),
        Arc::new(LogicalClock(clock.to_path_buf())),
    )?;
    v::configure_s12h_prepare_pause(*store.pin().service(), endpoint, request)
}

/// Provision only a selected current S28 or I5 local namespace. The exact
/// root, clock, profile and original service seed remain separately bound.
pub fn provision_current_domain(
    root: &Path,
    network: p::Id,
    session: p::Id,
    clock_path: &Path,
    seed: &[u8; 32],
    delivery_only: bool,
    capacity: v::wire::Capacity,
) -> Result<Original> {
    need(
        is_s28_path(root)
            && is_s28_path(clock_path)
            && is_s28_capacity_path(root)
            && current_local_root(root) == current_local_root(clock_path),
    )?;
    check_s02_domain_route(root, clock_path)?;
    provision_domain(
        root,
        network,
        session,
        Arc::new(Metrics::default()),
        Arc::new(LogicalClock(clock_path.to_owned())),
        Some(seed),
        delivery_only,
        capacity,
    )
}

pub fn original_capacity(original: &Original) -> v::wire::Capacity {
    // This read capability is retained from the authenticated namespace
    // configuration. An opaque legacy lane hash cannot opt into a new profile.
    original.catalog.read().grant().capacity
}

/// Reopen the exact current namespace and credentials, preserving signed
/// grants, enrolled service identity and durable history without reprovisioning.
pub fn reopen_s28_domain(root: &Path, clock_path: &Path) -> Result<Original> {
    need(
        is_s28_path(root)
            && is_s28_path(clock_path)
            && current_local_root(root) == current_local_root(clock_path),
    )?;
    check_s02_domain_route(root, clock_path)?;
    let original = reopen_original_domain(root, clock_path)?;
    let expected = if current_local_root(root).is_some_and(|run| uses_dpos_local_capacity(&run)) {
        v::wire::Capacity::DposI5LocalV1
    } else {
        v::wire::Capacity::S28LocalV1
    };
    need(original_capacity(&original) == expected)?;
    Ok(original)
}

fn check_s02_domain_route(root: &Path, clock: &Path) -> Result<()> {
    if let Some(run) = dpos_s02_local_root(root) {
        need(
            clock.as_os_str() == run.join("clock").as_os_str()
                && ["p/sa", "p/sb", "p/ra", "p/rb"]
                    .into_iter()
                    .any(|name| root.as_os_str() == run.join(name).as_os_str()),
        )?;
        require_protected_local_namespace(run)?;
    }
    Ok(())
}

fn reopen_original_domain(root: &Path, clock_path: &Path) -> Result<Original> {
    for name in ["config", "seed", "db"] {
        match std::fs::symlink_metadata(root.join(name)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::MissingObject);
            }
            Err(_) => return Err(Error::StorageUnavailable),
            Ok(_) => (),
        }
    }
    let m = Arc::new(Metrics::default());
    let store = Store::open_with_clock(
        root,
        m.clone(),
        Arc::new(LogicalClock(clock_path.to_owned())),
    )?;
    let pin = store.pin();
    let raw = read_config(root)?;
    let (base11, journal_raw) = j::config_sections(&raw)?;
    let (base, funding, _) = c::config_sections(base11)?;
    let (capacity, base_offset) = super::store::namespace_config_capacity(base)?;
    let mut r = Cursor::new(&base[base_offset..]);
    need(r.array::<32>()? == *pin.network())?;
    let namespace = r.array()?;
    need(r.array::<32>()? == *pin.public_key())?;
    let limits = Limits {
        objects: u32::from_be_bytes(r.array()?),
        bytes: u64::from_be_bytes(r.array()?),
    };
    let n = usize::from(r.byte()?);
    need((2..=8).contains(&n))?;
    let mut capabilities = Vec::new();
    for _ in 0..n {
        capabilities.push(p::Capability::parse_for_capacity(
            r.take(p::CAP_LEN)?,
            &pin,
            &m,
            capacity,
        )?);
    }
    r.end()?;
    let seed = super::private_read(root, "seed", 32)?;
    let mut fixed = Zeroizing::new([0; 32]);
    need(seed.len() == fixed.len())?;
    fixed.copy_from_slice(&seed);
    let signer = p::ServiceSigner::from_seed(&fixed, *pin.network(), m.clone())?;
    need(signer.pin.public_key() == pin.public_key())?;
    let funded = a::FundedConfig::parse(&funding, &signer, &capabilities, limits, &m)?;
    need(funded.policy.capacity == capacity)?;
    let journal =
        j::JournalConfig::parse(journal_raw, base11, namespace, &funded.policy, &signer, &m)?;
    need(
        journal.enrollment.encode() == store.enrollment12()?.encode()
            && store.publication_capacity()? == capacity,
    )?;
    let readcap = capabilities
        .iter()
        .find(|cap| cap.grant().right == 2)
        .ok_or(Error::IntegrityFailure)?
        .clone();
    let catalog = catalog_from_config(root, &funded.policy, pin, readcap, &m)?;
    need(read_config(root)?.as_slice() == raw.as_slice())?;
    Ok(Original {
        root: root.to_owned(),
        catalog,
        enrollment: journal.enrollment,
        credentials: j::Credentials {
            writer: journal.writer,
            read: journal.read,
            recovery: journal.recovery,
        },
        puts: capabilities
            .into_iter()
            .filter(|cap| cap.grant().right == 1)
            .collect(),
        permissions: funded.permissions,
    })
}

#[cfg(test)]
mod current_local_policy_tests {
    use super::*;
    #[test]
    fn dpos_s02_routes_only_the_single_staged_payer() {
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("cec-s02-route-{:x?}", random().unwrap()));
        let run = base.join(".local/dpos-s02/selected");
        std::fs::create_dir_all(&run).unwrap();
        assert!(uses_dpos_local_capacity(&run));
        assert!(is_current_same_pair_recovery_root(&run));
        assert_eq!(current_owner_names(&run), &["p"]);
        for leaf in [
            "services.plan",
            "clock",
            "w/p/original",
            "p/sa/config",
            "p/restore-inputs/original",
            "catalog-provider-enrollment",
        ] {
            let path = run.join(leaf);
            assert_eq!(current_local_root(&path).as_deref(), Some(run.as_path()));
            assert!(is_s28_capacity_path(&path));
        }
        for leaf in [
            "q/send",
            "w/q/original",
            "w/p/unselected",
            "owner/account/original",
            "recovered/account/original",
            "p/../p/send",
            "provider-0.plan",
        ] {
            let path = run.join(leaf);
            assert!(current_local_root(&path).is_none());
            assert!(!is_s28_capacity_path(&path));
        }
        assert!(current_local_root(&base.join(".local/dpos-s02/other/p/send")).is_none());
        std::fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn contemporary_unix_domain_provisioning_uses_absolute_admission_cutoff() {
        use std::os::unix::fs::DirBuilderExt;
        let parent = std::env::temp_dir().join(format!(
            "cec-domain-unix-{}-{:032x}",
            std::process::id(),
            u128::from_le_bytes(random().unwrap()[..16].try_into().unwrap())
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&parent)
            .unwrap();
        let origin = 1_794_682_434;
        let capacity = v::wire::Capacity::DposI5LocalV1;
        let policy = a::Policy::dpos_i5_local([1; 32], [2; 32], origin).unwrap();
        assert!(origin > policy.drain);
        let make = |name: &str, now| {
            provision_delivery_domain(
                &parent.join(name),
                [3; 32],
                [4; 32],
                origin,
                capacity,
                Arc::new(Metrics::default()),
                Arc::new(crate::in_process::FixedClock(now)),
                Some(&[5; 32]),
            )
        };
        let original = make("current", origin).unwrap();
        assert_eq!(original_capacity(&original), capacity);
        assert_eq!(original.enrollment.lane.writer_session, [4; 32]);
        assert_eq!(original.puts.len(), 1);
        assert_eq!(original.puts[0].grant().right, 1);
        assert!(parent.join("current/config").is_file());
        drop(original);
        for (name, now) in [
            ("before-origin", origin - 1),
            ("admission-cutoff", policy.new_admission_until),
        ] {
            assert!(matches!(make(name, now), Err(Error::Invalid)));
            assert!(!parent.join(name).exists());
        }
        std::fs::remove_dir_all(parent).unwrap();
    }
    #[test]
    fn swaps_s08_routes_only_the_selected_fresh_root() {
        let root = Path::new(PRIVATE_SWAPS_S08_ROOTS[0]);
        assert!(is_swaps_s08_root(root));
        assert!(!is_swaps_s04_root(root));
        assert!(!is_swaps_s06_root(root));
        assert!(uses_dpos_local_capacity(root));
        for suffix in ["p/send", "q/send", "r/send", "w/q/original"] {
            let path = root.join(suffix);
            assert_eq!(current_local_root(&path).as_deref(), Some(root));
            assert!(is_s28_capacity_path(&path));
        }
        for sibling in ["r1", "r3", "r4", "p1", "r1-copy"] {
            let path = root.parent().unwrap().join(sibling).join("q/send");
            assert!(current_local_root(&path).is_none());
            assert!(!is_s28_capacity_path(&path));
        }
        for suffix in ["q/../p/send", "q/./send", "restored/alice/original"] {
            let path = root.join(suffix);
            assert!(current_local_root(&path).is_none());
            assert!(!is_s28_capacity_path(&path));
        }
        assert!(!is_swaps_s08_root(Path::new(PRIVATE_SWAPS_S04)));
    }
    #[test]
    fn swaps_s09_routes_only_the_selected_fresh_root() {
        let root = Path::new(PRIVATE_SWAPS_S09_ROOTS[0]);
        assert!(is_swaps_s09_root(root));
        assert!(!is_swaps_s04_root(root));
        assert!(!is_swaps_s06_root(root));
        assert!(uses_dpos_local_capacity(root));
        assert!(!is_bob_same_pair_recovery_root(root));
        assert!(!is_current_same_pair_recovery_root(root));
        for suffix in ["p/send", "q/send", "r/send", "w/q/account/original"] {
            let path = root.join(suffix);
            assert_eq!(current_local_root(&path).as_deref(), Some(root));
            assert!(is_s28_capacity_path(&path));
        }
        for sibling in ["r2", "r3", "r4", "p1", "r1-copy"] {
            let path = root.parent().unwrap().join(sibling).join("q/send");
            assert!(current_local_root(&path).is_none());
            assert!(!is_s28_capacity_path(&path));
        }
        for suffix in [
            "q/../p/send",
            "q/./send",
            "restored/alice/original",
            "restored/bob/original",
        ] {
            let path = root.join(suffix);
            assert!(current_local_root(&path).is_none());
            assert!(!is_s28_capacity_path(&path));
        }
        assert!(!is_swaps_s09_root(Path::new(PRIVATE_SWAPS_S04)));
    }
    #[test]
    fn swaps_s18_routes_four_exact_namespaces_without_new_capacity() {
        for selected_root in PRIVATE_SWAPS_S18_ROOTS {
            check_swaps_s18_routes_four_exact_namespaces_without_new_capacity(selected_root);
        }
    }

    fn check_swaps_s18_routes_four_exact_namespaces_without_new_capacity(selected_root: &str) {
        let root = Path::new(selected_root);
        assert!(is_swaps_s18_root(root));
        for alias in [
            format!("{selected_root}/"),
            format!("{selected_root}/."),
            format!("{selected_root}-other"),
        ] {
            assert!(!is_swaps_s18_root(Path::new(&alias)));
        }
        assert!(uses_dpos_local_capacity(root));
        assert_eq!(current_owner_names(root), ["p", "q", "r", "validator3"]);
        assert_eq!(delivery_object_allowance(root), 8);
        for owner in current_owner_names(root) {
            for suffix in ["send", "sa", "sb", "ra", "rb"] {
                let path = root.join(owner).join(suffix);
                assert_eq!(current_local_root(&path).as_deref(), Some(root));
                assert!(is_s28_capacity_path(&path));
            }
        }
        assert_eq!(
            current_local_root(&root.join("restored/bob/original")).as_deref(),
            Some(root)
        );
        for suffix in [
            "validator3/../p/send",
            "validator3/./send",
            "restored/alice/original",
        ] {
            assert!(current_local_root(&root.join(suffix)).is_none());
            assert!(!is_s28_capacity_path(&root.join(suffix)));
        }
        let wrong = root.parent().unwrap().join("r1/validator3/send");
        assert!(current_local_root(&wrong).is_none());
        assert!(!is_s28_capacity_path(&wrong));
        assert_eq!(
            current_owner_names(Path::new(PRIVATE_SWAPS_S09_ROOTS[0])),
            ["p", "q", "r"]
        );
    }
    #[test]
    fn swaps_s07_routes_only_the_selected_fresh_root() {
        let root = Path::new(PRIVATE_SWAPS_S07_ROOTS[0]);
        assert!(is_swaps_s07_root(root));
        assert!(!is_swaps_s04_root(root));
        assert!(!is_swaps_s06_root(root));
        assert!(uses_dpos_local_capacity(root));
        for suffix in ["p/send", "q/send", "r/send", "w/q/original"] {
            let path = root.join(suffix);
            assert_eq!(current_local_root(&path).as_deref(), Some(root));
            assert!(is_s28_capacity_path(&path));
        }
        for sibling in ["r2", "r3", "r4", "p1", "r1-copy"] {
            let path = root.parent().unwrap().join(sibling).join("q/send");
            assert!(current_local_root(&path).is_none());
            assert!(!is_s28_capacity_path(&path));
        }
        for suffix in ["q/../p/send", "q/./send", "restored/alice/original"] {
            let path = root.join(suffix);
            assert!(current_local_root(&path).is_none());
            assert!(!is_s28_capacity_path(&path));
        }
        assert!(!is_swaps_s07_root(Path::new(PRIVATE_SWAPS_S04)));
    }
    #[test]
    fn component_scope_cannot_fall_through_to_wallet_authority() {
        use crate::{in_process::Component, pndr_in_process::ComponentScope};
        use std::os::unix::fs::DirBuilderExt;
        let parent = std::env::temp_dir().join(format!(
            "cec-merge-scope-{}-{:032x}",
            std::process::id(),
            u128::from_le_bytes(random().unwrap()[..16].try_into().unwrap())
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&parent)
            .unwrap();
        let root = parent.join("component");
        let session = [91; 32];
        let original = [92; 160];
        ComponentScope::create(&root, session, original).unwrap();
        let component = Component::initialized(&root, session, &original).unwrap();
        let wallet = Path::new(crate::pndr_s28_grant::WALLET_W04_W05_S01B_ROOT).join("p/send");
        assert!(current_local_root(&wallet).is_some() && is_s28_capacity_path(&wallet));
        component
            .scope(|| {
                assert_eq!(current_local_root(&root.join("p/send")), Some(root.clone()));
                assert!(is_s28_capacity_path(&root.join("p/send")));
                assert!(current_local_root(&wallet).is_none());
                assert!(!is_s28_capacity_path(&wallet));
                Ok(())
            })
            .unwrap();
        assert!(current_local_root(&wallet).is_some() && is_s28_capacity_path(&wallet));
        drop(component);
        std::fs::remove_dir_all(parent).unwrap();
    }
    #[test]
    fn w06_s09_setup_and_current_writer_routes_remain_closed() {
        for route in crate::pndr_s28_grant::WALLET_W06_W10_S09_ROUTES {
            let root = Path::new(route.root);
            assert!(is_wallet_w06_s09_root(root));
            assert!(uses_dpos_local_capacity(root));
            assert!(is_current_same_pair_recovery_root(root));
            let shared =
                Path::new(route.import_root).with_file_name(format!("shared-{}", "12".repeat(32)));
            for accepted in [
                root.to_owned(),
                root.join("p/send"),
                root.join("protected-worker/input-0"),
                Path::new(route.owner).to_owned(),
                Path::new(route.restored).to_owned(),
                shared,
            ] {
                assert_eq!(wallet_local_root(&accepted), Some(root));
            }
            for wrong in [
                root.join("c/recovered"),
                root.join("q/send"),
                root.join("b/shared"),
                root.join("p/./send"),
                Path::new(route.import_root).with_file_name("shared-not-an-operation"),
            ] {
                assert!(wallet_local_root(&wrong).is_none(), "{}", wrong.display());
            }
            assert!(!is_wallet_w06_s06_root(root));
            assert!(!is_wallet_s08_root(root));
            assert!(!is_wallet_w06_s09_root(&root.join(".")));
        }
    }
    #[test]
    fn s10_setup_routes_are_exact_without_recovery_scope() {
        for route in crate::pndr_s28_grant::WALLET_W06_W10_S10_ROUTES {
            let root = Path::new(route.root);
            assert!(is_wallet_w06_s10_root(root));
            assert!(uses_dpos_local_capacity(root));
            assert!(!is_current_same_pair_recovery_root(root));
            for tail in [
                "p/send",
                "source/account/original",
                "protected-worker/input-0",
                "native/pndr-local-authorization.json",
                "catalog-provider-enrollment",
            ] {
                let path = root.join(tail);
                assert_eq!(current_local_root(&path).as_deref(), Some(root), "{tail}");
                assert!(is_s28_capacity_path(&path));
            }
            for tail in [
                "unused-restored/original",
                "source/account-other/original",
                "q/send",
                "protected-worker-other/input-0",
                "p/./send",
                "p/../p/send",
            ] {
                assert!(current_local_root(&root.join(tail)).is_none(), "{tail}");
            }
            assert!(!is_wallet_w06_s10_root(&root.join(".")));
            assert!(!is_wallet_w06_s09_root(root));
        }
    }
    #[test]
    fn s07r1_setup_routes_are_exact_and_do_not_admit_restore_scope() {
        let root = Path::new(crate::pndr_s28_grant::WALLET_W06_W10_S07R1_ROOT);
        assert!(is_wallet_s07r1_root(root));
        assert!(uses_dpos_local_capacity(root));
        assert!(!is_current_same_pair_recovery_root(root));
        for suffix in [
            "p/send",
            "w/p/original",
            "source/account/original",
            "protected-worker/backend",
            "native/pndr-local-authorization.json",
            "catalog-provider-enrollment",
        ] {
            let path = root.join(suffix);
            assert_eq!(current_local_root(&path).as_deref(), Some(root), "{suffix}");
            assert!(is_s28_capacity_path(&path));
        }
        for suffix in [
            "source/account-other/original",
            "unused-restored/original",
            "c/recovered/original",
            "q/send",
            "protected-worker-other/backend",
            "p/../q/send",
            "p//send",
        ] {
            assert!(current_local_root(&root.join(suffix)).is_none(), "{suffix}");
        }
        assert!(!is_wallet_s07r1_root(&PathBuf::from(format!(
            "{}-other",
            root.display()
        ))));
    }
    #[test]
    fn w06_r4_routes_select_exact_native_protected_and_recovered_scopes() {
        for route in crate::pndr_s28_grant::WALLET_W06_W10_S06_R4_ROUTES
            .into_iter()
            .chain(crate::pndr_s28_grant::WALLET_W06_W10_S06_R5_ROUTES)
        {
            let root = Path::new(route.root);
            assert!(is_wallet_w06_s06_root(root));
            assert!(uses_dpos_local_capacity(root));
            assert!(!is_dpos_s06_root(root));
            for suffix in [
                "p/send",
                "w/p/original",
                "a/vault/account/original",
                "c/recovered/owner/original",
                "protected-worker/backend",
                "native/pndr-local-authorization.json",
                "catalog-provider-enrollment",
            ] {
                let path = root.join(suffix);
                assert_eq!(current_local_root(&path).as_deref(), Some(root), "{suffix}");
                assert!(is_s28_capacity_path(&path));
            }
            for suffix in [
                "q/send",
                "r/sa",
                "a/vault/account-other",
                "c/recovered-other",
                "protected-worker-other/backend",
                "p/./send",
                "p/../q/send",
                "p//send",
            ] {
                let path = root.join(suffix);
                assert!(current_local_root(&path).is_none(), "{suffix}");
                assert!(!is_s28_capacity_path(&path));
            }
            for wrong in [
                root.join("child"),
                PathBuf::from(format!("{}-other", route.root)),
                root.parent().unwrap().join("w6s11"),
            ] {
                assert!(!is_wallet_w06_s06_root(&wrong));
                assert!(current_local_root(&wrong.join("p/send")).is_none());
            }
        }
    }
    #[test]
    fn b04_routes_only_source_recovery_and_independent_recipient_scopes() {
        let root = Path::new(crate::pndr_s28_grant::DPOS_B04_ROOT);
        assert!(is_dpos_b04_root(root));
        assert!(!is_dpos_b06_root(root) && !is_dpos_s06_root(root));
        assert!(uses_dpos_local_capacity(root) && is_current_same_pair_recovery_root(root));
        for scope in [
            "p/send",
            "q/send",
            "q/sa",
            "w/p/original",
            "w/q/original",
            "imports/p/originals/original",
            "imports/q/originals/software-backend",
            "vault/account/original",
            "recovered/account/original",
            "recipient/account/original",
            "protected-worker/backend",
            "recovered-protected-worker/backend",
            "recipient-protected-worker/backend",
            "provider-setup-plan-p",
            "provider-setup-plan-q",
            "provider-setup-inputs-q",
            "session-b",
            "catalog-provider-enrollment",
            "catalog-provider-enrollment-q",
        ] {
            let path = root.join(scope);
            assert_eq!(current_local_root(&path).as_deref(), Some(root), "{scope}");
            assert!(is_s28_capacity_path(&path));
        }
        for scope in [
            "r/send",
            "w/r/original",
            "imports/r/originals/original",
            "imports/p/originals-other/original",
            "imports/q/other/original",
            "recipient/account-other/original",
            "recovered/account-other/original",
            "vault/account-other/original",
            "recipient-protected-worker-other/backend",
            "q/../p/send",
            "q//send",
            "q/./send",
            "provider-setup-plan-r",
            "catalog-provider-enrollment-r",
        ] {
            assert!(current_local_root(&root.join(scope)).is_none(), "{scope}");
        }
        for other in [
            root.join("child"),
            root.parent().unwrap().join("financial-02"),
            PathBuf::from(format!("{}-other", root.display())),
        ] {
            assert!(!is_dpos_b04_root(&other));
            assert!(current_local_root(&other.join("p/send")).is_none());
        }
    }

    #[test]
    fn b06_f1_routes_only_its_selected_protected_scopes() {
        let root = Path::new(crate::pndr_s28_grant::DPOS_B06_ROOT);
        assert!(is_dpos_b06_root(root));
        assert!(!is_dpos_s06_root(root) && !is_wallet_s09_root(root));
        assert!(uses_dpos_local_capacity(root) && is_current_same_pair_recovery_root(root));
        for suffix in [
            "p/send",
            "p/sa",
            "w/p/original",
            "vault/account/original",
            "recovered/account/owner/original",
            "protected-worker/backend",
            "native/pndr-local-authorization.json",
            "catalog-provider-enrollment",
        ] {
            let path = root.join(suffix);
            assert_eq!(current_local_root(&path).as_deref(), Some(root), "{suffix}");
            assert!(is_s28_capacity_path(&path));
        }
        for suffix in [
            "q/send",
            "r/sa",
            "vault/account-other",
            "recovered/account-other",
            "protected-worker-other/backend",
            "p/./send",
            "p/../q/send",
            "p//send",
            "a/vault/account/original",
            "c/recovered/owner/original",
        ] {
            let path = root.join(suffix);
            assert!(current_local_root(&path).is_none(), "{suffix}");
            assert!(!is_s28_capacity_path(&path));
        }
        for foreign in [
            PathBuf::from(format!("{}-other", root.display())),
            root.parent().unwrap().join("financial-02"),
            root.parent().unwrap().join("signed-01"),
        ] {
            assert!(!is_dpos_b06_root(&foreign));
            assert!(current_local_root(&foreign.join("p/send")).is_none());
        }
    }

    #[test]
    fn wallet_s01b_has_one_original_and_one_exact_recovery_destination() {
        let root = Path::new(crate::pndr_s28_grant::WALLET_W04_W05_S01B_ROOT);
        assert!(is_wallet_s01b_root(root));
        assert!(!is_dpos_s06_root(root) && !is_bob_same_pair_recovery_root(root));
        assert!(uses_dpos_local_capacity(root) && is_current_same_pair_recovery_root(root));
        for suffix in [
            "p/send",
            "p/sa",
            "p/rb",
            "w/p/original",
            "restored/p/original-inputs",
            "protected-worker/backend",
            "retained/v/account/original",
            "native/pndr-local-authorization.json",
            "services.plan",
            "clock",
        ] {
            let path = root.join(suffix);
            assert_eq!(current_local_root(&path).as_deref(), Some(root));
            assert!(is_s28_capacity_path(&path));
        }
        for suffix in [
            "q/send",
            "r/sa",
            "w/q/original",
            "restored/bob",
            "restored/q",
            "w/p/../q",
            "retained/v/CURRENT",
            "retained/v/account-other",
            "p/./send",
            "p//send",
        ] {
            let path = root.join(suffix);
            assert!(current_local_root(&path).is_none(), "{suffix}");
            assert!(!is_s28_capacity_path(&path), "{suffix}");
        }
        let sibling = PathBuf::from(format!("{}-other/p/send", root.display()));
        assert!(current_local_root(&sibling).is_none());
    }
    #[test]
    fn wallet_s01b_staged_provider_files_have_exact_domains_hashes_and_suffixes() {
        let root = Path::new(crate::pndr_s28_grant::WALLET_W04_W05_S01B_ROOT);
        let hash = "0123456789abcdef".repeat(4);
        // Providers::start emits the plan and captures; finish emits the exit.
        for domain in 0..=1 {
            for suffix in ["plan", "stdout", "stderr", "exit"] {
                let path = root.join(format!("provider-{domain}-{hash}.{suffix}"));
                assert_eq!(current_local_root(&path).as_deref(), Some(root));
                assert!(is_s28_path(&path));
                assert!(is_s28_capacity_path(&path));
            }
        }
        for name in [
            format!("provider-2-{hash}.plan"),
            format!("provider-00-{hash}.plan"),
            format!("provider--{hash}.plan"),
            format!("provider-0-{}.plan", &hash[..63]),
            format!("provider-0-{hash}0.plan"),
            format!("provider-0-{}.plan", hash.to_uppercase()),
            format!("provider-0-{}.plan", "g".repeat(64)),
            format!("provider-0-{hash}.plan.bak"),
            format!("provider-0-{hash}.status"),
            format!("provider-0-{hash}."),
            format!("provider-0-{hash}"),
            "provider-0.plan".to_owned(),
        ] {
            let path = root.join(&name);
            assert!(current_local_root(&path).is_none(), "{name}");
            assert!(!is_s28_path(&path), "{name}");
        }
        let name = format!("provider-0-{hash}.plan");
        assert!(!is_wallet_s01b_provider_file(
            &root.join("native").join(&name),
            root
        ));
        let other_root = PathBuf::from(format!("{}-other", root.display()));
        assert!(current_local_root(&other_root.join(&name)).is_none());
        assert!(current_local_root(&root.join("unselected").join(&name)).is_none());
    }

    #[test]
    fn swaps_s06_routes_only_the_selected_fresh_root() {
        let root = Path::new(PRIVATE_SWAPS_S06_ROOTS[0]);
        assert!(is_swaps_s06_root(root));
        assert!(!is_swaps_s04_root(root));
        assert!(uses_dpos_local_capacity(root));
        for suffix in ["p/send", "q/send", "r/send", "w/q/original"] {
            let path = root.join(suffix);
            assert_eq!(current_local_root(&path).as_deref(), Some(root));
            assert!(is_s28_capacity_path(&path));
        }
        for sibling in ["r1", "r2", "r4", "p1", "r3-copy"] {
            let path = root.parent().unwrap().join(sibling).join("q/send");
            assert!(current_local_root(&path).is_none());
            assert!(!is_s28_capacity_path(&path));
        }
        for suffix in ["q/../p/send", "q/./send", "restored/alice/original"] {
            let path = root.join(suffix);
            assert!(current_local_root(&path).is_none());
            assert!(!is_s28_capacity_path(&path));
        }
        assert!(!is_swaps_s06_root(Path::new(PRIVATE_SWAPS_S04)));
    }
    #[test]
    fn swaps_s05_routes_only_the_selected_fresh_root() {
        let root = Path::new(PRIVATE_SWAPS_S05_ROOTS[0]);
        assert!(is_swaps_s05_root(root));
        assert!(!is_swaps_s04_root(root));
        assert!(uses_dpos_local_capacity(root));
        for suffix in ["p/send", "q/send", "r/send", "w/q/original"] {
            let path = root.join(suffix);
            assert_eq!(current_local_root(&path).as_deref(), Some(root));
            assert!(is_s28_capacity_path(&path));
        }
        for sibling in ["r2", "p1", "r1-copy"] {
            let path = root.parent().unwrap().join(sibling).join("q/send");
            assert!(current_local_root(&path).is_none());
            assert!(!is_s28_capacity_path(&path));
        }
        for suffix in ["q/../p/send", "q/./send", "restored/alice/original"] {
            let path = root.join(suffix);
            assert!(current_local_root(&path).is_none());
            assert!(!is_s28_capacity_path(&path));
        }
        assert!(!is_swaps_s05_root(Path::new(PRIVATE_SWAPS_S04)));
    }
    #[test]
    fn swaps_s04_routes_only_exact_fresh_roots_with_original_pair_capacity() {
        for selected in crate::pndr_s28_grant::SWAPS_S04_ROOTS {
            let root = Path::new(selected);
            assert!(is_swaps_s04_root(root));
            assert!(is_current_local_owner_root(root) && uses_dpos_local_capacity(root));
            assert!(is_bob_same_pair_recovery_root(root));
            assert!(is_current_same_pair_recovery_root(root));
            assert!(!is_current_nam_root(root) && !is_dpos_original_operator_root(root));
            for suffix in [
                "w/q/original",
                "q/send",
                "p/sa",
                "restored/bob/original-inputs",
            ] {
                let path = root.join(suffix);
                assert_eq!(current_local_root(&path).as_deref(), Some(root));
                assert!(is_s28_capacity_path(&path));
            }
            assert!(current_local_root(&root.join("restored/alice/original-inputs")).is_none());
            assert!(!is_s28_capacity_path(
                &root.join("restored/alice/original-inputs")
            ));
            for text in [
                format!("{selected}-other/q/send"),
                format!("{selected}/q/../p/send"),
                format!("{selected}/q/./send"),
                format!("{selected}//q/send"),
            ] {
                assert!(current_local_root(Path::new(&text)).is_none());
                assert!(!is_s28_capacity_path(Path::new(&text)));
            }
        }
        for selected in [PRIVATE_NAM_S12, PRIVATE_DPOS_P11, PRIVATE_DPOS_S06] {
            assert!(!is_swaps_s04_root(Path::new(selected)));
        }
        let parent = Path::new(PRIVATE_SWAPS_S04).parent().unwrap();
        for name in [
            "r17",
            "run-00",
            "run-02",
            "run-03",
            "run-04",
            "preflight-02",
            "preflight-03",
            "preflight-04",
            "preflight-05",
            "preflight-06",
        ] {
            let other = parent.join(name);
            assert!(!is_swaps_s04_root(&other));
            assert!(current_local_root(&other.join("q/send")).is_none());
        }
        let retained = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S06-FINISH/v1",
        );
        for name in ["preflight-06", "run-04"] {
            let other = retained.join(name);
            assert!(!is_swaps_s04_root(&other));
            assert!(current_local_root(&other.join("q/send")).is_none());
        }
    }
    #[test]
    fn dpos_s06_routes_only_exact_fresh_roots_with_original_pair_capacity() {
        for selected in [PRIVATE_DPOS_S06_PREFLIGHT, PRIVATE_DPOS_S06]
            .into_iter()
            .chain(crate::pndr_s28_grant::VIEW_S03_ROOTS)
            .chain(crate::pndr_s28_grant::VIEW_S07_ROOTS)
            .chain(crate::pndr_s28_grant::WALLET_W03_S03_ROOTS)
            .chain(crate::pndr_s28_grant::WALLET_W03_S05_ROOTS)
            .chain(crate::pndr_s28_grant::WALLET_W03_S07_ROOTS)
            .chain(crate::pndr_s28_grant::WALLET_W03_S08_ROOTS)
        {
            let root = Path::new(selected);
            let third = root.parent().unwrap().join("r3");
            assert!(!is_dpos_s06_root(&third));
            assert!(current_local_root(&third.join("q/send")).is_none());
            assert!(!is_s28_capacity_path(&third.join("q/send")));
            assert!(is_dpos_s06_root(root));
            assert!(is_current_local_owner_root(root) && uses_dpos_local_capacity(root));
            assert!(is_bob_same_pair_recovery_root(root));
            assert!(is_current_same_pair_recovery_root(root));
            assert!(!is_current_nam_root(root) && !is_dpos_original_operator_root(root));
            for suffix in [
                "w/q/original",
                "q/send",
                "p/sa",
                "restored/bob/original-inputs",
            ] {
                let path = root.join(suffix);
                assert_eq!(current_local_root(&path).as_deref(), Some(root));
                assert!(is_s28_capacity_path(&path));
            }
            for text in [
                format!("{selected}-other/q/send"),
                format!("{selected}/q/../p/send"),
                format!("{selected}/q/./send"),
                format!("{selected}//q/send"),
            ] {
                assert!(current_local_root(Path::new(&text)).is_none());
                assert!(!is_s28_capacity_path(Path::new(&text)));
            }
        }
        for selected in [PRIVATE_NAM_S12, PRIVATE_DPOS_P11] {
            assert!(!is_dpos_s06_root(Path::new(selected)));
        }
        let parent = Path::new(PRIVATE_DPOS_S06).parent().unwrap();
        for name in [
            "run-00",
            "run-01",
            "run-03",
            "run-04",
            "preflight-01",
            "preflight-03",
            "preflight-04",
            "preflight-05",
            "preflight-06",
        ] {
            let other = parent.join(name);
            assert!(!is_dpos_s06_root(&other));
            assert!(current_local_root(&other.join("q/send")).is_none());
        }
        let retained = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S06-FINISH/v1",
        );
        for name in ["preflight-06", "run-04"] {
            let other = retained.join(name);
            assert!(!is_dpos_s06_root(&other));
            assert!(current_local_root(&other.join("q/send")).is_none());
        }
    }
    #[test]
    fn nam_s12_selects_closed_i5_scope_without_dpos_authority() {
        for selected in [PRIVATE_NAM_S12_PREFLIGHT, PRIVATE_NAM_S12] {
            let root = Path::new(selected);
            assert!(is_current_nam_root(root) && is_nam_s12_root(root));
            assert!(uses_dpos_local_capacity(root) && is_current_same_pair_recovery_root(root));
            assert!(
                !is_dpos_original_operator_root(root) && !is_dpos_same_pair_recovery_root(root)
            );
            for suffix in ["p/sa", "q/send", "r/recv", "restored/bob/original-inputs"] {
                let path = root.join(suffix);
                assert_eq!(current_local_root(&path).as_deref(), Some(root));
                assert!(is_s28_capacity_path(&path));
            }
            for text in [
                format!("{selected}-other/q/send"),
                format!("{selected}/q/../p/send"),
                format!("{selected}/q/./send"),
                format!("{selected}//q/send"),
            ] {
                assert!(current_local_root(Path::new(&text)).is_none());
                assert!(!is_s28_capacity_path(Path::new(&text)));
            }
        }
        let future = Path::new(PRIVATE_NAM_S12)
            .parent()
            .unwrap()
            .join("run-02/q/send");
        assert!(current_local_root(&future).is_none());
        for retained in ["preflight-01", "preflight-02", "preflight-03"] {
            let retained = Path::new(PRIVATE_NAM_S12).parent().unwrap().join(retained);
            assert!(!is_nam_s12_root(&retained));
            assert!(current_local_root(&retained.join("q/send")).is_none());
            assert!(!is_s28_capacity_path(&retained.join("q/send")));
        }
    }
    #[test]
    fn nam_s10_selects_only_two_closed_roots_and_current_capacity() {
        for root in [PRIVATE_NAM_S10_PREFLIGHT, PRIVATE_NAM_S10] {
            let root = Path::new(root);
            assert!(is_current_nam_root(root) && is_nam_s10_root(root));
            assert!(uses_dpos_local_capacity(root));
            for suffix in [
                "p/sa",
                "q/send",
                "r/routes/recv",
                "w/p/original",
                "w/q/recovery-backend",
                "w/r/change-key.cipher",
            ] {
                let path = root.join(suffix);
                assert_eq!(current_local_root(&path).as_deref(), Some(root));
                assert!(is_s28_capacity_path(&path));
            }
            for text in [
                format!("{}/p/./sa", root.display()),
                format!("{}/p/../q/sa", root.display()),
                format!("{}//p/sa", root.display()),
                format!("{}-other/p/sa", root.display()),
            ] {
                assert!(current_local_root(Path::new(&text)).is_none());
                assert!(!is_s28_capacity_path(Path::new(&text)));
            }
        }
        for suffix in [
            "run-02",
            "preflight-01",
            "preflight-02",
            "preflight-04",
            "run-01-extra",
            "preflight-03-extra",
        ] {
            let path = Path::new(PRIVATE_NAM_S10).parent().unwrap().join(suffix);
            assert!(!is_current_nam_root(&path) && !uses_dpos_local_capacity(&path));
            assert!(current_local_root(&path.join("p/sa")).is_none());
        }
        assert!(!uses_dpos_local_capacity(Path::new(PRIVATE_NAM_S09)));
        assert!(uses_dpos_local_capacity(Path::new(PRIVATE_DPOS_P6)));
    }
    #[test]
    fn p6_storage_scope_selects_existing_capacity_without_old_authority_roots() {
        let root = Path::new(PRIVATE_DPOS_P6);
        assert!(is_dpos_p6_root(root));
        assert!(!is_dpos_i5_root(root));
        assert!(!is_current_nam_root(root));
        for path in [
            root.to_path_buf(),
            root.join("p/sa"),
            root.join("q/ra"),
            root.join("clock"),
        ] {
            assert_eq!(current_local_root(&path).as_deref(), Some(root));
            assert!(is_s28_capacity_path(&path));
            assert!(inside(&path).is_ok());
        }
        for path in [
            root.parent().unwrap().join("run-02/p/sa"),
            PathBuf::from(format!("{PRIVATE_DPOS_P6}-extra/p/sa")),
            PathBuf::from(format!("{PRIVATE_DPOS_P6}/p/./sa")),
            PathBuf::from(format!("{PRIVATE_DPOS_P6}/p/../q/sa")),
            PathBuf::from(format!("{PRIVATE_DPOS_P6}//p/sa")),
        ] {
            assert!(current_local_root(&path).is_none());
            assert!(!is_s28_capacity_path(&path));
            assert!(inside(&path).is_err());
        }
    }
    #[test]
    fn p10_storage_scope_selects_only_current_run_without_retained_or_future_roots() {
        let root = Path::new(PRIVATE_DPOS_P10);
        assert!(is_dpos_p10_root(root));
        for path in [
            root.join("p/send"),
            root.join("restored/operator/original-inputs"),
        ] {
            assert_eq!(current_local_root(&path).as_deref(), Some(root));
            assert!(inside(&path).is_ok());
            assert!(is_s28_capacity_path(&path));
        }
        for old_or_future in ["run-01", "run-02", "run-03", "run-05"] {
            let foreign = root.parent().unwrap().join(old_or_future);
            assert!(!is_dpos_p10_root(&foreign));
            for path in [
                foreign.join("p/send"),
                foreign.join("restored/operator/original-inputs"),
            ] {
                assert!(current_local_root(&path).is_none());
                assert!(!is_s28_capacity_path(&path));
                assert!(inside(&path).is_err());
            }
        }
    }

    #[test]
    fn p11_storage_scope_selects_exact_original_and_restored_namespaces() {
        let root = Path::new(PRIVATE_DPOS_P11);
        assert!(is_dpos_p11_root(root));
        assert!(is_dpos_same_pair_recovery_root(root));
        for tail in [
            "p/send",
            "p/recv",
            "p/sa",
            "restored/operator/original-inputs",
            "archive-work",
            "clock",
        ] {
            let path = root.join(tail);
            assert_eq!(current_local_root(&path).as_deref(), Some(root));
            assert!(inside(&path).is_ok());
            assert!(is_s28_capacity_path(&path));
        }
        for foreign_run in ["run-00", "run-02", "run-03", "run-04"] {
            let other = root.parent().unwrap().join(foreign_run);
            assert!(!is_dpos_p11_root(&other));
            for tail in ["p/send", "restored/operator/original-inputs"] {
                let path = other.join(tail);
                assert!(current_local_root(&path).is_none());
                assert!(!is_s28_capacity_path(&path));
                assert!(inside(&path).is_err());
            }
        }
        for text in [
            format!("{PRIVATE_DPOS_P11}-extra/p/send"),
            format!("{PRIVATE_DPOS_P11}/p/./send"),
            format!("{PRIVATE_DPOS_P11}/p/../p/send"),
            format!("{PRIVATE_DPOS_P11}//p/send"),
        ] {
            assert!(current_local_root(Path::new(&text)).is_none());
            assert!(inside(Path::new(&text)).is_err());
        }
    }

    #[test]
    fn original_operator_storage_scope_selects_existing_capacity_without_old_authority_roots() {
        for selected_root in [
            PRIVATE_DPOS_P7,
            PRIVATE_DPOS_P9,
            PRIVATE_DPOS_P10,
            PRIVATE_DPOS_P11,
        ] {
            let root = Path::new(selected_root);
            assert!(is_dpos_original_operator_root(root));
            assert!(!is_dpos_i5_root(root));
            assert!(!is_current_nam_root(root));
            for path in [
                root.to_path_buf(),
                root.join("p/sa"),
                root.join("q/ra"),
                root.join("clock"),
            ] {
                assert_eq!(current_local_root(&path).as_deref(), Some(root));
                assert!(is_s28_capacity_path(&path));
                assert!(inside(&path).is_ok());
            }
            for path in [
                root.parent().unwrap().join("run-02/p/sa"),
                PathBuf::from(format!("{selected_root}-extra/p/sa")),
                PathBuf::from(format!("{selected_root}/p/./sa")),
                PathBuf::from(format!("{selected_root}/p/../q/sa")),
                PathBuf::from(format!("{selected_root}//p/sa")),
            ] {
                assert!(current_local_root(&path).is_none());
                assert!(!is_s28_capacity_path(&path));
                assert!(inside(&path).is_err());
            }
        }
    }
    #[test]
    fn i5_storage_scope_is_exact_and_does_not_select_nam() {
        let root = Path::new(PRIVATE_DPOS_I5);
        assert!(is_dpos_i5_root(root));
        assert!(!is_current_nam_root(root));
        for path in [root.to_path_buf(), root.join("p/sa"), root.join("clock")] {
            assert_eq!(current_local_root(&path).as_deref(), Some(root));
            assert!(is_s28_capacity_path(&path));
            assert!(inside(&path).is_ok());
        }
        for path in [
            root.parent().unwrap().join("run-01/p/sa"),
            root.parent().unwrap().join("run-r1-01/p/sa"),
            root.parent().unwrap().join("run-r2-01/p/sa"),
            root.parent().unwrap().join("run-02/p/sa"),
            PathBuf::from(format!("{PRIVATE_DPOS_I5}-extra/p/sa")),
            PathBuf::from(format!("{PRIVATE_DPOS_I5}/p/./sa")),
            PathBuf::from(format!("{PRIVATE_DPOS_I5}/p/../q/sa")),
            PathBuf::from(format!("{PRIVATE_DPOS_I5}//p/sa")),
        ] {
            assert!(current_local_root(&path).is_none());
            assert!(!is_s28_capacity_path(&path));
            assert!(inside(&path).is_err());
        }
    }

    #[test]
    fn current_nam_exact_roots_select_capacity_and_eight_delivery_objects() {
        for root in [
            PRIVATE_NAM_S07,
            PRIVATE_NAM_S08,
            PRIVATE_NAM_S08_SECOND,
            PRIVATE_NAM_S09,
        ] {
            let root = Path::new(root);
            let provider = root.join("p/ra");
            assert!(is_current_nam_root(root));
            assert!(!is_current_nam_root(&provider));
            assert_eq!(current_local_root(&provider).as_deref(), Some(root));
            assert!(is_s28_capacity_path(&provider));
            assert!(inside(&provider).is_ok());
            assert_eq!(delivery_object_allowance(&provider), 8);
        }
        assert_ne!(
            current_local_root(Path::new(PRIVATE_NAM_S07)),
            current_local_root(Path::new(PRIVATE_NAM_S08))
        );
        assert_ne!(
            current_local_root(Path::new(PRIVATE_NAM_S08)),
            current_local_root(Path::new(PRIVATE_NAM_S08_SECOND))
        );
        let selected = Path::new(PRIVATE_NAM_S08_SECOND);
        for foreign in [
            selected.parent().unwrap().join("integration-run-03/p/ra"),
            selected.parent().unwrap().join("p/ra"),
            PathBuf::from(format!("{PRIVATE_NAM_S08}-other/p/ra")),
            PathBuf::from(
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S08/integration-run-01/p/ra",
            ),
            selected.join("../integration-run-03/p/ra"),
        ] {
            assert!(!is_current_nam_root(&foreign));
            assert!(current_local_root(&foreign).is_none());
            assert!(!is_s28_capacity_path(&foreign));
            assert!(inside(&foreign).is_err());
            assert_eq!(delivery_object_allowance(&foreign), 3);
        }
        assert_eq!(
            delivery_object_allowance(&Path::new(PRIVATE_S29).join("p/ra")),
            3
        );
    }

    #[test]
    fn s29_exact_roots_select_existing_prospective_capacity() {
        for root in [PRIVATE_S29, PRIVATE_S29_SECOND] {
            let provider = Path::new(root).join("p/sa");
            assert_eq!(current_local_root(&provider), Some(PathBuf::from(root)));
            assert!(is_s28_capacity_path(&provider));
            assert!(inside(&provider).is_ok());
            assert!(!is_s28_capacity_path(Path::new(&format!(
                "{root}-other/p/sa"
            ))));
            assert!(!is_s28_capacity_path(Path::new(&format!("{root}/../p/sa"))));
        }
        assert!(!is_s28_capacity_path(Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S29/run-03/p/sa"
        )));
        assert_ne!(
            current_local_root(Path::new(PRIVATE_S29)),
            current_local_root(Path::new(PRIVATE_S29_SECOND))
        );
    }
}
