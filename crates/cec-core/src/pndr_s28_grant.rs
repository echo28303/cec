//! Authentication of the maintained current local enrollment/original kit and
//! signed provider configuration before selecting S28's larger DATA parser.
//! This returns static enrollment DATA, never live funding or release authority.
use crate::pndr_s28_capacity::{DposI5Local, S28Local as L};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

// This source is included by standalone provider crates without core bindings.
/// One owned S03 financial fixture. This selects DATA routing only; current
/// native context, original enrollment and signed provider grants still verify.
pub const WALLET_W16_W20_S03_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s03/fixture-work/run-12";
pub const WALLET_W16_W20_S03_PROTECTED_WORKER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s03/fixture-work/run-01/protected-worker";
/// The fresh S05 mixed-asset financial fixture; never used for S03 continuation.
pub const WALLET_W16_W20_S05_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s05/fixture-work/run-01";
pub const WALLET_W16_W20_S05_PROTECTED_WORKER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s05/fixture-work/run-01/protected-worker";
pub const WALLET_W16_W20_S05_SPLIT_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s05/fixture-work/run-02";
pub const WALLET_W16_W20_S05_SPLIT_PROTECTED_WORKER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s05/fixture-work/run-02/protected-worker";
/// One independently funded atomic fixture after the original readback failure.
pub const WALLET_W16_W20_S05_ATOMIC_REPAIR_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s05/fixture-work/run-03";
pub const WALLET_W16_W20_S05_ATOMIC_REPAIR_PROTECTED_WORKER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s05/fixture-work/run-03/protected-worker";
pub const WALLET_W16_W20_S05_SPLIT_REPAIR_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s05/fixture-work/run-04";
pub const WALLET_W16_W20_S05_SPLIT_REPAIR_PROTECTED_WORKER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s05/fixture-work/run-04/protected-worker";
/// Fresh disposable W21–W27 protection repair under the existing S28 layout.
pub const WALLET_W21_W27_S04_ROOT: &str = "/dev/shm/cec-w21-s04-r1";
pub const WALLET_W21_W27_S04_PROTECTED_WORKER_ROOT: &str = "/dev/shm/cec-w21-s04-r1/protected-worker";
pub const W16_W20_FINANCIAL_ROOTS: [&str; 6] = [
    WALLET_W16_W20_S03_ROOT,
    WALLET_W16_W20_S05_ROOT,
    WALLET_W16_W20_S05_SPLIT_ROOT,
    WALLET_W16_W20_S05_ATOMIC_REPAIR_ROOT,
    WALLET_W16_W20_S05_SPLIT_REPAIR_ROOT,
    WALLET_W21_W27_S04_ROOT,
];
pub const W16_W20_FINANCIAL_WORKER_ROOTS: [&str; 6] = [
    WALLET_W16_W20_S03_PROTECTED_WORKER_ROOT,
    WALLET_W16_W20_S05_PROTECTED_WORKER_ROOT,
    WALLET_W16_W20_S05_SPLIT_PROTECTED_WORKER_ROOT,
    WALLET_W16_W20_S05_ATOMIC_REPAIR_PROTECTED_WORKER_ROOT,
    WALLET_W16_W20_S05_SPLIT_REPAIR_PROTECTED_WORKER_ROOT,
    WALLET_W21_W27_S04_PROTECTED_WORKER_ROOT,
];
pub const DPOS_B04_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b04/financial-01";
pub const DPOS_B04_PROTECTED_WORKER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b04/financial-01/protected-worker";
pub const DPOS_B04_RECOVERED_PROTECTED_WORKER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b04/financial-01/recovered-protected-worker";
pub const DPOS_B04_RECIPIENT_PROTECTED_WORKER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b04/financial-01/recipient-protected-worker";
pub const DPOS_B06_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b06-f1/financial-01";
pub const DPOS_B06_PROTECTED_WORKER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b06-f1/financial-01/protected-worker";

const P7_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P7/run-01";

const P9_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P9/run-01";

const P10_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P10/run-04";

const P11_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P11/run-01";

const NAM_S09_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S09/run-01";

const NAM_S10_ROOTS: [&str; 2] = [
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S10/run-01",
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S10/preflight-03",
];

// Shared with standalone archive/provider consumers to keep their exact routing
// scope aligned with the native binding. These names grant no live authority.
pub const S06_ROOTS: [&str; 2] = [
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S06-FAST/v1/run-02",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S06-FAST/v1/preflight-02",
];
/// Fresh ordinary-payment and conditional-fee composition under DposS06Local.
pub const WALLET_W16_W20_S06_ROOTS: [&str; 5] = [
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s06/r1",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s06/r2",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s06/r3",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s06/r4",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s06/r5",
];
/// Exact fresh W16–W20 lifecycle fixture. Used only as routing DATA; original
/// enrollment and signed service grants authenticate separately.
pub const WALLET_W16_W20_S07_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s07/r1";
pub const WALLET_W16_W20_S07_R2_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s07/r2";
pub const WALLET_W16_W20_S07_R3_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s07/r3";
/// Fresh S08 direct Send routing. The bound permit and grants authorize use.
pub const WALLET_W16_W20_S08_R1_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s08/r1";
pub const WALLET_W16_W20_S08_R2_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s08/r2";
/// Fresh S13 Repeat routing. The bound permit and grants authorize use.
pub const WALLET_W21_W27_S13_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w21-w27-foundation/cec/.local/s13-r1";
pub const WALLET_W21_W27_S13_R2_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w21-w27-foundation/cec/.local/s13-r2";
pub const WALLET_W21_W27_S13_R3_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w21-w27-foundation/cec/.local/s13-r3";
/// Fresh ordinary managed balance routing. The selected permit authenticates it.
pub const WALLET_W21_W27_S16_MANAGED_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w21-w27-foundation/cec/.local/s16m2";
pub const WALLET_W21_W27_S16_MANAGED_R2_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w21-w27-foundation/cec/.local/s16m3";
/// Exact S02 desktop disposable route. Its own signed permit authenticates the run.
pub const WALLET_GUI_S02_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/gui-s02/r1";
pub const WALLET_GUI_S02_R2_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/gui-s02/r2";
pub const WALLET_GUI_S02_R3_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/gui-s02/r3";
pub const WALLET_GUI_S03_R1_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/gui-s03/r1";
pub const WALLET_GUI_S04_R1_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/gui-s04/r1";
pub const WALLET_GUI_S05_R1_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/gui-s05/r1";
pub const WALLET_GUI_S05_R2_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/gui-s05/r2";
pub const WALLET_GUI_S05_R3_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/gui-s05/r3";
pub const WALLET_GUI_S07_R1_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/gui-s07/r1";
pub const WALLET_GUI_S07_R2_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/gui-s07/r2";
pub const WALLET_GUI_S07_R3_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/gui-s07/r3";
pub const WALLET_GUI_S18_R1_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/gui-s18/r1";
pub const WALLET_INSTALLED_ROOT: &str = "/run/cec-wallet-installed";
pub const WALLET_INSTALLED_PROTECTED_ARCHIVE_ROOT: &str = "/cec-installed-archive";
pub fn w16_w20_dpos_financial_roots() -> impl Iterator<Item = &'static str> {
    WALLET_W16_W20_S06_ROOTS
        .into_iter()
        .chain([
            WALLET_W16_W20_S07_ROOT,
            WALLET_W16_W20_S07_R2_ROOT,
            WALLET_W16_W20_S07_R3_ROOT,
            WALLET_W16_W20_S08_R1_ROOT,
            WALLET_W16_W20_S08_R2_ROOT,
            WALLET_W21_W27_S13_ROOT,
            WALLET_W21_W27_S13_R2_ROOT,
            WALLET_W21_W27_S13_R3_ROOT,
            WALLET_W21_W27_S16_MANAGED_ROOT,
            WALLET_W21_W27_S16_MANAGED_R2_ROOT,
            WALLET_GUI_S02_ROOT,
            WALLET_GUI_S02_R2_ROOT,
            WALLET_GUI_S02_R3_ROOT,
            WALLET_GUI_S03_R1_ROOT,
            WALLET_GUI_S04_R1_ROOT,
            WALLET_GUI_S05_R1_ROOT,
            WALLET_GUI_S05_R2_ROOT,
            WALLET_GUI_S05_R3_ROOT,
            WALLET_GUI_S07_R1_ROOT,
            WALLET_GUI_S07_R2_ROOT,
            WALLET_GUI_S07_R3_ROOT,
            WALLET_GUI_S18_R1_ROOT,
        ])
}
/// One fresh protected S01B fixture. The path selects routing DATA only;
/// original enrollment, native authority and service grants remain mandatory.
pub const WALLET_W04_W05_S01B_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec/.local/w04-w05-s01b-native";
pub const WALLET_W04_W05_S10_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec/.local/w10r1";
/// Fresh S07R1 enrollment-only setup route, with no retained campaign reuse.
pub const WALLET_W06_W10_S07R1_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w7r1";
/// Exact unfunded S10 setup-only routes, also consumed by standalone workers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalletW06S10Route {
    pub root: &'static str,
    pub owner: &'static str,
    pub restored: &'static str,
    pub protected_root: &'static str,
    pub profile: &'static str,
}
pub const WALLET_W06_W10_S10_ROUTES: [WalletW06S10Route; 2] = [
    WalletW06S10Route {
        root: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w10a",
        owner: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w10a/source/account",
        restored: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w10a/unused-restored",
        protected_root: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w10a/protected-worker",
        profile: "wallet-w06-w10-s10-a-local-v1",
    },
    WalletW06S10Route {
        root: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w10b",
        owner: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w10b/source/account",
        restored: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w10b/unused-restored",
        protected_root: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w10b/protected-worker",
        profile: "wallet-w06-w10-s10-b-local-v1",
    },
];
pub const WALLET_GUI_S11_ROOT: &str = "/run/user/1000/cec-tauri-s11-v2";
pub const WALLET_GUI_S25_ROOT: &str = "/run/user/1000/cec-t25";
pub const WALLET_GUI_S11_PROTECTED_WORKER_ROOT: &str =
    "/run/user/1000/cec-tauri-s11-v2/protected-worker";
pub const WALLET_GUI_S25_PROTECTED_WORKER_ROOT: &str =
    "/run/user/1000/cec-t25/protected-worker";

/// S11 has an owner-private tmpfs at its exact /run path. Namespace owners
/// separately require isolated tmpfs, PID and network. This check admits
/// only the ancestors made for that mount and no ambient runtime entries.
pub fn wallet_gui_s11_isolated_run_tree() -> bool {
    isolated_gui_run_tree(WALLET_GUI_S11_ROOT)
}

pub fn wallet_gui_s25_isolated_run_tree() -> bool {
    isolated_gui_run_tree(WALLET_GUI_S25_ROOT)
}

fn isolated_gui_run_tree(root: &str) -> bool {
    use std::path::Path;
    let root = Path::new(root);
    let mut child = root;
    for ancestor in root
        .ancestors()
        .skip(1)
        .take_while(|path| *path != Path::new("/"))
    {
        let Ok(mut entries) = std::fs::read_dir(ancestor) else {
            return false;
        };
        let Some(Ok(entry)) = entries.next() else {
            return false;
        };
        if entry.path() != child
            || !entry.file_type().is_ok_and(|kind| kind.is_dir())
            || entries.next().is_some()
        {
            return false;
        }
        child = ancestor;
    }
    true
}

pub const WALLET_W06_W10_S05B_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w5b1";
pub const WALLET_W06_W10_S06_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s1";
pub const WALLET_W06_W10_S06_R3_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s4";
pub const WALLET_W06_W10_S06_R2_ROOTS: [&str; 2] = [
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s2",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s3",
];
/// Closed W06 continuation routing DATA, shared with source-included workers.
/// Selecting a route never replaces current permit, pin, codec or writer checks.
#[derive(Clone, Copy)]
pub struct WalletW06Route {
    pub root: &'static str,
    pub owner: &'static str,
    pub restored: &'static str,
    pub protected_root: &'static str,
    pub profile: &'static str,
    pub authorization: &'static str,
    pub schema: &'static str,
    pub history_schema: &'static str,
    pub stale_schema: &'static str,
}
macro_rules! w06_route {
    ($revision:literal, $root:literal, $purpose:literal) => {
        WalletW06Route {
            root: $root,
            owner: concat!($root, "/a/vault/account"),
            restored: concat!($root, "/c/recovered"),
            protected_root: concat!($root, "/protected-worker"),
            profile: concat!("wallet-w06-w10-s06-", $revision, "-", $purpose, "-local-v1"),
            authorization: concat!(
                "cec-wallet-w06-w10-s06-",
                $revision,
                "-",
                $purpose,
                "-local-network-authorization-v1"
            ),
            schema: concat!(
                "cec-wallet-w06-w10-s06-",
                $revision,
                "-",
                $purpose,
                "-binding-v1"
            ),
            history_schema: concat!("cec-wallet-w06-w10-s06-", $revision, "-history-source-v1"),
            stale_schema: concat!(
                "cec-pndr-wallet-w06-s06-",
                $revision,
                "-",
                $purpose,
                "-stale-writer-request-v1"
            ),
        }
    };
}
pub const WALLET_W06_W10_S06_R4_ROUTES: [WalletW06Route; 3] = [
    w06_route!(
        "r4",
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s5",
        "primary"
    ),
    w06_route!(
        "r4",
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s6",
        "replacement"
    ),
    w06_route!(
        "r4",
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s7",
        "final"
    ),
];
pub const WALLET_W06_W10_S06_R5_ROUTES: [WalletW06Route; 3] = [
    w06_route!(
        "r5",
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s8",
        "primary"
    ),
    w06_route!(
        "r5",
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s9",
        "replacement"
    ),
    w06_route!(
        "r5",
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s10",
        "final"
    ),
];
/// Closed S09 DATA routes, also compiled by standalone coordinator/providers.
/// Selecting one does not grant setup replacement, signing or writer authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalletW06S09Route {
    pub root: &'static str,
    pub owner: &'static str,
    pub restored: &'static str,
    pub import_root: &'static str,
    pub return_root: &'static str,
    pub protected_root: &'static str,
    pub profile: &'static str,
    pub authorization: &'static str,
    pub schema: &'static str,
    pub history_schema: &'static str,
    pub stale_schema: &'static str,
}
macro_rules! w06_s09_route {
    ($root:literal, $purpose:literal) => {
        WalletW06S09Route {
            root: $root,
            owner: concat!($root, "/a/vault/account"),
            restored: concat!($root, "/c/owner"),
            import_root: concat!($root, "/b/shared"),
            return_root: concat!($root, "/c/shared"),
            protected_root: concat!($root, "/protected-worker"),
            profile: concat!("wallet-w06-w10-s09-", $purpose, "-local-v1"),
            authorization: concat!(
                "cec-wallet-w06-w10-s09-",
                $purpose,
                "-local-network-authorization-v1"
            ),
            schema: concat!("cec-wallet-w06-w10-s09-", $purpose, "-binding-v1"),
            history_schema: concat!("cec-wallet-w06-w10-s09-", $purpose, "-history-source-v1"),
            stale_schema: concat!(
                "cec-pndr-wallet-w06-w10-s09-",
                $purpose,
                "-stale-writer-request-v1"
            ),
        }
    };
}
pub const WALLET_W06_W10_S09_ROUTES: [WalletW06S09Route; 5] = [
    w06_s09_route!(
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w9c1",
        "primary"
    ),
    w06_s09_route!(
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w9c2",
        "replacement"
    ),
    w06_s09_route!(
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w9c3",
        "final"
    ),
    w06_s09_route!(
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w9r2a",
        "r2-primary"
    ),
    w06_s09_route!(
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w9r2b",
        "r2-replacement"
    ),
];
pub const WALLET_W06_W10_S09_R2_ROUTES: [WalletW06S09Route; 2] =
    [WALLET_W06_W10_S09_ROUTES[3], WALLET_W06_W10_S09_ROUTES[4]];
/// Exact current S09 operation directory. This DATA predicate does not
/// authenticate operation enrollment or provider currentness.
pub fn wallet_w06_s09_shared_destination(path: &std::path::Path) -> Option<WalletW06S09Route> {
    use std::path::{Component, Path, PathBuf};
    if !path.is_absolute()
        || path.components().collect::<PathBuf>().as_os_str() != path.as_os_str()
        || path
            .components()
            .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
    {
        return None;
    }
    WALLET_W06_W10_S09_ROUTES.into_iter().find(|route| {
        [route.import_root, route.return_root]
            .into_iter()
            .any(|base| {
                path.parent().map(Path::as_os_str) == Path::new(base).parent().map(Path::as_os_str)
                    && path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| {
                            name.strip_prefix("shared-").is_some_and(|operation| {
                                operation.len() == 64
                                    && operation.bytes().all(|byte| {
                                        byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
                                    })
                                    && operation.bytes().any(|byte| byte != b'0')
                            })
                        })
            })
    })
}
pub const WALLET_W04_W05_S09_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec/.local/w09r3";
pub const WALLET_W04_W05_S08_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec/.local/w08r6";
/// Finite W03 S03 native account integration scopes; no wildcard enrollment.
pub const WALLET_W03_S03_ROOTS: [&str; 2] = [
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec/.local/w03-s03/r1",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec/.local/w03-s03/r2",
];
/// One authorized fresh W03 S08 independent-wallet replacement case.
pub const WALLET_W03_S08_ROOTS: [&str; 1] =
    ["/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec/.local/w03-s08/r1"];
/// Finite fresh W03 S07 selected-account recovery scopes.
pub const WALLET_W03_S07_ROOTS: [&str; 2] = [
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec/.local/w03-s07/r1",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec/.local/w03-s07/r2",
];
/// Finite fresh W03 S05 observer fixture scopes; no reuse or wildcard routing.
pub const WALLET_W03_S05_ROOTS: [&str; 2] = [
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec/.local/w03-s05/r1",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec/.local/w03-s05/r2",
];
/// Independently authorized CEC-VIEW S03 attempts; no retained DPoS state reuse.
pub const VIEW_S03_ROOTS: [&str; 2] = [
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/viewing-keys/cec/.local/view-s03/r1",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/viewing-keys/cec/.local/view-s03/r2",
];
/// Independently authorized S04 signed-history fixtures; no retained state reuse.
pub const VIEW_S04_ROOTS: [&str; 2] = [
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/viewing-keys/cec/.local/view-s04/r1",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/viewing-keys/cec/.local/view-s04/r2",
];
/// Independently authorized S07 integrated attempts; no retained state reuse.
pub const VIEW_S07_ROOTS: [&str; 2] = [
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/viewing-keys/cec/.local/view-s07/r1",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/viewing-keys/cec/.local/view-s07/r2",
];
/// One explicitly selected fresh S05 local pair; no retry or preflight ladder.
pub const SWAPS_S05_ROOTS: [&str; 1] =
    ["/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S05/r1"];
/// One fresh S06 ETH pair; no old retry or supplement is admitted.
pub const SWAPS_S06_ROOTS: [&str; 1] =
    ["/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S06/r3"];
/// Two named S18 routes; adding a route conveys no run or financial authority.
pub const SWAPS_S18_ROOTS: [&str; 2] = [
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S18-P2/r2",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S18-P2/r3",
];
pub const W21_S09_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/w21-swap/s09-v1";
pub const GUI_S09_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/gui-s09/r1";
pub const SWAPS_S09_ROOTS: [&str; 3] = [
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S09-P2/r1",
    W21_S09_ROOT,
    GUI_S09_ROOT,
];
pub const SWAPS_S07_ROOTS: [&str; 1] =
    ["/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S07/r1"];
/// One fresh funded monitoring/recovery fixture; historical allowances are not reused.
pub const SWAPS_S08_ROOTS: [&str; 1] =
    ["/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S08/r2"];
pub const SWAPS_S04_ROOTS: [&str; 18] = [
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r1",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/p1",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r2",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r3",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r4",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r5",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r6",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r7",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r8",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r9",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r10",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r11",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r12",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r13",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r14",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r15",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r16",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r17",
];
const NAM_S12_ROOTS: [&str; 2] = [
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S12/run-01",
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S12/preflight-04",
];

type Id = [u8; 32];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Bounds,
    Encoding,
    Context,
    Signature,
    Funding,
}
type Result<T> = std::result::Result<T, Error>;
#[derive(Clone, Copy)]
pub struct AuthoritySummary {
    pub origin: u64,
    pub max_funded_until: u64,
    pub prepaid: [u64; 2],
}
fn need(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::Context) }
}
fn sha(b: &[u8]) -> Id {
    Sha256::digest(b).into()
}
struct R<'a> {
    b: &'a [u8],
    i: usize,
}
impl<'a> R<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, i: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let e = self.i.checked_add(n).ok_or(Error::Bounds)?;
        let b = self.b.get(self.i..e).ok_or(Error::Encoding)?;
        self.i = e;
        Ok(b)
    }
    fn id(&mut self) -> Result<Id> {
        self.take(32)?.try_into().map_err(|_| Error::Encoding)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().map_err(|_| Error::Encoding)?,
        ))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| Error::Encoding)?,
        ))
    }
    fn blob(&mut self, cap: usize) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        if n > cap {
            return Err(Error::Bounds);
        }
        self.take(n)
    }
    fn tag(&mut self, t: &[u8]) -> Result<()> {
        need(self.take(t.len())? == t)
    }
    fn end(&self) -> Result<()> {
        need(self.i == self.b.len())
    }
}
fn sig(key: Id, prefix: &[u8], kind: u8, raw: &[u8], body: usize) -> Result<()> {
    if raw.len() != body + 64 {
        return Err(Error::Bounds);
    }
    let key = VerifyingKey::from_bytes(&key).map_err(|_| Error::Signature)?;
    if key.is_weak()
        || key.to_edwards().compress().to_bytes() != key.to_bytes()
        || !key.to_edwards().is_torsion_free()
    {
        return Err(Error::Signature);
    }
    let mut m = prefix.to_vec();
    m.push(kind);
    m.extend((body as u32).to_be_bytes());
    m.extend(&raw[..body]);
    let signature = Signature::from_slice(&raw[body..]).map_err(|_| Error::Signature)?;
    key.verify_strict(&m, &signature)
        .map_err(|_| Error::Signature)
}
fn hash_typed(prefix: &[u8], kind: u8, raw: &[u8]) -> Id {
    let mut b = prefix.to_vec();
    b.push(kind);
    b.extend((raw.len() as u32).to_be_bytes());
    b.extend(raw);
    sha(&b)
}
fn service(key: Id) -> Id {
    let mut b = b"CEC-PNDR-S09-SERVICE\x01".to_vec();
    b.extend(key);
    sha(&b)
}
#[derive(Clone, Copy)]
struct Domain {
    service: Id,
    key: Id,
    enrollment: Id,
}
struct Pair {
    original: [u8; 160],
    domains: [Domain; 2],
}
fn pair(raw: &[u8], expected_capacity: Id) -> Result<Pair> {
    need(expected_capacity == L::identity() || expected_capacity == DposI5Local::identity())?;
    let mut r = R::new(raw);
    r.tag(if expected_capacity == DposI5Local::identity() {
        b"PNDRPUBP\x04"
    } else {
        b"PNDRPUBP\x03"
    })?;
    need(r.id()? == expected_capacity)?;
    let original = r.take(160)?.try_into().map_err(|_| Error::Encoding)?;
    let mut domain = || -> Result<Domain> {
        Ok(Domain {
            service: r.id()?,
            key: r.id()?,
            enrollment: r.id()?,
        })
    };
    let domains = [domain()?, domain()?];
    r.end()?;
    need(domains[0].key != domains[1].key && domains[0].service != domains[1].service)?;
    for d in domains {
        need(service(d.key) == d.service && d.enrollment != [0; 32])?;
    }
    Ok(Pair { original, domains })
}
struct Cat<'a> {
    capacity: Id,
    network: Id,
    key: Id,
    namespace: Id,
    catalog: Id,
    config: Id,
    account: Id,
    policy: Id,
    max: u64,
    generation: u64,
    discover: &'a [u8],
    read: &'a [u8],
}
fn cap<'a>(raw: &'a [u8], c: &Cat<'_>, right: u8) -> Result<&'a [u8]> {
    let tag: &[u8] = if c.capacity == DposI5Local::identity() {
        b"PNDRS09C\x04"
    } else {
        b"PNDRS09C\x03"
    };
    need(raw.len() == 226 && raw.starts_with(tag))?;
    sig(c.key, b"CEC-PNDR-S09-AUTH\x01", 1, raw, 162)?;
    let mut r = R::new(&raw[9..162]);
    need(r.id()? == c.network && r.id()? == service(c.key) && r.id()? == c.namespace)?;
    r.id()?;
    need(r.byte()? == right)?;
    let object = r.u32()?;
    let bytes = r.u64()?;
    let objects = r.u32()?;
    let generation = r.u64()?;
    r.end()?;
    need(
        object > 0
            && object as usize <= L::MAX_OBJECT_BYTES
            && bytes > 0
            && bytes <= L::NAMESPACE_BYTES
            && objects > 0
            && objects <= L::NAMESPACE_OBJECTS
            && generation == c.generation,
    )?;
    Ok(raw)
}
fn catalog<'a>(r: &mut R<'a>, d: Domain, network: Id, capacity: Id) -> Result<Cat<'a>> {
    let c = Cat {
        capacity,
        network: r.id()?,
        key: r.id()?,
        namespace: r.id()?,
        catalog: r.id()?,
        config: r.id()?,
        account: r.id()?,
        policy: r.id()?,
        max: r.u64()?,
        generation: r.u64()?,
        discover: r.take(243)?,
        read: r.take(226)?,
    };
    need(
        c.network == network
            && c.key == d.key
            && c.generation == 1
            && c.max > 0
            && c.max <= L::MAX_CATALOG_EVENTS as u64,
    )?;
    cap(c.read, &c, 2)?;
    need(c.discover.starts_with(b"PNDRS11C\x01"))?;
    sig(c.key, b"CEC-PNDR-S11-AUTH\x01", 1, c.discover, 179)?;
    let mut p = R::new(&c.discover[9..179]);
    need(
        p.id()? == network
            && p.id()? == d.service
            && p.id()? == c.namespace
            && p.id()? == c.catalog,
    )?;
    p.id()?;
    need(p.u64()? == 1 && p.byte()? == 1)?;
    let page = p.byte()?;
    need(page > 0 && page <= 8)?;
    p.end()?;
    Ok(c)
}
fn permission(raw: &[u8], c: &Cat<'_>) -> Result<()> {
    need(raw.len() == 338 && raw.starts_with(b"PNDRS10C\x01"))?;
    sig(c.key, b"CEC-PNDR-S10-AUTH\x01", 1, raw, 274)?;
    let mut r = R::new(&raw[9..274]);
    need(r.id()? == c.network && r.id()? == service(c.key) && r.id()? == c.namespace)?;
    r.id()?;
    need(r.id()? == c.account && r.id()? == c.policy)?;
    r.id()?;
    let set = r.id()?;
    need(r.u64()? == 1)?;
    let right = r.byte()?;
    need(matches!(right, 1..=3) && (right == 3 || set == [0; 32]))?;
    r.end()
}
fn reference(r: &mut R<'_>, c: &Cat<'_>, failure: Id) -> Result<()> {
    need(
        r.id()? == c.network
            && r.id()? == service(c.key)
            && r.id()? == c.key
            && r.id()? == failure
            && r.id()? == c.namespace
            && r.id()? == c.account
            && r.id()? == c.policy
            && r.id()? == c.catalog
            && r.id()? == c.config
            && r.u64()? == c.max,
    )
}
fn journal_cap(raw: &[u8], c: &Cat<'_>, enrolled: &[u8], right: u8) -> Result<()> {
    need(raw.len() == 370 && raw.starts_with(b"PNDRJ12C\x01"))?;
    sig(c.key, b"CEC-PNDR-S12E-AUTH\x01", 1, raw, 306)?;
    let mut r = R::new(&raw[9..306]);
    need(
        r.id()? == c.network
            && r.id()? == service(c.key)
            && r.id()? == c.namespace
            && r.id()? == c.account
            && r.id()? == c.policy,
    )?;
    need(r.take(64)? == &enrolled[9 + 6 * 32..9 + 8 * 32])?;
    let grant = r.id()?;
    let session = r.id()?;
    let generation = r.u64()?;
    need(r.byte()? == right)?;
    r.end()?;
    let index = match right {
        2 => 9,
        1 => 10,
        3 => 11,
        _ => return Err(Error::Context),
    };
    need(grant.as_slice() == &enrolled[9 + index * 32..9 + (index + 1) * 32])?;
    if right == 2 {
        need(session.as_slice() == &enrolled[9 + 8 * 32..9 + 9 * 32] && generation == 1)
    } else {
        need(session == [0; 32] && generation == 0)
    }
}
/// Checked tariff-derived signed policy vector, shared by all independent readers.
pub fn policy_numbers(origin: u64) -> Result<[u64; 16]> {
    if origin == 0 {
        return Err(Error::Funding);
    }
    let maximum = origin
        .checked_add(L::FUNDED_SECONDS)
        .ok_or(Error::Funding)?;
    let members = L::MAX_MEMBERS as u64;
    let sets = L::MAX_SETS as u64;
    let completion_objects = L::COMPLETION_OBJECTS;
    let completion_bytes = L::COMPLETION_BYTES;
    let units = sets
        .checked_add(2 * members)
        .and_then(|n| n.checked_add(L::PROTECTED_BYTES.div_ceil(1024)))
        .ok_or(Error::Funding)?;
    let protection = units.checked_mul(L::FUNDED_SECONDS).ok_or(Error::Funding)?;
    let publication = (1
        + (L::MAX_STATEMENT_BYTES as u64).div_ceil(1024)
        + 2 * members
        + L::PROTECTED_BYTES.div_ceil(1024))
    .checked_mul(L::MAX_PUBLICATIONS as u64)
    .ok_or(Error::Funding)?;
    let completion = (2 * completion_objects + completion_bytes.div_ceil(1024))
        .checked_mul(L::FUNDED_SECONDS)
        .ok_or(Error::Funding)?;
    let total = protection
        .checked_add(publication)
        .and_then(|n| n.checked_add(completion))
        .ok_or(Error::Funding)?;
    let prepaid = total.checked_add(total.div_ceil(4)).ok_or(Error::Funding)?;
    Ok([
        1,
        prepaid,
        maximum
            .checked_sub(L::COMPLETION_SECONDS)
            .ok_or(Error::Funding)?,
        maximum,
        L::COMPLETION_SECONDS,
        40,
        8,
        8 * L::MAX_OBJECT_BYTES as u64,
        members,
        sets,
        members,
        L::PROTECTED_BYTES,
        L::COMPLETION_RECORDS as u64,
        completion_objects,
        completion_bytes,
        1,
    ])
}
/// Original-only recovery DATA. The projection excludes the live WRITER
/// capability; the original authenticated kit separately binds this enrollment.
pub struct S30ArchiveConfig<'a> {
    pub base: &'a [u8],
    pub enrollment: &'a [u8],
    pub read: &'a [u8],
    pub recovery: &'a [u8],
}
fn enrollment_context<'a>(enrolled: &'a [u8]) -> Result<Cat<'a>> {
    need(enrolled.len() == 444 && enrolled.starts_with(b"PNDRJ12I\x01"))?;
    let mut r = R::new(&enrolled[9..]);
    let network = r.id()?;
    let actual_service = r.id()?;
    let key = r.id()?;
    need(actual_service == service(key))?;
    Ok(Cat {
        capacity: L::identity(),
        network,
        key,
        namespace: r.id()?,
        account: r.id()?,
        policy: r.id()?,
        catalog: [0; 32],
        config: [0; 32],
        max: 0,
        generation: 1,
        discover: &[],
        read: &[],
    })
}
fn config_enrollment(base: &[u8], enrolled: &[u8], c: &Cat<'_>) -> Result<()> {
    need(enrolled.starts_with(b"PNDRJ12I\x01") && enrolled.len() == 444)?;
    let mut er = R::new(&enrolled[9..]);
    need(
        er.id()? == c.network
            && er.id()? == service(c.key)
            && er.id()? == c.key
            && er.id()? == c.namespace
            && er.id()? == c.account
            && er.id()? == c.policy,
    )?;
    let lane = er.id()?;
    let mut binding = if c.capacity == DposI5Local::identity() {
        b"CEC-PNDR-DPOS-I5-LOCAL-SERVICE-CONFIG-v1\0".to_vec()
    } else {
        b"CEC-PNDR-S28-LOCAL-SERVICE-CONFIG-v1\0".to_vec()
    };
    binding.extend(c.capacity);
    for id in [c.namespace, c.account, c.policy, lane] {
        binding.extend(id);
    }
    let mut h = Sha256::new();
    h.update(b"CEC-PNDR-PUBLICATION-v1\0");
    h.update((binding.len() as u64).to_be_bytes());
    h.update(binding);
    need(er.id()?.as_slice() == h.finalize().as_slice())?;
    er.take(5 * 32)?;
    need(er.u64()? == 1 && er.take(3)? == [8, 8, 4] && er.u64()? == 131072)?;
    er.end()?;
    need(
        hash_typed(b"CEC-PNDR-S12E-HASH\x01", 3, base).as_slice()
            == &enrolled[9 + 12 * 32..9 + 13 * 32],
    )?;
    Ok(())
}
// Independently extract the exact public base fields, then run the same
// current S28 policy, namespace and signed grant checks used by original configs.
fn projected_base(base: &[u8], enrolled: &[u8]) -> Result<()> {
    projected_base_for_capacity(base, enrolled, L::identity(), 3)
}
fn projected_base_for_capacity(
    base: &[u8],
    enrolled: &[u8],
    capacity: Id,
    put_count: usize,
) -> Result<()> {
    need(capacity == L::identity() || capacity == DposI5Local::identity())?;
    let mut c = enrollment_context(enrolled)?;
    c.capacity = capacity;
    let mut r = R::new(base);
    r.tag(b"PNDRS11N\x01")?;
    let namespace = r.blob(8192)?;
    let funding = r.blob(8192)?;
    let cat = r.blob(8192)?;
    r.end()?;
    let mut namespace = R::new(namespace);
    namespace.tag(if capacity == DposI5Local::identity() {
        b"PNDRS09N\x04"
    } else {
        b"PNDRS09N\x03"
    })?;
    namespace.take(4 * 32 + 4 + 8)?;
    need(namespace.byte()? as usize == put_count + 1)?;
    let mut puts = Vec::with_capacity(put_count);
    for _ in 0..put_count {
        puts.push(namespace.take(226)?);
    }
    c.read = namespace.take(226)?;
    namespace.end()?;
    let mut funding = R::new(funding);
    funding.tag(if capacity == DposI5Local::identity() {
        b"PNDRS10F\x05"
    } else {
        b"PNDRS10F\x04"
    })?;
    funding.take(3 * 32 + 16 * 8)?;
    let count = funding.byte()? as usize;
    need((3..=8).contains(&count))?;
    let mut funded = Vec::with_capacity(count);
    for _ in 0..count {
        funded.push(funding.take(338)?);
    }
    funding.end()?;
    let mut cat = R::new(cat);
    cat.tag(b"PNDRS11F\x01")?;
    c.catalog = cat.id()?;
    c.max = cat.u64()?;
    cat.u64()?;
    c.discover = cat.take(243)?;
    cat.end()?;
    // The base extractor supplies DATA; verify its own signed catalog and read
    // controls before using them as the expected fields in the shared parser.
    cap(c.read, &c, 2)?;
    sig(c.key, b"CEC-PNDR-S11-AUTH\x01", 1, c.discover, 179)?;
    let mut discover = R::new(c.discover);
    discover.tag(b"PNDRS11C\x01")?;
    need(
        discover.id()? == c.network
            && discover.id()? == service(c.key)
            && discover.id()? == c.namespace
            && discover.id()? == c.catalog,
    )?;
    discover.id()?;
    need(discover.u64()? == 1 && discover.byte()? == 1)?;
    let page = discover.byte()?;
    need(page > 0 && page <= 8)?;
    discover.take(64)?;
    discover.end()?;
    config_base(base, &c, &puts, &funded)?;
    Ok(())
}
/// Read the exact current recovery projection. Authenticity of the original
/// enrollment is established by its independent original-kit membership check.
pub fn parse_s30_archive_config(raw: &[u8]) -> Result<S30ArchiveConfig<'_>> {
    need(raw.len() <= 16384)?;
    let mut r = R::new(raw);
    r.tag(b"PNDRS30CF1")?;
    let base = r.blob(8192)?;
    let enrollment = r.take(444)?;
    let read = r.take(370)?;
    let recovery = r.take(370)?;
    r.end()?;
    let context = enrollment_context(enrollment)?;
    config_enrollment(base, enrollment, &context)?;
    projected_base(base, enrollment)?;
    journal_cap(read, &context, enrollment, 1)?;
    journal_cap(recovery, &context, enrollment, 3)?;
    Ok(S30ArchiveConfig {
        base,
        enrollment,
        read,
        recovery,
    })
}
/// Strip only the live WRITER capability from an exact reviewed current config.
/// Unknown or seed-bearing containers fail their exact layout/EOF checks.
pub fn project_s30_archive_config(raw: &[u8]) -> Result<Vec<u8>> {
    need(raw.len() <= 16384)?;
    let mut r = R::new(raw);
    r.tag(b"PNDRJ12F\x01")?;
    let base = r.blob(8192)?;
    let journal = r.blob(16384)?;
    r.end()?;
    need(journal.len() == 444 + 3 * 370)?;
    let enrollment = &journal[..444];
    let context = enrollment_context(enrollment)?;
    config_enrollment(base, enrollment, &context)?;
    projected_base(base, enrollment)?;
    for (index, right) in [2, 1, 3].into_iter().enumerate() {
        journal_cap(
            &journal[444 + index * 370..444 + (index + 1) * 370],
            &context,
            enrollment,
            right,
        )?;
    }
    let mut out = b"PNDRS30CF1".to_vec();
    out.extend((base.len() as u32).to_be_bytes());
    out.extend(base);
    out.extend(enrollment);
    out.extend(&journal[444 + 370..]);
    parse_s30_archive_config(&out)?;
    Ok(out)
}
/// Custody-bound expectations retained at the validated acquisition boundary.
/// In particular `evidence_digest` is loaded from an authenticated protected
/// record, never learned from the untrusted evidence being verified. The digest
/// retains the full-config/WRITER validation fact after rights attenuation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReceiverEndpointExpectations {
    pub original: [u8; 160],
    pub original_kit_digest: Id,
    pub enrollment_digest: Id,
    pub evidence_digest: Id,
}
/// Borrowed private evidence. None of these bytes installs an endpoint route or
/// grants mutable writer authority. READ/RECOVERY and bounded object grants are
/// bearer rights, so this representation deliberately does not implement Debug.
pub struct ReceiverEndpointEvidence<'a> {
    pub enrollment: &'a [u8],
    pub original_kit: &'a [u8],
    pub configs: [&'a [u8]; 2],
    pub own_receive_enrollment: &'a [u8],
    pub own_receive_configs: [&'a [u8]; 2],
}
const RECEIVER_EVIDENCE_MAX: usize = 65536;
fn parse_dpos_receiver_config(raw: &[u8]) -> Result<S30ArchiveConfig<'_>> {
    need(raw.len() <= 16384)?;
    let mut r = R::new(raw);
    r.tag(b"PNDRW09CF1")?;
    let base = r.blob(8192)?;
    let enrollment = r.take(444)?;
    let read = r.take(370)?;
    let recovery = r.take(370)?;
    r.end()?;
    let mut context = enrollment_context(enrollment)?;
    context.capacity = DposI5Local::identity();
    config_enrollment(base, enrollment, &context)?;
    projected_base_for_capacity(base, enrollment, context.capacity, 3)?;
    journal_cap(read, &context, enrollment, 1)?;
    journal_cap(recovery, &context, enrollment, 3)?;
    Ok(S30ArchiveConfig {
        base,
        enrollment,
        read,
        recovery,
    })
}
fn project_dpos_receiver_config(raw: &[u8]) -> Result<Vec<u8>> {
    need(raw.len() <= 16384)?;
    let mut r = R::new(raw);
    r.tag(b"PNDRJ12F\x01")?;
    let base = r.blob(8192)?;
    let journal = r.blob(16384)?;
    r.end()?;
    need(journal.len() == 444 + 3 * 370)?;
    let enrollment = &journal[..444];
    let mut context = enrollment_context(enrollment)?;
    context.capacity = DposI5Local::identity();
    config_enrollment(base, enrollment, &context)?;
    projected_base_for_capacity(base, enrollment, context.capacity, 3)?;
    for (index, right) in [2, 1, 3].into_iter().enumerate() {
        journal_cap(
            &journal[444 + index * 370..444 + (index + 1) * 370],
            &context,
            enrollment,
            right,
        )?;
    }
    let mut out = b"PNDRW09CF1".to_vec();
    out.extend((base.len() as u32).to_be_bytes());
    out.extend(base);
    out.extend(enrollment);
    out.extend(&journal[444 + 370..]);
    parse_dpos_receiver_config(&out)?;
    Ok(out)
}
/// Own-receive projection carries only scoped journal READ, in addition to the
/// one-PUT delivery base and original enrollment. No writer or recovery right.
pub struct ReceiverReceiveConfig<'a> {
    pub base: &'a [u8],
    pub enrollment: &'a [u8],
    pub read: &'a [u8],
}
fn receive_context<'a>(base: &'a [u8], enrollment: &'a [u8]) -> Result<Cat<'a>> {
    let mut context = enrollment_context(enrollment)?;
    context.capacity = DposI5Local::identity();
    let mut r = R::new(base);
    r.tag(b"PNDRS11N\x01")?;
    let namespace = r.blob(8192)?;
    r.blob(8192)?;
    let catalog = r.blob(8192)?;
    r.end()?;
    need(namespace.len() >= 226)?;
    context.read = &namespace[namespace.len() - 226..];
    let mut catalog = R::new(catalog);
    catalog.tag(b"PNDRS11F\x01")?;
    context.catalog = catalog.id()?;
    context.max = catalog.u64()?;
    catalog.u64()?;
    context.discover = catalog.take(243)?;
    catalog.end()?;
    Ok(context)
}
// Match the existing funded-service reader's distinct-grant, stage and complete
// right-set obligations. The own-receive namespace has exactly one PUT stage.
fn receive_funding_links(base: &[u8], c: &Cat<'_>) -> Result<()> {
    let mut r = R::new(base);
    r.tag(b"PNDRS11N\x01")?;
    let namespace = r.blob(8192)?;
    let funding = r.blob(8192)?;
    r.blob(8192)?;
    r.end()?;
    let mut namespace = R::new(namespace);
    namespace.tag(b"PNDRS09N\x04")?;
    namespace.take(4 * 32 + 4 + 8)?;
    need(namespace.byte()? == 2)?;
    let put = namespace.take(226)?;
    cap(put, c, 1)?;
    let put_id: Id = put[9 + 3 * 32..9 + 4 * 32]
        .try_into()
        .map_err(|_| Error::Encoding)?;
    namespace.take(226)?;
    namespace.end()?;
    let mut funding = R::new(funding);
    funding.tag(b"PNDRS10F\x05")?;
    funding.take(3 * 32 + 16 * 8)?;
    need(funding.byte()? == 3)?;
    let mut ids = std::collections::BTreeSet::new();
    let mut rights = std::collections::BTreeSet::new();
    for _ in 0..3 {
        let raw = funding.take(338)?;
        permission(raw, c)?;
        let mut grant = R::new(&raw[9..274]);
        grant.take(3 * 32)?;
        let id = grant.id()?;
        grant.take(2 * 32)?;
        let stage = grant.id()?;
        grant.id()?;
        need(grant.u64()? == 1)?;
        let right = grant.byte()?;
        grant.end()?;
        need(ids.insert(id) && stage == put_id && (right != 1 || id == stage))?;
        rights.insert(right);
    }
    funding.end()?;
    need(rights == std::collections::BTreeSet::from([1, 2, 3]))
}
/// Bounded DATA parser; use only after the enclosing evidence's independent
/// custody expectations have been checked for authority.
pub fn parse_dpos_receiver_receive_config(raw: &[u8]) -> Result<ReceiverReceiveConfig<'_>> {
    need(raw.len() <= 16384)?;
    let mut r = R::new(raw);
    r.tag(b"PNDRW09RF1")?;
    let base = r.blob(8192)?;
    let enrollment = r.take(444)?;
    let read = r.take(370)?;
    r.end()?;
    let context = receive_context(base, enrollment)?;
    config_enrollment(base, enrollment, &context)?;
    projected_base_for_capacity(base, enrollment, context.capacity, 1)?;
    receive_funding_links(base, &context)?;
    journal_cap(read, &context, enrollment, 1)?;
    Ok(ReceiverReceiveConfig {
        base,
        enrollment,
        read,
    })
}
fn project_dpos_receiver_receive_config(raw: &[u8]) -> Result<Vec<u8>> {
    need(raw.len() <= 16384)?;
    let mut r = R::new(raw);
    r.tag(b"PNDRJ12F\x01")?;
    let base = r.blob(8192)?;
    let journal = r.blob(16384)?;
    r.end()?;
    need(journal.len() == 444 + 3 * 370)?;
    let context = receive_context(base, &journal[..444])?;
    config_enrollment(base, &journal[..444], &context)?;
    projected_base_for_capacity(base, &journal[..444], context.capacity, 1)?;
    receive_funding_links(base, &context)?;
    for (index, right) in [2, 1, 3].into_iter().enumerate() {
        journal_cap(
            &journal[444 + index * 370..444 + (index + 1) * 370],
            &context,
            &journal[..444],
            right,
        )?;
    }
    let mut out = b"PNDRW09RF1".to_vec();
    out.extend((base.len() as u32).to_be_bytes());
    out.extend(base);
    out.extend(&journal[..444]);
    out.extend(&journal[444 + 370..444 + 2 * 370]);
    parse_dpos_receiver_receive_config(&out)?;
    Ok(out)
}
fn verify_dpos_own_receive_authority(
    original: &[u8; 160],
    main_enrollment: &[u8],
    own_enrollment: &[u8],
    configs: [&[u8]; 2],
    projected: bool,
) -> Result<()> {
    need(main_enrollment.len() <= 16384 && own_enrollment.len() <= 16384)?;
    let capacity = DposI5Local::identity();
    let mut main = R::new(main_enrollment);
    main.tag(b"PNDRS17EN\x01")?;
    let sender_bytes = main.blob(4096)?;
    let sender = pair(sender_bytes, capacity)?;
    pair(main.blob(4096)?, capacity)?;
    need(sender.original == *original)?;
    let mut sender_refs = Vec::with_capacity(2);
    let mut namespaces = std::collections::BTreeSet::new();
    for _ in 0..2 {
        main.take(9 * 32 + 8)?;
        let reference = main.take(9 * 32 + 8)?;
        namespaces.insert(reference[4 * 32..5 * 32].to_vec());
        sender_refs.push(reference);
    }
    main.end()?;
    need(namespaces.len() == 2)?;
    let mut own = R::new(own_enrollment);
    own.tag(b"PNDRS17EN\x01")?;
    need(own.blob(4096)? == sender_bytes)?;
    let receiving = pair(own.blob(4096)?, capacity)?;
    need(receiving.original == sender.original)?;
    let mut enrollments = std::collections::BTreeSet::new();
    for domain in sender.domains {
        enrollments.insert(domain.enrollment);
    }
    for domain in 0..2 {
        let own_reference = own.take(9 * 32 + 8)?;
        need(own.take(9 * 32 + 8)? == sender_refs[domain])?;
        let failure: Id = sender_refs[domain][3 * 32..4 * 32]
            .try_into()
            .map_err(|_| Error::Encoding)?;
        let receiving_domain = receiving.domains[domain];
        need(
            receiving_domain.service == sender.domains[domain].service
                && receiving_domain.key == sender.domains[domain].key
                && enrollments.insert(receiving_domain.enrollment),
        )?;
        let (base, enrolled, read) = if projected {
            let config = parse_dpos_receiver_receive_config(configs[domain])?;
            (config.base, config.enrollment, config.read)
        } else {
            let mut r = R::new(configs[domain]);
            need(configs[domain].len() <= 16384)?;
            r.tag(b"PNDRJ12F\x01")?;
            let base = r.blob(8192)?;
            let journal = r.blob(16384)?;
            r.end()?;
            need(journal.len() == 444 + 3 * 370)?;
            (base, &journal[..444], &journal[444 + 370..444 + 2 * 370])
        };
        let mut context = receive_context(base, enrolled)?;
        need(
            context.network == original[..32]
                && context.key == receiving_domain.key
                && hash_typed(b"CEC-PNDR-S12E-HASH\x01", 1, enrolled)
                    == receiving_domain.enrollment
                && namespaces.insert(context.namespace.to_vec()),
        )?;
        context.config = if projected {
            own_reference[8 * 32..9 * 32]
                .try_into()
                .map_err(|_| Error::Encoding)?
        } else {
            sha(configs[domain])
        };
        reference(&mut R::new(own_reference), &context, failure)?;
        config_enrollment(base, enrolled, &context)?;
        projected_base_for_capacity(base, enrolled, capacity, 1)?;
        receive_funding_links(base, &context)?;
        journal_cap(read, &context, enrolled, 1)?;
        if !projected {
            // The reduced bytes retain only READ. Check original WRITER and
            // RECOVERY at acquisition before custody pins the projected digest.
            project_dpos_receiver_receive_config(configs[domain])?;
        }
    }
    own.end()
}

/// Parse bounded DATA only. Authority requires the independent protected
/// expectations and `verify_dpos_receiver_endpoint_evidence` below.
pub fn parse_dpos_receiver_endpoint_evidence(raw: &[u8]) -> Result<ReceiverEndpointEvidence<'_>> {
    need(raw.len() <= RECEIVER_EVIDENCE_MAX)?;
    let mut r = R::new(raw);
    r.tag(b"PNDRW09EV1")?;
    need(r.id()? == DposI5Local::identity())?;
    let enrollment = r.blob(16384)?;
    let original_kit = r.blob(16384)?;
    let configs = [r.blob(16384)?, r.blob(16384)?];
    let own_receive_enrollment = r.blob(16384)?;
    let own_receive_configs = [r.blob(16384)?, r.blob(16384)?];
    r.end()?;
    // Exact allowlisted containers reject trailing seeds, a third grant, and
    // historical S30 projections before any provider use.
    for config in configs {
        parse_dpos_receiver_config(config)?;
    }
    for config in own_receive_configs {
        parse_dpos_receiver_receive_config(config)?;
    }
    Ok(ReceiverEndpointEvidence {
        enrollment,
        original_kit,
        configs,
        own_receive_enrollment,
        own_receive_configs,
    })
}
/// Native acquisition from reviewed service inputs. First prove the complete
/// original authority, including SHA256 of each full config and its original
/// WRITER signature; only then remove WRITER bytes. The caller MUST atomically
/// protect SHA256(result), original, kit and enrollment digests in its selected
/// custody record before advertising this adjunct as recoverable.
pub fn project_dpos_receiver_endpoint_evidence(
    original: &[u8; 160],
    enrollment: &[u8],
    original_kit: &[u8],
    configs: [&[u8]; 2],
    own_receive_enrollment: &[u8],
    own_receive_configs: [&[u8]; 2],
) -> Result<Vec<u8>> {
    verify_local_archive_authority(
        original,
        enrollment,
        original_kit,
        configs,
        DposI5Local::identity(),
    )?;
    verify_dpos_own_receive_authority(
        original,
        enrollment,
        own_receive_enrollment,
        own_receive_configs,
        false,
    )?;
    let projected = [
        project_dpos_receiver_config(configs[0])?,
        project_dpos_receiver_config(configs[1])?,
    ];
    let receive_projected = [
        project_dpos_receiver_receive_config(own_receive_configs[0])?,
        project_dpos_receiver_receive_config(own_receive_configs[1])?,
    ];
    let mut out = b"PNDRW09EV1".to_vec();
    out.extend(DposI5Local::identity());
    for bytes in [
        enrollment,
        original_kit,
        projected[0].as_slice(),
        projected[1].as_slice(),
        own_receive_enrollment,
        receive_projected[0].as_slice(),
        receive_projected[1].as_slice(),
    ] {
        out.extend((bytes.len() as u32).to_be_bytes());
        out.extend(bytes);
    }
    let expected = ReceiverEndpointExpectations {
        original: *original,
        original_kit_digest: sha(original_kit),
        enrollment_digest: sha(enrollment),
        evidence_digest: sha(&out),
    };
    verify_dpos_receiver_endpoint_evidence(&out, &expected)?;
    Ok(out)
}
/// Cold validation. Acquisition provenance is independently authenticated by
/// the owning protected record; the original signed enrollment, exact grants,
/// base hash, context, provider/failure-domain pair and finite policy are then
/// revalidated here. This establishes no live service or current writer fact.
pub fn verify_dpos_receiver_endpoint_evidence(
    raw: &[u8],
    expected: &ReceiverEndpointExpectations,
) -> Result<AuthoritySummary> {
    need(raw.len() <= RECEIVER_EVIDENCE_MAX && sha(raw) == expected.evidence_digest)?;
    let evidence = parse_dpos_receiver_endpoint_evidence(raw)?;
    need(
        sha(evidence.enrollment) == expected.enrollment_digest
            && sha(evidence.original_kit) == expected.original_kit_digest,
    )?;
    verify_dpos_own_receive_authority(
        &expected.original,
        evidence.enrollment,
        evidence.own_receive_enrollment,
        evidence.own_receive_configs,
        true,
    )?;
    verify_local_archive_authority_inner(
        &expected.original,
        evidence.enrollment,
        evidence.original_kit,
        evidence.configs,
        DposI5Local::identity(),
        true,
    )
}

fn config(
    raw: &[u8],
    c: &Cat<'_>,
    enrolled: &[u8],
    puts: &[&[u8]],
    funded: &[&[u8]],
    receiver_projection: bool,
) -> Result<[u64; 16]> {
    need(raw.len() <= 16384)?;
    let base = if raw.starts_with(b"PNDRW09CF1") {
        need(receiver_projection && c.capacity == DposI5Local::identity())?;
        let projected = parse_dpos_receiver_config(raw)?;
        need(projected.enrollment == enrolled)?;
        config_enrollment(projected.base, enrolled, c)?;
        journal_cap(projected.read, c, enrolled, 1)?;
        journal_cap(projected.recovery, c, enrolled, 3)?;
        projected.base
    } else if raw.starts_with(b"PNDRS30CF1") {
        need(c.capacity == L::identity())?;
        let projected = parse_s30_archive_config(raw)?;
        need(projected.enrollment == enrolled)?;
        config_enrollment(projected.base, enrolled, c)?;
        journal_cap(projected.read, c, enrolled, 1)?;
        journal_cap(projected.recovery, c, enrolled, 3)?;
        projected.base
    } else {
        need(sha(raw) == c.config)?;
        let mut r = R::new(raw);
        r.tag(b"PNDRJ12F\x01")?;
        let base = r.blob(8192)?;
        let journal = r.blob(16384)?;
        r.end()?;
        need(journal.len() == 444 + 3 * 370 && &journal[..444] == enrolled)?;
        config_enrollment(base, enrolled, c)?;
        for (i, right) in [2, 1, 3].into_iter().enumerate() {
            journal_cap(
                &journal[444 + i * 370..444 + (i + 1) * 370],
                c,
                enrolled,
                right,
            )?;
        }
        base
    };
    config_base(base, c, puts, funded)
}
fn config_base(base: &[u8], c: &Cat<'_>, puts: &[&[u8]], funded: &[&[u8]]) -> Result<[u64; 16]> {
    need(c.capacity == L::identity() || c.capacity == DposI5Local::identity())?;
    let mut r = R::new(base);
    r.tag(b"PNDRS11N\x01")?;
    let namespace = r.blob(8192)?;
    let funding = r.blob(8192)?;
    let cat = r.blob(8192)?;
    r.end()?;
    let mut r = R::new(namespace);
    r.tag(if c.capacity == DposI5Local::identity() {
        b"PNDRS09N\x04"
    } else {
        b"PNDRS09N\x03"
    })?;
    need(
        r.id()? == c.capacity && r.id()? == c.network && r.id()? == c.namespace && r.id()? == c.key,
    )?;
    need(
        r.u32()? == L::NAMESPACE_OBJECTS
            && r.u64()? == L::NAMESPACE_BYTES
            && r.byte()? as usize == puts.len() + 1,
    )?;
    for expected in puts.iter().copied().chain(std::iter::once(c.read)) {
        need(r.take(226)? == expected)?;
        cap(expected, c, if expected == c.read { 2 } else { 1 })?;
    }
    r.end()?;
    let mut r = R::new(funding);
    r.tag(if c.capacity == DposI5Local::identity() {
        b"PNDRS10F\x05"
    } else {
        b"PNDRS10F\x04"
    })?;
    need(r.id()? == c.capacity && r.id()? == c.account && r.id()? == c.policy)?;
    let mut n = [0; 16];
    for number in &mut n {
        *number = r.u64()?;
    }
    let origin = n[3].checked_sub(L::FUNDED_SECONDS).ok_or(Error::Funding)?;
    need(n == policy_numbers(origin)?)?;
    need(r.byte()? as usize == funded.len())?;
    for expected in funded {
        need(r.take(338)? == *expected)?;
        permission(expected, c)?;
    }
    r.end()?;
    need(cat.len() == 300 && cat.starts_with(b"PNDRS11F\x01"))?;
    let mut r = R::new(&cat[9..]);
    need(r.id()? == c.catalog && r.u64()? == c.max)?;
    let reserved = r.u64()?;
    need(
        c.max == n[8] + n[9] + n[12]
            && reserved == (c.max * (1619 + 10) + 42 + 2 * 8192)
            && reserved <= L::METADATA_BYTES as u64
            && r.take(243)? == c.discover,
    )?;
    r.end()?;
    Ok(n)
}
/// Verify the exact existing current enrollment and original kit, plus both
/// original sender configurations. No key generation, DB open or time mutation.
pub fn verify_s28_archive_authority(
    original: &[u8; 160],
    current_enrollment: &[u8],
    original_kit: &[u8],
    configs: [&[u8]; 2],
) -> Result<AuthoritySummary> {
    verify_local_archive_authority(
        original,
        current_enrollment,
        original_kit,
        configs,
        L::identity(),
    )
}

/// The expected identity comes from the independently verified native profile.
/// Only the two explicit finite profiles are supported; neither can substitute
/// its signed grants, original pair or service configuration for the other.
pub fn verify_local_archive_authority(
    original: &[u8; 160],
    current_enrollment: &[u8],
    original_kit: &[u8],
    configs: [&[u8]; 2],
    expected_capacity: Id,
) -> Result<AuthoritySummary> {
    verify_local_archive_authority_inner(
        original,
        current_enrollment,
        original_kit,
        configs,
        expected_capacity,
        false,
    )
}
fn verify_local_archive_authority_inner(
    original: &[u8; 160],
    current_enrollment: &[u8],
    original_kit: &[u8],
    configs: [&[u8]; 2],
    expected_capacity: Id,
    receiver_projection: bool,
) -> Result<AuthoritySummary> {
    need(expected_capacity == L::identity() || expected_capacity == DposI5Local::identity())?;
    need(current_enrollment.len() <= 16384 && original_kit.len() <= 16384)?;
    let mut intended = R::new(current_enrollment);
    intended.tag(b"PNDRS17EN\x01")?;
    let mut kit = R::new(original_kit);
    kit.tag(b"PNDRS19SK\x01")?;
    let a = kit.blob(4096)?;
    let b = kit.blob(4096)?;
    need(intended.blob(4096)? == a && intended.blob(4096)? == b)?;
    let sender = pair(a, expected_capacity)?;
    let recipient = pair(b, expected_capacity)?;
    need(&sender.original == original && sender.original[..128] == recipient.original[..128])?;
    let mut enrollment_ids = std::collections::BTreeSet::new();
    for domain in 0..2 {
        need(
            sender.domains[domain].service == recipient.domains[domain].service
                && sender.domains[domain].key == recipient.domains[domain].key
                && enrollment_ids.insert(sender.domains[domain].enrollment)
                && enrollment_ids.insert(recipient.domains[domain].enrollment),
        )?;
    }
    let mut failures = std::collections::BTreeSet::new();
    let mut namespaces = std::collections::BTreeSet::new();
    let network: Id = original[..32].try_into().map_err(|_| Error::Context)?;
    let mut policies = [[0; 16]; 2];
    for domain in 0..2 {
        let failure = kit.id()?;
        need(failure != [0; 32] && failures.insert(failure))?;
        kit.blob(1000)?;
        let s = catalog(&mut kit, sender.domains[domain], network, expected_capacity)?;
        need(namespaces.insert(s.namespace))?;
        let enrolled = kit.take(444)?;
        need(
            hash_typed(b"CEC-PNDR-S12E-HASH\x01", 1, enrolled) == sender.domains[domain].enrollment,
        )?;
        journal_cap(kit.take(370)?, &s, enrolled, 1)?;
        journal_cap(kit.take(370)?, &s, enrolled, 3)?;
        need(kit.byte()? == 3)?;
        let puts = [kit.take(226)?, kit.take(226)?, kit.take(226)?];
        for put in puts {
            cap(put, &s, 1)?;
        }
        let count = kit.byte()? as usize;
        need((3..=8).contains(&count))?;
        let mut funded = Vec::with_capacity(count);
        for _ in 0..count {
            let p = kit.take(338)?;
            permission(p, &s)?;
            funded.push(p);
        }
        policies[domain] = config(
            configs[domain],
            &s,
            enrolled,
            &puts,
            &funded,
            receiver_projection,
        )?;
        kit.blob(1000)?;
        let recipient = catalog(
            &mut kit,
            recipient.domains[domain],
            network,
            expected_capacity,
        )?;
        need(namespaces.insert(recipient.namespace))?;
        cap(kit.take(226)?, &recipient, 1)?;
        permission(kit.take(338)?, &recipient)?;
        permission(kit.take(338)?, &recipient)?;
        reference(&mut intended, &recipient, failure)?;
        reference(&mut intended, &s, failure)?;
    }
    kit.end()?;
    intended.end()?;
    need(policies[0][3] == policies[1][3])?;
    Ok(AuthoritySummary {
        origin: policies[0][3] - L::FUNDED_SECONDS,
        max_funded_until: policies[0][3],
        prepaid: [policies[0][1], policies[1][1]],
    })
}

/// Authenticate the maintained current endpoint's retained original enrollment
/// and signed provider configurations before allowing the expanded DATA parser.
/// This performs bounded file reads only; it proves neither current funding nor
/// a live endpoint, and never opens a provider database.
pub fn verify_s28_endpoint_files(endpoint: &std::path::Path) -> Result<AuthoritySummary> {
    verify_local_endpoint_files(endpoint, L::identity())
}

pub fn verify_local_endpoint_files(
    endpoint: &std::path::Path,
    expected_capacity: Id,
) -> Result<AuthoritySummary> {
    need(expected_capacity == L::identity() || expected_capacity == DposI5Local::identity())?;
    let root = s28_endpoint_root(endpoint)?;
    let i5_root = std::path::Path::new(
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-r3-01",
    );
    let i5 = root
        .parent()
        .is_some_and(|parent| parent.as_os_str() == i5_root.as_os_str());
    let p6_root = std::path::Path::new(
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P6/run-01",
    );
    let p6 = root
        .parent()
        .is_some_and(|parent| parent.as_os_str() == p6_root.as_os_str());
    let p7 = root
        .parent()
        .is_some_and(|parent| parent.as_os_str() == std::path::Path::new(P7_ROOT).as_os_str());
    let p9 = root
        .parent()
        .is_some_and(|parent| parent.as_os_str() == std::path::Path::new(P9_ROOT).as_os_str());
    let p10 = root
        .parent()
        .is_some_and(|parent| parent.as_os_str() == std::path::Path::new(P10_ROOT).as_os_str());
    let p11 = root
        .parent()
        .is_some_and(|parent| parent.as_os_str() == std::path::Path::new(P11_ROOT).as_os_str());
    let nam_s10 = root.parent().is_some_and(|parent| {
        NAM_S10_ROOTS
            .iter()
            .any(|run| parent.as_os_str() == std::path::Path::new(run).as_os_str())
    });
    let nam_s12 = root.parent().is_some_and(|parent| {
        NAM_S12_ROOTS
            .iter()
            .any(|run| parent.as_os_str() == std::path::Path::new(run).as_os_str())
    });
    let swaps = root.parent().is_some_and(|parent| {
        SWAPS_S04_ROOTS
            .iter()
            .chain(SWAPS_S05_ROOTS.iter())
            .chain(SWAPS_S06_ROOTS.iter())
            .chain(SWAPS_S08_ROOTS.iter())
            .chain(SWAPS_S09_ROOTS.iter())
            .chain(SWAPS_S18_ROOTS.iter())
            .chain(SWAPS_S07_ROOTS.iter())
            .any(|run| parent == std::path::Path::new(run))
    });
    let wallet_s01b = root
        .parent()
        .is_some_and(|parent| parent == std::path::Path::new(WALLET_W04_W05_S01B_ROOT));
    let wallet_s10 = root
        .parent()
        .is_some_and(|parent| parent == std::path::Path::new(WALLET_W04_W05_S10_ROOT));
    let wallet_s06_r2 = root.parent().is_some_and(|parent| {
        WALLET_W06_W10_S06_R2_ROOTS
            .iter()
            .chain(std::iter::once(&WALLET_W06_W10_S06_R3_ROOT))
            .chain(WALLET_W06_W10_S06_R4_ROUTES.iter().map(|r| &r.root))
            .chain(WALLET_W06_W10_S06_R5_ROUTES.iter().map(|r| &r.root))
            .chain(WALLET_W06_W10_S09_ROUTES.iter().map(|r| &r.root))
            .chain(WALLET_W06_W10_S10_ROUTES.iter().map(|r| &r.root))
            .any(|r| parent == std::path::Path::new(r))
    });
    let wallet_s06 = root
        .parent()
        .is_some_and(|parent| parent == std::path::Path::new(WALLET_W06_W10_S06_ROOT));
    let wallet_s07r1 = root.parent().is_some_and(|parent| {
        parent.as_os_str() == std::path::Path::new(WALLET_W06_W10_S07R1_ROOT).as_os_str()
    });
    let wallet_gui_s11 = root == std::path::Path::new(WALLET_GUI_S11_ROOT).join("p");
    let wallet_gui_s25 = ["p", "q", "r"].into_iter().any(|role| {
        root.as_os_str() == std::path::Path::new(WALLET_GUI_S25_ROOT).join(role).as_os_str()
    });
    let wallet_s05b = root
        .parent()
        .is_some_and(|parent| parent == std::path::Path::new(WALLET_W06_W10_S05B_ROOT));
    let wallet_s09 = root
        .parent()
        .is_some_and(|parent| parent == std::path::Path::new(WALLET_W04_W05_S09_ROOT));
    let wallet_s08 = root
        .parent()
        .is_some_and(|parent| parent == std::path::Path::new(WALLET_W04_W05_S08_ROOT));
    let b04 = root.parent().is_some_and(|parent| {
        parent.as_os_str() == std::path::Path::new(DPOS_B04_ROOT).as_os_str()
    });
    let b06 = root.parent().is_some_and(|parent| {
        parent.as_os_str() == std::path::Path::new(DPOS_B06_ROOT).as_os_str()
    });
    let s02 = dpos_s02_run_for_endpoint(&root).is_some();
    let s06 = root.parent().is_some_and(|parent| {
        S06_ROOTS
            .into_iter()
            .chain(w16_w20_dpos_financial_roots())
            .chain([WALLET_INSTALLED_ROOT])
            .chain(VIEW_S03_ROOTS)
            .chain(VIEW_S07_ROOTS)
            .chain(WALLET_W03_S03_ROOTS)
            .chain(WALLET_W03_S05_ROOTS)
            .chain(WALLET_W03_S07_ROOTS)
            .chain(WALLET_W03_S08_ROOTS)
            .any(|run| parent == std::path::Path::new(run))
    });
    need(
        (i5 || p6
            || p7
            || p9
            || p10
            || p11
            || nam_s10
            || nam_s12
            || s06
            || b06
            || b04
            || s02
            || swaps
            || wallet_s01b
            || wallet_s08
            || wallet_s06_r2
            || wallet_s06
            || wallet_s05b
            || wallet_gui_s11
            || wallet_gui_s25
            || wallet_s07r1
            || wallet_s09
            || wallet_s10)
            == (expected_capacity == DposI5Local::identity()),
    )?;
    let enrollment = read_endpoint_authority(&root.join("enrollment"))?;
    let mut current = R::new(&enrollment);
    current.tag(b"PNDRS17EN\x01")?;
    let original = pair(current.blob(4096)?, expected_capacity)?.original;
    let kit = read_endpoint_authority(&root.join("original-recovery-kit"))?;
    let a = read_endpoint_authority(&root.join("sa/config"))?;
    let b = read_endpoint_authority(&root.join("sb/config"))?;
    verify_local_archive_authority(&original, &enrollment, &kit, [&a, &b], expected_capacity)
}
/// Shared local routing for the S02 provider and archive executables. This
/// checks a path only. The signed enrollment and both service configurations
/// remain independently required at the grant boundary.
pub fn dpos_s02_checked_run_root(run: &std::path::Path) -> bool {
    use std::path::Path;
    run.is_absolute()
        && run
            .parent()
            .is_some_and(|parent| parent.ends_with(Path::new(".local/dpos-s02")))
        && run
            .canonicalize()
            .is_ok_and(|path| path.as_os_str() == run.as_os_str())
}

pub fn dpos_s02_run_for_endpoint(endpoint: &std::path::Path) -> Option<&std::path::Path> {
    let run = endpoint.parent()?;
    (endpoint.as_os_str() == run.join("p").as_os_str() && dpos_s02_checked_run_root(run))
        .then_some(run)
}

fn s28_endpoint_root(endpoint: &std::path::Path) -> Result<std::path::PathBuf> {
    if let Some(root) = endpoint.parent()
        && dpos_s02_run_for_endpoint(root).is_some()
        && endpoint.as_os_str() == root.join("c.sock").as_os_str()
    {
        return Ok(root.to_path_buf());
    }
    for run in W16_W20_FINANCIAL_ROOTS {
        for role in ["p", "q", "r"] {
            let root = std::path::Path::new(run).join(role);
            if endpoint.as_os_str() == root.join("c.sock").as_os_str() {
                return Ok(root);
            }
        }
    }
    for role in ["p", "q"] {
        let selected = std::path::Path::new(DPOS_B04_ROOT).join(role);
        if endpoint.as_os_str() == selected.join("c.sock").as_os_str() {
            return Ok(selected);
        }
    }
    let b06 = std::path::Path::new(DPOS_B06_ROOT).join("p");
    if endpoint.as_os_str() == b06.join("c.sock").as_os_str() {
        return Ok(b06);
    }
    let s10 = std::path::Path::new(WALLET_W04_W05_S10_ROOT).join("p");
    if endpoint == s10.join("c.sock") {
        return Ok(s10);
    }
    for root in WALLET_W06_W10_S06_R2_ROOTS
        .into_iter()
        .chain([WALLET_W06_W10_S06_R3_ROOT])
        .chain(WALLET_W06_W10_S06_R4_ROUTES.map(|r| r.root))
        .chain(WALLET_W06_W10_S06_R5_ROUTES.map(|r| r.root))
        .chain(WALLET_W06_W10_S09_ROUTES.map(|r| r.root))
        .chain(WALLET_W06_W10_S10_ROUTES.map(|r| r.root))
    {
        let p = std::path::Path::new(root).join("p");
        if endpoint.as_os_str() == p.join("c.sock").as_os_str() {
            return Ok(p);
        }
    }
    let s06 = std::path::Path::new(WALLET_W06_W10_S06_ROOT).join("p");
    if endpoint == s06.join("c.sock") {
        return Ok(s06);
    }
    let s07r1 = std::path::Path::new(WALLET_W06_W10_S07R1_ROOT).join("p");
    if endpoint.as_os_str() == s07r1.join("c.sock").as_os_str() {
        return Ok(s07r1);
    }
    let s11 = std::path::Path::new(WALLET_GUI_S11_ROOT).join("p");
    if endpoint == s11.join("c.sock") {
        return Ok(s11);
    }
    for role in ["p", "q", "r"] {
        let root = std::path::Path::new(WALLET_GUI_S25_ROOT).join(role);
        if endpoint.as_os_str() == root.join("c.sock").as_os_str() {
            return Ok(root);
        }
    }
    let s05b = std::path::Path::new(WALLET_W06_W10_S05B_ROOT).join("p");
    if endpoint.as_os_str() == s05b.join("c.sock").as_os_str() {
        return Ok(s05b);
    }
    let s09 = std::path::Path::new(WALLET_W04_W05_S09_ROOT).join("p");
    if endpoint.as_os_str() == s09.join("c.sock").as_os_str() {
        return Ok(s09);
    }
    let s08 = std::path::Path::new(WALLET_W04_W05_S08_ROOT).join("p");
    if endpoint == s08.join("c.sock") {
        return Ok(s08);
    }
    let s01b = std::path::Path::new(WALLET_W04_W05_S01B_ROOT).join("p");
    if endpoint.as_os_str() == s01b.join("c.sock").as_os_str() {
        return Ok(s01b);
    }
    // These exact names select DATA routing only. The caller still verifies
    // original enrollment, recovery material and both signed configurations.
    for run in SWAPS_S18_ROOTS {
        let root = std::path::Path::new(run).join("validator3");
        if endpoint.as_os_str() == root.join("c.sock").as_os_str() {
            return Ok(root);
        }
    }
    for run in NAM_S10_ROOTS
        .into_iter()
        .chain(NAM_S12_ROOTS)
        .chain(S06_ROOTS)
        .chain(w16_w20_dpos_financial_roots())
        .chain([WALLET_INSTALLED_ROOT])
        .chain(VIEW_S03_ROOTS)
        .chain(VIEW_S07_ROOTS)
        .chain(SWAPS_S04_ROOTS)
        .chain(SWAPS_S05_ROOTS)
        .chain(SWAPS_S06_ROOTS)
        .chain(SWAPS_S08_ROOTS)
        .chain(SWAPS_S09_ROOTS)
        .chain(SWAPS_S18_ROOTS)
        .chain(SWAPS_S07_ROOTS)
        .chain(WALLET_W03_S03_ROOTS)
        .chain(WALLET_W03_S05_ROOTS)
        .chain(WALLET_W03_S07_ROOTS)
        .chain(WALLET_W03_S08_ROOTS)
    {
        for role in ["p", "q", "r"] {
            let root = std::path::Path::new(run).join(role);
            if endpoint.as_os_str() == root.join("c.sock").as_os_str() {
                return Ok(root);
            }
        }
    }
    for role in ["p", "q", "r", "recovery/q"] {
        let root = std::path::Path::new(NAM_S09_ROOT).join(role);
        if endpoint.as_os_str() == root.join("c.sock").as_os_str() {
            return Ok(root);
        }
    }
    // P7 enrolls one original owner and one endpoint. Its exact permit does not
    // extend the older three-endpoint layouts to this private run.
    let p7 = std::path::Path::new(P7_ROOT).join("p");
    if endpoint.as_os_str() == p7.join("c.sock").as_os_str() {
        return Ok(p7);
    }
    let p9 = std::path::Path::new(P9_ROOT).join("p");
    if endpoint.as_os_str() == p9.join("c.sock").as_os_str() {
        return Ok(p9);
    }
    // The selected P10 owner retains its original pair after recovery. Its
    // restored wallet directory is not another provider endpoint namespace.
    let p10 = std::path::Path::new(P10_ROOT).join("p");
    if endpoint.as_os_str() == p10.join("c.sock").as_os_str() {
        return Ok(p10);
    }
    let p11 = std::path::Path::new(P11_ROOT).join("p");
    if endpoint.as_os_str() == p11.join("c.sock").as_os_str() {
        return Ok(p11);
    }
    for run in ["run-01", "check-b-absent-02", "check-r2-01"] {
        for role in ["q", "r"] {
            let root =
                std::path::Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30")
                    .join(run)
                    .join("recovery")
                    .join(role);
            if endpoint.as_os_str() == root.join("c.sock").as_os_str() {
                return Ok(root);
            }
        }
    }
    for run in [
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-r3-01",
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P6/run-01",
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S07/run-03",
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-01",
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-02",
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-03",
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-04",
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/capacity-recovery-01/offline",
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S29/run-01",
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S29/run-02",
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/run-01",
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-b-absent-02",
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-r2-01",
    ] {
        for role in ["p", "q", "r"] {
            let root = std::path::Path::new(run).join(role);
            // Compare the exact path spelling: Path equality also normalizes
            // dot components, which are not another admitted endpoint name.
            if endpoint.as_os_str() == root.join("c.sock").as_os_str() {
                return Ok(root);
            }
        }
    }
    Err(Error::Context)
}
#[cfg(target_os = "linux")]
fn read_endpoint_authority(path: &std::path::Path) -> Result<Vec<u8>> {
    use std::{
        fs::OpenOptions,
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    // The profile is explicitly workstation-local. These are Linux's stable
    // open(2) flags; no new dependency or alternate filesystem authority is used.
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    let owner = unsafe { geteuid() };
    let canonical = path.canonicalize().map_err(|_| Error::Context)?;
    need(canonical.as_os_str() == path.as_os_str())?;
    let before = std::fs::symlink_metadata(path).map_err(|_| Error::Context)?;
    let valid = |m: &std::fs::Metadata| {
        m.file_type().is_file()
            && m.uid() == owner
            && m.mode() & 0o7777 == 0o600
            && m.nlink() == 1
            && m.len() <= 16384
    };
    need(valid(&before))?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::Context)?;
    let opened = file.metadata().map_err(|_| Error::Context)?;
    need(valid(&opened) && before.dev() == opened.dev() && before.ino() == opened.ino())?;
    let mut bytes = Vec::new();
    (&file)
        .take(16385)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Context)?;
    if bytes.len() > 16384 {
        return Err(Error::Bounds);
    }
    let after = file.metadata().map_err(|_| Error::Context)?;
    need(
        valid(&after)
            && after.dev() == opened.dev()
            && after.ino() == opened.ino()
            && after.len() == opened.len()
            && bytes.len() as u64 == after.len()
            && after.mtime() == opened.mtime()
            && after.mtime_nsec() == opened.mtime_nsec()
            && after.ctime() == opened.ctime()
            && after.ctime_nsec() == opened.ctime_nsec()
            && std::fs::symlink_metadata(path)
                .is_ok_and(|m| valid(&m) && m.dev() == opened.dev() && m.ino() == opened.ino())
            && path
                .canonicalize()
                .is_ok_and(|p| p.as_os_str() == path.as_os_str()),
    )?;
    Ok(bytes)
}
#[cfg(not(target_os = "linux"))]
fn read_endpoint_authority(_: &std::path::Path) -> Result<Vec<u8>> {
    // There is no authorized S28 local endpoint on another operating system.
    Err(Error::Context)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn w06_s09_original_endpoints_and_operation_destinations_are_exact() {
        use std::path::{Path, PathBuf};
        for route in WALLET_W06_W10_S09_ROUTES {
            let root = Path::new(route.root);
            assert_eq!(
                s28_endpoint_root(&root.join("p/c.sock")).unwrap(),
                root.join("p")
            );
            for tail in ["q/c.sock", "c/owner/c.sock", "p/./c.sock", "p/c.sock/child"] {
                assert!(s28_endpoint_root(&root.join(tail)).is_err());
            }
            for base in [route.import_root, route.return_root] {
                let valid = Path::new(base).with_file_name(format!("shared-{}", "01".repeat(32)));
                assert_eq!(wallet_w06_s09_shared_destination(&valid), Some(route));
                for invalid in [
                    PathBuf::from(base),
                    valid.join("child"),
                    valid.join("."),
                    Path::new(base).with_file_name(format!("shared-{}", "00".repeat(32))),
                    Path::new(base).with_file_name(format!("shared-{}", "AA".repeat(32))),
                    PathBuf::from(format!(
                        "{}/../c/shared-{}",
                        root.display(),
                        "01".repeat(32)
                    )),
                ] {
                    assert!(wallet_w06_s09_shared_destination(&invalid).is_none());
                }
            }
        }
    }
    #[test]
    fn w06_r4_original_endpoints_are_exact_and_distinct() {
        for route in WALLET_W06_W10_S06_R4_ROUTES
            .into_iter()
            .chain(WALLET_W06_W10_S06_R5_ROUTES)
        {
            let root = std::path::Path::new(route.root);
            assert_eq!(
                s28_endpoint_root(&root.join("p/c.sock")).unwrap(),
                root.join("p")
            );
            for suffix in [
                "q/c.sock",
                "r/c.sock",
                "w/p/c.sock",
                "c/recovered/c.sock",
                "p/./c.sock",
                "p/../p/c.sock",
                "p/c.sock/child",
            ] {
                assert!(s28_endpoint_root(&root.join(suffix)).is_err(), "{suffix}");
            }
            assert!(
                s28_endpoint_root(&std::path::PathBuf::from(format!(
                    "{}-other/p/c.sock",
                    route.root
                )))
                .is_err()
            );
        }
        let root = std::path::Path::new(WALLET_W06_W10_S06_R4_ROUTES[0].root);
        assert!(s28_endpoint_root(&root.parent().unwrap().join("w6s11/p/c.sock")).is_err());
    }
    #[test]
    fn wallet_w06_s10_routes_only_exact_original_endpoints() {
        for route in WALLET_W06_W10_S10_ROUTES {
            let root = std::path::Path::new(route.root);
            assert_eq!(
                s28_endpoint_root(&root.join("p/c.sock")).unwrap(),
                root.join("p")
            );
            for tail in [
                "q/c.sock",
                "source/account/c.sock",
                "unused-restored/c.sock",
                "p/./c.sock",
                "p/../p/c.sock",
                "p/c.sock/child",
            ] {
                assert!(s28_endpoint_root(&root.join(tail)).is_err(), "{tail}");
            }
            assert!(
                s28_endpoint_root(&std::path::PathBuf::from(format!(
                    "{}-other/p/c.sock",
                    route.root
                )))
                .is_err()
            );
        }
    }
    #[test]
    fn wallet_s07r1_routes_only_its_exact_original_endpoint() {
        let root = std::path::Path::new(WALLET_W06_W10_S07R1_ROOT);
        assert_eq!(
            s28_endpoint_root(&root.join("p/c.sock")).unwrap(),
            root.join("p")
        );
        for tail in [
            "q/c.sock",
            "source/account/c.sock",
            "unused-restored/c.sock",
            "p/./c.sock",
            "p/../p/c.sock",
            "p/c.sock/extra",
        ] {
            assert!(s28_endpoint_root(&root.join(tail)).is_err(), "{tail}");
        }
        assert!(
            s28_endpoint_root(&std::path::PathBuf::from(format!(
                "{WALLET_W06_W10_S07R1_ROOT}-other/p/c.sock"
            )))
            .is_err()
        );
    }
    #[test]
    fn wallet_s01b_routes_only_the_original_owner_endpoint() {
        let root = std::path::Path::new(WALLET_W04_W05_S01B_ROOT);
        assert_eq!(
            s28_endpoint_root(&root.join("p/c.sock")).unwrap(),
            root.join("p")
        );
        for tail in [
            "q/c.sock",
            "r/c.sock",
            "w/p/c.sock",
            "restored/p/c.sock",
            "p/./c.sock",
            "p/../p/c.sock",
            "p/c.sock/extra",
        ] {
            assert!(s28_endpoint_root(&root.join(tail)).is_err());
        }
        assert!(
            s28_endpoint_root(&std::path::PathBuf::from(format!(
                "{WALLET_W04_W05_S01B_ROOT}-other/p/c.sock"
            )))
            .is_err()
        );
    }
    #[test]
    fn b04_endpoints_bind_both_independent_owners_only() {
        let root = std::path::Path::new(DPOS_B04_ROOT);
        for role in ["p", "q"] {
            assert_eq!(
                s28_endpoint_root(&root.join(role).join("c.sock")).unwrap(),
                root.join(role)
            );
        }
        for tail in [
            "r/c.sock",
            "vault/account/c.sock",
            "recovered/account/c.sock",
            "recipient/account/c.sock",
            "q/./c.sock",
            "p/../q/c.sock",
            "q/c.sock/other",
        ] {
            assert!(s28_endpoint_root(&root.join(tail)).is_err(), "{tail}");
        }
        assert!(s28_endpoint_root(&root.with_file_name("financial-02").join("p/c.sock")).is_err());
        assert!(s28_endpoint_root(&std::path::Path::new(DPOS_B06_ROOT).join("q/c.sock")).is_err());
    }
    #[test]
    fn b06_endpoint_is_exact_and_has_no_historical_alias() {
        let root = std::path::Path::new(DPOS_B06_ROOT);
        assert_eq!(
            s28_endpoint_root(&root.join("p/c.sock")).unwrap(),
            root.join("p")
        );
        for refused in ["q/c.sock", "p/../p/c.sock", "p/c.sock/other"] {
            assert!(s28_endpoint_root(&root.join(refused)).is_err(), "{refused}");
        }
        assert!(s28_endpoint_root(&root.with_file_name("financial-02").join("p/c.sock")).is_err());
    }

    #[test]
    fn wallet_s09_endpoint_has_no_historical_or_neighbor_alias() {
        let root = std::path::Path::new(WALLET_W04_W05_S09_ROOT);
        assert_eq!(
            s28_endpoint_root(&root.join("p/c.sock")).unwrap(),
            root.join("p")
        );
        for tail in [
            "q/c.sock",
            "c/recovered/c.sock",
            "p/c.sock/extra",
            "p/./c.sock",
            "p/../p/c.sock",
        ] {
            assert!(s28_endpoint_root(&root.join(tail)).is_err());
        }
        assert!(
            s28_endpoint_root(&std::path::PathBuf::from(format!(
                "{WALLET_W04_W05_S09_ROOT}-other/p/c.sock"
            )))
            .is_err()
        );
    }
    #[test]
    fn nam_s10_transport_endpoint_scope_is_exact_current_original_three() {
        for selected in NAM_S10_ROOTS {
            let run = std::path::Path::new(selected);
            for role in ["p", "q", "r"] {
                let root = run.join(role);
                let endpoint = root.join("c.sock");
                assert_eq!(s28_endpoint_root(&endpoint).unwrap(), root);
                assert!(matches!(
                    verify_local_endpoint_files(&endpoint, L::identity()),
                    Err(Error::Context)
                ));
            }
            for tail in [
                "s/c.sock",
                "w/p/c.sock",
                "recovery/q/c.sock",
                "p/./c.sock",
                "p/../p/c.sock",
                "p/c.sock/extra",
            ] {
                assert!(s28_endpoint_root(&run.join(tail)).is_err());
            }
            assert!(
                s28_endpoint_root(&std::path::PathBuf::from(format!(
                    "{selected}-other/p/c.sock"
                )))
                .is_err()
            );
        }
        let parent = std::path::Path::new(NAM_S10_ROOTS[0]).parent().unwrap();
        for sibling in ["preflight-01", "preflight-02", "preflight-04", "run-02"] {
            assert!(s28_endpoint_root(&parent.join(sibling).join("p/c.sock")).is_err());
        }
    }
    #[test]
    fn s06_transport_routes_only_exact_fresh_original_endpoints() {
        for selected in S06_ROOTS
            .into_iter()
            .chain(VIEW_S03_ROOTS)
            .chain(VIEW_S07_ROOTS)
            .chain(SWAPS_S04_ROOTS)
            .chain(SWAPS_S05_ROOTS)
            .chain(SWAPS_S06_ROOTS)
            .chain(SWAPS_S08_ROOTS)
            .chain(SWAPS_S09_ROOTS)
            .chain(SWAPS_S18_ROOTS)
            .chain(SWAPS_S07_ROOTS)
            .chain(WALLET_W03_S03_ROOTS)
            .chain(WALLET_W03_S05_ROOTS)
            .chain(WALLET_W03_S07_ROOTS)
            .chain(WALLET_W03_S08_ROOTS)
        {
            let run = std::path::Path::new(selected);
            for role in ["p", "q", "r"] {
                assert_eq!(
                    s28_endpoint_root(&run.join(role).join("c.sock")).unwrap(),
                    run.join(role)
                );
                assert!(matches!(
                    verify_local_endpoint_files(&run.join(role).join("c.sock"), L::identity()),
                    Err(Error::Context)
                ));
            }
            for tail in [
                "restored/bob/c.sock",
                "recovery/q/c.sock",
                "w/q/c.sock",
                "p/../q/c.sock",
            ] {
                assert!(s28_endpoint_root(&run.join(tail)).is_err());
            }
            for sibling in [
                "preflight-01",
                "preflight-03",
                "preflight-04",
                "preflight-05",
                "preflight-06",
                "cold-05",
                "run-01",
                "run-03",
                "run-04",
                "membership-01",
                if SWAPS_S04_ROOTS.contains(&selected) {
                    "r18"
                } else if SWAPS_S06_ROOTS.contains(&selected) {
                    "r4"
                } else {
                    "r3"
                },
            ] {
                assert!(
                    s28_endpoint_root(&run.parent().unwrap().join(sibling).join("p/c.sock"))
                        .is_err()
                );
            }
        }
    }
    #[test]
    fn swaps_s18_transport_keeps_four_original_endpoints_and_exact_spelling() {
        for selected in SWAPS_S18_ROOTS {
            let run = std::path::Path::new(selected);
            for role in ["p", "q", "r", "validator3"] {
                let root = run.join(role);
                assert_eq!(s28_endpoint_root(&root.join("c.sock")).unwrap(), root);
            }
            for tail in [
                "validator3/./c.sock",
                "validator3/../validator3/c.sock",
                "validator3/c.sock/extra",
                "validator2/c.sock",
                "w/validator3/account/c.sock",
                "restored/validator3/c.sock",
                "recovery/validator3/c.sock",
            ] {
                assert!(s28_endpoint_root(&run.join(tail)).is_err(), "{tail}");
            }
            for unselected in ["r1", "r4"] {
                assert!(
                    s28_endpoint_root(&run.with_file_name(unselected).join("validator3/c.sock"))
                        .is_err()
                );
            }
        }
        for predecessor in SWAPS_S09_ROOTS {
            assert!(
                s28_endpoint_root(&std::path::Path::new(predecessor).join("validator3/c.sock"))
                    .is_err()
            );
        }
    }

    #[test]
    fn nam_s12_transport_endpoint_scope_is_exact_original_pair_and_i5_only() {
        for selected in NAM_S12_ROOTS {
            let run = std::path::Path::new(selected);
            for role in ["p", "q", "r"] {
                let root = run.join(role);
                let endpoint = root.join("c.sock");
                assert_eq!(s28_endpoint_root(&endpoint).unwrap(), root);
                assert!(matches!(
                    verify_local_endpoint_files(&endpoint, L::identity()),
                    Err(Error::Context)
                ));
            }
            for tail in [
                "w/q/c.sock",
                "recovery/q/c.sock",
                "restored/bob/c.sock",
                "p/./c.sock",
                "q/../p/c.sock",
                "q/c.sock/extra",
            ] {
                assert!(s28_endpoint_root(&run.join(tail)).is_err(), "{tail}");
            }
        }
        let parent = std::path::Path::new(NAM_S12_ROOTS[0]).parent().unwrap();
        for sibling in [
            "preflight-01",
            "preflight-02",
            "preflight-03",
            "preflight-05",
            "run-02",
        ] {
            assert!(s28_endpoint_root(&parent.join(sibling).join("p/c.sock")).is_err());
        }
    }

    /// Actual original signed bytes only; no socket, database, seed or wallet.
    #[test]
    #[ignore = "requires enrolled current S12 original endpoints"]
    fn nam_s12_existing_original_endpoints_authenticate_actual_signed_files() {
        let run = std::path::PathBuf::from(
            std::env::var_os("CEC_NAM_S12_AUTHORITY_ROOT").expect("CURRENT_S12_AUTHORITY_ROOT"),
        );
        assert!(
            NAM_S12_ROOTS
                .into_iter()
                .any(|root| run == std::path::Path::new(root))
        );
        for role in ["p", "q", "r"] {
            let endpoint = run.join(role).join("c.sock");
            let authority = verify_local_endpoint_files(&endpoint, DposI5Local::identity())
                .expect("ACTUAL_S12_ORIGINAL_ENDPOINT_AUTHORITY");
            assert!(authority.origin > 0);
            assert!(authority.max_funded_until > authority.origin);
            assert!(authority.prepaid.iter().all(|amount| *amount > 0));
            assert!(verify_local_endpoint_files(&endpoint, L::identity()).is_err());
        }
    }

    #[test]
    fn p7_endpoint_scope_is_exact_original_p_only() {
        let run = std::path::Path::new(P7_ROOT);
        assert_eq!(
            s28_endpoint_root(&run.join("p/c.sock")).unwrap(),
            run.join("p")
        );
        for tail in [
            "q/c.sock",
            "r/c.sock",
            "p/./c.sock",
            "p/../p/c.sock",
            "recovery/p/c.sock",
            "p/c.sock/extra",
        ] {
            assert!(s28_endpoint_root(&run.join(tail)).is_err(), "{tail}");
        }
        for run in [
            run.parent().unwrap().join("run-02"),
            std::path::PathBuf::from(format!("{}-other", run.display())),
        ] {
            assert!(s28_endpoint_root(&run.join("p/c.sock")).is_err());
        }
    }
    #[test]
    fn p9_endpoint_scope_is_exact_original_p_only() {
        let run = std::path::Path::new(P9_ROOT);
        assert_eq!(
            s28_endpoint_root(&run.join("p/c.sock")).unwrap(),
            run.join("p")
        );
        for tail in [
            "q/c.sock",
            "r/c.sock",
            "p/./c.sock",
            "p/../p/c.sock",
            "recovery/p/c.sock",
            "p/c.sock/extra",
        ] {
            assert!(s28_endpoint_root(&run.join(tail)).is_err(), "{tail}");
        }
        for run in [
            run.parent().unwrap().join("run-02"),
            std::path::PathBuf::from(format!("{}-other", run.display())),
        ] {
            assert!(s28_endpoint_root(&run.join("p/c.sock")).is_err());
        }
    }
    #[test]
    fn p10_endpoint_scope_is_exact_original_pair_and_capacity_only() {
        let run = std::path::Path::new(P10_ROOT);
        let endpoint = run.join("p/c.sock");
        assert_eq!(s28_endpoint_root(&endpoint).unwrap(), run.join("p"));
        // Capacity mismatch refuses before reading any retained enrollment.
        assert!(matches!(
            verify_local_endpoint_files(&endpoint, L::identity()),
            Err(Error::Context)
        ));
        assert!(matches!(
            verify_local_endpoint_files(&endpoint, [0; 32]),
            Err(Error::Context)
        ));
        for tail in [
            "q/c.sock",
            "r/c.sock",
            "p/./c.sock",
            "p/../p/c.sock",
            "recovery/p/c.sock",
            "restored/operator/p/c.sock",
            "p/c.sock/extra",
        ] {
            let endpoint = run.join(tail);
            assert!(s28_endpoint_root(&endpoint).is_err(), "{tail}");
            assert!(
                verify_local_endpoint_files(&endpoint, DposI5Local::identity()).is_err(),
                "{tail}"
            );
        }
        for other in [
            run.parent().unwrap().join("run-01"),
            run.parent().unwrap().join("run-02"),
            run.parent().unwrap().join("run-03"),
            run.parent().unwrap().join("run-05"),
            std::path::PathBuf::from(format!("{P10_ROOT}-other")),
        ] {
            assert!(s28_endpoint_root(&other.join("p/c.sock")).is_err());
            assert!(
                verify_local_endpoint_files(&other.join("p/c.sock"), DposI5Local::identity())
                    .is_err()
            );
        }
    }

    /// Read only the existing run's original signed enrollment, recovery kit and
    /// provider configuration. No socket exchange, wallet/DB open or mutation.
    #[test]
    #[ignore = "requires the actually enrolled selected P10 fixture"]
    fn p10_existing_original_endpoint_authenticates_actual_signed_files() {
        let endpoint = std::path::Path::new(P10_ROOT).join("p/c.sock");
        let authority = verify_local_endpoint_files(&endpoint, DposI5Local::identity())
            .expect("ACTUAL_P10_ORIGINAL_ENDPOINT_AUTHORITY");
        assert!(authority.origin > 0);
        assert!(authority.max_funded_until > authority.origin);
        assert!(authority.prepaid.iter().all(|amount| *amount > 0));
        assert!(verify_local_endpoint_files(&endpoint, L::identity()).is_err());
    }

    #[test]
    fn local_pair_profile_requires_the_exact_tag_and_identity() {
        for (identity, version) in [(L::identity(), 3u8), (DposI5Local::identity(), 4)] {
            let mut raw = b"PNDRPUBP\x01".to_vec();
            raw[8] = version;
            raw.extend(identity);
            raw.extend([1; 160]);
            for seed in [91u8, 92] {
                let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
                    .verifying_key()
                    .to_bytes();
                raw.extend(service(key));
                raw.extend(key);
                raw.extend([seed; 32]);
            }
            assert!(pair(&raw, identity).is_ok());
            let foreign = if version == 3 {
                DposI5Local::identity()
            } else {
                L::identity()
            };
            assert!(pair(&raw, foreign).is_err());
            raw[8] = if version == 3 { 4 } else { 3 };
            assert!(pair(&raw, identity).is_err());
        }
    }

    #[test]
    fn nam_s09_endpoint_selection_is_exact_and_cannot_select_dpos_capacity() {
        let run = std::path::Path::new(NAM_S09_ROOT);
        for role in ["p", "q", "r", "recovery/q"] {
            let root = run.join(role);
            assert_eq!(s28_endpoint_root(&root.join("c.sock")).unwrap(), root);
            // Capacity refusal precedes all endpoint file reads.
            assert!(matches!(
                verify_local_endpoint_files(&root.join("c.sock"), DposI5Local::identity()),
                Err(Error::Context)
            ));
        }
        for tail in [
            "s/c.sock",
            "recovery/p/c.sock",
            "recovery/r/c.sock",
            "restored/bob/c.sock",
            "p/./c.sock",
            "p/../q/c.sock",
            "p/m.sock",
            "p/c.sock/../c.sock",
        ] {
            assert!(s28_endpoint_root(&run.join(tail)).is_err());
        }
        for run in [
            run.parent().unwrap().join("run-02"),
            std::path::PathBuf::from(format!("{NAM_S09_ROOT}-other")),
            std::path::PathBuf::from(
                "/media/echo/WD4TB1/privacy_coin/cec_subagents/foreign/.local/CEC-NAM/S09/run-01",
            ),
        ] {
            assert!(s28_endpoint_root(&run.join("p/c.sock")).is_err());
        }
    }

    #[test]
    fn endpoint_selection_accepts_only_exact_current_role_socket_names() {
        let i5 = std::path::Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-r3-01",
        );
        for role in ["p", "q", "r"] {
            let root = i5.join(role);
            assert_eq!(s28_endpoint_root(&root.join("c.sock")).unwrap(), root);
        }
        for run in ["run-01", "run-r1-01", "run-r2-01"] {
            let old = i5.parent().unwrap().join(run).join("p/c.sock");
            assert!(s28_endpoint_root(&old).is_err());
        }
        let base = std::path::Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28");
        for run in ["run-03", "run-04", "capacity-recovery-01/offline"] {
            for role in ["p", "q", "r"] {
                let root = base.join(run).join(role);
                assert_eq!(s28_endpoint_root(&root.join("c.sock")).unwrap(), root);
            }
        }
        let nam = std::path::Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S07");
        for run in ["run-03"] {
            for role in ["p", "q", "r"] {
                let root = nam.join(run).join(role);
                assert_eq!(s28_endpoint_root(&root.join("c.sock")).unwrap(), root);
            }
            for tail in ["p/./c.sock", "p/m.sock", "s/c.sock"] {
                assert!(s28_endpoint_root(&nam.join(run).join(tail)).is_err());
            }
        }
        let s08 = std::path::Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-01",
        );
        let fresh = s08.parent().unwrap().join("integration-run-02");
        for run in [s08, fresh.as_path()] {
            for role in ["p", "q", "r"] {
                let root = run.join(role);
                assert_eq!(s28_endpoint_root(&root.join("c.sock")).unwrap(), root);
            }
        }
        for tail in [
            "s/c.sock",
            "p/m.sock",
            "p/./c.sock",
            "p/../q/c.sock",
            "../integration-run-01/p/c.sock",
            "../integration-run-02/p/c.sock",
            "recovery/p/c.sock",
            "p/c.sock/../c.sock",
        ] {
            assert!(s28_endpoint_root(&s08.join(tail)).is_err());
        }
        for foreign in [
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-03/p/c.sock",
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-01-extra/p/c.sock",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S08/integration-run-01/p/c.sock",
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/foreign/.local/CEC-NAM/S08/integration-run-01/p/c.sock",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S07/run-03/../../S08/integration-run-01/p/c.sock",
        ] {
            assert!(s28_endpoint_root(std::path::Path::new(foreign)).is_err());
        }
        for run in ["run-01", "run-02", "run-04"] {
            assert!(s28_endpoint_root(&nam.join(run).join("p/c.sock")).is_err());
        }
        for run in ["run-01", "run-02"] {
            let old =
                std::path::Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S06")
                    .join(run)
                    .join("p/c.sock");
            assert!(s28_endpoint_root(&old).is_err());
        }
        let s29 = std::path::Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S29");
        for run in ["run-01", "run-02"] {
            for role in ["p", "q", "r"] {
                let root = s29.join(run).join(role);
                assert_eq!(s28_endpoint_root(&root.join("c.sock")).unwrap(), root);
            }
        }
        let s30 = std::path::Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30");
        let p11 = std::path::Path::new(P11_ROOT).join("p");
        assert_eq!(s28_endpoint_root(&p11.join("c.sock")).unwrap(), p11);
        for wrong in [
            p11.join("s.sock"),
            p11.join("./c.sock"),
            std::path::Path::new(P11_ROOT).join("restored/operator/c.sock"),
        ] {
            assert!(s28_endpoint_root(&wrong).is_err());
        }
        for run in ["run-01", "check-b-absent-02", "check-r2-01"] {
            for role in ["p", "q", "r"] {
                let root = s30.join(run).join(role);
                assert_eq!(s28_endpoint_root(&root.join("c.sock")).unwrap(), root);
            }
            for role in ["q", "r"] {
                let root = s30.join(run).join("recovery").join(role);
                assert_eq!(s28_endpoint_root(&root.join("c.sock")).unwrap(), root);
            }
            assert!(s28_endpoint_root(&s30.join(run).join("recovery/p/c.sock")).is_err());
            assert!(s28_endpoint_root(&s30.join(run).join("recovery/q/./c.sock")).is_err());
        }
        for run in ["run-02", "check-b-absent-03", "check-r2-02"] {
            assert!(s28_endpoint_root(&s30.join(run).join("q/c.sock")).is_err());
        }
        for tail in [
            "run-03/p/c.sock",
            "run-01/s/c.sock",
            "run-01/p/./c.sock",
            "run-01/p/m.sock",
        ] {
            assert!(s28_endpoint_root(&s29.join(tail)).is_err());
        }
        for tail in [
            "run-01/p/c.sock",
            "run-02/p/c.sock",
            "run-05/p/c.sock",
            "run-03/s/c.sock",
            "run-03/p/m.sock",
            "run-03/p/./c.sock",
            "run-03/p/../p/c.sock",
            "capacity-recovery-01/p/c.sock",
        ] {
            assert!(verify_s28_endpoint_files(&base.join(tail)).is_err());
        }
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn endpoint_authority_reads_refuse_links_permissions_and_oversized_files() {
        use std::{
            fs::{self, OpenOptions},
            io::Write,
            os::unix::fs::{OpenOptionsExt, PermissionsExt},
        };
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "cec-s28-authority-test-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        let file = root.join("authority");
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file)
            .unwrap();
        out.write_all(b"test DATA").unwrap();
        drop(out);
        assert_eq!(read_endpoint_authority(&file).unwrap(), b"test DATA");
        let linked = root.join("hardlink");
        fs::hard_link(&file, &linked).unwrap();
        assert!(read_endpoint_authority(&file).is_err());
        fs::remove_file(linked).unwrap();
        let symlink = root.join("symlink");
        std::os::unix::fs::symlink(&file, &symlink).unwrap();
        assert!(read_endpoint_authority(&symlink).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_endpoint_authority(&file).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&file)
            .unwrap()
            .set_len(16385)
            .unwrap();
        assert!(read_endpoint_authority(&file).is_err());
        assert!(read_endpoint_authority(&root).is_err());
    }
    #[test]
    fn checked_policy_has_one_fresh_seven_day_origin() {
        let p = policy_numbers(100).unwrap();
        assert_eq!(p[3], 604900);
        assert_eq!(p[2] + p[4], p[3]);
        assert_eq!(p[9] * 2, p[12]);
        assert_eq!(p[8], L::MAX_MEMBERS as u64);
        assert!(p[1] > 0);
        let next = policy_numbers(101).unwrap();
        assert_eq!(p[1], next[1]);
        assert_eq!(next[3], p[3] + 1);
        assert!(policy_numbers(0).is_err());
        assert!(policy_numbers(u64::MAX).is_err());
    }
    // Genuine signed finite config, shared by the historical S30 and explicit
    // DPoS evidence checks. Only profile-specific version bytes differ.
    fn signed_config_fixture(
        capacity: Id,
        seed: u8,
        namespace_id: u8,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        signed_config_fixture_for_purpose(capacity, seed, namespace_id, false)
    }
    fn signed_config_fixture_for_purpose(
        capacity: Id,
        seed: u8,
        namespace_id: u8,
        delivery: bool,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        use ed25519_dalek::{Signer, SigningKey};
        let signer = SigningKey::from_bytes(&[seed; 32]);
        let key = signer.verifying_key().to_bytes();
        let network = [1; 32];
        let namespace = [namespace_id; 32];
        let account = [namespace_id.wrapping_add(40); 32];
        let policy = [namespace_id.wrapping_add(41); 32];
        let catalog = [namespace_id.wrapping_add(42); 32];
        let lane = [7; 32];
        let signed = |mut body: Vec<u8>, prefix: &[u8]| {
            let mut message = prefix.to_vec();
            message.push(1);
            message.extend((body.len() as u32).to_be_bytes());
            message.extend(&body);
            body.extend(signer.sign(&message).to_bytes());
            body
        };
        let blob = |out: &mut Vec<u8>, bytes: &[u8]| {
            out.extend((bytes.len() as u32).to_be_bytes());
            out.extend(bytes);
        };
        let object_cap = |right: u8, grant: Id| {
            let mut raw = if capacity == DposI5Local::identity() {
                b"PNDRS09C\x04".to_vec()
            } else {
                b"PNDRS09C\x03".to_vec()
            };
            for id in [network, service(key), namespace, grant] {
                raw.extend(id);
            }
            raw.push(right);
            raw.extend((L::MAX_OBJECT_BYTES as u32).to_be_bytes());
            raw.extend(L::NAMESPACE_BYTES.to_be_bytes());
            raw.extend(L::NAMESPACE_OBJECTS.to_be_bytes());
            raw.extend(1u64.to_be_bytes());
            signed(raw, b"CEC-PNDR-S09-AUTH\x01")
        };
        let puts: Vec<_> = if delivery {
            vec![object_cap(1, [20; 32])]
        } else {
            vec![
                object_cap(1, [20; 32]),
                object_cap(1, [21; 32]),
                object_cap(1, [22; 32]),
            ]
        };
        let read = object_cap(2, [23; 32]);
        let mut ns = if capacity == DposI5Local::identity() {
            b"PNDRS09N\x04".to_vec()
        } else {
            b"PNDRS09N\x03".to_vec()
        };
        for id in [capacity, network, namespace, key] {
            ns.extend(id);
        }
        ns.extend(L::NAMESPACE_OBJECTS.to_be_bytes());
        ns.extend(L::NAMESPACE_BYTES.to_be_bytes());
        ns.push((puts.len() + 1) as u8);
        for cap in puts.iter().chain(std::iter::once(&read)) {
            ns.extend(cap);
        }
        let mut discover = b"PNDRS11C\x01".to_vec();
        for id in [network, service(key), namespace, catalog, [24; 32]] {
            discover.extend(id);
        }
        discover.extend(1u64.to_be_bytes());
        discover.extend([1, 8]);
        let discover = signed(discover, b"CEC-PNDR-S11-AUTH\x01");
        let n = policy_numbers(100).unwrap();
        let mut funding = if capacity == DposI5Local::identity() {
            b"PNDRS10F\x05".to_vec()
        } else {
            b"PNDRS10F\x04".to_vec()
        };
        for id in [capacity, account, policy] {
            funding.extend(id);
        }
        for number in n {
            funding.extend(number.to_be_bytes());
        }
        funding.push(3);
        for index in 0..3 {
            let mut permission = b"PNDRS10C\x01".to_vec();
            for id in [
                network,
                service(key),
                namespace,
                if delivery && index == 0 {
                    [20; 32]
                } else {
                    [30 + index; 32]
                },
                account,
                policy,
                if delivery { [20; 32] } else { [40 + index; 32] },
                if delivery && index == 2 {
                    [50; 32]
                } else {
                    [0; 32]
                },
            ] {
                permission.extend(id);
            }
            permission.extend(1u64.to_be_bytes());
            permission.push(if delivery { index + 1 } else { 1 });
            funding.extend(signed(permission, b"CEC-PNDR-S10-AUTH\x01"));
        }
        let mut cat = b"PNDRS11F\x01".to_vec();
        cat.extend(catalog);
        let max = n[8] + n[9] + n[12];
        cat.extend(max.to_be_bytes());
        cat.extend((max * (1619 + 10) + 42 + 2 * 8192).to_be_bytes());
        cat.extend(discover);
        let mut base = b"PNDRS11N\x01".to_vec();
        for part in [&ns, &funding, &cat] {
            blob(&mut base, part);
        }
        let mut binding = if capacity == DposI5Local::identity() {
            b"CEC-PNDR-DPOS-I5-LOCAL-SERVICE-CONFIG-v1\0".to_vec()
        } else {
            b"CEC-PNDR-S28-LOCAL-SERVICE-CONFIG-v1\0".to_vec()
        };
        binding.extend(capacity);
        for id in [namespace, account, policy, lane] {
            binding.extend(id);
        }
        let mut h = Sha256::new();
        h.update(b"CEC-PNDR-PUBLICATION-v1\0");
        h.update((binding.len() as u64).to_be_bytes());
        h.update(binding);
        let config: Id = h.finalize().into();
        let session = [9; 32];
        let grants = [[10; 32], [11; 32], [12; 32]];
        let mut enrollment = b"PNDRJ12I\x01".to_vec();
        for id in [
            network,
            service(key),
            key,
            namespace,
            account,
            policy,
            lane,
            config,
            session,
            grants[0],
            grants[1],
            grants[2],
            hash_typed(b"CEC-PNDR-S12E-HASH\x01", 3, &base),
        ] {
            enrollment.extend(id);
        }
        enrollment.extend(1u64.to_be_bytes());
        enrollment.extend([8, 8, 4]);
        enrollment.extend(131072u64.to_be_bytes());
        let mut journal = enrollment.clone();
        let mut writer = Vec::new();
        for (index, right) in [2, 1, 3].into_iter().enumerate() {
            let mut capability = b"PNDRJ12C\x01".to_vec();
            for id in [
                network,
                service(key),
                namespace,
                account,
                policy,
                lane,
                config,
                grants[index],
                if right == 2 { session } else { [0; 32] },
            ] {
                capability.extend(id);
            }
            capability.extend((if right == 2 { 1u64 } else { 0 }).to_be_bytes());
            capability.push(right);
            let capability = signed(capability, b"CEC-PNDR-S12E-AUTH\x01");
            if right == 2 {
                writer = capability.clone();
            }
            journal.extend(capability);
        }
        let mut raw = b"PNDRJ12F\x01".to_vec();
        blob(&mut raw, &base);
        blob(&mut raw, &journal);
        (raw, base, enrollment, writer)
    }
    #[test]
    fn s30_projection_retains_signed_original_base_and_excludes_writer() {
        let (mut raw, base, enrollment, writer) = signed_config_fixture(L::identity(), 93, 2);
        let projected = project_s30_archive_config(&raw).unwrap();
        assert_eq!(projected.len(), 10 + 4 + base.len() + 444 + 2 * 370);
        let parsed = parse_s30_archive_config(&projected).unwrap();
        assert_eq!(parsed.base, base);
        assert_eq!(parsed.enrollment, enrollment);
        assert!(!projected.windows(writer.len()).any(|w| w == writer));
        let mut bad = projected.clone();
        bad[14 + 10] ^= 1;
        assert!(parse_s30_archive_config(&bad).is_err());
        bad = projected.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(parse_s30_archive_config(&bad).is_err());
        bad = projected;
        bad.extend(writer);
        assert!(parse_s30_archive_config(&bad).is_err());
        raw.extend([99; 32]);
        assert!(project_s30_archive_config(&raw).is_err());
    }

    fn fixture_blob(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend((bytes.len() as u32).to_be_bytes());
        out.extend(bytes);
    }
    fn fixture_config_parts(raw: &[u8]) -> (&[u8], &[u8], &[u8], &[u8], &[u8]) {
        let mut r = R::new(raw);
        r.tag(b"PNDRJ12F\x01").unwrap();
        let base = r.blob(8192).unwrap();
        let journal = r.blob(8192).unwrap();
        r.end().unwrap();
        let mut r = R::new(base);
        r.tag(b"PNDRS11N\x01").unwrap();
        let namespace = r.blob(8192).unwrap();
        let funding = r.blob(8192).unwrap();
        let cat = r.blob(8192).unwrap();
        r.end().unwrap();
        (base, journal, namespace, funding, cat)
    }
    fn fixture_catalog_bytes(raw: &[u8]) -> Vec<u8> {
        let (_, journal, namespace, _, cat) = fixture_config_parts(raw);
        let mut out = Vec::new();
        out.extend(&journal[9..41]); // network
        out.extend(&journal[73..137]); // key, namespace
        out.extend(&cat[9..41]); // catalog
        out.extend(sha(raw)); // original full config commitment
        out.extend(&journal[137..201]); // account, policy
        out.extend(&cat[41..49]); // maximum events
        out.extend(1u64.to_be_bytes());
        out.extend(&cat[57..]); // signed discover
        out.extend(&namespace[namespace.len() - 226..]);
        out
    }
    fn fixture_reference(out: &mut Vec<u8>, raw: &[u8], failure: Id) {
        let catalog_bytes = fixture_catalog_bytes(raw);
        let key: Id = catalog_bytes[32..64].try_into().unwrap();
        out.extend(&catalog_bytes[..32]);
        out.extend(service(key));
        out.extend(key);
        out.extend(failure);
        for index in [2, 5, 6, 3, 4] {
            out.extend(&catalog_bytes[index * 32..(index + 1) * 32]);
        }
        out.extend(&catalog_bytes[7 * 32..7 * 32 + 8]);
    }
    fn signed_endpoint_fixture() -> (
        [u8; 160],
        Vec<u8>,
        Vec<u8>,
        [Vec<u8>; 2],
        [Vec<u8>; 2],
        Vec<u8>,
        [Vec<u8>; 2],
        [Vec<u8>; 2],
    ) {
        let capacity = DposI5Local::identity();
        let first = signed_config_fixture(capacity, 93, 2);
        let second = signed_config_fixture(capacity, 94, 3);
        let configs = [first.0, second.0];
        let writers = [first.3, second.3];
        let recipients = [
            signed_config_fixture(capacity, 93, 4).0,
            signed_config_fixture(capacity, 94, 5).0,
        ];
        let own_first = signed_config_fixture_for_purpose(capacity, 93, 6, true);
        let own_second = signed_config_fixture_for_purpose(capacity, 94, 7, true);
        let own_configs = [own_first.0, own_second.0];
        let own_writers = [own_first.3, own_second.3];
        let mut original = [8; 160];
        original[..32].copy_from_slice(&[1; 32]);
        let make_pair = |configs: &[Vec<u8>; 2], recipient: bool| {
            let mut out = b"PNDRPUBP\x04".to_vec();
            out.extend(capacity);
            let mut context = original;
            if recipient {
                context[128..].fill(9);
            }
            out.extend(context);
            for raw in configs {
                let (_, journal, _, _, _) = fixture_config_parts(raw);
                out.extend(&journal[41..105]); // service, key
                out.extend(hash_typed(b"CEC-PNDR-S12E-HASH\x01", 1, &journal[..444]));
            }
            out
        };
        let sender = make_pair(&configs, false);
        let recipient = make_pair(&recipients, true);
        let mut kit = b"PNDRS19SK\x01".to_vec();
        let mut enrollment = b"PNDRS17EN\x01".to_vec();
        for out in [&mut kit, &mut enrollment] {
            fixture_blob(out, &sender);
            fixture_blob(out, &recipient);
        }
        for domain in 0..2 {
            let failure = [70 + domain as u8; 32];
            kit.extend(failure);
            fixture_blob(&mut kit, b"local-routing-data");
            kit.extend(fixture_catalog_bytes(&configs[domain]));
            let (_, journal, namespace, funding, _) = fixture_config_parts(&configs[domain]);
            kit.extend(&journal[..444]);
            kit.extend(&journal[444 + 370..]); // READ and RECOVERY, never WRITER
            kit.push(3);
            let grants = 9 + 4 * 32 + 4 + 8 + 1;
            kit.extend(&namespace[grants..grants + 3 * 226]);
            let funded = 9 + 3 * 32 + 16 * 8;
            kit.extend(&funding[funded..]); // count + exact signed funding grants
            fixture_blob(&mut kit, b"local-recipient-routing-data");
            kit.extend(fixture_catalog_bytes(&recipients[domain]));
            let (_, _, namespace, funding, _) = fixture_config_parts(&recipients[domain]);
            kit.extend(&namespace[grants..grants + 226]);
            kit.extend(&funding[funded + 1..funded + 1 + 2 * 338]);
            fixture_reference(&mut enrollment, &recipients[domain], failure);
            fixture_reference(&mut enrollment, &configs[domain], failure);
        }
        let own_pair = make_pair(&own_configs, false);
        let mut own_enrollment = b"PNDRS17EN\x01".to_vec();
        fixture_blob(&mut own_enrollment, &sender);
        fixture_blob(&mut own_enrollment, &own_pair);
        for domain in 0..2 {
            let failure = [70 + domain as u8; 32];
            fixture_reference(&mut own_enrollment, &own_configs[domain], failure);
            fixture_reference(&mut own_enrollment, &configs[domain], failure);
        }
        (
            original,
            enrollment,
            kit,
            configs,
            writers,
            own_enrollment,
            own_configs,
            own_writers,
        )
    }
    fn fixture_expectations(
        original: [u8; 160],
        enrollment: &[u8],
        kit: &[u8],
        evidence: &[u8],
    ) -> ReceiverEndpointExpectations {
        ReceiverEndpointExpectations {
            original,
            original_kit_digest: sha(kit),
            enrollment_digest: sha(enrollment),
            evidence_digest: sha(evidence),
        }
    }
    #[test]
    fn dpos_receiver_evidence_revalidates_signed_arrangement_without_writer_or_source_files() {
        let (original, enrollment, kit, configs, writers, own_enrollment, own_configs, own_writers) =
            signed_endpoint_fixture();
        let complete = verify_local_archive_authority(
            &original,
            &enrollment,
            &kit,
            [&configs[0], &configs[1]],
            DposI5Local::identity(),
        )
        .unwrap();
        let evidence = project_dpos_receiver_endpoint_evidence(
            &original,
            &enrollment,
            &kit,
            [&configs[0], &configs[1]],
            &own_enrollment,
            [&own_configs[0], &own_configs[1]],
        )
        .unwrap();
        // This fixture uses no filesystem at all; the inputs to cold verification
        // are exactly the independently retained expectations and reduced bytes.
        let expected = fixture_expectations(original, &enrollment, &kit, &evidence);
        let cold = verify_dpos_receiver_endpoint_evidence(&evidence, &expected).unwrap();
        assert_eq!(cold.prepaid, complete.prepaid);
        assert_eq!(cold.max_funded_until, complete.max_funded_until);
        for writer in writers.into_iter().chain(own_writers) {
            assert!(!evidence.windows(writer.len()).any(|bytes| bytes == writer));
        }
        let parsed = parse_dpos_receiver_endpoint_evidence(&evidence).unwrap();
        assert_eq!(parsed.own_receive_enrollment, own_enrollment);
        for config in parsed.own_receive_configs {
            assert!(parse_dpos_receiver_receive_config(config).is_ok());
        }
        assert_eq!(parsed.enrollment, enrollment);
        assert_eq!(parsed.original_kit, kit);
        // Projection is accepted only through the independent-expectation path.
        assert!(
            verify_local_archive_authority(
                &original,
                &enrollment,
                &kit,
                parsed.configs,
                DposI5Local::identity()
            )
            .is_err()
        );
        for raw in parsed.configs {
            assert!(parse_s30_archive_config(raw).is_err());
        }
        assert!(project_s30_archive_config(&configs[0]).is_err());
    }
    #[test]
    fn dpos_receiver_evidence_refuses_crossed_custody_tamper_versions_and_writer_rights() {
        let (original, enrollment, kit, configs, writers, own_enrollment, own_configs, own_writers) =
            signed_endpoint_fixture();
        let evidence = project_dpos_receiver_endpoint_evidence(
            &original,
            &enrollment,
            &kit,
            [&configs[0], &configs[1]],
            &own_enrollment,
            [&own_configs[0], &own_configs[1]],
        )
        .unwrap();
        let expected = fixture_expectations(original, &enrollment, &kit, &evidence);
        for field in 0..4 {
            let mut crossed = expected;
            match field {
                0 => crossed.original[64] ^= 1, // proof/profile context
                1 => crossed.original_kit_digest[0] ^= 1,
                2 => crossed.enrollment_digest[0] ^= 1,
                _ => crossed.evidence_digest[0] ^= 1,
            }
            assert!(verify_dpos_receiver_endpoint_evidence(&evidence, &crossed).is_err());
        }
        for offset in [0, 9, 10, 42, evidence.len() - 1] {
            let mut tampered = evidence.clone();
            tampered[offset] ^= 1;
            assert!(verify_dpos_receiver_endpoint_evidence(&tampered, &expected).is_err());
        }
        for length in [0, 10, evidence.len() / 2, evidence.len() - 1] {
            assert!(
                verify_dpos_receiver_endpoint_evidence(&evidence[..length], &expected).is_err()
            );
        }
        let mut trailing = evidence.clone();
        trailing.extend(&writers[0]);
        assert!(parse_dpos_receiver_endpoint_evidence(&trailing).is_err());
        let parsed = parse_dpos_receiver_endpoint_evidence(&evidence).unwrap();
        let mut config = parsed.configs[0].to_vec();
        let read_start = config.len() - 2 * 370;
        config[read_start..read_start + 370].copy_from_slice(&writers[0]);
        assert!(parse_dpos_receiver_config(&config).is_err());
        let mut receive = parsed.own_receive_configs[0].to_vec();
        let receive_read_start = receive.len() - 370;
        receive[receive_read_start..].copy_from_slice(&own_writers[0]);
        assert!(parse_dpos_receiver_receive_config(&receive).is_err());
        assert!(
            verify_dpos_own_receive_authority(
                &original,
                &enrollment,
                &own_enrollment,
                [parsed.own_receive_configs[1], parsed.own_receive_configs[0]],
                true,
            )
            .is_err()
        );
        assert!(
            verify_dpos_own_receive_authority(
                &original,
                &enrollment,
                &own_enrollment[..own_enrollment.len() - 1],
                parsed.own_receive_configs,
                true,
            )
            .is_err()
        );
        let mut crossed_domain = own_enrollment.clone();
        // Sender and receiving Pair each have 393 bytes; cross a receive
        // failure-domain reference while retaining genuine signed grants.
        let first_receive_ref = 9 + 2 * (4 + 393);
        crossed_domain[first_receive_ref + 3 * 32] ^= 1;
        assert!(
            verify_dpos_own_receive_authority(
                &original,
                &enrollment,
                &crossed_domain,
                parsed.own_receive_configs,
                true,
            )
            .is_err()
        );
        config = parsed.configs[0].to_vec();
        config[..10].copy_from_slice(b"PNDRS30CF1");
        assert!(parse_dpos_receiver_config(&config).is_err());
        let mut wrong_capacity = evidence.clone();
        wrong_capacity[10..42].copy_from_slice(&L::identity());
        assert!(parse_dpos_receiver_endpoint_evidence(&wrong_capacity).is_err());
        // Acquisition cannot attenuate an unvalidated full configuration: its
        // original commitment and exact signature must both have passed first.
        let mut changed_config = configs[0].clone();
        *changed_config.last_mut().unwrap() ^= 1;
        assert!(
            project_dpos_receiver_endpoint_evidence(
                &original,
                &enrollment,
                &kit,
                [&changed_config, &configs[1]],
                &own_enrollment,
                [&own_configs[0], &own_configs[1]],
            )
            .is_err()
        );
        assert!(
            project_dpos_receiver_endpoint_evidence(
                &original,
                &enrollment,
                &kit,
                [&configs[0], &configs[0]],
                &own_enrollment,
                [&own_configs[0], &own_configs[1]],
            )
            .is_err()
        );
    }

    #[test]
    fn new_archive_parser_requires_original_signed_current_context() {
        assert!(
            verify_s28_archive_authority(&[0; 160], b"PNDRS17EN\x01", b"PNDRS19SK\x01", [&[], &[]])
                .is_err()
        );
        let oversized = vec![0; 16385];
        assert!(verify_s28_archive_authority(&[0; 160], &oversized, &[], [&[], &[]]).is_err());
    }
}
