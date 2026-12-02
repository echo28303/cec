//! Current original-kit archive transport and scoped key services.
//! Providers receive only
//! the resulting hybrid capsule and stream, never this worker or its backend.
use pndr_private::authority_vault::{recovery_contents::financial_journal::s28_local_v1 as s28, *};
use pndr_private::s28_grant::WALLET_GUI_S11_PROTECTED_WORKER_ROOT as GUI_S11_PROTECTED_ROOT;
use pndr_private::s28_grant::{
    WALLET_GUI_S25_PROTECTED_WORKER_ROOT as GUI_S25_PROTECTED_ROOT,
    WALLET_GUI_S25_ROOT as GUI_S25_ROOT,
    WALLET_INSTALLED_PROTECTED_ARCHIVE_ROOT as INSTALLED_ARCHIVE_ROOT,
    WALLET_INSTALLED_ROOT as INSTALLED_ROOT,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{Cursor, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const NAM_S07_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S07/run-03";
const NAM_S08_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-01";
const NAM_S08_SECOND_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-02";
const NAM_S09_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S09/run-01";
const NAM_S10_PREFLIGHT_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S10/preflight-03";
const NAM_S10_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S10/run-01";
const NAM_S12_PREFLIGHT_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S12/preflight-04";
const NAM_S12_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S12/run-01";
const SWAPS_S04_ROOT: &str = pndr_private::s28_grant::SWAPS_S04_ROOTS[0];
const DPOS_S06_PREFLIGHT_ROOT: &str = pndr_private::s28_grant::S06_ROOTS[1];
const DPOS_S06_ROOT: &str = pndr_private::s28_grant::S06_ROOTS[0];
const DPOS_I5_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-r3-01";
const DPOS_P6_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P6/run-01";
const DPOS_P7_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P7/run-01";
const DPOS_P9_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P9/run-01";
const DPOS_P10_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P10/run-04";
const DPOS_P11_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P11/run-01";
// Offline original-factor checking only; no enrollment, sealing or archives.
const WALLET_W03_S06_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec/.local/w03-s06";
const PROTECTED_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec/.local/w04-w05-s01b-native/protected-worker";
const W06_S06_R3_PROTECTED_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s4/protected-worker";
const W06_S06_R2_PRIMARY_PROTECTED_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s2/protected-worker";
const W06_S06_R2_REPLACEMENT_PROTECTED_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s3/protected-worker";
const W06_S06_PROTECTED_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s1/protected-worker";
const S07R1_PROTECTED_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w7r1/protected-worker";
const S05B_PROTECTED_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w5b1/protected-worker";
const S10_PROTECTED_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec/.local/w10r1/protected-worker";
const S09_PROTECTED_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec/.local/w09r3/protected-worker";
const ROOTS: [&str; 38] = [
    S05B_PROTECTED_ROOT,
    GUI_S11_PROTECTED_ROOT,
    S07R1_PROTECTED_ROOT,
    W06_S06_PROTECTED_ROOT,
    W06_S06_R2_PRIMARY_PROTECTED_ROOT,
    W06_S06_R2_REPLACEMENT_PROTECTED_ROOT,
    W06_S06_R3_PROTECTED_ROOT,
    S10_PROTECTED_ROOT,
    S09_PROTECTED_ROOT,
    PROTECTED_ROOT,
    WALLET_W03_S06_ROOT,
    pndr_private::s28_grant::WALLET_W03_S07_ROOTS[0],
    pndr_private::s28_grant::WALLET_W03_S07_ROOTS[1],
    pndr_private::s28_grant::WALLET_W03_S08_ROOTS[0],
    NAM_S07_ROOT,
    NAM_S08_ROOT,
    NAM_S08_SECOND_ROOT,
    NAM_S09_ROOT,
    NAM_S10_PREFLIGHT_ROOT,
    NAM_S10_ROOT,
    NAM_S12_PREFLIGHT_ROOT,
    NAM_S12_ROOT,
    DPOS_S06_PREFLIGHT_ROOT,
    DPOS_S06_ROOT,
    pndr_private::s28_grant::VIEW_S03_ROOTS[0],
    pndr_private::s28_grant::VIEW_S03_ROOTS[1],
    pndr_private::s28_grant::VIEW_S07_ROOTS[0],
    pndr_private::s28_grant::VIEW_S07_ROOTS[1],
    pndr_private::s28_grant::WALLET_W03_S03_ROOTS[0],
    pndr_private::s28_grant::WALLET_W03_S03_ROOTS[1],
    pndr_private::s28_grant::WALLET_W03_S05_ROOTS[0],
    pndr_private::s28_grant::WALLET_W03_S05_ROOTS[1],
    DPOS_I5_ROOT,
    DPOS_P6_ROOT,
    DPOS_P7_ROOT,
    DPOS_P9_ROOT,
    DPOS_P10_ROOT,
    DPOS_P11_ROOT,
];
// The new route family is shared with native routing; every worker boundary
// still validates its own path scope, isolation and authenticated capacity.
fn local_roots() -> impl Iterator<Item = &'static str> {
    ROOTS
        .into_iter()
        .chain(pndr_private::s28_grant::w16_w20_dpos_financial_roots())
        .chain(pndr_private::s28_grant::W16_W20_FINANCIAL_ROOTS)
        .chain(pndr_private::s28_grant::W16_W20_FINANCIAL_WORKER_ROOTS)
        .chain([
            pndr_private::s28_grant::DPOS_B04_PROTECTED_WORKER_ROOT,
            pndr_private::s28_grant::DPOS_B04_RECOVERED_PROTECTED_WORKER_ROOT,
            pndr_private::s28_grant::DPOS_B04_RECIPIENT_PROTECTED_WORKER_ROOT,
            pndr_private::s28_grant::DPOS_B06_PROTECTED_WORKER_ROOT,
        ])
        .chain(pndr_private::s28_grant::WALLET_W06_W10_S06_R4_ROUTES.map(|r| r.protected_root))
        .chain(pndr_private::s28_grant::WALLET_W06_W10_S06_R5_ROUTES.map(|r| r.protected_root))
        .chain(pndr_private::s28_grant::WALLET_W06_W10_S09_ROUTES.map(|r| r.protected_root))
        .chain(pndr_private::s28_grant::WALLET_W06_W10_S10_ROUTES.map(|r| r.protected_root))
        .chain(pndr_private::in_process_scope::ORDINARY_BALANCE_ROUTES.map(|r| r.worker))
}
fn protected_roots() -> impl Iterator<Item = &'static str> {
    [
        PROTECTED_ROOT,
        pndr_private::s28_grant::DPOS_B04_PROTECTED_WORKER_ROOT,
        pndr_private::s28_grant::DPOS_B04_RECOVERED_PROTECTED_WORKER_ROOT,
        pndr_private::s28_grant::DPOS_B04_RECIPIENT_PROTECTED_WORKER_ROOT,
        pndr_private::s28_grant::DPOS_B06_PROTECTED_WORKER_ROOT,
        S09_PROTECTED_ROOT,
        S10_PROTECTED_ROOT,
        S05B_PROTECTED_ROOT,
        GUI_S11_PROTECTED_ROOT,
        S07R1_PROTECTED_ROOT,
        W06_S06_PROTECTED_ROOT,
        W06_S06_R2_PRIMARY_PROTECTED_ROOT,
        W06_S06_R2_REPLACEMENT_PROTECTED_ROOT,
        W06_S06_R3_PROTECTED_ROOT,
    ]
    .into_iter()
    .chain(pndr_private::s28_grant::WALLET_W06_W10_S06_R4_ROUTES.map(|r| r.protected_root))
    .chain(pndr_private::s28_grant::WALLET_W06_W10_S06_R5_ROUTES.map(|r| r.protected_root))
    .chain(pndr_private::s28_grant::WALLET_W06_W10_S09_ROUTES.map(|r| r.protected_root))
    .chain(pndr_private::s28_grant::WALLET_W06_W10_S10_ROUTES.map(|r| r.protected_root))
    .chain(pndr_private::in_process_scope::ORDINARY_BALANCE_ROUTES.map(|r| r.worker))
}
fn s02_worker_root(path: &Path) -> Option<&Path> {
    let text = path.to_str()?;
    if text.len() > 1000
        || !text
            .split('/')
            .skip(1)
            .all(|part| !matches!(part, "" | "." | ".."))
    {
        return None;
    }
    let workspace = path.parent()?;
    let run = workspace.parent()?;
    let leaf = path.file_name()?.to_str()?;
    (matches!(
        leaf,
        "request"
            | "input-0"
            | "input-1"
            | "input-2"
            | "input-3"
            | "input-4"
            | "input-5"
            | "operation-0"
            | "operation-1"
            | "operation-2"
            | "operation-3"
    ) && workspace.as_os_str() == run.join("protected-worker").as_os_str()
        && pndr_private::s28_grant::dpos_s02_checked_run_root(run))
    .then_some(workspace)
}
const S28_LOCAL_TAG: &[u8] = b"PNDRS17A\x06";
const DPOS_I5_TAG: &[u8] = b"PNDRS17A\x07";
const RECEIVER_TAG: &[u8] = b"PNDRS17A\x09";
const IN_PROCESS_TAG: &[u8] = b"PNDRS17A\x08";
const PROTECTED_COMPONENT_TAG: &[u8] = b"PNDRS17A\x0A";
const INSTALLED_PROTECTED_TAG: &[u8] = b"PNDRS17A\x0B";
static COMPONENT: std::sync::OnceLock<pndr_private::in_process_scope::ComponentScope> =
    std::sync::OnceLock::new();
// Current enrollment and delivery-key services share no archive/control parser.
const TAG: &[u8] = b"PNDRS17A\x01";
fn protected_component_role(tag: &[u8], role: u8, component: Option<&Path>) -> Result<()> {
    let selected = component.is_some_and(|root| {
        pndr_private::in_process_scope::ORDINARY_BALANCE_ROUTES
            .into_iter()
            .any(|route| root.as_os_str() == Path::new(route.component).as_os_str())
    });
    need(
        (tag == PROTECTED_COMPONENT_TAG) == selected,
        Error::Permission,
    )?;
    if selected {
        // Original enrollment and its local protected records only.
        need(matches!(role, 1 | 4 | 5 | 6 | 7 | 8), Error::Permission)?;
    }
    Ok(())
}
fn s28_scope(paths: &[&Path]) -> Result<()> {
    if let Some(scope) = COMPONENT.get() {
        scope.check_current().map_err(|_| Error::Permission)?;
        return need(
            paths.iter().all(|path| scope.contains(path)),
            Error::Permission,
        );
    }
    if let Some(workspace) = paths.first().and_then(|path| s02_worker_root(path)) {
        return need(
            paths
                .iter()
                .all(|path| s02_worker_root(path) == Some(workspace)),
            Error::Permission,
        );
    }
    if paths.first().is_some_and(|path| path.starts_with(GUI_S25_ROOT)) {
        return need(paths.iter().all(|path| s25_archive_path(path)), Error::Permission);
    }
    if paths.first().is_some_and(|path| path.starts_with(INSTALLED_ROOT)) {
        return need(paths.iter().all(|path| installed_archive_path(path)), Error::Permission);
    }
    if paths.first().is_some_and(|path| path.starts_with(INSTALLED_ARCHIVE_ROOT)) {
        return need(
            paths.iter().all(|path| installed_protected_archive_path(path)),
            Error::Permission,
        );
    }
    let selected = local_roots()
        .chain(pndr_private::s28_grant::SWAPS_S04_ROOTS)
        .chain(pndr_private::s28_grant::SWAPS_S05_ROOTS)
        .chain(pndr_private::s28_grant::SWAPS_S06_ROOTS)
        .chain(pndr_private::s28_grant::SWAPS_S08_ROOTS)
        .chain(pndr_private::s28_grant::SWAPS_S09_ROOTS)
        .chain(pndr_private::s28_grant::SWAPS_S18_ROOTS)
        .chain(pndr_private::s28_grant::SWAPS_S07_ROOTS)
        .find(|root| paths.first().is_some_and(|path| path.starts_with(root)))
        .ok_or(Error::Permission)?;
    for path in paths {
        inside(path)?;
        need(path.starts_with(selected), Error::Permission)?;
    }
    Ok(())
}

fn s25_archive_path(path: &Path) -> bool {
    let Ok(relative) = path.strip_prefix(GUI_S25_ROOT) else {
        return false;
    };
    if path.components().collect::<PathBuf>().as_os_str() != path.as_os_str()
        || path.as_os_str().len() > 1000
    {
        return false;
    }
    if cfg!(feature = "gui-s25-receiver-archive-opener") {
        return path.parent() == Some(Path::new(GUI_S25_PROTECTED_ROOT));
    }
    [
        "p", "q", "r", "w/p", "w/q", "w/r", "custody/p/account", "custody/r/account",
        "desktop/source/account", "desktop/destination/recovered",
    ]
    .into_iter()
    .any(|scope| relative.starts_with(scope))
}

fn installed_archive_path(path: &Path) -> bool {
    let Ok(relative) = path.strip_prefix(INSTALLED_ROOT) else {
        return false;
    };
    path.as_os_str().len() <= 1000
        && path.components().collect::<PathBuf>().as_os_str() == path.as_os_str()
        && ["p", "q", "r", "w/p", "w/q", "w/r"]
            .into_iter()
            .any(|scope| relative.starts_with(scope))
}

fn installed_archive_factors(original: &Path, backend: &Path) -> bool {
    let root = Path::new(INSTALLED_ROOT);
    ["p", "q", "r"].into_iter().any(|role| {
        let staging = root.join("w").join(role);
        (original.as_os_str() == staging.join("original").as_os_str()
            || original.as_os_str() == root.join(role).join("original").as_os_str())
            && backend.as_os_str() == staging.join("recovery-backend").as_os_str()
    })
}

fn installed_protected_archive_path(path: &Path) -> bool {
    path.parent() == Some(Path::new(INSTALLED_ARCHIVE_ROOT))
        && path.as_os_str().len() <= 1000
        && path.components().collect::<PathBuf>().as_os_str() == path.as_os_str()
}

fn installed_receiver_evidence() -> Result<Zeroizing<Vec<u8>>> {
    const MAX: usize = 128 * 1024;
    let source = fs::read_link("/proc/self/fd/0").map_err(|_| Error::Permission)?;
    let name = source.as_os_str().as_encoded_bytes();
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK;
    need(
        name.starts_with(b"pipe:[")
            || (name.starts_with(b"/memfd:")
                && {
                    let actual = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_GET_SEALS) };
                    actual >= 0 && actual & seals == seals
                }),
        Error::Permission,
    )?;
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .lock()
        .take((MAX + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| Error::Storage)?;
    need(raw.len() <= MAX, Error::Bounds)?;
    Ok(raw)
}

fn installed_archive_namespace() -> Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    for path in [PathBuf::from("/"), Path::new(INSTALLED_ROOT).join("w")] {
        let text = CString::new(path.as_os_str().as_bytes()).map_err(|_| Error::Storage)?;
        let mut info: libc::statfs = unsafe { std::mem::zeroed() };
        need(
            unsafe { libc::statfs(text.as_ptr(), &mut info) } == 0
                && info.f_type == libc::TMPFS_MAGIC,
            Error::Permission,
        )?;
    }
    let interfaces = fs::read_to_string("/proc/net/dev").map_err(|_| Error::Permission)?;
    need(
        !Path::new("/home").exists()
            && interfaces.lines().skip(2)
                .map(|line| line.split(':').next().map(str::trim)).eq([Some("lo")]),
        Error::Permission,
    )
}

#[test]
fn gui_s25_archive_roles_keep_disjoint_exact_workspaces() {
    let normal = Path::new(GUI_S25_ROOT).join("q/restore-inputs/original");
    let receiver = Path::new(GUI_S25_PROTECTED_ROOT).join("original");
    assert_eq!(s25_archive_path(&normal), !cfg!(feature = "gui-s25-receiver-archive-opener"));
    assert_eq!(s25_archive_path(&receiver), cfg!(feature = "gui-s25-receiver-archive-opener"));
    assert!(!s25_archive_path(&Path::new(GUI_S25_PROTECTED_ROOT).join("nested/original")));
    assert!(!s25_archive_path(&Path::new(GUI_S25_ROOT).join("q//original")));
    assert!(!s25_archive_path(&Path::new(GUI_S11_PROTECTED_ROOT).join("original")));
}
fn selected_s28_intent_profile(plain: &[u8]) -> Result<()> {
    selected_local_intent_profile(plain, pndr_private::s28_capacity::S28Local::identity())
}
fn selected_local_intent_profile(plain: &[u8], expected: [u8; 32]) -> Result<()> {
    let i5 = expected == pndr_private::s28_capacity::DposI5Local::identity();
    need(
        i5 || expected == pndr_private::s28_capacity::S28Local::identity(),
        Error::Context,
    )?;
    let tag: &[u8] = if i5 { b"PNDRPUBI\x04" } else { b"PNDRPUBI\x03" };
    need(
        plain.starts_with(tag) && plain.get(9..41) == Some(expected.as_slice()),
        Error::Context,
    )
}
const REQUEST_CAP: usize = 16384;

fn need(ok: bool, error: Error) -> Result<()> {
    if ok { Ok(()) } else { Err(error) }
}
struct Request<'a> {
    bytes: &'a [u8],
    at: usize,
    offline_root: Option<&'static str>,
    s02_workspace: Option<PathBuf>,
    paths_read: usize,
    installed_protected: bool,
}
impl<'a> Request<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Error::Bounds)?;
        let value = self.bytes.get(self.at..end).ok_or(Error::Encoding)?;
        self.at = end;
        Ok(value)
    }
    fn path(&mut self) -> Result<PathBuf> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Encoding)?) as usize;
        need(n > 0 && n <= 1000, Error::Bounds)?;
        let path = PathBuf::from(std::str::from_utf8(self.take(n)?).map_err(|_| Error::Encoding)?);
        inside(&path)?;
        need(
            self.installed_protected == installed_protected_archive_path(&path),
            Error::Permission,
        )?;
        let s02_workspace = s02_worker_root(&path);
        if self.paths_read == 0 {
            self.s02_workspace = s02_workspace.map(Path::to_path_buf);
        } else {
            need(
                s02_workspace == self.s02_workspace.as_deref(),
                Error::Permission,
            )?;
        }
        if let Some(workspace) = s02_workspace {
            let name = if self.paths_read < 6 {
                format!("input-{}", self.paths_read)
            } else {
                format!("operation-{}", self.paths_read - 6)
            };
            need(
                path.as_os_str() == workspace.join(name).as_os_str(),
                Error::Permission,
            )?;
        }
        if let Some(root) = self.offline_root {
            need(path.starts_with(root), Error::Permission)?;
        } else if self.paths_read >= 2 {
            need(!path.starts_with(WALLET_W03_S06_ROOT), Error::Permission)?;
        }
        self.paths_read += 1;
        Ok(path)
    }
    fn end(&self) -> Result<()> {
        need(self.at == self.bytes.len(), Error::Encoding)
    }
}
fn inside(path: &Path) -> Result<()> {
    if cfg!(feature = "gui-s25-receiver-archive-opener") || path.starts_with(GUI_S25_ROOT) {
        return need(s25_archive_path(path), Error::Permission);
    }
    if path.starts_with(INSTALLED_ROOT) {
        need(installed_archive_path(path), Error::Permission)?;
        return installed_archive_namespace();
    }
    if path.starts_with(INSTALLED_ARCHIVE_ROOT) {
        return need(installed_protected_archive_path(path), Error::Permission);
    }
    if let Some(scope) = COMPONENT.get() {
        if let Some(route) = pndr_private::in_process_scope::ORDINARY_BALANCE_ROUTES
            .into_iter()
            .find(|route| scope.root() == Path::new(route.component))
        {
            need(
                path == scope.root()
                    || path == scope.marker_path()
                    || path.starts_with(route.worker),
                Error::Permission,
            )?;
            protected_isolation(Path::new(route.worker))?;
        }
        scope.check_current().map_err(|_| Error::Permission)?;
        return need(scope.contains(path), Error::Permission);
    }
    if s02_worker_root(path).is_some() {
        return Ok(());
    }
    // R1 paths alone cannot choose this route: an exact checked marker/session
    // and its independently selected original must accompany every invocation.
    need(
        !pndr_private::in_process_scope::ORDINARY_BALANCE_ROUTES
            .into_iter()
            .any(|route| path.starts_with(route.worker) || path.starts_with(route.component)),
        Error::Permission,
    )?;
    let text = path.to_str().ok_or(Error::Storage)?;
    if pndr_private::s28_grant::SWAPS_S09_ROOTS
        .into_iter()
        .any(|root| path.starts_with(Path::new(root).join("restored")))
    {
        return Err(Error::Storage);
    }
    for root in pndr_private::s28_grant::SWAPS_S04_ROOTS
        .into_iter()
        .chain(pndr_private::s28_grant::SWAPS_S05_ROOTS)
        .chain(pndr_private::s28_grant::SWAPS_S06_ROOTS)
        .chain(pndr_private::s28_grant::SWAPS_S08_ROOTS)
        .chain(pndr_private::s28_grant::SWAPS_S09_ROOTS)
        .chain(pndr_private::s28_grant::SWAPS_S18_ROOTS)
        .chain(pndr_private::s28_grant::SWAPS_S07_ROOTS)
    {
        let root = Path::new(root);
        if path.starts_with(root.join("restored")) && !path.starts_with(root.join("restored/bob")) {
            return Err(Error::Storage);
        }
    }
    need(
        path.is_absolute()
            && local_roots()
                .chain(pndr_private::s28_grant::SWAPS_S04_ROOTS)
                .chain(pndr_private::s28_grant::SWAPS_S05_ROOTS)
                .chain(pndr_private::s28_grant::SWAPS_S06_ROOTS)
                .chain(pndr_private::s28_grant::SWAPS_S08_ROOTS)
                .chain(pndr_private::s28_grant::SWAPS_S09_ROOTS)
                .chain(pndr_private::s28_grant::SWAPS_S18_ROOTS)
                .chain(pndr_private::s28_grant::SWAPS_S07_ROOTS)
                .any(|root| path.starts_with(root))
            && text.len() <= 1000
            && text
                .split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | "..")),
        Error::Storage,
    )
}
fn parent(path: &Path) -> Result<()> {
    inside(path)?;
    if cfg!(feature = "gui-s25-receiver-archive-opener") {
        protected_isolation(Path::new(GUI_S25_PROTECTED_ROOT))?;
    }
    if path.starts_with(INSTALLED_ARCHIVE_ROOT) {
        protected_isolation(Path::new(INSTALLED_ARCHIVE_ROOT))?;
    }
    let directory = path.parent().ok_or(Error::Storage)?;
    let s02_workspace = s02_worker_root(path);
    if let Some(workspace) = s02_workspace {
        protected_isolation(workspace)?;
    }
    if let Some(root) = protected_roots()
        .chain(pndr_private::s28_grant::W16_W20_FINANCIAL_WORKER_ROOTS)
        .find(|root| path.starts_with(root))
    {
        protected_isolation(Path::new(root))?;
    }
    for part in directory.ancestors() {
        let meta = fs::symlink_metadata(part).map_err(|_| Error::Storage)?;
        need(
            meta.is_dir() && !meta.file_type().is_symlink(),
            Error::Storage,
        )?;
        if s02_workspace == Some(part)
            || COMPONENT.get().is_some_and(|scope| scope.contains(part))
            || (path.starts_with(GUI_S25_ROOT) && part.starts_with(GUI_S25_ROOT))
            || (path.starts_with(INSTALLED_ROOT) && part.starts_with(INSTALLED_ROOT))
            || part.as_os_str() == Path::new(INSTALLED_ARCHIVE_ROOT).as_os_str()
            || local_roots()
                .chain(pndr_private::s28_grant::SWAPS_S04_ROOTS)
                .chain(pndr_private::s28_grant::SWAPS_S05_ROOTS)
                .chain(pndr_private::s28_grant::SWAPS_S06_ROOTS)
                .chain(pndr_private::s28_grant::SWAPS_S08_ROOTS)
                .chain(pndr_private::s28_grant::SWAPS_S09_ROOTS)
                .chain(pndr_private::s28_grant::SWAPS_S18_ROOTS)
                .chain(pndr_private::s28_grant::SWAPS_S07_ROOTS)
                .any(|root| part.starts_with(root))
        {
            need(
                meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o7777 == 0o700,
                Error::Storage,
            )?;
        }
    }
    Ok(())
}
// This route is intentionally unusable from a normal host checkout: root and
// private workspace are tmpfs, PID1 belongs to this new namespace, and the
// network namespace has only its isolated loopback device.
fn protected_isolation(root: &Path) -> Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    for path in [Path::new("/"), root] {
        let text = CString::new(path.as_os_str().as_bytes()).map_err(|_| Error::Storage)?;
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        need(
            unsafe { libc::statfs(text.as_ptr(), &mut stat) } == 0
                && stat.f_type == libc::TMPFS_MAGIC,
            Error::Permission,
        )?;
    }
    need(unsafe { libc::getpid() } <= 2, Error::Permission)?;
    let interfaces = fs::read_to_string("/proc/net/dev").map_err(|_| Error::Permission)?;
    need(
        interfaces.lines().skip(2).all(|line| {
            line.split(':')
                .next()
                .is_some_and(|name| name.trim() == "lo")
        }),
        Error::Permission,
    )?;
    // A private mount root must not accidentally expose the host's mount tree.
    need(
        !Path::new("/home").exists()
            && (!Path::new("/run").exists()
                || (root.as_os_str() == Path::new(GUI_S11_PROTECTED_ROOT).as_os_str()
                    && pndr_private::s28_grant::wallet_gui_s11_isolated_run_tree())
                || (root.as_os_str() == Path::new(GUI_S25_PROTECTED_ROOT).as_os_str()
                    && pndr_private::s28_grant::wallet_gui_s25_isolated_run_tree())),
        Error::Permission,
    )
}
fn read(path: &Path, cap: usize) -> Result<Zeroizing<Vec<u8>>> {
    parent(path)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::Storage)?;
    let m = file.metadata().map_err(|_| Error::Storage)?;
    need(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && matches!(m.mode() & 0o7777, 0o600 | 0o400)
            && m.nlink() == 1
            && m.len() <= cap as u64,
        Error::Storage,
    )?;
    let mut bytes = Zeroizing::new(Vec::new());
    Read::by_ref(&mut file)
        .take(cap as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Storage)?;
    let after = file.metadata().map_err(|_| Error::Storage)?;
    let named = fs::symlink_metadata(path).map_err(|_| Error::Storage)?;
    let stamp = |m: &fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.mode(),
            m.uid(),
            m.nlink(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    need(
        bytes.len() <= cap
            && bytes.len() as u64 == m.len()
            && stamp(&m) == stamp(&after)
            && stamp(&m) == stamp(&named),
        Error::Storage,
    )?;
    Ok(bytes)
}
fn absent(path: &Path) -> Result<()> {
    parent(path)?;
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(Error::Storage),
    }
}
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    absent(path)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| Error::Storage)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| Error::Storage)?;
    File::open(path.parent().ok_or(Error::Storage)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| Error::Storage)
}
fn enrollment(raw: &[u8]) -> Result<Enrollment> {
    need(raw.len() == 160, Error::Encoding)?;
    let field = |at: usize| raw[at..at + 32].try_into().map_err(|_| Error::Encoding);
    Ok(Enrollment {
        network: field(0)?,
        config: field(32)?,
        profile: field(64)?,
        genesis: field(96)?,
        vault: field(128)?,
    })
}
fn delivery_record(raw: &[u8], e: &Enrollment) -> Result<Vec<u8>> {
    use cec_crypto::pndr_nd1::{Context, INFO_LEN, Purpose};
    need(
        raw.len() == 9 + INFO_LEN + 64 && raw.starts_with(b"PNDRNAMK\x01"),
        Error::Encoding,
    )?;
    let note = Context::decode(&raw[9..9 + INFO_LEN]).map_err(|_| Error::Encoding)?;
    need(
        note.network() == e.network
            && note.config() == e.config
            && note.profile() == e.profile
            && note.genesis() == e.genesis
            && note.purpose() == Purpose::Delivery,
        Error::Context,
    )?;
    let owner = raw[9 + INFO_LEN..9 + INFO_LEN + 32]
        .try_into()
        .map_err(|_| Error::Encoding)?;
    cec_nam::note::FieldBytes::new(owner).map_err(|_| Error::Encoding)?;
    let seed = raw[9 + INFO_LEN + 32..]
        .try_into()
        .map_err(|_| Error::Encoding)?;
    let key = pndr_private::nd1::DeliveryKey::from_seed(seed).map_err(|_| Error::Key)?;
    Ok(key.public_key().to_vec())
}
fn offline_scope(
    tag: &[u8],
    role: u8,
    original: &Path,
    backend: &Path,
) -> Result<Option<&'static str>> {
    let selected = original.starts_with(WALLET_W03_S06_ROOT);
    let backend_selected = backend.starts_with(WALLET_W03_S06_ROOT);
    if selected || backend_selected {
        need(selected && backend_selected, Error::Permission)?;
        need(tag == TAG && matches!(role, 5 | 6 | 8), Error::Permission)?;
        Ok(Some(WALLET_W03_S06_ROOT))
    } else {
        Ok(None)
    }
}
fn run(raw: &[u8]) -> Result<u8> {
    let mut r = Request {
        bytes: raw,
        at: 0,
        offline_root: None,
        s02_workspace: None,
        paths_read: 0,
        installed_protected: raw.starts_with(INSTALLED_PROTECTED_TAG),
    };
    let tag = r.take(TAG.len())?;
    need(
        tag == TAG
            || tag == S28_LOCAL_TAG
            || tag == DPOS_I5_TAG
            || tag == IN_PROCESS_TAG
            || tag == PROTECTED_COMPONENT_TAG
            || tag == RECEIVER_TAG
            || tag == INSTALLED_PROTECTED_TAG,
        Error::Encoding,
    )?;
    if tag == IN_PROCESS_TAG || tag == PROTECTED_COMPONENT_TAG {
        let root = r.path()?;
        let session: [u8; 32] = r.take(32)?.try_into().map_err(|_| Error::Encoding)?;
        let scope = COMPONENT.get().ok_or(Error::Permission)?;
        need(
            scope.root() == root && scope.session() == session,
            Error::Permission,
        )?;
        r.paths_read = 0;
    } else {
        need(COMPONENT.get().is_none(), Error::Permission)?;
    }
    let i5 = tag == DPOS_I5_TAG
        || tag == IN_PROCESS_TAG
        || tag == RECEIVER_TAG
        || tag == INSTALLED_PROTECTED_TAG;
    let capacity = if i5 {
        pndr_private::s28_capacity::DposI5Local::identity()
    } else {
        pndr_private::s28_capacity::S28Local::identity()
    };
    let role = r.take(1)?[0];
    protected_component_role(tag, role, COMPONENT.get().map(|scope| scope.root()))?;
    let local = tag != TAG
        && tag != PROTECTED_COMPONENT_TAG
        && (tag != IN_PROCESS_TAG || matches!(role, 2..=5));
    need(
        if local {
            matches!(role, 2 | 3 | 4 | 5)
        } else {
            matches!(role, 1 | 4 | 5 | 6 | 7 | 8)
        },
        Error::Permission,
    )?;
    let original_path = r.path()?;
    let backend_path = r.path()?;
    let gui_s25 = original_path.starts_with(GUI_S25_ROOT);
    if gui_s25 || backend_path.starts_with(GUI_S25_ROOT) {
        need(
            gui_s25 && backend_path.starts_with(GUI_S25_ROOT)
                && if cfg!(feature = "gui-s25-receiver-archive-opener") {
                    tag == RECEIVER_TAG && matches!(role, 3 | 5)
                } else {
                    tag != RECEIVER_TAG
                },
            Error::Permission,
        )?;
    }
    let installed = original_path.starts_with(INSTALLED_ROOT);
    if installed || backend_path.starts_with(INSTALLED_ROOT) {
        need(
            tag == DPOS_I5_TAG && installed_archive_factors(&original_path, &backend_path),
            Error::Permission,
        )?;
    }
    if r.s02_workspace.is_some() {
        need(tag == DPOS_I5_TAG, Error::Permission)?;
    }
    r.offline_root = offline_scope(tag, role, &original_path, &backend_path)?;
    if local && tag != IN_PROCESS_TAG {
        need(
            i5 == (r.s02_workspace.is_some()
                || gui_s25
                || installed
                || r.installed_protected
                || protected_roots().any(|root| original_path.starts_with(root))
                || original_path.starts_with(NAM_S10_PREFLIGHT_ROOT)
                || original_path.starts_with(NAM_S10_ROOT)
                || original_path.starts_with(NAM_S12_PREFLIGHT_ROOT)
                || original_path.starts_with(NAM_S12_ROOT)
                || original_path.starts_with(DPOS_S06_PREFLIGHT_ROOT)
                || original_path.starts_with(DPOS_S06_ROOT)
                || pndr_private::s28_grant::w16_w20_dpos_financial_roots()
                    .any(|root| original_path.starts_with(root))
                || pndr_private::s28_grant::VIEW_S03_ROOTS
                    .iter()
                    .chain(pndr_private::s28_grant::VIEW_S07_ROOTS.iter())
                    .chain(pndr_private::s28_grant::SWAPS_S04_ROOTS.iter())
                    .chain(pndr_private::s28_grant::SWAPS_S05_ROOTS.iter())
                    .chain(pndr_private::s28_grant::SWAPS_S06_ROOTS.iter())
                    .chain(pndr_private::s28_grant::SWAPS_S08_ROOTS.iter())
                    .chain(pndr_private::s28_grant::SWAPS_S09_ROOTS.iter())
                    .chain(pndr_private::s28_grant::SWAPS_S18_ROOTS.iter())
                    .chain(pndr_private::s28_grant::SWAPS_S07_ROOTS.iter())
                    .chain(pndr_private::s28_grant::WALLET_W03_S03_ROOTS.iter())
                    .chain(pndr_private::s28_grant::WALLET_W03_S05_ROOTS.iter())
                    .chain(pndr_private::s28_grant::WALLET_W03_S07_ROOTS.iter())
                    .chain(pndr_private::s28_grant::WALLET_W03_S08_ROOTS.iter())
                    .any(|root| original_path.starts_with(root))
                || original_path.starts_with(DPOS_I5_ROOT)
                || original_path.starts_with(DPOS_P6_ROOT)
                || original_path.starts_with(DPOS_P7_ROOT)
                || original_path.starts_with(DPOS_P9_ROOT)
                || original_path.starts_with(DPOS_P10_ROOT)
                || original_path.starts_with(DPOS_P11_ROOT)),
            Error::Context,
        )?;
    }
    // S28 binds the maintained current enrollment to its actual signed kit and
    // configurations. A request tag/root name cannot widen parser authority.
    let receiver_authority = if tag == RECEIVER_TAG {
        // Role 3 is the selected S11 archive opening. The historical
        // receiver dialect still handles only its local control records.
        need(
            matches!(role, 4 | 5)
                || (role == 3
                    && (original_path.parent() == Some(Path::new(GUI_S11_PROTECTED_ROOT))
                        || (cfg!(feature = "gui-s25-receiver-archive-opener")
                            && original_path.parent() == Some(Path::new(GUI_S25_PROTECTED_ROOT))))),
            Error::Permission,
        )?;
        let evidence = r.path()?;
        let expected = r.path()?;
        s28_scope(&[&original_path, &backend_path, &evidence, &expected])?;
        Some((Some(evidence), expected))
    } else if r.installed_protected {
        let expected = r.path()?;
        let root = Path::new(INSTALLED_ARCHIVE_ROOT);
        need(
            expected.as_os_str()
                == root.join(format!("receiver-expectations-{role}")).as_os_str(),
            Error::Permission,
        )?;
        Some((None, expected))
    } else {
        None
    };
    let local_authority = if local && receiver_authority.is_none() {
        let path = r.path()?;
        let kit = r.path()?;
        let config_a = r.path()?;
        let config_b = r.path()?;
        s28_scope(&[
            &original_path,
            &backend_path,
            &path,
            &kit,
            &config_a,
            &config_b,
        ])?;
        Some((path, kit, [config_a, config_b]))
    } else {
        None
    };
    let original_bytes = read(&original_path, 160)?;
    if let Some(scope) = COMPONENT.get() {
        need(
            original_bytes.as_slice() == scope.original(),
            Error::Context,
        )?;
    }
    let e = enrollment(&original_bytes)?;
    if let Some((evidence, expected)) = receiver_authority {
        let evidence = match evidence {
            Some(path) => read(&path, 128 * 1024)?,
            None => installed_receiver_evidence()?,
        };
        let expected = read(&expected, 256)?;
        need(expected.len() == 256, Error::Encoding)?;
        let expectations = pndr_private::s28_grant::ReceiverEndpointExpectations {
            original: expected[..160].try_into().map_err(|_| Error::Encoding)?,
            original_kit_digest: expected[160..192].try_into().map_err(|_| Error::Encoding)?,
            enrollment_digest: expected[192..224].try_into().map_err(|_| Error::Encoding)?,
            evidence_digest: expected[224..256].try_into().map_err(|_| Error::Encoding)?,
        };
        need(
            expectations.original.as_slice() == original_bytes.as_slice(),
            Error::Context,
        )?;
        pndr_private::s28_grant::verify_dpos_receiver_endpoint_evidence(&evidence, &expectations)
            .map_err(|_| Error::Context)?;
    }
    if role == 1 {
        r.end()?;
        absent(&backend_path)?;
        SoftwareBackend::enroll(e, Route::Recovery)?.write_owner_private_new(&backend_path)?;
        return Ok(role);
    }
    let before = read(&backend_path, 234)?;
    let backend = SoftwareBackend::read_owner_private(&backend_path, &e, Route::Recovery)?;
    need(
        before.as_slice() == read(&backend_path, 234)?.as_slice(),
        Error::Storage,
    )?;
    if let Some((current_enrollment, kit, configs)) = &local_authority {
        let current_enrollment = read(current_enrollment, 16384)?;
        let kit = read(kit, 16384)?;
        let config_a = read(&configs[0], 16384)?;
        let config_b = read(&configs[1], 16384)?;
        let mut original_bytes = [0u8; 160];
        for (slot, field) in [e.network, e.config, e.profile, e.genesis, e.vault]
            .iter()
            .enumerate()
        {
            original_bytes[slot * 32..(slot + 1) * 32].copy_from_slice(field);
        }
        // Static signed profile/config authority only. Actual provider admission
        // independently enforces current time, funding and remaining capacity.
        pndr_private::s28_grant::verify_local_archive_authority(
            &original_bytes,
            &current_enrollment,
            &kit,
            [&config_a, &config_b],
            capacity,
        )
        .map_err(|_| Error::Context)?;
    }
    if role == 7 || role == 8 {
        let input = r.path()?;
        let output = r.path()?;
        let public_out = r.path()?;
        r.end()?;
        need(output != public_out, Error::Context)?;
        absent(&output)?;
        absent(&public_out)?;
        if role == 7 {
            let record = read(&input, 1024)?;
            let public = delivery_record(&record, &e)?;
            write(&output, &backend.seal_owner_coordinator_packet(0, &record)?)?;
            write(&public_out, &public)?;
        } else {
            let cipher = read(&input, 65536)?;
            let record = backend.open_owner_coordinator_packet(0, &cipher)?;
            let public = delivery_record(&record, &e)?;
            write(&output, &record)?;
            write(&public_out, &public)?;
        }
    } else if role == 6 {
        let output = r.path()?;
        r.end()?;
        write(&output, &backend.recovery_public_key()?)?;
    } else if role == 4 || role == 5 {
        let input = r.path()?;
        let output = r.path()?;
        r.end()?;
        absent(&output)?;
        if local {
            s28_scope(&[&original_path, &input, &output])?;
        }
        if role == 4 {
            let plain = read(
                &input,
                pndr_private::s28_capacity::S28Local::CONTROL_PLAINTEXT_BYTES,
            )?;
            let cipher = if local {
                selected_local_intent_profile(&plain, capacity)?;
                backend.seal_owner_coordinator_packet_s28_local_v1(0, &plain)?
            } else {
                backend.seal_owner_coordinator_packet(0, &plain)?
            };
            write(&output, &cipher)?;
        } else {
            let cipher = read(
                &input,
                pndr_private::s28_capacity::S28Local::CONTROL_SEALED_BYTES,
            )?;
            let plain = if local {
                let plain = backend.open_owner_coordinator_packet_s28_local_v1(0, &cipher)?;
                selected_local_intent_profile(&plain, capacity)?;
                plain
            } else {
                backend.open_owner_coordinator_packet(0, &cipher)?
            };
            write(&output, &plain)?;
        }
    } else if role == 2 {
        let descriptor = r.path()?;
        let archive = r.path()?;
        let capsule_out = r.path()?;
        let stream_out = r.path()?;
        r.end()?;
        if local {
            s28_scope(&[
                &original_path,
                &descriptor,
                &archive,
                &capsule_out,
                &stream_out,
            ])?;
        }
        need(capsule_out != stream_out, Error::Context)?;
        absent(&capsule_out)?;
        absent(&stream_out)?;
        let d = read(&descriptor, 4096)?;
        if local {
            s28::check_descriptor(&d, &e)?;
        }
        let archive = read(&archive, s28::STREAM_CAP as usize)?;
        let mut stream = Vec::new();
        let capsule = s28::seal_archive(
            &backend.sealing_grant()?,
            &d,
            &mut Cursor::new(&*archive),
            &mut stream,
        )?
        .0
        .encode()?;
        need(stream.len() <= s28::SEALED_CAP as usize, Error::Bounds)?;
        write(&capsule_out, &capsule)?;
        write(&stream_out, &stream)?;
    } else {
        let capsule = r.path()?;
        let stream = r.path()?;
        let archive_out = r.path()?;
        let descriptor_out = r.path()?;
        r.end()?;
        if local {
            s28_scope(&[
                &original_path,
                &capsule,
                &stream,
                &archive_out,
                &descriptor_out,
            ])?;
        }
        need(archive_out != descriptor_out, Error::Context)?;
        absent(&archive_out)?;
        absent(&descriptor_out)?;
        let capsule = read(&capsule, 5623)?;
        if local {
            // Reject a foreign root codec before allocating its large stream.
            let _ = s28::Capsule::decode(&capsule)?;
        }
        let stream = read(&stream, s28::SEALED_CAP as usize)?;
        let capsule = s28::Capsule::decode(&capsule)?;
        s28::authenticate_to(
            &backend,
            &e,
            &capsule,
            &mut Cursor::new(&*stream),
            &archive_out,
        )?
        .write_descriptor_owner_private_new(&descriptor_out)?;
    }

    need(
        before.as_slice() == read(&backend_path, 234)?.as_slice(),
        Error::Storage,
    )?;
    Ok(role)
}
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("S17_ARCHIVE_OWNER_PANIC")));
    let before = metrics();
    let result = std::panic::catch_unwind(|| -> Result<u8> {
        unsafe {
            libc::umask(0o077);
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            need(
                libc::setrlimit(libc::RLIMIT_CORE, &limit) == 0,
                Error::Storage,
            )?;
        }
        let mut args = std::env::args_os().skip(1);
        let first = args.next().ok_or(Error::Encoding)?;
        if cfg!(feature = "gui-s25-receiver-archive-opener") {
            let request = Path::new(&first);
            let workspace = Path::new(GUI_S25_PROTECTED_ROOT);
            let expected = [3, 5].into_iter().find(|role| {
                request.as_os_str() == workspace.join(format!("owner-role-{role}.request")).as_os_str()
            }).ok_or(Error::Permission)?;
            need(args.next().is_none(), Error::Permission)?;
            let raw = read(request, REQUEST_CAP)?;
            need(
                raw.starts_with(RECEIVER_TAG) && raw.get(RECEIVER_TAG.len()) == Some(&expected),
                Error::Permission,
            )?;
            return run(&raw);
        }
        if first == "--protected-component-isolation-probe" {
            let root = PathBuf::from(args.next().ok_or(Error::Encoding)?);
            need(
                args.next().is_none()
                    && pndr_private::in_process_scope::ORDINARY_BALANCE_ROUTES
                        .into_iter()
                        .any(|route| root.as_os_str() == Path::new(route.worker).as_os_str()),
                Error::Permission,
            )?;
            protected_isolation(&root)?;
            println!("S02_R1_PROTECTED_ISOLATION_OK");
            return Ok(0);
        }
        let request = if first == "--in-process" {
            let root = PathBuf::from(args.next().ok_or(Error::Encoding)?);
            let encoded = args.next().ok_or(Error::Encoding)?;
            let encoded = encoded.to_str().ok_or(Error::Encoding)?;
            need(
                encoded.len() == 64 && encoded.bytes().all(|b| b.is_ascii_hexdigit()),
                Error::Encoding,
            )?;
            let mut session = [0; 32];
            for (i, out) in session.iter_mut().enumerate() {
                *out = u8::from_str_radix(&encoded[i * 2..i * 2 + 2], 16)
                    .map_err(|_| Error::Encoding)?;
            }
            let scope = pndr_private::in_process_scope::ComponentScope::open(&root, session)
                .map_err(|_| Error::Permission)?;
            COMPONENT.set(scope).map_err(|_| Error::Permission)?;
            PathBuf::from(args.next().ok_or(Error::Encoding)?)
        } else {
            PathBuf::from(first)
        };
        need(args.next().is_none(), Error::Encoding)?;
        if let Some(workspace) = s02_worker_root(&request) {
            need(request == workspace.join("request"), Error::Permission)?;
        }
        let raw = read(&request, REQUEST_CAP)?;
        if raw.starts_with(INSTALLED_PROTECTED_TAG) {
            let role = raw.get(INSTALLED_PROTECTED_TAG.len()).ok_or(Error::Encoding)?;
            need(
                request.as_os_str()
                    == Path::new(INSTALLED_ARCHIVE_ROOT)
                        .join(format!("owner-role-{role}.request"))
                        .as_os_str(),
                Error::Permission,
            )?;
        } else {
            need(!request.starts_with(INSTALLED_ARCHIVE_ROOT), Error::Permission)?;
        }
        run(&raw)
    })
    .unwrap_or(Err(Error::Storage));
    let after = metrics();
    let keygens = after.root_keygen.checked_sub(before.root_keygen);
    let unchanged = match result.as_ref() {
        Ok(1) => keygens == Some(1),
        Ok(_) => keygens == Some(0),
        Err(_) => true,
    };
    match if unchanged {
        result
    } else {
        Err(Error::Completeness)
    } {
        Ok(role) => println!("S17_ARCHIVE_OWNER_COMPLETE={role}"),
        Err(error) => {
            let class = match error {
                Error::Storage => 1,
                Error::Bounds => 2,
                Error::Encoding => 3,
                Error::Context | Error::Domain => 4,
                Error::Completeness => 5,
                Error::CapsuleAuthentication | Error::HpkeAuthentication => 6,
                Error::Permission => 7,
                _ => 8,
            };
            println!("S17_ARCHIVE_OWNER_REFUSED_CLASS={class}");
            std::process::exit(10);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn installed_protected_archive_scope_is_one_workspace_and_no_named_evidence() {
        let root = Path::new(INSTALLED_ARCHIVE_ROOT);
        let original = root.join("original");
        let expected = root.join("receiver-expectations-2");
        assert!(s28_scope(&[&original, &expected]).is_ok());
        for path in [
            root.join("nested/original"),
            root.join("nested/../receiver-expectations-2"),
            Path::new(INSTALLED_ROOT).join("q/original"),
        ] {
            assert!(s28_scope(&[&original, &path]).is_err());
        }
        // Adding a named evidence path selects the wrong expectation and
        // refuses before any attempt to read the anonymous evidence.
        let mut request = INSTALLED_PROTECTED_TAG.to_vec();
        request.push(2);
        for path in [&original, &root.join("selected-backend"), &root.join("receiver-evidence-2")] {
            let bytes = path.as_os_str().as_encoded_bytes();
            request.extend((bytes.len() as u32).to_be_bytes());
            request.extend(bytes);
        }
        assert!(matches!(run(&request), Err(Error::Permission)));
    }

    #[test]
    fn ordinary_component_requires_exact_scope_dialect_and_enrollment_roles() {
        for route in pndr_private::in_process_scope::ORDINARY_BALANCE_ROUTES {
            for role in 0..=9 {
                assert_eq!(
                    protected_component_role(
                        PROTECTED_COMPONENT_TAG,
                        role,
                        Some(Path::new(route.component))
                    )
                    .is_ok(),
                    matches!(role, 1 | 4 | 5 | 6 | 7 | 8)
                );
                for tag in [TAG, IN_PROCESS_TAG, S28_LOCAL_TAG, DPOS_I5_TAG] {
                    assert!(
                        protected_component_role(tag, role, Some(Path::new(route.component)))
                            .is_err()
                    );
                }
            }
            for foreign in [
                PathBuf::from(route.authority),
                PathBuf::from(route.worker),
                PathBuf::from(format!("{}-other", route.component)),
            ] {
                assert!(
                    protected_component_role(PROTECTED_COMPONENT_TAG, 1, Some(&foreign)).is_err()
                );
            }
            assert!(inside(&Path::new(route.worker).join("original")).is_err());
        }
        assert!(protected_component_role(PROTECTED_COMPONENT_TAG, 1, None).is_err());
    }
    #[test]
    fn w06_s09_translated_routes_are_exact_and_isolated() {
        for route in pndr_private::s28_grant::WALLET_W06_W10_S09_ROUTES {
            let path = Path::new(route.protected_root).join("original");
            assert!(s28_scope(&[&path]).is_ok());
            assert!(protected_roots().any(|root| root == route.protected_root));
            for other in pndr_private::s28_grant::WALLET_W06_W10_S09_ROUTES
                .into_iter()
                .filter(|other| other.root != route.root)
            {
                assert!(
                    s28_scope(&[&path, &Path::new(other.protected_root).join("original")]).is_err()
                );
            }
            for wrong in [
                Path::new(route.root).join("p/original"),
                PathBuf::from(format!("{}-neighbor/original", route.protected_root)),
                path.join("../original"),
            ] {
                assert!(s28_scope(&[&wrong]).is_err());
            }
        }
    }
    #[test]
    fn b04_archive_scopes_refuse_cross_owner_and_account_material() {
        let scopes = [
            pndr_private::s28_grant::DPOS_B04_PROTECTED_WORKER_ROOT,
            pndr_private::s28_grant::DPOS_B04_RECOVERED_PROTECTED_WORKER_ROOT,
            pndr_private::s28_grant::DPOS_B04_RECIPIENT_PROTECTED_WORKER_ROOT,
        ];
        for selected in scopes {
            let root = Path::new(selected);
            let original = root.join("input-0");
            assert!(inside(&original).is_ok());
            assert!(s28_scope(&[&original, &root.join("input-1")]).is_ok());
            assert!(protected_roots().any(|candidate| candidate == selected));
            for other in scopes.into_iter().filter(|other| *other != selected) {
                assert!(s28_scope(&[&original, &Path::new(other).join("input-1")]).is_err());
            }
            for foreign in [
                "vault/account/original",
                "recovered/account/original",
                "recipient/account/original",
                "p/send/original",
                "q/send/original",
            ] {
                let path = Path::new(pndr_private::s28_grant::DPOS_B04_ROOT).join(foreign);
                assert!(inside(&path).is_err());
                assert!(s28_scope(&[&original, &path]).is_err());
            }
            assert!(inside(&root.join("../input-0")).is_err());
        }
    }

    #[test]
    fn b06_archive_scope_is_only_its_isolated_worker_directory() {
        let root = Path::new(pndr_private::s28_grant::DPOS_B06_PROTECTED_WORKER_ROOT);
        let original = root.join("input-0");
        let backend = root.join("input-1");
        assert!(inside(&original).is_ok());
        assert!(s28_scope(&[&original, &backend]).is_ok());
        assert!(protected_roots().any(|selected| Path::new(selected) == root));
        for foreign in [
            Path::new(pndr_private::s28_grant::DPOS_B06_ROOT).join("vault/account/original"),
            PathBuf::from(format!("{}-other/input-0", root.display())),
            root.parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("financial-02/protected-worker/input-0"),
        ] {
            assert!(inside(&foreign).is_err());
            assert!(s28_scope(&[&original, &foreign]).is_err());
        }
    }

    #[test]
    fn w03_s06_offline_route_only_opens_original_factors_within_one_root() {
        let root = Path::new(WALLET_W03_S06_ROOT);
        let original = root.join("check/original");
        let backend = root.join("check/software-backend");
        assert!(inside(&original).is_ok());
        assert!(inside(&root.with_file_name("w03-s06-other").join("original")).is_err());
        for tag in [TAG, S28_LOCAL_TAG, DPOS_I5_TAG] {
            for role in 1..=8 {
                assert_eq!(
                    offline_scope(tag, role, &original, &backend).is_ok(),
                    tag == TAG && matches!(role, 5 | 6 | 8)
                );
            }
        }
        let foreign = Path::new(NAM_S12_ROOT).join("check/input");
        assert!(offline_scope(TAG, 5, &original, &foreign).is_err());
        assert!(offline_scope(TAG, 5, &foreign, &backend).is_err());
        let encode_path = |path: &Path| {
            let raw = path.to_str().unwrap().as_bytes();
            let mut bytes = (raw.len() as u32).to_be_bytes().to_vec();
            bytes.extend(raw);
            bytes
        };
        for (selected, candidate, allowed) in [
            (Some(WALLET_W03_S06_ROOT), root.join("check/output"), true),
            (Some(WALLET_W03_S06_ROOT), foreign, false),
            (None, root.join("check/output"), false),
        ] {
            let bytes = encode_path(&candidate);
            let mut request = Request {
                bytes: &bytes,
                at: 0,
                offline_root: selected,
                s02_workspace: None,
                paths_read: 2,
                installed_protected: false,
            };
            assert_eq!(request.path().is_ok(), allowed);
        }
    }
    #[test]
    fn swaps_s04_archive_requires_exact_fresh_fixture_and_original_pair_framing() {
        for selected in pndr_private::s28_grant::SWAPS_S04_ROOTS {
            let root = Path::new(selected);
            let original = root.join("restored/bob/original-inputs/original");
            let backend = root.join("restored/bob/original-inputs/software-backend");
            assert!(s28_scope(&[&original, &backend, &root.join("q/enrollment")]).is_ok());
            assert!(
                s28_scope(&[&original, &Path::new(NAM_S12_ROOT).join("q/enrollment")]).is_err()
            );
            for other in pndr_private::s28_grant::SWAPS_S04_ROOTS
                .into_iter()
                .filter(|other| *other != selected)
            {
                assert!(s28_scope(&[&original, &Path::new(other).join("q/enrollment")]).is_err());
            }
            assert!(inside(&root.join("restored/alice/original-inputs/original")).is_err());
            let mut request = S28_LOCAL_TAG.to_vec();
            request.push(2);
            for path in [&original, &backend] {
                let raw = path.as_os_str().as_encoded_bytes();
                request.extend((raw.len() as u32).to_be_bytes());
                request.extend(raw);
            }
            assert!(matches!(run(&request), Err(Error::Context)));
            for text in [
                format!("{selected}-other/q/enrollment"),
                format!("{selected}/q/../p/enrollment"),
                format!("{selected}//q/enrollment"),
            ] {
                assert!(inside(Path::new(&text)).is_err());
            }
        }
        for refused in [
            "r17",
            "preflight-02",
            "preflight-03",
            "preflight-04",
            "preflight-05",
            "preflight-06",
            "run-02",
            "run-03",
            "run-04",
        ] {
            let other = Path::new(SWAPS_S04_ROOT)
                .parent()
                .unwrap()
                .join(refused)
                .join("q/enrollment");
            assert!(inside(&other).is_err());
        }
        let retained = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S06-FINISH/v1",
        );
        for name in ["preflight-06", "run-04"] {
            assert!(inside(&retained.join(name).join("q/enrollment")).is_err());
        }
    }
    #[test]
    fn dpos_s06_archive_requires_exact_fresh_fixture_and_original_pair_framing() {
        for selected in [DPOS_S06_PREFLIGHT_ROOT, DPOS_S06_ROOT]
            .into_iter()
            .chain(pndr_private::s28_grant::VIEW_S03_ROOTS)
            .chain(pndr_private::s28_grant::VIEW_S07_ROOTS)
            .chain(pndr_private::s28_grant::WALLET_W03_S03_ROOTS)
            .chain(pndr_private::s28_grant::WALLET_W03_S05_ROOTS)
            .chain(pndr_private::s28_grant::WALLET_W03_S07_ROOTS)
            .chain(pndr_private::s28_grant::WALLET_W03_S08_ROOTS)
        {
            let root = Path::new(selected);
            let third = root.parent().unwrap().join("r3/q/enrollment");
            assert!(inside(&third).is_err());
            assert!(s28_scope(&[&third]).is_err());
            for other in ROOTS.into_iter().filter(|other| *other != selected) {
                assert!(
                    s28_scope(&[
                        &root.join("q/enrollment"),
                        &Path::new(other).join("q/enrollment")
                    ])
                    .is_err()
                );
            }
            let original = root.join("restored/bob/original-inputs/original");
            let backend = root.join("restored/bob/original-inputs/software-backend");
            assert!(s28_scope(&[&original, &backend, &root.join("q/enrollment")]).is_ok());
            assert!(
                s28_scope(&[&original, &Path::new(NAM_S12_ROOT).join("q/enrollment")]).is_err()
            );
            let other = Path::new(if selected == DPOS_S06_ROOT {
                DPOS_S06_PREFLIGHT_ROOT
            } else {
                DPOS_S06_ROOT
            });
            assert!(s28_scope(&[&original, &other.join("q/enrollment")]).is_err());
            let mut request = S28_LOCAL_TAG.to_vec();
            request.push(2);
            for path in [&original, &backend] {
                let raw = path.as_os_str().as_encoded_bytes();
                request.extend((raw.len() as u32).to_be_bytes());
                request.extend(raw);
            }
            assert!(matches!(run(&request), Err(Error::Context)));
            for text in [
                format!("{selected}-other/q/enrollment"),
                format!("{selected}/q/../p/enrollment"),
                format!("{selected}//q/enrollment"),
            ] {
                assert!(inside(Path::new(&text)).is_err());
            }
        }
        for refused in [
            "preflight-01",
            "preflight-03",
            "preflight-04",
            "preflight-05",
            "preflight-06",
            "run-01",
            "run-03",
            "run-04",
        ] {
            let other = Path::new(DPOS_S06_ROOT)
                .parent()
                .unwrap()
                .join(refused)
                .join("q/enrollment");
            assert!(inside(&other).is_err());
        }
        let retained = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S06-FINISH/v1",
        );
        for name in ["preflight-06", "run-04"] {
            assert!(inside(&retained.join(name).join("q/enrollment")).is_err());
        }
    }
    #[test]
    fn nam_s12_archive_requires_exact_fixture_and_i5_framing() {
        for retained in ["preflight-01", "preflight-02", "preflight-03"] {
            let retained = Path::new(NAM_S12_ROOT)
                .parent()
                .unwrap()
                .join(retained)
                .join("restored/bob/original-inputs/original");
            assert!(inside(&retained).is_err());
            assert!(s28_scope(&[&retained]).is_err());
        }
        for selected in [NAM_S12_PREFLIGHT_ROOT, NAM_S12_ROOT] {
            let root = Path::new(selected);
            let original = root.join("restored/bob/original-inputs/original");
            let backend = root.join("restored/bob/original-inputs/software-backend");
            assert!(s28_scope(&[&original, &backend, &root.join("q/enrollment")]).is_ok());
            let foreign = Path::new(if selected == NAM_S12_ROOT {
                NAM_S12_PREFLIGHT_ROOT
            } else {
                NAM_S12_ROOT
            })
            .join("q/enrollment");
            assert!(s28_scope(&[&original, &foreign]).is_err());
            let mut request = S28_LOCAL_TAG.to_vec();
            request.push(2);
            for path in [&original, &backend] {
                let bytes = path.as_os_str().as_encoded_bytes();
                request.extend((bytes.len() as u32).to_be_bytes());
                request.extend(bytes);
            }
            assert!(matches!(run(&request), Err(Error::Context)));
            for text in [
                format!("{selected}-extra/q/enrollment"),
                format!("{selected}/q/../p/enrollment"),
                format!("{selected}//q/enrollment"),
            ] {
                assert!(inside(Path::new(&text)).is_err());
            }
        }
    }
    #[test]
    fn nam_s10_archive_scope_binds_exact_fixture_and_current_capacity() {
        for root in [NAM_S10_PREFLIGHT_ROOT, NAM_S10_ROOT] {
            let root = Path::new(root);
            for owner in ["p", "q", "r"] {
                let original = root.join("w").join(owner).join("original");
                let backend = root.join("w").join(owner).join("recovery-backend");
                let enrollment = root.join(owner).join("enrollment");
                assert!(s28_scope(&[&original, &backend, &enrollment]).is_ok());
                let foreign = Path::new(if root == Path::new(NAM_S10_ROOT) {
                    NAM_S10_PREFLIGHT_ROOT
                } else {
                    NAM_S10_ROOT
                })
                .join("w/p/original");
                assert!(s28_scope(&[&original, &foreign]).is_err());
                // A predecessor S28 tag cannot select I5 capacity by path alone.
                let mut request = S28_LOCAL_TAG.to_vec();
                request.push(2);
                for path in [&original, &backend] {
                    let bytes = path.as_os_str().as_encoded_bytes();
                    request.extend((bytes.len() as u32).to_be_bytes());
                    request.extend(bytes);
                }
                assert!(matches!(run(&request), Err(Error::Context)));
            }
            for path in [
                root.join("w/p/../q/original"),
                PathBuf::from(format!("{}-other/w/p/original", root.display())),
                root.parent().unwrap().join("run-02/w/p/original"),
                root.parent().unwrap().join("preflight-01/w/p/original"),
                root.parent().unwrap().join("preflight-02/w/p/original"),
                root.parent().unwrap().join("preflight-04/w/p/original"),
            ] {
                assert!(inside(&path).is_err());
                assert!(s28_scope(&[&path]).is_err());
            }
        }
    }
    #[test]
    fn w06_r3_translated_worker_scope_requires_exact_root_and_i5_codec() {
        let root = Path::new(W06_S06_R3_PROTECTED_ROOT);
        let original = root.join("input-0");
        let backend = root.join("input-1");
        assert!(inside(&root.join("request")).is_ok());
        assert!(s28_scope(&[&original, &backend, &root.join("operation-0")]).is_ok());
        for foreign in [
            PathBuf::from(format!("{W06_S06_R3_PROTECTED_ROOT}-other/input-0")),
            root.parent().unwrap().join("neighbor/input-0"),
            root.parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("w6s11/protected-worker/input-0"),
            root.join("../protected-worker/input-0"),
        ] {
            assert!(inside(&foreign).is_err());
            assert!(s28_scope(&[&original, &foreign]).is_err());
        }
        for old in [
            W06_S06_PROTECTED_ROOT,
            W06_S06_R2_PRIMARY_PROTECTED_ROOT,
            W06_S06_R2_REPLACEMENT_PROTECTED_ROOT,
        ] {
            assert!(inside(&Path::new(old).join("input-0")).is_ok());
            assert!(s28_scope(&[&original, &Path::new(old).join("input-1")]).is_err());
        }
        let request = |tag: &[u8]| {
            let mut raw = tag.to_vec();
            raw.push(2);
            for path in [&original, &backend] {
                let value = path.as_os_str().as_encoded_bytes();
                raw.extend((value.len() as u32).to_be_bytes());
                raw.extend(value);
            }
            raw
        };
        // No file is opened: the current codec reaches its missing authority
        // fields, while the historical codec refuses before that parse.
        assert!(matches!(run(&request(DPOS_I5_TAG)), Err(Error::Encoding)));
        assert!(matches!(run(&request(S28_LOCAL_TAG)), Err(Error::Context)));
    }

    #[test]
    fn s10_translated_routes_keep_exact_protected_scope_and_codec() {
        for route in pndr_private::s28_grant::WALLET_W06_W10_S10_ROUTES {
            let root = Path::new(route.protected_root);
            assert_eq!(root.parent(), Some(Path::new(route.root)));
            assert!(local_roots().any(|candidate| candidate == route.protected_root));
            assert!(protected_roots().any(|candidate| candidate == route.protected_root));
            let original = root.join("input-0");
            let backend = root.join("input-1");
            assert!(s28_scope(&[&original, &backend, &root.join("operation-0")]).is_ok());
            for wrong in [
                PathBuf::from(format!("{}-other/input-0", route.protected_root)),
                root.join("../protected-worker/input-0"),
                Path::new(route.owner).join("original"),
            ] {
                assert!(inside(&wrong).is_err());
                assert!(s28_scope(&[&original, &wrong]).is_err());
            }
            let mut request = DPOS_I5_TAG.to_vec();
            request.push(2);
            for path in [&original, &backend] {
                let raw = path.as_os_str().as_encoded_bytes();
                request.extend((raw.len() as u32).to_be_bytes());
                request.extend(raw);
            }
            assert!(matches!(run(&request), Err(Error::Encoding)));
            request[..DPOS_I5_TAG.len()].copy_from_slice(S28_LOCAL_TAG);
            assert!(matches!(run(&request), Err(Error::Context)));
        }
    }
    #[test]
    fn s07r1_translated_route_uses_exact_protected_scope() {
        let root = Path::new(S07R1_PROTECTED_ROOT);
        assert_eq!(
            root.parent(),
            Some(Path::new(
                pndr_private::s28_grant::WALLET_W06_W10_S07R1_ROOT
            ))
        );
        assert!(local_roots().any(|candidate| candidate == S07R1_PROTECTED_ROOT));
        assert!(protected_roots().any(|candidate| candidate == S07R1_PROTECTED_ROOT));
        let original = root.join("input-0");
        let backend = root.join("input-1");
        assert!(s28_scope(&[&original, &backend, &root.join("operation-0")]).is_ok());
        for wrong in [
            PathBuf::from(format!("{S07R1_PROTECTED_ROOT}-other/input-0")),
            root.join("../protected-worker/input-0"),
            root.parent().unwrap().join("source/account/original"),
        ] {
            assert!(inside(&wrong).is_err());
            assert!(s28_scope(&[&original, &wrong]).is_err());
        }
    }
    #[test]
    fn w06_r4_translated_routes_keep_parser_scope_codec_and_isolation() {
        for route in pndr_private::s28_grant::WALLET_W06_W10_S06_R4_ROUTES
            .into_iter()
            .chain(pndr_private::s28_grant::WALLET_W06_W10_S06_R5_ROUTES)
        {
            let root = Path::new(route.protected_root);
            assert_eq!(root.parent(), Some(Path::new(route.root)));
            assert!(local_roots().any(|candidate| candidate == route.protected_root));
            assert!(protected_roots().any(|candidate| candidate == route.protected_root));
            let original = root.join("input-0");
            let backend = root.join("input-1");
            assert!(inside(&original).is_ok());
            assert!(s28_scope(&[&original, &backend, &root.join("operation-0")]).is_ok());
            for wrong in [
                PathBuf::from(format!("{}-other/input-0", route.protected_root)),
                Path::new(route.root).join("neighbor/input-0"),
                root.join("../protected-worker/input-0"),
                root.parent()
                    .unwrap()
                    .parent()
                    .unwrap()
                    .join("w6s11/protected-worker/input-0"),
            ] {
                assert!(inside(&wrong).is_err());
                assert!(s28_scope(&[&original, &wrong]).is_err());
            }
            for other in pndr_private::s28_grant::WALLET_W06_W10_S06_R4_ROUTES
                .into_iter()
                .chain(pndr_private::s28_grant::WALLET_W06_W10_S06_R5_ROUTES)
            {
                if other.root != route.root {
                    assert!(
                        s28_scope(&[&original, &Path::new(other.protected_root).join("input-1")])
                            .is_err()
                    );
                }
            }
            let request = |tag: &[u8], role: u8| {
                let mut raw = tag.to_vec();
                raw.push(role);
                for path in [&original, &backend] {
                    let value = path.as_os_str().as_encoded_bytes();
                    raw.extend((value.len() as u32).to_be_bytes());
                    raw.extend(value);
                }
                raw
            };
            assert!(matches!(
                run(&request(DPOS_I5_TAG, 2)),
                Err(Error::Encoding)
            ));
            assert!(matches!(
                run(&request(S28_LOCAL_TAG, 2)),
                Err(Error::Context)
            ));
            assert!(matches!(
                run(&request(DPOS_I5_TAG, 1)),
                Err(Error::Permission)
            ));
            // A host checkout cannot satisfy translated-worker isolation.
            assert!(protected_isolation(root).is_err());
            assert!(parent(&original).is_err());
        }
    }

    #[test]
    fn i5_shared_control_primitive_requires_distinct_plaintext_profile() {
        let selected = pndr_private::s28_capacity::DposI5Local::identity();
        let old = pndr_private::s28_capacity::S28Local::identity();
        let mut plain = b"PNDRPUBI\x04".to_vec();
        plain.extend(selected);
        assert!(selected_local_intent_profile(&plain, selected).is_ok());
        assert!(selected_s28_intent_profile(&plain).is_err());
        assert!(selected_local_intent_profile(&plain, old).is_err());
        plain[8] = 3;
        assert!(selected_local_intent_profile(&plain, selected).is_err());
        plain[9..41].copy_from_slice(&old);
        assert!(selected_s28_intent_profile(&plain).is_ok());
        assert!(selected_local_intent_profile(&plain, selected).is_err());
    }

    #[test]
    fn p10_archive_scope_is_exact_and_preserves_local_codec_roles() {
        let root = Path::new(DPOS_P10_ROOT);
        let original = root.join("w/operator/original");
        let imported = root.join("restored/operator/original-inputs/original");
        let provider = root.join("p/enrollment");
        for source in [&original, &imported] {
            assert!(inside(source).is_ok());
            assert!(s28_scope(&[source, &provider]).is_ok());
        }
        for other in [
            root.parent().unwrap().join("run-01/w/operator/original"),
            root.parent().unwrap().join("run-02/w/operator/original"),
            root.parent().unwrap().join("run-03/w/operator/original"),
            root.parent().unwrap().join("run-05/w/operator/original"),
            root.join("w/operator/../original"),
            PathBuf::from(format!("{DPOS_P10_ROOT}-other/w/operator/original")),
        ] {
            assert!(inside(&other).is_err());
            assert!(s28_scope(&[&other]).is_err());
        }
        assert!(s28_scope(&[&original, &Path::new(DPOS_P9_ROOT).join("p/enrollment")]).is_err());
        for tag in [S28_LOCAL_TAG, DPOS_I5_TAG] {
            let mut request = tag.to_vec();
            request.push(1);
            assert!(matches!(run(&request), Err(Error::Permission)));
        }
    }

    #[test]
    fn p11_archive_scope_preserves_same_root_and_codec_boundaries() {
        let root = Path::new(DPOS_P11_ROOT);
        let original = root.join("w/operator/original");
        let imported = root.join("restored/operator/original-inputs/original");
        let provider = root.join("p/enrollment");
        for source in [&original, &imported] {
            assert!(inside(source).is_ok());
            assert!(s28_scope(&[source, &provider]).is_ok());
        }
        for other in [
            root.parent().unwrap().join("run-02/w/operator/original"),
            root.parent().unwrap().join("run-03/w/operator/original"),
            root.join("w/operator/../original"),
            PathBuf::from(format!("{DPOS_P11_ROOT}-other/w/operator/original")),
        ] {
            assert!(inside(&other).is_err());
            assert!(s28_scope(&[&other]).is_err());
        }
        assert!(s28_scope(&[&original, &Path::new(DPOS_P10_ROOT).join("p/enrollment")]).is_err());
        for tag in [S28_LOCAL_TAG, DPOS_I5_TAG] {
            let mut request = tag.to_vec();
            request.push(1);
            assert!(matches!(run(&request), Err(Error::Permission)));
        }
    }

    /// An actual hash-pinned executable sees only synthetic private backend data
    /// under the exact P11 paths. The mount overlay leaves the real prospective
    /// restore destination absent, and hides every retained native fixture.
    #[test]
    #[ignore = "requires CEC_P11_ARCHIVE_WORKER, CEC_P11_ARCHIVE_WORKER_SHA256 and bubblewrap"]
    fn p11_frozen_binary_accepts_original_and_imported_namespaces_and_refuses_substitution() {
        let worker =
            PathBuf::from(std::env::var_os("CEC_P11_ARCHIVE_WORKER").expect("FROZEN_WORKER"));
        let expected = std::env::var("CEC_P11_ARCHIVE_WORKER_SHA256").expect("FROZEN_WORKER_HASH");
        frozen_archive_namespaces(Path::new(DPOS_P11_ROOT), &worker, &expected);
    }

    #[test]
    #[ignore = "requires CEC_W03_S07_ARCHIVE_WORKER, SHA256 and bubblewrap; disposable mount overlay only"]
    fn w03_s07_frozen_binary_accepts_staged_import_checker_and_restored_namespaces() {
        let worker =
            PathBuf::from(std::env::var_os("CEC_W03_S07_ARCHIVE_WORKER").expect("FROZEN_WORKER"));
        let expected =
            std::env::var("CEC_W03_S07_ARCHIVE_WORKER_SHA256").expect("FROZEN_WORKER_HASH");
        frozen_archive_namespaces(
            Path::new(pndr_private::s28_grant::WALLET_W03_S07_ROOTS[0]),
            &worker,
            &expected,
        );
    }

    /// Real enrollment/key opening in a mount overlay; no prospective or retained
    /// fixture, original wallet, provider or financial operation is accessed.
    #[test]
    #[ignore = "requires CEC_S06_ARCHIVE_WORKER, CEC_S06_ARCHIVE_WORKER_SHA256 and bubblewrap"]
    fn s06_frozen_binary_accepts_current_namespaces_and_refuses_retired_roots() {
        let worker =
            PathBuf::from(std::env::var_os("CEC_S06_ARCHIVE_WORKER").expect("FROZEN_WORKER"));
        let expected = std::env::var("CEC_S06_ARCHIVE_WORKER_SHA256").expect("FROZEN_WORKER_HASH");
        for root in [DPOS_S06_PREFLIGHT_ROOT, DPOS_S06_ROOT]
            .into_iter()
            .chain(pndr_private::s28_grant::VIEW_S03_ROOTS)
            .chain(pndr_private::s28_grant::VIEW_S07_ROOTS)
            .chain(pndr_private::s28_grant::WALLET_W03_S03_ROOTS)
            .chain(pndr_private::s28_grant::WALLET_W03_S05_ROOTS)
            .chain(pndr_private::s28_grant::WALLET_W03_S07_ROOTS)
            .chain(pndr_private::s28_grant::WALLET_W03_S08_ROOTS)
        {
            frozen_archive_namespaces(Path::new(root), &worker, &expected);
        }
    }

    /// Exercise the actual S04 checking-capture path with disposable factors;
    /// the overlay hides all retained S04 runs and never contacts a provider.
    #[test]
    #[ignore = "requires CEC_SWAPS_S04_ARCHIVE_WORKER, CEC_SWAPS_S04_ARCHIVE_WORKER_SHA256 and bubblewrap"]
    fn swaps_s04_frozen_binary_checks_kit_workspace_and_refuses_foreign_restores() {
        let worker =
            PathBuf::from(std::env::var_os("CEC_SWAPS_S04_ARCHIVE_WORKER").expect("FROZEN_WORKER"));
        let expected =
            std::env::var("CEC_SWAPS_S04_ARCHIVE_WORKER_SHA256").expect("FROZEN_WORKER_HASH");
        let root = Path::new(SWAPS_S04_ROOT).parent().unwrap().join("r10");
        assert!(
            pndr_private::s28_grant::SWAPS_S04_ROOTS
                .into_iter()
                .any(|selected| root == Path::new(selected)),
            "S04_CURRENT_CHECK_NAMESPACE_REQUIRED"
        );
        frozen_archive_namespaces(&root, &worker, &expected);
    }

    /// Genuine original-kit enrollment and seal/open in a disposable mount
    /// overlay. The only restored path is the selected Bob destination; this
    /// neither opens the live fixture nor starts any provider/native service.
    #[test]
    #[ignore = "requires CEC_SWAPS_S18_ARCHIVE_WORKER, CEC_SWAPS_S18_ARCHIVE_WORKER_SHA256 and bubblewrap"]
    fn swaps_s18_frozen_binary_keeps_original_factors_and_exact_bob_restore() {
        let worker =
            PathBuf::from(std::env::var_os("CEC_SWAPS_S18_ARCHIVE_WORKER").expect("FROZEN_WORKER"));
        let expected =
            std::env::var("CEC_SWAPS_S18_ARCHIVE_WORKER_SHA256").expect("FROZEN_WORKER_HASH");
        frozen_archive_namespaces(
            Path::new(pndr_private::s28_grant::SWAPS_S18_ROOTS[0]),
            &worker,
            &expected,
        );
    }

    #[test]
    #[ignore = "requires CEC_SWAPS_S18_ARCHIVE_WORKER, CEC_SWAPS_S18_ARCHIVE_WORKER_SHA256 and bubblewrap"]
    fn swaps_s18_r3_frozen_binary_keeps_original_factors_and_exact_bob_restore() {
        let worker =
            PathBuf::from(std::env::var_os("CEC_SWAPS_S18_ARCHIVE_WORKER").expect("FROZEN_WORKER"));
        let expected =
            std::env::var("CEC_SWAPS_S18_ARCHIVE_WORKER_SHA256").expect("FROZEN_WORKER_HASH");
        frozen_archive_namespaces(
            Path::new(pndr_private::s28_grant::SWAPS_S18_ROOTS[1]),
            &worker,
            &expected,
        );
    }

    fn frozen_archive_namespaces(root: &Path, worker: &Path, expected: &str) {
        use sha2::{Digest, Sha256};
        use std::{os::unix::fs::DirBuilderExt, process::Command, time::SystemTime};
        assert!(worker.is_absolute() && worker.canonicalize().unwrap() == worker);
        assert!(!worker.starts_with(root.parent().unwrap().parent().unwrap()));
        let metadata = fs::symlink_metadata(&worker).unwrap();
        assert!(metadata.is_file() && !metadata.file_type().is_symlink());
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
        assert_eq!(metadata.mode() & 0o7777, 0o500);
        assert_eq!(expected.len(), 64);
        assert!(
            expected
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        let check_worker = || {
            assert_eq!(
                Sha256::digest(fs::read(&worker).unwrap())
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
                expected
            )
        };
        check_worker();
        let swaps_s18 = pndr_private::s28_grant::SWAPS_S18_ROOTS
            .into_iter()
            .any(|selected| root == Path::new(selected));
        // This fresh component shares one immutable executable. Its complete
        // identity was checked above; metadata closes each child incarnation
        // without hashing that same object twice per invocation.
        let worker_metadata = |m: &fs::Metadata| {
            (
                m.dev(),
                m.ino(),
                m.mode(),
                m.uid(),
                m.len(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
                m.nlink(),
            )
        };
        let checked_worker_metadata = worker_metadata(&metadata);
        let check_selected_worker = || {
            if swaps_s18 {
                assert_eq!(
                    worker_metadata(&fs::symlink_metadata(worker).unwrap()),
                    checked_worker_metadata
                );
            } else {
                check_worker();
            }
        };
        let owned = std::env::temp_dir().join(format!(
            "cec-frozen-archive-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&owned).unwrap();
        assert!(fs::read_dir(&owned).unwrap().next().is_none());
        let shadow = owned.join("run");
        fs::DirBuilder::new().mode(0o700).create(&shadow).unwrap();
        let write_private = |path: &Path, bytes: &[u8]| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            file.write_all(bytes).unwrap();
            file.sync_all().unwrap();
        };
        write_private(
            &owned.join("ARCHIVE-NAMESPACE-PREFLIGHT"),
            b"disposable synthetic backend only\n",
        );
        let swaps_s04 = pndr_private::s28_grant::SWAPS_S04_ROOTS
            .into_iter()
            .any(|selected| root == Path::new(selected));
        let namespaces: &[(&str, &str)] = if swaps_s18 {
            &[
                ("original-p", "service-inputs/w/p"),
                ("original-q", "service-inputs/w/q"),
                ("original-r", "service-inputs/w/r"),
                ("original-validator3", "service-inputs/w/validator3"),
                ("imported", "restored/bob/original-inputs"),
            ]
        } else if pndr_private::s28_grant::WALLET_W03_S07_ROOTS
            .iter()
            .any(|r| root == Path::new(r))
        {
            &[
                ("original-p", "w/p"),
                ("original-q", "w/q"),
                ("import-p", "imports/p/originals"),
                ("import-q", "imports/q/originals"),
                ("checker", "recovery-checks/factor-check"),
                ("restored-p", "restored/p/original-inputs"),
                ("restored-q", "restored/q/original-inputs"),
            ]
        } else if root == Path::new(DPOS_P11_ROOT) {
            &[
                ("original", "w/operator"),
                ("imported", "restored/operator/original-inputs"),
            ]
        } else if swaps_s04 {
            &[
                ("original", "w/p"),
                ("imported", "restored/bob/original-inputs"),
                ("checking", "recovery-checks/kit-check-0"),
            ]
        } else {
            &[
                ("original", "w/p"),
                ("imported", "restored/bob/original-inputs"),
            ]
        };
        for &(_, path) in namespaces {
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(shadow.join(path))
                .unwrap();
        }
        let encode = |tag: &[u8], role: u8, paths: &[&Path]| {
            let mut raw = tag.to_vec();
            raw.push(role);
            for path in paths {
                let bytes = path.to_str().unwrap().as_bytes();
                raw.extend((bytes.len() as u32).to_be_bytes());
                raw.extend(bytes);
            }
            raw
        };
        let invoke = |name: &str, raw: &[u8]| {
            write_private(&shadow.join(name), raw);
            check_selected_worker();
            // Hide the retained family before making either selected run path.
            // In particular, an absent R3 is created only in this child tmpfs;
            // neither its host path nor any retained sibling is opened here.
            let output = Command::new("bwrap")
                .args([
                    "--ro-bind",
                    "/",
                    "/",
                    "--dev",
                    "/dev",
                    "--proc",
                    "/proc",
                    "--unshare-user",
                    "--die-with-parent",
                    "--tmpfs",
                ])
                .arg(root.parent().unwrap().parent().unwrap())
                .arg("--dir")
                .arg(root.parent().unwrap())
                .arg("--dir")
                .arg(root)
                .arg("--bind")
                .arg(&shadow)
                .arg(root)
                .arg(&worker)
                .arg(root.join(name))
                .output()
                .expect("ISOLATED_FROZEN_WORKER");
            check_selected_worker();
            output
        };
        let context = [1u8; 160];
        let mut saved_s18_bob_backend: Option<Zeroizing<Vec<u8>>> = None;
        for &(name, relative) in namespaces {
            let source = root.join(relative).join("original");
            let backend = root.join(relative).join("software-backend");
            let host_source = shadow.join(relative).join("original");
            write_private(&host_source, &context);
            let host_backend = shadow.join(relative).join("software-backend");
            if swaps_s18 && name == "imported" {
                // The destination receives the saved exact original factor;
                // there is no new enrollment or original-source fallback.
                write_private(
                    &host_backend,
                    saved_s18_bob_backend
                        .as_ref()
                        .expect("S18_ORIGINAL_BOB_FACTOR"),
                );
                fs::rename(
                    shadow.join("service-inputs/w/q"),
                    owned.join("source-bob-denied"),
                )
                .unwrap();
                assert!(!shadow.join("service-inputs/w/q").exists());
            } else {
                let enrolled = invoke(
                    &format!("{name}-enroll.request"),
                    &encode(TAG, 1, &[&source, &backend]),
                );
                assert!(enrolled.status.success(), "ACTUAL_NAMESPACE_ENROLL_REFUSED");
                assert_eq!(enrolled.stdout, b"S17_ARCHIVE_OWNER_COMPLETE=1\n");
            }
            // The host inspects synthetic bytes; no lost-device authority exists.
            let expected_enrollment = enrollment(&context).unwrap();
            SoftwareBackend::read_owner_private(
                &host_backend,
                &expected_enrollment,
                Route::Recovery,
            )
            .expect("GENUINE_BACKEND");
            let before = fs::read(&host_backend).unwrap();
            if swaps_s18 && name == "original-q" {
                saved_s18_bob_backend = Some(Zeroizing::new(before.clone()));
            }
            if swaps_s18 && name == "imported" {
                assert_eq!(
                    before.as_slice(),
                    saved_s18_bob_backend.as_ref().unwrap().as_slice(),
                    "S18_EXACT_SAVED_FACTOR"
                );
            }
            let public = root.join(relative).join("recovery-public");
            let opened = invoke(
                &format!("{name}-open.request"),
                &encode(TAG, 6, &[&source, &backend, &public]),
            );
            assert!(
                opened.status.success(),
                "ACTUAL_NAMESPACE_BACKEND_OPEN_REFUSED"
            );
            assert_eq!(opened.stdout, b"S17_ARCHIVE_OWNER_COMPLETE=6\n");
            assert!(
                !fs::read(shadow.join(relative).join("recovery-public"))
                    .unwrap()
                    .is_empty()
            );
            if name == "checking" {
                let capture = format!("{relative}/archive-owner-00000000000000000000000000000001");
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(shadow.join(&capture))
                    .unwrap();
                let capture_source = root.join(&capture).join("original");
                write_private(&shadow.join(&capture).join("original"), &context);
                let plain = b"disposable synthetic original-kit manifest";
                let input = root.join(&capture).join("owner-plain");
                write_private(&shadow.join(&capture).join("owner-plain"), plain);
                let cipher = root.join(&capture).join("owner-cipher");
                let sealed = invoke(
                    &format!("{capture}/owner-role-4.request"),
                    &encode(TAG, 4, &[&capture_source, &backend, &input, &cipher]),
                );
                assert!(sealed.status.success(), "S04_CHECK_WORKSPACE_SEAL_REFUSED");
                assert_eq!(sealed.stdout, b"S17_ARCHIVE_OWNER_COMPLETE=4\n");
                let recovered = root.join(&capture).join("owner-recovered");
                let opened = invoke(
                    &format!("{capture}/owner-role-5.request"),
                    &encode(TAG, 5, &[&capture_source, &backend, &cipher, &recovered]),
                );
                assert!(opened.status.success(), "S04_CHECK_WORKSPACE_OPEN_REFUSED");
                assert_eq!(opened.stdout, b"S17_ARCHIVE_OWNER_COMPLETE=5\n");
                assert_eq!(
                    fs::read(shadow.join(&capture).join("owner-recovered")).unwrap(),
                    plain
                );
                // The failing R9 namespace and a foreign restored owner remain
                // refused even for otherwise valid role-5 request bytes.
                for (index, denied) in ["restored/kit-check-0", "restored/alice"]
                    .into_iter()
                    .enumerate()
                {
                    fs::DirBuilder::new()
                        .mode(0o700)
                        .recursive(true)
                        .create(shadow.join(denied))
                        .unwrap();
                    let unexpected = root.join(&capture).join(format!("denied-output-{index}"));
                    let refused = invoke(
                        &format!("{denied}/owner-role-5.request"),
                        &encode(TAG, 5, &[&capture_source, &backend, &cipher, &unexpected]),
                    );
                    assert_eq!(refused.status.code(), Some(10));
                    assert_eq!(refused.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=1\n");
                    assert!(
                        !shadow
                            .join(&capture)
                            .join(format!("denied-output-{index}"))
                            .exists()
                    );
                }
            }
            if swaps_s18
                || pndr_private::s28_grant::WALLET_W03_S07_ROOTS
                    .iter()
                    .any(|r| root == Path::new(r))
            {
                let plain = root.join(relative).join("plain");
                let cipher = root.join(relative).join("cipher");
                let opened = root.join(relative).join("opened");
                write_private(
                    &shadow.join(relative).join("plain"),
                    b"disposable exact namespace seal/open",
                );
                let seal = invoke(
                    &format!("{name}-seal.request"),
                    &encode(TAG, 4, &[&source, &backend, &plain, &cipher]),
                );
                assert!(seal.status.success(), "ACTUAL_NAMESPACE_SEAL_REFUSED");
                let open = invoke(
                    &format!("{name}-unseal.request"),
                    &encode(TAG, 5, &[&source, &backend, &cipher, &opened]),
                );
                assert!(open.status.success(), "ACTUAL_NAMESPACE_OPEN_REFUSED");
                assert_eq!(
                    fs::read(shadow.join(relative).join("opened")).unwrap(),
                    b"disposable exact namespace seal/open"
                );
            }
            if swaps_s18 {
                for denied in ["restored/alice", "restored/validator3"] {
                    let original = root.join(denied).join("original");
                    let output = root.join(relative).join("denied-output");
                    let refused = invoke(
                        &format!("{name}-{}.request", denied.replace('/', "-")),
                        &encode(TAG, 6, &[&original, &backend, &output]),
                    );
                    assert_eq!(refused.status.code(), Some(10));
                    assert_eq!(refused.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=1\n");
                    assert!(!shadow.join(relative).join("denied-output").exists());
                }
            }
            let wrong_source = root.join(relative).join("wrong-original");
            let mut wrong = context;
            wrong[0] ^= 1;
            write_private(&shadow.join(relative).join("wrong-original"), &wrong);
            let refused = invoke(
                &format!("{name}-owner.request"),
                &encode(TAG, 6, &[&wrong_source, &backend, &public]),
            );
            assert_eq!(refused.status.code(), Some(10));
            assert_eq!(refused.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=4\n");
            let role = invoke(
                &format!("{name}-role.request"),
                &encode(DPOS_I5_TAG, 1, &[&source, &backend]),
            );
            assert_eq!(role.status.code(), Some(10));
            assert_eq!(role.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=7\n");
            let codec = invoke(
                &format!("{name}-codec.request"),
                &encode(S28_LOCAL_TAG, 4, &[&source, &backend]),
            );
            assert_eq!(codec.status.code(), Some(10));
            assert_eq!(codec.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=4\n");
            let foreign_runs = if swaps_s18 {
                vec![("r1", ""), ("r1", "-other")]
            } else if swaps_s04 {
                vec![("r17", ""), ("r10", "-other")]
            } else if root == Path::new(DPOS_P11_ROOT) {
                vec![("run-02", ""), ("run-03", ""), ("run-01", "-other")]
            } else {
                vec![
                    ("run-03", ""),
                    ("preflight-04", ""),
                    ("preflight-05", ""),
                    ("run-04", "-other"),
                    ("preflight-06", "-other"),
                ]
            };
            for (other, suffix) in foreign_runs {
                let foreign = root
                    .parent()
                    .unwrap()
                    .join(format!("{other}{suffix}/w/operator/original"));
                let refused = invoke(
                    &format!("{name}-{other}{suffix}.request"),
                    &encode(TAG, 1, &[&foreign, &backend]),
                );
                assert_eq!(refused.status.code(), Some(10));
                assert_eq!(refused.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=1\n");
            }
            if [DPOS_S06_ROOT, DPOS_S06_PREFLIGHT_ROOT].contains(&root.to_str().unwrap()) {
                for retired_name in ["run-01", "preflight-01"] {
                    let retired = root.parent().unwrap().join(retired_name).join(relative);
                    let refused = invoke(
                        &format!("{name}-retired-{retired_name}.request"),
                        &encode(
                            TAG,
                            1,
                            &[&retired.join("original"), &retired.join("software-backend")],
                        ),
                    );
                    assert_eq!(refused.status.code(), Some(10));
                    assert_eq!(refused.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=1\n");
                }
            }
            assert_eq!(
                fs::read(&host_backend).unwrap(),
                before,
                "BACKEND_BYTES_CHANGED"
            );
        }
    }

    /// Run against the exact frozen worker before provider enrollment. The
    /// controller creates the selected mode700 run root first; this test owns
    /// only a disposable child and never opens the financial wallet or providers.
    #[test]
    #[ignore = "requires CEC_P10_ARCHIVE_WORKER and existing selected run root"]
    fn p10_frozen_binary_enrolls_and_refuses_wrong_source_role_and_roots() {
        use std::{os::unix::fs::DirBuilderExt, process::Command};
        let worker =
            PathBuf::from(std::env::var_os("CEC_P10_ARCHIVE_WORKER").expect("FROZEN_WORKER"));
        assert!(worker.is_absolute());
        let root = Path::new(DPOS_P10_ROOT);
        let metadata = fs::symlink_metadata(root).expect("SELECTED_ROOT_EXISTS");
        assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
        assert_eq!(metadata.mode() & 0o7777, 0o700);
        let owned = root.join(format!("worker-preflight-{}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&owned)
            .expect("ABSENT_PRIVATE_CHILD");
        let original = owned.join("original");
        let backend = owned.join("backend");
        let context = [1u8; 160];
        write(&original, &context).expect("DISPOSABLE_ORIGINAL");
        let encode = |tag: &[u8], role: u8, paths: &[&Path]| {
            let mut raw = tag.to_vec();
            raw.push(role);
            for path in paths {
                let bytes = path.to_str().unwrap().as_bytes();
                raw.extend((bytes.len() as u32).to_be_bytes());
                raw.extend(bytes);
            }
            raw
        };
        let invoke = |name: &str, raw: &[u8]| {
            let request = owned.join(name);
            write(&request, raw).expect("NEW_PRIVATE_REQUEST");
            Command::new(&worker)
                .arg(request)
                .output()
                .expect("WORKER_PROCESS")
        };
        let enrolled = invoke("enroll.request", &encode(TAG, 1, &[&original, &backend]));
        assert!(enrolled.status.success(), "ACTUAL_ROLE1_ENROLL_REFUSED");
        assert_eq!(enrolled.stdout, b"S17_ARCHIVE_OWNER_COMPLETE=1\n");
        let expected = enrollment(&context).unwrap();
        SoftwareBackend::read_owner_private(&backend, &expected, Route::Recovery)
            .expect("GENUINE_RECOVERY_BACKEND");
        let before = read(&backend, 234).unwrap();
        let repeat = invoke("repeat.request", &encode(TAG, 1, &[&original, &backend]));
        assert_eq!(repeat.status.code(), Some(10));
        assert_eq!(repeat.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=1\n");
        let wrong_original = owned.join("wrong-original");
        let mut wrong = context;
        wrong[0] ^= 1;
        write(&wrong_original, &wrong).unwrap();
        let wrong_owner = invoke(
            "wrong-owner.request",
            &encode(TAG, 4, &[&wrong_original, &backend]),
        );
        assert_eq!(wrong_owner.status.code(), Some(10));
        assert_eq!(wrong_owner.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=4\n");
        for (name, path) in [
            (
                "old-root.request",
                root.parent().unwrap().join("run-01/w/operator/original"),
            ),
            (
                "old-run02.request",
                root.parent().unwrap().join("run-02/w/operator/original"),
            ),
            (
                "old-run03.request",
                root.parent().unwrap().join("run-03/w/operator/original"),
            ),
            (
                "foreign-root.request",
                root.parent().unwrap().join("run-05/w/operator/original"),
            ),
        ] {
            let refused = invoke(name, &encode(TAG, 1, &[&path, &backend]));
            assert_eq!(refused.status.code(), Some(10));
            assert_eq!(refused.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=1\n");
        }
        let role = invoke(
            "wrong-role.request",
            &encode(DPOS_I5_TAG, 1, &[&original, &backend]),
        );
        assert_eq!(role.status.code(), Some(10));
        assert_eq!(role.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=7\n");
        let codec = invoke(
            "wrong-codec.request",
            &encode(S28_LOCAL_TAG, 4, &[&original, &backend]),
        );
        assert_eq!(codec.status.code(), Some(10));
        assert_eq!(codec.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=4\n");
        assert!(
            read(&backend, 234).unwrap().as_slice() == before.as_slice(),
            "BACKEND_BYTES_CHANGED"
        );
    }

    #[test]
    fn swaps_s18_archive_scope_keeps_four_originals_and_selected_bob_restore() {
        for selected in pndr_private::s28_grant::SWAPS_S18_ROOTS {
            check_swaps_s18_archive_scope(Path::new(selected));
        }
    }

    fn check_swaps_s18_archive_scope(root: &Path) {
        let restored = root.join("restored/bob/original-inputs/original");
        for role in ["p", "q", "r", "validator3"] {
            let original = root.join(format!("service-inputs/w/{role}/original"));
            let enrollment = root.join(format!("{role}/enrollment"));
            assert!(s28_scope(&[&original, &enrollment]).is_ok());
            assert!(
                s28_scope(&[
                    &root.join(format!("w/{role}/account/original")),
                    &enrollment
                ])
                .is_ok()
            );
            assert!(s28_scope(&[&restored, &enrollment]).is_ok());
            for bad in [
                root.join("restored/alice/original"),
                root.join("restored/validator3/original"),
                root.join("restored/bob-neighbor/original"),
                root.join("w/validator3/../p/original"),
                root.parent().unwrap().join("r1/q/enrollment"),
                PathBuf::from(format!("{}-other/q/enrollment", root.display())),
                PathBuf::from(format!("{}/./q/enrollment", root.display())),
                PathBuf::from(format!("{}//q/enrollment", root.display())),
                PathBuf::from(format!("{}/q/enrollment/", root.display())),
                Path::new(pndr_private::s28_grant::SWAPS_S09_ROOTS[0]).join("q/enrollment"),
            ] {
                assert!(s28_scope(&[&original, &bad]).is_err());
                assert!(s28_scope(&[&restored, &bad]).is_err());
            }
            for other in pndr_private::s28_grant::SWAPS_S18_ROOTS
                .into_iter()
                .map(Path::new)
                .filter(|other| *other != root)
            {
                assert!(s28_scope(&[&original, &other.join("q/enrollment")]).is_err());
                assert!(s28_scope(&[&restored, &other.join("q/enrollment")]).is_err());
                assert!(
                    s28_scope(&[
                        &other.join("restored/bob/original-inputs/original"),
                        &enrollment
                    ])
                    .is_err()
                );
            }
            let backend = root.join(format!("service-inputs/w/{role}/recovery-backend"));
            let request = |tag: &[u8], action: u8| {
                let mut raw = tag.to_vec();
                raw.push(action);
                for path in [&original, &backend] {
                    let value = path.as_os_str().as_encoded_bytes();
                    raw.extend((value.len() as u32).to_be_bytes());
                    raw.extend(value);
                }
                raw
            };
            // The correct capacity reaches its missing-authority byte check,
            // while the S28-family alias refuses before reading any factors.
            assert!(matches!(
                run(&request(DPOS_I5_TAG, 4)),
                Err(Error::Encoding)
            ));
            assert!(matches!(
                run(&request(S28_LOCAL_TAG, 4)),
                Err(Error::Context)
            ));
            assert!(matches!(
                run(&request(DPOS_I5_TAG, 1)),
                Err(Error::Permission)
            ));
        }
        let mut current = b"PNDRPUBI\x04".to_vec();
        current.extend(pndr_private::s28_capacity::DposI5Local::identity());
        assert!(
            selected_local_intent_profile(
                &current,
                pndr_private::s28_capacity::DposI5Local::identity()
            )
            .is_ok()
        );
        current[9] ^= 1;
        assert!(
            selected_local_intent_profile(
                &current,
                pndr_private::s28_capacity::DposI5Local::identity()
            )
            .is_err()
        );
    }

    #[test]
    fn swaps_s09_archive_scope_is_original_only_and_never_crosses_roots() {
        let root = Path::new(pndr_private::s28_grant::SWAPS_S09_ROOTS[0]);
        for role in ["p", "q", "r"] {
            let original = root.join(format!("w/{role}/account/original"));
            let enrollment = root.join(format!("{role}/sender-enrollment"));
            assert!(s28_scope(&[&original, &enrollment]).is_ok());
            for bad in [
                root.join("restored/bob/original"),
                root.join("restored/alice/original"),
                root.join("w/q/../original"),
                root.parent().unwrap().join("r2/w/q/account/original"),
                Path::new(pndr_private::s28_grant::SWAPS_S07_ROOTS[0]).join("w/q/original"),
            ] {
                assert!(s28_scope(&[&original, &bad]).is_err());
            }
        }
    }
    #[test]
    fn current_nam_recovery_archive_scope_keeps_original_and_successor_in_one_run() {
        let selected = Path::new(NAM_S09_ROOT);
        let original = selected.join("w/q/original");
        let materialized = selected.join("restored/bob/original-inputs/enrollment");
        let output = selected.join("restored/bob/archive.cipher");
        assert!(s28_scope(&[&original, &materialized, &output]).is_ok());
        for foreign in [
            selected.parent().unwrap().join("run-02/original"),
            selected.join("restored/../original"),
            Path::new(NAM_S08_SECOND_ROOT).join("w/q/original"),
            Path::new(DPOS_P11_ROOT).join("restored/operator/original"),
        ] {
            assert!(s28_scope(&[&materialized, &foreign]).is_err());
        }
        for role in [0, 1, 6, 7, 8, 9, 255] {
            let mut request = S28_LOCAL_TAG.to_vec();
            request.push(role);
            assert!(matches!(run(&request), Err(Error::Permission)));
        }
    }

    #[test]
    fn current_nam_archive_scope_admits_only_original_s07_run() {
        let selected = Path::new(NAM_S07_ROOT);
        let paths = [
            selected.join("alice/original"),
            selected.join("alice/recovery-backend"),
            selected.join("p/enrollment"),
        ];
        assert!(s28_scope(&paths.iter().map(PathBuf::as_path).collect::<Vec<_>>()).is_ok());
        for root in [
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S06/run-01",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S06/run-02",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S07/run-01",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S07/run-02",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S07/run-04",
        ] {
            let foreign = Path::new(root).join("alice/original");
            assert!(inside(&foreign).is_err());
            assert!(s28_scope(&[&foreign]).is_err());
        }
        assert!(s28_scope(&[&paths[0], &Path::new(NAM_S10_ROOT).join("p/enrollment")]).is_err());
        assert!(s28_scope(&[&selected.join("alice/../original")]).is_err());
    }

    #[test]
    fn current_nam_archive_scope_admits_exact_s08_run_without_mixing() {
        let selected = Path::new(NAM_S08_SECOND_ROOT);
        let paths = [
            selected.join("issuer/original"),
            selected.join("issuer/recovery-backend"),
            selected.join("p/enrollment"),
        ];
        assert!(s28_scope(&paths.iter().map(PathBuf::as_path).collect::<Vec<_>>()).is_ok());
        for foreign in [
            selected
                .parent()
                .unwrap()
                .join("integration-run-03/issuer/original"),
            selected.parent().unwrap().join("issuer/original"),
            PathBuf::from(format!("{NAM_S08_ROOT}-other/issuer/original")),
            PathBuf::from(
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S08/integration-run-01/issuer/original",
            ),
            selected.join("issuer/../original"),
        ] {
            assert!(inside(&foreign).is_err());
            assert!(s28_scope(&[&foreign]).is_err());
        }
        for foreign in [
            Path::new(NAM_S07_ROOT).join("alice/original"),
            Path::new(NAM_S08_ROOT).join("issuer/original"),
            Path::new(NAM_S10_ROOT).join("p/enrollment"),
        ] {
            assert!(s28_scope(&[&paths[0], &foreign]).is_err());
            assert!(s28_scope(&[&foreign, &paths[0]]).is_err());
        }
    }

    #[test]
    fn delivery_record_binds_original_context_generation_and_actual_key() {
        use cec_crypto::pndr_nd1::{Context, Purpose};
        let e = Enrollment {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
            vault: [5; 32],
        };
        let context = |purpose, generation| {
            Context::new(
                e.network, e.config, e.profile, e.genesis, purpose, 1, generation,
            )
            .expect("PUBLIC_CONTEXT")
        };
        let mut raw = Zeroizing::new(b"PNDRNAMK\x01".to_vec());
        raw.extend_from_slice(&context(Purpose::Delivery, 1).encode());
        raw.extend([1; 32]);
        raw.extend([9; 32]);
        let key = pndr_private::nd1::DeliveryKey::from_seed([9; 32]).expect("DISPOSABLE_KEY");
        assert_eq!(
            delivery_record(&raw, &e).expect("VALID_RECORD"),
            key.public_key()
        );
        let foreign = Enrollment {
            config: [7; 32],
            ..e.clone()
        };
        assert!(matches!(
            delivery_record(&raw, &foreign),
            Err(Error::Context)
        ));
        raw[9..9 + cec_crypto::pndr_nd1::INFO_LEN]
            .copy_from_slice(&context(Purpose::Recovery, 1).encode());
        assert!(matches!(delivery_record(&raw, &e), Err(Error::Context)));
        assert!(matches!(
            delivery_record(&raw[..raw.len() - 1], &e),
            Err(Error::Encoding)
        ));
    }
}
