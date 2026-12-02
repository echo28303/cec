//! Selected credential custody and bounded memory-only worker scratch.
use crate::{Result, WalletError};
use rand_core::{OsRng, RngCore};
use std::{
    ffi::CString,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(crate) const WORKER_NAMESPACE: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec/.local/w04-w05-s01b-native/protected-worker";
const CREDENTIAL_LEN: usize = 234;
/// Only an authenticated selected-account coordinator constructs this material.
/// Cryptographic enrollment/context validation is performed again by the worker.
pub(crate) struct OriginalBackendCredential(Zeroizing<Vec<u8>>);
impl OriginalBackendCredential {
    pub(crate) fn from_custody(raw: &[u8]) -> Result<Self> {
        if raw.len() != CREDENTIAL_LEN || !raw.starts_with(b"PNDRS12K\x02") || raw[169] != 2 {
            return Err(WalletError::Artifact);
        }
        Ok(Self(Zeroizing::new(raw.to_vec())))
    }
    /// Scoped serialization into the established saved original-kit codec.
    /// The borrow cannot escape; ordinary selected consumers receive no getter.
    pub(crate) fn with_original_kit_bytes<T>(
        &self,
        encode: impl for<'a> FnOnce(&'a [u8]) -> T,
    ) -> T {
        encode(&self.0)
    }
    pub(crate) fn duplicate_for_worker(&self) -> Self {
        Self(Zeroizing::new(self.0.to_vec()))
    }
    pub(super) fn matches_staged(&self, raw: &[u8]) -> bool {
        raw == self.0.as_slice()
    }
    pub(super) fn stage_new(&self, path: &Path) -> Result<()> {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        require_tmpfs(path.parent().ok_or(WalletError::Permissions)?)?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| WalletError::Io)?;
        file.write_all(&self.0)
            .and_then(|_| file.sync_all())
            .map_err(|_| WalletError::Io)
    }
}
/// A newly generated candidate must be committed before dependent factors exist.
pub(crate) struct OriginalBackendCandidate {
    credential: OriginalBackendCredential,
    public: Vec<u8>,
}
impl OriginalBackendCandidate {
    pub(super) fn new(raw: &[u8], public: Vec<u8>) -> Result<Self> {
        if public.len() != 1216 {
            return Err(WalletError::Artifact);
        }
        Ok(Self {
            credential: OriginalBackendCredential::from_custody(raw)?,
            public,
        })
    }
    pub(crate) fn custody_bytes(&self) -> &[u8] {
        &self.credential.0
    }
    pub(crate) fn recovery_public_key(&self) -> &[u8] {
        &self.public
    }
}

fn selected_endpoint_scope(endpoint: &Path) -> bool {
    if cec_core::pndr_dpos_s02_binding::run_for_endpoint(endpoint).is_some() {
        return true;
    }
    if cec_core::pndr_s28_grant::W16_W20_FINANCIAL_ROOTS
        .into_iter()
        .chain(cec_core::pndr_dpos_s06_binding::financial_fixture_roots())
        .any(|root| {
            ["p", "q", "r"]
                .into_iter()
                .any(|role| endpoint.as_os_str() == Path::new(root).join(role).as_os_str())
        })
    {
        return true;
    }
    if cec_core::pndr_swaps_s18_binding::ROUTES
        .into_iter()
        .any(|route| {
            ["p", "q", "r", "validator3"]
                .into_iter()
                .any(|role| endpoint.as_os_str() == Path::new(route.root).join(role).as_os_str())
        })
        || cec_core::pndr_swaps_s09_binding::ROOTS.into_iter().any(|root| {
            ["p", "q", "r"].into_iter().any(|role| {
                endpoint.as_os_str() == Path::new(root).join(role).as_os_str()
            })
        })
    {
        return true;
    }
    if ["p", "q"].into_iter().any(|role| {
        endpoint.as_os_str()
            == Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT)
                .join(role)
                .as_os_str()
    }) {
        return true;
    }
    [
        cec_core::pndr_wallet_s01b_binding::RUN_ROOT,
        cec_core::pndr_wallet_s08_binding::RUN_ROOT,
        cec_core::pndr_wallet_s09_binding::RUN_ROOT,
        cec_core::pndr_dpos_b06_binding::RUN_ROOT,
        cec_core::pndr_wallet_s10_binding::RUN_ROOT,
        cec_core::pndr_wallet_s05b_binding::RUN_ROOT,
        cec_core::pndr_wallet_gui_s11_binding::RUN_ROOT,
        cec_core::pndr_wallet_s07r1_binding::RUN_ROOT,
        cec_core::pndr_wallet_w06_s06_binding::RUN_ROOT,
        cec_core::pndr_wallet_w06_s06_r2_binding::PRIMARY.root,
        cec_core::pndr_wallet_w06_s06_r2_binding::REPLACEMENT.root,
        cec_core::pndr_wallet_w06_s06_r2_binding::R3.root,
        cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY.root,
        cec_core::pndr_wallet_w06_s06_r2_binding::R4_PRIMARY.root,
        cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT.root,
        cec_core::pndr_wallet_w06_s06_r2_binding::R4_REPLACEMENT.root,
        cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL.root,
        cec_core::pndr_wallet_w06_s06_r2_binding::R4_FINAL.root,
    ]
    .into_iter()
    .chain(cec_core::pndr_wallet_w06_s09_binding::ROUTES.map(|route| route.root))
    .any(|root| endpoint.as_os_str() == Path::new(root).join("p").as_os_str())
}

/// Files are never created until the actual filesystem has been authenticated
/// as tmpfs. Per-invocation worker isolation mounts only this directory.
pub(crate) struct MemoryWorkspace {
    path: PathBuf,
    device: u64,
    inode: u64,
}
impl MemoryWorkspace {
    pub(crate) fn new() -> Result<Self> {
        let parent = Path::new("/dev/shm");
        if parent
            .canonicalize()
            .map_err(|_| WalletError::Permissions)?
            != parent
        {
            return Err(WalletError::Permissions);
        }
        Self::create(parent)
    }
    /// The original provider ABI authenticates its output namespace against
    /// the selected endpoint. Keep that exact namespace on verified tmpfs;
    /// this constructor grants no provider or financial authority.
    pub(crate) fn new_under_selected_endpoint(endpoint: &Path) -> Result<Self> {
        let selected = selected_endpoint_scope(endpoint);
        if !selected
            || endpoint
                .canonicalize()
                .map_err(|_| WalletError::Permissions)?
                != endpoint
        {
            return Err(WalletError::Permissions);
        }
        let metadata = std::fs::symlink_metadata(endpoint).map_err(|_| WalletError::Permissions)?;
        if !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o7777 != 0o700
        {
            return Err(WalletError::Permissions);
        }
        Self::create(endpoint)
    }
    fn create(parent: &Path) -> Result<Self> {
        require_tmpfs(parent)?;
        for _ in 0..8 {
            let mut nonce = [0; 16];
            OsRng
                .try_fill_bytes(&mut nonce)
                .map_err(|_| WalletError::Crypto)?;
            let path = parent.join(format!("cec-protected-{}", hex::encode(nonce)));
            match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    let m =
                        std::fs::symlink_metadata(&path).map_err(|_| WalletError::Permissions)?;
                    let selected = Self {
                        path,
                        device: m.dev(),
                        inode: m.ino(),
                    };
                    if !m.is_dir()
                        || m.uid() != unsafe { libc::geteuid() }
                        || m.mode() & 0o7777 != 0o700
                    {
                        return Err(WalletError::Permissions);
                    }
                    require_tmpfs(selected.path())?;
                    return Ok(selected);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(_) => return Err(WalletError::Io),
            }
        }
        Err(WalletError::Io)
    }
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
    /// Only a direct child of this still-owned native-generated workspace may
    /// become a staged secret. Being somewhere on tmpfs is not sufficient.
    pub(crate) fn check_private_path(&self, path: &Path) -> Result<()> {
        let metadata =
            std::fs::symlink_metadata(&self.path).map_err(|_| WalletError::Permissions)?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o7777 != 0o700
            || metadata.dev() != self.device
            || metadata.ino() != self.inode
            || self
                .path
                .canonicalize()
                .map_err(|_| WalletError::Permissions)?
                != self.path
            || path.parent() != Some(self.path())
            || path.file_name().is_none()
        {
            return Err(WalletError::Permissions);
        }
        require_tmpfs(&self.path)
    }
}
impl Drop for MemoryWorkspace {
    fn drop(&mut self) {
        if std::fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
            metadata.is_dir()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.dev() == self.device
                && metadata.ino() == self.inode
        }) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}
impl std::ops::Deref for MemoryWorkspace {
    type Target = Path;
    fn deref(&self) -> &Path {
        self.path()
    }
}
pub(crate) fn require_tmpfs(path: &Path) -> Result<()> {
    if !is_tmpfs(path)? {
        return Err(WalletError::Permissions);
    }
    Ok(())
}

#[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
pub(crate) fn require_non_tmpfs(path: &Path) -> Result<()> {
    if is_tmpfs(path)? {
        return Err(WalletError::Permissions);
    }
    Ok(())
}

fn is_tmpfs(path: &Path) -> Result<bool> {
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| WalletError::Permissions)?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(path.as_ptr(), &mut stat) } != 0 {
        return Err(WalletError::Permissions);
    }
    Ok(stat.f_type == libc::TMPFS_MAGIC)
}

/// Recognize only the complete existing worker refusal protocol. A partial,
/// padded, unknown-class or otherwise malformed response supplies no label.
pub(super) fn worker_refusal_class(stdout: &[u8]) -> Option<u8> {
    const PREFIX: &[u8] = b"S17_ARCHIVE_OWNER_REFUSED_CLASS=";
    if stdout.len() != PREFIX.len() + 2
        || !stdout.starts_with(PREFIX)
        || stdout[PREFIX.len() + 1] != b'\n'
    {
        return None;
    }
    let class = stdout[PREFIX.len()];
    (b'1'..=b'8').contains(&class).then(|| class - b'0')
}

/// Closed diagnostic vocabulary. Never return or interpolate captured bytes.
/// Match only known bubblewrap diagnostics, including this workstation's
/// nested-user-namespace and descriptor-mount refusals.
pub(super) fn sandbox_failure_class(stderr: &[u8]) -> &'static str {
    let Ok(text) = std::str::from_utf8(stderr) else {
        return "other";
    };
    if !text.starts_with("bwrap: ") {
        return "other";
    }
    if [
        "setting up uid map",
        "setting up gid map",
        "uid_map",
        "gid_map",
        "newuidmap",
        "newgidmap",
    ]
    .iter()
    .any(|known| text.contains(known))
    {
        "uid-map"
    } else if [
        "Invalid fd:",
        "Can't find source path",
        "Can't get type of source",
    ]
    .iter()
    .any(|known| text.contains(known))
    {
        "fd-source"
    } else if [
        "Creating new namespace failed",
        "No permissions to create new namespace",
        "Joining specified user namespace failed",
        "Joining the specified user namespace failed",
        "Cannot create new cgroup namespace",
    ]
    .iter()
    .any(|known| text.contains(known))
    {
        "namespace"
    } else if [
        "Can't bind mount",
        "Can't remount",
        "Can't mount",
        "Unable to mount source on destination",
        "Can't parse mountinfo",
        "Can't open /proc/self/mountinfo",
    ]
    .iter()
    .any(|known| text.contains(known))
    {
        "mount"
    } else if text.contains("execvp ") {
        "exec"
    } else {
        "other"
    }
}

pub(super) enum WorkerRoot {
    Retained(PathBuf),
    Memory(MemoryWorkspace),
}
impl WorkerRoot {
    pub(super) fn check_private_path(&self, path: &Path) -> Result<()> {
        match self {
            Self::Memory(workspace) => workspace.check_private_path(path),
            Self::Retained(root) if path.starts_with(root) && path != root => Ok(()),
            _ => Err(WalletError::Permissions),
        }
    }
}
impl std::ops::Deref for WorkerRoot {
    type Target = Path;
    fn deref(&self) -> &Path {
        match self {
            Self::Retained(p) => p,
            Self::Memory(p) => p.path(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn staging_requires_the_owned_workspace_and_unchanged_inode() {
        let workspace = MemoryWorkspace::new().unwrap();
        let other = MemoryWorkspace::new().unwrap();
        assert!(
            workspace
                .check_private_path(&workspace.join("input"))
                .is_ok()
        );
        assert!(workspace.check_private_path(&other.join("input")).is_err());
        assert!(
            workspace
                .check_private_path(&workspace.join("sub/input"))
                .is_err()
        );
        let moved = other.join("moved");
        std::fs::rename(workspace.path(), &moved).unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(workspace.path())
            .unwrap();
        assert!(
            workspace
                .check_private_path(&workspace.join("input"))
                .is_err()
        );
        std::fs::remove_dir(workspace.path()).unwrap();
        std::fs::remove_dir(&moved).unwrap();
    }
    #[test]
    fn workspace_authenticates_tmpfs_and_cleans_scoped_files() {
        let path;
        {
            let workspace = MemoryWorkspace::new().unwrap();
            path = workspace.path().to_path_buf();
            require_tmpfs(&path).unwrap();
            assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o7777, 0o700);
            std::fs::write(path.join("test-only"), b"bounded synthetic scratch").unwrap();
        }
        assert!(!path.exists());
    }
    #[test]
    fn selected_credential_only_accepts_exact_current_recovery_codec() {
        for len in [0, 233, 235] {
            assert!(OriginalBackendCredential::from_custody(&vec![0; len]).is_err());
        }
        let mut raw = [0; 234];
        raw[..9].copy_from_slice(b"PNDRS12K\x02");
        raw[169] = 2;
        assert!(OriginalBackendCredential::from_custody(&raw).is_ok());
        raw[169] = 1;
        assert!(OriginalBackendCredential::from_custody(&raw).is_err());
    }
}

#[cfg(test)]
mod workspace_tests {
    use super::*;
    #[test]
    fn s03_workspace_selects_exact_original_endpoints() {
        let run = Path::new(cec_core::pndr_s28_grant::WALLET_W16_W20_S03_ROOT);
        for role in ["p", "q", "r"] {
            assert!(selected_endpoint_scope(&run.join(role)));
        }
        for denied in [
            run.to_owned(),
            run.join("validator3"),
            run.join("q/child"),
            run.join("custody/q/account"),
            PathBuf::from(format!("{}/q/.", run.display())),
            PathBuf::from(format!("{}-other/q", run.display())),
        ] {
            assert!(!selected_endpoint_scope(&denied));
        }
    }
    #[test]
    fn w06_r4_endpoint_workspace_selection_is_closed() {
        for route in cec_core::pndr_wallet_w06_s06_r2_binding::R4_ROUTES
            .into_iter()
            .chain(cec_core::pndr_wallet_w06_s06_r2_binding::R5_ROUTES)
        {
            let root = Path::new(route.root);
            assert!(selected_endpoint_scope(&root.join("p")));
            assert_eq!(
                root.join("protected-worker"),
                Path::new(route.protected_root)
            );
            for wrong in [
                root.to_owned(),
                root.join("q"),
                root.join("p/child"),
                PathBuf::from(format!("{}-other/p", route.root)),
                root.join("c/recovered"),
            ] {
                assert!(!selected_endpoint_scope(&wrong));
            }
        }
    }
    #[test]
    fn swaps_s09_workspace_selects_exact_original_endpoints() {
        for root in cec_core::pndr_swaps_s09_binding::ROOTS
            .into_iter()
            .chain(cec_core::pndr_swaps_s18_binding::ROUTES.map(|route| route.root))
        {
            let run = Path::new(root);
            assert_eq!(
                selected_endpoint_scope(&run.join("validator3")),
                cec_core::pndr_swaps_s18_binding::for_root(run).is_some()
            );
            assert!(!selected_endpoint_scope(&run.join("validator3/child")));
            for role in ["p", "q", "r"] {
                assert!(selected_endpoint_scope(&run.join(role)));
            }
            for denied in [
                run.to_owned(),
                run.join("s"),
                run.join("w/q/account"),
                run.join("q/child"),
                run.join("restored/bob"),
                run.parent().unwrap().join("r4/q"),
                PathBuf::from(format!("{}/q/.", run.display())),
            ] {
                assert!(!selected_endpoint_scope(&denied));
            }
        }
    }
    #[test]
    fn b04_workspace_selects_only_original_and_independent_recipient() {
        let run = Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT);
        assert!(selected_endpoint_scope(&run.join("p")));
        assert!(selected_endpoint_scope(&run.join("q")));
        for refused in [
            run.to_owned(),
            run.join("r"),
            run.join("q/child"),
            run.join("recovered/account"),
            PathBuf::from(format!("{}-other/p", run.display())),
        ] {
            assert!(!selected_endpoint_scope(&refused));
        }
    }

    #[test]
    fn b06_f1_workspace_requires_its_exact_original_endpoint() {
        let run = Path::new(cec_core::pndr_dpos_b06_binding::RUN_ROOT);
        assert!(selected_endpoint_scope(&run.join("p")));
        for refused in [
            run.to_owned(),
            run.join("q"),
            run.join("p/child"),
            run.join("recovered/account"),
            PathBuf::from(format!("{}-other/p", run.display())),
            run.parent().unwrap().join("financial-02/p"),
        ] {
            assert!(!selected_endpoint_scope(&refused));
        }
    }

    #[test]
    fn selected_endpoint_rejects_arbitrary_tmpfs_and_drop_preserves_replacement() -> Result<()> {
        let run = Path::new(cec_core::pndr_wallet_s09_binding::RUN_ROOT);
        assert!(selected_endpoint_scope(&run.join("p")));
        for refused in [
            run.to_owned(),
            run.join("q"),
            run.join("p/child"),
            run.join("c/recovered"),
            PathBuf::from(format!(
                "{}-unselected/p",
                cec_core::pndr_wallet_s09_binding::RUN_ROOT
            )),
        ] {
            assert!(!selected_endpoint_scope(&refused));
        }
        let workspace = MemoryWorkspace::new()?;
        assert!(MemoryWorkspace::new_under_selected_endpoint(workspace.path()).is_err());
        let path = workspace.path().to_owned();
        let retained = path.with_extension("retained");
        std::fs::rename(&path, &retained).map_err(|_| WalletError::Io)?;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|_| WalletError::Io)?;
        std::fs::write(path.join("replacement"), b"preserve").map_err(|_| WalletError::Io)?;
        drop(workspace);
        assert!(path.join("replacement").is_file());
        std::fs::remove_dir_all(&path).map_err(|_| WalletError::Io)?;
        std::fs::remove_dir_all(&retained).map_err(|_| WalletError::Io)?;
        Ok(())
    }
}
