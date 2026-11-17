//! Owner-only filesystem scope for an explicitly constructed in-process
//! component. This is not a private-selection, provider or spending capability.
//! Every consumer still authenticates its own signed records and current state.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};

const TAG: &[u8] = b"CEC-PNDR-INPROCESS\x01";
const MARKER: &str = "component-scope";
const MARKER_BYTES: usize = TAG.len() + 32 + 160;

/// Exact selected fresh owning component leaves. These are filesystem routes only;
/// enrollment and every consumer must independently authenticate the original.
#[derive(Clone, Copy)]
pub struct OrdinaryBalanceRoute {
    pub authority: &'static str,
    pub component: &'static str,
    pub worker: &'static str,
}
pub const ORDINARY_BALANCE_ROUTES: [OrdinaryBalanceRoute; 9] = [
    // S02's fresh nonspending native planner component. This selects filesystem
    // scope only; real original/custody authentication remains mandatory.
    OrdinaryBalanceRoute {
        authority: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s02/component/case-01/custody/account",
        component: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s02/component/case-01/component-scope",
        worker: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s02/component/case-01/component-scope/protected-worker",
    },
    OrdinaryBalanceRoute {
        authority: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s02-r1/case-01/custody/account",
        component: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s02-r1/case-01/component-scope",
        worker: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s02-r1/case-01/component-scope/protected-worker",
    },
    OrdinaryBalanceRoute {
        authority: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s02-r1/case-02/custody/account",
        component: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s02-r1/case-02/component-scope",
        worker: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s02-r1/case-02/component-scope/protected-worker",
    },
    OrdinaryBalanceRoute {
        authority: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s02-r1/case-03/custody/account",
        component: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s02-r1/case-03/component-scope",
        worker: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s02-r1/case-03/component-scope/protected-worker",
    },
    // Owner's subsequent continuation-until-achieved instruction selects one
    // corrected fresh case; the original three case histories remain closed.
    OrdinaryBalanceRoute {
        authority: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s02-r1/case-04/custody/account",
        component: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s02-r1/case-04/component-scope",
        worker: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s02-r1/case-04/component-scope/protected-worker",
    },
    // S04 permits only this fresh offline asset-read original. All marker,
    // custody, original160, role, executable and namespace checks remain owners.
    OrdinaryBalanceRoute {
        authority: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s04/assets-operational-case-01/custody/account",
        component: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s04/assets-operational-case-01/component-scope",
        worker: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s04/assets-operational-case-01/component-scope/protected-worker",
    },
    // Corrected S04 exact issuer-read fixture; case01 history stays closed.
    OrdinaryBalanceRoute {
        authority: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s04/assets-operational-case-02/custody/account",
        component: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s04/assets-operational-case-02/component-scope",
        worker: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s04/assets-operational-case-02/component-scope/protected-worker",
    },
    // S09-R2's independently enrolled payer and receiver. A route supplies
    // filesystem identity only; the native original, custody and current
    // authority remain authenticated by each existing consumer.
    OrdinaryBalanceRoute {
        authority: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s09-r2/native-01/payer/account",
        component: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s09-r2/native-01/payer-scope",
        worker: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s09-r2/native-01/payer-scope/protected-worker",
    },
    OrdinaryBalanceRoute {
        authority: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s09-r2/native-01/recipient/account",
        component: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s09-r2/native-01/recipient-scope",
        worker: "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s09-r2/native-01/recipient-scope/protected-worker",
    },
];
impl OrdinaryBalanceRoute {
    pub fn for_authority(path: &Path) -> Option<Self> {
        ORDINARY_BALANCE_ROUTES
            .into_iter()
            .find(|route| path.as_os_str() == Path::new(route.authority).as_os_str())
    }
}

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_component_routes_admit_only_native_generated_authority_leaves() {
        for route in ORDINARY_BALANCE_ROUTES {
            assert!(OrdinaryBalanceRoute::for_authority(Path::new(route.authority)).is_some());
            for denied in [
                PathBuf::from(route.component),
                PathBuf::from(route.worker),
                Path::new(route.authority).parent().unwrap().to_owned(),
                Path::new(route.authority).join("child"),
                PathBuf::from(format!("{}-other", route.authority)),
                PathBuf::from(format!("{}/../account", route.authority)),
                PathBuf::from(format!("{}-other-case", route.authority)),
            ] {
                assert!(OrdinaryBalanceRoute::for_authority(&denied).is_none());
            }
        }
    }

    #[test]
    fn bound_marker_requires_the_original_and_detects_changed_context() {
        use std::os::unix::fs::PermissionsExt;
        let parent =
            std::env::temp_dir().join(format!("cec-bound-component-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
        let root = parent.join("scope");
        let original = [9; 160];
        let scope = ComponentScope::create(&root, [8; 32], original).unwrap();
        assert!(ComponentScope::open_bound_original(&root, original).is_ok());
        let mut different = original;
        different[0] ^= 1;
        assert!(ComponentScope::open_bound_original(&root, different).is_err());
        assert!(scope.checked_marker_file().is_ok());
        let mut raw = fs::read(scope.marker_path()).unwrap();
        raw[TAG.len()] ^= 1;
        fs::write(scope.marker_path(), raw).unwrap();
        assert!(scope.checked_marker_file().is_err());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(ComponentScope::open_bound_original(&root, original).is_err());
        fs::remove_dir_all(&parent).unwrap();
    }
}
fn lexical(path: &Path) -> bool {
    path.to_str().is_some_and(|raw| {
        raw.starts_with('/')
            && raw[1..]
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != "..")
    })
}
fn canonical(path: &Path) -> io::Result<()> {
    require(lexical(path))?;
    require(
        path.is_absolute()
            && path
                .components()
                .all(|p| matches!(p, Component::RootDir | Component::Normal(_))),
    )?;
    require(path.canonicalize()? == path)
}
fn directory(path: &Path) -> io::Result<fs::Metadata> {
    canonical(path)?;
    let m = fs::symlink_metadata(path)?;
    require(
        m.is_dir()
            && !m.file_type().is_symlink()
            && m.uid() == fs::metadata("/proc/self")?.uid()
            && m.mode() & 0o7777 == 0o700,
    )?;
    Ok(m)
}

#[derive(Clone)]
pub struct ComponentScope {
    root: PathBuf,
    session: [u8; 32],
    original: [u8; 160],
    directory_identity: (u64, u64),
}
impl ComponentScope {
    /// Reopen filesystem scope with an original independently authenticated by
    /// selected custody. The retained nonce grants no wallet or signer power.
    pub fn open_bound_original(root: &Path, original: [u8; 160]) -> io::Result<Self> {
        let m = directory(root)?;
        let probe = Self {
            root: root.to_path_buf(),
            session: [0; 32],
            original,
            directory_identity: (m.dev(), m.ino()),
        };
        let raw = probe.read_inner(&root.join(MARKER), MARKER_BYTES)?;
        require(raw.len() == MARKER_BYTES && raw.starts_with(TAG))?;
        let session = raw[TAG.len()..TAG.len() + 32]
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        let scope = Self::open(root, session)?;
        require(scope.original == original)?;
        Ok(scope)
    }
    /// A checked marker descriptor is the only host component file mounted in
    /// the protected worker. The account and all other component files stay out.
    pub fn checked_marker_file(&self) -> io::Result<File> {
        self.check_current()?;
        let (file, raw) = self.read_file_inner(&self.root.join(MARKER), MARKER_BYTES)?;
        require(
            raw.len() == MARKER_BYTES
                && raw.starts_with(TAG)
                && raw[TAG.len()..TAG.len() + 32] == self.session
                && raw[TAG.len() + 32..] == self.original,
        )?;
        self.check_current()?;
        Ok(file)
    }
    pub fn marker_path(&self) -> PathBuf {
        self.root.join(MARKER)
    }
    /// Creates exactly one absent private root. Existing state is never adopted
    /// as a fresh component, and no provider or wallet authority is installed.
    pub fn create(root: &Path, session: [u8; 32], original: [u8; 160]) -> io::Result<Self> {
        require(session != [0; 32] && original.chunks_exact(32).all(|id| id != [0; 32]))?;
        directory(root.parent().ok_or(io::ErrorKind::PermissionDenied)?)?;
        require(root.file_name().is_some_and(|name| !name.is_empty()))?;
        fs::DirBuilder::new().mode(0o700).create(root)?;
        let mut raw = TAG.to_vec();
        raw.extend(session);
        raw.extend(original);
        let mut marker = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(0x20000 | 0x80000)
            .open(root.join(MARKER))?;
        marker.write_all(&raw)?;
        marker.sync_all()?;
        File::open(root)?.sync_all()?;
        File::open(root.parent().ok_or(io::ErrorKind::PermissionDenied)?)?.sync_all()?;
        Self::open(root, session)
    }

    /// Opens the exact retained scope; consumers independently bind `original`
    /// to authenticated genesis and real enrollment before releasing anything.
    pub fn open(root: &Path, session: [u8; 32]) -> io::Result<Self> {
        let m = directory(root)?;
        require(session != [0; 32])?;
        let mut scope = Self {
            root: root.to_path_buf(),
            session,
            original: [0; 160],
            directory_identity: (m.dev(), m.ino()),
        };
        let raw = scope.read_inner(&root.join(MARKER), MARKER_BYTES)?;
        require(
            raw.len() == MARKER_BYTES
                && raw.starts_with(TAG)
                && raw[TAG.len()..TAG.len() + 32] == session,
        )?;
        scope.original.copy_from_slice(&raw[TAG.len() + 32..]);
        require(scope.original.chunks_exact(32).all(|id| id != [0; 32]))?;
        scope.check_current()?;
        Ok(scope)
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn session(&self) -> [u8; 32] {
        self.session
    }
    pub fn original(&self) -> [u8; 160] {
        self.original
    }
    pub fn contains(&self, path: &Path) -> bool {
        lexical(path)
            && path.is_absolute()
            && path.starts_with(&self.root)
            && path
                .components()
                .all(|p| matches!(p, Component::RootDir | Component::Normal(_)))
    }
    pub fn check_current(&self) -> io::Result<()> {
        let m = directory(&self.root)?;
        require((m.dev(), m.ino()) == self.directory_identity)?;
        let raw = self.read_inner(&self.root.join(MARKER), MARKER_BYTES)?;
        require(
            raw.len() == MARKER_BYTES
                && raw.starts_with(TAG)
                && raw[TAG.len()..TAG.len() + 32] == self.session
                && raw[TAG.len() + 32..] == self.original,
        )
    }
    pub fn read(&self, path: &Path, maximum: usize) -> io::Result<Vec<u8>> {
        self.check_current()?;
        let result = self.read_inner(path, maximum)?;
        self.check_current()?;
        Ok(result)
    }
    fn read_inner(&self, path: &Path, maximum: usize) -> io::Result<Vec<u8>> {
        self.read_file_inner(path, maximum).map(|(_, raw)| raw)
    }
    fn read_file_inner(&self, path: &Path, maximum: usize) -> io::Result<(File, Vec<u8>)> {
        require(self.contains(path) && path != self.root)?;
        let mut parent = path.parent().ok_or(io::ErrorKind::PermissionDenied)?;
        loop {
            directory(parent)?;
            if parent == self.root {
                break;
            }
            parent = parent.parent().ok_or(io::ErrorKind::PermissionDenied)?;
        }
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(0x20000 | 0x80000 | 0x800)
            .open(path)?;
        let before = file.metadata()?;
        require(
            before.is_file()
                && before.uid() == fs::metadata("/proc/self")?.uid()
                && matches!(before.mode() & 0o7777, 0o400 | 0o600)
                && before.nlink() == 1
                && before.len() <= maximum as u64,
        )?;
        let mut raw = Vec::new();
        Read::by_ref(&mut file)
            .take(maximum as u64 + 1)
            .read_to_end(&mut raw)?;
        let stamp = |m: &fs::Metadata| {
            (
                m.dev(),
                m.ino(),
                m.len(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
            )
        };
        let named = fs::symlink_metadata(path)?;
        require(
            !named.file_type().is_symlink()
                && raw.len() <= maximum
                && stamp(&before) == stamp(&file.metadata()?)
                && stamp(&before) == stamp(&named),
        )?;
        Ok((file, raw))
    }
}
