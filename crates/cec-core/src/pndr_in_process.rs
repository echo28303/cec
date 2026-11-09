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

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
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
        Ok(raw)
    }
}
