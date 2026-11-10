//! Descriptor-bound private I/O. Publication never overwrites a selected file.
use super::*;
use rand_core::{OsRng, RngCore};
use std::{
    ffi::CString,
    fs::{self, OpenOptions},
    io::Write,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        },
    },
};
fn same(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}
fn parent(path: &Path) -> Result<File> {
    require(
        path.is_absolute()
            && fs::canonicalize(path)
                .map_err(|_| WalletError::Permissions)?
                .as_os_str()
                == path.as_os_str(),
    )?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| WalletError::Permissions)?;
    let m = f.metadata().map_err(|_| WalletError::Io)?;
    require(m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o7777 == 0o700)?;
    Ok(f)
}
fn leaf(path: &Path) -> Result<CString> {
    let p = path.parent().ok_or(WalletError::Permissions)?;
    let n = path.file_name().ok_or(WalletError::Permissions)?;
    require(p.join(n).as_os_str() == path.as_os_str())?;
    CString::new(n.as_bytes()).map_err(|_| WalletError::Permissions)
}
fn file_meta(m: &fs::Metadata) -> Result<()> {
    require(
        m.is_file()
            && m.nlink() == 1
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o7777 == 0o600,
    )
}
pub(crate) fn exists(path: &Path) -> Result<bool> {
    parent(path.parent().ok_or(WalletError::Permissions)?)?;
    leaf(path)?;
    match fs::symlink_metadata(path) {
        Ok(m) => {
            file_meta(&m)?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(WalletError::Io),
    }
}
fn open(path: &Path) -> Result<(File, File)> {
    let dir = parent(path.parent().ok_or(WalletError::Permissions)?)?;
    let name = leaf(path)?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(WalletError::Permissions);
    }
    let f = unsafe { File::from_raw_fd(fd) };
    file_meta(&f.metadata().map_err(|_| WalletError::Io)?)?;
    Ok((dir, f))
}
fn visible(path: &Path, dir: &File, f: &File) -> Result<()> {
    let m = f.metadata().map_err(|_| WalletError::Io)?;
    file_meta(&m)?;
    let now = fs::symlink_metadata(path).map_err(|_| WalletError::Io)?;
    file_meta(&now)?;
    require(
        same(&m, &now)
            && same(
                &dir.metadata().map_err(|_| WalletError::Io)?,
                &parent(path.parent().ok_or(WalletError::Permissions)?)?
                    .metadata()
                    .map_err(|_| WalletError::Io)?,
            ),
    )
}
pub(crate) fn lease_current(path: &Path, file: &File) -> Result<()> {
    let dir = parent(path.parent().ok_or(WalletError::Permissions)?)?;
    visible(path, &dir, file)
}
pub(crate) fn read(path: &Path, cap: usize) -> Result<Zeroizing<Vec<u8>>> {
    read_checked(path, cap, None)
}
pub(crate) fn read_bound(
    path: &Path,
    cap: usize,
    parent: (u64, u64),
) -> Result<Zeroizing<Vec<u8>>> {
    read_checked(path, cap, Some(parent))
}
fn check_parent(dir: &File, parent: Option<(u64, u64)>) -> Result<()> {
    if let Some(parent) = parent {
        let m = dir.metadata().map_err(|_| WalletError::Io)?;
        require((m.dev(), m.ino()) == parent)?;
    }
    Ok(())
}
fn read_checked(path: &Path, cap: usize, parent: Option<(u64, u64)>) -> Result<Zeroizing<Vec<u8>>> {
    let (dir, mut f) = open(path)?;
    check_parent(&dir, parent)?;
    let len = f.metadata().map_err(|_| WalletError::Io)?.len();
    require(len <= cap as u64)?;
    let mut raw = Zeroizing::new(Vec::new());
    Read::by_ref(&mut f)
        .take(cap as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| WalletError::Io)?;
    require(raw.len() as u64 == len)?;
    visible(path, &dir, &f)?;
    Ok(raw)
}
pub(crate) fn resync(path: &Path, expected: &[u8]) -> Result<()> {
    resync_checked(path, expected, None)
}
pub(crate) fn resync_bound(path: &Path, expected: &[u8], parent: (u64, u64)) -> Result<()> {
    resync_checked(path, expected, Some(parent))
}
fn resync_checked(path: &Path, expected: &[u8], parent: Option<(u64, u64)>) -> Result<()> {
    let (dir, mut f) = open(path)?;
    check_parent(&dir, parent)?;
    let mut bytes = Zeroizing::new(Vec::new());
    Read::by_ref(&mut f)
        .take(expected.len() as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| WalletError::Io)?;
    require(bytes.as_slice() == expected)?;
    f.sync_all()
        .and_then(|_| dir.sync_all())
        .map_err(|_| WalletError::Io)?;
    visible(path, &dir, &f)
}
/// Remove a disposable private file only when the selected descriptor still
/// contains the expected bytes and its name resolves within the same parent.
pub(crate) fn remove_exact(path: &Path, expected: &[u8]) -> Result<()> {
    let (dir, mut file) = open(path)?;
    let mut bytes = Zeroizing::new(Vec::new());
    Read::by_ref(&mut file)
        .take(expected.len() as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| WalletError::Io)?;
    require(bytes.as_slice() == expected)?;
    visible(path, &dir, &file)?;
    let name = leaf(path)?;
    require(unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } == 0)?;
    dir.sync_all().map_err(|_| WalletError::Io)
}

pub(crate) fn publish_new(path: &Path, bytes: &[u8]) -> Result<()> {
    publish(path, bytes, None, false)
}
pub(crate) fn publish_new_bound(path: &Path, bytes: &[u8], parent: (u64, u64)) -> Result<()> {
    publish(path, bytes, Some(parent), false)
}
pub(crate) fn publish_tmpfs_new(path: &Path, bytes: &[u8]) -> Result<()> {
    publish(path, bytes, None, true)
}
fn publish(
    path: &Path,
    bytes: &[u8],
    expected_parent: Option<(u64, u64)>,
    tmpfs: bool,
) -> Result<()> {
    let dir = parent(path.parent().ok_or(WalletError::Permissions)?)?;
    check_parent(&dir, expected_parent)?;
    if tmpfs {
        let mut info: libc::statfs = unsafe { std::mem::zeroed() };
        require(
            unsafe { libc::fstatfs(dir.as_raw_fd(), &mut info) } == 0
                && info.f_type == libc::TMPFS_MAGIC,
        )?;
    }
    let target = leaf(path)?;
    let mut nonce = [0; 16];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| WalletError::Crypto)?;
    let temp = CString::new(format!(".recovery-write-{}", hex::encode(nonce)))
        .map_err(|_| WalletError::Permissions)?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            temp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(WalletError::Io);
    }
    let mut f = unsafe { File::from_raw_fd(fd) };
    file_meta(&f.metadata().map_err(|_| WalletError::Io)?)?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|_| WalletError::Io)?;
    if unsafe {
        libc::renameat2(
            dir.as_raw_fd(),
            temp.as_ptr(),
            dir.as_raw_fd(),
            target.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(WalletError::Io);
    }
    dir.sync_all().map_err(|_| WalletError::Io)?;
    visible(path, &dir, &f)?;
    Ok(())
}
pub(crate) struct Scratch {
    pub path: PathBuf,
    dev: u64,
    ino: u64,
    finished: bool,
}
impl Scratch {
    pub fn new(base: &Path) -> Result<Self> {
        parent(base)?;
        let mut nonce = [0; 16];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| WalletError::Crypto)?;
        let path = base.join(format!("check-{}", hex::encode(nonce)));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|_| WalletError::Io)?;
        let m = parent(&path)?.metadata().map_err(|_| WalletError::Io)?;
        Ok(Self {
            path,
            dev: m.dev(),
            ino: m.ino(),
            finished: false,
        })
    }
    fn remove(&self) -> Result<()> {
        let m = parent(&self.path)?
            .metadata()
            .map_err(|_| WalletError::Io)?;
        require(m.dev() == self.dev && m.ino() == self.ino)?;
        fs::remove_dir_all(&self.path).map_err(|_| WalletError::Io)
    }
    pub fn finish(mut self) -> Result<()> {
        self.remove()?;
        self.finished = true;
        Ok(())
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.remove();
        }
    }
}
