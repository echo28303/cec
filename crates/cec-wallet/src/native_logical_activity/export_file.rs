//! Private Linux file publication for a previously selected export destination.

use super::export::NativeActivityExportReadback;
use crate::{Id, Result, WalletError};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::{File, Permissions},
    io::{self, Error, ErrorKind, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    time::Instant,
};

pub(super) struct ExportDestination {
    path: PathBuf,
    directory: File,
    identity: (u64, u64),
    name: CString,
    binding: [u8; 32],
}

pub(super) struct StagedExport {
    file: File,
    destination: [u8; 32],
}

pub(super) struct ExportReadback {
    path: PathBuf,
    identity: (u64, u64),
    name: CString,
}

impl ExportDestination {
    pub(super) fn capture(path: &Path) -> Result<Self> {
        let bytes = path.as_os_str().as_bytes();
        let relative = bytes.strip_prefix(b"/").ok_or(WalletError::Permissions)?;
        if relative
            .split(|byte| *byte == b'/')
            .any(|part| matches!(part, b"" | b"." | b".."))
        {
            return Err(WalletError::Permissions);
        }
        let name = CString::new(path.file_name().ok_or(WalletError::Permissions)?.as_bytes())
            .map_err(|_| WalletError::Permissions)?;
        let directory = open_parent(path)?;
        require_absent(&directory, &name)?;
        let identity = private_directory_identity(&directory)?;
        let mut hash = Sha256::new();
        hash.update(b"CEC-ACTIVITY-EXPORT-DESTINATION-v1\0");
        hash.update(identity.0.to_le_bytes());
        hash.update(identity.1.to_le_bytes());
        hash.update(bytes);
        Ok(Self {
            path: path.to_owned(),
            directory,
            identity,
            name,
            binding: hash.finalize().into(),
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn binding(&self) -> [u8; 32] {
        self.binding
    }

    pub(super) fn readback(&self) -> ExportReadback {
        ExportReadback {
            path: self.path.clone(),
            identity: self.identity,
            name: self.name.clone(),
        }
    }

    fn validate_parent(&self) -> Result<()> {
        let visible = open_parent(&self.path)?;
        if private_directory_identity(&visible)? != self.identity {
            return Err(WalletError::Permissions);
        }
        Ok(())
    }

    pub(super) fn stage(&self, bytes: &[u8]) -> Result<StagedExport> {
        self.validate_parent()?;
        require_absent(&self.directory, &self.name)?;
        // The inode has no name until the final authority check. Closing it on
        // error, cancellation, or process exit discards the staged output.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                c".".as_ptr(),
                libc::O_WRONLY | libc::O_TMPFILE | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(WalletError::Io);
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.set_permissions(Permissions::from_mode(0o600))
            .map_err(|_| WalletError::Io)?;
        private_file_identity(&file, 0)?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| WalletError::Io)?;
        Ok(StagedExport {
            file,
            destination: self.binding,
        })
    }
}

impl ExportReadback {
    pub(super) fn check(
        &self,
        expected_hash: Id,
        expected_length: usize,
    ) -> NativeActivityExportReadback {
        self.read(expected_hash, expected_length)
            .unwrap_or(NativeActivityExportReadback::Unconfirmed)
    }

    fn read(
        &self,
        expected_hash: Id,
        expected_length: usize,
    ) -> Result<NativeActivityExportReadback> {
        let directory = self.checked_parent()?;
        let Some(entry) = open_entry(&directory, &self.name)? else {
            self.checked_parent()?;
            if open_entry(&directory, &self.name)?.is_some() {
                return Err(WalletError::PersistenceUncertain);
            }
            return Ok(NativeActivityExportReadback::MissingAtOriginalPath);
        };
        let identity = private_file_identity(&entry, 1)?;
        // Reopen the checked regular inode, never the path supplied to the
        // picker. A path replacement cannot redirect the content read.
        let file = File::open(format!("/proc/self/fd/{}", entry.as_raw_fd()))
            .map_err(|_| WalletError::Io)?;
        let before = file.metadata().map_err(|_| WalletError::Io)?;
        let length = u64::try_from(expected_length).map_err(|_| WalletError::Limit)?;
        if before.len() != length || private_file_identity(&file, 1)? != identity {
            return Err(WalletError::PersistenceUncertain);
        }
        let mut hash = Sha256::new();
        let max = length.checked_add(1).ok_or(WalletError::Limit)?;
        let count = io::copy(&mut (&file).take(max), &mut hash).map_err(|_| WalletError::Io)?;
        let after = file.metadata().map_err(|_| WalletError::Io)?;
        let actual_hash: Id = hash.finalize().into();
        if count != length
            || actual_hash != expected_hash
            || (
                before.mtime(),
                before.mtime_nsec(),
                before.ctime(),
                before.ctime_nsec(),
            ) != (
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec(),
            )
        {
            return Err(WalletError::PersistenceUncertain);
        }
        let directory = self.checked_parent()?;
        let visible =
            open_entry(&directory, &self.name)?.ok_or(WalletError::PersistenceUncertain)?;
        if private_file_identity(&visible, 1)? != identity {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(NativeActivityExportReadback::ExactFile)
    }

    fn checked_parent(&self) -> Result<File> {
        let directory = open_parent(&self.path)?;
        if private_directory_identity(&directory)? != self.identity {
            return Err(WalletError::Permissions);
        }
        Ok(directory)
    }
}

impl StagedExport {
    /// Called only inside the checked native publication boundary.
    pub(super) fn publish(
        self,
        destination: &ExportDestination,
        deadline: Instant,
        guard_link: impl FnOnce(Box<dyn FnOnce() + '_>) -> Result<()>,
    ) -> Result<()> {
        if self.destination != destination.binding {
            return Err(WalletError::Permissions);
        }
        let identity = private_file_identity(&self.file, 0)?;
        // The source is this process's retained anonymous descriptor. The
        // destination itself is never followed or replaced by linkat.
        let source = CString::new(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
            .map_err(|_| WalletError::Io)?;
        destination.validate_parent()?;
        let mut linked = None;
        let guard = guard_link(Box::new(|| {
            if Instant::now() >= deadline {
                linked = Some(Err(WalletError::RecoveryGuarded));
                return;
            }
            let result = unsafe {
                libc::linkat(
                    libc::AT_FDCWD,
                    source.as_ptr(),
                    destination.directory.as_raw_fd(),
                    destination.name.as_ptr(),
                    libc::AT_SYMLINK_FOLLOW,
                )
            };
            linked = Some(if result == 0 {
                Ok(())
            } else if Error::last_os_error().kind() == ErrorKind::AlreadyExists {
                Err(WalletError::Permissions)
            } else {
                Err(WalletError::Io)
            });
        }));
        match linked {
            Some(result) => result?,
            None => return guard.and(Err(WalletError::RecoveryGuarded)),
        }
        // Once linked, the original target may exist even if durability or
        // path readback fails. Keep it for reconciliation and report uncertainty.
        self.file
            .sync_all()
            .and_then(|_| destination.directory.sync_all())
            .map_err(|_| WalletError::PersistenceUncertain)?;
        destination
            .validate_parent()
            .map_err(|_| WalletError::PersistenceUncertain)?;
        let visible = open_entry(&destination.directory, &destination.name)
            .map_err(|_| WalletError::PersistenceUncertain)?
            .ok_or(WalletError::PersistenceUncertain)?;
        if private_file_identity(&visible, 1).map_err(|_| WalletError::PersistenceUncertain)?
            != identity
        {
            return Err(WalletError::PersistenceUncertain);
        }
        guard.map_err(|_| WalletError::PersistenceUncertain)
    }
}

fn open_parent(path: &Path) -> Result<File> {
    let parent = path.parent().ok_or(WalletError::Permissions)?;
    let flags = libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let root_access = if parent == Path::new("/") {
        libc::O_RDONLY
    } else {
        libc::O_PATH
    };
    let fd = unsafe { libc::open(c"/".as_ptr(), root_access | flags) };
    if fd < 0 {
        return Err(WalletError::Permissions);
    }
    let mut directory = unsafe { File::from_raw_fd(fd) };
    // Walk descriptor-relative with no symlink traversal. Ancestors only need
    // search access, while the final directory must support directory fsync.
    let mut parts = parent.iter().skip(1).peekable();
    while let Some(part) = parts.next() {
        let name = CString::new(part.as_bytes()).map_err(|_| WalletError::Permissions)?;
        let access = if parts.peek().is_some() {
            libc::O_PATH
        } else {
            libc::O_RDONLY
        };
        let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), access | flags) };
        if fd < 0 {
            return Err(WalletError::Permissions);
        }
        directory = unsafe { File::from_raw_fd(fd) };
    }
    Ok(directory)
}

fn private_directory_identity(directory: &File) -> Result<(u64, u64)> {
    let metadata = directory.metadata().map_err(|_| WalletError::Permissions)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o700
    {
        return Err(WalletError::Permissions);
    }
    Ok((metadata.dev(), metadata.ino()))
}

fn private_file_identity(file: &File, links: u64) -> Result<(u64, u64)> {
    let metadata = file.metadata().map_err(|_| WalletError::Io)?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != links
    {
        return Err(WalletError::Permissions);
    }
    Ok((metadata.dev(), metadata.ino()))
}

fn require_absent(directory: &File, name: &CString) -> Result<()> {
    if open_entry(directory, name)?.is_some() {
        return Err(WalletError::Permissions);
    }
    Ok(())
}

fn open_entry(directory: &File, name: &CString) -> Result<Option<File>> {
    // O_PATH with O_NOFOLLOW can identify a dangling symlink without opening
    // its target or performing I/O on a special file.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        return Ok(Some(unsafe { File::from_raw_fd(fd) }));
    }
    match Error::last_os_error().kind() {
        ErrorKind::NotFound => Ok(None),
        _ => Err(WalletError::Permissions),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::{OsRng, RngCore};
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, symlink},
    };

    struct Workspace(PathBuf);

    impl Workspace {
        fn new() -> Self {
            let mut nonce = [0; 16];
            OsRng.try_fill_bytes(&mut nonce).unwrap();
            let path = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("cec-activity-export-{}", hex::encode(nonce)));
            private_directory(&path);
            Self(path)
        }
    }

    impl Drop for Workspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn private_directory(path: &Path) {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }

    fn admit(link: Box<dyn FnOnce() + '_>) -> Result<()> {
        link();
        Ok(())
    }

    fn deadline() -> Instant {
        Instant::now() + std::time::Duration::from_secs(15)
    }

    #[test]
    fn private_staging_is_anonymous_and_publication_matches_exact_bytes() {
        let workspace = Workspace::new();
        let path = workspace.0.join("receipt.json");
        let destination = ExportDestination::capture(&path).unwrap();
        assert_eq!(destination.path(), path);
        let bytes = br#"{"amount":"1820000000000000001"}"#;
        let pending = destination.stage(bytes).unwrap();
        assert_eq!(fs::read_dir(&workspace.0).unwrap().count(), 0);
        drop(pending);
        assert_eq!(fs::read_dir(&workspace.0).unwrap().count(), 0);
        let sibling = ExportDestination::capture(&workspace.0.join("other.json")).unwrap();
        assert_ne!(destination.binding(), sibling.binding());
        assert!(
            destination
                .stage(bytes)
                .unwrap()
                .publish(&sibling, deadline(), admit)
                .is_err()
        );
        assert_eq!(fs::read_dir(&workspace.0).unwrap().count(), 0);
        let pending = destination.stage(bytes).unwrap();
        assert!(matches!(
            pending.publish(&destination, deadline(), |_| Err(
                WalletError::RecoveryGuarded
            )),
            Err(WalletError::RecoveryGuarded)
        ));
        assert_eq!(fs::read_dir(&workspace.0).unwrap().count(), 0);
        let pending = destination.stage(bytes).unwrap();
        assert!(matches!(
            pending.publish(&destination, Instant::now(), admit),
            Err(WalletError::RecoveryGuarded)
        ));
        assert_eq!(fs::read_dir(&workspace.0).unwrap().count(), 0);
        let pending = destination.stage(bytes).unwrap();
        pending.publish(&destination, deadline(), admit).unwrap();
        assert_eq!(fs::read(&path).unwrap(), bytes);
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert_eq!(metadata.mode() & 0o7777, 0o600);
        assert_eq!(metadata.nlink(), 1);
        assert!(ExportDestination::capture(&path).is_err());
    }

    #[test]
    fn changed_parent_or_target_and_aliases_are_refused() {
        let workspace = Workspace::new();
        let original = workspace.0.join("private");
        let moved = workspace.0.join("moved");
        private_directory(&original);
        let path = original.join("receipt.csv");
        let destination = ExportDestination::capture(&path).unwrap();
        let pending = destination.stage(b"selected bytes").unwrap();
        fs::rename(&original, &moved).unwrap();
        private_directory(&original);
        assert!(pending.publish(&destination, deadline(), admit).is_err());
        assert!(!path.exists());
        assert!(!moved.join("receipt.csv").exists());
        assert_eq!(fs::read_dir(&moved).unwrap().count(), 0);

        let destination = ExportDestination::capture(&path).unwrap();
        let pending = destination.stage(b"selected bytes").unwrap();
        let occupied = original.join("existing");
        fs::write(&occupied, b"existing data").unwrap();
        fs::hard_link(&occupied, &path).unwrap();
        assert!(pending.publish(&destination, deadline(), admit).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"existing data");
        fs::remove_file(&path).unwrap();
        let pending = destination.stage(b"selected bytes").unwrap();
        symlink("dangling", &path).unwrap();
        assert!(pending.publish(&destination, deadline(), admit).is_err());
        assert_eq!(fs::read_link(&path).unwrap(), Path::new("dangling"));

        let alias = workspace.0.join("alias");
        symlink(&original, &alias).unwrap();
        assert!(ExportDestination::capture(&alias.join("other")).is_err());
        assert!(ExportDestination::capture(&original.join("../private/other")).is_err());
        assert!(ExportDestination::capture(&original.join("./other")).is_err());
        assert!(ExportDestination::capture(Path::new("relative")).is_err());
        fs::set_permissions(&original, Permissions::from_mode(0o755)).unwrap();
        assert!(ExportDestination::capture(&original.join("other")).is_err());
    }

    #[test]
    fn original_readback_requires_exact_bytes_and_private_path() {
        use NativeActivityExportReadback::{ExactFile, MissingAtOriginalPath, Unconfirmed};

        let workspace = Workspace::new();
        let path = workspace.0.join("selected.json");
        let destination = ExportDestination::capture(&path).unwrap();
        let original = destination.readback();
        let bytes = b"exact selected export";
        let digest = Sha256::digest(bytes).into();
        assert_eq!(original.check(digest, bytes.len()), MissingAtOriginalPath);
        destination
            .stage(bytes)
            .unwrap()
            .publish(&destination, deadline(), admit)
            .unwrap();
        assert_eq!(original.check(digest, bytes.len()), ExactFile);
        assert_eq!(original.check([0; 32], bytes.len()), Unconfirmed);
        assert_eq!(original.check(digest, bytes.len() - 1), Unconfirmed);
        let alias = workspace.0.join("alias.json");
        fs::rename(&path, &alias).unwrap();
        symlink(&alias, &path).unwrap();
        assert_eq!(original.check(digest, bytes.len()), Unconfirmed);
    }
}
