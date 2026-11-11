//! Small local policy adapted from wallet secret_store; no financial store reuse.
use crate::{Error, Result, envelope::MAX_CIPHERTEXT};
use cec_swap_core::private_io;
use rand_core::{OsRng, RngCore};
use std::{
    fs::{self, DirBuilder, File, Metadata, OpenOptions, TryLockError},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};

pub(crate) const SELECTED: &str = "catalog.enc";
pub(crate) const LOCK: &str = "writer.lock";

fn io(_: std::io::Error) -> Error {
    Error::Io
}

fn absolute(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_owned())
    } else {
        Ok(std::env::current_dir().map_err(io)?.join(path))
    }
}

fn ancestors(path: &Path) -> Result<()> {
    let mut cursor = PathBuf::new();
    for part in absolute(path)?.components() {
        if matches!(part, Component::ParentDir) {
            return Err(Error::Permissions);
        }
        cursor.push(part);
        let m = fs::symlink_metadata(&cursor).map_err(io)?;
        if !m.is_dir() || m.file_type().is_symlink() {
            return Err(Error::Permissions);
        }
    }
    Ok(())
}

fn private_metadata(m: &Metadata, directory: bool) -> Result<()> {
    // geteuid has no pointer or lifetime preconditions.
    let owner = unsafe { libc::geteuid() };
    if m.uid() != owner
        || m.mode() & 0o7777 != if directory { 0o700 } else { 0o600 }
        || if directory { !m.is_dir() } else { !m.is_file() }
    {
        return Err(Error::Permissions);
    }
    Ok(())
}

pub(crate) fn private_dir(path: &Path) -> Result<File> {
    ancestors(path)?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(path)
        .map_err(io)?;
    private_metadata(&f.metadata().map_err(io)?, true)?;
    Ok(f)
}

fn same_inode(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

pub(crate) fn checked_file(path: &Path) -> Result<File> {
    let file = private_io::open_private(path).map_err(private_error)?;
    private_metadata(&file.metadata().map_err(io)?, false)?;
    Ok(file)
}

fn private_error(e: private_io::Error) -> Error {
    match e {
        private_io::Error::Io => Error::Io,
        private_io::Error::Permissions => Error::Permissions,
        private_io::Error::Limit => Error::Limit,
        private_io::Error::Encryption => Error::Authentication,
    }
}

pub(crate) fn read(path: &Path) -> Result<Vec<u8>> {
    let first = checked_file(path)?;
    let bytes = private_io::read_private(path, MAX_CIPHERTEXT).map_err(private_error)?;
    let last = checked_file(path)?;
    if !same_inode(
        &first.metadata().map_err(io)?,
        &last.metadata().map_err(io)?,
    ) {
        return Err(Error::Conflict);
    }
    Ok(bytes)
}

pub(crate) struct Lease {
    pub(crate) path: PathBuf,
    dir: File,
    lock: File,
}

impl Lease {
    pub(crate) fn acquire(path: &Path, create: bool) -> Result<Self> {
        let path = absolute(path)?;
        if create {
            let parent = path.parent().ok_or(Error::Permissions)?;
            ancestors(parent)?;
            // Existing empty and partially installed directories also refuse.
            DirBuilder::new().mode(0o700).create(&path).map_err(io)?;
            File::open(parent).and_then(|f| f.sync_all()).map_err(io)?;
        }
        let dir = private_dir(&path)?;
        let lock_path = path.join(LOCK);
        let mut opts = OpenOptions::new();
        opts.read(true)
            // Linux exclusive flock needs no writable descriptor. Existing
            // captures can retain the same lease on a read-only source mount.
            .write(create)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
        if create {
            opts.create_new(true);
        }
        let lock = opts.open(&lock_path).map_err(io)?;
        private_metadata(&lock.metadata().map_err(io)?, false)?;
        if lock.metadata().map_err(io)?.len() != 0 {
            return Err(Error::Invalid);
        }
        lock.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => Error::Busy,
            TryLockError::Error(_) => Error::Lock,
        })?;
        let lease = Self { path, dir, lock };
        lease.check()?;
        if create {
            lease.lock.sync_all().map_err(io)?;
            lease.dir.sync_all().map_err(io)?;
        }
        Ok(lease)
    }

    /// Resume only a private empty/lock-only adoption directory. The caller has
    /// already authenticated the exact current payload with its original key and
    /// scope. Existing locks are opened, never replaced or reset.
    pub(crate) fn acquire_empty_adoption(path: &Path) -> Result<Self> {
        let path = absolute(path)?;
        let dir = private_dir(&path)?;
        let check_entries = || -> Result<()> {
            for entry in fs::read_dir(&path).map_err(io)? {
                if entry.map_err(io)?.file_name() != LOCK {
                    return Err(Error::Conflict);
                }
            }
            Ok(())
        };
        check_entries()?;
        let lock_path = path.join(LOCK);
        match fs::symlink_metadata(&lock_path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let lock = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(&lock_path)
                    .map_err(io)?;
                private_metadata(&lock.metadata().map_err(io)?, false)?;
                lock.sync_all().map_err(io)?;
                dir.sync_all().map_err(io)?;
            }
            Err(_) => return Err(Error::Io),
        }
        let lease = Self::acquire(&path, false)?;
        check_entries()?;
        lease.lock.sync_all().map_err(io)?;
        lease.dir.sync_all().map_err(io)?;
        // The earlier creation may have stopped before syncing its parent entry.
        File::open(path.parent().ok_or(Error::Permissions)?)
            .and_then(|parent| parent.sync_all())
            .map_err(io)?;
        Ok(lease)
    }

    pub(crate) fn check(&self) -> Result<()> {
        let dir = private_dir(&self.path)?;
        let lock = checked_file(&self.path.join(LOCK))?;
        if !same_inode(
            &dir.metadata().map_err(io)?,
            &self.dir.metadata().map_err(io)?,
        ) || !same_inode(
            &lock.metadata().map_err(io)?,
            &self.lock.metadata().map_err(io)?,
        ) || lock.metadata().map_err(io)?.len() != 0
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    /// Must run after authentication/validation on EVERY writable reopen.
    pub(crate) fn resync(&self, expected: &[u8]) -> Result<()> {
        self.check()?;
        resync(&self.path.join(SELECTED), expected)
    }
}

pub(crate) fn resync(path: &Path, expected: &[u8]) -> Result<()> {
    let dir = private_dir(path.parent().ok_or(Error::Permissions)?)?;
    let file = checked_file(path)?;
    #[cfg(test)]
    crate::fault::hit(crate::fault::Point::ResyncFile)?;
    file.sync_all().map_err(io)?;
    #[cfg(test)]
    crate::fault::hit(crate::fault::Point::ResyncDirectory)?;
    dir.sync_all().map_err(io)?;
    if read(path)? != expected {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// Only ciphertext reaches this function. A failure after the selection syscall
/// is conservatively uncertain, including rename/link errors on the supported FS.
pub(crate) fn publish(path: &Path, ciphertext: &[u8], replace: bool) -> Result<()> {
    let parent = path.parent().ok_or(Error::Permissions)?;
    let directory = private_dir(parent)?;
    let mut random = [0; 16];
    OsRng
        .try_fill_bytes(&mut random)
        .map_err(|_| Error::Entropy)?;
    let temporary = parent.join(format!(".catalog-{}.tmp", hex::encode(random)));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)
        .map_err(io)?;
    private_metadata(&file.metadata().map_err(io)?, false)?;
    file.write_all(ciphertext).map_err(io)?;
    file.sync_all().map_err(io)?;
    #[cfg(test)]
    crate::fault::hit(crate::fault::Point::BeforeSelection)?;
    if replace {
        fs::rename(&temporary, path).map_err(|_| Error::Uncertain)?;
    } else {
        // link is atomic no-clobber; unlike rename it cannot replace the target.
        fs::hard_link(&temporary, path).map_err(|_| Error::Uncertain)?;
    }
    #[cfg(test)]
    crate::fault::hit(crate::fault::Point::AfterSelection)?;
    directory.sync_all().map_err(|_| Error::Uncertain)?;
    if !replace {
        fs::remove_file(&temporary).map_err(|_| Error::Uncertain)?;
        directory.sync_all().map_err(|_| Error::Uncertain)?;
    }
    Ok(())
}
