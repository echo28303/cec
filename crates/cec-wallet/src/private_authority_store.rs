//! Owner-private transport bookkeeping, separate from financial recovery state.
//! A crash leaves exact staged bytes or a durable selected floor. This is local
//! filesystem atomicity, not a cross-process installation transaction.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};
fn denied() -> io::Error {
    io::Error::other("AUTHORITY_STORE_REFUSED")
}
fn root(path: &Path) -> io::Result<()> {
    for ancestor in path.ancestors() {
        if fs::symlink_metadata(ancestor)?.file_type().is_symlink() {
            return Err(denied());
        }
    }
    let m = fs::symlink_metadata(path)?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o7777 != 0o700 {
        return Err(denied());
    }
    Ok(())
}
pub fn read(path: &Path, max: usize) -> io::Result<Option<Vec<u8>>> {
    root(path.parent().ok_or_else(denied)?)?;
    let f = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let m = f.metadata()?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || !matches!(m.mode() & 0o7777, 0o400 | 0o600)
        || m.len() > max as u64
    {
        return Err(denied());
    }
    let mut raw = Vec::new();
    f.take(max as u64 + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 != m.len() {
        return Err(denied());
    }
    Ok(Some(raw))
}
/// A service loads only a completed floor, under a shared installation lock.
/// Pending exact bytes are for the installer to resume, never a mixed cohort.
pub fn read_selected(path: &Path, max: usize) -> io::Result<Option<Vec<u8>>> {
    root(path.parent().ok_or_else(denied)?)?;
    if read(path, max)?.is_none() {
        if read(&path.with_extension("authority-stage"), max)?.is_some() {
            return Err(denied());
        }
        return Ok(None);
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path.with_extension("authority-lock"))?;
    let m = lock.metadata()?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o7777 != 0o600
        || unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0
    {
        return Err(denied());
    }
    if read(&path.with_extension("authority-stage"), max)?.is_some() {
        return Err(denied());
    }
    read(path, max)
}
/// The validator receives the actual locked retained floor. Its result may be
/// used only after file and parent-directory sync and exact readback succeed.
pub fn accept<T>(
    path: &Path,
    bytes: &[u8],
    max: usize,
    validate: impl FnOnce(Option<&[u8]>) -> io::Result<T>,
) -> io::Result<T> {
    let parent = path.parent().ok_or_else(denied)?;
    root(parent)?;
    if bytes.len() > max {
        return Err(denied());
    }
    let lock_path = path.with_extension("authority-lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(lock_path)?;
    let m = lock.metadata()?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o7777 != 0o600
        || unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
    {
        return Err(denied());
    }
    let retained = read(path, max)?;
    let checked = validate(retained.as_deref())?;
    let stage = path.with_extension("authority-stage");
    if let Some(old) = read(&stage, max)? {
        if old != bytes {
            return Err(denied());
        }
        // A prior attempt may have failed before its fsync completed. Reopen
        // the exact no-follow staged inode and establish its sync before rename.
        let staged = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&stage)?;
        let m = staged.metadata()?;
        if !m.is_file() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o7777 != 0o600 {
            return Err(denied());
        }
        staged.sync_all()?;
    } else {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&stage)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    if retained.as_deref() != Some(bytes) {
        fs::rename(&stage, path)?;
    } else {
        fs::remove_file(&stage)?;
    }
    // Re-entry may follow an uncertain previous directory sync. Sync selected
    // bytes and its directory again before returning a usable checked value.
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?
        .sync_all()?;
    File::open(parent)?.sync_all()?;
    if read(path, max)?.as_deref() != Some(bytes) {
        return Err(denied());
    }
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn interrupted_stage_retries_exact_bytes_and_conflict_preserves_floor() {
        let root = std::env::temp_dir().join(format!("cec-authority-store-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let floor = root.join("authority-floor");
        accept(&floor, b"first", 100, |old| {
            assert!(old.is_none());
            Ok(())
        })
        .unwrap();
        let stage = floor.with_extension("authority-stage");
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&stage)
            .unwrap();
        f.write_all(b"second").unwrap();
        f.sync_all().unwrap();
        drop(f);
        assert!(accept(&floor, b"conflict", 100, |_| Ok(())).is_err());
        assert_eq!(read(&floor, 100).unwrap().unwrap(), b"first");
        assert_eq!(read(&stage, 100).unwrap().unwrap(), b"second");
        accept(&floor, b"second", 100, |old| {
            assert_eq!(old.unwrap(), b"first");
            Ok(())
        })
        .unwrap();
        assert_eq!(read(&floor, 100).unwrap().unwrap(), b"second");
        assert!(read(&stage, 100).unwrap().is_none());
        assert!(accept(&floor, b"invalid", 100, |_| Err::<(), _>(denied())).is_err());
        assert_eq!(read(&floor, 100).unwrap().unwrap(), b"second");
        fs::remove_dir_all(root).unwrap();
    }
}
