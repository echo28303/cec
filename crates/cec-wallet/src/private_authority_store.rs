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
    cec_abci::local_custody::refuse_legacy(path).map_err(|_| denied())?;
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
    let _lock = selected_lock(path)?;
    if read(&path.with_extension("authority-stage"), max)?.is_some() {
        return Err(denied());
    }
    read(path, max)
}
fn selected_lock(path: &Path) -> io::Result<File> {
    // Installation creates the lock before selecting a floor. Readers must use
    // that existing inode: they can consume read-only metadata mounts and must
    // never manufacture a replacement lock for an incompletely installed floor.
    let lock = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path.with_extension("authority-lock"))?;
    let m = lock.metadata()?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o7777 != 0o600
        || unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0
    {
        return Err(denied());
    }
    Ok(lock)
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

    fn sandbox_floor_bytes() -> Vec<u8> {
        use ed25519_dalek::{Signer, SigningKey};
        let mut bytes = b"disposable authority store signed opaque DATA v1".to_vec();
        bytes.extend(SigningKey::from_bytes(&[61; 32]).sign(&bytes).to_bytes());
        bytes
    }

    /// This is an actual filesystem-isolation check, not a route-authority or
    /// cohort-admission test. No host directory is made visible in the sandbox.
    #[test]
    #[ignore = "bounded actual bwrap read-only floor/lock mount; no retained inputs"]
    fn selected_reader_accepts_exact_read_only_sandbox_mounts() {
        use std::{
            collections::BTreeSet,
            process::{Command, Stdio},
            time::{Duration, Instant, SystemTime, UNIX_EPOCH},
        };
        let root = std::env::temp_dir().join(format!(
            "cec-authority-ro-mount-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let floor = root.join("authority-floor");
        accept(&floor, &sandbox_floor_bytes(), 256, |_| Ok(())).unwrap();
        assert!(!floor.with_extension("authority-stage").exists());

        let executable = std::env::current_exe().unwrap();
        let dependencies = Command::new("/usr/bin/ldd")
            .env_clear()
            .arg(&executable)
            .output()
            .unwrap();
        assert!(dependencies.status.success(), "AUTHORITY_SANDBOX_LDD");
        let dependencies = String::from_utf8(dependencies.stdout).unwrap();
        assert!(
            !dependencies.contains("not found"),
            "AUTHORITY_SANDBOX_DEPENDENCY"
        );
        let libraries: BTreeSet<_> = dependencies
            .split_whitespace()
            .filter(|part| part.starts_with('/'))
            .collect();
        assert!(!libraries.is_empty(), "AUTHORITY_SANDBOX_DYNAMIC_RUNTIME");
        let mut command = Command::new("/usr/bin/bwrap");
        command
            .env_clear()
            .stdin(Stdio::null())
            .args([
                "--die-with-parent",
                "--new-session",
                "--unshare-all",
                "--clearenv",
                "--tmpfs",
                "/",
                "--dir",
                "/runtime",
                "--perms",
                "0700",
                "--dir",
                "/metadata",
                "--ro-bind",
            ])
            .arg(&executable)
            .arg("/runtime/test");
        for library in libraries {
            // Resolve only the named file on the host; preserve its runtime
            // lookup path inside the empty sandbox (including PT_INTERP).
            command
                .arg("--ro-bind")
                .arg(fs::canonicalize(library).unwrap())
                .arg(library);
        }
        command
            .arg("--ro-bind")
            .arg(&floor)
            .arg("/metadata/authority-floor")
            .arg("--ro-bind")
            .arg(floor.with_extension("authority-lock"))
            .arg("/metadata/authority-floor.authority-lock")
            .args([
                "--chdir",
                "/",
                "--",
                "/runtime/test",
                "private_authority_store::tests::selected_reader_read_only_sandbox_child",
                "--ignored",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ]);
        let mut child = command.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("AUTHORITY_SANDBOX_TIMEOUT");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(status.success(), "AUTHORITY_SANDBOX_CHILD");
        assert_eq!(
            read_selected(&floor, 256).unwrap().unwrap(),
            sandbox_floor_bytes()
        );
        assert!(!floor.with_extension("authority-stage").exists());
        fs::remove_dir_all(root).unwrap();
        println!(
            "AUTHORITY_STORE_RO_SANDBOX PASS exact_file_mounts=true actual_erofs=true selected_read=true retained_inputs=0"
        );
    }

    #[test]
    #[ignore = "isolated child of selected_reader_accepts_exact_read_only_sandbox_mounts only"]
    fn selected_reader_read_only_sandbox_child() {
        let floor = Path::new("/metadata/authority-floor");
        assert_eq!(
            read_selected(floor, 256).unwrap().unwrap(),
            sandbox_floor_bytes()
        );
        let lock = selected_lock(floor).unwrap();
        let flags = unsafe { libc::fcntl(lock.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(flags & libc::O_ACCMODE, libc::O_RDONLY);
        for path in [floor.to_path_buf(), floor.with_extension("authority-lock")] {
            let error = OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EROFS));
        }
        assert!(!floor.with_extension("authority-stage").exists());
        assert_eq!(fs::read_dir("/metadata").unwrap().count(), 2);
    }

    #[test]
    fn selected_reader_uses_existing_read_only_lock_and_refuses_incomplete_install() {
        let root = std::env::temp_dir().join(format!(
            "cec-authority-selected-reader-{}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let floor = root.join("authority-floor");
        let lock_path = floor.with_extension("authority-lock");
        let stage = floor.with_extension("authority-stage");

        // Original-only absence neither requires nor creates a lock.
        assert_eq!(read_selected(&floor, 100).unwrap(), None);
        assert!(!lock_path.exists());
        accept(&floor, b"installed", 100, |_| Ok(())).unwrap();

        let lock = selected_lock(&floor).unwrap();
        let flags = unsafe { libc::fcntl(lock.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(flags & libc::O_ACCMODE, libc::O_RDONLY);
        assert_eq!(
            unsafe { libc::write(lock.as_raw_fd(), b"x".as_ptr().cast(), 1) },
            -1
        );
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));
        assert_eq!(read_selected(&floor, 100).unwrap().unwrap(), b"installed");
        drop(lock);

        let writer = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(writer.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        assert!(read_selected(&floor, 100).is_err());
        drop(writer);

        let mut staged = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&stage)
            .unwrap();
        staged.write_all(b"pending").unwrap();
        drop(staged);
        assert!(read_selected(&floor, 100).is_err());
        fs::remove_file(&stage).unwrap();

        fs::remove_file(&lock_path).unwrap();
        assert!(read_selected(&floor, 100).is_err());
        assert!(!lock_path.exists());
        assert_eq!(read(&floor, 100).unwrap().unwrap(), b"installed");

        fs::remove_file(&floor).unwrap();
        assert_eq!(read_selected(&floor, 100).unwrap(), None);
        let mut staged = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&stage)
            .unwrap();
        staged.write_all(b"pending").unwrap();
        drop(staged);
        assert!(read_selected(&floor, 100).is_err());
        assert!(!lock_path.exists());
        fs::remove_dir_all(root).unwrap();
    }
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
