//! Linux pathname sockets addressed through a pinned, private parent directory.
//!
//! The configured logical pathname remains the actual filesystem endpoint. The
//! short `/proc/self/fd` pathname only resolves the held directory while the
//! bind/connect syscall runs; it creates no alternate filesystem endpoint.
//! Callers retain socket inode/mode, peer-credential and deadline checks.
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
};

// Linux open(2) flags; this module is exported only on Linux.
const O_DIRECTORY: i32 = 0x10000;
const O_NOFOLLOW: i32 = 0x20000;
const O_CLOEXEC: i32 = 0x80000;
const MAX_SOCKET_PATH_BYTES: usize = 107;
unsafe extern "C" {
    fn geteuid() -> u32;
}

/// Keep this object alive across bind/connect and check its current parent both
/// before and after the syscall. No pathname is shortened by moving data,
/// introducing symlinks, choosing an abstract socket, or changing the leaf.
#[derive(Debug)]
pub struct PinnedSocketPath {
    parent: PathBuf,
    directory: File,
    kernel_path: PathBuf,
}

impl PinnedSocketPath {
    pub fn new(logical_path: impl AsRef<Path>) -> io::Result<Self> {
        let logical_path = logical_path.as_ref();
        check_lexical_path(logical_path)?;
        let parent = logical_path.parent().ok_or_else(invalid_path)?;
        let leaf = logical_path.file_name().ok_or_else(invalid_path)?;
        check_canonical_parent(parent)?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            .open(parent)?;
        check_private_directory(&directory.metadata()?)?;
        let mut kernel_path = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        kernel_path.push(leaf);
        if kernel_path.as_os_str().as_bytes().len() > MAX_SOCKET_PATH_BYTES {
            return Err(invalid_path());
        }
        let pinned = Self {
            parent: parent.to_path_buf(),
            directory,
            kernel_path,
        };
        pinned.check_current()?;
        Ok(pinned)
    }

    /// Address for the actual bind/connect syscall, valid while `self` is held.
    pub fn kernel_path(&self) -> &Path {
        &self.kernel_path
    }

    /// Fail closed when the original configured parent is replaced, renamed,
    /// redirected through a symlink, or loses its current owner/private mode.
    pub fn check_current(&self) -> io::Result<()> {
        check_canonical_parent(&self.parent)?;
        let pinned = self.directory.metadata()?;
        let current = fs::symlink_metadata(&self.parent)?;
        check_private_directory(&pinned)?;
        check_private_directory(&current)?;
        if pinned.dev() != current.dev() || pinned.ino() != current.ino() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "socket parent changed",
            ));
        }
        Ok(())
    }
}

fn invalid_path() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid local socket pathname")
}

fn check_lexical_path(path: &Path) -> io::Result<()> {
    let bytes = path.as_os_str().as_bytes();
    if !path.is_absolute() || bytes.contains(&0) {
        return Err(invalid_path());
    }
    // Inspect raw components: Path::components normalizes some `.` and repeated
    // separators and therefore cannot establish this exact lexical contract.
    if bytes[1..]
        .split(|byte| *byte == b'/')
        .any(|part| part.is_empty() || part == b"." || part == b"..")
    {
        return Err(invalid_path());
    }
    Ok(())
}

fn check_canonical_parent(parent: &Path) -> io::Result<()> {
    if fs::canonicalize(parent)?.as_os_str() != parent.as_os_str() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "noncanonical socket parent",
        ));
    }
    Ok(())
}

fn check_private_directory(metadata: &Metadata) -> io::Result<()> {
    // geteuid has no arguments or memory effects and returns the current uid.
    let uid = unsafe { geteuid() };
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o7777 != 0o700 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket parent is not private",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        ffi::{OsStr, OsString},
        io::{Read, Write},
        os::unix::{
            ffi::OsStringExt,
            fs::{FileTypeExt, PermissionsExt, symlink},
            net::{UnixListener, UnixStream},
        },
        sync::atomic::{AtomicU64, Ordering},
    };

    struct TestDirectory(PathBuf);
    impl TestDirectory {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let base = fs::canonicalize(std::env::temp_dir()).unwrap();
            let path = base.join(format!(
                "cec-local-socket-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
        fn private_child(&self, name: &str) -> PathBuf {
            let path = self.0.join(name);
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            path
        }
    }
    impl Drop for TestDirectory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn long_logical_path_binds_and_connects_the_same_private_filesystem_socket() {
        let temp = TestDirectory::new();
        let parent = temp.private_child(&"long-retained-parent-".repeat(6));
        let logical = parent.join("actual.sock");
        assert!(logical.as_os_str().as_bytes().len() > 108);
        let bound = PinnedSocketPath::new(&logical).unwrap();
        assert!(bound.kernel_path().as_os_str().as_bytes().len() <= 107);
        bound.check_current().unwrap();
        let listener = UnixListener::bind(bound.kernel_path()).unwrap();
        bound.check_current().unwrap();
        fs::set_permissions(&logical, fs::Permissions::from_mode(0o600)).unwrap();
        let actual = fs::symlink_metadata(&logical).unwrap();
        let via_fd = fs::symlink_metadata(bound.kernel_path()).unwrap();
        assert!(actual.file_type().is_socket());
        assert_eq!((actual.dev(), actual.ino()), (via_fd.dev(), via_fd.ino()));
        assert_eq!(actual.mode() & 0o7777, 0o600);
        assert_eq!(actual.uid(), unsafe { geteuid() });
        let address = PinnedSocketPath::new(&logical).unwrap();
        let mut client = UnixStream::connect(address.kernel_path()).unwrap();
        address.check_current().unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client.write_all(b"same endpoint").unwrap();
        let mut message = [0; 13];
        server.read_exact(&mut message).unwrap();
        assert_eq!(&message, b"same endpoint");
    }

    #[test]
    fn replaced_renamed_or_symlinked_parent_refuses_without_retargeting_the_pin() {
        let temp = TestDirectory::new();
        let parent = temp.private_child("original");
        let pinned = PinnedSocketPath::new(parent.join("socket")).unwrap();
        let moved = temp.0.join("retained-original");
        fs::rename(&parent, &moved).unwrap();
        assert!(pinned.check_current().is_err());
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(pinned.check_current().is_err());
        fs::remove_dir(&parent).unwrap();
        symlink(&moved, &parent).unwrap();
        assert!(pinned.check_current().is_err());
        assert!(PinnedSocketPath::new(parent.join("socket")).is_err());
    }

    #[test]
    fn lexical_aliases_nul_long_leaf_and_nonprivate_parent_refuse() {
        let temp = TestDirectory::new();
        let raw = temp.0.as_os_str().as_bytes();
        for suffix in [
            b"/./socket".as_slice(),
            b"/../socket",
            b"//socket",
            b"/socket/",
        ] {
            let mut bytes = raw.to_vec();
            bytes.extend_from_slice(suffix);
            assert!(PinnedSocketPath::new(PathBuf::from(OsString::from_vec(bytes))).is_err());
        }
        assert!(PinnedSocketPath::new("relative/socket").is_err());
        assert!(PinnedSocketPath::new(temp.0.join(OsStr::from_bytes(b"nul\0socket"))).is_err());
        assert!(PinnedSocketPath::new(temp.0.join("x".repeat(108))).is_err());
        let parent = temp.private_child("mode");
        let pinned = PinnedSocketPath::new(parent.join("socket")).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(pinned.check_current().is_err());
        assert!(PinnedSocketPath::new(parent.join("socket")).is_err());
    }
}
