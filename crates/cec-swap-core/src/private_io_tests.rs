use super::*;
use std::{
    fs,
    io::{Seek, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{PermissionsExt, symlink},
    },
    path::PathBuf,
};

fn directory() -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local/efficiency-phase2/private-io")
        .join(format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    root
}
fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn bounded_files_preserve_permissions_errors_and_post_metadata_growth() {
    let root = directory();
    let path = root.join("data");
    for (bytes, bound, accepted) in [
        (b"".as_slice(), 0, true),
        (b"abc".as_slice(), 3, true),
        (b"abcd".as_slice(), 3, false),
    ] {
        write(&path, bytes);
        let result = read_private(&path, bound);
        if accepted {
            assert_eq!(result.unwrap(), bytes);
        } else {
            assert_eq!(result, Err(Error::Limit));
        }
    }
    write(&path, b"abc");
    let mut opened = open_private(&path).unwrap();
    assert_eq!(opened.metadata().unwrap().len(), 3); // The actual pre-read observation.
    OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"def")
        .unwrap();
    assert_eq!(read_bounded(&mut opened, 3), Err(Error::Limit));
    assert_eq!(opened.stream_position().unwrap(), 4); // limit+1, never the entire grown file.
    assert_eq!(
        read_private(&root.join("missing"), usize::MAX),
        Err(Error::Io)
    );
    assert_eq!(read_private(&path, usize::MAX), Err(Error::Limit));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(read_private(&path, 0), Err(Error::Permissions));
    assert_eq!(read_private(&path, usize::MAX), Err(Error::Permissions));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(read_private(&path, 6).unwrap(), b"abcdef"); // Owner-only, not exact-mode policy.
    symlink(&path, root.join("link")).unwrap();
    assert_eq!(read_private(&root.join("link"), 6), Err(Error::Io));
    assert_eq!(read_private(&root, 6), Err(Error::Permissions));
    let fifo = root.join("fifo");
    let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert_eq!(read_private(&fifo, 6), Err(Error::Permissions)); // O_NONBLOCK prevents waiting for a writer.
    for (error, expected) in [
        (Error::Io, crate::Error::Io),
        (Error::Permissions, crate::Error::Permissions),
        (Error::Limit, crate::Error::Limit),
        (Error::Encryption, crate::Error::Encryption),
    ] {
        assert_eq!(crate::Error::from(error), expected);
    }
}

#[test]
fn bounded_age_preserves_authentication_limits_and_zeroizing_output() {
    let identity = x25519::Identity::generate();
    let foreign = x25519::Identity::generate();
    for length in [0, 1, 16, 17] {
        let plain = vec![7; length];
        let cipher = age::encrypt(&identity.to_public(), &plain).unwrap();
        if length <= 16 {
            let decoded: Zeroizing<Vec<u8>> = decrypt(&identity, &cipher, 16).unwrap();
            assert_eq!(decoded.as_slice(), plain);
        } else {
            assert!(matches!(decrypt(&identity, &cipher, 16), Err(Error::Limit)));
        }
        assert!(matches!(
            decrypt(&foreign, &cipher, 16),
            Err(Error::Encryption)
        ));
        assert!(matches!(
            decrypt(&identity, &cipher[..cipher.len() - 1], 16),
            Err(Error::Encryption)
        ));
        let mut tampered = cipher.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(matches!(
            decrypt(&identity, &tampered, 16),
            Err(Error::Encryption)
        ));
        assert!(matches!(
            decrypt(&identity, &cipher, usize::MAX),
            Err(Error::Limit)
        ));
    }
    let empty = age::encrypt(&identity.to_public(), b"").unwrap();
    assert!(decrypt(&identity, &empty, 0).unwrap().is_empty());
    for malformed in [b"".as_slice(), b"not-age".as_slice()] {
        assert!(matches!(
            decrypt(&identity, malformed, 16),
            Err(Error::Encryption)
        ));
        assert!(matches!(
            decrypt(&identity, malformed, usize::MAX),
            Err(Error::Encryption)
        ));
    }
}
