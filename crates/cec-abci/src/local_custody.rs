//! Ownership of the new local-custody format, independent of protection mode.
//! These opaque markers contain no credential or account inventory. They only
//! refuse legacy entrypoints; authenticated vault and financial checks remain
//! mandatory at their respective trusted boundaries.
use crate::joint_head::{Error, Result};
use std::{
    fs,
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub const MARKER: &str = "custody-v1";
pub const VAULT_DIRECTORY: &str = "vault-v1";
const TAG: &[u8] = b"CEC-LOCAL-CUSTODY\0\x01";

pub fn marker_bytes(id: [u8; 32]) -> Vec<u8> {
    let mut bytes = TAG.to_vec();
    bytes.extend(id);
    bytes
}

/// Reject even damaged/missing selectors if any recognized ownership artifact
/// remains. Never turn this refusal into a legacy recovery or creation fallback.
pub fn refuse_legacy(path: &Path) -> Result<()> {
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(m) if m.file_type().is_symlink() => return Err(Error::Permissions),
            Ok(m) if m.is_dir() => (),
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(Error::Io),
        }
        for name in [MARKER, VAULT_DIRECTORY] {
            match fs::symlink_metadata(ancestor.join(name)) {
                Ok(_) => return Err(Error::Unsupported),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(_) => return Err(Error::Io),
            }
        }
    }
    Ok(())
}

pub fn read_marker(directory: &Path) -> Result<Option<[u8; 32]>> {
    let path = directory.join(MARKER);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok(_) => (),
        Err(_) => return Err(Error::Io),
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(0x20000 | 0x80000 | 0x800)
        .open(path)
        .map_err(|_| Error::Permissions)?;
    let meta = file.metadata().map_err(|_| Error::Io)?;
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != unsafe { geteuid() }
        || meta.mode() & 0o7777 != 0o600
        || meta.len() != (TAG.len() + 32) as u64
    {
        return Err(Error::Permissions);
    }
    let mut bytes = Vec::new();
    file.take((TAG.len() + 33) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Io)?;
    if bytes.len() != TAG.len() + 32 || !bytes.starts_with(TAG) {
        return Err(Error::Corrupt);
    }
    let id = bytes[TAG.len()..].try_into().map_err(|_| Error::Corrupt)?;
    if id == [0; 32] {
        return Err(Error::Corrupt);
    }
    Ok(Some(id))
}

/// A managed keyring must retain both its own marker and the selected setup's
/// matching marker. A missing marker under a managed setup is loss, not legacy.
pub fn managed_keyring(keyring: &Path) -> Result<bool> {
    let own = read_marker(keyring)?;
    let parent = read_marker(keyring.parent().ok_or(Error::Permissions)?)?;
    match (own, parent) {
        (None, None) => Ok(false),
        (Some(a), Some(b)) if a == b => Ok(true),
        _ => Err(Error::Stale),
    }
}
