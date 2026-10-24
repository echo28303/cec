//! Owner-only file primitives and bounded authenticated plaintext. Directory,
//! lock, exact-mode, envelope, rollback and write policies stay with each store.
use age::x25519;
use std::{
    fs::{File, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("PRIVATE_IO")]
    Io,
    #[error("PRIVATE_PERMISSIONS")]
    Permissions,
    #[error("PRIVATE_LIMIT")]
    Limit,
    #[error("PRIVATE_ENCRYPTION")]
    Encryption,
}
type Result<T> = std::result::Result<T, Error>;

pub fn open_private(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::Io)?;
    let meta = file.metadata().map_err(|_| Error::Io)?;
    if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
        return Err(Error::Permissions);
    }
    Ok(file)
}

pub fn read_private(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = open_private(path)?;
    if file.metadata().map_err(|_| Error::Io)?.len() > limit as u64 {
        return Err(Error::Limit);
    }
    read_bounded(file, limit)
}
fn read_limit(limit: usize) -> Result<u64> {
    limit
        .checked_add(1)
        .and_then(|n| u64::try_from(n).ok())
        .ok_or(Error::Limit)
}
fn read_bounded(reader: impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(read_limit(limit)?)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Io)?;
    if bytes.len() > limit {
        return Err(Error::Limit);
    }
    Ok(bytes)
}

/// Ciphertext prechecks remain at callers; parsing/authentication precedes the
/// plaintext bound exactly as before. Failed reads also drop a zeroizing buffer.
pub fn decrypt(
    identity: &x25519::Identity,
    cipher: &[u8],
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let decryptor = age::Decryptor::new_buffered(cipher).map_err(|_| Error::Encryption)?;
    let reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|_| Error::Encryption)?;
    let mut plaintext = Zeroizing::new(Vec::new());
    reader
        .take(read_limit(limit)?)
        .read_to_end(&mut plaintext)
        .map_err(|_| Error::Encryption)?;
    if plaintext.len() > limit {
        return Err(Error::Limit);
    }
    Ok(plaintext)
}

impl From<Error> for crate::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Io => Self::Io,
            Error::Permissions => Self::Permissions,
            Error::Limit => Self::Limit,
            Error::Encryption => Self::Encryption,
        }
    }
}

#[cfg(test)]
#[path = "private_io_tests.rs"]
mod tests;
