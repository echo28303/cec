//! Disposable owner-private component fixture directories.
use rand_core::{OsRng, RngCore};
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

pub(crate) fn scratch() -> PathBuf {
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let root = std::env::temp_dir().join(format!("cec-current-setup-{}", hex::encode(nonce)));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    root
}
