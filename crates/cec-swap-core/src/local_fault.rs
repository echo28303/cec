//! Explicit local acceptance kill scheduler only. No normal build includes it.
use crate::{Error, Result, adapter::Action};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub fn checkpoint(point: &'static str, action: Option<Action>) -> Result<()> {
    if point.is_empty()
        || point.len() > 64
        || !point.bytes().all(|c| c.is_ascii_lowercase() || c == b'-')
    {
        return Err(Error::State);
    }
    let Some(selected) = std::env::var_os("CEC_SWAP_LOCAL_FAULT_POINT") else {
        return Ok(());
    };
    if selected != point {
        return Ok(());
    }
    let marker = std::env::var_os("CEC_SWAP_LOCAL_FAULT_MARKER").ok_or(Error::Io)?;
    let path = Path::new(&marker);
    let parent = path.parent().ok_or(Error::Io)?;
    let metadata = std::fs::symlink_metadata(parent).map_err(|_| Error::Io)?;
    if !metadata.is_dir()
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(Error::Permissions);
    }
    // Fixed values only: no terms, secrets, locators, RPC bodies or signer refs.
    let body = serde_json::to_vec(&serde_json::json!({"schema":1,"point":point,"action":action}))
        .map_err(|_| Error::Io)?;
    // Publish the final marker only after its bytes are synchronized, so a
    // polling driver never reads a newly-created empty/partially-written file.
    let mut pending = path.as_os_str().to_os_string();
    pending.push(".pending");
    let pending = Path::new(&pending);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(pending)
        .map_err(|_| Error::Io)?;
    file.write_all(&body).map_err(|_| Error::Io)?;
    file.sync_all().map_err(|_| Error::Io)?;
    std::fs::hard_link(pending, path).map_err(|_| Error::Io)?;
    std::fs::remove_file(pending).map_err(|_| Error::Io)?;
    File::open(parent)
        .and_then(|f| f.sync_all())
        .map_err(|_| Error::Io)?;
    // The driver owns/reaps this actor and kills it after observing the durable
    // marker. Retain its original journal for same-intent restart qualification.
    loop {
        std::thread::park();
    }
}
