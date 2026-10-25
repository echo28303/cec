//! S29 owned-process cuts, compiled only with `local-fault-tests`.
//! MODE is PREWRITE on the sender or RESPONSE on the node. MARKER, RELEASE,
//! and (for RESPONSE) RESPONSE are absolute sibling paths in a private 0700
//! directory, using the prefix CEC_PNDR_S29_FAULT_. All must initially be absent.
//! The supervisor SIGKILLs the sender after MARKER, then creates RELEASE as an
//! empty 0600 file to release the node. Captures never enter routine logs.
use crate::Response;
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

struct Cut {
    marker: PathBuf,
    release: PathBuf,
}
fn invalid() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn path(name: &str) -> io::Result<PathBuf> {
    let path = PathBuf::from(std::env::var_os(name).ok_or_else(invalid)?);
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(invalid());
    }
    Ok(path)
}
fn absent(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(invalid()),
    }
}
impl Cut {
    fn from_environment(mode: &str) -> io::Result<Option<Self>> {
        if std::env::var("CEC_PNDR_S29_FAULT_MODE").ok().as_deref() != Some(mode) {
            return Ok(None);
        }
        let marker = path("CEC_PNDR_S29_FAULT_MARKER")?;
        let release = path("CEC_PNDR_S29_FAULT_RELEASE")?;
        if marker == release || marker.parent() != release.parent() {
            return Err(invalid());
        }
        let parent = fs::symlink_metadata(marker.parent().ok_or_else(invalid)?)?;
        if !parent.is_dir() || parent.mode() & 0o7777 != 0o700 {
            return Err(invalid());
        }
        absent(&marker)?;
        absent(&release)?;
        Ok(Some(Self { marker, release }))
    }
    fn reached(&self, evidence: &[u8]) -> io::Result<()> {
        private_new(&self.marker, evidence)?;
        fs::File::open(self.marker.parent().ok_or_else(invalid)?)?.sync_all()
    }
    fn released(&self) -> io::Result<bool> {
        match fs::symlink_metadata(&self.release) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Ok(metadata)
                if metadata.is_file()
                    && metadata.mode() & 0o7777 == 0o600
                    && metadata.len() == 0
                    && metadata.uid() == fs::metadata(&self.marker)?.uid() =>
            {
                Ok(true)
            }
            _ => Err(invalid()),
        }
    }
}
fn private_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

pub(super) fn before_first_payment_write() -> io::Result<bool> {
    let Some(cut) = Cut::from_environment("PREWRITE")? else {
        return Ok(false);
    };
    cut.reached(
        b"{\"boundary\":\"PREWRITE\",\"fresh_guard_completed\":true,\"request_bytes_written\":0}\n",
    )?;
    while !cut.released()? {
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(true)
}

pub(super) async fn withhold_successful_payment_response(response: &Response) -> io::Result<()> {
    if !successful(response) {
        return Ok(());
    }
    let Some(cut) = Cut::from_environment("RESPONSE")? else {
        return Ok(());
    };
    let capture = path("CEC_PNDR_S29_FAULT_RESPONSE")?;
    if capture == cut.marker || capture == cut.release || capture.parent() != cut.marker.parent() {
        return Err(invalid());
    }
    let bytes = serde_json::to_vec(response).map_err(|_| invalid())?;
    if bytes.len() > super::MAX_RESPONSE {
        return Err(invalid());
    }
    private_new(&capture, &bytes)?;
    cut.reached(
        b"{\"boundary\":\"RESPONSE\",\"genuine_handler_success\":true,\"reply_bytes_written\":0}\n",
    )?;
    while !cut.released()? {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Ok(())
}
fn successful(response: &Response) -> bool {
    response.ok && response.code.is_none() && response.data.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_cut_requires_successful_handler_envelope() {
        assert!(successful(&Response::success(
            serde_json::json!({"status":"PENDING_UNKNOWN"})
        )));
        assert!(!successful(&Response::error(crate::Code::NotReady)));
        assert!(!successful(&Response {
            ok: true,
            code: None,
            data: None
        }));
    }
}
