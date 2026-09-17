//! Pinned native verifier invocation. Only public files cross this boundary.
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{BufRead, BufReader, Read},
    os::fd::AsRawFd,
    path::Path,
    process::{Child, ChildStdout, Command, Stdio},
};

pub(crate) const MAX_NATIVE_JSON_LINE: usize = 128 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum NativeError {
    #[error("NATIVE_VERIFIER_IO")]
    Io(#[from] std::io::Error),
    #[error("NATIVE_VERIFIER_ENCODING")]
    Encoding(#[from] serde_json::Error),
    #[error("NATIVE_VERIFIER_BINARY_PIN_MISMATCH")]
    BinaryPin,
    #[error("NATIVE_VERIFIER_INPUT_OR_OUTPUT_LIMIT")]
    Limit,
    #[error("NATIVE_VERIFIER_REJECTED")]
    Rejected,
    #[error("NATIVE_VERIFIER_INCOMPLETE_OUTPUT")]
    Incomplete,
}

#[derive(Deserialize)]
struct BuildLock {
    schema: String,
    status: String,
    binary_sha256: String,
    engine_lock_sha256: String,
}

pub(crate) struct NativeProcess {
    child: Child,
    output: BufReader<ChildStdout>,
    // Execute the inspected open file through procfs, so replacing the original
    // path after hashing cannot substitute a different verifier executable.
    _executable: File,
    completed: bool,
}

impl NativeProcess {
    pub(crate) fn spawn(
        binary: &Path,
        arguments: &[&std::ffi::OsStr],
    ) -> Result<Self, NativeError> {
        let lock: BuildLock =
            serde_json::from_slice(include_bytes!("../../../artifacts/abci-observer-lock.json"))?;
        if lock.schema != "cec-native-observer-build-v0"
            || lock.status != "VERIFIED_LOCAL_BUILD"
            || lock.engine_lock_sha256
                != hex::encode(Sha256::digest(include_bytes!(
                    "../../../artifacts/abci-engine-lock.json"
                )))
        {
            return Err(NativeError::BinaryPin);
        }
        let mut executable = File::open(binary)?;
        let metadata = executable.metadata()?;
        if !metadata.is_file() || metadata.len() > 256 * 1024 * 1024 {
            return Err(NativeError::Limit);
        }
        let mut digest = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let size = executable.read(&mut buffer)?;
            if size == 0 {
                break;
            }
            digest.update(&buffer[..size]);
        }
        if hex::encode(digest.finalize()) != lock.binary_sha256 {
            return Err(NativeError::BinaryPin);
        }
        let path = format!("/proc/self/fd/{}", executable.as_raw_fd());
        let mut child = Command::new(path)
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            // Decoder and filesystem diagnostics may include caller-supplied
            // bytes or paths. Expose only our typed, fixed errors and status.
            .stderr(Stdio::null())
            .env("GOMAXPROCS", "2")
            .spawn()?;
        let output = BufReader::new(child.stdout.take().ok_or(NativeError::Incomplete)?);
        Ok(Self {
            child,
            output,
            _executable: executable,
            completed: false,
        })
    }

    pub(crate) fn line<T: serde::de::DeserializeOwned>(&mut self) -> Result<T, NativeError> {
        let mut bytes = Vec::new();
        let read = self
            .output
            .by_ref()
            .take((MAX_NATIVE_JSON_LINE + 1) as u64)
            .read_until(b'\n', &mut bytes)?;
        if read == 0 || bytes.last() != Some(&b'\n') {
            return Err(NativeError::Incomplete);
        }
        if read > MAX_NATIVE_JSON_LINE {
            return Err(NativeError::Limit);
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub(crate) fn finish(mut self) -> Result<(), NativeError> {
        let mut extra = [0_u8];
        if self.output.read(&mut extra)? != 0 {
            return Err(NativeError::Incomplete);
        }
        let status = self.child.wait()?;
        self.completed = true;
        if !status.success() {
            return Err(NativeError::Rejected);
        }
        Ok(())
    }
}

impl Drop for NativeProcess {
    fn drop(&mut self) {
        if !self.completed {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
