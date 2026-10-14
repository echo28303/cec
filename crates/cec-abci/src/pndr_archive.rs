//! Opaque full native archive completion from a reviewed immutable verifier.
//! The helper is the native wallet parser/auditor, in its existing dependency
//! graph. Its fixed protocol cannot carry a caller-asserted acceptance boolean.
use crate::pndr_publication::{Error, Result};
use cec_core::pndr_publication::{Id, NativeBinding};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

const INPUT: &[u8] = b"PNDR-NATIVE-ARCHIVE-VERIFY-v1\n";
const OUTPUT: &[u8] = b"PNDR-NATIVE-ARCHIVE-VERIFIED-v1\n";
const MAX_ARCHIVE: usize = 64 * 1024 * 1024;
const NOFOLLOW: i32 = 0x20000;

/// Pinned once from the reviewed final immutable artifact configuration, never
/// supplied alongside an individual candidate/archive. The exact open executable
/// descriptor remains held while executing, preventing pathname substitution.
pub struct Verifier {
    executable: Arc<File>,
    binary: Id,
    root: PathBuf,
    seconds: u64,
}
impl Verifier {
    pub fn pin(executable: &Path, expected: Id, private_root: &Path, seconds: u64) -> Result<Self> {
        if !(1..=600).contains(&seconds) || expected == [0; 32] {
            return Err(Error::Protocol);
        }
        private_directory(private_root)?;
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW)
            .open(executable)
            .map_err(|_| Error::Io)?;
        let before = file.metadata().map_err(|_| Error::Io)?;
        if !before.is_file()
            || before.uid() != owner()?
            || before.mode() & 0o777 != 0o500
            || before.len() == 0
            || before.len() > 2 * 1024 * 1024 * 1024
        {
            return Err(Error::Permissions);
        }
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 65536];
        loop {
            let n = file.read(&mut buffer).map_err(|_| Error::Io)?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
        }
        let digest: Id = hasher.finalize().into();
        let after = file.metadata().map_err(|_| Error::Io)?;
        if digest != expected
            || before.len() != after.len()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
        {
            return Err(Error::Protocol);
        }
        Ok(Self {
            executable: Arc::new(file),
            binary: expected,
            root: private_root.to_path_buf(),
            seconds,
        })
    }
    pub fn binary_identity(&self) -> Id {
        self.binary
    }
    pub(crate) fn verify(
        &self,
        original: [u8; 160],
        binding: NativeBinding,
        head: &[u8],
        source_head: &[u8],
        source_private: &[u8],
        identity: &[u8],
        archive: Vec<u8>,
    ) -> Result<ProtectedArchive> {
        if archive.is_empty()
            || archive.len() > MAX_ARCHIVE
            || head.is_empty()
            || head.len() > 4096
            || source_head.is_empty()
            || source_head.len() > 4096
            || source_private.is_empty()
            || source_private.len() > 4096
            || identity.is_empty()
            || identity.len() > 256
            || binding.archive_length != archive.len() as u64
            || binding.archive_digest != digest(&archive)
            || binding.head != digest(head)
            || (binding.command_kind != 3 && binding.parent != digest(source_head))
            || (binding.command_kind == 3 && source_head != head)
        {
            return Err(Error::Protocol);
        }
        private_directory(&self.root)?;
        let mut nonce = [0u8; 16];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut nonce))
            .map_err(|_| Error::Io)?;
        let stem = format!("archive-check-{}", hex::encode(nonce));
        let stdout_path = self.root.join(format!("{stem}.stdout"));
        let stderr_path = self.root.join(format!("{stem}.stderr"));
        let status_path = self.root.join(format!("{stem}.status"));
        let stdout = private_file(&stdout_path)?;
        let stderr = private_file(&stderr_path)?;
        let mut status = private_file(&status_path)?;
        let mut expected = OUTPUT.to_vec();
        expected.extend(original);
        expected.extend(binding.encode());
        let mut input = INPUT.to_vec();
        input.extend(original);
        input.extend(binding.encode());
        input.extend((head.len() as u32).to_be_bytes());
        input.extend(head);
        input.extend((source_head.len() as u32).to_be_bytes());
        input.extend(source_head);
        input.extend((source_private.len() as u32).to_be_bytes());
        input.extend(source_private);
        input.extend((identity.len() as u32).to_be_bytes());
        input.extend(identity);
        input.extend((archive.len() as u64).to_be_bytes());
        input.extend(&archive);
        let started = Instant::now();
        let mut child = Command::new(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            self.executable.as_raw_fd()
        ))
        .arg("--private-root")
        .arg(&self.root)
        .env_clear()
        .env("RAYON_NUM_THREADS", "4")
        .stdin(Stdio::piped())
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .map_err(|_| Error::Io)?;
        let mut stdin = child.stdin.take().ok_or(Error::Io)?;
        let writer = std::thread::spawn(move || {
            let result = stdin.write_all(&input).and_then(|_| stdin.flush());
            // The frame includes borrowed age identity bytes. It is never logged.
            for byte in &mut input {
                unsafe {
                    std::ptr::write_volatile(byte, 0);
                }
            }
            result
        });
        let deadline = started + Duration::from_secs(self.seconds);
        let mut timed_out = false;
        let exit = loop {
            match child.try_wait() {
                Ok(Some(exit)) => break Ok(exit),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Ok(None) => {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait();
                }
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(error);
                }
            }
        };
        // Capture actual completion before interpreting any child result bytes.
        let exit = exit.map_err(|_| Error::Io)?;
        writeln!(
            status,
            "exit={} success={} timeout={} elapsed_ms={}",
            exit.code()
                .map(|v| v.to_string())
                .unwrap_or_else(|| "SIGNAL".into()),
            exit.success(),
            timed_out,
            started.elapsed().as_millis()
        )
        .and_then(|_| status.sync_all())
        .map_err(|_| Error::Io)?;
        let wrote = writer.join().map_err(|_| Error::Io)?;
        if timed_out || !exit.success() || wrote.is_err() {
            return Err(Error::Guarded);
        }
        let mut output = OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW)
            .open(stdout_path)
            .map_err(|_| Error::Io)?;
        let result_length = output.metadata().map_err(|_| Error::Io)?.len();
        if result_length < expected.len() as u64 + 4
            || result_length > expected.len() as u64 + 4 + 24576
        {
            return Err(Error::Protocol);
        }
        let mut actual = Vec::with_capacity(result_length as usize);
        output.read_to_end(&mut actual).map_err(|_| Error::Io)?;
        if !actual.starts_with(&expected)
            || binding.archive_length != archive.len() as u64
            || binding.archive_digest != digest(&archive)
        {
            return Err(Error::Protocol);
        }
        let at = expected.len();
        let length = u32::from_be_bytes(actual[at..at + 4].try_into().map_err(|_| Error::Protocol)?)
            as usize;
        if length == 0 || length > 24576 || actual.len() != at + 4 + length {
            return Err(Error::Protocol);
        }
        let descriptor = actual.split_off(at + 4);
        Ok(ProtectedArchive {
            binding,
            original,
            binary: self.binary,
            bytes: archive,
            descriptor,
        })
    }
}
/// No public constructor, deserializer or writable byte accessor. Only the
/// exact successful native parser/auditor subprocess above mints this token.
pub struct ProtectedArchive {
    binding: NativeBinding,
    original: [u8; 160],
    binary: Id,
    bytes: Vec<u8>,
    descriptor: Vec<u8>,
}
impl ProtectedArchive {
    pub(crate) fn validate(
        &self,
        binding: &NativeBinding,
        original: &[u8; 160],
        binary: Id,
    ) -> Result<()> {
        if self.binding != *binding
            || self.original != *original
            || self.binary != binary
            || self.bytes.len() as u64 != binding.archive_length
            || digest(&self.bytes) != binding.archive_digest
        {
            return Err(Error::Protocol);
        }
        Ok(())
    }
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub(crate) fn descriptor(&self) -> &[u8] {
        &self.descriptor
    }
}
impl Drop for ProtectedArchive {
    fn drop(&mut self) {
        for byte in &mut self.descriptor {
            unsafe {
                std::ptr::write_volatile(byte, 0);
            }
        }
    }
}
pub(crate) fn digest(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}
fn owner() -> Result<u32> {
    Ok(fs::metadata("/proc/self").map_err(|_| Error::Io)?.uid())
}
fn private_directory(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(Error::Permissions);
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| Error::Io)?;
    if !metadata.is_dir() || metadata.uid() != owner()? || metadata.mode() & 0o777 != 0o700 {
        return Err(Error::Permissions);
    }
    let mut ancestor = path;
    loop {
        if fs::symlink_metadata(ancestor)
            .map_err(|_| Error::Io)?
            .file_type()
            .is_symlink()
        {
            return Err(Error::Permissions);
        }
        match ancestor.parent() {
            Some(p) => ancestor = p,
            None => break,
        }
    }
    Ok(())
}
fn private_file(path: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(NOFOLLOW)
        .open(path)
        .map_err(|_| Error::Io)
}
