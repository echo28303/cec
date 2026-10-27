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
    supplemental: Option<Box<Verifier>>,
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
            supplemental: None,
        })
    }
    /// Require one additional pinned auditor without replacing the enrolled
    /// executable or its identity. Both actual helpers must accept identical
    /// inputs and descriptors within one shared verification deadline.
    pub fn with_supplemental(mut self, supplemental: Self) -> Result<Self> {
        if self.supplemental.is_some()
            || supplemental.supplemental.is_some()
            || self.binary == supplemental.binary
        {
            return Err(Error::Protocol);
        }
        self.supplemental = Some(Box::new(supplemental));
        Ok(self)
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
        let seconds = self
            .supplemental
            .as_ref()
            .map_or(self.seconds, |extra| self.seconds.min(extra.seconds));
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(seconds))
            .ok_or(Error::Protocol)?;
        let primary = self.verify_before(
            original,
            binding,
            head,
            source_head,
            source_private,
            identity,
            archive,
            deadline,
        )?;
        if let Some(supplemental) = &self.supplemental {
            let checked = supplemental.verify_before(
                original,
                primary.binding.clone(),
                head,
                source_head,
                source_private,
                identity,
                primary.bytes.clone(),
                deadline,
            )?;
            if checked.descriptor != primary.descriptor {
                return Err(Error::Protocol);
            }
        }
        if Instant::now() >= deadline {
            return Err(Error::Guarded);
        }
        // The returned token was minted by the actual enrolled executable;
        // supplementary acceptance cannot relabel or replace that identity.
        Ok(primary)
    }
    fn verify_before(
        &self,
        original: [u8; 160],
        binding: NativeBinding,
        head: &[u8],
        source_head: &[u8],
        source_private: &[u8],
        identity: &[u8],
        archive: Vec<u8>,
        deadline: Instant,
    ) -> Result<ProtectedArchive> {
        if Instant::now() >= deadline {
            return Err(Error::Guarded);
        }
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
        if timed_out || !exit.success() || wrote.is_err() || Instant::now() >= deadline {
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
        if Instant::now() >= deadline {
            return Err(Error::Guarded);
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    // Fixed subprocess framing DATA only; these helpers do not perform native
    // replay or cryptography and cannot establish a financial acceptance claim.
    const ORIGINAL: [u8; 160] = [7; 160];
    const HEAD: &[u8] = b"candidate head";
    const SOURCE: &[u8] = b"retained source head";
    const PRIVATE: &[u8] = b"retained private head";
    const IDENTITY: &[u8] = b"synthetic identity DATA";
    fn data() -> (NativeBinding, Vec<u8>) {
        let archive = b"opaque archive framing DATA".to_vec();
        (
            NativeBinding {
                parent: digest(SOURCE),
                head: digest(HEAD),
                private_manifest: [2; 32],
                public_record: [3; 32],
                command: [4; 32],
                command_kind: 1,
                archive_digest: digest(&archive),
                archive_length: archive.len() as u64,
            },
            archive,
        )
    }
    fn input_digest() -> Id {
        let (binding, archive) = data();
        let mut input = INPUT.to_vec();
        input.extend(ORIGINAL);
        input.extend(binding.encode());
        for bytes in [HEAD, SOURCE, PRIVATE, IDENTITY] {
            input.extend((bytes.len() as u32).to_be_bytes());
            input.extend(bytes);
        }
        input.extend((archive.len() as u64).to_be_bytes());
        input.extend(archive);
        digest(&input)
    }
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let mut nonce = [0; 16];
            File::open("/dev/urandom")
                .unwrap()
                .read_exact(&mut nonce)
                .unwrap();
            let path = std::env::temp_dir()
                .join(format!("cec-supplemental-verifier-{}", hex::encode(nonce)));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
        fn helper(&self, name: &str, mode: u8, delay_ms: u64) -> Verifier {
            let (binding, _) = data();
            let mut output = OUTPUT.to_vec();
            output.extend(ORIGINAL);
            output.extend(binding.encode());
            if mode == 3 {
                output[OUTPUT.len()] ^= 1;
            }
            let descriptor: &[u8] = if mode == 2 { b"different" } else { b"same" };
            output.extend((descriptor.len() as u32).to_be_bytes());
            output.extend(descriptor);
            let script = format!(
                "#!/usr/bin/python3\nimport hashlib, os, sys, time\ndata = sys.stdin.buffer.read()\nassert hashlib.sha256(data).hexdigest() == '{}'\nfd = os.open(os.path.join(sys.argv[2], '{}.ran'), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)\nos.close(fd)\ntime.sleep({delay_ms}/1000)\nif {mode} == 1: sys.exit(9)\nsys.stdout.buffer.write(bytes.fromhex('{}'))\n",
                hex::encode(input_digest()),
                name,
                hex::encode(output)
            );
            let path = self.0.join(name);
            fs::write(&path, script.as_bytes()).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o500)).unwrap();
            Verifier::pin(&path, digest(script.as_bytes()), &self.0, 1).unwrap()
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn verify(verifier: &Verifier) -> Result<ProtectedArchive> {
        let (binding, archive) = data();
        verifier.verify(ORIGINAL, binding, HEAD, SOURCE, PRIVATE, IDENTITY, archive)
    }
    #[test]
    fn supplemental_verification_requires_both_actual_helpers_and_equal_descriptors() {
        for (primary_mode, extra_mode, accepted) in [
            (0, 0, true),
            (1, 0, false),
            (0, 1, false),
            (0, 2, false),
            (0, 3, false),
        ] {
            let root = Scratch::new();
            let primary = root.helper("primary", primary_mode, 0);
            let extra = root.helper("extra", extra_mode, 0);
            let primary_id = primary.binary_identity();
            let extra_id = extra.binary_identity();
            let verifier = primary.with_supplemental(extra).unwrap();
            assert_eq!(verifier.binary_identity(), primary_id);
            let result = verify(&verifier);
            assert_eq!(result.is_ok(), accepted);
            assert!(root.0.join("primary.ran").exists());
            assert_eq!(root.0.join("extra.ran").exists(), primary_mode != 1);
            if let Ok(checked) = result {
                let (binding, archive) = data();
                checked.validate(&binding, &ORIGINAL, primary_id).unwrap();
                assert!(checked.validate(&binding, &ORIGINAL, extra_id).is_err());
                assert_eq!(checked.bytes(), archive);
                assert_eq!(checked.descriptor(), b"same");
            }
        }
    }
    #[test]
    fn supplemental_verification_shares_one_absolute_deadline() {
        let root = Scratch::new();
        let verifier = root
            .helper("primary", 0, 700)
            .with_supplemental(root.helper("extra", 0, 700))
            .unwrap();
        // Each helper fits a separate one-second timeout; together they do not.
        assert!(matches!(verify(&verifier), Err(Error::Guarded)));
        assert!(root.0.join("primary.ran").exists());
        assert!(root.0.join("extra.ran").exists());
        let root = Scratch::new();
        let verifier = root.helper("expired", 0, 0);
        let (binding, archive) = data();
        assert!(matches!(
            verifier.verify_before(
                ORIGINAL,
                binding,
                HEAD,
                SOURCE,
                PRIVATE,
                IDENTITY,
                archive,
                Instant::now()
            ),
            Err(Error::Guarded)
        ));
        assert!(!root.0.join("expired.ran").exists());
    }
    #[test]
    fn supplemental_verification_refuses_aliases_and_chains() {
        let root = Scratch::new();
        let primary = root.helper("primary", 0, 0);
        let same = Verifier::pin(
            &root.0.join("primary"),
            primary.binary_identity(),
            &root.0,
            1,
        )
        .unwrap();
        assert!(primary.with_supplemental(same).is_err());
        let first = root
            .helper("first", 0, 0)
            .with_supplemental(root.helper("second", 0, 0))
            .unwrap();
        assert!(first.with_supplemental(root.helper("third", 0, 0)).is_err());
        let nested = root
            .helper("nested", 0, 0)
            .with_supplemental(root.helper("leaf", 0, 0))
            .unwrap();
        assert!(
            root.helper("outer", 0, 0)
                .with_supplemental(nested)
                .is_err()
        );
    }
}
