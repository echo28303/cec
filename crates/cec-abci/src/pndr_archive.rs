//! Opaque full native archive completion from a reviewed immutable verifier.
//! The helper is the native wallet parser/auditor, in its existing dependency
//! graph. Its fixed protocol cannot carry a caller-asserted acceptance boolean.
use crate::pndr_publication::{Error, Result};
use cec_core::pndr_publication::{Id, NativeBinding};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::process::CommandExt,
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
    public_files: BTreeMap<PathBuf, Arc<File>>,
    #[cfg(test)]
    framing_fixture: bool,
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
        let mut signature = [0u8; 4];
        use std::os::unix::fs::FileExt;
        file.read_exact_at(&mut signature, 0)
            .map_err(|_| Error::Io)?;
        let elf = &signature == b"\x7fELF";
        #[cfg(not(test))]
        if !elf {
            return Err(Error::Protocol);
        }
        let public_files = if elf {
            pinned_runtime_libraries(&file)?
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            executable: Arc::new(file),
            binary: expected,
            root: private_root.to_path_buf(),
            seconds,
            supplemental: None,
            public_files,
            #[cfg(test)]
            framing_fixture: !elf,
        })
    }
    /// Explicit independent public replay input pin, selected at configuration
    /// time. Candidate/archive bytes cannot add filesystem mounts. Only this
    /// exact opened file is visible; its parent directory is never exposed.
    pub fn with_public_dependency(mut self, path: &Path, expected: Id) -> Result<Self> {
        if self.public_files.len() >= 64
            || expected == [0; 32]
            || !path.is_absolute()
            || ["/proc", "/dev", "/work", "/archive-verifier"]
                .iter()
                .any(|reserved| path.starts_with(reserved))
            || path.components().any(|part| {
                matches!(
                    part,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return Err(Error::Protocol);
        }
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| Error::Io)?;
        let before = file.metadata().map_err(|_| Error::Io)?;
        if !before.is_file()
            || before.len() == 0
            || before.len() > 2 * 1024 * 1024 * 1024
            || before.mode() & 0o022 != 0
        {
            return Err(Error::Permissions);
        }
        let mut hash = Sha256::new();
        let mut buffer = [0; 65536];
        loop {
            let n = file.read(&mut buffer).map_err(|_| Error::Io)?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        let after = file.metadata().map_err(|_| Error::Io)?;
        if <Id>::from(hash.finalize()) != expected
            || before.len() != after.len()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
        {
            return Err(Error::Protocol);
        }
        use std::os::unix::fs::FileExt;
        let mut signature = [0; 4];
        file.read_exact_at(&mut signature, 0)
            .map_err(|_| Error::Io)?;
        if &signature == b"\x7fELF" {
            for (target, library) in pinned_runtime_libraries(&file)? {
                self.public_files.entry(target).or_insert(library);
            }
        }
        self.public_files.insert(path.to_owned(), Arc::new(file));
        Ok(self)
    }
    fn sandbox_command(&self) -> Result<Command> {
        #[cfg(test)]
        if self.framing_fixture {
            // Synthetic framing-only Python fixtures exercise protocol/deadline
            // logic; they do not assert native isolation or acceptance.
            let mut command = Command::new(format!(
                "/proc/{}/fd/{}",
                std::process::id(),
                self.executable.as_raw_fd()
            ));
            command.arg("--private-root").arg(&self.root);
            return Ok(command);
        }
        let mut command = self.sandbox_base()?;
        command.args(["--", "/archive-verifier", "--private-root", "/work"]);
        Ok(command)
    }
    fn sandbox_base(&self) -> Result<Command> {
        let mut command = Command::new("/usr/bin/bwrap");
        // The unchanged MaintenanceBudget requires 17,933,074,432 bytes of
        // free scratch before retaining its encrypted restore journal. One
        // ordinary reservation adds 3,040,149,504 bytes of completion allowance,
        // requiring 20,973,223,936 bytes before bounded archive/work space.
        // A finite 20 GiB ceiling covers that valid case; tmpfs allocates only
        // pages actually written. The maintenance checks are unchanged.
        // Larger unsupported maintenance obligations still refuse normally.
        command.args([
            "--die-with-parent",
            "--unshare-all",
            "--clearenv",
            "--tmpfs",
            "/",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--size",
            "21474836480",
            "--tmpfs",
            "/dev/shm",
            "--perms",
            "0700",
            "--dir",
            "/work",
            "--chdir",
            "/work",
        ]);
        let mut inherited = Vec::with_capacity(self.public_files.len() + 1);
        for (target, file) in &self.public_files {
            command
                .arg("--ro-bind-fd")
                .arg(file.as_raw_fd().to_string())
                .arg(target);
            inherited.push(file.as_raw_fd());
        }
        command
            .arg("--ro-bind-fd")
            .arg(self.executable.as_raw_fd().to_string())
            .arg("/archive-verifier");
        inherited.push(self.executable.as_raw_fd());
        inherit_selected_fds(&mut command, inherited);
        command.args(["--setenv", "RAYON_NUM_THREADS", "4"]);
        Ok(command)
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
    /// Standalone DATA audit through the unchanged pinned native verifier.
    /// Success grants no publication, writer, recovery, or signing capability.
    #[doc(hidden)]
    pub fn audit_archive(
        &self,
        original: [u8; 160],
        binding: NativeBinding,
        head: &[u8],
        source_head: &[u8],
        source_private: &[u8],
        identity: &[u8],
        archive: Vec<u8>,
    ) -> Result<()> {
        drop(self.verify(
            original,
            binding,
            head,
            source_head,
            source_private,
            identity,
            archive,
        )?);
        Ok(())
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
    fn run_private(
        &self,
        mut command: Command,
        input: PrivateBytes,
        output_limit: usize,
        cancel: Option<&std::sync::atomic::AtomicBool>,
        deadline: Instant,
    ) -> Result<PrivateBytes> {
        if Instant::now() >= deadline
            || cancel.is_some_and(|value| value.load(std::sync::atomic::Ordering::Relaxed))
        {
            return Err(Error::Guarded);
        }
        private_directory(&self.root)?;
        let mut nonce = [0; 16];
        File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut nonce))
            .map_err(|_| Error::Io)?;
        let status_path = self
            .root
            .join(format!("archive-check-{}.status", hex::encode(nonce)));
        let mut status = private_file(&status_path)?;
        let mut input = input;
        let started = Instant::now();
        command
            .env_clear()
            .env("RAYON_NUM_THREADS", "4")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                libc::umask(0o077);
                let core = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_CORE, &core) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().map_err(|_| Error::Io)?;
        let stdout = child.stdout.take().ok_or(Error::Io)?;
        let stderr = child.stderr.take().ok_or(Error::Io)?;
        let output_reader = std::thread::spawn(move || read_pipe(stdout, output_limit));
        let error_reader = std::thread::spawn(move || read_pipe(stderr, 4096));
        let mut stdin = child.stdin.take().ok_or(Error::Io)?;
        let writer = std::thread::spawn(move || {
            let result = stdin.write_all(&input).and_then(|_| stdin.flush());
            // The frame includes borrowed age identity bytes. It is never logged.
            for byte in input.iter_mut() {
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
                Ok(None)
                    if Instant::now() < deadline
                        && !cancel.is_some_and(|value| {
                            value.load(std::sync::atomic::Ordering::Relaxed)
                        }) =>
                {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Ok(None) => {
                    timed_out = true;
                    kill_group(&mut child);
                    break child.wait();
                }
                Err(error) => {
                    kill_group(&mut child);
                    let _ = child.wait();
                    break Err(error);
                }
            }
        };
        // Capture actual completion before interpreting any child result bytes.
        let wrote = writer.join().map_err(|_| Error::Io)?;
        let actual = output_reader.join().map_err(|_| Error::Io)??;
        let diagnostics = error_reader.join().map_err(|_| Error::Io)??;
        let exit = exit.map_err(|_| Error::Io)?;
        writeln!(
            status,
            "exit={} success={} timeout={} elapsed_ms={} diagnostic={}",
            exit.code()
                .map(|v| v.to_string())
                .unwrap_or_else(|| "SIGNAL".into()),
            exit.success(),
            timed_out,
            started.elapsed().as_millis(),
            private_diagnostic_class(&diagnostics)
        )
        .and_then(|_| status.sync_all())
        .map_err(|_| Error::Io)?;
        if diagnostics.0.len() > 4096
            || actual.0.len() > output_limit
            || timed_out
            || !exit.success()
            || wrote.is_err()
            || Instant::now() >= deadline
        {
            return Err(Error::Guarded);
        }
        Ok(actual)
    }
    /// Source-denied actual guarded native import. The only writable host mount
    /// is the selected destination parent; all plaintext scratch is private
    /// namespace tmpfs. Before launch only custody-v1 may exist; `restored`
    /// is absent. The caller retains destination custody before calling.
    pub fn import_target(
        &self,
        target_parent: &Path,
        original: [u8; 160],
        descriptor: &[u8],
        identity: &[u8],
        archive: &[u8],
        cancel: &std::sync::atomic::AtomicBool,
        deadline: Instant,
    ) -> Result<Id> {
        self.import_target_inner(
            target_parent,
            original,
            descriptor,
            identity,
            archive,
            cancel,
            deadline,
            false,
        )
    }
    /// Explicit same-input journal continuation; never an automatic fallback
    /// from a refused fresh import. The child validates the retained journal.
    pub fn resume_import_target(
        &self,
        target_parent: &Path,
        original: [u8; 160],
        descriptor: &[u8],
        identity: &[u8],
        archive: &[u8],
        cancel: &std::sync::atomic::AtomicBool,
        deadline: Instant,
    ) -> Result<Id> {
        self.import_target_inner(
            target_parent,
            original,
            descriptor,
            identity,
            archive,
            cancel,
            deadline,
            true,
        )
    }
    fn import_target_inner(
        &self,
        target_parent: &Path,
        original: [u8; 160],
        descriptor: &[u8],
        identity: &[u8],
        archive: &[u8],
        cancel: &std::sync::atomic::AtomicBool,
        deadline: Instant,
        resume: bool,
    ) -> Result<Id> {
        if descriptor.is_empty()
            || descriptor.len() > 32768
            || identity.is_empty()
            || identity.len() > 256
            || archive.is_empty()
            || archive.len() > MAX_ARCHIVE
        {
            return Err(Error::Protocol);
        }
        private_directory(target_parent)?;
        if fs::canonicalize(target_parent).map_err(|_| Error::Io)? != target_parent {
            return Err(Error::Permissions);
        }
        let entries = fs::read_dir(target_parent).map_err(|_| Error::Io)?;
        for entry in entries {
            let entry = entry.map_err(|_| Error::Io)?;
            if entry.file_name() == std::ffi::OsStr::new("custody-v1") {
                continue;
            }
            let metadata = fs::symlink_metadata(entry.path()).map_err(|_| Error::Io)?;
            if !resume
                || entry.file_name() != std::ffi::OsStr::new("restored")
                || !metadata.is_dir()
                || metadata.uid() != owner()?
                || metadata.mode() & 0o7777 != 0o700
            {
                return Err(Error::Guarded);
            }
        }
        let marker = target_parent.join("custody-v1");
        let metadata = fs::symlink_metadata(&marker).map_err(|_| Error::Permissions)?;
        if !metadata.is_file()
            || metadata.uid() != owner()?
            || metadata.mode() & 0o7777 != 0o600
            || metadata.len() == 0
            || metadata.len() > 4096
        {
            return Err(Error::Permissions);
        }
        if resume {
            private_directory(&target_parent.join("restored"))?;
        }
        let target = OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW | libc::O_CLOEXEC)
            .open(target_parent)
            .map_err(|_| Error::Io)?;
        let before = target.metadata().map_err(|_| Error::Io)?;
        let mut command = self.sandbox_base()?;
        command
            .arg("--bind-fd")
            .arg(target.as_raw_fd().to_string())
            .arg("/target");
        inherit_selected_fds(&mut command, vec![target.as_raw_fd()]);
        command.args([
            "--",
            "/archive-verifier",
            if resume {
                "--protected-import-resume"
            } else {
                "--protected-import"
            },
            "/target/restored",
        ]);
        let mut input = PrivateBytes(b"PNDR-NATIVE-ARCHIVE-IMPORT-v1\n".to_vec());
        input.extend(original);
        input.extend((descriptor.len() as u32).to_be_bytes());
        input.extend(descriptor);
        input.extend((identity.len() as u32).to_be_bytes());
        input.extend(identity);
        input.extend((archive.len() as u64).to_be_bytes());
        input.extend(archive);
        let mut expected = b"PNDR-NATIVE-ARCHIVE-IMPORTED-v1\n".to_vec();
        expected.extend(original);
        expected.extend(digest(descriptor));
        expected.extend(digest(archive));
        let deadline = deadline.min(
            Instant::now()
                .checked_add(Duration::from_secs(self.seconds))
                .ok_or(Error::Protocol)?,
        );
        let actual =
            self.run_private(command, input, expected.len() + 32, Some(cancel), deadline)?;
        let after = fs::symlink_metadata(target_parent).map_err(|_| Error::Io)?;
        if before.dev() != after.dev()
            || before.ino() != after.ino()
            || actual.len() != expected.len() + 32
            || !actual.starts_with(&expected)
        {
            return Err(Error::Guarded);
        }
        let head: Id = actual[expected.len()..]
            .try_into()
            .map_err(|_| Error::Protocol)?;
        if head == [0; 32]
            || cancel.load(std::sync::atomic::Ordering::Relaxed)
            || Instant::now() >= deadline
        {
            return Err(Error::Guarded);
        }
        Ok(head)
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
        let mut expected = OUTPUT.to_vec();
        expected.extend(original);
        expected.extend(binding.encode());
        let mut input = PrivateBytes(INPUT.to_vec());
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
        let output_limit = expected.len() + 4 + 24576;
        let mut actual =
            self.run_private(self.sandbox_command()?, input, output_limit, None, deadline)?;
        let result_length = actual.0.len();
        if result_length < expected.len() + 4 || result_length > output_limit {
            return Err(Error::Protocol);
        }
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
/// Closed nonsecret failure class only. No captured bytes, paths, or unknown
/// labels may be copied to retained status, public errors, or routine logs.
fn private_diagnostic_class(bytes: &[u8]) -> &'static str {
    if bytes.len() > 4096 {
        return "STDERR_LIMIT";
    }
    let bytes = bytes.trim_ascii();
    match bytes {
        b"" => "NONE",
        b"PNDR_NATIVE_ARCHIVE_VERIFY_INPUT" => "PNDR_NATIVE_ARCHIVE_VERIFY_INPUT",
        b"PNDR_NATIVE_ARCHIVE_VERIFY_OWNER" => "PNDR_NATIVE_ARCHIVE_VERIFY_OWNER",
        b"PNDR_NATIVE_ARCHIVE_VERIFY_IO" => "PNDR_NATIVE_ARCHIVE_VERIFY_IO",
        b"PNDR_NATIVE_ARCHIVE_VERIFY_BINDING" => "PNDR_NATIVE_ARCHIVE_VERIFY_BINDING",
        b"PNDR_NATIVE_ARCHIVE_VERIFY_ARCHIVE" => "PNDR_NATIVE_ARCHIVE_VERIFY_ARCHIVE",
        b"PNDR_NATIVE_ARCHIVE_VERIFY_KEYS" => "PNDR_NATIVE_ARCHIVE_VERIFY_KEYS",
        b"PNDR_NATIVE_ARCHIVE_VERIFY_RUNTIME" => "PNDR_NATIVE_ARCHIVE_VERIFY_RUNTIME",
        b"PNDR_NATIVE_ARCHIVE_VERIFY_RETENTION" => "PNDR_NATIVE_ARCHIVE_VERIFY_RETENTION",
        b"PNDR_NATIVE_ARCHIVE_VERIFY_PANIC" => "PNDR_NATIVE_ARCHIVE_VERIFY_PANIC",
        _ => {
            let prefix = |value: &[u8]| bytes.starts_with(value);
            if [
                b"bwrap: Creating new namespace failed".as_slice(),
                b"bwrap: No permissions to create new namespace",
                b"bwrap: Can't create user namespace",
                b"bwrap: write to uid_map failed",
                b"bwrap: setting up uid map",
                b"bwrap: Failed to make uid map",
            ]
            .iter()
            .any(|value| prefix(value))
            {
                "BWRAP_UID_MAP"
            } else if [
                b"bwrap: Can't find source path ".as_slice(),
                b"bwrap: Can't bind mount ",
                b"bwrap: Can't mount ",
                b"bwrap: Can't mkdir ",
                b"bwrap: Creating directory ",
                b"bwrap: Failed to mount ",
            ]
            .iter()
            .any(|value| prefix(value))
            {
                "BWRAP_MOUNT"
            } else if [
                b"bwrap: execvp ".as_slice(),
                b"bwrap: Executing ",
                b"/archive-verifier: error while loading shared libraries:",
            ]
            .iter()
            .any(|value| prefix(value))
            {
                "BWRAP_EXEC"
            } else if prefix(b"bwrap:") {
                "BWRAP_OTHER"
            } else {
                "UNCLASSIFIED"
            }
        }
    }
}
// Pipe buffers never touch retained files, including malformed diagnostics.
struct PrivateBytes(Vec<u8>);
impl std::ops::Deref for PrivateBytes {
    type Target = Vec<u8>;
    fn deref(&self) -> &Vec<u8> {
        &self.0
    }
}
impl std::ops::DerefMut for PrivateBytes {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}
impl Drop for PrivateBytes {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            unsafe {
                std::ptr::write_volatile(byte, 0);
            }
        }
    }
}
fn read_pipe(input: impl Read, limit: usize) -> Result<PrivateBytes> {
    let mut bytes = PrivateBytes(Vec::new());
    input
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes.0)
        .map_err(|_| Error::Io)?;
    Ok(bytes)
}
/// Bubblewrap consumes only these selected descriptor mounts. Clearing
/// CLOEXEC happens in the child, leaving parent descriptors unchanged; no
/// inherited credential channel or blanket descriptor range is permitted.
fn inherit_selected_fds(command: &mut Command, descriptors: Vec<std::os::fd::RawFd>) {
    unsafe {
        command.pre_exec(move || {
            for descriptor in &descriptors {
                let flags = libc::fcntl(*descriptor, libc::F_GETFD);
                if flags < 0
                    || libc::fcntl(*descriptor, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}
fn kill_group(child: &mut std::process::Child) {
    unsafe {
        libc::kill(-(child.id() as i32), libc::SIGKILL);
    }
    let _ = child.kill();
}
/// Resolve exact runtime library file descriptors for a caller-authenticated
/// immutable executable. The caller must verify its executable pin first;
/// this helper grants no route, profile, or financial authority.
pub fn pinned_runtime_libraries(executable: &File) -> Result<BTreeMap<PathBuf, Arc<File>>> {
    let output = Command::new("/usr/bin/ldd")
        .env_clear()
        .arg(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            executable.as_raw_fd()
        ))
        .output()
        .map_err(|_| Error::Io)?;
    if !output.status.success() || output.stdout.len() > 65536 || output.stderr.len() > 4096 {
        return Err(Error::Protocol);
    }
    let text = std::str::from_utf8(&output.stdout).map_err(|_| Error::Protocol)?;
    if text.contains("not found") {
        return Err(Error::Protocol);
    }
    let mut files = BTreeMap::new();
    for path in text.split_whitespace().filter(|word| word.starts_with('/')) {
        let target = PathBuf::from(path);
        let source = fs::canonicalize(&target).map_err(|_| Error::Io)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW | libc::O_CLOEXEC)
            .open(source)
            .map_err(|_| Error::Io)?;
        let metadata = file.metadata().map_err(|_| Error::Io)?;
        if !metadata.is_file() || metadata.mode() & 0o022 != 0 || files.len() >= 64 {
            return Err(Error::Permissions);
        }
        files.insert(target, Arc::new(file));
    }
    if files.is_empty() {
        return Err(Error::Protocol);
    }
    Ok(files)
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
    #[test]
    fn private_failure_class_is_closed_and_never_copies_capture() {
        assert_eq!(
            private_diagnostic_class(b"PNDR_NATIVE_ARCHIVE_VERIFY_ARCHIVE\n"),
            "PNDR_NATIVE_ARCHIVE_VERIFY_ARCHIVE"
        );
        assert_eq!(
            private_diagnostic_class(b"PNDR_NATIVE_ARCHIVE_VERIFY_OWNER\n"),
            "PNDR_NATIVE_ARCHIVE_VERIFY_OWNER"
        );
        assert_eq!(
            private_diagnostic_class(b"PNDR_NATIVE_ARCHIVE_VERIFY_OWNER secret"),
            "UNCLASSIFIED"
        );
        assert_eq!(
            private_diagnostic_class(b"private arbitrary diagnostic bytes"),
            "UNCLASSIFIED"
        );
        assert_eq!(
            private_diagnostic_class(
                b"bwrap: Can't find source path /private/arbitrary/path: Permission denied\n"
            ),
            "BWRAP_MOUNT"
        );
        assert_eq!(
            private_diagnostic_class(
                b"bwrap: Creating new namespace failed: Operation not permitted\n"
            ),
            "BWRAP_UID_MAP"
        );
        assert_eq!(
            private_diagnostic_class(
                b"bwrap: execvp /private/arbitrary/path: No such file or directory\n"
            ),
            "BWRAP_EXEC"
        );
        assert_eq!(private_diagnostic_class(&vec![b'x'; 4097]), "STDERR_LIMIT");
        assert_eq!(private_diagnostic_class(b""), "NONE");
    }
    #[test]
    #[ignore = "actual bounded bwrap filesystem/PID/network isolation; no native archive claim"]
    fn native_verifier_sandbox_denies_host_state_and_confines_tmpfs() {
        let root = Scratch::new();
        let executable = root.0.join("native-test");
        fs::copy(std::env::current_exe().unwrap(), &executable).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o500)).unwrap();
        let hash = digest(&fs::read(&executable).unwrap());
        let verifier = Verifier::pin(&executable, hash, &root.0, 20).unwrap();
        let host_marker = root.0.join("source-account-private-marker");
        fs::write(&host_marker, b"DISPOSABLE SOURCE DENIAL DATA").unwrap();
        let mut command = verifier.sandbox_base().unwrap();
        command
            .arg("--setenv")
            .arg("SOURCE_DENIAL_TEST_PATH")
            .arg(&host_marker)
            .args([
                "--",
                "/archive-verifier",
                "pndr_archive::tests::native_verifier_sandbox_child",
                "--ignored",
                "--exact",
                "--test-threads=1",
            ]);
        command
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let output = std::thread::spawn(move || read_pipe(stdout, 4096));
        let diagnostics = std::thread::spawn(move || read_pipe(stderr, 4096));
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut timed_out = false;
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                timed_out = true;
                let _ = child.kill();
                break child.wait().unwrap();
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let output = output.join().unwrap().unwrap();
        let diagnostics = diagnostics.join().unwrap().unwrap();
        // Synthetic fixture only: no original/identity/archive has entered this
        // child. Production run_private buffers remain private and wiped.
        assert!(
            status.success() && !timed_out,
            "NATIVE_VERIFIER_SANDBOX_CHILD exit={status} timeout={timed_out} stdout={} stderr={}",
            String::from_utf8_lossy(&output[..output.len().min(4096)]),
            String::from_utf8_lossy(&diagnostics[..diagnostics.len().min(4096)])
        );
        assert_eq!(
            fs::read(&host_marker).unwrap(),
            b"DISPOSABLE SOURCE DENIAL DATA"
        );
    }
    #[test]
    #[ignore = "isolated child of native_verifier_sandbox_denies_host_state_and_confines_tmpfs"]
    fn native_verifier_sandbox_child() {
        use std::ffi::CString;
        let host = std::env::var_os("SOURCE_DENIAL_TEST_PATH").unwrap();
        assert!(!Path::new(&host).exists());
        assert!(!Path::new("/home").exists());
        assert!(!Path::new("/media").exists());
        assert!(Path::new("/archive-verifier").is_file());
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        let path = CString::new("/dev/shm").unwrap();
        assert_eq!(unsafe { libc::statfs(path.as_ptr(), &mut stat) }, 0);
        assert_eq!(stat.f_type, libc::TMPFS_MAGIC);
        let scratch = Path::new("/dev/shm/private-archive");
        fs::write(scratch, b"DISPOSABLE MEMORY DATA").unwrap();
        assert_eq!(fs::read(scratch).unwrap(), b"DISPOSABLE MEMORY DATA");
        assert!(
            fs::read_dir("/proc")
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().parse::<u32>().is_ok())
                .count()
                < 8
        );
        assert_eq!(
            fs::read_dir("/sys/class/net")
                .map(|d| d.count())
                .unwrap_or(0),
            0
        );
    }
}
