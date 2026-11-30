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
pub const REVIEWED_CHANGE_PROBE_MODE: &str = "--supports-reviewed-change";
pub const REVIEWED_CHANGE_PROBE_REPLY: &[u8] = b"PNDR-NATIVE-ARCHIVE-REVIEWED-CHANGE-v1\n";
const MAX_ARCHIVE: usize = 64 * 1024 * 1024;
const NOFOLLOW: i32 = 0x20000;
const STANDARD_SCRATCH: &str = "21474836480"; // 20 GiB
const CONTRIBUTION_SCRATCH: &str = "25769803776"; // 24 GiB

/// Pinned once from the reviewed final immutable artifact configuration, never
/// supplied alongside an individual candidate/archive. The exact open executable
/// descriptor remains held while executing, preventing pathname substitution.
pub struct Verifier {
    executable: Arc<File>,
    binary: Id,
    executable_stamp: (u64, i64, i64),
    reader_adoption: Option<cec_core::pndr_swaps_s08_extension::VerifiedReaderAdoption>,
    root: PathBuf,
    seconds: u64,
    deadline_limit: Option<Instant>,
    scratch_size: &'static str,
    supplemental: Option<Box<Verifier>>,
    runtime_files: BTreeMap<PathBuf, Arc<File>>,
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
            executable_stamp: (after.len(), after.ctime(), after.ctime_nsec()),
            reader_adoption: None,
            root: private_root.to_path_buf(),
            seconds,
            deadline_limit: None,
            scratch_size: STANDARD_SCRATCH,
            supplemental: None,
            runtime_files: public_files.clone(),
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
    /// Two protected S02 reservations require their existing maintenance
    /// floor and completion credits to fit simultaneously in verifier scratch.
    /// The signed candidate admits this selection. Its other resource checks
    /// and the pinned isolated verifier continue to enforce the archive.
    pub fn with_s02_contribution_scratch(
        mut self,
        descriptor: &cec_ledger::descriptor::NetworkDescriptor,
    ) -> Result<Self> {
        if !descriptor.dpos_s02_candidate() || !descriptor.network_admission_allowed() {
            return Err(Error::Guarded);
        }
        self.scratch_size = CONTRIBUTION_SCRATCH;
        Ok(self)
    }
    /// The admitted W16–W20 selection can retain the original Transfer and
    /// a separate contribution together, each with a completion credit.
    pub fn with_wallet_financial_scratch(
        self,
        descriptor: &cec_ledger::descriptor::NetworkDescriptor,
    ) -> Self {
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        let _ = descriptor;
        #[cfg(feature = "pndr-local-network-candidate")]
        if descriptor.network_admission_allowed()
            && descriptor.dpos_s06_local()
            && descriptor.nam_fee_local()
            && descriptor.local_pndr_authorization().is_some_and(|permit| {
                cec_core::pndr_dpos_s06_binding::is_wallet_financial_schema(
                    &permit.manifest()["pndr_binding"]["schema_version"],
                )
            })
        {
            return Self {
                scratch_size: CONTRIBUTION_SCRATCH,
                ..self
            };
        }
        self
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
        self.sandbox_base_with_files(&self.public_files)
    }
    fn sandbox_base_with_files(&self, files: &BTreeMap<PathBuf, Arc<File>>) -> Result<Command> {
        let mut command = Command::new("/usr/bin/bwrap");
        // After the 17,933,074,432-byte maintenance floor, each pending
        // reservation can add 3,040,149,504 bytes of completion allowance.
        // The default covers one credit and bounded work space. The admitted
        // S02 payer and W16–W20 selections can cover two. Tmpfs allocates pages
        // as written and the archive and maintenance checks still apply.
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
            self.scratch_size,
            "--tmpfs",
            "/dev/shm",
            "--perms",
            "0700",
            "--dir",
            "/work",
            "--chdir",
            "/work",
        ]);
        let mut inherited = Vec::with_capacity(files.len() + 1);
        for (target, file) in files {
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
    /// Check the exact pinned auditor's retained workflow parser before
    /// selecting a quote with reviewed change. This grants no archive authority.
    pub fn supports_reviewed_change(&self, deadline: Instant) -> bool {
        let now = Instant::now();
        let Some(selected_deadline) = now.checked_add(Duration::from_secs(self.seconds)) else {
            return false;
        };
        let deadline = self
            .deadline_limit
            .into_iter()
            .chain(crate::pndr_transport::current_request_deadline())
            .fold(deadline.min(selected_deadline), Instant::min);
        if now >= deadline || self.check_reader_selection().is_err() {
            return false;
        }
        let Ok(command) = self.reviewed_change_probe_command() else {
            return false;
        };
        let Ok((actual, _)) = self.run_private(
            command,
            PrivateBytes(Vec::new()),
            REVIEWED_CHANGE_PROBE_REPLY.len(),
            None,
            deadline,
        ) else {
            return false;
        };
        actual.as_slice() == REVIEWED_CHANGE_PROBE_REPLY
            && self
                .supplemental
                .as_ref()
                .is_none_or(|extra| extra.supports_reviewed_change(deadline))
            && final_reader_check(deadline, || self.check_reader_selection()).is_ok()
    }
    fn reviewed_change_probe_command(&self) -> Result<Command> {
        #[cfg(test)]
        if self.framing_fixture {
            let mut command = Command::new(format!(
                "/proc/{}/fd/{}",
                std::process::id(),
                self.executable.as_raw_fd()
            ));
            command.arg(REVIEWED_CHANGE_PROBE_MODE);
            return Ok(command);
        }
        let mut command = self.sandbox_base_with_files(&self.runtime_files)?;
        command.args(["--", "/archive-verifier", REVIEWED_CHANGE_PROBE_MODE]);
        Ok(command)
    }
    /// Bound a specifically selected execution by its original absolute action
    /// cutoff. Repeated limits may shorten it, never restart or extend it.
    pub fn with_deadline_limit(mut self, deadline: Instant) -> Self {
        self.deadline_limit = Some(
            self.deadline_limit
                .map_or(deadline, |old| old.min(deadline)),
        );
        self
    }
    /// Require one additional pinned auditor without replacing the enrolled
    /// executable or its identity. Both actual helpers must accept identical
    /// inputs and descriptors within one shared verification deadline.
    pub fn with_supplemental(mut self, supplemental: Self) -> Result<Self> {
        if self.supplemental.is_some()
            || self.reader_adoption.is_some()
            || supplemental.supplemental.is_some()
            || supplemental.reader_adoption.is_some()
            || self.binary == supplemental.binary
        {
            return Err(Error::Protocol);
        }
        self.supplemental = Some(Box::new(supplemental));
        Ok(self)
    }
    /// Explicit implementation adoption does not rewrite the enrolled identity.
    /// This is the sole path that permits two isolated invocations of one SHA.
    pub fn with_reader_adoption(
        mut self,
        supplemental: Self,
        adoption: cec_core::pndr_swaps_s08_extension::VerifiedReaderAdoption,
    ) -> Result<Self> {
        if self.supplemental.is_some()
            || self.reader_adoption.is_some()
            || supplemental.supplemental.is_some()
            || supplemental.reader_adoption.is_some()
            || self.binary != adoption.reader_identity()
            || supplemental.binary != adoption.supplemental_identity()
            || adoption.enrolled_identity() == self.binary
            || self.root.canonicalize().map_err(|_| Error::Permissions)?
                == supplemental
                    .root
                    .canonicalize()
                    .map_err(|_| Error::Permissions)?
        {
            return Err(Error::Protocol);
        }
        adoption.check_current().map_err(|_| Error::Protocol)?;
        self.supplemental = Some(Box::new(supplemental));
        self.reader_adoption = Some(adoption);
        self.check_reader_selection()?;
        Ok(self)
    }
    pub fn enrolled_identity(&self) -> Id {
        self.reader_adoption
            .as_ref()
            .map_or(self.binary, |adoption| adoption.enrolled_identity())
    }
    pub fn adoption_identity(&self) -> Option<Id> {
        self.reader_adoption
            .as_ref()
            .map(|adoption| adoption.identity())
    }
    pub fn adoption_permit_identity(&self) -> Option<Id> {
        self.reader_adoption
            .as_ref()
            .map(|adoption| adoption.permit_identity())
    }
    pub fn check_reader_selection(&self) -> Result<()> {
        let metadata = self.executable.metadata().map_err(|_| Error::Io)?;
        if (metadata.len(), metadata.ctime(), metadata.ctime_nsec()) != self.executable_stamp {
            return Err(Error::Protocol);
        }
        if let Some(adoption) = &self.reader_adoption {
            adoption.check_current().map_err(|_| Error::Protocol)?;
            if self.binary != adoption.reader_identity()
                || self.enrolled_identity() != adoption.enrolled_identity()
                || self
                    .supplemental
                    .as_ref()
                    .is_none_or(|extra| extra.binary != adoption.supplemental_identity())
            {
                return Err(Error::Protocol);
            }
        }
        if let Some(extra) = &self.supplemental {
            extra.check_reader_selection()?;
        }
        Ok(())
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
        self.check_reader_selection()?;
        if let Some(adoption) = &self.reader_adoption {
            adoption
                .check_original(&original)
                .map_err(|_| Error::Protocol)?;
        }
        let seconds = self
            .supplemental
            .as_ref()
            .map_or(self.seconds, |extra| self.seconds.min(extra.seconds));
        let now = Instant::now();
        let mut deadline = now
            .checked_add(Duration::from_secs(seconds))
            .ok_or(Error::Protocol)?;
        let limit = self
            .deadline_limit
            .into_iter()
            .chain(
                self.supplemental
                    .as_ref()
                    .and_then(|extra| extra.deadline_limit),
            )
            .min();
        if let Some(limit) = limit {
            deadline = deadline.min(limit);
            if let Some(parent) = crate::pndr_transport::current_request_deadline() {
                deadline = deadline.min(parent);
            }
        }
        if deadline <= now {
            return Err(Error::Guarded);
        }
        let primary = if self.reader_adoption.is_some() {
            self.verify_parallel_before(
                self.supplemental.as_deref().ok_or(Error::Protocol)?,
                original,
                binding,
                head,
                source_head,
                source_private,
                identity,
                archive,
                deadline,
            )?
        } else {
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
                self.check_reader_selection()?;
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
            primary
        };
        final_reader_check(deadline, || self.check_reader_selection())?;
        // Actual execution and enrolled identity remain separate, even when a
        // checked implementation adoption preserves an older enrollment.
        Ok(primary)
    }
    /// Only the checked adoption lane calls this in production. Each existing
    /// subprocess path retains its own child, writer, timeout, kill and reap.
    fn verify_parallel_before(
        &self,
        supplemental: &Verifier,
        original: [u8; 160],
        binding: NativeBinding,
        head: &[u8],
        source_head: &[u8],
        source_private: &[u8],
        identity: &[u8],
        archive: Vec<u8>,
        deadline: Instant,
    ) -> Result<ProtectedArchive> {
        if self.root.canonicalize().map_err(|_| Error::Permissions)?
            == supplemental
                .root
                .canonicalize()
                .map_err(|_| Error::Permissions)?
        {
            return Err(Error::Protocol);
        }
        let supplemental_binding = binding.clone();
        let supplemental_archive = archive.clone();
        let (primary, checked) = std::thread::scope(|scope| {
            let secondary = scope.spawn(move || {
                supplemental.verify_before(
                    original,
                    supplemental_binding,
                    head,
                    source_head,
                    source_private,
                    identity,
                    supplemental_archive,
                    deadline,
                )
            });
            let primary = self.verify_before(
                original,
                binding,
                head,
                source_head,
                source_private,
                identity,
                archive,
                deadline,
            );
            // Join even on primary refusal. Both owned subprocesses must finish
            // or reach the same existing absolute kill/reap deadline.
            let checked = secondary.join().map_err(|_| Error::Io);
            (primary, checked)
        });
        let primary = primary?;
        let checked = checked??;
        if checked.descriptor != primary.descriptor {
            return Err(Error::Protocol);
        }
        Ok(primary)
    }
    fn run_private(
        &self,
        mut command: Command,
        input: PrivateBytes,
        output_limit: usize,
        cancel: Option<&std::sync::atomic::AtomicBool>,
        deadline: Instant,
    ) -> Result<(PrivateBytes, File)> {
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
        let spawn_us = started.elapsed().as_micros();
        let stdout = child.stdout.take().ok_or(Error::Io)?;
        let stderr = child.stderr.take().ok_or(Error::Io)?;
        let output_reader = std::thread::spawn(move || read_pipe(stdout, output_limit));
        let error_reader = std::thread::spawn(move || read_pipe(stderr, 4096));
        let mut stdin = child.stdin.take().ok_or(Error::Io)?;
        let writer = std::thread::spawn(move || {
            let pipe_started = Instant::now();
            let result = stdin.write_all(&input).and_then(|_| stdin.flush());
            // The frame includes borrowed age identity bytes. It is never logged.
            for byte in input.iter_mut() {
                unsafe {
                    std::ptr::write_volatile(byte, 0);
                }
            }
            (result, pipe_started.elapsed().as_micros())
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
        let (wrote, pipe_us) = writer.join().map_err(|_| Error::Io)?;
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
        writeln!(status, "spawn_us={spawn_us} pipe_us={pipe_us}")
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
        Ok((actual, status))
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
        let (actual, _status) =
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
        let preparation_started = Instant::now();
        if Instant::now() >= deadline {
            return Err(Error::Guarded);
        }
        self.check_reader_selection()?;
        if let Some(adoption) = &self.reader_adoption {
            adoption
                .check_original(&original)
                .map_err(|_| Error::Protocol)?;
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
        let preparation_us = preparation_started.elapsed().as_micros();
        let output_limit = expected.len() + 4 + 24576;
        let (mut actual, mut status) =
            self.run_private(self.sandbox_command()?, input, output_limit, None, deadline)?;
        let parse_started = Instant::now();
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
        writeln!(
            status,
            "preparation_us={preparation_us} result_parse_us={}",
            parse_started.elapsed().as_micros()
        )
        .and_then(|_| status.sync_all())
        .map_err(|_| Error::Io)?;
        if Instant::now() >= deadline {
            return Err(Error::Guarded);
        }
        Ok(ProtectedArchive {
            binding,
            original,
            binary: self.binary,
            enrolled: self.enrolled_identity(),
            adoption: self.adoption_identity(),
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

fn final_reader_check(deadline: Instant, current: impl FnOnce() -> Result<()>) -> Result<()> {
    current()?;
    if Instant::now() >= deadline {
        return Err(Error::Guarded);
    }
    Ok(())
}
/// No public constructor, deserializer or writable byte accessor. Only the
/// exact successful native parser/auditor subprocess above mints this token.
pub struct ProtectedArchive {
    binding: NativeBinding,
    original: [u8; 160],
    binary: Id,
    enrolled: Id,
    adoption: Option<Id>,
    bytes: Vec<u8>,
    descriptor: Vec<u8>,
}
impl ProtectedArchive {
    pub(crate) fn validate(
        &self,
        binding: &NativeBinding,
        original: &[u8; 160],
        verifier: &Verifier,
    ) -> Result<()> {
        verifier.check_reader_selection()?;
        if self.binding != *binding
            || self.original != *original
            || self.binary != verifier.binary_identity()
            || self.enrolled != verifier.enrolled_identity()
            || self.adoption != verifier.adoption_identity()
            || self.bytes.len() as u64 != binding.archive_length
            || digest(&self.bytes) != binding.archive_digest
        {
            return Err(Error::Protocol);
        }
        Ok(())
    }
    pub fn reader_identity(&self) -> Id {
        self.binary
    }
    pub fn enrolled_identity(&self) -> Id {
        self.enrolled
    }
    pub fn adoption_identity(&self) -> Option<Id> {
        self.adoption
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
    #[test]
    fn reviewed_change_probe_requires_exact_success_and_current_reader() {
        let mut extended = REVIEWED_CHANGE_PROBE_REPLY.to_vec();
        extended.push(b'!');
        for (reply, code, accepted) in [
            (REVIEWED_CHANGE_PROBE_REPLY, 0, true),
            (REVIEWED_CHANGE_PROBE_REPLY, 3, false),
            (extended.as_slice(), 0, false),
            (b"legacy".as_slice(), 0, false),
        ] {
            let root = Scratch::new();
            let path = root.0.join("probe-helper");
            let script = format!(
                "#!/usr/bin/python3\nimport sys\nassert sys.argv[1:] == [{REVIEWED_CHANGE_PROBE_MODE:?}]\nassert not sys.stdin.buffer.read()\nsys.stdout.buffer.write(bytes.fromhex('{}'))\nsys.exit({code})\n",
                hex::encode(reply)
            );
            fs::write(&path, script.as_bytes()).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o500)).unwrap();
            let verifier = Verifier::pin(&path, digest(script.as_bytes()), &root.0, 5).unwrap();
            assert!(!verifier.supports_reviewed_change(Instant::now()));
            assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
            let check = || Instant::now() + Duration::from_secs(5);
            assert_eq!(verifier.supports_reviewed_change(check()), accepted);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(b"# changed bytes\n")
                .unwrap();
            assert!(!verifier.supports_reviewed_change(check()));
            assert_eq!(fs::read_dir(&root.0).unwrap().count(), 2);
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
                checked.validate(&binding, &ORIGINAL, &verifier).unwrap();
                assert_eq!(checked.binary, primary_id);
                assert_eq!(checked.enrolled, primary_id);
                assert_eq!(checked.adoption, None);
                assert_ne!(checked.binary, extra_id);
                let mut crossed = checked;
                crossed.binary = extra_id;
                assert!(crossed.validate(&binding, &ORIGINAL, &verifier).is_err());
                crossed.binary = primary_id;
                crossed.enrolled = extra_id;
                assert!(crossed.validate(&binding, &ORIGINAL, &verifier).is_err());
                crossed.enrolled = primary_id;
                crossed.adoption = Some([9; 32]);
                assert!(crossed.validate(&binding, &ORIGINAL, &verifier).is_err());
                let checked = crossed;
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
    fn parallel_reader_join_requires_both_helpers_equal_descriptor_and_shared_deadline() {
        // Exercise the private execution join, not typed adoption eligibility.
        // Its successful helpers are framing DATA; real archive acceptance uses
        // the separate opt-in retained-data test below.
        for (primary_mode, extra_mode, delay, accepted) in [
            (0, 0, 600, true),
            (1, 0, 20, false),
            (0, 1, 20, false),
            (0, 2, 0, false),
            (0, 3, 0, false),
            (0, 0, 1200, false),
        ] {
            let primary_root = Scratch::new();
            let extra_root = Scratch::new();
            let primary = primary_root.helper("parallel-primary", primary_mode, delay);
            let extra = extra_root.helper("parallel-extra", extra_mode, delay);
            let (binding, archive) = data();
            let result = primary.verify_parallel_before(
                &extra,
                ORIGINAL,
                binding,
                HEAD,
                SOURCE,
                PRIVATE,
                IDENTITY,
                archive,
                Instant::now() + Duration::from_secs(1),
            );
            assert!(result.is_ok() == accepted);
            assert!(primary_root.0.join("parallel-primary.ran").exists());
            assert!(extra_root.0.join("parallel-extra.ran").exists());
            if delay == 1200 {
                assert!(matches!(result, Err(Error::Guarded)));
                for directory in [&primary_root.0, &extra_root.0] {
                    let statuses = fs::read_dir(directory)
                        .unwrap()
                        .filter_map(|row| {
                            let path = row.unwrap().path();
                            path.extension()
                                .is_some_and(|v| v == "status")
                                .then_some(path)
                        })
                        .collect::<Vec<_>>();
                    assert!(statuses.len() == 1);
                    assert!(
                        fs::read_to_string(&statuses[0])
                            .unwrap()
                            .contains("timeout=true")
                    );
                }
            }
        }
    }
    #[test]
    fn selected_absolute_helper_cap_preserves_timeout_and_expired_refusal() {
        let root = Scratch::new();
        let end = Instant::now() + Duration::from_millis(200);
        let verifier = root
            .helper("bounded", 0, 700)
            .with_deadline_limit(end)
            .with_deadline_limit(end + Duration::from_secs(10));
        assert_eq!(verifier.deadline_limit, Some(end));
        assert!(matches!(verify(&verifier), Err(Error::Guarded)));
        let statuses = fs::read_dir(&root.0)
            .unwrap()
            .filter_map(|row| {
                let path = row.unwrap().path();
                path.extension()
                    .is_some_and(|v| v == "status")
                    .then_some(path)
            })
            .collect::<Vec<_>>();
        assert_eq!(statuses.len(), 1);
        assert!(
            fs::read_to_string(&statuses[0])
                .unwrap()
                .contains("timeout=true")
        );
        let root = Scratch::new();
        let expired = root
            .helper("expired-cap", 0, 0)
            .with_deadline_limit(Instant::now());
        assert!(matches!(verify(&expired), Err(Error::Guarded)));
        assert!(!root.0.join("expired-cap.ran").exists());
    }
    #[test]
    fn selected_helper_cap_honors_earlier_request_without_changing_ordinary_budget() {
        let root = Scratch::new();
        let ordinary = root.helper("ordinary", 0, 0);
        let _request = crate::pndr_transport::request_deadline_scope(Instant::now());
        // Historical/default selection retains its existing independent budget.
        assert!(verify(&ordinary).is_ok());
        let capped = root
            .helper("capped", 0, 0)
            .with_deadline_limit(Instant::now() + Duration::from_secs(10));
        assert!(matches!(verify(&capped), Err(Error::Guarded)));
        assert!(!root.0.join("capped.ran").exists());
    }
    #[test]
    fn final_reader_revalidation_cannot_return_after_shared_deadline() {
        let mut checked = false;
        let result = final_reader_check(Instant::now() + Duration::from_millis(1), || {
            checked = true;
            std::thread::sleep(Duration::from_millis(5));
            Ok(())
        });
        assert!(checked && matches!(result, Err(Error::Guarded)));
        assert!(final_reader_check(Instant::now() + Duration::from_secs(1), || Ok(())).is_ok());
    }
    #[test]
    fn pinned_reader_mutation_refuses_before_subprocess_or_completion_token() {
        let root = Scratch::new();
        let verifier = root.helper("changed", 0, 0);
        let path = root.0.join("changed");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"\n# mutated reader\n")
            .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o500)).unwrap();
        assert!(verifier.check_reader_selection().is_err());
        assert!(verify(&verifier).is_err());
        assert!(!root.0.join("changed.ran").exists());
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

#[cfg(all(test, target_os = "linux"))]
mod genuine_reader_adoption_tests {
    use super::*;
    use cec_core::pndr_swaps_s08_extension::{
        OperationalExecutionPaths, RUN_ROOT, VerifiedOperationalExtension, VerifiedReaderAdoption,
    };
    use std::os::unix::fs::DirBuilderExt;

    struct PrivateInput(Vec<u8>);
    impl Drop for PrivateInput {
        fn drop(&mut self) {
            for byte in &mut self.0 {
                unsafe { std::ptr::write_volatile(byte, 0) };
            }
        }
    }
    fn read_private(path: &Path, maximum: u64) -> Vec<u8> {
        assert!(path.is_absolute() && path.canonicalize().unwrap() == path);
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW)
            .open(path)
            .unwrap();
        let before = file.metadata().unwrap();
        assert!(
            before.is_file()
                && before.uid() == owner().unwrap()
                && before.mode() & 0o077 == 0
                && before.len() <= maximum
        );
        let mut raw = Vec::new();
        Read::by_ref(&mut file)
            .take(maximum + 1)
            .read_to_end(&mut raw)
            .unwrap();
        let after = file.metadata().unwrap();
        assert!(
            raw.len() as u64 == before.len()
                && (
                    before.dev(),
                    before.ino(),
                    before.len(),
                    before.mtime(),
                    before.mtime_nsec()
                ) == (
                    after.dev(),
                    after.ino(),
                    after.len(),
                    after.mtime(),
                    after.mtime_nsec()
                )
        );
        raw
    }
    fn opted_in_file(name: &str) -> PathBuf {
        PathBuf::from(
            std::env::var_os(name).expect("explicit genuine-reader fixture path required"),
        )
    }
    fn take<'a>(raw: &'a [u8], at: &mut usize, count: usize) -> &'a [u8] {
        let end = at.checked_add(count).unwrap();
        let value = raw
            .get(*at..end)
            .expect("complete retained helper frame required");
        *at = end;
        value
    }
    fn blob<'a>(raw: &'a [u8], at: &mut usize, maximum: usize) -> &'a [u8] {
        let size = u32::from_be_bytes(take(raw, at, 4).try_into().unwrap()) as usize;
        assert!(size > 0 && size <= maximum);
        take(raw, at, size)
    }
    fn expect_file_digest(name: &str, bytes: &[u8]) {
        let expected = std::env::var(name).expect("explicit retained fixture SHA256 required");
        assert!(
            expected == hex::encode(digest(bytes)),
            "retained fixture digest differs"
        );
    }

    /// Non-authorizing archive DATA diagnostic. Runs the production subprocess
    /// join and final immutable-reader checks, then discards the completion.
    /// It deliberately does not construct/check live reader-adoption authority.
    #[test]
    #[ignore = "requires explicit private archive request, immutable helper and fresh scratch paths"]
    fn archive_component_pair() {
        run_archive_component_pair(60);
    }
    /// Proposed NS8-R1 allowance measurement over one explicitly pinned failed
    /// immutable input. No live selection, current wallet or writer is opened.
    #[test]
    #[ignore = "requires exact failed NS8 request/helper hashes and fresh private scratch; DATA only"]
    fn ns8_r1_archive_component_pair_120() {
        run_archive_component_pair(120);
    }
    fn run_archive_component_pair(seconds: u64) {
        let input = PrivateInput(read_private(
            &opted_in_file("CEC_ARCHIVE_COMPONENT_REQUEST"),
            MAX_ARCHIVE as u64 + 65536,
        ));
        if seconds == 120 {
            expect_file_digest("CEC_ARCHIVE_COMPONENT_REQUEST_SHA256", &input.0);
        }
        let mut at = 0;
        assert!(take(&input.0, &mut at, INPUT.len()) == INPUT);
        let original = take(&input.0, &mut at, 160).try_into().unwrap();
        let binding = NativeBinding::parse(take(&input.0, &mut at, 201)).unwrap();
        let head = blob(&input.0, &mut at, 4096);
        let source = blob(&input.0, &mut at, 4096);
        let private = blob(&input.0, &mut at, 4096);
        let identity = blob(&input.0, &mut at, 256);
        let length = u64::from_be_bytes(take(&input.0, &mut at, 8).try_into().unwrap());
        assert!(length > 0 && length <= MAX_ARCHIVE as u64);
        let archive = take(&input.0, &mut at, length as usize);
        assert!(at == input.0.len());
        let root = opted_in_file("CEC_ARCHIVE_COMPONENT_ROOT");
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let primary_root = root.join("primary");
        let supplemental_root = root.join("supplemental");
        for path in [&primary_root, &supplemental_root] {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        let helper = opted_in_file("CEC_ARCHIVE_COMPONENT_HELPER");
        let helper_bytes = read_private(&helper, 2 * 1024 * 1024 * 1024);
        if seconds == 120 {
            expect_file_digest("CEC_ARCHIVE_COMPONENT_HELPER_SHA256", &helper_bytes);
        }
        let helper_hash = digest(&helper_bytes);
        drop(helper_bytes);
        let primary = Verifier::pin(&helper, helper_hash, &primary_root, seconds).unwrap();
        let supplemental =
            Verifier::pin(&helper, helper_hash, &supplemental_root, seconds).unwrap();
        let started = Instant::now();
        let deadline = started + Duration::from_secs(seconds);
        let checked = primary.verify_parallel_before(
            &supplemental,
            original,
            binding,
            head,
            source,
            private,
            identity,
            archive.to_vec(),
            deadline,
        );
        let checked = checked.and_then(|checked| {
            let final_started = Instant::now();
            final_reader_check(deadline, || {
                primary.check_reader_selection()?;
                supplemental.check_reader_selection()
            })?;
            eprintln!(
                "PNDR_ARCHIVE_PARENT final_check_us={}",
                final_started.elapsed().as_micros()
            );
            Ok(checked)
        });
        eprintln!(
            "PNDR_ARCHIVE_PAIR success={} elapsed_us={} margin_us={}",
            checked.is_ok(),
            started.elapsed().as_micros(),
            deadline
                .saturating_duration_since(Instant::now())
                .as_micros()
        );
        let checked = checked.unwrap();
        let descriptor_path = root.join("descriptor.bin");
        private_file(&descriptor_path)
            .unwrap()
            .write_all(checked.descriptor())
            .unwrap();
        if let Some(expected) = std::env::var_os("CEC_ARCHIVE_COMPONENT_DESCRIPTOR") {
            assert!(checked.descriptor() == read_private(Path::new(&expected), 24576));
        }
        // No capability-bearing object is returned from this DATA component.
        drop(checked);
    }

    /// Selected reader-adoption integration over explicitly pinned archive DATA.
    /// The completion is discarded; this cannot activate a writer or spend.
    #[test]
    #[ignore = "requires explicit genuine retained request/descriptor paths and selected reader-adoption metadata"]
    fn s08_reader_adoption_selected_archive_two_invocations() {
        let request_path = opted_in_file("CEC_S08_READER_GENUINE_REQUEST");
        let descriptor_path = opted_in_file("CEC_S08_READER_GENUINE_DESCRIPTOR");
        let input = PrivateInput(read_private(&request_path, MAX_ARCHIVE as u64 + 65536));
        let expected_descriptor = PrivateInput(read_private(&descriptor_path, 24576));
        expect_file_digest("CEC_S08_READER_GENUINE_REQUEST_SHA256", &input.0);
        expect_file_digest(
            "CEC_S08_READER_GENUINE_DESCRIPTOR_SHA256",
            &expected_descriptor.0,
        );
        assert!(!expected_descriptor.0.is_empty());
        let mut at = 0;
        assert!(take(&input.0, &mut at, INPUT.len()) == INPUT);
        let original: [u8; 160] = take(&input.0, &mut at, 160).try_into().unwrap();
        let binding = NativeBinding::parse(take(
            &input.0,
            &mut at,
            cec_core::pndr_publication::NATIVE_BINDING_BYTES,
        ))
        .unwrap();
        // NS3 uses the authenticated DIAG2 private successor (kind 1). Keep
        // this explicit rather than substituting an easier bootstrap request.
        assert!(binding.command_kind == 1);
        let head = blob(&input.0, &mut at, 4096);
        let source = blob(&input.0, &mut at, 4096);
        let private = blob(&input.0, &mut at, 4096);
        let identity = blob(&input.0, &mut at, 256);
        assert!(head != source && digest(head) == binding.head && digest(source) == binding.parent);
        let archive_length = u64::from_be_bytes(take(&input.0, &mut at, 8).try_into().unwrap());
        assert!(archive_length > 0 && archive_length <= MAX_ARCHIVE as u64);
        let archive = take(&input.0, &mut at, archive_length as usize);
        assert!(
            at == input.0.len()
                && digest(archive) == binding.archive_digest
                && archive_length == binding.archive_length
        );

        let root = Path::new(RUN_ROOT);
        let paths = OperationalExecutionPaths::selected().unwrap();
        assert!(matches!(
            paths.ordinal,
            14 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24
        ));
        let permit_raw = read_private(&root.join(paths.permit_file()), 16384);
        let permit = VerifiedOperationalExtension::verify(&permit_raw).unwrap();
        let adoption = VerifiedReaderAdoption::verify(
            &read_private(&root.join(&paths.reader_adoption), 16384),
            &permit,
        )
        .unwrap();
        adoption.check_current().unwrap();
        adoption.check_original(&original).unwrap();
        let selected = cec_core::cj::parse_unique(
            &read_private(&root.join(&paths.selection), 1 << 20),
            1 << 20,
        )
        .unwrap();
        let roles_raw = read_private(&root.join(&paths.roles), 1 << 20);
        assert!(selected["roles"]["sha256_hex"] == hex::encode(digest(&roles_raw)));
        let roles = cec_core::cj::parse_unique(&roles_raw, 1 << 20).unwrap();
        let reader_path = PathBuf::from(roles["supplemental_verifier"]["path"].as_str().unwrap());
        assert!(
            roles["supplemental_verifier"]["sha256_hex"] == hex::encode(adoption.reader_identity())
                && adoption.reader_identity() == adoption.supplemental_identity()
        );

        // Keep only owned scratch copies; retained original inputs and ROOT
        // authority files are never written. Preserve helper logs for diagnosis.
        let scratch = opted_in_file("CEC_S08_READER_GENUINE_SCRATCH");
        assert!(scratch.is_absolute() && !scratch.starts_with(root));
        let parent = scratch.parent().unwrap();
        assert!(parent.canonicalize().unwrap() == parent);
        fs::DirBuilder::new().mode(0o700).create(&scratch).unwrap();
        let primary_root = scratch.join("primary");
        let supplemental_root = scratch.join("supplemental");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&primary_root)
            .unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&supplemental_root)
            .unwrap();
        let primary =
            Verifier::pin(&reader_path, adoption.reader_identity(), &primary_root, 60).unwrap();
        let supplemental = Verifier::pin(
            &reader_path,
            adoption.supplemental_identity(),
            &supplemental_root,
            60,
        )
        .unwrap();
        let verifier = primary
            .with_reader_adoption(supplemental, adoption.clone())
            .unwrap();
        let started = Instant::now();
        let checked = verifier
            .verify(
                original,
                binding.clone(),
                head,
                source,
                private,
                identity,
                archive.to_vec(),
            )
            .unwrap();
        eprintln!(
            "PNDR_ARCHIVE_SELECTED_ADOPTION ordinal={} success=true elapsed_us={} margin_us={}",
            paths.ordinal,
            started.elapsed().as_micros(),
            Duration::from_secs(60)
                .saturating_sub(started.elapsed())
                .as_micros()
        );
        assert!(
            checked.descriptor() == expected_descriptor.0.as_slice(),
            "genuine descriptor differs from retained successful descriptor"
        );
        assert!(
            checked.reader_identity() == adoption.reader_identity()
                && checked.enrolled_identity() == adoption.enrolled_identity()
                && checked.enrolled_identity() != checked.reader_identity()
                && checked.adoption_identity() == Some(adoption.identity())
        );
        checked.validate(&binding, &original, &verifier).unwrap();
        assert!(
            hex::encode(checked.enrolled_identity())
                == cec_core::pndr_swaps_s08_extension::ENROLLED_PRIMARY_SHA256
        );
        for directory in [&primary_root, &supplemental_root] {
            let statuses = fs::read_dir(directory)
                .unwrap()
                .filter_map(|entry| {
                    let path = entry.unwrap().path();
                    (path.extension().is_some_and(|suffix| suffix == "status")).then_some(path)
                })
                .collect::<Vec<_>>();
            assert!(statuses.len() == 1);
            let status = fs::read_to_string(&statuses[0]).unwrap();
            assert!(status.starts_with("exit=0 success=true timeout=false "));
        }
        adoption.check_current().unwrap();
        drop(checked);
    }
}
