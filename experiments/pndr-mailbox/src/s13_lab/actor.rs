//! Real owner-coordinator child. Every request crosses Unix transport and every
//! child exit is retained privately before it is interpreted as an outcome.
use super::*;
use sha2::{Digest, Sha256};
static EXCHANGES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub fn exchange_count() -> u64 {
    EXCHANGES.load(std::sync::atomic::Ordering::Relaxed)
}
use std::{
    os::{
        fd::AsRawFd,
        unix::{
            fs::FileTypeExt,
            net::UnixStream,
            process::{CommandExt, ExitStatusExt},
        },
    },
    process::{Child, Command, Stdio},
};
#[derive(Clone)]
pub struct Inputs {
    pub executable: Executable,
    pub enrollment_helper: Executable,
    pub owner_transport: Executable,
    pub work: PathBuf,
    pub original: PathBuf,
    pub backend: PathBuf,
    pub kit: PathBuf,
    pub baseline: Option<PathBuf>,
    pub clock: PathBuf,
    pub roster: PathBuf,
    pub pause: Option<PathBuf>,
    pub pause_mask: u8,
}
pub struct Actor {
    inputs: Inputs,
    isolation: Option<isolation::Spec>,
    socket: PathBuf,
    child: Option<Child>,
    generation: u64,
    started: Instant,
}
fn immutable(executable: &Executable) -> Result<()> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&executable.path)
        .map_err(|_| Error::StorageUnavailable)?;
    let before = file.metadata().map_err(|_| Error::StorageUnavailable)?;
    need(
        before.is_file()
            && before.uid() == unsafe { libc::geteuid() }
            && before.mode() & 0o222 == 0
            && before.len() <= 1024 * 1024 * 1024,
    )?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let n = file
            .read(&mut buffer)
            .map_err(|_| Error::StorageUnavailable)?;
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
    }
    let after = file.metadata().map_err(|_| Error::StorageUnavailable)?;
    need(
        before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.len() == after.len()
            && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec()
            && <[u8; 32]>::from(digest.finalize()) == executable.sha256,
    )
}
fn path_blob(raw: &mut Vec<u8>, path: &Path) -> Result<()> {
    l::blob(raw, path.to_str().ok_or(Error::Invalid)?.as_bytes())
}
impl Actor {
    pub fn spawn(inputs: Inputs) -> Result<Self> {
        Self::spawn_with_view(inputs, None)
    }
    pub fn spawn_isolated(inputs: Inputs, spec: isolation::Spec) -> Result<Self> {
        need(
            l::is_s21_path(&inputs.work)
                && inputs.baseline.is_none()
                && inputs.pause.is_none()
                && inputs.pause_mask == 0,
        )?;
        Self::spawn_with_view(inputs, Some(spec))
    }
    fn spawn_with_view(inputs: Inputs, isolation: Option<isolation::Spec>) -> Result<Self> {
        inside(&inputs.work)?;
        let socket = inputs.work.join("c.sock");
        need(socket.as_os_str().len() <= 100)?;
        if !inputs.work.exists() {
            std::fs::create_dir(&inputs.work).map_err(|_| Error::StorageUnavailable)?;
            std::fs::set_permissions(&inputs.work, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::StorageUnavailable)?;
        }
        pndr_mailbox::private_root(&inputs.work)?;
        need(inputs.pause_mask & !31 == 0)?;
        let mut actor = Self {
            inputs,
            isolation,
            socket,
            child: None,
            generation: 0,
            started: Instant::now(),
        };
        actor.launch()?;
        Ok(actor)
    }
    pub fn endpoint(&self) -> &Path {
        &self.socket
    }
    fn launch(&mut self) -> Result<()> {
        need(self.child.is_none())?;
        for executable in [
            &self.inputs.executable,
            &self.inputs.enrollment_helper,
            &self.inputs.owner_transport,
        ] {
            immutable(executable)?;
        }
        if let Ok(metadata) = std::fs::symlink_metadata(&self.socket) {
            need(
                self.generation > 0
                    && self
                        .inputs
                        .work
                        .join(format!("actor-{}-exit", self.generation - 1))
                        .exists(),
            )?;
            need(
                metadata.file_type().is_socket()
                    && metadata.uid() == unsafe { libc::geteuid() }
                    && metadata.mode() & 0o777 == 0o600,
            )?;
            std::fs::remove_file(&self.socket).map_err(|_| Error::StorageUnavailable)?;
        }
        let mut raw = b"PNDRS13C\x01".to_vec();
        for path in [
            &self.socket,
            &self.inputs.work,
            &self.inputs.original,
            &self.inputs.backend,
            &self.inputs.kit,
            &self.inputs.enrollment_helper.path,
            &self.inputs.owner_transport.path,
        ] {
            path_blob(&mut raw, path)?;
        }
        if let Some(path) = &self.inputs.baseline {
            path_blob(&mut raw, path)?;
        } else {
            l::blob(&mut raw, &[])?;
        }
        for path in [&self.inputs.clock, &self.inputs.roster] {
            path_blob(&mut raw, path)?;
        }
        if let Some(path) = &self.inputs.pause {
            path_blob(&mut raw, path)?;
        } else {
            l::blob(&mut raw, &[])?;
        }
        raw.push(self.inputs.pause_mask);
        let plan = self
            .inputs
            .work
            .join(format!("actor-{}-plan", self.generation));
        write(&plan, &raw)?;
        let mut captures = Vec::new();
        for suffix in ["stdout", "stderr"] {
            captures.push(
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(
                        self.inputs
                            .work
                            .join(format!("actor-{}-{suffix}", self.generation)),
                    )
                    .map_err(|_| Error::StorageUnavailable)?,
            );
        }
        self.started = Instant::now();
        let mut command = if let Some(spec) = &self.isolation {
            spec.command(&self.inputs.executable.path, &[plan.as_os_str().to_owned()])?
        } else {
            let mut command = Command::new(&self.inputs.executable.path);
            command.arg(&plan);
            command
        };
        if self.isolation.is_some() {
            command.process_group(0);
        }
        let child = command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("RUST_BACKTRACE", "0")
            .stdin(Stdio::null())
            .stdout(captures.remove(0))
            .stderr(captures.remove(0))
            .spawn()
            .map_err(|_| Error::StorageUnavailable)?;
        self.child = Some(child);
        // S20 original-only load authenticates and retrieves the complete
        // retirement closure before binding its socket. Give this bounded lab
        // startup the same budget as an ordinary coordinator operation; this
        // does not alter any provider terms, protocol limits or verification.
        let startup_seconds =
            if self.inputs.work.starts_with(l::PRIVATE_S20) || l::is_s21_path(&self.inputs.work) {
                600
            } else {
                30
            };
        let deadline = Instant::now() + Duration::from_secs(startup_seconds);
        loop {
            if let Some(status) = self
                .child
                .as_mut()
                .ok_or(Error::Invalid)?
                .try_wait()
                .map_err(|_| Error::StorageUnavailable)?
            {
                self.retain_exit(status, false)?;
                self.child = None;
                return Err(Error::StorageUnavailable);
            }
            if self.socket.exists() {
                let metadata = std::fs::symlink_metadata(&self.socket)
                    .map_err(|_| Error::StorageUnavailable)?;
                need(
                    metadata.file_type().is_socket()
                        && metadata.uid() == unsafe { libc::geteuid() }
                        && metadata.mode() & 0o777 == 0o600,
                )?;
                immutable(&self.inputs.executable)?;
                return Ok(());
            }
            if Instant::now() >= deadline {
                self.stop(false)?;
                return Err(Error::Busy);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    fn retain_exit(&self, status: std::process::ExitStatus, crash: bool) -> Result<i32> {
        let raw = status.into_raw();
        let mut receipt = b"PNDRS13-COORDINATOR-EXIT\x01".to_vec();
        receipt.extend(raw.to_be_bytes());
        receipt.extend(
            u64::try_from(self.started.elapsed().as_millis())
                .map_err(|_| Error::Invalid)?
                .to_be_bytes(),
        );
        receipt.push(u8::from(crash));
        write(
            &self
                .inputs
                .work
                .join(format!("actor-{}-exit", self.generation)),
            &receipt,
        )?;
        Ok(raw)
    }
    pub fn stop(&mut self, crash: bool) -> Result<i32> {
        let child = self.child.as_mut().ok_or(Error::Invalid)?;
        let status =
            if let Some(status) = child.try_wait().map_err(|_| Error::StorageUnavailable)? {
                status
            } else {
                let signal = if crash { libc::SIGKILL } else { libc::SIGTERM };
                if unsafe {
                    libc::kill(
                        if self.isolation.is_some() {
                            -(child.id() as i32)
                        } else {
                            child.id() as i32
                        },
                        signal,
                    )
                } != 0
                {
                    return Err(Error::StorageUnavailable);
                }
                let deadline = Instant::now() + Duration::from_secs(15);
                loop {
                    if let Some(status) = child.try_wait().map_err(|_| Error::StorageUnavailable)? {
                        break status;
                    }
                    if Instant::now() >= deadline {
                        if self.isolation.is_some() {
                            unsafe {
                                libc::kill(-(child.id() as i32), libc::SIGKILL);
                            }
                        } else {
                            child.kill().map_err(|_| Error::StorageUnavailable)?;
                        }
                        break child.wait().map_err(|_| Error::StorageUnavailable)?;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            };
        let result = self.retain_exit(status, crash);
        self.child = None;
        result
    }
    pub fn restart(&mut self) -> Result<()> {
        need(self.child.is_none())?;
        self.generation = self.generation.checked_add(1).ok_or(Error::Invalid)?;
        self.launch()
    }
    pub fn set_pause(&mut self, pause: Option<PathBuf>, mask: u8) -> Result<()> {
        need(mask & !31 == 0)?;
        if self.child.is_some() {
            self.stop(false)?;
        }
        self.inputs.pause = pause;
        self.inputs.pause_mask = mask;
        self.restart()
    }
    pub fn call(&self, operation: u8, body: &[u8]) -> Result<Vec<u8>> {
        need(body.len() <= 6 * 1024 * 1024)?;
        let metadata =
            std::fs::symlink_metadata(&self.socket).map_err(|_| Error::StorageUnavailable)?;
        need(
            metadata.file_type().is_socket()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o777 == 0o600,
        )?;
        let mut stream =
            UnixStream::connect(&self.socket).map_err(|_| Error::StorageUnavailable)?;
        let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
        let mut n = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        need(
            unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    &mut peer as *mut _ as *mut _,
                    &mut n,
                )
            } == 0
                && peer.uid == unsafe { libc::geteuid() },
        )?;
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .map_err(|_| Error::StorageUnavailable)?;
        let mut request = b"PNDR-NATIVE-COORD-v1\n".to_vec();
        request.push(operation);
        request.extend((body.len() as u64).to_be_bytes());
        request.extend(body);
        stream
            .write_all(&request)
            .map_err(|_| Error::PersistenceUncertain)?;
        EXCHANGES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let deadline = Instant::now() + Duration::from_secs(600);
        fn exact(stream: &mut UnixStream, mut out: &mut [u8], deadline: Instant) -> Result<()> {
            while !out.is_empty() {
                let remaining = deadline
                    .checked_duration_since(Instant::now())
                    .filter(|d| !d.is_zero())
                    .ok_or(Error::Busy)?;
                stream
                    .set_read_timeout(Some(remaining))
                    .map_err(|_| Error::StorageUnavailable)?;
                match stream.read(out) {
                    Ok(0) => return Err(Error::PersistenceUncertain),
                    Ok(n) => out = &mut out[n..],
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => (),
                    Err(_) => return Err(Error::PersistenceUncertain),
                }
            }
            Ok(())
        }
        let tag = b"PNDR-NATIVE-COORD-RESULT-v1\n";
        let mut prefix = vec![0; tag.len() + 9];
        exact(&mut stream, &mut prefix, deadline)?;
        need(prefix.starts_with(tag))?;
        let status = prefix[tag.len()];
        let length = u64::from_be_bytes(
            prefix[tag.len() + 1..]
                .try_into()
                .map_err(|_| Error::Invalid)?,
        ) as usize;
        need(length <= m::wire::MAX_PROOF_BYTES + 16384 && (status == 0 || length == 0))?;
        let mut out = vec![0; length];
        exact(&mut stream, &mut out, deadline)?;
        match status {
            0 => Ok(out),
            1 => Err(Error::MissingObject),
            2 => Err(Error::Busy),
            3 => Err(Error::Stale),
            4 => Err(Error::ImmutableConflict),
            5 => Err(Error::Invalid),
            6 => Err(Error::Denied),
            7 => Err(Error::StorageUnavailable),
            8 => Err(Error::PersistenceUncertain),
            _ => Err(Error::Invalid),
        }
    }
    pub fn discover(&mut self) -> Result<m::wire::AnchorProof> {
        m::wire::AnchorProof::parse(&self.call(11, &[])?).map_err(|_| Error::Denied)
    }
    pub fn initialize(&mut self) -> Result<()> {
        need(self.call(12, &[])?.is_empty())
    }
    pub fn prepare_unknown(&mut self) -> Result<m::wire::AnchorProof> {
        m::wire::AnchorProof::parse(&self.call(15, &[])?).map_err(|_| Error::Denied)
    }
}
impl Drop for Actor {
    fn drop(&mut self) {
        if self.child.is_some() {
            let _ = self.stop(false);
        }
    }
}
