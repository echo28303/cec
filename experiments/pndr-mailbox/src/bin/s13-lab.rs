//! Bounded S13 service harness. Plans and service state are owner-private.
//! A process exit is never itself gate evidence; only an executed schedule can
//! emit its closed observation, and unimplemented obligations remain NOT_RUN.
use ed25519_dalek::{Signer, SigningKey};
use m::pndr_directory as d;
#[path = "../s13_lab/actor.rs"]
mod actor;
#[path = "../s13_lab/bootstrap.rs"]
mod bootstrap;
#[path = "../s13_lab/copy_cases.rs"]
mod copy_cases;
#[path = "../s13_lab/failover.rs"]
mod failover;
#[path = "../s13_lab/isolation.rs"]
mod isolation;
#[path = "../s13_lab/native_cases.rs"]
mod native_cases;
#[path = "../s13_lab/roles.rs"]
mod roles;
#[derive(Clone)]
pub struct Executable {
    pub path: PathBuf,
    pub sha256: [u8; 32],
}
#[derive(Clone)]
pub struct RotationInputs {
    pub contact_worker: Executable,
    pub fixture_worker: Executable,
    pub seal_worker: Executable,
    pub issuer_file: PathBuf,
    pub fixture_directory: PathBuf,
    pub case_directory: PathBuf,
    pub history_helper: Executable,
    pub recovery_inputs: PathBuf,
}
#[derive(Clone)]
pub struct NativeInputs {
    pub rotation: Option<RotationInputs>,
    pub nd1_worker: Option<Executable>,
    pub pending_archive: Option<PathBuf>,
    pub driver: Executable,
    pub verifier: Executable,
    pub trust_request: PathBuf,
    pub history: PathBuf,
}
#[derive(Clone)]
pub struct LabConfig {
    pub work: PathBuf,
    pub bootstrap: bootstrap::Inputs,
    pub coordinator: Executable,
    pub owner_transport: Executable,
    pub native: NativeInputs,
}
pub struct Runtime {
    pub fixture: bootstrap::Fixture,
    pub services: Services,
    pub work: PathBuf,
    pub coordinator: actor::Actor,
    pub config: LabConfig,
}
/// Only the inputs needed by a new original-enrollment recovery process.
/// This carries neither the old coordinator nor a directory/service signer.
#[derive(Clone)]
pub struct ColdContext {
    pub config: LabConfig,
    pub work: PathBuf,
    pub clock: PathBuf,
    pub envelope: PathBuf,
    pub roots: [PathBuf; 4],
    pub actor_work: PathBuf,
    pub native_work: PathBuf,
}
impl ColdContext {
    pub fn from_runtime(rt: &Runtime) -> Self {
        Self {
            config: rt.config.clone(),
            work: rt.work.clone(),
            clock: rt.fixture.clock.clone(),
            envelope: rt.fixture.envelope.clone(),
            roots: rt.fixture.roots.clone(),
            actor_work: rt.work.join("u"),
            native_work: rt.work.join("cold-native"),
        }
    }
}
pub struct Observation {
    pub scope: &'static str,
    pub status: &'static str,
    pub refusal_layer: &'static str,
    pub positive_controls: Option<u64>,
    pub intended_refusals: Option<u64>,
    pub service_calls: Option<u64>,
    pub child_interruptions: Option<u64>,
    pub native_mutations: Option<u64>,
    pub native_reopens: Option<u64>,
}
impl Runtime {
    pub fn maintenance_clients(&self) -> [pndr_mailbox::migration_client::Client; 4] {
        std::array::from_fn(|slot| pndr_mailbox::migration_client::Client {
            endpoint: self.fixture.roots[slot].join("m.sock"),
            capability: self.fixture.credentials[slot].maintenance.clone(),
        })
    }
    pub fn discovery_clients(&self) -> [pndr_mailbox::migration_client::Client; 4] {
        std::array::from_fn(|slot| pndr_mailbox::migration_client::Client {
            endpoint: self.fixture.roots[slot].join("m.sock"),
            capability: self.fixture.credentials[slot].discovery.clone(),
        })
    }
    pub fn current_proof(&mut self) -> Result<m::wire::AnchorProof> {
        self.coordinator.discover()
    }
    pub fn with_directory<T>(
        &self,
        call: impl FnOnce(&d::VerifiedDirectory) -> Result<T>,
    ) -> Result<T> {
        let mut trust = directory(d::DirectoryTrust::new(
            self.fixture.enrollment.network,
            self.fixture.enrollment.directory_key,
        ))?;
        let verified = directory(trust.verify(&self.fixture.proof.directory, 101))?;
        call(verified)
    }
    pub fn native_control(&mut self) -> Result<Observation> {
        native_cases::positive_control(self)
    }
    pub fn native_handoff(&mut self, proof: &m::wire::AnchorProof) -> Result<Observation> {
        let mut trust = directory(d::DirectoryTrust::new(
            self.fixture.enrollment.network,
            self.fixture.enrollment.directory_key,
        ))?;
        let expected = proof
            .verify(&self.fixture.enrollment, &mut trust, 101)
            .map_err(|_| Error::Denied)?;
        let observed = self.current_proof()?;
        let mut trust = directory(d::DirectoryTrust::new(
            self.fixture.enrollment.network,
            self.fixture.enrollment.directory_key,
        ))?;
        let actual = observed
            .verify(&self.fixture.enrollment, &mut trust, 101)
            .map_err(|_| Error::Denied)?;
        need(
            actual.arrangement_identity() == expected.arrangement_identity()
                && actual.arrangement_generation() == expected.arrangement_generation(),
        )?;
        // The native child receives no latest locator/head from this argument. It
        // independently opens the original kit and discovers the current pair.
        let result = native_cases::positive_control(self)?;
        let after = self.current_proof()?;
        let mut trust = directory(d::DirectoryTrust::new(
            self.fixture.enrollment.network,
            self.fixture.enrollment.directory_key,
        ))?;
        let after = after
            .verify(&self.fixture.enrollment, &mut trust, 101)
            .map_err(|_| Error::Denied)?;
        need(
            after.arrangement_identity() == expected.arrangement_identity()
                && after.arrangement_generation() == expected.arrangement_generation(),
        )?;
        Ok(result)
    }
}
use pndr_mailbox::{Error, Metrics, Node, Result, admission, laboratory as l, migration as m};
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
const W: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S13/attempt-01";
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}
fn need(value: bool) -> Result<()> {
    if value { Ok(()) } else { Err(Error::Invalid) }
}
fn directory<T>(value: d::Result<T>) -> Result<T> {
    value.map_err(|_| Error::Denied)
}
fn inside(path: &Path) -> Result<()> {
    need(
        path.is_absolute()
            && (path.starts_with(W)
                || path.starts_with(l::PRIVATE_S20)
                || path.starts_with(l::PRIVATE_S21))
            && path.components().all(|p| {
                matches!(
                    p,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )
            }),
    )
}
fn read(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    inside(path)?;
    pndr_mailbox::private_root(path.parent().ok_or(Error::Denied)?)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| Error::StorageUnavailable)?;
    let metadata = file.metadata().map_err(|_| Error::StorageUnavailable)?;
    need(
        metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o777 == 0o600
            && metadata.len() <= maximum as u64,
    )?;
    let mut raw = Vec::new();
    file.take(maximum as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Error::StorageUnavailable)?;
    need(raw.len() <= maximum)?;
    Ok(raw)
}
fn write(path: &Path, raw: &[u8]) -> Result<()> {
    inside(path)?;
    let parent = pndr_mailbox::private_root(path.parent().ok_or(Error::Denied)?)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| Error::StorageUnavailable)?;
    file.write_all(raw)
        .map_err(|_| Error::PersistenceUncertain)?;
    file.sync_all().map_err(|_| Error::PersistenceUncertain)?;
    parent.sync_all().map_err(|_| Error::PersistenceUncertain)
}
struct Cursor<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Error::Invalid)?;
        let value = self.raw.get(self.at..end).ok_or(Error::Invalid)?;
        self.at = end;
        Ok(value)
    }
    fn tag(&mut self, value: &[u8]) -> Result<()> {
        need(self.take(value.len())? == value)
    }
    fn blob(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Invalid)?) as usize;
        need(n <= max)?;
        self.take(n)
    }
    fn path(&mut self) -> Result<PathBuf> {
        let value =
            PathBuf::from(std::str::from_utf8(self.blob(1000)?).map_err(|_| Error::Invalid)?);
        inside(&value)?;
        Ok(value)
    }
    fn end(&self) -> Result<()> {
        need(self.at == self.raw.len())
    }
}
struct Clock(PathBuf);
impl admission::Clock for Clock {
    fn seconds(&self) -> Result<u64> {
        Ok(u64::from_be_bytes(
            read(&self.0, 8)?.try_into().map_err(|_| Error::Invalid)?,
        ))
    }
}
fn serve(root: &Path, clock: &Path, pause: Option<&Path>) -> Result<()> {
    inside(root)?;
    inside(clock)?;
    need(root.join("m.sock").as_os_str().len() <= 100)?;
    if let Some(plan) = pause {
        #[cfg(feature = "s12h-coordinator")]
        {
            let raw = read(plan, 2048)?;
            let mut cursor = Cursor { raw: &raw, at: 0 };
            cursor.tag(b"PNDRS13H\x01")?;
            let endpoint = cursor.path()?;
            let stage = cursor.take(1)?[0];
            let intent = cursor.take(32)?.try_into().map_err(|_| Error::Invalid)?;
            cursor.end()?;
            m::configure_migration_pause(root.to_owned(), endpoint, stage, intent)?;
        }
        #[cfg(not(feature = "s12h-coordinator"))]
        {
            let _ = plan;
            return Err(Error::Denied);
        }
    }
    unsafe {
        libc::signal(libc::SIGTERM, stop as usize);
        libc::signal(libc::SIGINT, stop as usize);
    }
    let stopped = Arc::new(AtomicBool::new(false));
    let monitor_flag = stopped.clone();
    let monitor = std::thread::spawn(move || {
        while !STOP.load(Ordering::SeqCst) && !monitor_flag.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(25));
        }
        monitor_flag.store(true, Ordering::SeqCst);
    });
    let opened = Node::open_with_clock(
        root,
        Arc::new(Metrics::default()),
        Arc::new(Clock(clock.to_owned())),
    );
    let result = match opened {
        Ok(node) => node.serve(stopped.clone()),
        Err(error) => {
            eprintln!("S13_LAB_REFUSED_STAGE=service_open");
            Err(error)
        }
    };
    stopped.store(true, Ordering::SeqCst);
    monitor.join().map_err(|_| Error::StorageUnavailable)?;
    result
}
pub struct Services {
    children: Vec<Option<std::process::Child>>,
    roots: [PathBuf; 4],
    generations: [u64; 4],
    captures: PathBuf,
}
impl Services {
    /// Reopen only the surviving original stores; all new evidence goes into
    /// an exclusive continuation directory rather than an old service capture.
    fn start_existing_bc(ctx: &ColdContext, captures: &Path) -> Result<Self> {
        need(l::is_s21_path(&ctx.work) && captures == ctx.work.join("k"))?;
        pndr_mailbox::private_root(captures)?;
        let mut services = Self {
            children: (0..4).map(|_| None).collect(),
            roots: ctx.roots.clone(),
            generations: [0; 4],
            captures: captures.to_owned(),
        };
        for slot in [1, 2] {
            for name in ["config", "seed", "db"] {
                let metadata = std::fs::symlink_metadata(ctx.roots[slot].join(name))
                    .map_err(|_| Error::StorageUnavailable)?;
                need(!metadata.file_type().is_symlink())?;
            }
            services.reopen(slot, &ctx.clock, None)?;
        }
        Ok(services)
    }
    fn start(roots: [PathBuf; 4], clock: &Path) -> Result<Self> {
        let captures = roots[0].parent().ok_or(Error::Invalid)?.to_owned();
        let mut services = Self {
            children: Vec::new(),
            roots,
            generations: [0; 4],
            captures,
        };
        let executable = std::env::current_exe().map_err(|_| Error::StorageUnavailable)?;
        for (slot, root) in services.roots.iter().enumerate() {
            let work = root.parent().ok_or(Error::Invalid)?;
            let stdout = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(work.join(format!("service-{slot}-0-stdout")))
                .map_err(|_| Error::StorageUnavailable)?;
            let stderr = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(work.join(format!("service-{slot}-0-stderr")))
                .map_err(|_| Error::StorageUnavailable)?;
            let child = std::process::Command::new(&executable)
                .arg("--serve")
                .arg(root)
                .arg(clock)
                .stdin(std::process::Stdio::null())
                .stdout(stdout)
                .stderr(stderr)
                .spawn()
                .map_err(|_| Error::StorageUnavailable)?;
            services.children.push(Some(child));
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            for slot in 0..services.children.len() {
                if let Some(status) = services.children[slot]
                    .as_mut()
                    .ok_or(Error::Invalid)?
                    .try_wait()
                    .map_err(|_| Error::StorageUnavailable)?
                {
                    use std::os::unix::process::ExitStatusExt;
                    services.children[slot] = None;
                    let mut raw = b"PNDRS13-SERVICE-FAILED-START\x01".to_vec();
                    raw.extend(status.into_raw().to_be_bytes());
                    write(
                        &services.roots[slot]
                            .parent()
                            .ok_or(Error::Invalid)?
                            .join(format!("service-{slot}-failed-start")),
                        &raw,
                    )?;
                    return Err(Error::StorageUnavailable);
                }
            }
            if services
                .roots
                .iter()
                .all(|root| root.join("m.sock").exists())
            {
                break;
            }
            if Instant::now() >= deadline {
                return Err(Error::Busy);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(services)
    }
    pub fn stop(&mut self, slot: usize, crash: bool) -> Result<i32> {
        use std::os::unix::process::ExitStatusExt;
        let child = self
            .children
            .get_mut(slot)
            .ok_or(Error::Invalid)?
            .as_mut()
            .ok_or(Error::Invalid)?;
        let already = child.try_wait().map_err(|_| Error::StorageUnavailable)?;
        let signal = if crash { libc::SIGKILL } else { libc::SIGTERM };
        if already.is_none() && unsafe { libc::kill(child.id() as i32, signal) } != 0 {
            return Err(Error::StorageUnavailable);
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        let status = if let Some(status) = already {
            status
        } else {
            loop {
                if let Some(status) = child.try_wait().map_err(|_| Error::StorageUnavailable)? {
                    break status;
                }
                if Instant::now() >= deadline {
                    child.kill().map_err(|_| Error::StorageUnavailable)?;
                    break child.wait().map_err(|_| Error::StorageUnavailable)?;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        self.children[slot] = None;
        let raw = status.into_raw();
        let mut receipt = b"PNDRS13-SERVICE-EXIT\x01".to_vec();
        receipt.extend(raw.to_be_bytes());
        receipt.push(u8::from(crash));
        write(
            &self
                .captures
                .join(format!("service-{slot}-{}-exit", self.generations[slot])),
            &receipt,
        )?;
        Ok(raw)
    }
    pub fn restart(&mut self, slot: usize, clock: &Path) -> Result<()> {
        self.reopen(slot, clock, None)
    }
    pub fn restart_paused(
        &mut self,
        slot: usize,
        clock: &Path,
        endpoint: &Path,
        stage: u8,
        intent: [u8; 32],
    ) -> Result<()> {
        inside(endpoint)?;
        need(endpoint.as_os_str().len() <= 100 && (1..=6).contains(&stage))?;
        let mut raw = b"PNDRS13H\x01".to_vec();
        let text = endpoint.to_str().ok_or(Error::Invalid)?.as_bytes();
        raw.extend((text.len() as u32).to_be_bytes());
        raw.extend(text);
        raw.push(stage);
        raw.extend(intent);
        need(slot < 4)?;
        let path = self.captures.join(format!(
            "service-{slot}-{}-pause",
            self.generations[slot] + 1
        ));
        write(&path, &raw)?;
        self.reopen(slot, clock, Some(&path))
    }
    fn reopen(&mut self, slot: usize, clock: &Path, pause: Option<&Path>) -> Result<()> {
        use std::os::unix::fs::FileTypeExt;
        need(slot < 4 && self.children.get(slot).is_some_and(Option::is_none))?;
        let root = &self.roots[slot];
        let socket = root.join("m.sock");
        if let Ok(metadata) = std::fs::symlink_metadata(&socket) {
            need(
                metadata.file_type().is_socket()
                    && metadata.uid() == unsafe { libc::geteuid() }
                    && metadata.mode() & 0o777 == 0o600,
            )?;
            std::fs::remove_file(&socket).map_err(|_| Error::StorageUnavailable)?;
        }
        let executable = std::env::current_exe().map_err(|_| Error::StorageUnavailable)?;
        let work = &self.captures;
        self.generations[slot] = self.generations[slot]
            .checked_add(1)
            .ok_or(Error::Invalid)?;
        let generation = self.generations[slot];
        let stdout = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(work.join(format!("service-{slot}-{generation}-stdout")))
            .map_err(|_| Error::StorageUnavailable)?;
        let stderr = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(work.join(format!("service-{slot}-{generation}-stderr")))
            .map_err(|_| Error::StorageUnavailable)?;
        let mut command = std::process::Command::new(executable);
        command.arg("--serve").arg(root).arg(clock);
        if let Some(pause) = pause {
            command.arg(pause);
        }
        self.children[slot] = Some(
            command
                .stdin(std::process::Stdio::null())
                .stdout(stdout)
                .stderr(stderr)
                .spawn()
                .map_err(|_| Error::StorageUnavailable)?,
        );
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let child = self.children[slot].as_mut().ok_or(Error::Invalid)?;
            if let Some(status) = child.try_wait().map_err(|_| Error::StorageUnavailable)? {
                use std::os::unix::process::ExitStatusExt;
                let mut raw = b"PNDRS13-SERVICE-FAILED-REOPEN\x01".to_vec();
                raw.extend(status.into_raw().to_be_bytes());
                write(&work.join(format!("service-{slot}-failed-reopen")), &raw)?;
                return Err(Error::StorageUnavailable);
            }
            if socket.exists() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(Error::Busy);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
impl Drop for Services {
    fn drop(&mut self) {
        for slot in 0..self.children.len() {
            if self.children[slot].is_some() {
                let _ = self.stop(slot, false);
            }
        }
    }
}
fn sign(roster: &d::Roster, key: &SigningKey) -> Result<Vec<u8>> {
    let mut raw = directory(roster.encode())?;
    let signature = key.sign(&directory(d::signature_message(&raw))?);
    raw.extend(signature.to_bytes());
    Ok(raw)
}
fn fresh_key() -> Result<SigningKey> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| Error::StorageUnavailable)?;
    Ok(SigningKey::from_bytes(&bytes))
}
fn roster(keys: [[u8; 32]; 4], network: [u8; 32], key: &SigningKey) -> d::Roster {
    d::Roster {
        network,
        directory_key: key.verifying_key().to_bytes(),
        generation: 1,
        not_before: 100,
        expires_at: 1000,
        services: std::array::from_fn(|i| d::Descriptor {
            slot: i as u8,
            service: d::service_id(&keys[i]),
            public_key: keys[i],
            protocol: 1,
            suite: 1,
            operator: format!("operator-{}", (b'a' + i as u8) as char),
            failure_domain: format!("domain-{}", (b'a' + i as u8) as char),
            endpoint: format!("service-{}", (b'a' + i as u8) as char),
            limits: d::Limits {
                objects: 256,
                bytes: 4194304,
                object_bytes: 65536,
                catalog_records: 4096,
                control_records: 4096,
                migration_records: 4096,
                completion_objects: 8,
                completion_bytes: 524288,
                retention_seconds: 900,
            },
        }),
    }
}
fn requirements() -> d::Requirements {
    d::Requirements {
        objects: 2,
        bytes: 32,
        object_bytes: 16,
        catalog_records: 2,
        control_records: 2,
        migration_records: 2,
        completion_objects: 1,
        completion_bytes: 16,
        retention_seconds: 100,
    }
}
fn component_directory(case: &str, roster: &d::Roster, key: &SigningKey) -> Result<u64> {
    let raw = sign(roster, key)?;
    let mut trust = directory(d::DirectoryTrust::new(roster.network, roster.directory_key))?;
    directory(trust.verify(&raw, 101))?;
    match case {
        "T01.signed_directory" => {
            let verified = directory(trust.verify(&raw, 101))?;
            need(verified.descriptors().len() == 4 && verified.public_bytes() == raw)?;
        }
        "T01.directory_rejections" => {
            let mut wrong = roster.clone();
            let foreign_key = fresh_key()?;
            wrong.directory_key = foreign_key.verifying_key().to_bytes();
            need(matches!(
                trust.verify(&sign(&wrong, &foreign_key)?, 101),
                Err(d::Error::Signer)
            ))?;
            let mut wrong = roster.clone();
            wrong.network[0] ^= 1;
            need(matches!(
                trust.verify(&sign(&wrong, key)?, 101),
                Err(d::Error::Network)
            ))?;
            let mut altered = raw.clone();
            let label = altered
                .windows(10)
                .position(|p| p == b"operator-a")
                .ok_or(Error::Invalid)?;
            altered[label + 9] = b'z';
            need(matches!(
                trust.verify(&altered, 101),
                Err(d::Error::Signature)
            ))?;
            let mut wrong = roster.clone();
            wrong.services[0].suite = 2;
            need(matches!(wrong.encode(), Err(d::Error::ProtocolSuite)))?;
            let mut unsupported = raw.clone();
            unsupported[9] = 2;
            need(matches!(
                trust.verify(&unsupported, 101),
                Err(d::Error::Version)
            ))?;
            let mut unsupported = raw.clone();
            // Fixed public wire offset: roster header99, slot+service+key65,
            // protocol2, then suite2. The frame otherwise stays canonical.
            unsupported[167] = 2;
            need(matches!(
                trust.verify(&unsupported, 101),
                Err(d::Error::ProtocolSuite)
            ))?;
            directory(trust.verify(&raw, 101))?;
        }
        "T01.directory_freshness" => {
            let mut newer = roster.clone();
            newer.generation = 2;
            let newer_raw = sign(&newer, key)?;
            directory(trust.verify(&newer_raw, 101))?;
            need(matches!(trust.verify(&raw, 101), Err(d::Error::Rollback)))?;
            let mut fork = newer.clone();
            fork.services[0].operator = "operator-fork".into();
            need(matches!(
                trust.verify(&sign(&fork, key)?, 101),
                Err(d::Error::Conflict)
            ))?;
            directory(trust.verify(&newer_raw, 101))?;
            let mut restored = directory(d::DirectoryTrust::from_retained(
                roster.network,
                roster.directory_key,
                trust.retained_bytes().ok_or(Error::Invalid)?,
            ))?;
            need(matches!(
                restored.verify(&raw, 101),
                Err(d::Error::Rollback)
            ))?;
        }
        "T01.no_public_assignments" => {
            let body = &raw[..raw.len() - 64];
            let parsed = directory(d::Roster::parse(body))?;
            need(directory(parsed.encode())? == body)?;
        }
        "T03.distinct_domains" => {
            let valid = directory(trust.verify(&raw, 101))?;
            directory(valid.qualifying_pair(
                &roster.services[0].service,
                &roster.services[1].service,
                101,
                &requirements(),
            ))?;
            need(matches!(
                valid.qualifying_pair(
                    &roster.services[0].service,
                    &roster.services[0].service,
                    101,
                    &requirements()
                ),
                Err(d::Error::Domains)
            ))?;
            let mut alias = roster.clone();
            alias.services[1].endpoint = alias.services[0].endpoint.clone();
            need(matches!(alias.encode(), Err(d::Error::Duplicate)))?;
            let mut duplicate = roster.clone();
            duplicate.services[1].public_key = duplicate.services[0].public_key;
            duplicate.services[1].service = duplicate.services[0].service;
            need(matches!(duplicate.encode(), Err(d::Error::Duplicate)))?;
            let mut shared = roster.clone();
            shared.services[1].failure_domain = shared.services[0].failure_domain.clone();
            let signed = sign(&shared, key)?;
            let mut separate =
                directory(d::DirectoryTrust::new(roster.network, roster.directory_key))?;
            let valid = directory(separate.verify(&signed, 101))?;
            need(matches!(
                valid.qualifying_pair(
                    &shared.services[0].service,
                    &shared.services[1].service,
                    101,
                    &requirements()
                ),
                Err(d::Error::Domains)
            ))?;
        }
        _ => return Err(Error::Denied),
    }
    Ok(1)
}
fn stage<T>(name: &'static str, result: Result<T>) -> Result<T> {
    if let Err(error) = &result {
        eprintln!("S13_LAB_STAGE_{name}_CLASS={}", *error as u8);
    }
    result
}
fn run_plan(path: &Path) -> Result<()> {
    let raw = read(path, 65536)?;
    let mut cursor = Cursor { raw: &raw, at: 0 };
    cursor.tag(b"PNDRS13L\x01")?;
    let schedule = std::str::from_utf8(cursor.blob(128)?)
        .map_err(|_| Error::Invalid)?
        .to_owned();
    need(
        schedule
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/".contains(&b)),
    )?;
    let config = cursor.blob(32768)?;
    cursor.end()?;
    let mut config = Cursor { raw: config, at: 0 };
    let version = config.take(9)?.to_vec();
    need(
        version == b"PNDRS13F\x01"
            || version == b"PNDRS13F\x02"
            || version == b"PNDRS13F\x03"
            || version == b"PNDRS13F\x04"
            || version == b"PNDRS13F\x05",
    )?;
    let work = config.path()?;
    let original = config.path()?;
    let inputs = if version != b"PNDRS13F\x01" {
        let backend = config.path()?;
        let legacy_kit = config.path()?;
        let baseline = config.path()?;
        let helper =
            PathBuf::from(std::str::from_utf8(config.blob(1000)?).map_err(|_| Error::Invalid)?);
        let helper_hash = config.take(32)?.try_into().map_err(|_| Error::Invalid)?;
        Some(bootstrap::Inputs {
            original: original.clone(),
            backend,
            legacy_kit,
            baseline,
            helper,
            helper_hash,
        })
    } else {
        None
    };
    fn executable(cursor: &mut Cursor<'_>) -> Result<Executable> {
        let path =
            PathBuf::from(std::str::from_utf8(cursor.blob(1000)?).map_err(|_| Error::Invalid)?);
        need(path.is_absolute())?;
        let sha256 = cursor.take(32)?.try_into().map_err(|_| Error::Invalid)?;
        Ok(Executable { path, sha256 })
    }
    let full_config = if matches!(
        version.as_slice(),
        b"PNDRS13F\x03" | b"PNDRS13F\x04" | b"PNDRS13F\x05"
    ) {
        let coordinator = executable(&mut config)?;
        let owner_transport = executable(&mut config)?;
        let driver = executable(&mut config)?;
        let verifier = executable(&mut config)?;
        let trust_request = config.path()?;
        let history = config.path()?;
        let nd1_worker = if matches!(version.as_slice(), b"PNDRS13F\x04" | b"PNDRS13F\x05") {
            Some(executable(&mut config)?)
        } else {
            None
        };
        let pending_archive = if matches!(version.as_slice(), b"PNDRS13F\x04" | b"PNDRS13F\x05") {
            Some(config.path()?)
        } else {
            None
        };
        let rotation = if version == b"PNDRS13F\x05" {
            need(work.starts_with(
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S21/attempt-01",
            ))?;
            Some(RotationInputs {
                contact_worker: executable(&mut config)?,
                fixture_worker: executable(&mut config)?,
                seal_worker: executable(&mut config)?,
                issuer_file: config.path()?,
                fixture_directory: config.path()?,
                case_directory: config.path()?,
                history_helper: executable(&mut config)?,
                recovery_inputs: config.path()?,
            })
        } else {
            None
        };
        Some(LabConfig {
            work: work.clone(),
            bootstrap: inputs.clone().ok_or(Error::Invalid)?,
            coordinator,
            owner_transport,
            native: NativeInputs {
                rotation,
                nd1_worker,
                pending_archive,
                driver,
                verifier,
                trust_request,
                history,
            },
        })
    } else {
        None
    };
    config.end()?;
    if schedule == "S21.cold_restore_continuation/main" {
        need(version == b"PNDRS13F\x05" && work.file_name().is_some_and(|v| v == "f02m"))?;
        let config = full_config.ok_or(Error::Invalid)?;
        let ctx = ColdContext {
            config,
            work: work.clone(),
            clock: work.join("clock/t"),
            envelope: work.join("original-kit"),
            roots: std::array::from_fn(|slot| {
                work.join(format!("{}", (b'a' + slot as u8) as char))
            }),
            actor_work: work.join("u2"),
            native_work: work.join("cold-native2"),
        };
        let calls_before =
            pndr_mailbox::migration_client::exchange_count() + actor::exchange_count();
        let mut observation = stage("S21_COLD_CONTINUATION", failover::cold_continuation(&ctx))?;
        let calls_after =
            pndr_mailbox::migration_client::exchange_count() + actor::exchange_count();
        observation.service_calls = calls_after.checked_sub(calls_before);
        return emit(&schedule, &observation);
    }
    need(!work.exists())?;
    std::fs::create_dir(&work).map_err(|_| Error::StorageUnavailable)?;
    std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| Error::StorageUnavailable)?;
    if let Some(inputs) = inputs {
        let fixture = stage("ENROLLMENT", bootstrap::create(&work, &inputs))?;
        let services = stage(
            "SERVICES",
            Services::start(fixture.roots.clone(), &fixture.clock),
        )?;
        if let Some(config) = full_config {
            if schedule.starts_with("T01.") || schedule == "T02.original_migration_enrollment/main"
            {
                return integrated_directory(&schedule, &fixture, &work);
            }
            let actor_work = work.join("o");
            std::fs::create_dir(&actor_work).map_err(|_| Error::StorageUnavailable)?;
            std::fs::set_permissions(&actor_work, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::StorageUnavailable)?;
            let mut coordinator = stage(
                "COORDINATOR_START",
                actor::Actor::spawn(actor::Inputs {
                    executable: config.coordinator.clone(),
                    enrollment_helper: Executable {
                        path: inputs.helper.clone(),
                        sha256: inputs.helper_hash,
                    },
                    owner_transport: config.owner_transport.clone(),
                    work: actor_work,
                    original: inputs.original.clone(),
                    backend: inputs.backend.clone(),
                    kit: fixture.envelope.clone(),
                    baseline: Some(inputs.baseline.clone()),
                    clock: fixture.clock.clone(),
                    roster: work.join("roster"),
                    pause: None,
                    pause_mask: 0,
                }),
            )?;
            stage("COORDINATOR_INITIALIZE", coordinator.initialize())?;
            let mut runtime = Runtime {
                fixture,
                services,
                work: work.clone(),
                coordinator,
                config,
            };
            stage("NATIVE_INITIALIZE", native_cases::initialize(&mut runtime))?;
            let calls_before =
                pndr_mailbox::migration_client::exchange_count() + actor::exchange_count();
            let observed = if schedule.starts_with("T02.") {
                roles::run(&schedule, &mut runtime)
            } else if (schedule == "S20.replacement_retirement/main"
                || schedule == "S20.retention_horizon/main"
                || schedule == "S21.rotation_migration/main")
                || schedule.starts_with("T03.")
                || schedule.starts_with("T04.")
                || schedule.starts_with("T07.")
            {
                failover::run(&schedule, &mut runtime)
            } else if schedule.starts_with("T06.") || schedule.starts_with("T08.") {
                native_cases::run(&schedule, &mut runtime)
            } else if schedule.starts_with("T05.") {
                copy_cases::run(&schedule, &mut runtime)
            } else {
                return Err(Error::Denied);
            };
            let mut observed = stage("SCHEDULE", observed)?;
            let calls_after =
                pndr_mailbox::migration_client::exchange_count() + actor::exchange_count();
            observed.service_calls = calls_after.checked_sub(calls_before);
            return emit(&schedule, &observed);
        }
        return integrated_directory(&schedule, &fixture, &work);
    }
    let original = read(&original, 160)?;
    need(original.len() == 160)?;
    let network = original[..32].try_into().map_err(|_| Error::Invalid)?;
    let clock = work.join("t");
    write(&clock, &101u64.to_be_bytes())?;
    let roots: [PathBuf; 4] =
        std::array::from_fn(|i| work.join(format!("{}", (b'a' + i as u8) as char)));
    for root in &roots {
        need(root.join("m.sock").as_os_str().len() <= 100)?;
    }
    let session = l::random()?;
    let mut domains = Vec::new();
    for root in &roots {
        domains.push(l::provision_s13_domain(root, network, session, &clock)?);
    }
    let key = fresh_key()?;
    let roster = roster(
        std::array::from_fn(|i| *domains[i].enrollment.pin.public_key()),
        network,
        &key,
    );
    let _services = Services::start(roots, &clock)?;
    // Component observations remain C: merely starting the services does not turn
    // directory codecs into integrated acceptance for the full named obligation.
    let case = schedule.split('/').next().ok_or(Error::Invalid)?;
    let count = component_directory(case, &roster, &key)?;
    println!(
        "{{\"schema\":\"cec-pndr-s13-component-v1\",\"scope\":\"C\",\"status\":\"PASS\",\"component_checks\":{count}}}"
    );
    Ok(())
}
fn emit(schedule: &str, value: &Observation) -> Result<()> {
    need(
        matches!(value.scope, "C" | "I")
            && matches!(value.status, "PASS" | "FAIL" | "BLOCKED" | "NOT_RUN"),
    )?;
    fn metric(value: Option<u64>) -> String {
        value.map_or_else(|| "null".to_owned(), |v| v.to_string())
    }
    need(
        value
            .refusal_layer
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'.' || b == b'_'),
    )?;
    println!(
        "{{\"schema\":\"cec-pndr-s13-observation-v1\",\"schedule\":\"{schedule}\",\"scope\":\"{}\",\"status\":\"{}\",\"refusal_layer\":\"{}\",\"positive_controls\":{},\"intended_refusals\":{},\"service_calls\":{},\"service_calls_scope\":\"parent_rpc_only\",\"child_interruptions\":{},\"native_mutations\":{},\"native_reopens\":{}}}",
        value.scope,
        value.status,
        value.refusal_layer,
        metric(value.positive_controls),
        metric(value.intended_refusals),
        metric(value.service_calls),
        metric(value.child_interruptions),
        metric(value.native_mutations),
        metric(value.native_reopens)
    );
    Ok(())
}

fn integrated_directory(schedule: &str, fixture: &bootstrap::Fixture, work: &Path) -> Result<()> {
    use pndr_mailbox::migration_client::Client;
    let case = schedule.split('/').next().ok_or(Error::Invalid)?;
    need(schedule.ends_with("/main"))?;
    let mut calls = 0u64;
    for slot in 0..4 {
        let client = Client {
            endpoint: fixture.roots[slot].join("m.sock"),
            capability: fixture.credentials[slot].discovery.clone(),
        };
        let raw = client.discover()?;
        calls += 1;
        let mut cursor = Cursor { raw: &raw, at: 0 };
        need(
            cursor.blob(m::wire::MAX_ENROLLMENT_BYTES)?
                == fixture.enrollment.encode().map_err(|_| Error::Invalid)?,
        )?;
        need(cursor.blob(m::wire::MAX_PROOF_BYTES)?.is_empty())?;
        need(cursor.take(1)? == [0])?;
        cursor.end()?;
    }
    let layer = match case {
        "T01.signed_directory" => "directory.signature",
        "T01.directory_rejections" => "directory.signature_network_version_suite",
        "T01.directory_freshness" => "directory.retained_generation",
        "T01.no_public_assignments" => "directory.export_schema",
        "T02.original_migration_enrollment" => "enrollment.owner_envelope",
        "T02.least_authority" => "node.role_dispatch",
        "T03.distinct_domains" => "directory.qualifying_pair",
        _ => return Err(Error::Denied),
    };
    let refusals = match case {
        "T02.least_authority" => {
            let (role_calls, refusals) =
                roles::least_authority(fixture, work, &fixture.proof, false)?;
            calls += role_calls;
            refusals
        }
        "T02.original_migration_enrollment" => {
            need(read(&fixture.envelope, 262144)?.len() > m::wire::ENROLLMENT_BYTES)?;
            need(read(&fixture.scopes, 65536)?.starts_with(b"PNDRS13P\x01"))?;
            0
        }
        _ => {
            component_directory(case, &fixture.roster, &fixture.authority)?;
            if case == "T01.no_public_assignments" {
                let exported = sign(&fixture.roster, &fixture.authority)?;
                let mut trust = directory(d::DirectoryTrust::new(
                    fixture.enrollment.network,
                    fixture.enrollment.directory_key,
                ))?;
                let verified = directory(trust.verify(&exported, 101))?;
                let actual = verified.public_bytes();
                // Exercise the actual export bytes against the fixture's owner
                // context, namespace and native identifiers, never their hashes.
                for private in fixture
                    .enrollment
                    .namespaces
                    .iter()
                    .map(|v| v.as_slice())
                    .chain([
                        &fixture.enrollment.original[32..64],
                        &fixture.enrollment.original[64..96],
                        &fixture.enrollment.original[96..128],
                        &fixture.enrollment.original[128..160],
                        fixture.enrollment.initial_native.head.as_slice(),
                        fixture.enrollment.initial_native.archive_digest.as_slice(),
                    ])
                {
                    need(!actual.windows(private.len()).any(|part| part == private))?;
                }
                for canary in [
                    b"owner-assignment-canary".as_slice(),
                    b"native-private-key-canary".as_slice(),
                    b"wallet-namespace-canary".as_slice(),
                ] {
                    need(!actual.windows(canary.len()).any(|part| part == canary))?;
                }
                write(&work.join("roster-export"), actual)?;
                let body = &actual[..actual.len() - 64];
                let parsed = directory(d::Roster::parse(body))?;
                need(directory(parsed.encode())? == body)?;
            }
            match case {
                "T01.directory_rejections" => 6,
                "T01.directory_freshness" => 3,
                "T03.distinct_domains" => 4,
                _ => 0,
            }
        }
    };
    let scope = if case.starts_with("T01.") || case == "T03.distinct_domains" {
        "C"
    } else {
        "I"
    };
    let status = if case == "T02.least_authority" || case == "T03.distinct_domains" {
        "BLOCKED"
    } else {
        "PASS"
    };
    println!(
        "{{\"schema\":\"cec-pndr-s13-observation-v1\",\"schedule\":\"{schedule}\",\"scope\":\"{scope}\",\"status\":\"{status}\",\"refusal_layer\":\"{layer}\",\"positive_controls\":1,\"intended_refusals\":{refusals},\"service_calls\":{calls},\"service_calls_scope\":\"parent_rpc_only\",\"child_interruptions\":0,\"native_mutations\":0,\"native_reopens\":0}}"
    );
    Ok(())
}
// Fresh S20 bootstrap only: enroll idle legacy scope carriers using the
// maintained provisioner. No service starts, deposit or financial execution.
fn s20_enrollment_carrier(plan: &Path) -> Result<()> {
    let scope = if plan.starts_with(l::PRIVATE_S21) {
        l::PRIVATE_S21
    } else {
        l::PRIVATE_S20
    };
    need(plan.starts_with(scope))?;
    let raw = read(plan, 4096)?;
    let mut cursor = Cursor { raw: &raw, at: 0 };
    cursor.tag(b"PNDRS20P\x01")?;
    let work = cursor.path()?;
    let original = cursor.path()?;
    cursor.end()?;
    need(work.starts_with(scope) && original.starts_with(scope) && !work.exists())?;
    std::fs::create_dir(&work).map_err(|_| Error::StorageUnavailable)?;
    std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| Error::StorageUnavailable)?;
    let clock = work.join("t");
    write(&clock, &101u64.to_be_bytes())?;
    l::provision_pair(
        &original,
        [work.join("a"), work.join("b")],
        &clock,
        &work.join("carrier"),
        &work.join("writer"),
        &work.join("pair"),
    )?;
    println!("S20_FRESH_ENROLLMENT_CARRIER_READY_NO_SERVICE_START");
    Ok(())
}

fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("S13_LAB_PANIC")));
    let args: Vec<_> = std::env::args_os().collect();
    let result = if (args.len() == 4 || args.len() == 5) && args[1] == "--serve" {
        serve(
            Path::new(&args[2]),
            Path::new(&args[3]),
            args.get(4).map(|path| Path::new(path)),
        )
    } else if args.len() == 3 && args[1] == "--s20-enrollment-carrier" {
        s20_enrollment_carrier(Path::new(&args[2]))
    } else if args.len() == 2 {
        run_plan(Path::new(&args[1]))
    } else {
        Err(Error::Invalid)
    };
    if let Err(error) = result {
        eprintln!("S13_LAB_REFUSED_CLASS={}", error as u8);
        std::process::exit(10);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retirement_observation_label_passes_actual_emitter() {
        let mut observation = Observation {
            scope: "C",
            status: "PASS",
            refusal_layer: "node.durable_retirement_original_nd1_restore",
            positive_controls: None,
            intended_refusals: None,
            service_calls: None,
            child_interruptions: None,
            native_mutations: None,
            native_reopens: None,
        };
        assert!(matches!(
            emit("formatter.unit/main", &observation),
            Err(Error::Invalid)
        ));
        observation.refusal_layer = failover::S20_RETIREMENT_LAYER;
        assert!(emit("formatter.unit/main", &observation).is_ok());
        observation.refusal_layer = failover::S21_ROTATION_LAYER;
        assert!(emit("S21.rotation_migration/main", &observation).is_ok());
        observation.refusal_layer = "node.initial_enrollment_cold_continuation";
        assert!(emit("S21.cold_restore_continuation/main", &observation).is_ok());
    }

    #[test]
    fn directory_refusal_controls_use_the_intended_validators() {
        let authority = fresh_key().expect("directory authority");
        let keys =
            std::array::from_fn(|_| fresh_key().expect("service key").verifying_key().to_bytes());
        let public = roster(keys, [7; 32], &authority);
        for selector in [
            "T01.signed_directory",
            "T01.directory_rejections",
            "T01.directory_freshness",
            "T01.no_public_assignments",
            "T03.distinct_domains",
        ] {
            assert!(
                component_directory(selector, &public, &authority).is_ok(),
                "fixed component selector"
            );
        }
    }
}
