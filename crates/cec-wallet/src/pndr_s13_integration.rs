//! Explicit stdin-driven S13 native process adapter. No legacy runtime path,
//! source keyring, expected native digest, or caller currentness flag is input.
use crate::{
    Id,
    runtime_actor::{ActorError, Backend},
    runtime_backend::{RuntimeBackend, RuntimeBackendConfig},
    runtime_history,
    runtime_ipc::{ResponseStatus, RuntimeRequest, TypedRuntimeCommand},
    wallet_store::{
        WalletStore,
        pndr_recovery::{self, Original},
    },
    wallet_v2::WalletV2,
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::VerifiedIncremental,
    joint_head::{Context, Error as HeadError, OpenedJointHead},
    pndr_archive::Verifier,
    pndr_publication::{Authority, Error as AuthorityError, FailureStage, Floor},
    pndr_transport::UnixTransport,
};
use cec_core::{
    pndr_arrangement::{AnchorProof, Enrollment, NativeAnchor},
    pndr_directory::DirectoryTrust,
    pndr_publication::{self as publication, Committed, Statement},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::{Shutdown, SocketAddr},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const S21_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S21/attempt-01";
const S20_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S20/attempt-01";
const ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S13/attempt-01";
type Result<T> = std::result::Result<T, Failure>;
#[derive(Clone, Copy)]
enum Failure {
    Plan,
    Io,
    Owner,
    Proof,
    History,
    Archive,
    Authority,
    Native,
    CommandId,
    Command,
    Reopen,
    Barrier,
    Outcome,
}
impl Failure {
    fn label(self) -> &'static str {
        match self {
            Self::Plan => "S13_NATIVE_PLAN",
            Self::Io => "S13_NATIVE_IO",
            Self::Owner => "S13_NATIVE_OWNER",
            Self::Proof => "S13_NATIVE_ARRANGEMENT",
            Self::History => "S13_NATIVE_HISTORY",
            Self::Archive => "S13_NATIVE_ARCHIVE",
            Self::Authority => "S13_NATIVE_AUTHORITY",
            Self::Native => "S13_NATIVE_STATE",
            Self::CommandId => "S13_NATIVE_COMMAND_ID",
            Self::Command => "S13_NATIVE_COMMAND",
            Self::Reopen => "S13_NATIVE_REOPEN",
            Self::Barrier => "S13_NATIVE_BARRIER",
            Self::Outcome => "S13_NATIVE_OUTCOME",
        }
    }
}
fn need(ok: bool, failure: Failure) -> Result<()> {
    if ok { Ok(()) } else { Err(failure) }
}
fn valid_command_id(text: &str) -> bool {
    // Match the Receive IPC/local_id contract before owner discovery or FENCE.
    text.len() == 32
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn command_error_class(error: ActorError) -> u8 {
    match error {
        ActorError::Ipc => 1,
        ActorError::Thread => 2,
        ActorError::Backend | ActorError::BackendAt { .. } => 3,
        ActorError::Worker => 4,
        ActorError::Panic => 5,
        ActorError::Counter => 6,
    }
}
fn authority_stage_class(stage: FailureStage) -> u8 {
    match stage {
        FailureStage::Current => 1,
        FailureStage::Publish => 2,
        FailureStage::BeforeMaterialize => 3,
        FailureStage::AfterMaterialize => 4,
        FailureStage::Activate => 5,
        FailureStage::Open => 6,
    }
}
fn authority_error_class(error: AuthorityError) -> u8 {
    match error {
        AuthorityError::Unavailable => 1,
        AuthorityError::Guarded => 2,
        AuthorityError::Stale => 3,
        AuthorityError::Fork => 4,
        AuthorityError::Protocol => 5,
        AuthorityError::Permissions => 6,
        AuthorityError::Io => 7,
        AuthorityError::UnknownDecision => 8,
        AuthorityError::Historical => 9,
    }
}
fn inside(path: &Path) -> Result<()> {
    let text = path.to_str().ok_or(Failure::Plan)?;
    need(
        path.is_absolute()
            && (path.starts_with(ROOT) || path.starts_with(S20_ROOT) || path.starts_with(S21_ROOT))
            && text.len() <= 1000
            && text
                .split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | "..")),
        Failure::Plan,
    )
}
fn directory(path: &Path) -> Result<()> {
    inside(path)?;
    for ancestor in path.ancestors() {
        let meta = fs::symlink_metadata(ancestor).map_err(|_| Failure::Io)?;
        need(
            meta.is_dir() && !meta.file_type().is_symlink(),
            Failure::Owner,
        )?;
        if (ancestor.starts_with(ROOT)
            || ancestor.starts_with(S20_ROOT)
            || ancestor.starts_with(S21_ROOT))
        {
            need(
                meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o7777 == 0o700,
                Failure::Owner,
            )?;
        }
    }
    Ok(())
}
fn absent(path: &Path) -> Result<()> {
    inside(path)?;
    directory(path.parent().ok_or(Failure::Plan)?)?;
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(Failure::Owner),
    }
}
fn read(path: &Path, cap: usize, private: bool) -> Result<Zeroizing<Vec<u8>>> {
    inside(path)?;
    directory(path.parent().ok_or(Failure::Plan)?)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Failure::Io)?;
    let before = file.metadata().map_err(|_| Failure::Io)?;
    need(
        before.is_file()
            && before.uid() == unsafe { libc::geteuid() }
            && before.len() <= cap as u64
            && if private {
                matches!(before.mode() & 0o7777, 0o600 | 0o400)
            } else {
                matches!(before.mode() & 0o7777, 0o600 | 0o400 | 0o444)
            },
        Failure::Owner,
    )?;
    let mut bytes = Zeroizing::new(Vec::new());
    Read::by_ref(&mut file)
        .take(cap as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::Io)?;
    let after = file.metadata().map_err(|_| Failure::Io)?;
    let named = fs::symlink_metadata(path).map_err(|_| Failure::Io)?;
    need(
        bytes.len() as u64 == before.len()
            && bytes.len() <= cap
            && before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.len() == after.len()
            && before.mtime_nsec() == after.mtime_nsec()
            && before.ctime_nsec() == after.ctime_nsec()
            && before.mtime() == after.mtime()
            && before.ctime() == after.ctime()
            && named.dev() == before.dev()
            && named.ino() == before.ino()
            && !named.file_type().is_symlink(),
        Failure::Owner,
    )?;
    Ok(bytes)
}
fn create(path: &Path, bytes: &[u8]) -> Result<()> {
    absent(path)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Failure::Io)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| Failure::Io)?;
    File::open(path.parent().ok_or(Failure::Plan)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| Failure::Io)
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicInputs {
    api_address: SocketAddr,
    observer: PathBuf,
    #[serde(default)]
    observer_sha256: Option<Id>,
    engine_genesis: PathBuf,
    engine_sha256: Id,
    config_hash: Id,
    profile: PathBuf,
    crypto_lock: PathBuf,
    verification_key: PathBuf,
    cargo_lock: PathBuf,
    blocks: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DetachedPublicInputs {
    trust_request: PathBuf,
    blocks: PathBuf,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum PublicInputPlan {
    Explicit(PublicInputs),
    Detached(DetachedPublicInputs),
}
impl PublicInputPlan {
    fn resolve(&self) -> Result<PublicInputs> {
        let detached = match self {
            Self::Explicit(inputs) => return Ok(inputs.clone()),
            Self::Detached(inputs) => inputs,
        };
        #[derive(Deserialize)]
        struct TrustRequest {
            profile_directory: PathBuf,
            native_helper: PathBuf,
            native_helper_sha256: String,
            engine_genesis: PathBuf,
            engine_genesis_sha256: String,
            config_hash: String,
        }
        let request: TrustRequest =
            serde_json::from_slice(&read(&detached.trust_request, 262144, true)?)
                .map_err(|_| Failure::History)?;
        let id = |value: &str| -> Result<Id> {
            let mut id = [0; 32];
            need(value.len() == 64, Failure::History)?;
            hex::decode_to_slice(value, &mut id).map_err(|_| Failure::History)?;
            Ok(id)
        };
        Ok(PublicInputs {
            api_address: "127.0.0.1:9".parse().map_err(|_| Failure::Plan)?,
            observer: request.native_helper,
            observer_sha256: Some(id(&request.native_helper_sha256)?),
            engine_genesis: request.engine_genesis,
            engine_sha256: id(&request.engine_genesis_sha256)?,
            config_hash: id(&request.config_hash)?,
            profile: request.profile_directory.join("crypto-profile.json"),
            crypto_lock: request.profile_directory.join("crypto-lock.json"),
            verification_key: request.profile_directory.join("verification-key.bin"),
            cargo_lock: request.profile_directory.join("Cargo.lock"),
            blocks: detached.blocks.clone(),
        })
    }
}
impl PublicInputs {
    fn genesis(&self, deadline: Instant) -> Result<Arc<ApplicationGenesis>> {
        need(
            self.api_address.ip().is_loopback() && self.api_address.port() != 0,
            Failure::Plan,
        )?;
        directory(&self.blocks)?;
        inside(&self.engine_genesis)?;
        if let Some(expected) = self.observer_sha256 {
            let mut file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&self.observer)
                .map_err(|_| Failure::History)?;
            let meta = file.metadata().map_err(|_| Failure::History)?;
            need(
                meta.is_file()
                    && meta.uid() == unsafe { libc::geteuid() }
                    && meta.mode() & 0o7777 == 0o500
                    && meta.len() > 0
                    && meta.len() <= 1024 * 1024 * 1024,
                Failure::History,
            )?;
            let mut hash = Sha256::new();
            let mut buffer = [0; 65536];
            loop {
                let n = file.read(&mut buffer).map_err(|_| Failure::History)?;
                if n == 0 {
                    break;
                }
                hash.update(&buffer[..n]);
            }
            let actual: Id = hash.finalize().into();
            need(actual == expected, Failure::History)?;
        }
        let profile = read(&self.profile, 1024 * 1024, false)?;
        let lock = read(&self.crypto_lock, 1024 * 1024, false)?;
        let vk = read(&self.verification_key, 1024 * 1024, false)?;
        let cargo = read(&self.cargo_lock, 4 * 1024 * 1024, false)?;
        let artifacts = cec_crypto::ProfileArtifacts {
            profile: Some(&profile),
            lock: Some(&lock),
            verification_key: Some(&vk),
            cargo_lock: Some(&cargo),
        };
        #[cfg(feature = "pndr-ledger-candidate")]
        if self.engine_genesis.starts_with(S20_ROOT) || self.engine_genesis.starts_with(S21_ROOT) {
            let genesis = ApplicationGenesis::load_pndr_evaluation_with_cancel(
                &self.observer,
                &self.engine_genesis,
                self.engine_sha256,
                self.config_hash,
                artifacts,
                Arc::new(AtomicBool::new(false)),
                deadline,
            )
            .map_err(|_| Failure::History)?;
            need(
                genesis.ledger().descriptor().roster().len() == 4
                    && !genesis.ledger().descriptor().network_admission_allowed(),
                Failure::History,
            )?;
            return Ok(Arc::new(genesis));
        }
        let genesis = ApplicationGenesis::load_with_cancel(
            &self.observer,
            &self.engine_genesis,
            self.engine_sha256,
            self.config_hash,
            artifacts,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .map_err(|_| Failure::History)?;
        need(
            genesis.ledger().descriptor().roster().len() == 4,
            Failure::History,
        )?;
        Ok(Arc::new(genesis))
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerAuthentication {
    helper_file: PathBuf,
    helper_sha256: Id,
    original_file: PathBuf,
    backend_file: PathBuf,
    kit_file: PathBuf,
    output_directory: PathBuf,
}
impl OwnerAuthentication {
    fn open(&self, deadline: Instant) -> Result<Enrollment> {
        directory(&self.output_directory)?;
        for path in [&self.original_file, &self.backend_file, &self.kit_file] {
            inside(path)?;
            directory(path.parent().ok_or(Failure::Plan)?)?;
        }
        let canonical = self.output_directory.join("enrollment");
        let legacy = self.output_directory.join("legacy-kit");
        let scopes = self.output_directory.join("owner-scopes");
        let mut plan = Zeroizing::new(b"PNDRS13Q\x01".to_vec());
        plan.push(2);
        for path in [
            &self.original_file,
            &self.backend_file,
            &self.kit_file,
            &canonical,
            &legacy,
            &scopes,
        ] {
            inside(path)?;
            let text = path.to_str().ok_or(Failure::Plan)?.as_bytes();
            plan.extend(
                u32::try_from(text.len())
                    .map_err(|_| Failure::Plan)?
                    .to_be_bytes(),
            );
            plan.extend(text);
        }
        let plan_path = self.output_directory.join("owner-plan");
        create(&plan_path, &plan)?;
        let stdout_path = self.output_directory.join("owner-stdout");
        let stderr_path = self.output_directory.join("owner-stderr");
        for path in [&canonical, &legacy, &scopes, &stdout_path, &stderr_path] {
            absent(path)?;
        }
        let mut executable = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.helper_file)
            .map_err(|_| Failure::Owner)?;
        let meta = executable.metadata().map_err(|_| Failure::Owner)?;
        need(
            meta.is_file()
                && meta.uid() == unsafe { libc::geteuid() }
                && meta.mode() & 0o7777 == 0o500
                && meta.len() > 0
                && meta.len() < 2 * 1024 * 1024 * 1024,
            Failure::Owner,
        )?;
        let mut hash = Sha256::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = executable.read(&mut buf).map_err(|_| Failure::Owner)?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
        }
        let identity: Id = hash.finalize().into();
        need(identity == self.helper_sha256, Failure::Owner)?;
        let log = |path: &Path| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .map_err(|_| Failure::Io)
        };
        let mut child = Command::new(format!("/proc/self/fd/{}", executable.as_raw_fd()))
            .arg(&plan_path)
            .stdin(Stdio::null())
            .stdout(log(&stdout_path)?)
            .stderr(log(&stderr_path)?)
            .spawn()
            .map_err(|_| Failure::Owner)?;
        let (status, timed_out) = loop {
            match child.try_wait() {
                Ok(Some(status)) => break (status, false),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                _ => {
                    let _ = child.kill();
                    break (child.wait().map_err(|_| Failure::Owner)?, true);
                }
            }
        };
        use std::os::unix::process::ExitStatusExt;
        let success = status.success();
        let mut receipt = b"PNDRS13-NATIVE-OWNER-EXIT\x01".to_vec();
        receipt.extend(status.into_raw().to_be_bytes());
        receipt.push(u8::from(timed_out));
        create(&self.output_directory.join("owner-exit"), &receipt)?;
        need(success && !timed_out, Failure::Owner)?;
        let stdout = read(&stdout_path, 16384, true)?;
        need(
            stdout
                .split(|b| *b == b'\n')
                .any(|line| line == b"S13_ENROLL_OWNER_AUTHENTICATED_CORE_DATA=true"),
            Failure::Owner,
        )?;
        Enrollment::parse(&read(&canonical, 4096, true)?).map_err(|_| Failure::Owner)
    }
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Expectation {
    Initialized,
    Current,
    RefusedUnknownDecision,
    RefusedCurrent,
    RefusedPublish,
    HistoricalAfterMaterialize,
    S20NoteImport,
    S21RotateDelivery,
    S21NoteImport,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerPin {
    path: PathBuf,
    sha256: Id,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    deadline_seconds: u64,
    public: PublicInputPlan,
    owner: OwnerAuthentication,
    directory_floor: Option<PathBuf>,
    directory_floor_out: PathBuf,
    clock_file: PathBuf,
    quarantine: PathBuf,
    public_directory: PathBuf,
    verifier_file: PathBuf,
    verifier_sha256: Id,
    verifier_private_root: PathBuf,
    verifier_seconds: u64,
    coordinator_endpoint: PathBuf,
    command_id: String,
    expectation: Expectation,
    pause_before_command: Option<PathBuf>,
    #[serde(default)]
    nd1_worker: Option<WorkerPin>,
    #[cfg(feature = "pndr-send-candidate")]
    #[serde(default)]
    s21: Option<crate::pndr_s21_lifecycle::Config>,
}
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(count).ok_or(Failure::Proof)?;
        let bytes = self.bytes.get(self.at..end).ok_or(Failure::Proof)?;
        self.at = end;
        Ok(bytes)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn blob(&mut self, maximum: usize) -> Result<&'a [u8]> {
        let count =
            u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Failure::Proof)?) as usize;
        need(count <= maximum, Failure::Proof)?;
        self.take(count)
    }
    fn path(&mut self) -> Result<PathBuf> {
        let path =
            PathBuf::from(std::str::from_utf8(self.blob(1000)?).map_err(|_| Failure::Proof)?);
        inside(&path)?;
        Ok(path)
    }
    fn end(&self) -> Result<()> {
        need(self.at == self.bytes.len(), Failure::Proof)
    }
}
fn coordinator(
    endpoint: &Path,
    operation: u8,
    body: &[u8],
    deadline: Instant,
) -> Result<Zeroizing<Vec<u8>>> {
    inside(endpoint)?;
    // Reuse the maintained transport's private endpoint validation.
    let _checked = UnixTransport::new(endpoint).map_err(|_| Failure::Authority)?;
    let mut stream = UnixStream::connect(endpoint).map_err(|_| Failure::Authority)?;
    let timeout = deadline.saturating_duration_since(Instant::now());
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|_| stream.set_write_timeout(Some(timeout)))
        .map_err(|_| Failure::Authority)?;
    stream
        .write_all(b"PNDR-NATIVE-COORD-v1\n")
        .and_then(|_| stream.write_all(&[operation]))
        .and_then(|_| stream.write_all(&(body.len() as u64).to_be_bytes()))
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.shutdown(Shutdown::Write))
        .map_err(|_| Failure::Authority)?;
    let mut magic = [0; b"PNDR-NATIVE-COORD-RESULT-v1\n".len()];
    stream
        .read_exact(&mut magic)
        .map_err(|_| Failure::Authority)?;
    need(
        &magic == b"PNDR-NATIVE-COORD-RESULT-v1\n",
        Failure::Authority,
    )?;
    let mut status = [0];
    let mut length = [0; 8];
    stream
        .read_exact(&mut status)
        .and_then(|_| stream.read_exact(&mut length))
        .map_err(|_| Failure::Authority)?;
    let length = usize::try_from(u64::from_be_bytes(length)).map_err(|_| Failure::Authority)?;
    need(
        length <= cec_core::pndr_arrangement::MAX_PROOF_BYTES + 4096,
        Failure::Authority,
    )?;
    let mut result = Zeroizing::new(vec![0; length]);
    stream
        .read_exact(&mut result)
        .map_err(|_| Failure::Authority)?;
    let mut tail = [0];
    need(
        stream.read(&mut tail).map_err(|_| Failure::Authority)? == 0 && status[0] == 0,
        Failure::Authority,
    )?;
    Ok(result)
}
fn owner_fence(endpoint: &Path, anchor: &NativeAnchor, deadline: Instant) -> Result<(u64, Id)> {
    let mut body = anchor.native_binding().encode().to_vec();
    body.extend(anchor.arrangement_identity());
    body.extend(anchor.writer_generation().to_be_bytes());
    body.extend(anchor.session());
    body.extend(anchor.publication());
    let raw = coordinator(endpoint, 14, &body, deadline)?;
    let mut reader = Reader { bytes: &raw, at: 0 };
    let statement = Statement::parse_for_capacity(
        reader.blob(anchor.pair().capacity.max_statement())?,
        anchor.pair().capacity,
    )
    .map_err(|_| Failure::Authority)?;
    need(reader.byte()? == 5, Failure::Authority)?;
    let records = [
        reader.blob(243)?,
        reader.blob(243)?,
        reader.blob(243)?,
        reader.blob(243)?,
        reader.blob(243)?,
    ];
    reader.end()?;
    let committed =
        Committed::verify(anchor.pair(), statement, records).map_err(|_| Failure::Authority)?;
    let s = committed.statement();
    let native = anchor.native_binding();
    need(
        s.kind == publication::FENCE
            && s.generation == anchor.writer_generation()
            && s.session == anchor.session()
            && s.native.head == native.head
            && s.native.parent == native.head
            && s.native.private_manifest == native.private_manifest
            && s.native.public_record == native.public_record
            && s.native.archive_digest == native.archive_digest
            && s.native.archive_length == native.archive_length,
        Failure::Authority,
    )?;
    Ok((
        s.generation.checked_add(1).ok_or(Failure::Authority)?,
        s.next_session,
    ))
}
fn context(g: &ApplicationGenesis) -> Context {
    let c = g.ledger().context();
    Context {
        network: c.network,
        config: c.config,
        profile: c.profile,
        genesis: g.ledger().genesis_hash(),
    }
}
fn wallet(original: &Original) -> Id {
    original.0[128..].try_into().expect("fixed original")
}
fn open_recovered(
    plan: &Plan,
    g: &ApplicationGenesis,
    original: &Original,
    authority: Arc<Authority>,
    guarded: bool,
) -> Result<WalletStore> {
    let keyring = plan.quarantine.join("keyring");
    let data = plan.quarantine.join("data");
    // Exercise the actual historical legacy-open bypass boundary after the
    // owned runtime writer has closed, rather than accepting an earlier Busy.
    need(
        matches!(
            OpenedJointHead::open(
                &keyring,
                &data.join("objects"),
                context(g),
                wallet(original)
            ),
            Err(HeadError::Poisoned)
        ),
        Failure::Reopen,
    )?;
    let head = if guarded {
        OpenedJointHead::open_guarded(
            &keyring,
            &data.join("objects"),
            context(g),
            wallet(original),
        )
    } else {
        OpenedJointHead::open_publication(
            &keyring,
            &data.join("objects"),
            context(g),
            wallet(original),
            authority,
        )
    }
    .map_err(|_| Failure::Reopen)?;
    let mut store = WalletStore::open_joint(&data, head).map_err(|_| Failure::Reopen)?;
    store.audit().map_err(|_| Failure::Reopen)?;
    if !guarded {
        store.check_native_writable().map_err(|_| Failure::Reopen)?;
    }
    Ok(store)
}
fn barrier(path: &Path, deadline: Instant) -> Result<()> {
    inside(path)?;
    directory(path.parent().ok_or(Failure::Plan)?)?;
    need(
        path.as_os_str().as_encoded_bytes().len() <= 100,
        Failure::Barrier,
    )?;
    let meta = fs::symlink_metadata(path).map_err(|_| Failure::Barrier)?;
    need(
        meta.file_type().is_socket()
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o7777 == 0o600,
        Failure::Barrier,
    )?;
    let mut stream = UnixStream::connect(path).map_err(|_| Failure::Barrier)?;
    let timeout = deadline.saturating_duration_since(Instant::now());
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|_| stream.set_write_timeout(Some(timeout)))
        .map_err(|_| Failure::Barrier)?;
    stream
        .write_all(b"PNDR-S13-NATIVE-BARRIER-v1\n")
        .and_then(|_| stream.shutdown(Shutdown::Write))
        .map_err(|_| Failure::Barrier)?;
    let mut response = [255; 2];
    need(
        stream.read(&mut response).map_err(|_| Failure::Barrier)? == 1 && response[0] == 0,
        Failure::Barrier,
    )?;
    need(
        stream.read(&mut response).map_err(|_| Failure::Barrier)? == 0,
        Failure::Barrier,
    )
}

#[cfg(feature = "pndr-note-import-candidate")]
fn s20_note_readback(
    store: &mut WalletStore,
    g: &ApplicationGenesis,
    worker: &crate::pndr_envelope::PinnedWorker,
) -> Result<(u64, Zeroizing<Vec<u8>>)> {
    use crate::pndr_envelope::{self, DeliveryGrant, ErrorKind};
    use crate::wallet_store::pndr_import::ImportDisposition;
    use cec_crypto::pndr_nd1::{Context as NoteContext, Purpose};

    let progress = store.pndr_progress().map_err(|_| Failure::Native)?;
    need(
        progress.delivered == 1 && progress.completed == 0,
        Failure::Outcome,
    )?;
    let sequence = progress.delivered;
    need(
        store
            .pndr_delivery_state(sequence)
            .map_err(|_| Failure::Native)?
            .disposition
            == ImportDisposition::Pending,
        Failure::Outcome,
    )?;
    let delivery = store.pndr_delivery(sequence).map_err(|_| Failure::Native)?;
    let reference_frame = delivery.reference.as_ref().ok_or(Failure::Native)?;
    let ring = store.pndr_ring().map_err(|_| Failure::Native)?;
    let domain = g.ledger().context();
    let context_valid = |context: &NoteContext| {
        context.network() == domain.network
            && context.config() == domain.config
            && context.profile() == domain.profile
            && context.genesis() == g.ledger().genesis_hash()
    };
    let mut found = None;
    for row in &ring {
        let context = NoteContext::decode(&row.context).map_err(|_| Failure::Native)?;
        need(context_valid(&context), Failure::Outcome)?;
        if context.purpose() != Purpose::Note {
            continue;
        }
        let Some(seed) = row.seed else { continue };
        let opened = match pndr_envelope::open(
            worker,
            &DeliveryGrant::new(seed, context.clone()),
            &delivery.frame,
            Duration::from_secs(10),
        ) {
            Ok(value) => value,
            Err(error) if error.kind() == ErrorKind::Authentication => continue,
            Err(_) => return Err(Failure::Native),
        };
        let package = opened.package().map_err(|_| Failure::Native)?;
        need(
            package.role == context.role() && package.generation == context.generation(),
            Failure::Outcome,
        )?;
        let mut reference = None;
        for row in &ring {
            let expected = NoteContext::decode(&row.context).map_err(|_| Failure::Native)?;
            if expected.purpose() != Purpose::LaterReference
                || expected.role() != context.role()
                || expected.generation() != context.generation()
            {
                continue;
            }
            need(context_valid(&expected), Failure::Outcome)?;
            let Some(seed) = row.seed else { continue };
            let value = match pndr_envelope::open(
                worker,
                &DeliveryGrant::new(seed, expected.clone()),
                reference_frame,
                Duration::from_secs(10),
            ) {
                Ok(value) => value,
                Err(error) if error.kind() == ErrorKind::Authentication => continue,
                Err(_) => return Err(Failure::Native),
            };
            let decoded = value.reference().map_err(|_| Failure::Native)?;
            need(
                decoded.eid == package.eid && decoded.slot == package.slot,
                Failure::Outcome,
            )?;
            need(reference.is_none(), Failure::Outcome)?;
            reference = Some((expected, value));
        }
        let (reference_context, reference) = reference.ok_or(Failure::Native)?;
        need(found.is_none(), Failure::Outcome)?;
        let mut raw = Zeroizing::new(b"PNDRS20-ND1-READBACK\x01".to_vec());
        let note_context_bytes = context.encode();
        let reference_context_bytes = reference_context.encode();
        for bytes in [
            note_context_bytes.as_slice(),
            reference_context_bytes.as_slice(),
            opened.plaintext(),
            reference.plaintext(),
            delivery.frame.as_slice(),
            reference_frame.as_slice(),
        ] {
            raw.extend(
                u32::try_from(bytes.len())
                    .map_err(|_| Failure::Native)?
                    .to_be_bytes(),
            );
            raw.extend(bytes);
        }
        found = Some(raw);
    }
    Ok((sequence, found.ok_or(Failure::Native)?))
}

#[cfg(feature = "pndr-note-import-candidate")]
fn s20_note_observation(
    plan: &Plan,
    g: &ApplicationGenesis,
    original: &Original,
    authority: Arc<Authority>,
    store: WalletStore,
    mut view: VerifiedIncremental,
    import: bool,
) -> Result<()> {
    use crate::wallet_store::pndr_import::ImportDisposition;
    need(
        plan.owner.original_file.starts_with(S20_ROOT)
            || plan.owner.original_file.starts_with(S21_ROOT),
        Failure::Plan,
    )?;
    let pin = plan.nd1_worker.as_ref().ok_or(Failure::Plan)?;
    let worker = crate::pndr_envelope::PinnedWorker::pin(&pin.path, pin.sha256)
        .map_err(|_| Failure::Native)?;
    let mut wallet = WalletV2::from_store(store);
    #[cfg(feature = "pndr-send-candidate")]
    if let Some(config) = &plan.s21 {
        need(
            plan.owner.original_file.starts_with(S21_ROOT),
            Failure::Plan,
        )?;
        let now = u64::from_be_bytes(
            read(&plan.clock_file, 8, true)?
                .as_slice()
                .try_into()
                .map_err(|_| Failure::Plan)?,
        );
        crate::pndr_s21_lifecycle::verify_protected_contact(
            &mut wallet,
            g,
            config,
            now,
            if matches!(plan.expectation, Expectation::S21NoteImport) {
                2
            } else {
                1
            },
        )
        .map_err(|_| Failure::Native)?;
    }
    let before =
        pndr_recovery::selected_native_data(&mut wallet.store).map_err(|_| Failure::Native)?;
    let (sequence, readback) = s20_note_readback(&mut wallet.store, g, &worker)?;
    let prepared = wallet
        .pndr_prepare(&mut view, sequence, &worker, &g.crypto())
        .map_err(|_| Failure::Native)?;
    need(
        prepared.disposition() == ImportDisposition::Imported,
        Failure::Outcome,
    )?;
    // Prepare authenticates native ownership and accepted history, but does not
    // publish the note. Initialization deliberately retains Pending state.
    let rotation = matches!(plan.expectation, Expectation::S21RotateDelivery);
    if rotation {
        drop(prepared);
        #[cfg(feature = "pndr-send-candidate")]
        {
            let config = plan.s21.as_ref().ok_or(Failure::Plan)?;
            let now = u64::from_be_bytes(
                read(&plan.clock_file, 8, true)?
                    .as_slice()
                    .try_into()
                    .map_err(|_| Failure::Plan)?,
            );
            crate::pndr_s21_lifecycle::rotate(&mut wallet, &mut view, g, config, now).map_err(
                |class| {
                    eprintln!("{class}");
                    Failure::Native
                },
            )?;
        }
        #[cfg(not(feature = "pndr-send-candidate"))]
        return Err(Failure::Plan);
    } else if import {
        need(
            wallet.pndr_commit(prepared).map_err(|_| Failure::Native)?
                == ImportDisposition::Imported,
            Failure::Outcome,
        )?;
        wallet
            .refresh_view(&mut view)
            .map_err(|_| Failure::Native)?;
        let state = wallet
            .store
            .pndr_delivery_state(sequence)
            .map_err(|_| Failure::Native)?;
        need(
            state.disposition == ImportDisposition::Imported,
            Failure::Outcome,
        )?;
        wallet
            .pndr_eligible(&mut view, state.nullifier.ok_or(Failure::Native)?)
            .map_err(|_| Failure::Native)?;
    } else {
        drop(prepared);
    }
    create(
        &plan.owner.output_directory.join("s20-note-readback"),
        &readback,
    )?;
    wallet.store.audit().map_err(|_| Failure::Native)?;
    let after =
        pndr_recovery::selected_native_data(&mut wallet.store).map_err(|_| Failure::Native)?;
    need(
        if import || rotation {
            !before.same(&after)
        } else {
            before.same(&after)
        },
        Failure::Outcome,
    )?;
    drop((view, wallet));
    let mut reopened = open_recovered(plan, g, original, authority, false)?;
    let actual = pndr_recovery::selected_native_data(&mut reopened).map_err(|_| Failure::Reopen)?;
    need(actual.same(&after), Failure::Reopen)?;
    let state = reopened
        .pndr_delivery_state(sequence)
        .map_err(|_| Failure::Reopen)?;
    need(
        state.disposition
            == if import {
                ImportDisposition::Imported
            } else {
                ImportDisposition::Pending
            },
        Failure::Reopen,
    )?;
    #[cfg(feature = "pndr-send-candidate")]
    if let Some(config) = &plan.s21 {
        let now = u64::from_be_bytes(
            read(&plan.clock_file, 8, true)?
                .as_slice()
                .try_into()
                .map_err(|_| Failure::Plan)?,
        );
        let mut wallet = WalletV2::from_store(reopened);
        crate::pndr_s21_lifecycle::verify_protected_contact(
            &mut wallet,
            g,
            config,
            now,
            if import || rotation { 2 } else { 1 },
        )
        .map_err(|_| Failure::Reopen)?;
        reopened = wallet.store;
        let unchanged =
            pndr_recovery::selected_native_data(&mut reopened).map_err(|_| Failure::Reopen)?;
        need(unchanged.same(&after), Failure::Reopen)?;
    }
    if import {
        let mut view = VerifiedIncremental::restore(
            g,
            reopened.joint_head().map_err(|_| Failure::Reopen)?,
            &plan.public_directory,
        )
        .map_err(|_| Failure::History)?;
        let mut wallet = WalletV2::from_store(reopened);
        wallet
            .pndr_eligible(&mut view, state.nullifier.ok_or(Failure::Reopen)?)
            .map_err(|_| Failure::Reopen)?;
        if matches!(plan.expectation, Expectation::S21NoteImport) {
            let delivery = wallet
                .store
                .pndr_delivery(sequence)
                .map_err(|_| Failure::Native)?;
            let duplicate = wallet
                .pndr_intake(
                    &mut view,
                    &delivery.cursor,
                    &delivery.frame,
                    delivery.reference.as_deref(),
                    &worker,
                )
                .map_err(|_| Failure::Native)?;
            need(duplicate == sequence, Failure::Outcome)?;
            let duplicate_plan = wallet
                .pndr_prepare(&mut view, duplicate, &worker, &g.crypto())
                .map_err(|_| Failure::Native)?;
            need(
                wallet
                    .pndr_commit(duplicate_plan)
                    .map_err(|_| Failure::Native)?
                    == ImportDisposition::Imported,
                Failure::Outcome,
            )?;
            wallet
                .refresh_view(&mut view)
                .map_err(|_| Failure::Native)?;
            let duplicate_state = pndr_recovery::selected_native_data(&mut wallet.store)
                .map_err(|_| Failure::Native)?;
            need(
                duplicate_state.same(&after)
                    && wallet
                        .store
                        .pndr_progress()
                        .map_err(|_| Failure::Native)?
                        .completed
                        == 1
                    && wallet
                        .store
                        .inspection_notes_and_locks()
                        .map_err(|_| Failure::Native)?
                        .0
                        .len()
                        == 1,
                Failure::Outcome,
            )?;
            println!("S21_NATIVE_DUPLICATE_NO_CREDIT=true");
            println!("S21_NATIVE_ND1_IMPORT_REOPEN=true");
        } else {
            println!("S20_NATIVE_ND1_IMPORT_REOPEN=true");
        }
    } else if rotation {
        println!("S21_NATIVE_ROTATION_REOPEN=true");
    } else {
        println!("S13_NATIVE_INITIALIZED=true");
    }
    println!("S13_NATIVE_EXTERNAL_SUBMISSIONS=0");
    Ok(())
}
fn worker() -> Result<()> {
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take(65537)
        .read_to_end(&mut raw)
        .map_err(|_| Failure::Plan)?;
    need(raw.len() <= 65536, Failure::Plan)?;
    let plan: Plan = serde_json::from_slice(&raw).map_err(|_| Failure::Plan)?;
    need(
        plan.schema == "cec-pndr-s13-native-plan-v1"
            && (30..=1800).contains(&plan.deadline_seconds),
        Failure::Plan,
    )?;
    need(valid_command_id(&plan.command_id), Failure::CommandId)?;
    #[cfg(feature = "pndr-send-candidate")]
    {
        if matches!(
            plan.expectation,
            Expectation::S21RotateDelivery | Expectation::S21NoteImport
        ) {
            need(
                plan.s21.is_some() && plan.nd1_worker.is_some(),
                Failure::Plan,
            )?;
        }
        if let Some(config) = &plan.s21 {
            need(
                plan.owner.original_file.starts_with(S21_ROOT),
                Failure::Plan,
            )?;
            if matches!(plan.expectation, Expectation::S21RotateDelivery) {
                let issuer = config.issuer_file.as_ref().ok_or(Failure::Plan)?;
                inside(issuer)?;
                need(issuer.starts_with(S21_ROOT), Failure::Plan)?;
                directory(issuer.parent().ok_or(Failure::Plan)?)?;
                need(
                    config.fixture_worker.is_some()
                        && config.seal_worker.is_some()
                        && config.rotation_until.is_some(),
                    Failure::Plan,
                )?;
            } else {
                // Fresh restoration accepts original enrollment and ordinary
                // protected recovery only. Issuer/updated-secret paths are not
                // even meaningful fields for this process role.
                need(
                    config.issuer_file.is_none()
                        && config.fixture_worker.is_none()
                        && config.seal_worker.is_none()
                        && config.rotation_until.is_none(),
                    Failure::Plan,
                )?;
            }
        }
    }

    let deadline = Instant::now() + Duration::from_secs(plan.deadline_seconds);
    let public = plan.public.resolve()?;
    absent(&plan.quarantine)?;
    absent(&plan.public_directory)?;
    let enrollment = plan.owner.open(deadline)?;
    let mut trust = match &plan.directory_floor {
        Some(path) => DirectoryTrust::from_retained(
            enrollment.network,
            enrollment.directory_key,
            &read(path, 128 * 1024, false)?,
        ),
        None => DirectoryTrust::new(enrollment.network, enrollment.directory_key),
    }
    .map_err(|_| Failure::Proof)?;
    // This is the same declared finite logical clock read by the four lab
    // services, not a wall-clock freshness or global-latest assertion.
    let now = u64::from_be_bytes(
        read(&plan.clock_file, 8, true)?
            .as_slice()
            .try_into()
            .map_err(|_| Failure::Plan)?,
    );
    if matches!(plan.expectation, Expectation::RefusedUnknownDecision) {
        // DISCOVER carries authenticated DATA even when a prepared decision is
        // unresolved. Do not restore an archive or request an owner FENCE first:
        // the production native constructor must itself reject this anchor.
        let raw = coordinator(&plan.coordinator_endpoint, 11, &[], deadline)?;
        let proof = AnchorProof::parse(&raw).map_err(|_| Failure::Proof)?;
        let anchor = proof
            .verify(&enrollment, &mut trust, now)
            .map_err(|_| Failure::Proof)?;
        directory(&plan.verifier_private_root)?;
        let verifier = Arc::new(
            Verifier::pin(
                &plan.verifier_file,
                plan.verifier_sha256,
                &plan.verifier_private_root,
                plan.verifier_seconds,
            )
            .map_err(|_| Failure::Authority)?,
        );
        let transport = Arc::new(
            UnixTransport::new_for_capacity(&plan.coordinator_endpoint, anchor.pair().capacity)
                .map_err(|_| Failure::Authority)?,
        );
        let floors = anchor.floors().map(|floor| Floor {
            revision: floor.revision,
            cut: floor.cut,
        });
        let generation = anchor
            .writer_generation()
            .checked_add(1)
            .ok_or(Failure::Authority)?;
        // This prospective session is constructor input DATA, never an owner
        // credential or a substitute for a real signed RECOVERY FENCE.
        let mut session = anchor.session();
        session[0] ^= 1;
        if session == [0; 32] {
            session[1] = 1;
        }
        need(
            matches!(
                Authority::connect_successor(
                    anchor, generation, session, floors, transport, verifier,
                ),
                Err(AuthorityError::UnknownDecision)
            ),
            Failure::Outcome,
        )?;
        println!("S13_NATIVE_EXPECTED_BOUNDARY_REFUSAL=true");
        return Ok(());
    }
    // Discover only through the coordinator authenticated by the original kit.
    // No parent-selected latest proof, root, archive or route is accepted.
    let restored = coordinator(&plan.coordinator_endpoint, 13, &[], deadline)?;
    let mut reader = Reader {
        bytes: &restored,
        at: 0,
    };
    need(
        reader.take(b"PNDRS13D\x01".len())? == b"PNDRS13D\x01",
        Failure::Proof,
    )?;
    let proof = AnchorProof::parse(reader.blob(cec_core::pndr_arrangement::MAX_PROOF_BYTES)?)
        .map_err(|_| Failure::Proof)?;
    let archive_file = reader.path()?;
    let descriptor_file = reader.path()?;
    let _owner_data = reader.path()?;
    reader.end()?;
    let anchor = proof
        .verify(&enrollment, &mut trust, now)
        .map_err(|_| Failure::Proof)?;
    anchor.activation_state().map_err(|_| Failure::Proof)?;
    create(
        &plan.directory_floor_out,
        trust.retained_bytes().ok_or(Failure::Proof)?,
    )?;
    let original = Original(*anchor.original());
    let descriptor = read(&descriptor_file, 4096, true)?;
    let guarded = pndr_recovery::import_successor_joint(
        &anchor,
        &descriptor,
        &archive_file,
        &plan.quarantine,
        None,
    )
    .map_err(|_| Failure::Archive)?;
    let g = public.genesis(deadline)?;
    let bound = guarded
        .verify_history(
            &g,
            &plan.public_directory,
            &public.observer,
            &public.engine_genesis,
            &public.blocks,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .map_err(|_| Failure::History)?;
    // The genuine opaque public-history result remains in `bound` in this
    // process. No serialized Boolean, digest, or maintenance permission can
    // replace it when native activation later consumes into_authorized.
    let (generation, session) = owner_fence(&plan.coordinator_endpoint, &anchor, deadline)?;
    directory(&plan.verifier_private_root)?;
    let verifier = Arc::new(
        Verifier::pin(
            &plan.verifier_file,
            plan.verifier_sha256,
            &plan.verifier_private_root,
            plan.verifier_seconds,
        )
        .map_err(|_| Failure::Authority)?,
    );
    let floors = [Floor::genesis(anchor.pair()).map_err(|_| Failure::Authority)?; 2];
    let transport = Arc::new(
        UnixTransport::new_for_capacity(&plan.coordinator_endpoint, anchor.pair().capacity)
            .map_err(|_| Failure::Authority)?,
    );
    let authority = Arc::new(
        Authority::connect_successor(anchor, generation, session, floors, transport, verifier)
            .map_err(|_| Failure::Authority)?,
    );
    let (mut store, view) = bound
        .into_authorized(authority.clone(), &g, &plan.public_directory)
        .map_err(|_| Failure::Authority)?;
    let before = pndr_recovery::selected_native_data(&mut store).map_err(|_| Failure::Native)?;
    if matches!(
        plan.expectation,
        Expectation::S20NoteImport | Expectation::S21RotateDelivery | Expectation::S21NoteImport
    ) || (matches!(plan.expectation, Expectation::Initialized) && plan.nd1_worker.is_some())
    {
        #[cfg(feature = "pndr-note-import-candidate")]
        return s20_note_observation(
            &plan,
            &g,
            &original,
            authority,
            store,
            view,
            matches!(
                plan.expectation,
                Expectation::S20NoteImport | Expectation::S21NoteImport
            ),
        );
        #[cfg(not(feature = "pndr-note-import-candidate"))]
        return Err(Failure::Plan);
    }
    if matches!(plan.expectation, Expectation::Initialized) {
        drop(view);
        drop(store);
        let mut reopened = open_recovered(&plan, &g, &original, authority, false)?;
        let actual =
            pndr_recovery::selected_native_data(&mut reopened).map_err(|_| Failure::Reopen)?;
        need(before.same(&actual), Failure::Reopen)?;
        let _view = VerifiedIncremental::restore(
            &g,
            reopened.joint_head().map_err(|_| Failure::Reopen)?,
            &plan.public_directory,
        )
        .map_err(|_| Failure::History)?;
        println!("S13_NATIVE_INITIALIZED=true");
        return Ok(());
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    need(remaining >= Duration::from_secs(1), Failure::Plan)?;
    let mut backend = RuntimeBackend::new(
        WalletV2::from_store(store),
        view,
        RuntimeBackendConfig {
            private_network: None,
            endpoints: vec![public.api_address],
            rpc_timeout: Duration::from_secs(30),
            job_timeout: remaining,
            max_response: 64 * 1024 * 1024,
            max_sync_blocks: runtime_history::MAX_TURN,
            genesis: g.clone(),
            observer: public.observer.clone(),
            engine_genesis: public.engine_genesis.clone(),
            block_cache: public.blocks.clone(),
            public_pages: plan.public_directory.clone(),
        },
        g.crypto(),
    )
    .map_err(|_| Failure::Native)?;
    let (before, before_receiver) = {
        let (wallet, _) = backend.protected_fixture_wallet_view();
        (
            pndr_recovery::selected_native_data(&mut wallet.store).map_err(|_| Failure::Native)?,
            wallet
                .store
                .metadata()
                .map_err(|_| Failure::Native)?
                .next_receiver,
        )
    };
    if let Some(path) = &plan.pause_before_command {
        barrier(path, deadline)?;
    }
    let diagnostic = authority
        .diagnostic_position()
        .map_err(|_| Failure::Authority)?;
    let result = backend.execute(RuntimeRequest {
        schema: "cec-wallet-runtime-ipc-v1".into(),
        command: TypedRuntimeCommand::Receive {
            command_id: plan.command_id.clone(),
        },
    });
    let submissions = backend.protected_fixture_submission_count();
    if submissions != 0 {
        eprintln!("S13_NATIVE_SUBMISSION_COUNT_MISMATCH=true");
    }
    need(submissions == 0, Failure::Outcome)?;
    match plan.expectation {
        Expectation::Current => {
            let response = match result {
                Ok(response) => response,
                Err(error) => {
                    // Only finite public classes escape this private process.
                    // Diagnostics inspect the failed boundary without transport
                    // calls or changing the original command result.
                    eprintln!(
                        "S13_NATIVE_COMMAND_ACTOR_CLASS={}",
                        command_error_class(error)
                    );
                    match authority.diagnostic_failure_since(diagnostic) {
                        Ok(Some(failure)) => {
                            eprintln!(
                                "S13_NATIVE_COMMAND_AUTHORITY_STAGE={}",
                                authority_stage_class(failure.stage())
                            );
                            eprintln!(
                                "S13_NATIVE_COMMAND_AUTHORITY_CLASS={}",
                                authority_error_class(failure.error())
                            );
                        }
                        Ok(None) => eprintln!("S13_NATIVE_COMMAND_AUTHORITY_RECEIPT=0"),
                        Err(_) => eprintln!("S13_NATIVE_COMMAND_AUTHORITY_RECEIPT=2"),
                    }
                    return Err(Failure::Command);
                }
            };
            if response.status == ResponseStatus::Refused {
                eprintln!("S13_NATIVE_COMMAND_ACTOR_CLASS=7");
            }
            need(response.status != ResponseStatus::Refused, Failure::Command)?;
            let (wallet, _) = backend.protected_fixture_wallet_view();
            wallet.store.audit().map_err(|_| Failure::Native)?;
            let after = pndr_recovery::selected_native_data(&mut wallet.store)
                .map_err(|_| Failure::Native)?;
            let receiver = wallet
                .store
                .metadata()
                .map_err(|_| Failure::Native)?
                .next_receiver;
            need(
                !before.same(&after)
                    && after.generation > before.generation
                    && receiver != before_receiver,
                Failure::Outcome,
            )?;
            drop(backend);
            let mut reopened = open_recovered(&plan, &g, &original, authority.clone(), false)?;
            let actual =
                pndr_recovery::selected_native_data(&mut reopened).map_err(|_| Failure::Reopen)?;
            need(
                actual.same(&after)
                    && reopened
                        .metadata()
                        .map_err(|_| Failure::Reopen)?
                        .next_receiver
                        == receiver,
                Failure::Reopen,
            )?;
            let _view = VerifiedIncremental::restore(
                &g,
                reopened.joint_head().map_err(|_| Failure::Reopen)?,
                &plan.public_directory,
            )
            .map_err(|_| Failure::History)?;
            println!("S13_NATIVE_CURRENT_MUTATION_REOPEN=true");
        }
        expectation => {
            match &result {
                Err(error) => eprintln!(
                    "S13_NATIVE_NEGATIVE_ACTOR_CLASS={}",
                    command_error_class(*error)
                ),
                Ok(response) if response.status == ResponseStatus::Refused => {
                    eprintln!("S13_NATIVE_NEGATIVE_UNEXPECTED_REFUSED=true");
                }
                Ok(_) => eprintln!("S13_NATIVE_NEGATIVE_UNEXPECTED_SUCCESS=true"),
            }
            if !matches!(result, Err(ActorError::Backend)) {
                eprintln!("S13_NATIVE_NEGATIVE_ACTOR_MISMATCH=true");
            }
            need(matches!(result, Err(ActorError::Backend)), Failure::Outcome)?;
            let failure = authority
                .diagnostic_failure_since(diagnostic)
                .map_err(|_| {
                    eprintln!("S13_NATIVE_NEGATIVE_DIAGNOSTIC_AMBIGUOUS=true");
                    Failure::Outcome
                })?
                .ok_or_else(|| {
                    eprintln!("S13_NATIVE_NEGATIVE_DIAGNOSTIC_MISSING=true");
                    Failure::Outcome
                })?;
            eprintln!(
                "S13_NATIVE_NEGATIVE_AUTHORITY_STAGE={}",
                authority_stage_class(failure.stage())
            );
            eprintln!(
                "S13_NATIVE_NEGATIVE_AUTHORITY_CLASS={}",
                authority_error_class(failure.error())
            );
            let correct = match expectation {
                Expectation::RefusedCurrent => {
                    failure.stage() == FailureStage::Current
                        && failure.error() == AuthorityError::Stale
                }
                Expectation::RefusedPublish => {
                    failure.stage() == FailureStage::Publish
                        && failure.error() == AuthorityError::Fork
                }
                Expectation::HistoricalAfterMaterialize => {
                    failure.stage() == FailureStage::AfterMaterialize
                        && failure.error() == AuthorityError::Historical
                }
                Expectation::Current
                | Expectation::Initialized
                | Expectation::RefusedUnknownDecision
                | Expectation::S20NoteImport
                | Expectation::S21RotateDelivery
                | Expectation::S21NoteImport => false,
            };
            if !correct {
                let expected = match expectation {
                    Expectation::RefusedCurrent => Some((1, 3)),
                    Expectation::RefusedPublish => Some((2, 4)),
                    Expectation::HistoricalAfterMaterialize => Some((4, 9)),
                    _ => None,
                };
                match expected {
                    Some((stage, error)) => {
                        if authority_stage_class(failure.stage()) != stage {
                            eprintln!("S13_NATIVE_NEGATIVE_EXPECTED_STAGE_MISMATCH=true");
                        }
                        if authority_error_class(failure.error()) != error {
                            eprintln!("S13_NATIVE_NEGATIVE_EXPECTED_AUTHORITY_MISMATCH=true");
                        }
                    }
                    None => eprintln!("S13_NATIVE_NEGATIVE_UNEXPECTED_EXPECTATION=true"),
                }
            }
            need(correct, Failure::Outcome)?;
            drop(backend);
            let mut reopened = open_recovered(&plan, &g, &original, authority, true)?;
            let actual =
                pndr_recovery::selected_native_data(&mut reopened).map_err(|_| Failure::Reopen)?;
            match expectation {
                Expectation::HistoricalAfterMaterialize => {
                    let candidate = failure.candidate().ok_or_else(|| {
                        eprintln!("S13_NATIVE_NEGATIVE_COMMITTED_CANDIDATE_MISSING=true");
                        Failure::Outcome
                    })?;
                    if Sha256::digest(&actual.head).as_slice() != candidate.head
                        || before.same(&actual)
                    {
                        eprintln!("S13_NATIVE_NEGATIVE_RETAINED_STATE_MISMATCH=true");
                    }
                    need(
                        Sha256::digest(&actual.head).as_slice() == candidate.head
                            && !before.same(&actual),
                        Failure::Outcome,
                    )?;
                }
                _ => {
                    if !before.same(&actual) {
                        eprintln!("S13_NATIVE_NEGATIVE_RETAINED_STATE_MISMATCH=true");
                    }
                    need(before.same(&actual), Failure::Outcome)?;
                }
            }
            println!("S13_NATIVE_EXPECTED_BOUNDARY_REFUSAL=true");
        }
    }
    println!("S13_NATIVE_EXTERNAL_SUBMISSIONS=0");
    Ok(())
}
#[test]
fn command_id_matches_receive_contract() {
    assert!(valid_command_id("0123456789abcdef0123456789abcdef"));
    for invalid in [
        "s13-receive-n1",
        "0123456789abcdef0123456789abcde",
        "0123456789abcdef0123456789abcdef0",
        "0123456789abcdef0123456789abcdeF",
        "0123456789abcdef0123456789abcdeg",
    ] {
        assert!(!valid_command_id(invalid));
    }
}
#[test]
#[ignore = "explicit S13 native process plan on stdin and reviewed live services required"]
fn native_successor_driver() {
    // A dependency panic may contain private values. Install this process-local
    // fixed hook before parsing or opening any input, including nested helpers.
    std::panic::set_hook(Box::new(|_| eprintln!("S13_NATIVE_PANIC")));
    match std::panic::catch_unwind(worker) {
        Ok(Ok(())) => (),
        Ok(Err(failure)) => {
            eprintln!("{}", failure.label());
            panic!("{}", failure.label());
        }
        Err(_) => panic!("S13_NATIVE_PANIC"),
    }
}
