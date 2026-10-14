//! Explicit S12h native lifecycle process adapter. This test target operates
//! the actual WalletV2/RuntimeBackend and native publication interfaces. The
//! controller supplies original owner-authenticated DATA, genuine public history
//! and IPC instrumentation; no snapshot projection or currentness flag is input.
use crate::{
    Id, WalletError,
    cli::Config,
    runtime_actor::{ActorError, Apply, Backend, DeferReason, Pool, WorkJob, WorkerResult},
    runtime_backend::{RuntimeBackend, RuntimeBackendConfig},
    runtime_history,
    runtime_ipc::{CommandProgress, ResponseStatus, RuntimeRequest, TypedRuntimeCommand},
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
    pndr_publication::{Authority, Error as AuthorityError, Floor},
    pndr_transport::UnixTransport,
};
use cec_core::pndr_publication::Pair;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::{Shutdown, SocketAddr},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
const ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S12h/attempt-01";
type Result<T> = std::result::Result<T, Failure>;
#[derive(Clone, Copy)]
enum Failure {
    Plan,
    Owner,
    Io,
    Original,
    History,
    Archive,
    Compatibility,
    Keys,
    Authority,
    Guard,
    Native,
    Command,
    Proof,
    Barrier,
    UnexpectedDenial,
    CurrentControl,
    HeadIo,
    HeadPermissions,
    HeadBusy,
    HeadCodec,
    HeadLimit,
    HeadForeign,
    HeadStale,
    HeadCorrupt,
    HeadMigration,
    HeadPoisoned,
    HeadUnsupported,
}
impl Failure {
    fn label(self) -> &'static str {
        match self {
            Self::Plan => "PNDR_INTEGRATION_PLAN",
            Self::Owner => "PNDR_INTEGRATION_OWNER",
            Self::Io => "PNDR_INTEGRATION_IO",
            Self::Original => "PNDR_INTEGRATION_ORIGINAL",
            Self::History => "PNDR_INTEGRATION_HISTORY",
            Self::Archive => "PNDR_INTEGRATION_ARCHIVE",
            Self::Compatibility => "PNDR_INTEGRATION_COMPATIBILITY",
            Self::Keys => "PNDR_INTEGRATION_KEYS",
            Self::Authority => "PNDR_INTEGRATION_AUTHORITY",
            Self::Guard => "PNDR_INTEGRATION_GUARD",
            Self::Native => "PNDR_INTEGRATION_NATIVE",
            Self::Command => "PNDR_INTEGRATION_COMMAND",
            Self::Proof => "PNDR_INTEGRATION_PROOF",
            Self::Barrier => "PNDR_INTEGRATION_BARRIER",
            Self::UnexpectedDenial => "PNDR_INTEGRATION_UNEXPECTED_DENIAL",
            Self::CurrentControl => "PNDR_INTEGRATION_CURRENT_CONTROL",
            Self::HeadIo => "PNDR_INTEGRATION_HEAD_IO",
            Self::HeadPermissions => "PNDR_INTEGRATION_HEAD_PERMISSIONS",
            Self::HeadBusy => "PNDR_INTEGRATION_HEAD_BUSY",
            Self::HeadCodec => "PNDR_INTEGRATION_HEAD_CODEC",
            Self::HeadLimit => "PNDR_INTEGRATION_HEAD_LIMIT",
            Self::HeadForeign => "PNDR_INTEGRATION_HEAD_FOREIGN",
            Self::HeadStale => "PNDR_INTEGRATION_HEAD_STALE",
            Self::HeadCorrupt => "PNDR_INTEGRATION_HEAD_CORRUPT",
            Self::HeadMigration => "PNDR_INTEGRATION_HEAD_MIGRATION",
            Self::HeadPoisoned => "PNDR_INTEGRATION_HEAD_POISONED",
            Self::HeadUnsupported => "PNDR_INTEGRATION_HEAD_UNSUPPORTED",
        }
    }
}
fn head_failure(error: HeadError) -> Failure {
    match error {
        HeadError::Io => Failure::HeadIo,
        HeadError::Permissions => Failure::HeadPermissions,
        HeadError::Busy => Failure::HeadBusy,
        HeadError::Codec => Failure::HeadCodec,
        HeadError::Limit => Failure::HeadLimit,
        HeadError::Foreign => Failure::HeadForeign,
        HeadError::Stale => Failure::HeadStale,
        HeadError::Corrupt => Failure::HeadCorrupt,
        HeadError::MigrationRequired => Failure::HeadMigration,
        HeadError::Poisoned => Failure::HeadPoisoned,
        HeadError::Unsupported => Failure::HeadUnsupported,
    }
}
fn need(value: bool, failure: Failure) -> Result<()> {
    if value { Ok(()) } else { Err(failure) }
}
fn within(path: &Path) -> Result<()> {
    need(
        path.is_absolute()
            && path.starts_with(ROOT)
            && path.components().all(|p| {
                matches!(
                    p,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )
            }),
        Failure::Owner,
    )
}
fn directory(path: &Path) -> Result<()> {
    within(path)?;
    let m = fs::symlink_metadata(path).map_err(|_| Failure::Owner)?;
    need(
        m.is_dir()
            && !m.file_type().is_symlink()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o7777 == 0o700
            && path.canonicalize().map_err(|_| Failure::Owner)? == path,
        Failure::Owner,
    )
}
fn read_private(path: &Path, cap: usize) -> Result<Zeroizing<Vec<u8>>> {
    within(path)?;
    directory(path.parent().ok_or(Failure::Owner)?)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Failure::Io)?;
    let m = file.metadata().map_err(|_| Failure::Io)?;
    need(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && matches!(m.mode() & 0o7777, 0o600 | 0o400)
            && m.len() <= cap as u64,
        Failure::Owner,
    )?;
    let mut raw = Zeroizing::new(Vec::new());
    Read::by_ref(&mut file)
        .take(cap as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Failure::Io)?;
    need(raw.len() <= cap, Failure::Owner)?;
    Ok(raw)
}
fn absent(path: &Path) -> Result<()> {
    within(path)?;
    directory(path.parent().ok_or(Failure::Owner)?)?;
    need(
        matches!(fs::symlink_metadata(path),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
        Failure::Owner,
    )
}
fn write_private(path: &Path, raw: &[u8]) -> Result<()> {
    absent(path)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Failure::Io)?;
    file.write_all(raw)
        .and_then(|_| file.sync_all())
        .map_err(|_| Failure::Io)?;
    File::open(path.parent().ok_or(Failure::Owner)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| Failure::Io)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicInputs {
    api_address: SocketAddr,
    observer: PathBuf,
    engine_genesis: PathBuf,
    engine_sha256: Id,
    config_hash: Id,
    profile: PathBuf,
    crypto_lock: PathBuf,
    verification_key: PathBuf,
    cargo_lock: PathBuf,
    blocks: PathBuf,
}
impl PublicInputs {
    fn genesis(&self, deadline: Instant) -> Result<Arc<ApplicationGenesis>> {
        need(
            self.api_address.ip().is_loopback() && self.api_address.port() != 0,
            Failure::Plan,
        )?;
        directory(&self.blocks)?;
        let read = |p: &Path, cap: u64| -> Result<Vec<u8>> {
            need(p.is_absolute(), Failure::Plan)?;
            let mut f = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(p)
                .map_err(|_| Failure::Io)?;
            need(
                f.metadata().map_err(|_| Failure::Io)?.is_file(),
                Failure::Owner,
            )?;
            let mut raw = Vec::new();
            Read::by_ref(&mut f)
                .take(cap + 1)
                .read_to_end(&mut raw)
                .map_err(|_| Failure::Io)?;
            need(raw.len() as u64 <= cap, Failure::Plan)?;
            Ok(raw)
        };
        let profile = read(&self.profile, 1024 * 1024)?;
        let lock = read(&self.crypto_lock, 1024 * 1024)?;
        let vk = read(&self.verification_key, 1024 * 1024)?;
        let cargo = read(&self.cargo_lock, 4 * 1024 * 1024)?;
        let g = ApplicationGenesis::load_with_cancel(
            &self.observer,
            &self.engine_genesis,
            self.engine_sha256,
            self.config_hash,
            cec_crypto::ProfileArtifacts {
                profile: Some(&profile),
                lock: Some(&lock),
                verification_key: Some(&vk),
                cargo_lock: Some(&cargo),
            },
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .map_err(|_| Failure::History)?;
        need(
            g.ledger().descriptor().roster().len() == 4,
            Failure::History,
        )?;
        Ok(Arc::new(g))
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedFloor {
    revision: u64,
    cut: Id,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorityInputs {
    pair_file: PathBuf,
    generation: u64,
    session: Id,
    floors: [RetainedFloor; 2],
    verifier_file: PathBuf,
    verifier_sha256: Id,
    verifier_private_root: PathBuf,
    verifier_seconds: u64,
    coordinator_endpoint: PathBuf,
}
impl AuthorityInputs {
    fn connect(&self) -> Result<(Arc<Authority>, Original)> {
        // Pair bytes originate in the independently owner-authenticated X
        // enrollment; all subsequent coordinator responses remain untrusted.
        let pair =
            Pair::parse(&read_private(&self.pair_file, 4096)?).map_err(|_| Failure::Original)?;
        let original = Original(pair.original);
        directory(&self.verifier_private_root)?;
        let verifier = Arc::new(
            Verifier::pin(
                &self.verifier_file,
                self.verifier_sha256,
                &self.verifier_private_root,
                self.verifier_seconds,
            )
            .map_err(|_| Failure::Authority)?,
        );
        let transport = Arc::new(
            UnixTransport::new(&self.coordinator_endpoint).map_err(|_| Failure::Authority)?,
        );
        let floors = [
            Floor {
                revision: self.floors[0].revision,
                cut: self.floors[0].cut,
            },
            Floor {
                revision: self.floors[1].revision,
                cut: self.floors[1].cut,
            },
        ];
        let authority = Authority::connect(
            pair,
            self.generation,
            self.session,
            floors,
            transport,
            verifier,
        )
        .map_err(|_| Failure::Authority)?;
        Ok((Arc::new(authority), original))
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    deadline_seconds: u64,
    public: PublicInputs,
    authority: AuthorityInputs,
    action: Action,
}
#[derive(Deserialize)]
#[serde(tag = "role", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Bootstrap {
        configuration: PathBuf,
        original_file: PathBuf,
        archive_out: PathBuf,
        descriptor_out: PathBuf,
    },
    BootstrapRecovered {
        original_file: PathBuf,
        descriptor_file: PathBuf,
        archive_file: PathBuf,
        quarantine: PathBuf,
        public_directory: PathBuf,
    },
    AuditPrepared {
        original_file: PathBuf,
        current_descriptor_file: PathBuf,
        current_archive_file: PathBuf,
        candidate_descriptor_file: PathBuf,
        candidate_archive_file: PathBuf,
        current_quarantine: PathBuf,
        candidate_quarantine: PathBuf,
        current_public_directory: PathBuf,
        candidate_public_directory: PathBuf,
        audit_record_out: PathBuf,
    },
    RestoreGuarded {
        original_file: PathBuf,
        descriptor_file: PathBuf,
        archive_file: PathBuf,
        quarantine: PathBuf,
        public_directory: PathBuf,
    },
    Restore {
        original_file: PathBuf,
        descriptor_file: PathBuf,
        archive_file: PathBuf,
        quarantine: PathBuf,
        public_directory: PathBuf,
    },
    Activate {
        original_file: PathBuf,
        descriptor_file: PathBuf,
        archive_file: PathBuf,
        quarantine: PathBuf,
        public_directory: PathBuf,
    },
    Reopen {
        quarantine: PathBuf,
        public_directory: PathBuf,
    },
    ObsoleteReopen {
        location: Location,
        current_authority: AuthorityInputs,
    },
    PositiveNativeMutation {
        location: Location,
        local_command: String,
    },
    DaemonNativeMutation {
        configuration: PathBuf,
        socket: PathBuf,
        client_directory: PathBuf,
    },
    Command {
        location: Location,
        local_command: String,
        address: String,
        amount: u64,
        phase: CommandPhase,
        pause_endpoint: Option<PathBuf>,
    },
}
#[derive(Deserialize)]
#[serde(tag = "layout", rename_all = "snake_case", deny_unknown_fields)]
enum Location {
    Native {
        configuration: PathBuf,
    },
    Recovered {
        quarantine: PathBuf,
        public_directory: PathBuf,
    },
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CommandPhase {
    Admit,
    ProveUnreleased,
    ProveDelayed,
    AdmissionDelayed,
    ReleaseDelayed,
}
fn audit_dispatch(action: &Action, mode: Option<&std::ffi::OsStr>) -> Result<()> {
    need(
        mode.is_none()
            || (mode == Some(std::ffi::OsStr::new("1"))
                && matches!(action, Action::AuditPrepared { .. })),
        Failure::Plan,
    )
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
fn original_file(path: &Path, expected: &Original) -> Result<Original> {
    let original = Original(
        read_private(path, 160)?
            .as_slice()
            .try_into()
            .map_err(|_| Failure::Original)?,
    );
    need(original.0 == expected.0, Failure::Original)?;
    Ok(original)
}
fn wallet_id(original: &Original) -> Id {
    original.0[128..160].try_into().expect("fixed original")
}
fn guard_refuses_normal_open(
    keyring: &Path,
    objects: &Path,
    g: &ApplicationGenesis,
    original: &Original,
) -> Result<()> {
    need(
        matches!(
            OpenedJointHead::open(keyring, objects, context(g), wallet_id(original)),
            Err(HeadError::Poisoned)
        ),
        Failure::Guard,
    )
}
fn open_recovered(
    quarantine: &Path,
    public: &Path,
    g: &ApplicationGenesis,
    original: &Original,
    a: Arc<Authority>,
) -> Result<(WalletStore, VerifiedIncremental)> {
    directory(quarantine)?;
    directory(public)?;
    let keyring = quarantine.join("keyring");
    let data = quarantine.join("data");
    guard_refuses_normal_open(&keyring, &data.join("objects"), g, original)?;
    let head = OpenedJointHead::open_publication(
        &keyring,
        &data.join("objects"),
        context(g),
        wallet_id(original),
        a,
    )
    .map_err(head_failure)?;
    let mut store = WalletStore::open_joint(&data, head).map_err(|_| Failure::Archive)?;
    store
        .check_native_writable()
        .map_err(|_| Failure::Authority)?;
    store.audit().map_err(|_| Failure::Archive)?;
    let view =
        VerifiedIncremental::restore(g, store.joint_head().map_err(|_| Failure::Archive)?, public)
            .map_err(|_| Failure::History)?;
    Ok((store, view))
}
fn source_location(
    c: &Config,
    g: &ApplicationGenesis,
    original: &Original,
    a: Arc<Authority>,
) -> Result<(WalletStore, VerifiedIncremental, PathBuf)> {
    directory(&c.wallet_dir)?;
    directory(&c.keyring_dir)?;
    let data = c.wallet_dir.join("indexed-objects-v2");
    let public = c
        .public_pages_v2
        .clone()
        .unwrap_or_else(|| c.wallet_dir.join("public-pages-v2"));
    guard_refuses_normal_open(&c.keyring_dir, &data.join("objects"), g, original)?;
    let head = OpenedJointHead::open_publication(
        &c.keyring_dir,
        &data.join("objects"),
        context(g),
        wallet_id(original),
        a,
    )
    .map_err(head_failure)?;
    let store = WalletStore::open_joint(&data, head).map_err(|_| Failure::Archive)?;
    let view = VerifiedIncremental::restore(
        g,
        store.joint_head().map_err(|_| Failure::Archive)?,
        &public,
    )
    .map_err(|_| Failure::History)?;
    Ok((store, view, public))
}
fn obsolete_reopen(
    location: &Location,
    current_inputs: &AuthorityInputs,
    obsolete: Arc<Authority>,
    original: &Original,
    g: &ApplicationGenesis,
) -> Result<()> {
    let (current, current_original) = current_inputs.connect()?;
    need(current_original.0 == original.0, Failure::Original)?;
    need(
        current.generation() > obsolete.generation()
            || (current.generation() == obsolete.generation()
                && current.session() != obsolete.session()),
        Failure::Plan,
    )?;
    // This head is DATA returned only after a complete signed-current check;
    // neither the plan nor a raw coordinator response supplies an oracle.
    let current_head = current
        .verified_current_head()
        .map_err(|_| Failure::CurrentControl)?;
    let (keyring, objects) = match location {
        Location::Native { configuration } => {
            within(configuration)?;
            let c = Config::read(configuration).map_err(|_| Failure::Plan)?;
            directory(&c.wallet_dir)?;
            directory(&c.keyring_dir)?;
            (
                c.keyring_dir,
                c.wallet_dir.join("indexed-objects-v2/objects"),
            )
        }
        Location::Recovered { quarantine, .. } => {
            directory(quarantine)?;
            (quarantine.join("keyring"), quarantine.join("data/objects"))
        }
    };
    directory(&keyring)?;
    directory(&objects)?;
    let head_file = keyring.join("current-head");
    let marker_file = keyring.join("pndr-publication-v1");
    let retained_head = read_private(&head_file, 4096)?;
    let retained_marker = read_private(&marker_file, 4096)?;
    // Otherwise a caller could pair current local state with an arbitrary old
    // scope and receive a local mismatch before any obsolete-device check.
    obsolete
        .check_retained_epoch(&keyring)
        .map_err(|_| Failure::Plan)?;
    // FENCE can preserve the exact native head; obsolete epoch/session, not
    // head inequality, is the returning-device refusal condition.
    match OpenedJointHead::open_publication(
        &keyring,
        &objects,
        context(g),
        wallet_id(original),
        obsolete,
    ) {
        Err(HeadError::Stale) => {}
        Err(error) => return Err(head_failure(error)),
        Ok(_) => return Err(Failure::UnexpectedDenial),
    }
    need(
        *read_private(&head_file, 4096)? == *retained_head
            && *read_private(&marker_file, 4096)? == *retained_marker,
        Failure::Guard,
    )?;
    need(
        current
            .verified_current_head()
            .map_err(|_| Failure::CurrentControl)?
            == current_head,
        Failure::CurrentControl,
    )?;
    println!("PNDR_NATIVE_CURRENT_SERVICE_CONTROL_COMPLETE=true");
    println!("PNDR_NATIVE_OBSOLETE_REOPEN_REFUSED=true");
    println!("PNDR_NATIVE_OBSOLETE_SELECTION_RETAINED=true");
    Ok(())
}
fn backend(
    store: WalletStore,
    view: VerifiedIncremental,
    public_dir: PathBuf,
    p: &PublicInputs,
    g: Arc<ApplicationGenesis>,
    deadline: Instant,
) -> Result<RuntimeBackend> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    need(remaining >= Duration::from_secs(30), Failure::Plan)?;
    RuntimeBackend::new(
        WalletV2::from_store(store),
        view,
        RuntimeBackendConfig {
            endpoints: vec![p.api_address],
            rpc_timeout: Duration::from_secs(30),
            job_timeout: remaining.min(Duration::from_secs(1800)),
            max_response: 64 * 1024 * 1024,
            max_sync_blocks: runtime_history::MAX_TURN,
            genesis: g.clone(),
            observer: p.observer.clone(),
            engine_genesis: p.engine_genesis.clone(),
            block_cache: p.blocks.clone(),
            public_pages: public_dir,
        },
        g.crypto(),
    )
    .map_err(|_| Failure::Native)
}
fn location(
    l: &Location,
    p: &PublicInputs,
    g: Arc<ApplicationGenesis>,
    o: &Original,
    a: Arc<Authority>,
    deadline: Instant,
) -> Result<RuntimeBackend> {
    let (store, view, public) = match l {
        Location::Native { configuration } => {
            within(configuration)?;
            let c = Config::read(configuration).map_err(|_| Failure::Plan)?;
            need(c.api_address == p.api_address, Failure::Plan)?;
            source_location(&c, &g, o, a)?
        }
        Location::Recovered {
            quarantine,
            public_directory,
        } => {
            let (s, v) = open_recovered(quarantine, public_directory, &g, o, a)?;
            (s, v, public_directory.clone())
        }
    };
    backend(store, view, public, p, g, deadline)
}
fn execute(
    b: &mut RuntimeBackend,
    command: TypedRuntimeCommand,
) -> std::result::Result<crate::runtime_ipc::RuntimeResponse, ActorError> {
    b.execute(RuntimeRequest {
        schema: "cec-wallet-runtime-ipc-v1".into(),
        command,
    })
}
fn barrier(endpoint: &Path, stage: u8, intent: Id, deadline: Instant) -> Result<()> {
    let m = fs::symlink_metadata(endpoint).map_err(|_| Failure::Barrier)?;
    need(
        m.file_type().is_socket()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o777 == 0o600,
        Failure::Barrier,
    )?;
    let parent = endpoint.parent().ok_or(Failure::Barrier)?;
    let dm = fs::symlink_metadata(parent).map_err(|_| Failure::Barrier)?;
    need(
        dm.is_dir()
            && dm.uid() == unsafe { libc::geteuid() }
            && dm.mode() & 0o777 == 0o700
            && parent.canonicalize().map_err(|_| Failure::Barrier)? == parent,
        Failure::Barrier,
    )?;
    let mut stream = UnixStream::connect(endpoint).map_err(|_| Failure::Barrier)?;
    let left = deadline.saturating_duration_since(Instant::now());
    need(!left.is_zero(), Failure::Barrier)?;
    stream
        .set_read_timeout(Some(left))
        .map_err(|_| Failure::Barrier)?;
    stream
        .set_write_timeout(Some(left))
        .map_err(|_| Failure::Barrier)?;
    stream
        .write_all(b"PNDR-NATIVE-INTEGRATION-BARRIER-v1\n")
        .and_then(|_| stream.write_all(&[stage]))
        .and_then(|_| stream.write_all(&intent))
        .map_err(|_| Failure::Barrier)?;
    stream
        .shutdown(Shutdown::Write)
        .map_err(|_| Failure::Barrier)?;
    let mut ack = [0];
    stream.read_exact(&mut ack).map_err(|_| Failure::Barrier)?;
    let mut tail = [0];
    need(
        ack == [0] && stream.read(&mut tail).map_err(|_| Failure::Barrier)? == 0,
        Failure::Barrier,
    )
}
fn stale(a: &Authority, head: Id) -> Result<()> {
    // A parser/helper/availability fault is not relabelled as a fencing PASS.
    need(
        matches!(a.check_current(head), Err(AuthorityError::Stale)),
        Failure::UnexpectedDenial,
    )
}
fn run_command(
    mut b: RuntimeBackend,
    a: Arc<Authority>,
    local: String,
    address: String,
    amount: u64,
    phase: CommandPhase,
    pause: Option<PathBuf>,
    deadline: Instant,
) -> Result<()> {
    let intent = b
        .protected_fixture_command_intent(&local)
        .map_err(|_| Failure::Command)?;
    if matches!(phase, CommandPhase::ReleaseDelayed) {
        let held = execute(
            &mut b,
            TypedRuntimeCommand::CommandStatus {
                command_id: local.clone(),
            },
        )
        .map_err(|_| Failure::Command)?;
        need(
            held.command_progress == Some(CommandProgress::ProvedHeld),
            Failure::Command,
        )?;
    } else {
        let network = {
            let (w, _) = b.protected_fixture_wallet_view();
            w.store.metadata().map_err(|_| Failure::Native)?.network
        };
        crate::address::decode_address(&address, &network).map_err(|_| Failure::Command)?;
        need(amount > 0, Failure::Command)?;
    }
    if matches!(
        phase,
        CommandPhase::AdmissionDelayed | CommandPhase::ReleaseDelayed
    ) {
        let hash = {
            let (w, _) = b.protected_fixture_wallet_view();
            w.store
                .joint_head()
                .map_err(|_| Failure::Native)?
                .selection_hash()
                .map_err(|_| Failure::Native)?
        };
        barrier(
            pause.as_deref().ok_or(Failure::Plan)?,
            if matches!(phase, CommandPhase::AdmissionDelayed) {
                1
            } else {
                3
            },
            intent,
            deadline,
        )?;
        stale(&a, hash)?;
        let command = if matches!(phase, CommandPhase::ReleaseDelayed) {
            TypedRuntimeCommand::Release { command_id: local }
        } else {
            TypedRuntimeCommand::Prepare {
                command_id: local,
                address,
                amount,
            }
        };
        need(
            matches!(execute(&mut b, command), Err(ActorError::Backend)),
            Failure::UnexpectedDenial,
        )?;
        println!("PNDR_NATIVE_OLD_COMMAND_REFUSED=true");
        return Ok(());
    }
    let response = execute(
        &mut b,
        TypedRuntimeCommand::Prepare {
            command_id: local.clone(),
            address,
            amount,
        },
    )
    .map_err(|_| Failure::Command)?;
    need(response.status != ResponseStatus::Refused, Failure::Command)?;
    println!("PNDR_NATIVE_COMMAND_ADMITTED=true");
    if matches!(phase, CommandPhase::Admit) {
        return Ok(());
    }
    let (ticket, job) = loop {
        need(Instant::now() < deadline, Failure::Proof)?;
        match b.select_work(Pool::Proof).map_err(|_| Failure::Native)? {
            Some(WorkJob::Proof { ticket, job }) if ticket.id == intent => break (ticket, job),
            Some(WorkJob::Proof { ticket, job }) => {
                drop(job);
                b.defer(ticket, DeferReason::Stopping)
                    .map_err(|_| Failure::Native)?;
            }
            Some(_) => return Err(Failure::Native),
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    };
    let current = {
        let (w, _) = b.protected_fixture_wallet_view();
        w.store
            .joint_head()
            .map_err(|_| Failure::Native)?
            .selection_hash()
            .map_err(|_| Failure::Native)?
    };
    let proof = RuntimeBackend::prove(job);
    need(proof.is_ok(), Failure::Proof)?;
    println!("PNDR_NATIVE_GENUINE_PROOF_COMPLETED=true");
    if matches!(phase, CommandPhase::ProveDelayed) {
        barrier(pause.as_deref().ok_or(Failure::Plan)?, 2, intent, deadline)?;
        stale(&a, current)?;
        need(
            matches!(
                b.apply_result(ticket, WorkerResult::Proof(proof)),
                Err(ActorError::Backend)
            ),
            Failure::UnexpectedDenial,
        )?;
        println!("PNDR_NATIVE_LATE_PROOF_REFUSED=true");
    } else {
        need(
            b.apply_result(ticket, WorkerResult::Proof(proof))
                .map_err(|_| Failure::Native)?
                == Apply::Applied,
            Failure::Native,
        )?;
        println!("PNDR_NATIVE_PROOF_OUTBOX_PROMOTED=true");
    }
    Ok(())
}
fn worker() -> Result<()> {
    let path = PathBuf::from(std::env::var_os("PNDR_S12H_INTEGRATION_PLAN").ok_or(Failure::Plan)?);
    let plan: Plan =
        serde_json::from_slice(&read_private(&path, 65536)?).map_err(|_| Failure::Plan)?;
    audit_dispatch(
        &plan.action,
        std::env::var_os("PNDR_S12H_AUDIT_ONLY").as_deref(),
    )?;
    need(
        plan.schema == "cec-pndr-s12h-native-integration-plan-v1"
            && (30..=1800).contains(&plan.deadline_seconds),
        Failure::Plan,
    )?;
    let deadline = Instant::now() + Duration::from_secs(plan.deadline_seconds);
    let g = plan.public.genesis(deadline)?;
    let (authority, enrolled) = plan.authority.connect()?;
    let guarded_only = matches!(&plan.action, Action::RestoreGuarded { .. });
    let bootstrap_recovered = matches!(&plan.action, Action::BootstrapRecovered { .. });
    if bootstrap_recovered {
        let pair = authority.pair_identity().map_err(|_| Failure::Original)?;
        need(
            plan.authority.generation == 1
                && plan
                    .authority
                    .floors
                    .iter()
                    .all(|floor| floor.revision == 0 && floor.cut == pair),
            Failure::Plan,
        )?;
    }
    match plan.action {
        Action::AuditPrepared {
            original_file: kit,
            current_descriptor_file,
            current_archive_file,
            candidate_descriptor_file,
            candidate_archive_file,
            current_quarantine,
            candidate_quarantine,
            current_public_directory,
            candidate_public_directory,
            audit_record_out,
        } => {
            // Everything mutable is a fresh guarded audit destination. The
            // archive/descriptor paths are X5 owner-authenticated DATA, never
            // source keyrings or expected wallet projections.
            for path in [
                &current_quarantine,
                &candidate_quarantine,
                &current_public_directory,
                &candidate_public_directory,
                &audit_record_out,
            ] {
                absent(path)?;
            }
            for path in [&current_archive_file, &candidate_archive_file] {
                within(path)?;
                directory(path.parent().ok_or(Failure::Owner)?)?;
            }
            let original = original_file(&kit, &enrolled)?;
            let current_descriptor = read_private(&current_descriptor_file, 4096)?;
            let candidate_descriptor = read_private(&candidate_descriptor_file, 4096)?;
            let current_descriptor_sha: Id = Sha256::digest(&*current_descriptor).into();
            let candidate_descriptor_sha: Id = Sha256::digest(&*candidate_descriptor).into();
            let current = pndr_recovery::import_joint(
                &original,
                &current_descriptor,
                &current_archive_file,
                &current_quarantine,
                None,
            )
            .map_err(|_| Failure::Archive)?;
            let candidate = pndr_recovery::import_joint(
                &original,
                &candidate_descriptor,
                &candidate_archive_file,
                &candidate_quarantine,
                None,
            )
            .map_err(|_| Failure::Archive)?;
            let mut current = current
                .verify_history(
                    &g,
                    &current_public_directory,
                    &plan.public.observer,
                    &plan.public.engine_genesis,
                    &plan.public.blocks,
                    Arc::new(AtomicBool::new(false)),
                    deadline,
                )
                .map_err(|_| Failure::History)?;
            let mut candidate = candidate
                .verify_history(
                    &g,
                    &candidate_public_directory,
                    &plan.public.observer,
                    &plan.public.engine_genesis,
                    &plan.public.blocks,
                    Arc::new(AtomicBool::new(false)),
                    deadline,
                )
                .map_err(|_| Failure::History)?;
            let checked = current
                .audit_prepared_successor(&mut candidate)
                .map_err(|_| Failure::Compatibility)?;
            need(Instant::now() < deadline, Failure::History)?;
            // Recheck the actual input objects after completion. The owner
            // coordinator independently compares these exact identities with
            // its authenticated CURRENT and PREPARED decryptions.
            for (path, expected) in [
                (&current_archive_file, checked.current_archive),
                (&candidate_archive_file, checked.candidate_archive),
            ] {
                need(
                    crate::indexed_store::pndr_native::archive_digest(path)
                        .map_err(|_| Failure::Archive)?
                        .0
                        == expected,
                    Failure::Archive,
                )?;
            }
            for (path, expected) in [
                (&current_descriptor_file, current_descriptor_sha),
                (&candidate_descriptor_file, candidate_descriptor_sha),
            ] {
                need(
                    <Id>::from(Sha256::digest(&*read_private(path, 4096)?)) == expected,
                    Failure::Archive,
                )?;
            }
            current.check_current().map_err(|_| Failure::Guard)?;
            candidate.check_current().map_err(|_| Failure::Guard)?;
            const PREFIX: &[u8] = b"PNDR-NATIVE-PREPARED-AUDITED-v1\n";
            let mut record = PREFIX.to_vec();
            record.extend(original.0);
            record.extend(authority.pair_identity().map_err(|_| Failure::Original)?);
            for hash in [
                current_descriptor_sha,
                checked.current_archive,
                candidate_descriptor_sha,
                checked.candidate_archive,
                checked.current_head,
                checked.candidate_head,
                checked.current_private,
                checked.candidate_private,
            ] {
                record.extend(hash);
            }
            for value in [
                checked.current_generation,
                checked.candidate_generation,
                checked.current_height,
                checked.candidate_height,
            ] {
                record.extend(value.to_be_bytes());
            }
            need(record.len() == PREFIX.len() + 480, Failure::Compatibility)?;
            write_private(&audit_record_out, &record)?;
            println!("PNDR_NATIVE_PREPARED_PRIVATE_SUCCESSOR_AUDIT_COMPLETE=true");
        }
        Action::Bootstrap {
            configuration,
            original_file: kit,
            archive_out,
            descriptor_out,
        } => {
            absent(&archive_out)?;
            absent(&descriptor_out)?;
            let original = original_file(&kit, &enrolled)?;
            within(&configuration)?;
            let c = Config::read(&configuration).map_err(|_| Failure::Plan)?;
            directory(&c.wallet_dir)?;
            directory(&c.keyring_dir)?;
            let data = c.wallet_dir.join("indexed-objects-v2");
            let head = OpenedJointHead::open(
                &c.keyring_dir,
                &data.join("objects"),
                context(&g),
                wallet_id(&original),
            )
            .map_err(|_| Failure::Native)?;
            let mut store = WalletStore::open_joint(&data, head).map_err(|_| Failure::Archive)?;
            let d = pndr_recovery::export_joint(&mut store, &original, &archive_out)
                .map_err(|_| Failure::Archive)?;
            write_private(&descriptor_out, &d.encode().map_err(|_| Failure::Archive)?)?;
            let archive = read_private(&archive_out, 64 * 1024 * 1024)?;
            store
                .bootstrap_pndr_publication(authority, archive.to_vec())
                .map_err(|_| Failure::Authority)?;
            store
                .check_native_writable()
                .map_err(|_| Failure::Authority)?;
            store.audit().map_err(|_| Failure::Archive)?;
            println!("PNDR_NATIVE_BOOTSTRAP_PUBLICATION_COMPLETE=true");
        }
        Action::BootstrapRecovered {
            original_file: kit,
            descriptor_file,
            archive_file,
            quarantine,
            public_directory,
        }
        | Action::RestoreGuarded {
            original_file: kit,
            descriptor_file,
            archive_file,
            quarantine,
            public_directory,
        }
        | Action::Restore {
            original_file: kit,
            descriptor_file,
            archive_file,
            quarantine,
            public_directory,
        } => {
            let original = original_file(&kit, &enrolled)?;
            absent(&quarantine)?;
            absent(&public_directory)?;
            let raw = read_private(&descriptor_file, 4096)?;
            within(&archive_file)?;
            directory(archive_file.parent().ok_or(Failure::Owner)?)?;
            let guarded =
                pndr_recovery::import_joint(&original, &raw, &archive_file, &quarantine, None)
                    .map_err(|e| match e {
                        WalletError::Note | WalletError::Encryption => Failure::Keys,
                        _ => Failure::Archive,
                    })?;
            let bound = guarded
                .verify_history(
                    &g,
                    &public_directory,
                    &plan.public.observer,
                    &plan.public.engine_genesis,
                    &plan.public.blocks,
                    Arc::new(AtomicBool::new(false)),
                    deadline,
                )
                .map_err(|_| Failure::History)?;
            guard_refuses_normal_open(
                &quarantine.join("keyring"),
                &quarantine.join("data/objects"),
                &g,
                &original,
            )?;
            println!("PNDR_NATIVE_GENUINE_RECOVERY_HISTORY_COMPLETE=true");
            if bootstrap_recovered {
                let archive = read_private(&archive_file, 64 * 1024 * 1024)?;
                let (mut s, v) = bound
                    .bootstrap_authorized(authority, &g, &public_directory, archive.to_vec())
                    .map_err(|_| Failure::Authority)?;
                s.check_native_writable().map_err(|_| Failure::Authority)?;
                s.audit().map_err(|_| Failure::Archive)?;
                drop(v);
                println!("PNDR_NATIVE_PRODUCER_RECOVERED_BOOTSTRAP_COMPLETE=true");
            } else if guarded_only {
                println!("PNDR_NATIVE_RECOVERY_REMAINS_GUARDED=true");
            } else {
                let (mut s, v) = bound
                    .into_authorized(authority, &g, &public_directory)
                    .map_err(|_| Failure::Authority)?;
                s.check_native_writable().map_err(|_| Failure::Authority)?;
                s.audit().map_err(|_| Failure::Archive)?;
                let _ = WalletV2::from_store(s);
                drop(v);
                println!("PNDR_NATIVE_RECOVERY_ACTIVATED=true");
            }
        }
        Action::Activate {
            original_file: kit,
            descriptor_file,
            archive_file,
            quarantine,
            public_directory,
        } => {
            let original = original_file(&kit, &enrolled)?;
            absent(&public_directory)?;
            directory(&quarantine)?;
            within(&archive_file)?;
            directory(archive_file.parent().ok_or(Failure::Owner)?)?;
            let raw = read_private(&descriptor_file, 4096)?;
            let guarded =
                pndr_recovery::reopen_guarded_joint(&original, &raw, &archive_file, &quarantine)
                    .map_err(|_| Failure::Archive)?;
            let bound = guarded
                .verify_history(
                    &g,
                    &public_directory,
                    &plan.public.observer,
                    &plan.public.engine_genesis,
                    &plan.public.blocks,
                    Arc::new(AtomicBool::new(false)),
                    deadline,
                )
                .map_err(|_| Failure::History)?;
            let (mut s, v) = bound
                .into_authorized(authority, &g, &public_directory)
                .map_err(|_| Failure::Authority)?;
            s.check_native_writable().map_err(|_| Failure::Authority)?;
            s.audit().map_err(|_| Failure::Archive)?;
            drop(v);
            println!("PNDR_NATIVE_RECOVERY_ACTIVATED=true");
        }
        Action::Reopen {
            quarantine,
            public_directory,
        } => {
            let (mut store, view) =
                open_recovered(&quarantine, &public_directory, &g, &enrolled, authority)?;
            store.audit().map_err(|_| Failure::Archive)?;
            println!("PNDR_NATIVE_ENROLLED_REOPEN_COMPLETE=true");
            println!("PNDR_NATIVE_REOPEN_HEIGHT={}", view.height());
        }
        Action::ObsoleteReopen {
            location,
            current_authority,
        } => obsolete_reopen(&location, &current_authority, authority, &enrolled, &g)?,
        Action::PositiveNativeMutation {
            location: loc,
            local_command,
        } => {
            let mut b = location(
                &loc,
                &plan.public,
                g.clone(),
                &enrolled,
                authority.clone(),
                deadline,
            )?;
            let (before_generation, before_counter) = {
                let (w, _) = b.protected_fixture_wallet_view();
                (
                    w.store.generation(),
                    w.store
                        .metadata()
                        .map_err(|_| Failure::Native)?
                        .next_receiver,
                )
            };
            let response = execute(
                &mut b,
                TypedRuntimeCommand::Receive {
                    command_id: local_command,
                },
            )
            .map_err(|_| Failure::Native)?;
            need(
                response.status != ResponseStatus::Refused && response.receive_address.is_some(),
                Failure::Native,
            )?;
            let (after_generation, after_counter) = {
                let (w, _) = b.protected_fixture_wallet_view();
                w.store.audit().map_err(|_| Failure::Archive)?;
                (
                    w.store.generation(),
                    w.store
                        .metadata()
                        .map_err(|_| Failure::Native)?
                        .next_receiver,
                )
            };
            need(
                after_generation > before_generation && after_counter != before_counter,
                Failure::Native,
            )?;
            drop(b);
            let mut reopened = location(&loc, &plan.public, g, &enrolled, authority, deadline)?;
            let (w, _) = reopened.protected_fixture_wallet_view();
            w.store.audit().map_err(|_| Failure::Archive)?;
            need(
                w.store.generation() == after_generation
                    && w.store
                        .metadata()
                        .map_err(|_| Failure::Native)?
                        .next_receiver
                        == after_counter,
                Failure::Native,
            )?;
            println!("PNDR_NATIVE_MUTATION_REOPEN_AUDIT_COMPLETE=true");
        }
        Action::DaemonNativeMutation {
            configuration,
            socket,
            client_directory,
        } => {
            use crate::{
                runtime_client::RuntimeClient,
                runtime_daemon::{RuntimeEnvironment, RuntimeOpenOptions},
            };
            use std::os::unix::fs::DirBuilderExt;
            within(&configuration)?;
            absent(&socket)?;
            absent(&client_directory)?;
            let c = Config::read(&configuration).map_err(|_| Failure::Plan)?;
            let (mut before, view, _) = source_location(&c, &g, &enrolled, authority.clone())?;
            let metadata = before.metadata().map_err(|_| Failure::Native)?;
            need(
                metadata.intent_count == 0
                    && metadata.operation_count == 0
                    && metadata.swap_count == 0
                    && metadata.native_control_count == 0,
                Failure::Plan,
            )?;
            let before_counter = metadata.next_receiver;
            drop(before);
            drop(view);
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&client_directory)
                .map_err(|_| Failure::Owner)?;
            let environment = RuntimeEnvironment::load_until(&configuration, deadline)
                .map_err(|_| Failure::History)?
                .with_pndr_authority(authority.clone());
            let runtime = environment
                .start_until(
                    &configuration,
                    &socket,
                    RuntimeOpenOptions::default(),
                    deadline,
                )
                .map_err(|_| Failure::Native)?;
            // Always stop/reap the actual actor, including a failed IPC call.
            let operation = (|| -> Result<()> {
                let client =
                    RuntimeClient::open(&socket, &client_directory).map_err(|_| Failure::Native)?;
                let retained = client.receive().map_err(|_| Failure::Command)?;
                let address = client
                    .receive_address(&retained)
                    .map_err(|_| Failure::Command)?;
                need(!address.is_empty(), Failure::Command)
            })();
            let stopped = runtime
                .shutdown_with_snapshot()
                .map_err(|_| Failure::Native);
            operation?;
            let (report, snapshot) = stopped?;
            let snapshot = snapshot.ok_or(Failure::Native)?;
            need(
                report.proof_jobs_started == 0
                    && snapshot
                        .get("terminal_after_shutdown")
                        .and_then(|v| v.as_bool())
                        == Some(true)
                    && snapshot
                        .get("financial_network_submissions")
                        .and_then(|v| v.as_u64())
                        == Some(0),
                Failure::Native,
            )?;
            let (mut after, view, _) = source_location(&c, &g, &enrolled, authority)?;
            after.audit().map_err(|_| Failure::Archive)?;
            need(
                after.metadata().map_err(|_| Failure::Native)?.next_receiver != before_counter,
                Failure::Native,
            )?;
            drop(view);
            println!("PNDR_NATIVE_DAEMON_IPC_MUTATION_COMPLETE=true");
            println!("PNDR_NATIVE_DAEMON_PROOF_JOBS=0");
            println!("PNDR_NATIVE_DAEMON_FINANCIAL_SUBMISSIONS=0");
        }
        Action::Command {
            location: loc,
            local_command,
            address,
            amount,
            phase,
            pause_endpoint,
        } => {
            let b = location(
                &loc,
                &plan.public,
                g,
                &enrolled,
                authority.clone(),
                deadline,
            )?;
            run_command(
                b,
                authority,
                local_command,
                address,
                amount,
                phase,
                pause_endpoint,
                deadline,
            )?;
        }
    }
    Ok(())
}
#[test]
#[ignore = "S12h controller-only genuine native integration worker; no mock authority"]
fn native_lifecycle_driver() {
    if let Err(error) = worker() {
        panic!("{}", error.label());
    }
}
#[test]
fn audit_only_dispatch_refuses_other_native_roles() {
    let obsolete = Action::Reopen {
        quarantine: PathBuf::new(),
        public_directory: PathBuf::new(),
    };
    let audit = Action::AuditPrepared {
        original_file: PathBuf::new(),
        current_descriptor_file: PathBuf::new(),
        current_archive_file: PathBuf::new(),
        candidate_descriptor_file: PathBuf::new(),
        candidate_archive_file: PathBuf::new(),
        current_quarantine: PathBuf::new(),
        candidate_quarantine: PathBuf::new(),
        current_public_directory: PathBuf::new(),
        candidate_public_directory: PathBuf::new(),
        audit_record_out: PathBuf::new(),
    };
    assert!(audit_dispatch(&obsolete, Some(std::ffi::OsStr::new("1"))).is_err());
    assert!(audit_dispatch(&audit, Some(std::ffi::OsStr::new("1"))).is_ok());
    assert!(audit_dispatch(&audit, Some(std::ffi::OsStr::new("0"))).is_err());
    assert!(audit_dispatch(&obsolete, None).is_ok());
}
