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
        IntentState, WalletStore,
        pndr_recovery::{self, Original},
    },
    wallet_v2::WalletV2,
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::VerifiedIncremental,
    joint_head::{Context, Error as HeadError, OpenedJointHead},
    pndr_archive::Verifier,
    pndr_publication::{
        Authority, DiagnosticPosition, Error as AuthorityError, FailureStage, Floor, Observation,
        Publication, Transport,
    },
    pndr_transport::UnixTransport,
};
use cec_core::pndr_publication::{NativeBinding, Pair};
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
    Forensic,
    KeyMetrics,
    CurrentControl,
    HeadIo,
    HeadPermissions,
    HeadBusy,
    HeadCodec,
    HeadLimit,
    HeadForeign,
    HeadStale,
    HeadCorrupt,
    HeadInitialization,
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
            Self::Forensic => "PNDR_INTEGRATION_FORENSIC",
            Self::KeyMetrics => "PNDR_INTEGRATION_KEY_METRICS",
            Self::CurrentControl => "PNDR_INTEGRATION_CURRENT_CONTROL",
            Self::HeadIo => "PNDR_INTEGRATION_HEAD_IO",
            Self::HeadPermissions => "PNDR_INTEGRATION_HEAD_PERMISSIONS",
            Self::HeadBusy => "PNDR_INTEGRATION_HEAD_BUSY",
            Self::HeadCodec => "PNDR_INTEGRATION_HEAD_CODEC",
            Self::HeadLimit => "PNDR_INTEGRATION_HEAD_LIMIT",
            Self::HeadForeign => "PNDR_INTEGRATION_HEAD_FOREIGN",
            Self::HeadStale => "PNDR_INTEGRATION_HEAD_STALE",
            Self::HeadCorrupt => "PNDR_INTEGRATION_HEAD_CORRUPT",
            Self::HeadInitialization => "PNDR_INTEGRATION_HEAD_INITIALIZATION",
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
        HeadError::InitializationRequired => Failure::HeadInitialization,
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
        self.connect_transport(None)
    }
    fn connect_transport(
        &self,
        capture: Option<Arc<std::sync::Mutex<Option<CapturedCandidate>>>>,
    ) -> Result<(Arc<Authority>, Original)> {
        // Pair bytes originate in the independently owner-authenticated X
        // enrollment; all subsequent coordinator responses remain untrusted.
        let pair = Pair::parse_any(&read_private(&self.pair_file, 4096)?)
            .map_err(|_| Failure::Original)?;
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
        let transport: Arc<dyn Transport> = Arc::new(
            UnixTransport::new_for_capacity(&self.coordinator_endpoint, pair.capacity)
                .map_err(|_| Failure::Authority)?,
        );
        let transport: Arc<dyn Transport> = match capture {
            Some(capture) => Arc::new(StageOnlyTransport {
                inner: transport,
                capture,
            }),
            None => transport,
        };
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
/// Explicit producer-only capture. Authority.publish has already consumed the
/// immutable native helper's opaque archive result before entering this method.
/// It never invokes provider publish or fabricates a decision/permit.
struct CapturedCandidate {
    binding: NativeBinding,
    descriptor: Zeroizing<Vec<u8>>,
    archive: Zeroizing<Vec<u8>>,
}
struct StageOnlyTransport {
    inner: Arc<dyn Transport>,
    capture: Arc<std::sync::Mutex<Option<CapturedCandidate>>>,
}
impl Transport for StageOnlyTransport {
    fn observe(
        &self,
        challenge: Id,
        floors: [Floor; 2],
    ) -> [std::result::Result<Observation, AuthorityError>; 2] {
        self.inner.observe(challenge, floors)
    }
    fn current_publication(&self) -> std::result::Result<Publication, AuthorityError> {
        self.inner.current_publication()
    }
    fn before_materialize(
        &self,
        candidate: &NativeBinding,
    ) -> std::result::Result<(), AuthorityError> {
        self.inner.before_materialize(candidate)
    }
    fn publish(
        &self,
        candidate: &NativeBinding,
        descriptor: &[u8],
        archive: &[u8],
    ) -> std::result::Result<Publication, AuthorityError> {
        let mut capture = self.capture.lock().map_err(|_| AuthorityError::Guarded)?;
        if capture.is_some() {
            return Err(AuthorityError::Protocol);
        }
        *capture = Some(CapturedCandidate {
            binding: candidate.clone(),
            descriptor: Zeroizing::new(descriptor.to_vec()),
            archive: Zeroizing::new(archive.to_vec()),
        });
        Err(AuthorityError::UnknownDecision)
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
    ConstructSiblingData {
        original_file: PathBuf,
        descriptor_file: PathBuf,
        archive_file: PathBuf,
        quarantine_b: PathBuf,
        public_directory_b: PathBuf,
        quarantine_a: PathBuf,
        public_directory_a: PathBuf,
        command_b: String,
        command_a: String,
        descriptor_b_out: PathBuf,
        archive_b_out: PathBuf,
        descriptor_a_out: PathBuf,
        archive_a_out: PathBuf,
        receipt_out: PathBuf,
    },
    ConstructMissingNativeDependency {
        original_file: PathBuf,
        descriptor_file: PathBuf,
        archive_file: PathBuf,
        quarantine: PathBuf,
        public_directory: PathBuf,
        bad_descriptor_out: PathBuf,
        bad_archive_out: PathBuf,
        receipt_out: PathBuf,
        helper_request_out: PathBuf,
        valid_helper_request_out: PathBuf,
    },
    ExpectRecoveryRefusal {
        challenge: RecoveryRefusal,
    },
    RefusedNativeMutation {
        location: Location,
        local_command: String,
        cause: MutationRefusal,
    },
    InspectObligation {
        quarantine: PathBuf,
        local_command: String,
        expected: Obligation,
    },
    ActivateRefused {
        original_file: PathBuf,
        descriptor_file: PathBuf,
        archive_file: PathBuf,
        quarantine: PathBuf,
        public_directory: PathBuf,
        cause: ActivationRefusal,
    },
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
    ProbePublication {
        quarantine: PathBuf,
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
#[serde(tag = "cause", rename_all = "snake_case", deny_unknown_fields)]
enum RecoveryRefusal {
    IncompatiblePreparedAncestry {
        original_file: PathBuf,
        current_descriptor_file: PathBuf,
        current_archive_file: PathBuf,
        candidate_descriptor_file: PathBuf,
        candidate_archive_file: PathBuf,
        current_quarantine: PathBuf,
        candidate_quarantine: PathBuf,
        current_public_directory: PathBuf,
        candidate_public_directory: PathBuf,
    },
    IndependentNativeFloor {
        original_file: PathBuf,
        later_descriptor_file: PathBuf,
        later_archive_file: PathBuf,
        later_quarantine: PathBuf,
        later_public_directory: PathBuf,
        earlier_descriptor_file: PathBuf,
        earlier_archive_file: PathBuf,
        earlier_control_quarantine: PathBuf,
        earlier_control_public_directory: PathBuf,
        challenge_quarantine: PathBuf,
        retained_floor_out: PathBuf,
    },
    HistoryEvidenceMismatch {
        original_file: PathBuf,
        descriptor_file: PathBuf,
        archive_file: PathBuf,
        quarantine: PathBuf,
        public_directory: PathBuf,
    },
    MissingNativeDependency {
        original_file: PathBuf,
        descriptor_file: PathBuf,
        archive_file: PathBuf,
        quarantine: PathBuf,
    },
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum MutationRefusal {
    Stale,
    Historical,
    UnknownDecision,
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Obligation {
    Held,
    Unproved,
    Submitted,
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ActivationRefusal {
    Unavailable,
    Guarded,
    Stale,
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
    ProtectionAdmissionDelayed,
    ProtectionReleaseDelayed,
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
fn forensic_paths(location: &Location) -> Result<(PathBuf, PathBuf)> {
    let (data, keyring) = match location {
        Location::Native { configuration } => {
            within(configuration)?;
            let c = Config::read(configuration).map_err(|_| Failure::Plan)?;
            directory(&c.wallet_dir)?;
            (c.wallet_dir.join("indexed-objects-v2"), c.keyring_dir)
        }
        Location::Recovered { quarantine, .. } => {
            directory(quarantine)?;
            (quarantine.join("data"), quarantine.join("keyring"))
        }
    };
    directory(&data)?;
    directory(&keyring)?;
    directory(&data.join("objects"))?;
    Ok((data, keyring))
}
fn open_forensic_store(
    location: &Location,
    g: &ApplicationGenesis,
    original: &Original,
) -> Result<WalletStore> {
    let c = context(g);
    need(
        [c.network, c.config, c.profile, c.genesis]
            .concat()
            .as_slice()
            == &original.0[..128],
        Failure::Original,
    )?;
    let (data, keyring) = forensic_paths(location)?;
    guard_refuses_normal_open(&keyring, &data.join("objects"), g, original)?;
    let head =
        OpenedJointHead::open_guarded(&keyring, &data.join("objects"), c, wallet_id(original))
            .map_err(head_failure)?;
    let mut store = WalletStore::open_joint(&data, head).map_err(|_| Failure::Forensic)?;
    need(
        matches!(
            store.check_native_writable(),
            Err(WalletError::PersistenceUncertain)
        ),
        Failure::Forensic,
    )?;
    Ok(store)
}
#[derive(PartialEq, Eq)]
struct FinancialSnapshot {
    native: pndr_recovery::NativeFinancialData,
    command_phase: u8,
    released: Option<bool>,
    intent_class: u8,
    intent_digest: Option<Id>,
    locks: Vec<(Id, Id)>,
    outbox: Option<(Id, u64, Id)>,
}
fn financial_snapshot(store: &mut WalletStore, intent: Id) -> Result<FinancialSnapshot> {
    let native = pndr_recovery::selected_financial_data(store).map_err(|_| Failure::Forensic)?;
    let (command_phase, released) = RuntimeBackend::protected_fixture_command_data(store, intent)
        .map_err(|_| Failure::Forensic)?;
    let state = store.intent_state(&intent).map_err(|_| Failure::Forensic)?;
    let mut locks = Vec::new();
    let mut intent_digest = None;
    let intent_class = match &state {
        None => 0,
        Some(IntentState::Prepared) => 1,
        Some(IntentState::Proved { .. }) => 2,
    };
    if state.is_some() {
        let data = store.intent_data(&intent).map_err(|_| Failure::Forensic)?;
        intent_digest =
            Some(Sha256::digest(serde_json::to_vec(&data).map_err(|_| Failure::Forensic)?).into());
        for nf in data.inputs {
            let lock = store
                .lock_data(&nf)
                .map_err(|_| Failure::Forensic)?
                .ok_or(Failure::Forensic)?;
            locks.push((
                nf,
                Sha256::digest(serde_json::to_vec(&lock).map_err(|_| Failure::Forensic)?).into(),
            ));
        }
    }
    let outbox = if let Some(IntentState::Proved { tx }) = state {
        let operation = store
            .operation(&tx)
            .map_err(|_| Failure::Forensic)?
            .ok_or(Failure::Forensic)?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
        store
            .stream_blob(&operation.bytes, &mut *bytes)
            .map_err(|_| Failure::Forensic)?;
        Some((tx, bytes.len() as u64, Sha256::digest(&*bytes).into()))
    } else {
        None
    };
    Ok(FinancialSnapshot {
        native,
        command_phase,
        released,
        intent_class,
        intent_digest,
        locks,
        outbox,
    })
}
fn complete_refusal(
    b: RuntimeBackend,
    location: &Location,
    g: &ApplicationGenesis,
    original: &Original,
    intent: Id,
    before: FinancialSnapshot,
    before_submissions: u64,
) -> Result<()> {
    let after_submissions = b.protected_fixture_submission_count();
    println!("PNDR_NATIVE_REFUSAL_SUBMISSIONS_BEFORE={before_submissions}");
    println!("PNDR_NATIVE_REFUSAL_SUBMISSIONS_AFTER={after_submissions}");
    need(
        before_submissions == 0 && after_submissions == before_submissions,
        Failure::Forensic,
    )?;
    drop(b);
    // The old enrolled capability intentionally cannot read through its stale
    // epoch. Open the same retained state read-only, with no marker rewrite,
    // history replacement or authority activation, to inspect actual DATA.
    let mut store = open_forensic_store(location, g, original)?;
    let after = financial_snapshot(&mut store, intent)?;
    let selected_equal = before.native == after.native;
    let locks_equal = before.locks == after.locks;
    let outbox_equal = before.outbox == after.outbox;
    need(before == after, Failure::Forensic)?;
    println!("PNDR_NATIVE_REFUSAL_SELECTED_DATA_EQUAL={selected_equal}");
    println!("PNDR_NATIVE_REFUSAL_LOCKS_EQUAL={locks_equal}");
    println!("PNDR_NATIVE_REFUSAL_COMMAND_PHASE={}", after.command_phase);
    println!("PNDR_NATIVE_REFUSAL_INTENT_CLASS={}", after.intent_class);
    println!(
        "PNDR_NATIVE_REFUSAL_PRIOR_OUTBOX_PRESENT={}",
        after.outbox.is_some()
    );
    println!("PNDR_NATIVE_REFUSAL_PRIOR_OUTBOX_BYTES_EQUAL={outbox_equal}");
    println!("PNDR_NATIVE_REFUSAL_FORENSIC_READ_ONLY=true");
    Ok(())
}
fn authority_class(result: std::result::Result<(), AuthorityError>) -> u8 {
    match result {
        Ok(()) => 0,
        Err(AuthorityError::Unavailable) => 1,
        Err(AuthorityError::Guarded) => 2,
        Err(AuthorityError::Stale) => 3,
        Err(AuthorityError::Fork) => 4,
        Err(AuthorityError::Protocol) => 5,
        Err(AuthorityError::Permissions) => 6,
        Err(AuthorityError::Io) => 7,
        Err(AuthorityError::UnknownDecision) => 8,
        Err(AuthorityError::Historical) => 9,
    }
}
fn recovery_import(
    original: &Original,
    descriptor: &Path,
    archive: &Path,
    quarantine: &Path,
) -> Result<pndr_recovery::GuardedJointRecovery> {
    absent(quarantine)?;
    let raw = read_private(descriptor, 4096)?;
    within(archive)?;
    directory(archive.parent().ok_or(Failure::Owner)?)?;
    pndr_recovery::import_joint(original, &raw, archive, quarantine, None)
        .map_err(|_| Failure::Archive)
}
fn history_bound(
    original: &Original,
    descriptor: &Path,
    archive: &Path,
    quarantine: &Path,
    public_directory: &Path,
    p: &PublicInputs,
    g: &ApplicationGenesis,
    deadline: Instant,
) -> Result<pndr_recovery::HistoryBoundJointRecovery> {
    absent(public_directory)?;
    recovery_import(original, descriptor, archive, quarantine)?
        .verify_history(
            g,
            public_directory,
            &p.observer,
            &p.engine_genesis,
            &p.blocks,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .map_err(|_| Failure::History)
}
fn expect_recovery_refusal(
    challenge: RecoveryRefusal,
    enrolled: &Original,
    p: &PublicInputs,
    g: &ApplicationGenesis,
    deadline: Instant,
) -> Result<()> {
    let class = match challenge {
        RecoveryRefusal::IncompatiblePreparedAncestry {
            original_file: kit,
            current_descriptor_file,
            current_archive_file,
            candidate_descriptor_file,
            candidate_archive_file,
            current_quarantine,
            candidate_quarantine,
            current_public_directory,
            candidate_public_directory,
        } => {
            let original = original_file(&kit, enrolled)?;
            let mut current = history_bound(
                &original,
                &current_descriptor_file,
                &current_archive_file,
                &current_quarantine,
                &current_public_directory,
                p,
                g,
                deadline,
            )?;
            let mut candidate = history_bound(
                &original,
                &candidate_descriptor_file,
                &candidate_archive_file,
                &candidate_quarantine,
                &candidate_public_directory,
                p,
                g,
                deadline,
            )?;
            current
                .audit_sibling_refusal(&mut candidate)
                .map_err(|_| Failure::UnexpectedDenial)?;
            println!("PNDR_NATIVE_PREPARED_SIBLING_CONTROL_COMPLETE=true");
            println!("PNDR_NATIVE_PREPARED_ANCESTRY_REFUSED=true");
            4
        }
        RecoveryRefusal::IndependentNativeFloor {
            original_file: kit,
            later_descriptor_file,
            later_archive_file,
            later_quarantine,
            later_public_directory,
            earlier_descriptor_file,
            earlier_archive_file,
            earlier_control_quarantine,
            earlier_control_public_directory,
            challenge_quarantine,
            retained_floor_out,
        } => {
            let original = original_file(&kit, enrolled)?;
            absent(&challenge_quarantine)?;
            absent(&retained_floor_out)?;
            // Establish an independently retained, genuine later native floor
            // before even reading the challenged earlier descriptor.
            let mut later = history_bound(
                &original,
                &later_descriptor_file,
                &later_archive_file,
                &later_quarantine,
                &later_public_directory,
                p,
                g,
                deadline,
            )?;
            let later_raw = read_private(&later_descriptor_file, 4096)?;
            later
                .check_descriptor_data(&original, &later_raw, &later_archive_file)
                .map_err(|_| Failure::Archive)?;
            let floor = later
                .retained_selection_data()
                .map_err(|_| Failure::Archive)?;
            let mut record = Zeroizing::new(b"PNDR-NATIVE-INDEPENDENT-FLOOR-v1\n".to_vec());
            record.extend(original.0);
            record.extend(Sha256::digest(&*later_raw));
            record.extend(
                crate::indexed_store::pndr_native::archive_digest(&later_archive_file)
                    .map_err(|_| Failure::Archive)?
                    .0,
            );
            record.extend(Sha256::digest(&*floor.head));
            record.extend(floor.generation.to_be_bytes());
            record.extend((floor.head.len() as u32).to_be_bytes());
            record.extend(&*floor.head);
            write_private(&retained_floor_out, &record)?;
            // The earlier challenge must itself be a complete valid native
            // recovery when no independent later floor is supplied.
            let mut earlier = history_bound(
                &original,
                &earlier_descriptor_file,
                &earlier_archive_file,
                &earlier_control_quarantine,
                &earlier_control_public_directory,
                p,
                g,
                deadline,
            )?;
            let old = earlier
                .retained_selection_data()
                .map_err(|_| Failure::Archive)?;
            need(old.generation < floor.generation, Failure::UnexpectedDenial)?;
            let raw = read_private(&earlier_descriptor_file, 4096)?;
            earlier
                .check_descriptor_data(&original, &raw, &earlier_archive_file)
                .map_err(|_| Failure::Archive)?;
            need(
                matches!(
                    pndr_recovery::import_joint(
                        &original,
                        &raw,
                        &earlier_archive_file,
                        &challenge_quarantine,
                        Some((floor.generation, &floor.head))
                    ),
                    Err(WalletError::JournalRollback)
                ),
                Failure::UnexpectedDenial,
            )?;
            absent(&challenge_quarantine)?;
            later.check_current().map_err(|_| Failure::Archive)?;
            earlier.check_current().map_err(|_| Failure::Archive)?;
            println!("PNDR_NATIVE_LATER_FLOOR_HISTORY_COMPLETE=true");
            println!("PNDR_NATIVE_EARLIER_CONTROL_HISTORY_COMPLETE=true");
            println!("PNDR_NATIVE_RETAINED_FLOOR_PERSISTED=true");
            1
        }
        RecoveryRefusal::HistoryEvidenceMismatch {
            original_file: kit,
            descriptor_file,
            archive_file,
            quarantine,
            public_directory,
        } => {
            let original = original_file(&kit, enrolled)?;
            absent(&public_directory)?;
            let guarded = recovery_import(&original, &descriptor_file, &archive_file, &quarantine)?;
            let failure = match guarded.verify_history_classified(
                g,
                &public_directory,
                &p.observer,
                &p.engine_genesis,
                &p.blocks,
                Arc::new(AtomicBool::new(false)),
                deadline,
            ) {
                Ok(_) => return Err(Failure::UnexpectedDenial),
                Err(failure) => failure,
            };
            need(failure.evidence_root_mismatch(), Failure::UnexpectedDenial)?;
            guard_refuses_normal_open(
                &quarantine.join("keyring"),
                &quarantine.join("data/objects"),
                g,
                &original,
            )?;
            println!("PNDR_NATIVE_HISTORY_REFUSAL_STAGE=144");
            println!("PNDR_NATIVE_HISTORY_REFUSAL_CLASS=2");
            2
        }
        RecoveryRefusal::MissingNativeDependency {
            original_file: kit,
            descriptor_file,
            archive_file,
            quarantine,
        } => {
            let original = original_file(&kit, enrolled)?;
            absent(&quarantine)?;
            let raw = read_private(&descriptor_file, 4096)?;
            let descriptor = pndr_recovery::JointDescriptor::decode(&raw, &original)
                .map_err(|_| Failure::Archive)?;
            within(&archive_file)?;
            directory(archive_file.parent().ok_or(Failure::Owner)?)?;
            let before = crate::indexed_store::pndr_native::dependency_position()
                .map_err(|_| Failure::Archive)?;
            need(
                matches!(
                    pndr_recovery::import_joint(&original, &raw, &archive_file, &quarantine, None),
                    Err(WalletError::Artifact)
                ),
                Failure::UnexpectedDenial,
            )?;
            let missing = crate::indexed_store::pndr_native::missing_manifest_since(before)
                .map_err(|_| Failure::Archive)?;
            need(
                missing.is_some_and(|id| id != [0; 32]),
                Failure::UnexpectedDenial,
            )?;
            // First-pass EOF refusal may leave only the guarded keyring; do not
            // fabricate an object directory merely to alter its error class.
            need(
                read_private(&quarantine.join("keyring/pndr-publication-v1"), 512)?.as_slice()
                    == b"PNDR-NATIVE-GUARDED-v1\n",
                Failure::Guard,
            )?;
            need(
                read_private(&quarantine.join("keyring/current-head"), 4096)?.as_slice()
                    == descriptor.selected_head_data(),
                Failure::Forensic,
            )?;
            need(
                OpenedJointHead::open(
                    &quarantine.join("keyring"),
                    &quarantine.join("data/objects"),
                    context(g),
                    wallet_id(&original),
                )
                .is_err(),
                Failure::Guard,
            )?;
            println!("PNDR_NATIVE_REQUIRED_MANIFEST_EOF_REFUSAL=true");
            3
        }
    };
    println!("PNDR_NATIVE_RECOVERY_REFUSAL_CLASS={class}");
    println!("PNDR_NATIVE_RECOVERY_REFUSAL_NO_WRITER=true");
    Ok(())
}
fn inspect_obligation(
    quarantine: PathBuf,
    local: String,
    expected: Obligation,
    g: &ApplicationGenesis,
    original: &Original,
) -> Result<()> {
    let location = Location::Recovered {
        quarantine,
        public_directory: PathBuf::new(),
    };
    let mut store = open_forensic_store(&location, g, original)?;
    let intent = RuntimeBackend::protected_fixture_retained_command_intent(&mut store, &local)
        .map_err(|_| Failure::Forensic)?;
    let before = financial_snapshot(&mut store, intent)?;
    let valid = match expected {
        Obligation::Held => {
            before.command_phase == 3
                && before.intent_class == 2
                && before.released == Some(false)
                && before.outbox.is_some()
        }
        Obligation::Unproved => {
            before.command_phase == 2
                && before.intent_class == 1
                && before.released == Some(false)
                && before.outbox.is_none()
        }
        Obligation::Submitted => {
            before.command_phase == 3
                && before.intent_class == 2
                && before.released == Some(true)
                && before.outbox.is_some()
        }
    };
    need(valid && !before.locks.is_empty(), Failure::Forensic)?;
    let after = financial_snapshot(&mut store, intent)?;
    need(before == after, Failure::Forensic)?;
    println!(
        "PNDR_NATIVE_OBLIGATION_COMMAND_PHASE={}",
        after.command_phase
    );
    println!("PNDR_NATIVE_OBLIGATION_INTENT_CLASS={}", after.intent_class);
    println!(
        "PNDR_NATIVE_OBLIGATION_RELEASED={}",
        after.released.ok_or(Failure::Forensic)?
    );
    println!("PNDR_NATIVE_OBLIGATION_LOCK_COUNT={}", after.locks.len());
    println!(
        "PNDR_NATIVE_OBLIGATION_OUTBOX_PRESENT={}",
        after.outbox.is_some()
    );
    println!("PNDR_NATIVE_OBLIGATION_SELECTED_DATA_EQUAL=true");
    println!("PNDR_NATIVE_OBLIGATION_RUNTIME_CLOSURE_AUDITED=true");
    Ok(())
}
fn runtime_data_digest(store: &mut WalletStore) -> Result<Id> {
    let mut hash = Sha256::new();
    hash.update(b"PNDR-NATIVE-FORENSIC-RUNTIME-v1\0");
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = store
            .runtime_page(cursor.as_deref(), 32)
            .map_err(|_| Failure::Forensic)?;
        if page.is_empty() {
            break;
        }
        for (key, value) in &page {
            need(
                cursor.as_ref().is_none_or(|old| key > old),
                Failure::Forensic,
            )?;
            hash.update((key.len() as u64).to_be_bytes());
            hash.update(key);
            hash.update((value.len() as u64).to_be_bytes());
            hash.update(value);
        }
        cursor = Some(page.last().ok_or(Failure::Forensic)?.0.clone());
    }
    Ok(hash.finalize().into())
}
fn refused_native_mutation(
    loc: Location,
    local: String,
    cause: MutationRefusal,
    p: &PublicInputs,
    g: Arc<ApplicationGenesis>,
    original: &Original,
    authority: Arc<Authority>,
    deadline: Instant,
) -> Result<()> {
    let mut b = location(&loc, p, g.clone(), original, authority.clone(), deadline)?;
    let before_submissions = b.protected_fixture_submission_count();
    let intent = b
        .protected_fixture_command_intent(&local)
        .map_err(|_| Failure::Command)?;
    let (before, runtime_before, source_private) = {
        let (wallet, _) = b.protected_fixture_wallet_view();
        let source = wallet
            .store
            .joint_head()
            .map_err(|_| Failure::Forensic)?
            .private_selection()
            .map_err(head_failure)?;
        (
            financial_snapshot(&mut wallet.store, intent)?,
            runtime_data_digest(&mut wallet.store)?,
            source,
        )
    };
    let position = authority
        .diagnostic_position()
        .map_err(|_| Failure::Authority)?;
    let outcome = execute(&mut b, TypedRuntimeCommand::Receive { command_id: local });
    println!("PNDR_NATIVE_MUTATION_COMMAND_OK={}", outcome.is_ok());
    println!(
        "PNDR_NATIVE_MUTATION_COMMAND_BACKEND_ERROR={}",
        matches!(&outcome, Err(ActorError::Backend))
    );
    let receipt_query = authority.diagnostic_failure_since(position);
    println!(
        "PNDR_NATIVE_MUTATION_RECEIPT_QUERY_OK={}",
        receipt_query.is_ok()
    );
    println!(
        "PNDR_NATIVE_MUTATION_RECEIPT_PRESENT={}",
        matches!(&receipt_query, Ok(Some(_)))
    );
    println!(
        "PNDR_NATIVE_MUTATION_RECEIPT_QUERY_CLASS={}",
        authority_class(receipt_query.as_ref().map(|_| ()).map_err(|e| *e))
    );
    if let Ok(Some(receipt)) = &receipt_query {
        println!(
            "PNDR_NATIVE_MUTATION_REFUSAL_CLASS={}",
            authority_class(Err(receipt.error()))
        );
        println!(
            "PNDR_NATIVE_MUTATION_REFUSAL_STAGE={}",
            match receipt.stage() {
                FailureStage::Current => 1,
                FailureStage::Publish => 2,
                FailureStage::BeforeMaterialize => 3,
                FailureStage::AfterMaterialize => 4,
                FailureStage::Activate => 5,
                FailureStage::Open => 6,
            }
        );
        println!(
            "PNDR_NATIVE_MUTATION_REFUSAL_SEQUENCE={}",
            receipt.sequence()
        );
        println!(
            "PNDR_NATIVE_MUTATION_RECEIPT_CANDIDATE_PRESENT={}",
            receipt.candidate().is_some()
        );
        println!(
            "PNDR_NATIVE_MUTATION_RECEIPT_SOURCE_HEAD_MATCH={}",
            receipt
                .candidate()
                .map_or(receipt.head() == before.native.head, |c| c.parent
                    == before.native.head)
        );
        println!(
            "PNDR_NATIVE_MUTATION_RECEIPT_CANDIDATE_PARENT_MATCH={}",
            receipt
                .candidate()
                .is_some_and(|c| c.parent == before.native.head)
        );
    }
    need(
        matches!(outcome, Err(ActorError::Backend)),
        Failure::UnexpectedDenial,
    )?;
    let receipt = receipt_query
        .map_err(|_| Failure::Authority)?
        .ok_or(Failure::UnexpectedDenial)?;
    let expected = match cause {
        MutationRefusal::Stale => AuthorityError::Stale,
        MutationRefusal::Historical => AuthorityError::Historical,
        MutationRefusal::UnknownDecision => AuthorityError::UnknownDecision,
    };
    need(receipt.error() == expected, Failure::UnexpectedDenial)?;
    let stage = receipt.stage();
    let materialized = stage == FailureStage::AfterMaterialize;
    if let Some(candidate) = receipt.candidate() {
        need(
            candidate.parent == before.native.head
                && candidate.head == receipt.head()
                && candidate.command_kind == 1,
            Failure::Forensic,
        )?;
        let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
        command.extend(candidate.parent);
        command.extend(candidate.private_manifest);
        command.extend(candidate.public_record);
        command.push(1);
        need(
            candidate.command == <Id>::from(Sha256::digest(&command)),
            Failure::Forensic,
        )?;
    } else {
        need(
            stage == FailureStage::Current
                && receipt.head() == before.native.head
                && matches!(cause, MutationRefusal::Stale),
            Failure::Forensic,
        )?;
    }
    need(
        match cause {
            MutationRefusal::Stale => !materialized,
            MutationRefusal::Historical => matches!(
                stage,
                FailureStage::Publish | FailureStage::AfterMaterialize
            ),
            MutationRefusal::UnknownDecision => matches!(
                stage,
                FailureStage::Publish
                    | FailureStage::BeforeMaterialize
                    | FailureStage::AfterMaterialize
            ),
        },
        Failure::UnexpectedDenial,
    )?;
    let after_submissions = b.protected_fixture_submission_count();
    need(
        before_submissions == 0 && after_submissions == before_submissions,
        Failure::Forensic,
    )?;
    drop(b);
    let mut store = open_forensic_store(&loc, &g, original)?;
    let after = financial_snapshot(&mut store, intent)?;
    need(
        runtime_before == runtime_data_digest(&mut store)?,
        Failure::Forensic,
    )?;
    if materialized {
        let candidate = receipt.candidate().ok_or(Failure::Forensic)?;
        need(
            after.native.head == candidate.head
                && after.native.generation
                    == before
                        .native
                        .generation
                        .checked_add(1)
                        .ok_or(Failure::Forensic)?,
            Failure::Forensic,
        )?;
        let actual = store.joint_head().map_err(|_| Failure::Forensic)?;
        need(
            actual.private_manifest_hash().map_err(head_failure)? == candidate.private_manifest
                && actual.public_record_hash().map_err(head_failure)? == candidate.public_record,
            Failure::Forensic,
        )?;
        pndr_recovery::audit_materialized_parent(&mut store, &source_private)
            .map_err(|_| Failure::Forensic)?;
        need(
            before.command_phase == after.command_phase
                && before.released == after.released
                && before.intent_class == after.intent_class
                && before.intent_digest == after.intent_digest
                && before.locks == after.locks
                && before.outbox == after.outbox,
            Failure::Forensic,
        )?;
    } else {
        need(before == after, Failure::Forensic)?;
    }
    let current_class = authority_class(authority.check_current(after.native.head));
    need(
        matches!(current_class, 1 | 2 | 3 | 8 | 9),
        Failure::UnexpectedDenial,
    )?;
    println!(
        "PNDR_NATIVE_MUTATION_SELECTED_DATA_EQUAL={}",
        before.native == after.native
    );
    println!("PNDR_NATIVE_MUTATION_CANDIDATE_MATERIALIZED={materialized}");
    println!("PNDR_NATIVE_MUTATION_RUNTIME_DATA_EQUAL=true");
    println!("PNDR_NATIVE_MUTATION_FINANCIAL_RETENTION_AUDITED=true");
    println!("PNDR_NATIVE_MUTATION_CURRENT_CLASS={current_class}");
    println!("PNDR_NATIVE_MUTATION_SUBMISSIONS_BEFORE={before_submissions}");
    println!("PNDR_NATIVE_MUTATION_SUBMISSIONS_AFTER={after_submissions}");
    println!("PNDR_NATIVE_MUTATION_NO_CURRENT_WRITER=true");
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
            private_network: None,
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
fn refusal(a: &Authority, head: Id, protection: bool) -> Result<()> {
    // A parser/helper/availability fault is not relabelled as a fencing PASS.
    need(
        if protection {
            matches!(a.check_current(head), Err(AuthorityError::Guarded))
        } else {
            matches!(a.check_current(head), Err(AuthorityError::Stale))
        },
        Failure::UnexpectedDenial,
    )
}
fn command_refusal_fields(
    fields: Option<(FailureStage, AuthorityError, Id, bool)>,
    head: Id,
    protection: bool,
) -> Result<()> {
    let expected = if protection {
        AuthorityError::Guarded
    } else {
        AuthorityError::Stale
    };
    need(
        fields.is_some_and(|(stage, error, actual_head, candidate)| {
            stage == FailureStage::Current && error == expected && actual_head == head && !candidate
        }),
        Failure::UnexpectedDenial,
    )
}
fn command_refusal_receipt(
    a: &Authority,
    position: DiagnosticPosition<'_>,
    head: Id,
    protection: bool,
) -> Result<()> {
    // The independent precheck is outside this sequence interval. Only the
    // actual backend's first native authority guard may establish its cause;
    // local IO/poison/lease errors without a new receipt cannot pass.
    let receipt = a
        .diagnostic_failure_since(position)
        .map_err(|_| Failure::UnexpectedDenial)?;
    command_refusal_fields(
        receipt
            .as_ref()
            .map(|r| (r.stage(), r.error(), r.head(), r.candidate().is_some())),
        head,
        protection,
    )?;
    let receipt = receipt.ok_or(Failure::UnexpectedDenial)?;
    println!(
        "PNDR_NATIVE_REFUSAL_CAUSAL_CLASS={}",
        authority_class(Err(receipt.error()))
    );
    println!("PNDR_NATIVE_REFUSAL_CAUSAL_STAGE=1");
    println!("PNDR_NATIVE_REFUSAL_CAUSAL_SEQUENCE={}", receipt.sequence());
    Ok(())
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
    location: &Location,
    g: &ApplicationGenesis,
    original: &Original,
) -> Result<()> {
    let intent = b
        .protected_fixture_command_intent(&local)
        .map_err(|_| Failure::Command)?;
    let release = matches!(
        phase,
        CommandPhase::ReleaseDelayed | CommandPhase::ProtectionReleaseDelayed
    );
    let protection = matches!(
        phase,
        CommandPhase::ProtectionAdmissionDelayed | CommandPhase::ProtectionReleaseDelayed
    );
    if release {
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
        CommandPhase::AdmissionDelayed
            | CommandPhase::ReleaseDelayed
            | CommandPhase::ProtectionAdmissionDelayed
            | CommandPhase::ProtectionReleaseDelayed
    ) {
        let before_submissions = b.protected_fixture_submission_count();
        let before = {
            let (w, _) = b.protected_fixture_wallet_view();
            if !release {
                need(
                    w.store
                        .runtime_intent_unallocated(intent)
                        .map_err(|_| Failure::Forensic)?,
                    Failure::Forensic,
                )?;
            }
            financial_snapshot(&mut w.store, intent)?
        };
        need(
            if release {
                before.command_phase == 3
                    && before.intent_class == 2
                    && before.released == Some(false)
                    && before.outbox.is_some()
            } else {
                before.command_phase == 0 && before.intent_class == 0 && before.outbox.is_none()
            },
            Failure::Forensic,
        )?;
        barrier(
            pause.as_deref().ok_or(Failure::Plan)?,
            if !release { 1 } else { 3 },
            intent,
            deadline,
        )?;
        refusal(&a, before.native.head, protection)?;
        let position = a
            .diagnostic_position()
            .map_err(|_| Failure::UnexpectedDenial)?;
        let command = if release {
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
        command_refusal_receipt(&a, position, before.native.head, protection)?;
        refusal(&a, before.native.head, protection)?;
        complete_refusal(b, location, g, original, intent, before, before_submissions)?;
        if protection {
            println!("PNDR_NATIVE_PROTECTION_COMMAND_REFUSED=true");
        }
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
    let proof = RuntimeBackend::prove(job);
    need(proof.is_ok(), Failure::Proof)?;
    println!("PNDR_NATIVE_GENUINE_PROOF_COMPLETED=true");
    if matches!(phase, CommandPhase::ProveDelayed) {
        let before_submissions = b.protected_fixture_submission_count();
        let before = {
            let (w, _) = b.protected_fixture_wallet_view();
            financial_snapshot(&mut w.store, intent)?
        };
        need(
            before.command_phase == 2
                && before.intent_class == 1
                && before.released == Some(false)
                && before.outbox.is_none(),
            Failure::Forensic,
        )?;
        barrier(pause.as_deref().ok_or(Failure::Plan)?, 2, intent, deadline)?;
        refusal(&a, before.native.head, false)?;
        let position = a
            .diagnostic_position()
            .map_err(|_| Failure::UnexpectedDenial)?;
        need(
            matches!(
                b.apply_result(ticket, WorkerResult::Proof(proof)),
                Err(ActorError::Backend)
            ),
            Failure::UnexpectedDenial,
        )?;
        command_refusal_receipt(&a, position, before.native.head, false)?;
        refusal(&a, before.native.head, false)?;
        complete_refusal(b, location, g, original, intent, before, before_submissions)?;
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
    let key_metrics_before = crate::pndr_key_metrics::snapshot();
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
        Action::ConstructSiblingData {
            original_file: kit,
            descriptor_file,
            archive_file,
            quarantine_b,
            public_directory_b,
            quarantine_a,
            public_directory_a,
            command_b,
            command_a,
            descriptor_b_out,
            archive_b_out,
            descriptor_a_out,
            archive_a_out,
            receipt_out,
        } => {
            for path in [
                &descriptor_b_out,
                &archive_b_out,
                &descriptor_a_out,
                &archive_a_out,
                &receipt_out,
            ] {
                absent(path)?;
            }
            need(command_a != command_b, Failure::Plan)?;
            let original = original_file(&kit, &enrolled)?;
            let capture = Arc::new(std::sync::Mutex::new(None));
            let (recording, recording_original) =
                plan.authority.connect_transport(Some(capture.clone()))?;
            need(recording_original.0 == original.0, Failure::Original)?;
            let mut bound_b = history_bound(
                &original,
                &descriptor_file,
                &archive_file,
                &quarantine_b,
                &public_directory_b,
                &plan.public,
                &g,
                deadline,
            )?;
            let base_b = bound_b
                .retained_selection_data()
                .map_err(|_| Failure::Archive)?;
            // Runtime construction may initialize META in an empty wallet.
            // This producer requires actual retained META and cannot mistake a
            // startup publication for the intended Receive candidate.
            need(
                bound_b
                    .guarded_data()
                    .map_err(|_| Failure::Archive)?
                    .runtime_record(b"meta")
                    .map_err(|_| Failure::Archive)?
                    .is_some(),
                Failure::Archive,
            )?;
            let (store_b, view_b) = bound_b
                .into_authorized(recording.clone(), &g, &public_directory_b)
                .map_err(|_| Failure::Authority)?;
            let mut b = backend(
                store_b,
                view_b,
                public_directory_b.clone(),
                &plan.public,
                g.clone(),
                deadline,
            )?;
            let before_b = {
                let (wallet, _) = b.protected_fixture_wallet_view();
                let selected = pndr_recovery::selected_native_data(&mut wallet.store)
                    .map_err(|_| Failure::Archive)?;
                need(selected.same(&base_b), Failure::Forensic)?;
                pndr_recovery::selected_financial_data(&mut wallet.store)
                    .map_err(|_| Failure::Forensic)?
            };
            let position = recording
                .diagnostic_position()
                .map_err(|_| Failure::Authority)?;
            need(
                matches!(
                    execute(
                        &mut b,
                        TypedRuntimeCommand::Receive {
                            command_id: command_b
                        }
                    ),
                    Err(ActorError::Backend)
                ),
                Failure::UnexpectedDenial,
            )?;
            let failure = recording
                .diagnostic_failure_since(position)
                .map_err(|_| Failure::Authority)?
                .ok_or(Failure::UnexpectedDenial)?;
            need(
                failure.error() == AuthorityError::UnknownDecision
                    && failure.stage() == FailureStage::Publish,
                Failure::UnexpectedDenial,
            )?;
            let staged = capture
                .lock()
                .map_err(|_| Failure::Forensic)?
                .take()
                .ok_or(Failure::Forensic)?;
            need(
                failure
                    .candidate()
                    .is_some_and(|native| *native == staged.binding)
                    && staged.binding.parent == before_b.head
                    && staged.binding.command_kind == 1
                    && staged.binding.head != before_b.head,
                Failure::Forensic,
            )?;
            let submissions_b = b.protected_fixture_submission_count();
            need(submissions_b == 0, Failure::Forensic)?;
            drop(b); // Retain the poisoned B destination; never clear or reset it.
            let loc_b = Location::Recovered {
                quarantine: quarantine_b.clone(),
                public_directory: PathBuf::new(),
            };
            let mut forensic_b = open_forensic_store(&loc_b, &g, &original)?;
            need(
                pndr_recovery::selected_financial_data(&mut forensic_b)
                    .map_err(|_| Failure::Forensic)?
                    == before_b,
                Failure::Forensic,
            )?;
            drop(forensic_b);
            authority
                .verify_existing(before_b.head)
                .map_err(|_| Failure::CurrentControl)?;
            write_private(&descriptor_b_out, &staged.descriptor)?;
            write_private(&archive_b_out, &staged.archive)?;
            // A is restored from the complete same immutable base DATA in a
            // separate absent guarded destination and genuinely re-authorized.
            let mut bound_a = history_bound(
                &original,
                &descriptor_file,
                &archive_file,
                &quarantine_a,
                &public_directory_a,
                &plan.public,
                &g,
                deadline,
            )?;
            let base_a = bound_a
                .retained_selection_data()
                .map_err(|_| Failure::Archive)?;
            need(base_a.same(&base_b), Failure::Forensic)?;
            let (store_a, view_a) = bound_a
                .into_authorized(authority.clone(), &g, &public_directory_a)
                .map_err(|_| Failure::Authority)?;
            let mut a = backend(
                store_a,
                view_a,
                public_directory_a.clone(),
                &plan.public,
                g.clone(),
                deadline,
            )?;
            {
                let (wallet, _) = a.protected_fixture_wallet_view();
                let selected = pndr_recovery::selected_native_data(&mut wallet.store)
                    .map_err(|_| Failure::Archive)?;
                need(selected.same(&base_b), Failure::Forensic)?;
            }
            let response = execute(
                &mut a,
                TypedRuntimeCommand::Receive {
                    command_id: command_a,
                },
            )
            .map_err(|_| Failure::Native)?;
            need(
                response.status == ResponseStatus::Observed && response.receive_address.is_some(),
                Failure::Native,
            )?;
            let (selected_a, head_a) = {
                let (wallet, _) = a.protected_fixture_wallet_view();
                let selected = pndr_recovery::selected_native_data(&mut wallet.store)
                    .map_err(|_| Failure::Archive)?;
                let head = wallet
                    .store
                    .joint_head()
                    .map_err(|_| Failure::Archive)?
                    .selection_hash()
                    .map_err(head_failure)?;
                let d = pndr_recovery::export_joint(&mut wallet.store, &original, &archive_a_out)
                    .map_err(|_| Failure::Archive)?;
                write_private(
                    &descriptor_a_out,
                    &d.encode().map_err(|_| Failure::Archive)?,
                )?;
                (selected, head)
            };
            let d_b = pndr_recovery::JointDescriptor::decode(&staged.descriptor, &original)
                .map_err(|_| Failure::Archive)?;
            let head_b: Id = Sha256::digest(d_b.selected_head_data()).into();
            let submissions_a = a.protected_fixture_submission_count();
            need(
                selected_a.generation
                    == base_b.generation.checked_add(1).ok_or(Failure::Forensic)?
                    && d_b.selected_generation_data() == selected_a.generation
                    && staged.binding.head == head_b
                    && head_a != head_b
                    && submissions_a == 0,
                Failure::Forensic,
            )?;
            authority
                .verify_existing(head_a)
                .map_err(|_| Failure::CurrentControl)?;
            let mut receipt = Zeroizing::new(b"PNDR-NATIVE-SIBLING-DATA-v1\n".to_vec());
            receipt.extend(original.0);
            receipt.extend(before_b.head);
            receipt.extend(head_a);
            receipt.extend(head_b);
            receipt.extend(Sha256::digest(&*read_private(&descriptor_a_out, 4096)?));
            receipt.extend(Sha256::digest(&*staged.descriptor));
            receipt.extend(
                crate::indexed_store::pndr_native::archive_digest(&archive_a_out)
                    .map_err(|_| Failure::Archive)?
                    .0,
            );
            receipt.extend(Sha256::digest(&*staged.archive));
            receipt.extend(base_b.generation.to_be_bytes());
            receipt.extend(selected_a.generation.to_be_bytes());
            write_private(&receipt_out, &receipt)?;
            crate::pndr_key_metrics::snapshot()
                .restored(key_metrics_before, "SIBLING_CONSTRUCTOR")
                .map_err(|_| Failure::KeyMetrics)?;
            println!("PNDR_NATIVE_SIBLING_STAGE_ONLY_CAPTURE=true");
            println!("PNDR_NATIVE_SIBLING_BASE_SELECTION_RETAINED=true");
            println!("PNDR_NATIVE_SIBLING_SELECTED_A_CURRENT=true");
            println!("PNDR_NATIVE_SIBLING_DISTINCT_HEADS=true");
            println!(
                "PNDR_NATIVE_SIBLING_FINANCIAL_SUBMISSIONS={}",
                submissions_a
                    .checked_add(submissions_b)
                    .ok_or(Failure::Forensic)?
            );
        }
        Action::ConstructMissingNativeDependency {
            original_file: kit,
            descriptor_file,
            archive_file,
            quarantine,
            public_directory,
            bad_descriptor_out,
            bad_archive_out,
            receipt_out,
            helper_request_out,
            valid_helper_request_out,
        } => {
            for path in [
                &bad_descriptor_out,
                &bad_archive_out,
                &receipt_out,
                &helper_request_out,
                &valid_helper_request_out,
            ] {
                absent(path)?;
            }
            let original = original_file(&kit, &enrolled)?;
            let mut bound = history_bound(
                &original,
                &descriptor_file,
                &archive_file,
                &quarantine,
                &public_directory,
                &plan.public,
                &g,
                deadline,
            )?;
            let descriptor = read_private(&descriptor_file, 4096)?;
            let archive = read_private(&archive_file, 64 * 1024 * 1024)?;
            let altered = bound
                .missing_dependency_data(&original, &descriptor, &archive)
                .map_err(|_| Failure::Archive)?;
            write_private(&bad_archive_out, &altered.archive)?;
            write_private(&bad_descriptor_out, &altered.descriptor)?;
            write_private(&receipt_out, &altered.receipt)?;
            write_private(&helper_request_out, &altered.helper_request)?;
            write_private(&valid_helper_request_out, &altered.valid_helper_request)?;
            bound.check_current().map_err(|_| Failure::Archive)?;
            crate::pndr_key_metrics::snapshot()
                .restored(key_metrics_before, "ARCHIVE_FAULT_CONSTRUCTOR")
                .map_err(|_| Failure::KeyMetrics)?;
            println!("PNDR_NATIVE_ARCHIVE_FAULT_ORIGINAL_HISTORY_COMPLETE=true");
            println!("PNDR_NATIVE_ARCHIVE_FAULT_REQUIRED_FRAME_OMITTED=1");
            println!("PNDR_NATIVE_ARCHIVE_FAULT_ONLY_OUTER_STREAM_BINDING_CHANGED=true");
            println!("PNDR_NATIVE_ARCHIVE_FAULT_DATA_ONLY=true");
        }
        Action::ExpectRecoveryRefusal { challenge } => {
            expect_recovery_refusal(challenge, &enrolled, &plan.public, &g, deadline)?;
            crate::pndr_key_metrics::snapshot()
                .restored(key_metrics_before, "RECOVERY_REFUSAL")
                .map_err(|_| Failure::KeyMetrics)?;
        }
        Action::RefusedNativeMutation {
            location: loc,
            local_command,
            cause,
        } => {
            refused_native_mutation(
                loc,
                local_command,
                cause,
                &plan.public,
                g,
                &enrolled,
                authority,
                deadline,
            )?;
        }
        Action::InspectObligation {
            quarantine,
            local_command,
            expected,
        } => {
            inspect_obligation(quarantine, local_command, expected, &g, &enrolled)?;
        }
        Action::ActivateRefused {
            original_file: kit,
            descriptor_file,
            archive_file,
            quarantine,
            public_directory,
            cause,
        } => {
            let original = original_file(&kit, &enrolled)?;
            absent(&public_directory)?;
            let raw = read_private(&descriptor_file, 4096)?;
            let guarded =
                pndr_recovery::reopen_guarded_joint(&original, &raw, &archive_file, &quarantine)
                    .map_err(|_| Failure::Archive)?;
            let mut bound = guarded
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
            let before = pndr_recovery::selected_financial_data(
                bound.guarded_data().map_err(|_| Failure::Forensic)?,
            )
            .map_err(|_| Failure::Forensic)?;
            let marker = read_private(&quarantine.join("keyring/pndr-publication-v1"), 512)?;
            need(
                marker.as_slice() == b"PNDR-NATIVE-GUARDED-v1\n",
                Failure::Guard,
            )?;
            let position = authority
                .diagnostic_position()
                .map_err(|_| Failure::Authority)?;
            let outcome = bound.into_authorized(authority.clone(), &g, &public_directory);
            println!("PNDR_NATIVE_ACTIVATION_OUTCOME_OK={}", outcome.is_ok());
            println!(
                "PNDR_NATIVE_ACTIVATION_WALLET_ERROR_CLASS={}",
                match &outcome {
                    Ok(_) => 0,
                    Err(WalletError::PersistenceUncertain) => 1,
                    Err(WalletError::JournalRollback) => 2,
                    Err(WalletError::Io) => 3,
                    Err(_) => 4,
                }
            );
            let receipt_query = authority.diagnostic_failure_since(position);
            println!(
                "PNDR_NATIVE_ACTIVATION_RECEIPT_QUERY_OK={}",
                receipt_query.is_ok()
            );
            println!(
                "PNDR_NATIVE_ACTIVATION_RECEIPT_PRESENT={}",
                matches!(&receipt_query, Ok(Some(_)))
            );
            println!(
                "PNDR_NATIVE_ACTIVATION_RECEIPT_QUERY_CLASS={}",
                authority_class(receipt_query.as_ref().map(|_| ()).map_err(|e| *e))
            );
            if let Ok(Some(receipt)) = &receipt_query {
                println!(
                    "PNDR_NATIVE_ACTIVATION_REFUSAL_CLASS={}",
                    authority_class(Err(receipt.error()))
                );
                println!(
                    "PNDR_NATIVE_ACTIVATION_REFUSAL_STAGE={}",
                    match receipt.stage() {
                        FailureStage::Current => 1,
                        FailureStage::Publish => 2,
                        FailureStage::BeforeMaterialize => 3,
                        FailureStage::AfterMaterialize => 4,
                        FailureStage::Activate => 5,
                        FailureStage::Open => 6,
                    }
                );
                println!(
                    "PNDR_NATIVE_ACTIVATION_REFUSAL_SEQUENCE={}",
                    receipt.sequence()
                );
                println!(
                    "PNDR_NATIVE_ACTIVATION_RECEIPT_SOURCE_HEAD_MATCH={}",
                    receipt.head() == before.head
                );
                println!(
                    "PNDR_NATIVE_ACTIVATION_RECEIPT_CANDIDATE_PRESENT={}",
                    receipt.candidate().is_some()
                );
            }
            let error = match outcome {
                Ok(_) => return Err(Failure::UnexpectedDenial),
                Err(error) => error,
            };
            let receipt = receipt_query
                .map_err(|_| Failure::Authority)?
                .ok_or(Failure::UnexpectedDenial)?;
            let expected = match cause {
                ActivationRefusal::Unavailable => AuthorityError::Unavailable,
                ActivationRefusal::Guarded => AuthorityError::Guarded,
                ActivationRefusal::Stale => AuthorityError::Stale,
            };
            need(
                receipt.stage() == FailureStage::Activate
                    && receipt.head() == before.head
                    && receipt.candidate().is_none()
                    && receipt.error() == expected,
                Failure::UnexpectedDenial,
            )?;
            need(
                match cause {
                    ActivationRefusal::Stale => matches!(error, WalletError::JournalRollback),
                    _ => matches!(error, WalletError::PersistenceUncertain),
                },
                Failure::UnexpectedDenial,
            )?;
            let loc = Location::Recovered {
                quarantine: quarantine.clone(),
                public_directory: PathBuf::new(),
            };
            let mut store = open_forensic_store(&loc, &g, &original)?;
            let after = pndr_recovery::selected_financial_data(&mut store)
                .map_err(|_| Failure::Forensic)?;
            need(
                before == after
                    && marker.as_slice()
                        == read_private(&quarantine.join("keyring/pndr-publication-v1"), 512)?
                            .as_slice(),
                Failure::Forensic,
            )?;
            crate::pndr_key_metrics::snapshot()
                .restored(key_metrics_before, "ACTIVATE_REFUSED")
                .map_err(|_| Failure::KeyMetrics)?;
            println!("PNDR_NATIVE_ACTIVATION_SELECTED_DATA_EQUAL=true");
            println!("PNDR_NATIVE_ACTIVATION_GUARD_MARKER_EQUAL=true");
            println!("PNDR_NATIVE_ACTIVATION_NO_WRITER=true");
        }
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
                crate::pndr_key_metrics::snapshot()
                    .restored(key_metrics_before, "RESTORE_GUARDED")
                    .map_err(|_| Failure::KeyMetrics)?;
                println!("PNDR_NATIVE_RECOVERY_REMAINS_GUARDED=true");
            } else {
                let (mut s, v) = bound
                    .into_authorized(authority, &g, &public_directory)
                    .map_err(|_| Failure::Authority)?;
                s.check_native_writable().map_err(|_| Failure::Authority)?;
                s.audit().map_err(|_| Failure::Archive)?;
                let _ = WalletV2::from_store(s);
                drop(v);
                crate::pndr_key_metrics::snapshot()
                    .restored(key_metrics_before, "RESTORE")
                    .map_err(|_| Failure::KeyMetrics)?;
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
            let _ = WalletV2::from_store(s);
            drop(v);
            crate::pndr_key_metrics::snapshot()
                .restored(key_metrics_before, "ACTIVATE")
                .map_err(|_| Failure::KeyMetrics)?;
            println!("PNDR_NATIVE_RECOVERY_ACTIVATED=true");
        }
        Action::ProbePublication { quarantine } => {
            let loc = Location::Recovered {
                quarantine,
                public_directory: PathBuf::new(),
            };
            let mut store = open_forensic_store(&loc, &g, &enrolled)?;
            let before = pndr_recovery::selected_financial_data(&mut store)
                .map_err(|_| Failure::Forensic)?;
            let class = authority_class(authority.check_current(before.head));
            let after = pndr_recovery::selected_financial_data(&mut store)
                .map_err(|_| Failure::Forensic)?;
            need(before == after, Failure::Forensic)?;
            need(
                matches!(
                    store.check_native_writable(),
                    Err(WalletError::PersistenceUncertain)
                ),
                Failure::Forensic,
            )?;
            println!("PNDR_NATIVE_PUBLICATION_PROBE_CLASS={class}");
            println!("PNDR_NATIVE_PUBLICATION_PROBE_READ_ONLY=true");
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
                g.clone(),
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
                &loc,
                &g,
                &enrolled,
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

#[test]
fn publication_probe_preserves_authority_failure_classes() {
    assert_eq!(authority_class(Ok(())), 0);
    for (error, class) in [
        (AuthorityError::Unavailable, 1),
        (AuthorityError::Guarded, 2),
        (AuthorityError::Stale, 3),
        (AuthorityError::Fork, 4),
        (AuthorityError::Protocol, 5),
        (AuthorityError::Permissions, 6),
        (AuthorityError::Io, 7),
        (AuthorityError::UnknownDecision, 8),
        (AuthorityError::Historical, 9),
    ] {
        assert_eq!(authority_class(Err(error)), class);
    }
}

#[test]
fn command_causal_receipt_accepts_exact_current_stale_and_guarded() {
    for (error, protection) in [
        (AuthorityError::Stale, false),
        (AuthorityError::Guarded, true),
    ] {
        assert!(
            command_refusal_fields(
                Some((FailureStage::Current, error, [1; 32], false)),
                [1; 32],
                protection
            )
            .is_ok()
        );
    }
}
#[test]
fn command_causal_receipt_refuses_backend_error_without_new_receipt() {
    assert!(command_refusal_fields(None, [1; 32], false).is_err());
    assert!(command_refusal_fields(None, [1; 32], true).is_err());
}
#[test]
fn command_causal_receipt_refuses_wrong_native_head() {
    assert!(
        command_refusal_fields(
            Some((FailureStage::Current, AuthorityError::Stale, [2; 32], false)),
            [1; 32],
            false
        )
        .is_err()
    );
}
#[test]
fn command_causal_receipt_refuses_other_publication_stage() {
    for stage in [
        FailureStage::Publish,
        FailureStage::BeforeMaterialize,
        FailureStage::AfterMaterialize,
        FailureStage::Activate,
        FailureStage::Open,
    ] {
        assert!(
            command_refusal_fields(
                Some((stage, AuthorityError::Stale, [1; 32], false)),
                [1; 32],
                false
            )
            .is_err()
        );
    }
}
#[test]
fn command_causal_receipt_refuses_candidate_bearing_failure() {
    assert!(
        command_refusal_fields(
            Some((FailureStage::Current, AuthorityError::Stale, [1; 32], true)),
            [1; 32],
            false
        )
        .is_err()
    );
}
#[test]
fn command_causal_receipt_refuses_wrong_class_and_unrelated_io() {
    for error in [
        AuthorityError::Unavailable,
        AuthorityError::Guarded,
        AuthorityError::Fork,
        AuthorityError::Protocol,
        AuthorityError::Permissions,
        AuthorityError::Io,
        AuthorityError::UnknownDecision,
        AuthorityError::Historical,
    ] {
        assert!(
            command_refusal_fields(
                Some((FailureStage::Current, error, [1; 32], false)),
                [1; 32],
                false
            )
            .is_err()
        );
    }
    assert!(
        command_refusal_fields(
            Some((FailureStage::Current, AuthorityError::Stale, [1; 32], false)),
            [1; 32],
            true
        )
        .is_err()
    );
}
