//! Public, default-off headless entry point for an already enrolled PNDR owner.
//!
//! The private launch configuration selects exact local artifacts and enrolled
//! authorities. Payment commands carry no signing material or provider inputs.
//! Opening unpublished and published state are explicit separate operations;
//! failure never triggers enrollment, bootstrap, reset or a different opener.

use crate::{
    pndr_contact_runtime::ContactRuntime,
    pndr_import_history,
    pndr_owner_backend::{PndrOwnerBackend, PndrOwnerBackendConfig, ReleaseTarget},
    pndr_owner_services::{OwnerServiceConfig, PndrOwnerServices, WorkerPin},
    pndr_request_mailbox::{PinnedRequestMailboxWorker, RequestCatalogFloor},
    pndr_request_runtime::{RequestRuntime, RequestRuntimeConfig},
    pndr_request_worker::PinnedRequestWorker,
    pndr_seal::PinnedSealWorker,
    pndr_send_contact::PinnedContactWorker,
    runtime_actor::{ActorError, ActorReport, RuntimeActor},
    wallet_store::WalletStore,
    wallet_v2::WalletV2,
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::VerifiedIncremental,
    joint_head::{Context as JointContext, OpenedJointHead},
};
use cec_core::Id;
use cec_crypto::{ProfileArtifacts, pndr_contacts::RequestContext};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub const SCHEMA: &str = "cec-pndr-owner-runtime-v1";

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedFile {
    pub path: PathBuf,
    pub sha256_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextBinding {
    pub network_hex: String,
    pub config_hex: String,
    pub profile_hex: String,
    pub genesis_hex: String,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenMode {
    Unpublished,
    Published,
}

/// Explicit fixture release has no remote transport. Private release consumes
/// the existing original-manifest selection, including its normal trust checks.
#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReleaseSettings {
    OfflineFixture {
        path: PathBuf,
    },
    Private {
        selection: PinnedFile,
        maximum_response_bytes: usize,
        timeout_ms: u64,
    },
}

/// Archive envelope admission is an explicit local deployment selection.
#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveCodecSettings {
    #[default]
    J3,
    J4,
    J5,
    J6,
}
impl From<ArchiveCodecSettings> for cec_abci::pndr_transport::ArchiveCodec {
    fn from(value: ArchiveCodecSettings) -> Self {
        match value {
            ArchiveCodecSettings::J3 => Self::J3,
            ArchiveCodecSettings::J4 => Self::J4,
            ArchiveCodecSettings::J5 => Self::J5,
            ArchiveCodecSettings::J6 => Self::J6,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSettings {
    #[serde(default)]
    pub archive_codec: ArchiveCodecSettings,
    pub endpoint_root: PathBuf,
    pub enrollment: PinnedFile,
    pub writer_context: PinnedFile,
    pub original: PinnedFile,
    pub recovery_backend: PinnedFile,
    pub clock: PathBuf,
    pub recipient_key_cipher: PinnedFile,
    pub sender_key_cipher: PinnedFile,
    pub discovery_original: PinnedFile,
    pub discovery_key_cipher: PinnedFile,
    pub archive_worker: PinnedFile,
    pub archive_verifier: PinnedFile,
    pub envelope_worker: PinnedFile,
    pub provider_worker: PinnedFile,
    pub required_until: u64,
}

/// Original public catalog coordinates, retained independently with enrollment.
/// The request worker still authenticates the actual catalog/head/page evidence.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestFloor {
    pub network_hex: String,
    pub service_hex: String,
    pub namespace_hex: String,
    pub catalog_hex: String,
    pub config_hex: String,
    pub count: u64,
    pub tail_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestSettings {
    pub signer_worker: PinnedFile,
    pub mailbox_worker: PinnedFile,
    pub authority_file: PinnedFile,
    pub incoming_kit: PinnedFile,
    /// Full independently trusted contact root -> original scoped mailbox kit.
    pub outgoing_kits: BTreeMap<String, PinnedFile>,
    pub incoming_floor: RequestFloor,
    pub timeout_ms: u64,
}

/// Owner-only launch DATA. It opens enrolled software-backed state and never
/// provisions a new identity, wallet, recovery backend, grant or route.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerRuntimeConfig {
    pub schema: String,
    pub owner_root: PathBuf,
    pub wallet_directory: PathBuf,
    /// Explicit restored archive layout. The publication-aware opener still
    /// authenticates the selected head and current writer; DATA grants no lease.
    #[serde(default)]
    pub restored_indexed_directory: Option<PathBuf>,
    pub keyring_directory: PathBuf,
    pub socket: PathBuf,
    pub open_mode: OpenMode,
    pub expected: ContextBinding,
    pub own_contact_root_hex: String,
    pub own_change_root_hex: String,
    pub engine_genesis: PinnedFile,
    pub history_helper: PinnedFile,
    pub history_blocks: PathBuf,
    pub public_pages: PathBuf,
    pub contact_history_worker: PinnedFile,
    pub seal_worker: PinnedFile,
    pub services: ServiceSettings,
    pub release: ReleaseSettings,
    pub requests: Option<RequestSettings>,
    pub startup_timeout_seconds: u64,
    pub proof_timeout_seconds: u64,
    pub seal_timeout_ms: u64,
    /// Only the native replay target; the configured signed history establishes
    /// finality independently. Omit when history is advanced by another caller.
    pub history_target: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq, thiserror::Error, Debug)]
pub enum Error {
    #[error("PNDR_OWNER_CONFIGURATION")]
    Configuration,
    #[error("PNDR_OWNER_PRIVATE_STATE")]
    PrivateState,
    #[error("PNDR_OWNER_ARTIFACT_PIN")]
    ArtifactPin,
    #[error("PNDR_OWNER_NATIVE_GENESIS")]
    Genesis,
    #[error("PNDR_OWNER_WALLET_OPEN")]
    Wallet,
    #[error("PNDR_OWNER_ACTOR")]
    Actor,
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerOutcome {
    Stopped,
    Failed,
}

/// Runtime counters only, never a payment result, amount or recipient identifier.
#[derive(Serialize)]
pub struct OwnerRuntimeReport {
    pub schema: &'static str,
    pub outcome: OwnerOutcome,
    pub terminal_error: Option<&'static str>,
    pub terminal_stage: Option<&'static str>,
    pub terminal_wallet_error: Option<&'static str>,
    pub proof_jobs_started: u64,
    pub network_jobs_started: u64,
    pub proof_max_concurrency: usize,
    pub network_max_concurrency: usize,
    pub stale_results_retained: u64,
    pub deferred_results_retained: u64,
    pub worker_failures: u64,
    pub queue_deferrals: u64,
}

/// Dropping the handle uses the common actor's orderly worker cleanup. Explicit
/// stop/join also returns the actual final counters and terminal actor outcome.
pub struct OwnerRuntimeHandle {
    actor: Option<RuntimeActor>,
}

fn id(raw: &str) -> Result<Id> {
    if !crate::pndr_api::hex_id(raw, 64) {
        return Err(Error::Configuration);
    }
    hex::decode(raw)
        .map_err(|_| Error::Configuration)?
        .try_into()
        .map_err(|_| Error::Configuration)
}

fn canonical(path: &Path) -> Result<()> {
    if !path.is_absolute()
        || path.components().any(|part| {
            matches!(
                part,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
        || path.canonicalize().map_err(|_| Error::PrivateState)? != path
    {
        return Err(Error::PrivateState);
    }
    Ok(())
}

fn private_directory(path: &Path) -> Result<()> {
    canonical(path)?;
    let metadata = fs::symlink_metadata(path).map_err(|_| Error::PrivateState)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o700
    {
        return Err(Error::PrivateState);
    }
    Ok(())
}

impl PinnedFile {
    pub(crate) fn worker(&self) -> Result<WorkerPin> {
        canonical(&self.path)?;
        let hash = id(&self.sha256_hex)?;
        PinnedSealWorker::pin(&self.path, hash).map_err(|_| Error::ArtifactPin)?;
        Ok(WorkerPin {
            path: self.path.clone(),
            sha256: hash,
        })
    }
    pub(crate) fn private_bytes(&self, maximum: usize) -> Result<Zeroizing<Vec<u8>>> {
        canonical(&self.path)?;
        let bytes = Zeroizing::new(
            crate::secret_store::read_private(&self.path, maximum)
                .map_err(|_| Error::PrivateState)?,
        );
        if <Id>::from(Sha256::digest(bytes.as_slice())) != id(&self.sha256_hex)? {
            return Err(Error::ArtifactPin);
        }
        Ok(bytes)
    }
    pub(crate) fn private_path(&self, maximum: usize) -> Result<PathBuf> {
        self.private_bytes(maximum)?;
        Ok(self.path.clone())
    }
}

impl RequestSettings {
    fn checked(self, network: Id) -> Result<RequestRuntime> {
        let signer = self.signer_worker.worker()?;
        let mailbox = self.mailbox_worker.worker()?;
        if self.timeout_ms == 0 || self.timeout_ms > 120_000 {
            return Err(Error::Configuration);
        }
        let mut outgoing_kits = BTreeMap::new();
        for (root, kit) in self.outgoing_kits {
            let root = id(&root)?;
            cec_crypto::pndr_contacts::ContactPublicKey::parse(root)
                .map_err(|_| Error::Configuration)?;
            if outgoing_kits
                .insert(root, kit.private_path(16384)?)
                .is_some()
            {
                return Err(Error::Configuration);
            }
        }
        let floor = self.incoming_floor;
        let floor = RequestCatalogFloor {
            network: id(&floor.network_hex)?,
            service: id(&floor.service_hex)?,
            namespace: id(&floor.namespace_hex)?,
            catalog: id(&floor.catalog_hex)?,
            config: id(&floor.config_hex)?,
            count: floor.count,
            tail: id(&floor.tail_hex)?,
        };
        if floor.network != network {
            return Err(Error::Configuration);
        }
        RequestRuntime::new(RequestRuntimeConfig {
            signer: Arc::new(
                PinnedRequestWorker::pin(&signer.path, signer.sha256)
                    .map_err(|_| Error::ArtifactPin)?,
            ),
            mailbox: Arc::new(
                PinnedRequestMailboxWorker::pin(&mailbox.path, mailbox.sha256)
                    .map_err(|_| Error::ArtifactPin)?,
            ),
            authority_file: self.authority_file.private_path(16384)?,
            incoming_kit: self.incoming_kit.private_path(16384)?,
            outgoing_kits,
            incoming_floor: floor,
            timeout: Duration::from_millis(self.timeout_ms),
        })
        .map_err(|_| Error::Configuration)
    }
}

impl OwnerRuntimeHandle {
    pub fn start_file(configuration: &Path) -> Result<Self> {
        canonical(configuration)?;
        let raw = Zeroizing::new(
            crate::secret_store::read_private(configuration, 128 * 1024)
                .map_err(|_| Error::PrivateState)?,
        );
        let config = serde_json::from_slice(&raw).map_err(|_| Error::Configuration)?;
        Self::start(config)
    }

    pub fn start(config: OwnerRuntimeConfig) -> Result<Self> {
        if config.schema != SCHEMA
            || config.startup_timeout_seconds == 0
            || config.startup_timeout_seconds > 1800
            || config.proof_timeout_seconds == 0
            || config.proof_timeout_seconds > 1800
            || config.seal_timeout_ms == 0
            || config.seal_timeout_ms > 120_000
        {
            return Err(Error::Configuration);
        }
        for directory in [
            &config.owner_root,
            &config.wallet_directory,
            &config.keyring_directory,
            &config.public_pages,
            &config.history_blocks,
        ] {
            private_directory(directory)?;
        }
        let socket_parent = config.socket.parent().ok_or(Error::PrivateState)?;
        private_directory(socket_parent)?;
        if !config.socket.is_absolute()
            || config.socket.components().any(|part| {
                matches!(
                    part,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return Err(Error::PrivateState);
        }
        let helper = config.history_helper.worker()?;
        let engine_sha = id(&config.engine_genesis.sha256_hex)?;
        config.engine_genesis.private_bytes(32 * 1024 * 1024)?;
        let expected_context = RequestContext {
            network: id(&config.expected.network_hex)?,
            config: id(&config.expected.config_hex)?,
            profile: id(&config.expected.profile_hex)?,
            genesis: id(&config.expected.genesis_hex)?,
        };
        let genesis = Arc::new(
            ApplicationGenesis::load_pndr_evaluation_with_cancel(
                &helper.path,
                &config.engine_genesis.path,
                engine_sha,
                expected_context.config,
                ProfileArtifacts::embedded(),
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(config.startup_timeout_seconds),
            )
            .map_err(|_| Error::Genesis)?,
        );
        let context = genesis.ledger().context();
        if context.network != expected_context.network
            || context.config != expected_context.config
            || context.profile != expected_context.profile
            || genesis.ledger().genesis_hash() != expected_context.genesis
        {
            return Err(Error::Genesis);
        }
        let contact_pin = config.contact_history_worker.worker()?;
        let seal_pin = config.seal_worker.worker()?;
        let own_root = id(&config.own_contact_root_hex)?;
        let change_root = id(&config.own_change_root_hex)?;
        cec_crypto::pndr_contacts::ContactPublicKey::parse(own_root)
            .map_err(|_| Error::Configuration)?;
        cec_crypto::pndr_contacts::ContactPublicKey::parse(change_root)
            .map_err(|_| Error::Configuration)?;
        if own_root == [0; 32] || change_root == [0; 32] {
            return Err(Error::Configuration);
        }
        let contact = ContactRuntime {
            own_root,
            change_root,
            context: expected_context,
            worker: PinnedContactWorker::pin(&contact_pin.path, contact_pin.sha256)
                .map_err(|_| Error::ArtifactPin)?,
        };
        let service = config.services;
        if service.enrollment.path != service.endpoint_root.join("enrollment")
            || !service.writer_context.path.starts_with(&config.owner_root)
        {
            return Err(Error::Configuration);
        }
        service.enrollment.private_bytes(16384)?;
        service.writer_context.private_bytes(40)?;
        let services = Arc::new(
            PndrOwnerServices::new(
                OwnerServiceConfig {
                    archive_codec: service.archive_codec.into(),
                    owner_root: config.owner_root.clone(),
                    original: service.original.private_path(160)?,
                    recovery_backend: service.recovery_backend.private_path(16384)?,
                    endpoint_root: service.endpoint_root,
                    writer_context: service.writer_context.path,
                    clock: service.clock,
                    recipient_key_cipher: service.recipient_key_cipher.private_path(65536)?,
                    sender_key_cipher: service.sender_key_cipher.private_path(65536)?,
                    discovery_original: service.discovery_original.private_path(16384)?,
                    discovery_key_cipher: service.discovery_key_cipher.private_path(65536)?,
                    archive_worker: service.archive_worker.worker()?,
                    archive_verifier: service.archive_verifier.worker()?,
                    envelope_worker: service.envelope_worker.worker()?,
                    provider_worker: service.provider_worker.worker()?,
                    history_helper: helper,
                    engine_genesis: config.engine_genesis.path,
                    history_blocks: config.history_blocks,
                    public_pages: config.public_pages.clone(),
                    required_until: service.required_until,
                },
                genesis.clone(),
            )
            .map_err(|_| Error::Configuration)?,
        );
        let release = match config.release {
            ReleaseSettings::OfflineFixture { path } => {
                if !path.starts_with(&config.owner_root) {
                    return Err(Error::Configuration);
                }
                ReleaseTarget::Offline { path }
            }
            ReleaseSettings::Private {
                selection,
                maximum_response_bytes,
                timeout_ms,
            } => {
                let raw = selection.private_bytes(32768)?;
                let selection: crate::private_network::Selection =
                    serde_json::from_slice(&raw).map_err(|_| Error::Configuration)?;
                let checked = match config.open_mode {
                    OpenMode::Unpublished => selection.check(&genesis),
                    OpenMode::Published => selection.check_retained(&genesis),
                }
                .map_err(|_| Error::Configuration)?;
                ReleaseTarget::Private {
                    selection: Arc::new(checked),
                    maximum: maximum_response_bytes,
                    timeout: Duration::from_millis(timeout_ms),
                }
            }
        };
        let (wallet, view) = match config.open_mode {
            OpenMode::Unpublished if config.restored_indexed_directory.is_some() => {
                return Err(Error::Configuration);
            }
            OpenMode::Unpublished => pndr_import_history::reopen(
                &config.wallet_directory,
                &config.keyring_directory,
                &genesis,
                &config.public_pages,
            )
            .map_err(|_| Error::Wallet)?,
            OpenMode::Published => {
                let authority = services.connect().map_err(|_| Error::Wallet)?;
                authority
                    .check_retained_epoch(&config.keyring_directory)
                    .map_err(|_| Error::Wallet)?;
                let identity = crate::secret_store::read_private(
                    &config.keyring_directory.join("llwr-wallet-id"),
                    32,
                )
                .map_err(|_| Error::PrivateState)?;
                let identity: Id = identity.try_into().map_err(|_| Error::PrivateState)?;
                let indexed = match config.restored_indexed_directory {
                    Some(path) => {
                        private_directory(&path)?;
                        if !path.starts_with(&config.owner_root) {
                            return Err(Error::Configuration);
                        }
                        path
                    }
                    None => config.wallet_directory.join("indexed-objects-v2"),
                };
                let context = genesis.ledger().context();
                let head = OpenedJointHead::open_publication(
                    &config.keyring_directory,
                    &indexed.join("objects"),
                    JointContext {
                        network: context.network,
                        config: context.config,
                        genesis: genesis.ledger().genesis_hash(),
                        profile: context.profile,
                    },
                    identity,
                    authority,
                )
                .map_err(|_| Error::Wallet)?;
                let store = WalletStore::open_joint(&indexed, head).map_err(|_| Error::Wallet)?;
                let view = VerifiedIncremental::restore(
                    &genesis,
                    store.joint_head().map_err(|_| Error::Wallet)?,
                    &config.public_pages,
                )
                .map_err(|_| Error::Wallet)?;
                (WalletV2::from_store(store), view)
            }
        };
        let requests = config
            .requests
            .map(|request| request.checked(context.network))
            .transpose()?;
        let backend = PndrOwnerBackend::new(
            wallet,
            view,
            contact,
            services,
            PndrOwnerBackendConfig {
                crypto: genesis.crypto(),
                seal_worker: Arc::new(
                    PinnedSealWorker::pin(&seal_pin.path, seal_pin.sha256)
                        .map_err(|_| Error::ArtifactPin)?,
                ),
                seal_timeout: Duration::from_millis(config.seal_timeout_ms),
                proof_timeout: Duration::from_secs(config.proof_timeout_seconds),
                release,
                history_target: config.history_target,
                requests,
            },
        )
        .map_err(|_| Error::Wallet)?;
        let actor = RuntimeActor::start(&config.socket, backend).map_err(|_| Error::Actor)?;
        Ok(Self { actor: Some(actor) })
    }

    /// Nonblocking actor liveness observation. It creates no work or authority.
    pub fn is_finished(&self) -> bool {
        self.actor.as_ref().is_none_or(RuntimeActor::is_finished)
    }

    pub fn stop(mut self) -> Result<OwnerRuntimeReport> {
        let report = self
            .actor
            .take()
            .ok_or(Error::Actor)?
            .shutdown()
            .map_err(|_| Error::Actor)?;
        Ok(finish(report))
    }

    pub fn join(mut self) -> Result<OwnerRuntimeReport> {
        let report = self
            .actor
            .take()
            .ok_or(Error::Actor)?
            .join()
            .map_err(|_| Error::Actor)?;
        Ok(finish(report))
    }
}

fn finish(report: ActorReport) -> OwnerRuntimeReport {
    let (terminal_error, terminal_stage, terminal_wallet_error) = match report.result {
        Ok(()) => (None, None, None),
        Err(ActorError::BackendAt { stage, class }) => (Some("backend"), Some(stage), Some(class)),
        Err(ActorError::Ipc) => (Some("ipc"), None, None),
        Err(ActorError::Thread) => (Some("thread"), None, None),
        Err(ActorError::Backend) => (Some("backend"), None, None),
        Err(ActorError::Worker) => (Some("worker"), None, None),
        Err(ActorError::Panic) => (Some("panic"), None, None),
        Err(ActorError::Counter) => (Some("counter"), None, None),
    };
    OwnerRuntimeReport {
        terminal_error,
        terminal_stage,
        terminal_wallet_error,
        schema: SCHEMA,
        outcome: if report.result.is_ok() {
            OwnerOutcome::Stopped
        } else {
            OwnerOutcome::Failed
        },
        proof_jobs_started: report.stats.proof_jobs_started,
        network_jobs_started: report.stats.network_jobs_started,
        proof_max_concurrency: report.stats.proof_max_concurrency,
        network_max_concurrency: report.stats.network_max_concurrency,
        stale_results_retained: report.stats.stale_results_retained,
        deferred_results_retained: report.stats.deferred_results_retained,
        worker_failures: report.stats.worker_failures,
        queue_deferrals: report.stats.queue_deferrals,
    }
}

#[cfg(test)]
mod archive_codec_settings_tests {
    use super::*;
    #[test]
    fn terminal_report_preserves_closed_stage_and_wallet_class() {
        let report = finish(ActorReport {
            stats: Default::default(),
            result: Err(ActorError::BackendAt {
                stage: "execute_after_refresh",
                class: "recovery_guarded",
            }),
        });
        assert!(matches!(report.outcome, OwnerOutcome::Failed));
        assert_eq!(report.terminal_error, Some("backend"));
        assert_eq!(report.terminal_stage, Some("execute_after_refresh"));
        assert_eq!(report.terminal_wallet_error, Some("recovery_guarded"));
        let stopped = finish(ActorReport {
            stats: Default::default(),
            result: Ok(()),
        });
        assert_eq!(stopped.terminal_error, None);
        let panic = finish(ActorReport {
            stats: Default::default(),
            result: Err(ActorError::Panic),
        });
        assert_eq!(panic.terminal_error, Some("panic"));
    }

    #[test]
    fn archive_codec_is_explicit_and_defaults_to_j3() {
        use cec_abci::pndr_transport::ArchiveCodec;
        assert_eq!(
            ArchiveCodec::from(ArchiveCodecSettings::default()),
            ArchiveCodec::J3
        );
        let j4: ArchiveCodecSettings = serde_json::from_str("\"j4\"").unwrap();
        assert_eq!(ArchiveCodec::from(j4), ArchiveCodec::J4);
        let j5: ArchiveCodecSettings = serde_json::from_str("\"j5\"").unwrap();
        assert_eq!(ArchiveCodec::from(j5), ArchiveCodec::J5);
        let j6: ArchiveCodecSettings = serde_json::from_str("\"j6\"").unwrap();
        assert_eq!(ArchiveCodec::from(j6), ArchiveCodec::J6);
        assert!(serde_json::from_str::<ArchiveCodecSettings>("\"unknown\"").is_err());
    }
}
