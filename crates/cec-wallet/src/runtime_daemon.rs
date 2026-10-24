//! Maintained process/in-process admission for the same sole-writer Rust actor.
//! Migration is explicit. An intact v2 restart restores its protected rooted
//! public view without fetching or replaying all historical blocks.
use crate::{
    cli::{CacheLock, Config},
    indexed_store::{FrozenExport, IndexedStore, PreparedNativeExport},
    migration_v2::LockedLegacySource,
    runtime_actor::{ActorReport, RuntimeActor},
    runtime_backend::{BackendReport, ObservationScope, RuntimeBackend, RuntimeBackendConfig},
    runtime_history::{self, HistoryConfig},
    secret_store,
    wallet_store::{IntentState, WalletStore},
    wallet_v2::WalletV2,
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::{self, VerifiedIncremental},
    joint_head::{Context, OpenedJointHead},
};
use cec_crypto::{FullViewingKey, PaymentContext, RootMembership, SpendingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, atomic::AtomicBool},
    time::{Duration, Instant},
};

#[path = "runtime_admission.rs"]
pub mod admission;
#[path = "runtime_inspection.rs"]
mod inspection;
pub use crate::runtime_backend::{
    ReleasedDeliveryInspection, ReleasedDeliveryScope, SelectedOriginalReleaseScope,
};
use admission::{Branch, Stage, Trace};
pub use inspection::{InventoryInspection, OwnedNoteInspection};

pub use crate::indexed_store::{
    ArchiveExportLimits as RuntimeArchiveExportLimits,
    ArchiveExportUsage as RuntimeArchiveExportUsage,
};

type Id = [u8; 32];
const LEGACY: &[u8] = b"CEC-WALLET-HEAD-v1\n";
const JOINT: &[u8] = b"CEC-WALLET-JOINT-HEAD-v2\n";
const START_TIMEOUT: Duration = Duration::from_secs(1800);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, thiserror::Error)]
pub enum RuntimeError {
    #[error("INVALID_RUNTIME_CONFIGURATION")]
    Configuration,
    #[error("INVALID_RUNTIME_BOOTSTRAP")]
    Bootstrap,
    #[error("RUNTIME_MIGRATION_REQUIRED")]
    MigrationRequired,
    #[error("RUNTIME_WALLET_BUSY")]
    Busy,
    #[error("INVALID_RUNTIME_PRIVATE_STATE")]
    PrivateState,
    #[error("INVALID_RUNTIME_PUBLIC_HISTORY")]
    History,
    #[cfg(feature = "local-fault-tests")]
    #[error("RUNTIME_CACHE_REPAIR_{0:?}")]
    CacheRepairDiagnostic(CacheRepairFailureClass),
    #[error("RUNTIME_PUBLIC_CACHE_REPAIR_REQUIRED")]
    PublicCacheRepairRequired,
    #[error("RUNTIME_START_DEADLINE_REACHED")]
    Deadline,
    #[error("RUNTIME_ADMISSION_FAILED")]
    Admission,
    #[error("RUNTIME_STOP_FAILED")]
    Stop,
}

/// Test-target diagnostics expose enum classes only, never decoder/IO payloads.
#[cfg(feature = "local-fault-tests")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum CacheRepairFailureClass {
    CacheLock,
    NativeVerifier,
    LedgerIo,
    LedgerCorrupt,
    LedgerHeight,
    LedgerLimit,
    LedgerOther,
    Evidence,
    ProtectedState,
}

#[cfg(feature = "local-fault-tests")]
fn cache_repair_failure(error: cec_abci::observer::ReplayError) -> RuntimeError {
    use CacheRepairFailureClass as Class;
    use cec_abci::observer::ReplayError;
    use cec_ledger::LedgerError;
    let ledger = |error: LedgerError| match error {
        LedgerError::PublicStateIo => Class::LedgerIo,
        LedgerError::PublicStateCorrupt => Class::LedgerCorrupt,
        LedgerError::Height => Class::LedgerHeight,
        LedgerError::ResourceLimit => Class::LedgerLimit,
        _ => Class::LedgerOther,
    };
    let class = match error {
        ReplayError::Native(_) => Class::NativeVerifier,
        ReplayError::Ledger(error) | ReplayError::PagedAttempt { source: error, .. } => {
            ledger(error)
        }
        ReplayError::Evidence => Class::Evidence,
        ReplayError::ProtectedState => Class::ProtectedState,
        ReplayError::Observed { source, .. } => return cache_repair_failure(*source),
    };
    RuntimeError::CacheRepairDiagnostic(class)
}

#[cfg(not(feature = "local-fault-tests"))]
fn cache_repair_failure(_: cec_abci::observer::ReplayError) -> RuntimeError {
    RuntimeError::History
}

#[cfg(all(test, feature = "local-fault-tests"))]
#[test]
fn cache_repair_diagnostics_classify_observed_sources_without_payloads() {
    use cec_abci::observer::{ReplayError, ReplayWork};
    for (source, expected) in [
        (
            ReplayError::ProtectedState,
            CacheRepairFailureClass::ProtectedState,
        ),
        (ReplayError::Evidence, CacheRepairFailureClass::Evidence),
        (
            ReplayError::Ledger(cec_ledger::LedgerError::PublicStateCorrupt),
            CacheRepairFailureClass::LedgerCorrupt,
        ),
        (
            ReplayError::Ledger(cec_ledger::LedgerError::ResourceLimit),
            CacheRepairFailureClass::LedgerLimit,
        ),
    ] {
        let classified = cache_repair_failure(ReplayError::Observed {
            source: Box::new(source),
            work: ReplayWork::default(),
        });
        assert!(
            matches!(classified, RuntimeError::CacheRepairDiagnostic(class) if class == expected)
        );
        assert_eq!(
            classified.to_string(),
            format!("RUNTIME_CACHE_REPAIR_{expected:?}")
        );
    }
}
type Result<T> = std::result::Result<T, RuntimeError>;

/// Local admission options do not grant automatic fee-paying recovery policy.
#[derive(Clone, Copy, Default)]
pub struct RuntimeOpenOptions {
    pub migrate_legacy: bool,
    /// Offline migration must still verify every signed height to this target.
    pub offline_height: Option<u64>,
}

#[derive(Clone, PartialEq, Eq)]
struct TrustedInputs {
    observer: PathBuf,
    engine_genesis: PathBuf,
    expected_engine: String,
    expected_config: String,
    profile: PathBuf,
    profile_lock: PathBuf,
    verification_key: PathBuf,
    cargo_lock: PathBuf,
}
impl From<&Config> for TrustedInputs {
    fn from(config: &Config) -> Self {
        Self {
            observer: config.native_observer.clone(),
            engine_genesis: config.engine_genesis_file.clone(),
            expected_engine: config.expected_engine_sha256.clone(),
            expected_config: config.expected_config_hash.clone(),
            profile: config.crypto_profile.clone(),
            profile_lock: config.crypto_lock.clone(),
            verification_key: config.verification_key.clone(),
            cargo_lock: config.cargo_lock.clone(),
        }
    }
}

/// Reuses the actual validated immutable genesis/crypto object in one process.
/// Sharing this object never shares keys, writer leases or mutable wallet state.
#[derive(Clone)]
pub struct RuntimeEnvironment {
    genesis: Arc<ApplicationGenesis>,
    inputs: TrustedInputs,
    shared_proof_pool: Option<Arc<rayon::ThreadPool>>,
    observation_scope: Option<ObservationScope>,
    delivery_scope: Option<ReleasedDeliveryScope>,
    selected_release_scope: Option<SelectedOriginalReleaseScope>,
    selected_recipient_transactions: Option<Vec<Id>>,
    #[cfg(feature = "pndr-recovery-candidate")]
    pndr_authority: Option<Arc<cec_abci::pndr_publication::Authority>>,
}
impl RuntimeEnvironment {
    /// Explicit inactive-profile opt-in. The original pair, independently
    /// retained floors and immutable native verifier have already been supplied
    /// to Authority; actual opens and writes still verify both signed domains.
    #[cfg(feature = "pndr-recovery-candidate")]
    pub fn with_pndr_authority(
        mut self,
        authority: Arc<cec_abci::pndr_publication::Authority>,
    ) -> Self {
        self.pndr_authority = Some(authority);
        self
    }
    fn open_native_head(
        &self,
        keyring: &Path,
        objects: &Path,
        context: Context,
        wallet: Id,
    ) -> cec_abci::joint_head::Result<OpenedJointHead> {
        #[cfg(feature = "pndr-recovery-candidate")]
        if let Some(authority) = &self.pndr_authority {
            return OpenedJointHead::open_publication(
                keyring,
                objects,
                context,
                wallet,
                authority.clone(),
            );
        }
        OpenedJointHead::open(keyring, objects, context, wallet)
    }
    /// The genuinely validated configuration genesis used by this runtime.
    pub fn validated_genesis(&self) -> &ApplicationGenesis {
        &self.genesis
    }
    pub fn load(configuration: &Path) -> Result<Self> {
        Self::load_until(configuration, Instant::now() + START_TIMEOUT)
    }
    /// Uses one admission deadline through native bootstrap. Finite profile and
    /// crypto calls check it before/after; outer supervision bounds that quantum.
    pub fn load_until(configuration: &Path, deadline: Instant) -> Result<Self> {
        Self::load_until_observed(configuration, deadline, None)
    }
    pub fn load_until_observed(
        configuration: &Path,
        deadline: Instant,
        trace: Option<&Trace>,
    ) -> Result<Self> {
        admission::measure(trace, Stage::EnvironmentLoad, || {
            Self::load_inner(configuration, deadline, trace)
        })
    }
    fn load_inner(configuration: &Path, deadline: Instant, trace: Option<&Trace>) -> Result<Self> {
        let deadline = deadline.min(Instant::now() + START_TIMEOUT);
        check_deadline(deadline)?;
        let config = admission::measure(trace, Stage::Configuration, || {
            Config::read(configuration).map_err(|_| RuntimeError::Configuration)
        })?;
        let genesis = admission::measure(trace, Stage::Bootstrap, || {
            config
                .bootstrap_with_cancel(Arc::new(AtomicBool::new(false)), deadline)
                .map_err(|_| RuntimeError::Bootstrap)
        })?;
        check_deadline(deadline)?;
        Ok(Self {
            genesis: Arc::new(genesis),
            inputs: TrustedInputs::from(&config),
            shared_proof_pool: None,
            observation_scope: None,
            delivery_scope: None,
            selected_release_scope: None,
            selected_recipient_transactions: None,
            #[cfg(feature = "pndr-recovery-candidate")]
            pndr_authority: None,
        })
    }
    /// Explicit bounded computation sharing for multiple in-process wallets.
    /// The default remains each wallet's configured proof_threads. A shared
    /// pool changes resource opportunity only; every wallet retains its own
    /// original keys, sole writer, durable intent and result revalidation.
    pub fn with_shared_proof_pool(mut self, pool: Arc<rayon::ThreadPool>) -> Result<Self> {
        if !(1..=32).contains(&pool.current_num_threads()) {
            return Err(RuntimeError::Configuration);
        }
        self.shared_proof_pool = Some(pool);
        Ok(self)
    }
    /// Restrict every actor admitted from this environment to authenticated
    /// observation of one already offered ordinary transaction. This grants no
    /// command, proof, submission, address or recovery authority. A recipient
    /// uses None and cannot query or schedule any sender command.
    pub fn with_observation_only(mut self, local_command: Option<[u8; 16]>, tx: [u8; 32]) -> Self {
        self.observation_scope = Some(ObservationScope { local_command, tx });
        self
    }
    /// Retry only the exact original released outbox. All new financial
    /// commands, address/proof/recovery work and foreign outboxes are refused.
    pub fn with_released_delivery(mut self, scope: ReleasedDeliveryScope) -> Result<Self> {
        if self.observation_scope.is_some()
            || self.delivery_scope.is_some()
            || self.selected_release_scope.is_some()
            || (scope.network_id, scope.profile_id)
                != (self.context().network, self.context().profile)
        {
            return Err(RuntimeError::Configuration);
        }
        self.delivery_scope = Some(scope);
        Ok(self)
    }
    /// Release and deliver one exact selected original Prepare. The actor
    /// refuses every other financial, address, proof, and recovery command.
    pub fn with_selected_original_release(
        mut self,
        scope: SelectedOriginalReleaseScope,
    ) -> Result<Self> {
        if self.observation_scope.is_some()
            || self.delivery_scope.is_some()
            || self.selected_release_scope.is_some()
            || (scope.delivery.network_id, scope.delivery.profile_id)
                != (self.context().network, self.context().profile)
        {
            return Err(RuntimeError::Configuration);
        }
        self.selected_release_scope = Some(scope);
        Ok(self)
    }
    /// Observation-only recipient for the exact remaining original payments.
    pub fn with_selected_recipient_observation(mut self, transactions: Vec<Id>) -> Result<Self> {
        if transactions.is_empty()
            || transactions.len() > 99
            || transactions
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != transactions.len()
            || self.observation_scope.is_some()
            || self.delivery_scope.is_some()
            || self.selected_release_scope.is_some()
        {
            return Err(RuntimeError::Configuration);
        }
        self.selected_recipient_transactions = Some(transactions);
        Ok(self)
    }
    pub fn start(
        &self,
        configuration: &Path,
        socket: &Path,
        options: RuntimeOpenOptions,
    ) -> Result<RuntimeHandle> {
        self.start_until(
            configuration,
            socket,
            options,
            Instant::now() + START_TIMEOUT,
        )
    }
    pub fn start_until(
        &self,
        configuration: &Path,
        socket: &Path,
        options: RuntimeOpenOptions,
        deadline: Instant,
    ) -> Result<RuntimeHandle> {
        self.start_until_observed(configuration, socket, options, deadline, None)
    }
    /// Observations grant no authority and never change admission options or deadlines.
    pub fn start_until_observed(
        &self,
        configuration: &Path,
        socket: &Path,
        options: RuntimeOpenOptions,
        deadline: Instant,
        trace: Option<&Trace>,
    ) -> Result<RuntimeHandle> {
        admission::measure(trace, Stage::RuntimeStart, || {
            self.start_inner(configuration, socket, options, deadline, trace)
        })
    }
    fn start_inner(
        &self,
        configuration: &Path,
        socket: &Path,
        options: RuntimeOpenOptions,
        deadline: Instant,
        trace: Option<&Trace>,
    ) -> Result<RuntimeHandle> {
        let deadline = deadline.min(Instant::now() + START_TIMEOUT);
        check_deadline(deadline)?;
        let config = admission::measure(trace, Stage::Configuration, || {
            self.configuration(configuration)
        })?;
        let private_network = config
            .checked_private_network(&self.genesis)
            .map_err(|_| RuntimeError::Configuration)?;
        if !socket.is_absolute()
            || options
                .offline_height
                .is_some_and(|height| height > i64::MAX as u64)
        {
            return Err(RuntimeError::Configuration);
        }
        owner_directory(socket.parent().ok_or(RuntimeError::Configuration)?)?;
        owner_directory(&config.wallet_dir)?;
        owner_directory(&config.keyring_dir)?;
        let objects = config.wallet_dir.join("indexed-objects-v2");
        let object_files = objects.join("objects");
        let public_pages = public_pages(&config);
        let selected = selected_format(&config.keyring_dir)?;
        if private_network.is_some() && selected != SelectedFormat::Joint {
            return Err(RuntimeError::MigrationRequired);
        }
        #[cfg(feature = "pndr-recovery-candidate")]
        if self.pndr_authority.is_some() && selected != SelectedFormat::Joint {
            return Err(RuntimeError::MigrationRequired);
        }
        if (self.observation_scope.is_some() || self.delivery_scope.is_some())
            && selected != SelectedFormat::Joint
        {
            return Err(RuntimeError::MigrationRequired);
        }
        if let Some(trace) = trace {
            trace.branch(match selected {
                SelectedFormat::Legacy => Branch::Legacy,
                SelectedFormat::Joint => Branch::Joint,
            });
        }
        if selected == SelectedFormat::Legacy && !options.migrate_legacy {
            return Err(RuntimeError::MigrationRequired);
        }
        if selected == SelectedFormat::Joint && options.offline_height.is_some() {
            // An intact warm admission restores its actual selected public root;
            // callers may not substitute an arbitrary historical target.
            return Err(RuntimeError::Configuration);
        }
        let prepare_directories = || -> Result<()> {
            ensure_private_directory(&objects)?;
            ensure_private_directory(&object_files)?;
            ensure_private_directory(&public_pages)?;
            ensure_private_directory(&config.history_cache)?;
            check_cache_separation(&config)?;
            check_public_separation(&config, &objects, &public_pages)
        };
        let context = self.context();
        let (wallet, view) = match selected {
            SelectedFormat::Joint => {
                let mut store = admission::measure(trace, Stage::ProtectedOpen, || {
                    let id = wallet_identity(&config.keyring_dir)?;
                    let head = self
                        .open_native_head(&config.keyring_dir, &object_files, context, id)
                        .map_err(head_error)?;
                    prepare_directories()?;
                    WalletStore::open_joint(&objects, head).map_err(wallet_error)
                })?;
                config
                    .admit_transport(&mut store, &self.genesis)
                    .map_err(|_| RuntimeError::Configuration)?;
                let view = admission::measure(trace, Stage::IndexedRootRestore, || {
                    VerifiedIncremental::restore(
                        &self.genesis,
                        store.joint_head().map_err(wallet_error)?,
                        &public_pages,
                    )
                    .map_err(|_| RuntimeError::PublicCacheRepairRequired)
                })?;
                (WalletV2::from_store(store), view)
            }
            SelectedFormat::Legacy => {
                let (source, head) = admission::measure(trace, Stage::ProtectedOpen, || {
                    let mut locked = LockedLegacySource::open_for_context(
                        &config.wallet_dir,
                        &config.keyring_dir,
                        &self.genesis,
                    )
                    .map_err(wallet_error)?;
                    prepare_directories()?;
                    let id = locked.prepare_wallet_identity().map_err(wallet_error)?;
                    let source = locked.release().map_err(wallet_error)?;
                    let head = OpenedJointHead::open_for_migration(
                        &config.keyring_dir,
                        &object_files,
                        context,
                        id,
                        source.expected_anchor_sha(),
                    )
                    .map_err(head_error)?;
                    Ok((source, head))
                })?;
                let floor = source
                    .disk_data()
                    .observed
                    .as_ref()
                    .map_or(0, |floor| floor.height);
                let cancel = Arc::new(AtomicBool::new(false));
                let history_config = HistoryConfig {
                    address: config.api_address,
                    private_network: None,
                    cache: config.history_cache.clone(),
                    request_timeout: Duration::from_secs(30),
                };
                // This is the explicit cold migration oracle. The final
                // download result retains its cache lease through verification.
                let (target, downloaded, offline_cache) =
                    admission::measure(trace, Stage::HistoryDownload, || {
                        if let Some(target) = options.offline_height {
                            let lease =
                                CacheLock::open(&config).map_err(|_| RuntimeError::History)?;
                            Ok((target, None, Some(lease)))
                        } else {
                            let mut after = 0;
                            let mut captured_target = None;
                            loop {
                                check_deadline(deadline)?;
                                let result = runtime_history::download_suffix(
                                    &history_config,
                                    after,
                                    runtime_history::MAX_TURN,
                                    cancel.clone(),
                                    deadline,
                                );
                                if let Some(trace) = trace {
                                    match &result {
                                        Ok(value) => trace.history_download(None, value.work),
                                        Err(failure) => trace
                                            .history_download(Some(failure.error), failure.work),
                                    }
                                }
                                let result = result.map_err(|_| RuntimeError::History)?;
                                let wanted =
                                    *captured_target.get_or_insert(result.observed_tip.max(floor));
                                if result.target_height < after || result.observed_tip < floor {
                                    return Err(RuntimeError::History);
                                }
                                after = result.target_height;
                                if after >= wanted {
                                    break Ok((wanted, Some(result), None));
                                }
                                drop(result);
                            }
                        }
                    })?;
                if target < floor {
                    return Err(RuntimeError::History);
                }
                let completed = admission::measure(trace, Stage::NativeVerification, || {
                    let mut imported = None;
                    let result = incremental::bootstrap_with_cancel_observed(
                        &self.genesis,
                        &head,
                        &public_pages,
                        &config.native_observer,
                        &config.engine_genesis_file,
                        &config.history_cache,
                        target,
                        cancel,
                        deadline,
                        trace.map(|_| &mut imported),
                    );
                    if let (Some(trace), Some(imported)) = (trace, imported) {
                        trace
                            .begin_at(Stage::PublicGenesisImport, imported.started)
                            .finish_at(
                                imported.finished,
                                (!imported.completed).then_some(RuntimeError::History),
                            );
                    }
                    result.map_err(|_| RuntimeError::History)
                })?;
                drop(downloaded);
                drop(offline_cache);
                let engine = admission::measure(trace, Stage::Persistence, || {
                    IndexedStore::stage_joint_migration(
                        &objects,
                        head,
                        source.original_ciphertext(),
                    )
                    .map_err(wallet_error)
                })?;
                let result = admission::measure(trace, Stage::Migration, || {
                    WalletV2::migrate_observed(
                        source,
                        engine,
                        &self.genesis.crypto(),
                        &self.genesis,
                        completed,
                        &public_pages,
                        trace,
                    )
                    .map_err(wallet_error)
                })?;
                check_deadline(deadline)?;
                result
            }
        };
        check_deadline(deadline)?;
        let proof_pool = admission::measure(trace, Stage::ProofPool, || {
            Ok(if let Some(pool) = &self.shared_proof_pool {
                pool.clone()
            } else {
                Arc::new(
                    rayon::ThreadPoolBuilder::new()
                        .num_threads(config.proof_threads)
                        .build()
                        .map_err(|_| RuntimeError::Admission)?,
                )
            })
        })?;
        let report = Arc::new(Mutex::new(None));
        let swap_clock_uncertainty = config.swap_clock_uncertainty_seconds;
        let mut backend = admission::measure(trace, Stage::BackendStart, || {
            RuntimeBackend::new(
                wallet,
                view,
                RuntimeBackendConfig {
                    endpoints: vec![config.api_address],
                    private_network,
                    rpc_timeout: Duration::from_secs(30),
                    job_timeout: Duration::from_secs(1800),
                    max_response: 64 * 1024 * 1024,
                    max_sync_blocks: runtime_history::MAX_TURN,
                    genesis: self.genesis.clone(),
                    observer: config.native_observer,
                    engine_genesis: config.engine_genesis_file,
                    block_cache: config.history_cache,
                    public_pages,
                },
                self.genesis.crypto(),
            )
            .map_err(|_| RuntimeError::Admission)
        })?;
        backend.set_proof_pool(proof_pool);
        backend.set_swap_clock_uncertainty(swap_clock_uncertainty);
        if let Some(scope) = self.observation_scope {
            backend
                .set_observation_only(scope)
                .map_err(|_| RuntimeError::Admission)?;
        }
        if let Some(scope) = self.delivery_scope {
            backend
                .set_released_delivery(scope)
                .map_err(|_| RuntimeError::Admission)?;
        }
        if let Some(scope) = self.selected_release_scope {
            backend
                .set_selected_original_release(scope)
                .map_err(|_| RuntimeError::Admission)?;
        }
        if let Some(transactions) = &self.selected_recipient_transactions {
            backend
                .set_selected_recipient_observation(transactions.clone())
                .map_err(|_| RuntimeError::Admission)?;
        }
        backend.set_report_sink(report.clone());
        check_deadline(deadline)?;
        let actor = admission::measure(trace, Stage::ActorStart, || {
            RuntimeActor::start(socket, backend).map_err(|_| RuntimeError::Admission)
        })?;
        if check_deadline(deadline).is_err() {
            actor.shutdown().map_err(|_| RuntimeError::Stop)?;
            return Err(RuntimeError::Deadline);
        }
        Ok(RuntimeHandle {
            actor: Some(actor),
            report,
        })
    }

    /// Restore an exact private archive using the independently retained
    /// current keyring. The destination object directory must be fresh. This
    /// never recreates a key, rewinds the head or uses public history as a
    /// substitute for private reservations.
    pub fn restore_archive(
        &self,
        configuration: &Path,
        archive: &Path,
        deadline: Instant,
    ) -> Result<RuntimeMaintenanceReport> {
        self.restore_archive_inner(configuration, archive, deadline, false, None)
    }

    /// Whole-role swap bundles cannot infer external/engine authority from an
    /// empty native queue. Preserve uncertainty even for an unfunded recipient.
    pub fn restore_swap_archive(
        &self,
        configuration: &Path,
        archive: &Path,
        deadline: Instant,
    ) -> Result<RuntimeMaintenanceReport> {
        self.restore_archive_inner(configuration, archive, deadline, true, None)
    }

    /// Storage-only admission for an independently authenticated original public role.
    pub fn restore_swap_archive_budgeted(
        &self,
        configuration: &Path,
        archive: &Path,
        deadline: Instant,
        publication: cec_ledger::page_store::PublicationBudget,
    ) -> Result<RuntimeMaintenanceReport> {
        self.restore_archive_inner(configuration, archive, deadline, true, Some(publication))
    }

    fn restore_archive_inner(
        &self,
        configuration: &Path,
        archive: &Path,
        deadline: Instant,
        whole_swap_role: bool,
        publication: Option<cec_ledger::page_store::PublicationBudget>,
    ) -> Result<RuntimeMaintenanceReport> {
        let deadline = deadline.min(Instant::now() + START_TIMEOUT);
        check_deadline(deadline)?;
        let config = self.configuration(configuration)?;
        owner_directory(&config.wallet_dir)?;
        owner_directory(&config.keyring_dir)?;
        if !archive.is_absolute() || selected_format(&config.keyring_dir)? != SelectedFormat::Joint
        {
            return Err(RuntimeError::Configuration);
        }
        let id = wallet_identity(&config.keyring_dir)?;
        let objects = config.wallet_dir.join("indexed-objects-v2");
        // restore_joint validates exact archive/current-head agreement before
        // creating this new directory, then rechecks through the writer handoff.
        let store = match &publication {
            Some(callback) => IndexedStore::restore_joint_with_control_budgeted(
                &objects,
                &config.keyring_dir,
                archive,
                self.context(),
                id,
                Arc::new(AtomicBool::new(false)),
                deadline,
                callback.clone(),
            ),
            None => IndexedStore::restore_joint_with_control(
                &objects,
                &config.keyring_dir,
                archive,
                self.context(),
                id,
                Arc::new(AtomicBool::new(false)),
                deadline,
            ),
        }
        .map_err(wallet_error)?;
        check_deadline(deadline)?;
        let mut store =
            crate::wallet_store::WalletStore::from_joint_engine(store).map_err(wallet_error)?;
        if whole_swap_role {
            crate::runtime_backend::mark_restored_swap_role_uncertain(&mut store)
                .map_err(|_| RuntimeError::PrivateState)?;
        }
        crate::runtime_backend::mark_restored_native_funding_uncertain(&mut store)
            .map_err(|_| RuntimeError::PrivateState)?;
        let head = store.joint_head().map_err(wallet_error)?;
        let height = head.replay_height().map_err(head_error)?;
        let generation = head.generation().map_err(head_error)?;
        let public = public_pages(&config);
        let public_cache = restored_public_cache_state(&public, || {
            VerifiedIncremental::restore(&self.genesis, head, &public).is_ok()
        });
        check_deadline(deadline)?;
        Ok(RuntimeMaintenanceReport {
            private_generation: generation,
            verified_height: height,
            public_cache,
        })
    }

    /// Explicit offline owner inspection. The runtime must have stopped: this
    /// takes its original writer lock and restores the actual protected view.
    /// Returned hashes/counts are bounded private DATA, never spend authority,
    /// and refer to the selected verified height rather than an unsigned tip.
    pub fn inspect_command(
        &self,
        configuration: &Path,
        local_id: [u8; 16],
        deadline: Instant,
    ) -> Result<CommandInspection> {
        let deadline = deadline.min(Instant::now() + START_TIMEOUT);
        check_deadline(deadline)?;
        let config = self.configuration(configuration)?;
        owner_directory(&config.wallet_dir)?;
        owner_directory(&config.keyring_dir)?;
        check_cache_separation(&config)?;
        if selected_format(&config.keyring_dir)? != SelectedFormat::Joint {
            return Err(RuntimeError::PrivateState);
        }
        let id = wallet_identity(&config.keyring_dir)?;
        let objects = config.wallet_dir.join("indexed-objects-v2");
        let public = public_pages(&config);
        check_public_separation(&config, &objects, &public)?;
        let head = self
            .open_native_head(
                &config.keyring_dir,
                &objects.join("objects"),
                self.context(),
                id,
            )
            .map_err(head_error)?;
        let mut store = WalletStore::open_joint(&objects, head).map_err(wallet_error)?;
        let mut view = VerifiedIncremental::restore(
            &self.genesis,
            store.joint_head().map_err(wallet_error)?,
            &public,
        )
        .map_err(|_| RuntimeError::PublicCacheRepairRequired)?;
        let metadata = store.metadata().map_err(wallet_error)?.clone();
        let binding = metadata
            .binding
            .as_ref()
            .ok_or(RuntimeError::PrivateState)?;
        let private = metadata
            .private_floor
            .as_ref()
            .ok_or(RuntimeError::PrivateState)?;
        if metadata.seed_only_guard
            || metadata.contradiction_guard
            || metadata.network != view.context().network
            || metadata.profile != view.context().profile
            || binding.config != view.context().config
            || binding.genesis != view.genesis_hash()
            || binding.fee != view.network_descriptor().fee()
            || metadata.recovery_v2 != view.network_descriptor().recovery_v2_enabled()
            || private.height != view.height()
            || private.state_hash != view.state_hash()
            || metadata.observed_floor.as_ref() != metadata.private_floor.as_ref()
        {
            return Err(RuntimeError::PrivateState);
        }
        let expanded = inspection_hash(
            b"CEC-WALLET-RUNTIME-COMMAND-v1\0",
            &[&metadata.network, &metadata.profile, &id, &local_id],
        );
        let receiver = store.receiver_assignment(&expanded).map_err(wallet_error)?;
        let intent_state = store.intent_state(&expanded).map_err(wallet_error)?;
        let mut result = CommandInspection {
            schema: "cec-wallet-command-inspection-v1",
            command_id: hex::encode(local_id),
            network_id_hex: hex::encode(metadata.network),
            profile_id_hex: hex::encode(metadata.profile),
            wallet_id_hex: hex::encode(id),
            kind: "receive".to_string(),
            coherent: true,
            generation: store.generation(),
            verified_height: view.height(),
            private_scan_height: private.height,
            transaction_id_hex: None,
            payload_sha256: String::new(),
            outbox_sha256: None,
            owned_input_count: 0,
            reservation_owned_count: 0,
            authenticated_spent_count: 0,
            internal_counter_digest: hex::encode(inspection_hash(
                b"CEC-WALLET-INTERNAL-COUNTER-v1\0",
                &[&metadata.next_change],
            )),
            external_counter_digest: hex::encode(inspection_hash(
                b"CEC-WALLET-EXTERNAL-COUNTER-v1\0",
                &[&metadata.next_receiver],
            )),
            receive_assignment_digest: None,
            ordinary_change_draw: None,
            input_origins_hex: Vec::new(),
            input_nullifiers_hex: Vec::new(),
            input_spenders_hex: Vec::new(),
            owned_input_value_atomic: "0".into(),
            payment_amount_atomic: None,
            change_amount_atomic: None,
            fee_atomic: None,
        };
        match (receiver, intent_state) {
            (Some(used), None) => {
                result.payload_sha256 = hex::encode(inspection_hash(
                    b"CEC-WALLET-RECEIVE-INSPECTION-v1\0",
                    &[&metadata.network, &metadata.profile, &id, &local_id],
                ));
                result.receive_assignment_digest = Some(hex::encode(inspection_hash(
                    b"CEC-WALLET-RECEIVE-ASSIGNMENT-v1\0",
                    &[&expanded, &used],
                )));
            }
            (None, Some(IntentState::Proved { tx })) => {
                let mut key = b"command/".to_vec();
                key.extend_from_slice(&expanded);
                let raw = store
                    .runtime_record(&key)
                    .map_err(wallet_error)?
                    .ok_or(RuntimeError::PrivateState)?;
                let row: InspectionCommandRow =
                    serde_json::from_slice(&raw).map_err(|_| RuntimeError::PrivateState)?;
                let association = zeroize::Zeroizing::new(
                    serde_json::to_vec(&row.association).map_err(|_| RuntimeError::PrivateState)?,
                );
                if row.association.schema != "cec-wallet-runtime-backend-v1"
                    || row.association.local_id != local_id
                    || !matches!(
                        row.association.kind.as_str(),
                        "prepare" | "send" | "recover"
                    )
                    || row.intent != expanded
                    || row.tx != Some(tx)
                    || row.payload_hash
                        != inspection_hash(b"CEC-WALLET-RUNTIME-ASSOCIATION-v1\0", &[&association])
                {
                    return Err(RuntimeError::PrivateState);
                }
                let intent = store.intent_data(&expanded).map_err(wallet_error)?;
                let operation = store
                    .operation(&tx)
                    .map_err(wallet_error)?
                    .ok_or(RuntimeError::PrivateState)?;
                if operation.owned_real_inputs != intent.inputs
                    || operation.original != intent.original
                    || operation.original != row.association.original
                {
                    return Err(RuntimeError::PrivateState);
                }
                let mut bytes =
                    zeroize::Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
                store
                    .stream_blob(&operation.bytes, &mut *bytes)
                    .map_err(wallet_error)?;
                let context = PaymentContext {
                    network_id: metadata.network,
                    config_hash: binding.config,
                    profile_id: metadata.profile,
                    fee: binding.fee,
                };
                let anchor = cec_crypto::unverified_anchor_hint(&bytes, &context)
                    .map_err(|_| RuntimeError::PrivateState)?
                    .root();
                let present = view
                    .accepted_root(&anchor)
                    .map_err(|_| RuntimeError::History)?;
                let payment = self
                    .genesis
                    .crypto()
                    .verify_payment(
                        &bytes,
                        &context,
                        &InspectionRoot {
                            root: anchor,
                            present,
                        },
                    )
                    .map_err(|_| RuntimeError::PrivateState)?;
                if *payment.tx_id() != tx
                    || *payment.nullifiers() != operation.candidate_scope
                    || (payment.kind() == cec_crypto::PaymentKind::Recovery)
                        != operation.original.is_some()
                {
                    return Err(RuntimeError::PrivateState);
                }
                let seed = store.seed_copy().map_err(wallet_error)?;
                let spending =
                    SpendingKey::from_zip32_seed(seed.as_ref(), 1, zip32::AccountId::ZERO)
                        .map_err(|_| RuntimeError::PrivateState)?;
                let fvk = FullViewingKey::from(&spending);
                let mut owned_value = 0u128;
                for nf in &operation.owned_real_inputs {
                    check_deadline(deadline)?;
                    let note = store
                        .note_data(nf)
                        .map_err(wallet_error)?
                        .ok_or(RuntimeError::PrivateState)?;
                    let reconstructed =
                        crate::wallet_v2::reconstruct(&note, &fvk).map_err(wallet_error)?;
                    let position = note.position.ok_or(RuntimeError::PrivateState)?;
                    if note.nullifier != *nf
                        || reconstructed.value().inner() == 0
                        || view
                            .commitment(position)
                            .map_err(|_| RuntimeError::History)?
                            != note.commitment
                    {
                        return Err(RuntimeError::PrivateState);
                    }
                    owned_value = owned_value
                        .checked_add(u128::from(reconstructed.value().inner()))
                        .ok_or(RuntimeError::PrivateState)?;
                    result.owned_input_count += 1;
                    result.input_origins_hex.push(hex::encode(note.origin));
                    result
                        .input_nullifiers_hex
                        .push(hex::encode(note.nullifier));
                    let spender = view.spend(nf).map_err(|_| RuntimeError::History)?;
                    result.input_spenders_hex.push(spender.map(hex::encode));
                    if spender.is_some() {
                        result.authenticated_spent_count += 1;
                    }
                    if store
                        .lock_data(nf)
                        .map_err(wallet_error)?
                        .is_some_and(|lock| {
                            lock.original == operation.original.unwrap_or(tx)
                                && lock.current_child == operation.original.map(|_| tx)
                        })
                    {
                        result.reservation_owned_count += 1;
                    }
                }
                if matches!(row.association.kind.as_str(), "prepare" | "send") {
                    let request = crate::PaymentRequest::from_address(
                        row.association
                            .address
                            .as_deref()
                            .ok_or(RuntimeError::PrivateState)?,
                        &metadata.network,
                        intent.amount,
                    )
                    .map_err(|_| RuntimeError::PrivateState)?;
                    if row.association.amount != Some(intent.amount)
                        || request.receiver().to_raw_address_bytes().as_slice() != intent.receiver
                        || owned_value
                            != u128::from(intent.amount)
                                + u128::from(intent.change)
                                + u128::from(binding.fee)
                        || intent.change_index.is_some() != (intent.change > 0)
                    {
                        return Err(RuntimeError::PrivateState);
                    }
                    result.ordinary_change_draw = Some(intent.change > 0);
                    result.payment_amount_atomic = Some(intent.amount);
                    result.change_amount_atomic = Some(intent.change);
                    result.fee_atomic = Some(binding.fee);
                }
                result.owned_input_value_atomic = owned_value.to_string();
                result.kind = row.association.kind;
                result.payload_sha256 = hex::encode(row.payload_hash);
                result.transaction_id_hex = Some(hex::encode(tx));
                result.outbox_sha256 = Some(hex::encode(Sha256::digest(&*bytes)));
            }
            _ => return Err(RuntimeError::PrivateState),
        }
        check_deadline(deadline)?;
        store
            .check_joint_selection(view.selection_hash())
            .map_err(wallet_error)?;
        Ok(result)
    }

    /// Read original persisted delivery DATA before runtime boot/retry rebasing.
    /// Requires the stopped original sole writer; performs no durable commit.
    pub fn inspect_released_delivery(
        &self,
        configuration: &Path,
        local_id: [u8; 16],
        deadline: Instant,
    ) -> Result<ReleasedDeliveryInspection> {
        check_deadline(deadline)?;
        let config = self.configuration(configuration)?;
        owner_directory(&config.wallet_dir)?;
        owner_directory(&config.keyring_dir)?;
        check_cache_separation(&config)?;
        if selected_format(&config.keyring_dir)? != SelectedFormat::Joint {
            return Err(RuntimeError::PrivateState);
        }
        let id = wallet_identity(&config.keyring_dir)?;
        let objects = config.wallet_dir.join("indexed-objects-v2");
        let public = public_pages(&config);
        check_public_separation(&config, &objects, &public)?;
        let head = self
            .open_native_head(
                &config.keyring_dir,
                &objects.join("objects"),
                self.context(),
                id,
            )
            .map_err(head_error)?;
        let mut store = WalletStore::open_joint(&objects, head).map_err(wallet_error)?;
        let mut view = VerifiedIncremental::restore(
            &self.genesis,
            store.joint_head().map_err(wallet_error)?,
            &public,
        )
        .map_err(|_| RuntimeError::PublicCacheRepairRequired)?;
        let snapshot = crate::runtime_backend::inspect_released_delivery_state(
            &mut store, &mut view, id, local_id,
        )
        .map_err(|_| RuntimeError::PrivateState)?;
        store
            .check_joint_selection(view.selection_hash())
            .map_err(wallet_error)?;
        check_deadline(deadline)?;
        Ok(snapshot)
    }

    /// Complete an offline export under the same original writer after the
    /// actor has stopped. This also permits preserving authoritative private
    /// history while reconstructible public cache awaits explicit repair.
    pub fn export_archive(
        &self,
        configuration: &Path,
        destination: &Path,
        deadline: Instant,
    ) -> Result<RuntimeMaintenanceReport> {
        let mut snapshot = self.export_archive_locked(configuration, destination, deadline)?;
        snapshot.check_current()?;
        Ok(*snapshot.report())
    }

    /// Retains the original wallet's sole writer lease while the caller captures
    /// its matching keyring. The opaque result must remain alive through capture.
    pub fn export_archive_locked(
        &self,
        configuration: &Path,
        destination: &Path,
        deadline: Instant,
    ) -> Result<RuntimeArchiveSnapshot> {
        let deadline = deadline.min(Instant::now() + START_TIMEOUT);
        let (store, capture, source) =
            self.archive_capture(configuration, destination, deadline)?;
        let generation = source.private_generation;
        let height = source.verified_height;
        let report = capture
            .write_to(destination, Arc::new(AtomicBool::new(false)), deadline)
            .map_err(wallet_error)?;
        if report.generation != generation || store.generation() != generation {
            return Err(RuntimeError::PrivateState);
        }
        check_deadline(deadline)?;
        let mut snapshot = RuntimeArchiveSnapshot {
            store,
            report: RuntimeMaintenanceReport {
                private_generation: generation,
                verified_height: height,
                public_cache: PublicCacheState::NotChecked,
            },
        };
        snapshot.check_current()?;
        Ok(snapshot)
    }

    /// Read-only exact Joint archive planning under the original sole writer.
    /// No output file or marker is created; the returned opaque plan retains
    /// that lease through a separate required-authority publication step.
    pub fn prepare_archive_export_locked(
        &self,
        configuration: &Path,
        destination: &Path,
        limits: RuntimeArchiveExportLimits,
        deadline: Instant,
    ) -> Result<RuntimeArchiveExportPlan> {
        let deadline = deadline.min(Instant::now() + START_TIMEOUT);
        let config = self.configuration(configuration)?;
        // Prepared public output is an additional namespace, never a writer
        // into original wallet/keyring retention roots.
        if destination.starts_with(&config.wallet_dir)
            || destination.starts_with(&config.keyring_dir)
        {
            return Err(RuntimeError::Configuration);
        }
        let (store, capture, report) =
            self.archive_capture(configuration, destination, deadline)?;
        let capture = capture
            .prepare(
                destination,
                limits,
                Arc::new(AtomicBool::new(false)),
                deadline,
            )
            .map_err(wallet_error)?;
        let mut plan = RuntimeArchiveExportPlan {
            store,
            capture,
            report,
        };
        plan.check_current()?;
        Ok(plan)
    }

    fn archive_capture(
        &self,
        configuration: &Path,
        destination: &Path,
        deadline: Instant,
    ) -> Result<(WalletStore, FrozenExport, RuntimeMaintenanceReport)> {
        let deadline = deadline.min(Instant::now() + START_TIMEOUT);
        check_deadline(deadline)?;
        let config = self.configuration(configuration)?;
        owner_directory(&config.wallet_dir)?;
        owner_directory(&config.keyring_dir)?;
        if !destination.is_absolute()
            || selected_format(&config.keyring_dir)? != SelectedFormat::Joint
        {
            return Err(RuntimeError::Configuration);
        }
        let root = config.wallet_dir.join("indexed-objects-v2");
        owner_directory(&root)?;
        let id = wallet_identity(&config.keyring_dir)?;
        let head = self
            .open_native_head(
                &config.keyring_dir,
                &root.join("objects"),
                self.context(),
                id,
            )
            .map_err(head_error)?;
        let height = head.replay_height().map_err(head_error)?;
        let generation = head.generation().map_err(head_error)?;
        let mut store = WalletStore::open_joint(&root, head).map_err(wallet_error)?;
        let capture = store.prepare_export().map_err(wallet_error)?;
        Ok((
            store,
            capture,
            RuntimeMaintenanceReport {
                private_generation: generation,
                verified_height: height,
                public_cache: PublicCacheState::NotChecked,
            },
        ))
    }
    /// Rebuild reconstructible public cache into a fresh directory by genuine
    /// full native/common replay to the EXACT protected height. It leaves the
    /// selected private generation unchanged. Set public_pages_v2 to this path
    /// in the private configuration before the next admission.
    pub fn repair_cache(
        &self,
        configuration: &Path,
        destination: &Path,
        deadline: Instant,
    ) -> Result<RuntimeMaintenanceReport> {
        self.repair_cache_inner(configuration, destination, deadline, None)
    }

    pub fn repair_cache_budgeted(
        &self,
        configuration: &Path,
        destination: &Path,
        deadline: Instant,
        publication: cec_ledger::page_store::PublicationBudget,
    ) -> Result<RuntimeMaintenanceReport> {
        self.repair_cache_inner(configuration, destination, deadline, Some(publication))
    }

    fn repair_cache_inner(
        &self,
        configuration: &Path,
        destination: &Path,
        deadline: Instant,
        publication: Option<cec_ledger::page_store::PublicationBudget>,
    ) -> Result<RuntimeMaintenanceReport> {
        let deadline = deadline.min(Instant::now() + START_TIMEOUT);
        check_deadline(deadline)?;
        let config = self.configuration(configuration)?;
        owner_directory(&config.wallet_dir)?;
        owner_directory(&config.keyring_dir)?;
        check_cache_separation(&config)?;
        if !destination.is_absolute()
            || selected_format(&config.keyring_dir)? != SelectedFormat::Joint
        {
            return Err(RuntimeError::Configuration);
        }
        // Cache repair cannot overwrite a wallet, keyring or history cache.
        let objects = config.wallet_dir.join("indexed-objects-v2");
        owner_directory(&objects)?;
        let object_files = objects.join("objects");
        owner_directory(&object_files)?;
        ensure_private_directory(&config.history_cache)?;
        ensure_private_directory(destination)?;
        check_public_separation(&config, &objects, destination)?;
        let id = wallet_identity(&config.keyring_dir)?;
        let mut head = self
            .open_native_head(&config.keyring_dir, &object_files, self.context(), id)
            .map_err(head_error)?;
        if let Some(callback) = &publication {
            head.set_publication_budget(callback.clone());
        }
        let _cache = match &publication {
            Some(callback) => CacheLock::open_budgeted(&config, callback),
            None => CacheLock::open(&config),
        }
        .map_err(|_| {
            #[cfg(feature = "local-fault-tests")]
            {
                RuntimeError::CacheRepairDiagnostic(CacheRepairFailureClass::CacheLock)
            }
            #[cfg(not(feature = "local-fault-tests"))]
            {
                RuntimeError::History
            }
        })?;
        let generation = head.generation().map_err(head_error)?;
        let height = head.replay_height().map_err(head_error)?;
        let repaired = incremental::repair_with_cancel(
            &self.genesis,
            &head,
            destination,
            &config.native_observer,
            &config.engine_genesis_file,
            &config.history_cache,
            height,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .map_err(cache_repair_failure)?;
        let view = repaired.into_view();
        if view.height() != height || head.generation().map_err(head_error)? != generation {
            return Err(RuntimeError::PrivateState);
        }
        check_deadline(deadline)?;
        Ok(RuntimeMaintenanceReport {
            private_generation: generation,
            verified_height: height,
            public_cache: PublicCacheState::Verified,
        })
    }
    fn configuration(&self, path: &Path) -> Result<Config> {
        let config = Config::read(path).map_err(|_| RuntimeError::Configuration)?;
        if TrustedInputs::from(&config) != self.inputs {
            return Err(RuntimeError::Configuration);
        }
        Ok(config)
    }
    fn context(&self) -> Context {
        let ledger = self.genesis.ledger();
        Context {
            network: ledger.context().network,
            config: ledger.context().config,
            genesis: ledger.genesis_hash(),
            profile: ledger.context().profile,
        }
    }
}

/// All adapters use this same actor. Dropping the handle requests durable
/// cancellation and joins owned workers; it never unlocks uncertain inputs.
pub struct RuntimeHandle {
    actor: Option<RuntimeActor>,
    report: Arc<Mutex<Option<BackendReport>>>,
}
#[derive(Clone, Copy, Default, Serialize)]
pub struct RuntimeReport {
    pub proof_jobs_started: u64,
    pub network_jobs_started: u64,
    pub proof_max_concurrency: usize,
    pub network_max_concurrency: usize,
    pub stale_results_retained: u64,
    pub deferred_results_retained: u64,
    pub worker_failures: u64,
    pub queue_deferrals: u64,
}
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PublicCacheState {
    Verified,
    RepairRequired,
    NotChecked,
}
/// Opening a paged ledger can create index directories before discovering that
/// its retained tree is missing. Do not probe a cache which has no objects: it
/// must remain fresh for explicit protected-prefix reconstruction. Existing
/// cache contents still require the complete maintained warm-cache verifier.
fn restored_public_cache_state(
    directory: &Path,
    verify_existing: impl FnOnce() -> bool,
) -> PublicCacheState {
    let has_no_cache = match fs::symlink_metadata(directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Ok(metadata) if metadata.is_dir() => {
            fs::read_dir(directory).is_ok_and(|mut entries| entries.next().is_none())
        }
        _ => false,
    };
    if !has_no_cache && verify_existing() {
        PublicCacheState::Verified
    } else {
        PublicCacheState::RepairRequired
    }
}

#[test]
fn restored_absent_or_empty_cache_remains_fresh_without_warm_probe() {
    use rand_core::RngCore;
    use std::{cell::Cell, os::unix::fs::symlink};
    let mut random = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut random);
    let root = std::env::temp_dir().join(format!(
        "cec-restored-cache-probe-{}-{}",
        std::process::id(),
        hex::encode(random)
    ));
    fs::create_dir(&root).unwrap();
    let absent = root.join("absent");
    let empty = root.join("empty");
    fs::create_dir(&empty).unwrap();
    for path in [&absent, &empty] {
        let state = restored_public_cache_state(path, || {
            fs::create_dir_all(path.join("index/objects")).unwrap();
            panic!("a missing cache must not be opened as a warm ledger")
        });
        assert!(matches!(state, PublicCacheState::RepairRequired));
    }
    assert!(!absent.exists());
    assert!(fs::read_dir(&empty).unwrap().next().is_none());
    let existing = root.join("existing");
    fs::create_dir(&existing).unwrap();
    fs::write(
        existing.join("retained-object"),
        b"original immutable bytes",
    )
    .unwrap();
    let linked = root.join("linked");
    symlink(&existing, &linked).unwrap();
    for (path, verified) in [(&existing, true), (&existing, false), (&linked, false)] {
        let called = Cell::new(false);
        let state = restored_public_cache_state(path, || {
            called.set(true);
            verified
        });
        assert!(called.get());
        assert_eq!(matches!(state, PublicCacheState::Verified), verified);
        assert_eq!(
            fs::read(existing.join("retained-object")).unwrap(),
            b"original immutable bytes"
        );
    }
    fs::remove_file(linked).unwrap();
    fs::remove_file(existing.join("retained-object")).unwrap();
    fs::remove_dir(existing).unwrap();
    fs::remove_dir(empty).unwrap();
    fs::remove_dir(root).unwrap();
}
#[derive(Clone, Copy, Serialize)]
pub struct RuntimeMaintenanceReport {
    pub private_generation: u64,
    pub verified_height: u64,
    pub public_cache: PublicCacheState,
}

/// Exact private output names for one prepared export, not quota authority.
pub struct RuntimeArchiveExportInventory<'a> {
    pub destination: &'a Path,
    pub temporary: &'a Path,
    pub seen_directory: &'a Path,
}
/// Source-bound, non-cloneable read-only plan retaining the original writer.
/// It exposes numerical output data, never private rows, keys or commands.
pub struct RuntimeArchiveExportPlan {
    store: WalletStore,
    capture: PreparedNativeExport,
    report: RuntimeMaintenanceReport,
}
impl RuntimeArchiveExportPlan {
    pub fn usage(&self) -> RuntimeArchiveExportUsage {
        self.capture.usage()
    }
    pub fn inventory(&self) -> RuntimeArchiveExportInventory<'_> {
        let (destination, temporary, seen_directory) = self.capture.inventory();
        RuntimeArchiveExportInventory {
            destination,
            temporary,
            seen_directory,
        }
    }
    pub fn report(&self) -> &RuntimeMaintenanceReport {
        &self.report
    }
    pub fn commitment(&self) -> [u8; 32] {
        self.capture.commitment()
    }
    pub fn check_current(&mut self) -> Result<()> {
        self.store.metadata().map_err(wallet_error)?;
        if self.store.generation() != self.report.private_generation {
            return Err(RuntimeError::PrivateState);
        }
        Ok(())
    }
    /// Consumes only this prepared output namespace. The caller must supply
    /// the sealed same-role export-job publisher after durable floor admission.
    pub fn publish(
        mut self,
        publication: cec_ledger::page_store::PublicationBudget,
    ) -> Result<RuntimeArchiveSnapshot> {
        self.check_current()?;
        let report = self.capture.publish(publication).map_err(wallet_error)?;
        if report.generation != self.report.private_generation
            || self.store.generation() != self.report.private_generation
        {
            return Err(RuntimeError::PrivateState);
        }
        let mut snapshot = RuntimeArchiveSnapshot {
            store: self.store,
            report: self.report,
        };
        snapshot.check_current()?;
        Ok(snapshot)
    }
}

/// An exported private generation and its still-held sole writer lease.
/// No private store, keys or mutable financial authority escape this object.
pub struct RuntimeArchiveSnapshot {
    store: WalletStore,
    report: RuntimeMaintenanceReport,
}
impl RuntimeArchiveSnapshot {
    pub fn report(&self) -> &RuntimeMaintenanceReport {
        &self.report
    }
    pub fn check_current(&mut self) -> Result<()> {
        // metadata rechecks the protected selected head and current encrypted
        // store; comparing an in-memory generation alone is insufficient.
        self.store.metadata().map_err(wallet_error)?;
        if self.store.generation() != self.report.private_generation {
            return Err(RuntimeError::PrivateState);
        }
        Ok(())
    }
}

/// Bounded private inspection output. Keep it in owner-only evidence files.
#[derive(Serialize)]
pub struct CommandInspection {
    pub schema: &'static str,
    pub command_id: String,
    pub network_id_hex: String,
    pub profile_id_hex: String,
    pub wallet_id_hex: String,
    pub kind: String,
    pub coherent: bool,
    pub generation: u64,
    pub verified_height: u64,
    pub private_scan_height: u64,
    pub transaction_id_hex: Option<String>,
    pub payload_sha256: String,
    pub outbox_sha256: Option<String>,
    pub owned_input_count: u16,
    pub reservation_owned_count: u16,
    pub authenticated_spent_count: u16,
    pub internal_counter_digest: String,
    pub external_counter_digest: String,
    pub receive_assignment_digest: Option<String>,
    /// Derived from authenticated owned inputs and the exact retained ordinary
    /// request/fee/change conservation. Owner-local inspection is private DATA.
    pub ordinary_change_draw: Option<bool>,
    /// Explicit owner-local inspection DATA. Never emitted in routine IPC/logs.
    pub input_origins_hex: Vec<String>,
    pub input_nullifiers_hex: Vec<String>,
    pub input_spenders_hex: Vec<Option<String>>,
    pub owned_input_value_atomic: String,
    pub payment_amount_atomic: Option<u64>,
    pub change_amount_atomic: Option<u64>,
    pub fee_atomic: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectionAssociation {
    schema: String,
    local_id: [u8; 16],
    kind: String,
    address: Option<String>,
    amount: Option<u64>,
    original: Option<Id>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct InspectionCommandRow {
    association: InspectionAssociation,
    payload_hash: Id,
    intent: Id,
    stage: String,
    released: bool,
    tx: Option<Id>,
    generation: u64,
    failures: u8,
    retry_after_ms: u64,
    #[serde(default)]
    retry_epoch: Id,
    fee_reserved: u64,
    charged: bool,
    #[serde(default)]
    capacity_deferred: bool,
}
struct InspectionRoot {
    root: Id,
    present: bool,
}
impl RootMembership for InspectionRoot {
    fn contains_root(&self, root: &Id) -> bool {
        self.present && self.root == *root
    }
}
fn inspection_hash(domain: &[u8], parts: &[&[u8]]) -> Id {
    let mut hash = Sha256::new();
    hash.update(domain);
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}
impl RuntimeHandle {
    #[cfg(test)]
    pub(crate) fn fixture_actor(
        actor: RuntimeActor,
        report: Arc<Mutex<Option<BackendReport>>>,
    ) -> Self {
        Self {
            actor: Some(actor),
            report,
        }
    }
    /// Bounded owner-local work DATA. Never waits on the actor and exposes no
    /// seed, amount, recipient, or replay/spending capability.
    pub fn report_snapshot(&self) -> Option<serde_json::Value> {
        self.report
            .try_lock()
            .ok()?
            .as_ref()
            .map(BackendReport::as_json)
    }
    pub fn start(configuration: &Path, socket: &Path, options: RuntimeOpenOptions) -> Result<Self> {
        Self::start_until(
            configuration,
            socket,
            options,
            Instant::now() + START_TIMEOUT,
        )
    }
    pub fn start_until(
        configuration: &Path,
        socket: &Path,
        options: RuntimeOpenOptions,
        deadline: Instant,
    ) -> Result<Self> {
        RuntimeEnvironment::load_until(configuration, deadline)?.start_until(
            configuration,
            socket,
            options,
            deadline,
        )
    }
    pub fn join(mut self) -> Result<RuntimeReport> {
        let report = self
            .actor
            .take()
            .ok_or(RuntimeError::Stop)?
            .join()
            .map_err(|_| RuntimeError::Stop)?;
        finish(report)
    }
    pub fn shutdown(mut self) -> Result<RuntimeReport> {
        let report = self
            .actor
            .take()
            .ok_or(RuntimeError::Stop)?
            .shutdown()
            .map_err(|_| RuntimeError::Stop)?;
        finish(report)
    }
    /// Materialize actual submission counters/records after all owned workers
    /// are joined. Missing/poisoned report data stays None, never a zero census.
    pub fn shutdown_with_snapshot(mut self) -> Result<(RuntimeReport, Option<serde_json::Value>)> {
        let report = self
            .actor
            .take()
            .ok_or(RuntimeError::Stop)?
            .shutdown()
            .map_err(|_| RuntimeError::Stop)?;
        let report = finish(report)?;
        let snapshot = self.report.lock().ok().and_then(|slot| {
            slot.as_ref().map(|report| {
                let mut data = report.as_json();
                data["terminal_after_shutdown"] = true.into();
                data
            })
        });
        Ok((report, snapshot))
    }
}
fn finish(report: ActorReport) -> Result<RuntimeReport> {
    report.result.map_err(|_| RuntimeError::Stop)?;
    let stats = report.stats;
    Ok(RuntimeReport {
        proof_jobs_started: stats.proof_jobs_started,
        network_jobs_started: stats.network_jobs_started,
        proof_max_concurrency: stats.proof_max_concurrency,
        network_max_concurrency: stats.network_max_concurrency,
        stale_results_retained: stats.stale_results_retained,
        deferred_results_retained: stats.deferred_results_retained,
        worker_failures: stats.worker_failures,
        queue_deferrals: stats.queue_deferrals,
    })
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum SelectedFormat {
    Legacy,
    Joint,
}
fn owner_directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|_| RuntimeError::PrivateState)?;
    if !metadata.is_dir()
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(RuntimeError::PrivateState);
    }
    Ok(())
}
fn ensure_private_directory(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => owner_directory(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            owner_directory(path.parent().ok_or(RuntimeError::PrivateState)?)?;
            secret_store::create_private_dir(path).map_err(wallet_error)
        }
        Err(_) => Err(RuntimeError::PrivateState),
    }
}
fn owner_bytes(path: &Path, max: usize) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| RuntimeError::PrivateState)?;
    let metadata = file.metadata().map_err(|_| RuntimeError::PrivateState)?;
    if !metadata.is_file()
        || metadata.mode() & 0o777 != 0o600
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.len() > max as u64
    {
        return Err(RuntimeError::PrivateState);
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take((max + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| RuntimeError::PrivateState)?;
    if bytes.len() > max {
        return Err(RuntimeError::PrivateState);
    }
    Ok(bytes)
}
fn selected_format(keyring: &Path) -> Result<SelectedFormat> {
    let bytes = owner_bytes(&keyring.join("current-head"), 4096)?;
    if bytes.starts_with(LEGACY) {
        Ok(SelectedFormat::Legacy)
    } else if bytes.starts_with(JOINT) {
        Ok(SelectedFormat::Joint)
    } else {
        Err(RuntimeError::PrivateState)
    }
}
/// Config-only direct requests are confined to an actual legacy store. Joint
/// callers must first authenticate their encrypted transport pin under its lease.
pub(crate) fn legacy_transport_allowed(keyring: &Path) -> bool {
    matches!(selected_format(keyring), Ok(SelectedFormat::Legacy))
}
fn wallet_identity(keyring: &Path) -> Result<Id> {
    owner_bytes(&keyring.join("llwr-wallet-id"), 32)?
        .try_into()
        .map_err(|_| RuntimeError::PrivateState)
}
fn check_cache_separation(config: &Config) -> Result<()> {
    let cache = config
        .history_cache
        .canonicalize()
        .map_err(|_| RuntimeError::PrivateState)?;
    for private in [&config.wallet_dir, &config.keyring_dir] {
        let private = private
            .canonicalize()
            .map_err(|_| RuntimeError::PrivateState)?;
        if cache.starts_with(&private) || private.starts_with(&cache) {
            return Err(RuntimeError::Configuration);
        }
    }
    Ok(())
}
fn public_pages(config: &Config) -> PathBuf {
    config
        .public_pages_v2
        .clone()
        .unwrap_or_else(|| config.wallet_dir.join("public-pages-v2"))
}
fn check_public_separation(config: &Config, objects: &Path, public: &Path) -> Result<()> {
    let public = public
        .canonicalize()
        .map_err(|_| RuntimeError::PrivateState)?;
    for path in [
        objects,
        config.keyring_dir.as_path(),
        config.history_cache.as_path(),
    ] {
        let path = path
            .canonicalize()
            .map_err(|_| RuntimeError::PrivateState)?;
        if public.starts_with(&path) || path.starts_with(&public) {
            return Err(RuntimeError::Configuration);
        }
    }
    if public
        == config
            .wallet_dir
            .canonicalize()
            .map_err(|_| RuntimeError::PrivateState)?
    {
        return Err(RuntimeError::Configuration);
    }
    Ok(())
}
fn check_deadline(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        Err(RuntimeError::Deadline)
    } else {
        Ok(())
    }
}
fn wallet_error(error: crate::WalletError) -> RuntimeError {
    match error {
        crate::WalletError::Busy => RuntimeError::Busy,
        _ => RuntimeError::PrivateState,
    }
}
fn head_error(error: cec_abci::joint_head::Error) -> RuntimeError {
    match error {
        cec_abci::joint_head::Error::Busy => RuntimeError::Busy,
        _ => RuntimeError::PrivateState,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::RngCore;
    use std::os::unix::fs::DirBuilderExt;

    fn fixture_root() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "cec-llwr-admission-{}-{}",
            std::process::id(),
            rand_core::OsRng.next_u64()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        path
    }

    #[test]
    fn expired_admission_refuses_before_config_or_native_io() {
        let result = RuntimeEnvironment::load_until(
            Path::new("/nonexistent/owner-private-runtime-config"),
            Instant::now(),
        );
        assert!(matches!(result, Err(RuntimeError::Deadline)));
        assert_eq!(
            RuntimeError::Deadline.to_string(),
            "RUNTIME_START_DEADLINE_REACHED"
        );
    }

    #[test]
    fn private_fifo_and_symlink_refuse_without_waiting_for_a_writer() {
        use std::ffi::CString;
        use std::os::unix::{ffi::OsStrExt, fs::symlink};
        let root = fixture_root();
        let fifo = root.join("owner-pipe");
        let encoded = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(encoded.as_ptr(), 0o600) }, 0);
        let start = Instant::now();
        assert!(matches!(
            owner_bytes(&fifo, 4096),
            Err(RuntimeError::PrivateState)
        ));
        assert!(start.elapsed() < Duration::from_secs(1));
        let regular = root.join("owner-file");
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&regular)
            .unwrap();
        file.sync_all().unwrap();
        symlink(&regular, root.join("alias")).unwrap();
        assert!(matches!(
            owner_bytes(&root.join("alias"), 4096),
            Err(RuntimeError::PrivateState)
        ));
    }

    #[test]
    fn private_counter_identity_never_accepts_oversize_or_missing_head() {
        let root = fixture_root();
        assert!(matches!(
            selected_format(&root),
            Err(RuntimeError::PrivateState)
        ));
        let path = root.join("llwr-wallet-id");
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.set_len(33).unwrap();
        file.sync_all().unwrap();
        assert!(matches!(
            wallet_identity(&root),
            Err(RuntimeError::PrivateState)
        ));
        assert_eq!(fs::metadata(&path).unwrap().len(), 33);
        assert!(matches!(
            selected_format(&root),
            Err(RuntimeError::PrivateState)
        ));
    }
}
