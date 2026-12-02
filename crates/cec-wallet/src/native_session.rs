//! Trusted native application boundary over selected custody. Interactive
//! handles are ephemeral; financial identities, commands and receipts are not.
pub use crate::interactive_authority::{ActionPreview, Session, WireAuthorization};
#[path = "native_swap_custody.rs"]
pub(crate) mod swap_custody;
pub use swap_custody::{
    NativeSwapQuoteContext, SwapQuoteFindReview, SwapQuoteFindScope, SwapQuoteReadError,
    SwapQuoteReview,
};
pub use swap_custody::{
    ExternalAccountIdentity, ExternalAddress, ExternalChain, ExternalSwapAccounts,
    ExternalSwapBackup, ExternalSwapBackupPreview, ExternalSwapBackupReceipt, ExternalSwapCoverage,
    ExternalSwapEnrollment, ExternalSwapEnrollmentPin, ExternalSwapOriginalPin, ExternalSwapOriginalSelection,
    ExternalSwapOriginalSource, ExternalSwapOriginals, ExternalSwapRestore,
    NativeSwapOriginalSummary, OriginalPreimageCoverage, PreFundSwapExpectation, PreFundSwapPolicy,
    SavedExternalSwap, SavedNativeSwapOwner, SwapRecoveryGap, open_external_swap_backup,
    resume_staged_external_swap_backup, stage_external_swap_backup, stage_external_swap_for_existing_restore,
};
#[cfg(feature = "pndr-local-network-candidate")]
#[path = "native_swap_actions.rs"]
mod swap_actions;
#[cfg(feature = "pndr-local-network-candidate")]
pub use swap_actions::{
    ApprovedNativeSwap, NativeBitcoinSwapAction, NativeBitcoinSwapReview, NativeSwapActionError,
    NativeSwapActionPreview, NativeSwapActionReview, NativeSwapActions, NativeSwapReceipt,
    NativeSwapRoster, NativeSwapRuntime, NativeSwapTermsReview,
};
#[cfg(feature = "pndr-local-network-candidate")]
#[path = "native_staking_actions.rs"]
mod staking_actions;
#[cfg(feature = "pndr-local-network-candidate")]
pub use staking_actions::{
    ApprovedStakeAction, DelegationRequest, ExitAmount, ExitRequest, StakeActionKind,
    StakeActionPreview, StakeActionReview, StakeContinuation, StakeContinuationReview,
    StakeEntryDecision, StakeEntryOutputReview, StakeEntryRealizationReview,
    StakeOriginal, StakeOriginalPhase, StakeOriginalStatus, StakeRealization, StakeRealizationRequest,
    StakeRoster, StakeRosterAdmission, StakeStage, StakeStageResult, StakeSubmissionObservation,
    UnstakeAllPreview, UnstakeAllReview, UnstakeGroupStatus,
};
pub use crate::native_chain_trust::{NativeTrustError, NativeTrustInput};
use crate::{
    Result, WalletError,
    interactive_authority::{ActionClass, InteractiveAuthority, LocalAction, classify},
    pndr_owner_runtime::{
        OwnerRuntimeConfig, OwnerRuntimeHandle, OwnerRuntimeReport, ServiceSettings,
    },
    pndr_owner_setup as setup,
    protected_setup::{Credential, MethodChange, ProtectedSetup, SelectedOwner},
    runtime_client::RuntimeClient,
    runtime_ipc::TypedRuntimeCommand,
    wallet_accounts::AccountBinding,
};
use cec_core::Id;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
#[path = "native_recipient_trust.rs"]
mod recipient_trust;
pub use recipient_trust::{ContactAcceptance, RecipientTrust};
#[path = "native_session_hardware.rs"]
mod hardware;
pub use hardware::HardwareScope;
#[path = "native_session_passkey.rs"]
mod passkey;
pub use passkey::PasskeyScope;
#[path = "native_session_open.rs"]
mod opening;
pub use opening::{NativeOpening, OpeningLifecycle, PortableOpening};
#[path = "native_session_recovery.rs"]
mod recovery;
pub use recovery::{RecoveryAction, RecoveryExportAction};
#[path = "native_session_portable.rs"]
mod portable;
pub use portable::PortableRecoveryAction;
pub(crate) use portable::validate_copy_capture;
#[path = "native_backup_policy.rs"]
mod backup_policy;
pub use backup_policy::{
    BackupPasswords, BackupPolicy, BackupPolicyConsent, BackupPolicyEnrollment, BackupPolicyView,
    BackupTurnState,
};
#[path = "native_saved_copies.rs"]
mod saved_copies;
pub use saved_copies::{
    CopyCheckState, CopyFailure, CopyRecords, CopyRecordsView, CopyVerificationView, SavedCopyView,
};
#[path = "native_session_selected_spending.rs"]
mod selected_spending;
pub use selected_spending::SelectedSpendingAction;
#[path = "native_session_exchange.rs"]
mod exchange;
#[path = "paired_exchange_selected.rs"]
pub(crate) mod exchange_selected;
pub use exchange::{
    ExchangeCheckers, ExchangeExportAction, ExchangeImportAction, ExchangePayload, ExchangePreview,
    ExchangeReceipt, ExchangeResult, ExchangeSource, KNOWN_ACCESS_BYTE_LIMIT,
    KNOWN_ACCESS_ROW_LIMIT, KNOWN_ACCESS_SCAN_LIMIT, KNOWN_ACCESS_SCOPE_LIMIT, KnownAccessAccount,
    KnownAccessAccountDetail, KnownAccessDetail, KnownAccessDirection, KnownAccessObservation,
    KnownAccessOrigin, KnownAccessRole, KnownAccessRow, KnownAccessStage, KnownAccessView,
};
#[path = "native_session_repair.rs"]
mod repair;
#[cfg(all(
    test,
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests"
))]
pub(crate) use repair::verify_native_selected_public_repair;
#[path = "native_secret_output.rs"]
mod secret_output;
pub use repair::{PublicHistoryRepairOutcome, PublicHistoryRepairPlan};
#[path = "native_session_views.rs"]
mod views;
pub use secret_output::{
    AuditOutputAction, AuditOutputDescription, AuditOutputMode, ControlAction, DisclosureAction,
    FixedSnapshotAction, NativeSecretSink, SnapshotKeyHandle,
};
#[cfg(feature = "pndr-local-network-candidate")]
#[path = "native_shared_host.rs"]
mod shared_host;
#[cfg(feature = "pndr-local-network-candidate")]
#[path = "native_shared_writer.rs"]
pub(crate) mod shared_writer;
#[cfg(feature = "pndr-local-network-candidate")]
pub use shared_host::SharedWriterHandoff;
#[cfg(feature = "pndr-local-network-candidate")]
pub use shared_host::{
    SharedWriterCoordinator, SharedWriterEndpoint, SharedWriterHolder, SharedWriterRelationship,
    SharedWriterRestore, SharedWriterRuntime,
};
#[cfg(feature = "pndr-local-network-candidate")]
pub use shared_writer::SharedWriterStatus;

#[path = "native_recovery_inventory.rs"]
mod recovery_inventory;
pub(crate) use recovery_inventory::LocalRecoveryFacts;
pub use recovery_inventory::{
    CaptureFacts, Exposure, MaterialState, ObservationState, OpeningMethod, PersonalRecoveryFacts,
    RecoveryAccountRef, RecoveryEvidence, RecoveryInventory, RecoveryNextAction,
    RecoveryObligations, RecoveryObservation, RecoveryOrigin, RecoveryRow, Usability,
};
#[path = "native_personal_records.rs"]
mod personal_records;
pub use personal_records::{
    AppliedPersonalRecords, BatchTemplateLegView, ContactDestinationView,
    MAX_CONTACT_SEARCH_QUERY_BYTES, MAX_CONTACT_SEARCH_RESULTS, PersonalAccountView,
    PersonalApplication, PersonalContextView, PersonalOrigin, PersonalRecordView, PersonalRecords,
    PersonalRecordsView, PersonalSyncEnrollment, PersonalValueView,
};
pub(crate) use personal_records::{
    record_view as personal_record_view, view as restored_personal_view,
};
use views::NativeViews;
#[cfg(all(
    test,
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests"
))]
pub(crate) use views::verify_native_selected_views;
pub use views::{AccountViewAction, AnnotationHandle, ObserverHandle, ObserverSummary};

fn refused<T>(_: T) -> WalletError {
    WalletError::RecoveryGuarded
}
fn managed_start_error(error: crate::pndr_owner_runtime::Error) -> WalletError {
    match error {
        crate::pndr_owner_runtime::Error::ServiceTransportRequired => {
            WalletError::ServiceTransportRequired
        }
        _ => WalletError::RecoveryGuarded,
    }
}
fn configuration(generation: u64) -> Id {
    Sha256::digest(generation.to_le_bytes()).into()
}
fn random() -> Result<Id> {
    let mut id = [0; 32];
    OsRng
        .try_fill_bytes(&mut id)
        .map_err(|_| WalletError::Entropy)?;
    Ok(id)
}
fn vault_scope(directory: &Path, id: Id) -> Id {
    use std::os::unix::ffi::OsStrExt;
    let mut h = Sha256::new();
    h.update(b"CEC-S02-Vault-Interaction-v1");
    h.update(id);
    h.update(directory.as_os_str().as_bytes());
    h.finalize().into()
}
/// No session timer is imposed. Action processing is separately bounded to 120s.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct SessionTimers {
    pub idle: Option<Duration>,
    pub maximum: Option<Duration>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleEvent {
    ManualLock,
    ScreenLock,
    SessionSwitch,
    Sleep,
    Hibernate,
    Restart,
    WindowOpened,
    WindowClosed,
    Minimize,
    ApplicationSwitch,
    ScreenUnlock,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalProtection {
    Protected,
    Unprotected,
}
/// Native host state only. It deliberately contains no account/private projection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InteractionStatus {
    pub active: bool,
    pub protection: LocalProtection,
    pub cleanup_failed: bool,
    pub cleanup_pending: bool,
}

/// Trusted native event endpoint. This is a backend hook, not an OS
/// subscription. A revoking event immediately conceals/revokes and requests
/// actor shutdown. The host then services finish_pending_cleanup to join and
/// release its remaining selected handles, even if a factor callback is late.
#[derive(Clone)]
pub struct NativeLifecycle {
    authority: Arc<InteractiveAuthority>,
    windows: Arc<AtomicU16>,
    cancelled: Arc<AtomicBool>,
}
impl NativeLifecycle {
    pub fn notify(&self, event: LifecycleEvent) -> Result<bool> {
        let revoke = match event {
            LifecycleEvent::WindowOpened => {
                self.windows
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                        n.checked_add(1).filter(|n| *n <= 64)
                    })
                    .map_err(|_| WalletError::Limit)?;
                false
            }
            LifecycleEvent::WindowClosed => {
                self.windows
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                        Some(n.saturating_sub(1))
                    })
                    .map_err(|_| WalletError::Limit)?
                    <= 1
            }
            LifecycleEvent::Minimize
            | LifecycleEvent::ApplicationSwitch
            | LifecycleEvent::ScreenUnlock => false,
            LifecycleEvent::ManualLock
            | LifecycleEvent::ScreenLock
            | LifecycleEvent::SessionSwitch
            | LifecycleEvent::Sleep
            | LifecycleEvent::Hibernate
            | LifecycleEvent::Restart => true,
        };
        if revoke {
            self.cancelled.store(true, Ordering::Release);
            self.authority.revoke();
        }
        Ok(revoke)
    }
}

/// One coordinator and one selected account. Master custody exists only in
/// lexical authentication/mutation calls, never in this struct or the actor.
pub struct NativeWallet {
    pub(crate) directory: PathBuf,
    pub(crate) vault_id: Id,
    pub(crate) authority: Arc<InteractiveAuthority>,
    pub(crate) selected: Option<SelectedOwner>,
    runtime: Option<OwnerRuntimeHandle>,
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) managed_receiving_connection: Option<crate::installed_setup::ManagedReceivingConnection>,
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) managed_chain_binding: Option<crate::installed_setup::ManagedChainBinding>,
    #[cfg(feature = "pndr-local-network-candidate")]
    shared_writer: Option<shared_writer::SelectedUse>,
    pub(crate) configuration_generation: u64,
    pub(crate) views: NativeViews,
    #[cfg(feature = "s10-local-node-test")]
    pub(crate) local_node: std::sync::Mutex<Option<crate::native_local_node::test_service::Selected>>,
    protected: bool,
    recovered: bool,
    recovery_only: bool,
    gui_receive_only: bool,
    windows: Arc<AtomicU16>,
    hardware_cancelled: Arc<AtomicBool>,
    cleanup_failed: bool,
    method: Option<StagedMethod>,
    exchange: exchange::ExchangeState,
}

/// One protected owner, with its original encrypted writer held for local staking.
/// Each command still requires the native session and its current checked chain.
#[cfg(feature = "pndr-local-network-candidate")]
pub struct LocalStakingWallet<'a> {
    native: &'a NativeWallet,
    session: &'a Session,
    wallet: crate::CurrentWallet,
}

#[cfg(feature = "pndr-local-network-candidate")]
impl LocalStakingWallet<'_> {
    pub fn preview(&self, operation: &crate::dpos_owner::Command) -> Result<ActionPreview> {
        self.native
            .authority
            .preview_runtime(
                self.session,
                &TypedRuntimeCommand::Staking {
                    operation: operation.clone(),
                },
            )
            .map_err(refused)
    }

    pub fn execute(
        &mut self,
        operation: crate::dpos_owner::Command,
        approval: Option<&WireAuthorization>,
        deadline: Instant,
    ) -> Result<serde_json::Value> {
        let authority = &self.native.authority;
        authority.check_session(self.session).map_err(refused)?;
        if Instant::now() >= deadline {
            return Err(WalletError::RecoveryGuarded);
        }
        let chain = crate::pndr_owner_backend::ChainDispatch::capture_startup(
            authority.clone(),
            self.wallet.genesis.clone(),
        )?;
        let wire;
        let approval = match approval {
            Some(approval) => approval,
            None => {
                // Session-only authority is accepted only for the command's
                // existing read class, never for a financial effect.
                wire = authority.session_wire(self.session).map_err(refused)?;
                &wire
            }
        };
        let _deadline = cec_abci::pndr_transport::request_deadline_scope(deadline);
        self.wallet.dpos_b10_authorized_command_with_chain(
            operation,
            authority,
            approval,
            Some(chain),
        )
    }
}

impl NativeWallet {
    /// Open the checked inactive live V2 staking lane using this exact selected owner.
    /// The local claim has no external recipient or provider delivery.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn open_local_staking<'a>(
        &'a self,
        session: &'a Session,
        env: &setup::SetupEnvironment<'_>,
        api_address: std::net::SocketAddr,
    ) -> Result<LocalStakingWallet<'a>> {
        if !self.protected
            || self.recovered
            || self.recovery_only
            || self.shared_writer.is_some()
            || self.runtime.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = self.selected(session)?;
        let descriptor = env.genesis.ledger().descriptor();
        let permit = descriptor
            .local_pndr_authorization()
            .filter(|permit| {
                descriptor.dpos_b10_retained_live_local() && permit.retained_live().is_some()
            })
            .ok_or(WalletError::Network)?;
        let (key, owner) = permit.b10_owner().ok_or(WalletError::Network)?;
        let root = if let Some(candidate) = descriptor.synthetic_candidate() {
            cec_abci::genesis::dpos_synthetic_configured_root(env.engine_genesis, candidate)
        } else if descriptor.dpos_b10_a8_live_local() {
            cec_abci::genesis::b10_a8_configured_root(env.engine_genesis)
        } else {
            cec_abci::genesis::b10_a7_configured_root(env.engine_genesis)
        }
        .map_err(|_| WalletError::Network)?;
        let engine_config = env.engine_genesis.with_file_name("config.toml");
        let api = api_address.to_string();
        let exact_member = permit.manifest()["nodes"].as_array().is_some_and(|nodes| {
            nodes.iter().any(|node| {
                node["api_address"].as_str() == Some(api.as_str())
                    && node["engine_config_path"].as_str().map(Path::new)
                        == Some(engine_config.as_path())
            })
        });
        if !exact_member
            || !api_address.ip().is_loopback()
            || api_address.port() == 0
            || env.history_blocks != root.join("history")
            || selected.directory() != Path::new(owner)
            || selected.public_owner()? != key
        {
            return Err(WalletError::Network);
        }
        let chain = crate::pndr_owner_backend::ChainDispatch::capture_startup(
            self.authority.clone(),
            env.genesis.clone(),
        )?;
        let _lease = selected.setup_lease()?;
        let owner = selected.directory();
        let wallet_dir = owner.join("wallet");
        let pages = owner.join("public-pages");
        let (mut wallet, view) = crate::pndr_import_history::reopen_with_identity(
            &wallet_dir,
            &owner.join("keyring"),
            &env.genesis,
            &pages,
            selected.identity(),
        )?;
        selected.check_store(&mut wallet.store)?;
        wallet.store.check_dpos_owner_format(&env.genesis)?;
        wallet.store.audit_dpos_owner()?;
        if view.height() > chain.height() {
            return Err(WalletError::History);
        }
        chain.check()?;
        Ok(LocalStakingWallet {
            native: self,
            session,
            wallet: crate::CurrentWallet {
                wallet,
                view,
                genesis: env.genesis.clone(),
                config: crate::cli::Config {
                    wallet_dir,
                    api_address,
                    native_observer: env.history_helper.into(),
                    engine_genesis_file: env.engine_genesis.into(),
                    history_cache: env.history_blocks.into(),
                    public_pages_v2: Some(pages),
                },
            },
        })
    }

    /// Native-owned independent expectation and current signed replay. A backup,
    /// report, renderer flag or custody unlock cannot call this by serialization.
    pub fn provision_chain_trust(
        &self,
        session: &Session,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        input: &NativeTrustInput,
        deadline: Instant,
    ) -> std::result::Result<(), NativeTrustError> {
        self.authority
            .check_session(session)
            .map_err(|_| NativeTrustError::Session)?;
        if let Some(selected) = &self.selected {
            let expected = selected
                .expected_kit_account()
                .map_err(|_| NativeTrustError::Session)?;
            let context = genesis.ledger().context();
            if expected.network != context.network
                || expected.config != context.config
                || expected.profile != context.profile
                || expected.genesis != genesis.ledger().genesis_hash()
            {
                return Err(NativeTrustError::Snapshot);
            }
        }
        crate::native_chain_trust::provision_native_chain(
            &self.authority,
            session,
            &self.directory,
            self.recovered,
            genesis,
            input,
            deadline,
        )
    }
    pub fn current_chain_observation(
        &self,
        session: &Session,
    ) -> std::result::Result<cec_abci::client_trust::CurrentObservation, NativeTrustError> {
        self.authority
            .check_session(session)
            .map_err(|_| NativeTrustError::Session)?;
        let chain = self
            .authority
            .chain_trust()
            .map_err(|_| NativeTrustError::Session)?
            .ok_or(NativeTrustError::Required)?;
        let result = chain.observe();
        if result.is_err() {
            let _ = self.authority.retire_chain_grants();
        }
        let report = result?;
        self.authority
            .publish_session(session, || report)
            .map_err(|_| NativeTrustError::Session)
    }
    pub fn renew_chain_trust(
        &self,
        session: &Session,
        engine: &Path,
        blocks: &Path,
        height: u64,
        deadline: Instant,
    ) -> std::result::Result<(), NativeTrustError> {
        self.authority
            .check_session(session)
            .map_err(|_| NativeTrustError::Session)?;
        self.authority
            .retire_chain_grants()
            .map_err(|_| NativeTrustError::Session)?;
        let chain = self
            .authority
            .chain_trust()
            .map_err(|_| NativeTrustError::Session)?
            .ok_or(NativeTrustError::Required)?;
        let result = chain.renew(engine, blocks, height, deadline);
        self.authority
            .retire_chain_grants()
            .map_err(|_| NativeTrustError::Session)?;
        result?;
        self.authority
            .check_session(session)
            .map_err(|_| NativeTrustError::Session)
    }
    pub fn rebootstrap_chain_trust(
        &self,
        session: &Session,
        input: &NativeTrustInput,
        deadline: Instant,
    ) -> std::result::Result<(), NativeTrustError> {
        self.authority
            .check_session(session)
            .map_err(|_| NativeTrustError::Session)?;
        self.authority
            .retire_chain_grants()
            .map_err(|_| NativeTrustError::Session)?;
        let chain = self
            .authority
            .chain_trust()
            .map_err(|_| NativeTrustError::Session)?
            .ok_or(NativeTrustError::Required)?;
        let result = chain.rebootstrap(input, deadline);
        self.authority
            .retire_chain_grants()
            .map_err(|_| NativeTrustError::Session)?;
        result?;
        self.authority
            .check_session(session)
            .map_err(|_| NativeTrustError::Session)
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn transition_installed_chain_trust(
        &self,
        session: &Session,
        transition: impl FnOnce(
            &crate::native_chain_trust::NativeChainTrust,
        ) -> std::result::Result<(), NativeTrustError>,
    ) -> std::result::Result<cec_abci::client_trust::CurrentObservation, NativeTrustError> {
        self.authority
            .check_session(session)
            .map_err(|_| NativeTrustError::Session)?;
        self.authority
            .retire_chain_grants()
            .map_err(|_| NativeTrustError::Session)?;
        let chain = self
            .authority
            .chain_trust()
            .map_err(|_| NativeTrustError::Session)?
            .ok_or(NativeTrustError::Required)?;
        let result = transition(&chain);
        self.authority
            .retire_chain_grants()
            .map_err(|_| NativeTrustError::Session)?;
        result?;
        self.current_chain_observation(session)
    }

    #[cfg(all(test, feature = "pndr-local-network-candidate"))]
    pub(crate) fn test_chain_transition_session(directory: &Path) -> (Self, Session) {
        Self::from_authenticated(directory, [1; 32], 1, true, None, false, Arc::new(|| true))
            .expect("component native authority")
    }

    fn from_authenticated(
        directory: &Path,
        vault_id: Id,
        generation: u64,
        protected: bool,
        selected: Option<SelectedOwner>,
        recovered: bool,
        configuration_check: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<(Self, Session)> {
        let scope = selected.as_ref().map_or_else(
            || vault_scope(directory, vault_id),
            SelectedOwner::interaction_scope,
        );
        let authority = InteractiveAuthority::new(scope, protected, configuration(generation))
            .map_err(refused)?;
        authority
            .bind_configuration_check(configuration_check)
            .map_err(refused)?;
        let exchange = exchange::ExchangeState::default();
        let weak = Arc::downgrade(&exchange);
        authority
            .on_revoke(Arc::new(move || {
                if let Some(exchange) = weak.upgrade() {
                    if let Ok(mut live) = exchange.lock() {
                        live.take();
                    }
                }
            }))
            .map_err(refused)?;
        let stamp = authority.authentication_stamp().map_err(refused)?;
        let session = authority.open_session_if(&stamp).map_err(refused)?;
        Ok((
            Self {
                directory: directory.into(),
                vault_id,
                authority,
                selected,
                runtime: None,
                #[cfg(feature = "pndr-local-network-candidate")]
                managed_receiving_connection: None,
                #[cfg(feature = "pndr-local-network-candidate")]
                managed_chain_binding: None,
                #[cfg(feature = "pndr-local-network-candidate")]
                shared_writer: None,
                configuration_generation: generation,
                views: NativeViews::default(),
                #[cfg(feature = "s10-local-node-test")]
                local_node: Default::default(),
                protected,
                recovered,
                recovery_only: false,
                gui_receive_only: false,
                windows: Arc::new(AtomicU16::new(1)),
                hardware_cancelled: Arc::new(AtomicBool::new(false)),
                cleanup_failed: false,
                method: None,
                exchange,
            },
            session,
        ))
    }
    pub(crate) fn open(
        directory: &Path,
        vault_id: Id,
        current: Credential<'_>,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<(Self, Session)> {
        let setup = ProtectedSetup::open(directory, vault_id, borrow_credential(&current))?;
        let selected = setup.selected_owner(current, binding, request, env)?;
        #[cfg(feature = "pndr-local-network-candidate")]
        let gui_receive_only = Self::gui_receive_only(&selected, env)?;
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        let gui_receive_only = false;
        let generation = setup.generation();
        let protected = setup.is_protected()?;
        let configuration_check = setup.configuration_check()?;
        drop(setup);
        let (mut wallet, session) = Self::from_authenticated(
            directory,
            vault_id,
            generation,
            protected,
            Some(selected),
            false,
            configuration_check,
        )?;
        wallet.gui_receive_only = gui_receive_only;
        Ok((wallet, session))
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn gui_receive_only(selected: &SelectedOwner, env: &setup::SetupEnvironment<'_>) -> Result<bool> {
        use cec_core::pndr_dpos_s06_binding::{
            gui_runtime_role_root, installed_payment_root, verify,
        };

        let descriptor = env.genesis.ledger().descriptor();
        let Some(manifest) = descriptor
            .local_pndr_authorization()
            .map(|permit| permit.manifest())
            .filter(|manifest| {
                gui_runtime_role_root(&manifest["pndr_binding"]["schema_version"]).is_some()
            })
        else {
            return Ok(false);
        };
        if !descriptor.dpos_s06_local() || !descriptor.network_admission_allowed() {
            return Err(WalletError::Network);
        }
        let binding = &manifest["pndr_binding"];
        let owner_key = selected.public_owner()?;
        let checked = verify(binding).map_err(|_| WalletError::Network)?;
        let owner = checked
            .owners
            .iter()
            .find(|owner| owner.owner_root == selected.directory())
            .ok_or(WalletError::RecoveryGuarded)?;
        let role = owner
            .endpoint_root
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(WalletError::Network)?;
        if owner.owner_key != owner_key {
            if role == "q"
                && binding["runtime_roles"][role] == "ordinary"
                && installed_payment_root(manifest).is_some_and(|root| {
                    let public = root.join("public-retained");
                    env.engine_genesis.as_os_str() == public.join("engine-genesis.json").as_os_str()
                        && env.history_blocks.as_os_str() == public.join("history").as_os_str()
                })
            {
                // The checked installer uses the issuer as the provisional q
                // binding while ordinary Create enrolls its own Derived owner.
                return Ok(true);
            }
            return Err(WalletError::RecoveryGuarded);
        }
        match binding["runtime_roles"][role].as_str() {
            Some("ordinary") => Ok(false),
            Some("receive_only") => Ok(true),
            _ => Err(WalletError::Network),
        }
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn admit_installed_managed_client(
        &mut self,
        session: &Session,
        client: &RuntimeClient,
    ) -> Result<()> {
        use cec_core::pndr_dpos_s06_binding::{GUI_S18_R1_ROOT, financial_owner_root};

        let directory = self.selected(session)?.directory();
        if self.runtime_is_finished()
            || !(directory == financial_owner_root(Path::new(GUI_S18_R1_ROOT), "q")
                || directory.as_os_str()
                    == Path::new(cec_core::pndr_wallet_gui_s25_binding::OWNER_ROOT).as_os_str()
                || directory.as_os_str() == financial_owner_root(
                    Path::new(cec_core::pndr_wallet_installed_binding::RUN_ROOT), "q",
                ).as_os_str())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_managed_client(session, client)?;
        self.gui_receive_only = false;
        Ok(())
    }
    /// Method management also works before operational enrollment. This session
    /// cannot issue owner/client/view capabilities because none is selected.
    pub(crate) fn open_methods(
        directory: &Path,
        vault_id: Id,
        current: Credential<'_>,
    ) -> Result<(Self, Session)> {
        let setup = ProtectedSetup::open(directory, vault_id, current)?;
        let generation = setup.generation();
        let protected = setup.is_protected()?;
        let configuration_check = setup.configuration_check()?;
        drop(setup);
        Self::from_authenticated(
            directory,
            vault_id,
            generation,
            protected,
            None,
            false,
            configuration_check,
        )
    }
    /// Explicit native recovery of an already admitted method mutation after
    /// close/restart. Fresh CURRENT authentication plus exact candidate readback
    /// is required. No candidate/original result means refusal, never a new write.
    /// Returns a new method-only session; old interactions cannot be resurrected.
    pub(crate) fn resume_interrupted_method(
        directory: &Path,
        vault_id: Id,
        mutation: Id,
        expected_generation: u64,
        current: Credential<'_>,
        change: MethodChange<'_>,
    ) -> Result<(Self, Session)> {
        let setup = ProtectedSetup::resume_retained_method(
            directory,
            vault_id,
            mutation,
            expected_generation,
            current,
            change,
        )?;
        let generation = setup.generation();
        let protected = setup.is_protected()?;
        let check = setup.configuration_check()?;
        drop(setup);
        Self::from_authenticated(
            directory, vault_id, generation, protected, None, false, check,
        )
    }
    /// Actual completed restore selection, never an editable restore report.
    /// This grants no Start; the separate policy preview and native choice do.
    pub(crate) fn open_recovered(
        directory: &Path,
        vault_id: Id,
        current: Credential<'_>,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<(Self, Session)> {
        let setup = ProtectedSetup::open(directory, vault_id, borrow_credential(&current))?;
        let selected = setup.selected_recovered_owner(current, binding, request, env)?;
        let generation = setup.generation();
        let protected = setup.is_protected()?;
        let configuration_check = setup.configuration_check()?;
        drop(setup);
        Self::from_authenticated(
            directory,
            vault_id,
            generation,
            protected,
            Some(selected),
            true,
            configuration_check,
        )
    }
    pub fn timers(&self) -> SessionTimers {
        SessionTimers::default()
    }
    pub fn interaction_status(&self) -> InteractionStatus {
        let retained = self.selected.is_some() || self.runtime.is_some() || self.method.is_some();
        #[cfg(feature = "pndr-local-network-candidate")]
        let retained = retained || self.shared_writer.is_some();
        InteractionStatus {
            active: self.authority.active(),
            protection: if self.protected {
                LocalProtection::Protected
            } else {
                LocalProtection::Unprotected
            },
            cleanup_failed: self.cleanup_failed,
            cleanup_pending: !self.authority.active() && retained,
        }
    }
    /// Nonblocking liveness DATA. A finished actor grants no outcome or retry.
    pub fn runtime_is_finished(&self) -> bool {
        self.runtime
            .as_ref()
            .is_none_or(OwnerRuntimeHandle::is_finished)
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn check_backup_stopped(&self) -> Result<()> {
        // A finished actor can still own cleanup and retained workers. Native
        // Close joins these and retires the session before a new unlock.
        if self.runtime.is_some()
            || self.cleanup_failed
            || self.shared_writer.is_some()
            || self.managed_receiving_connection.is_some()
            || self.managed_chain_binding.is_some()
        {
            return Err(WalletError::Busy);
        }
        Ok(())
    }
    pub(crate) fn selected(&self, session: &Session) -> Result<&SelectedOwner> {
        self.authority.check_session(session).map_err(refused)?;
        self.selected.as_ref().ok_or(WalletError::RecoveryGuarded)
    }
    pub fn runtime_client(
        &self,
        session: &Session,
        socket: &Path,
        state: &Path,
    ) -> Result<RuntimeClient> {
        if self.recovery_only {
            return Err(WalletError::RecoveryGuarded);
        }
        let records = self.runtime_records(session)?;
        #[cfg(feature = "pndr-local-network-candidate")]
        let shared_state;
        #[cfg(feature = "pndr-local-network-candidate")]
        let state = if self.shared_writer.is_some() {
            shared_state = records.root().join("runtime-client");
            match std::fs::symlink_metadata(&shared_state) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    crate::secret_store::create_private_dir(&shared_state)?;
                }
                Err(_) => return Err(WalletError::Io),
                Ok(_) => crate::secret_store::private_dir(&shared_state)?,
            }
            shared_state.as_path()
        } else {
            state
        };
        RuntimeClient::open_protected_managed(
            socket,
            state,
            records.clone(),
            self.authority.clone(),
            session.clone(),
        )
        .map_err(refused)
    }
    pub(crate) fn check_managed_client(
        &self,
        session: &Session,
        client: &RuntimeClient,
    ) -> Result<()> {
        client
            .check_managed_account(&self.authority, session, self.runtime_records(session)?)
            .map_err(refused)
    }
    fn runtime_records(
        &self,
        session: &Session,
    ) -> Result<&crate::protected_records::SelectedRecordKey> {
        self.authority.check_session(session).map_err(refused)?;
        #[cfg(feature = "pndr-local-network-candidate")]
        if let Some(shared) = &self.shared_writer {
            return shared.records();
        }
        Ok(self.selected(session)?.records())
    }
    /// The original Derived capability adapter has no recovery or shared
    /// writer role. Those authorities retain their own admission boundaries.
    pub(crate) fn check_account_capability_scope(&self) -> Result<()> {
        if !self.protected || self.recovered || self.recovery_only {
            return Err(WalletError::RecoveryGuarded);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if self.shared_writer.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    #[cfg(feature = "s10-local-node-test")]
    pub(crate) fn local_node_cancelled(&self) -> bool {
        self.hardware_cancelled.load(Ordering::Acquire)
    }
    #[cfg(feature = "s10-local-node-test")]
    pub(crate) fn local_node_cancellation(&self) -> Arc<AtomicBool> {
        self.hardware_cancelled.clone()
    }
    pub(crate) fn with_stopped_service_owner<T>(
        &self,
        session: &Session,
        change: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.check_account_capability_scope()?;
        if self.runtime.is_some() {
            return Err(WalletError::Busy);
        }
        let selected = self.selected(session)?;
        let _setup = selected.setup_lease()?;
        let _writer = cec_abci::joint_head::lease_stopped_writer(&selected.financial_keyring())
            .map_err(crate::indexed_store::joint_error)?;
        change()
    }
    /// Native-only owning source; method-only/observer sessions cannot project funds.
    pub(crate) fn ordinary_balance_source(
        &self,
        session: &Session,
    ) -> Result<(Id, Id, crate::wallet_accounts::AccountContext)> {
        if self.recovery_only {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = self.selected(session)?;
        let original = selected.original()?;
        let context = crate::wallet_accounts::AccountContext {
            network: original.0[..32].try_into().unwrap(),
            configuration: original.0[32..64].try_into().unwrap(),
            profile: original.0[64..96].try_into().unwrap(),
            genesis: original.0[96..128].try_into().unwrap(),
        };
        Ok((
            original.0[128..]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
            selected.public_owner()?,
            context,
        ))
    }
    /// Called only for an explicit native Start. Recovered custody additionally
    /// requires its actual policy preview and fresh action authentication.
    pub fn start(
        &mut self,
        session: &Session,
        config: OwnerRuntimeConfig,
        deadline: Instant,
    ) -> Result<()> {
        if self.recovered || self.recovery_only || self.runtime.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if self.shared_writer.is_some() {
            return self.start_shared(session, deadline);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if Self::operational_installed_owner(self.selected(session)?.directory()) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.start_selected(session, config, deadline, || Ok(()))
    }

    #[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
    pub(crate) fn start_operational_installed(
        &mut self,
        session: &Session,
        config: OwnerRuntimeConfig,
        deadline: Instant,
        admit: impl Fn() -> Result<()>,
    ) -> Result<()> {
        if self.recovered || self.recovery_only || self.runtime.is_some() || self.shared_writer.is_some()
            || !Self::operational_installed_owner(self.selected(session)?.directory())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.start_selected(session, config, deadline, admit)
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn operational_installed_owner(directory: &Path) -> bool {
        use cec_core::pndr_dpos_s06_binding::financial_owner_root;
        let root = Path::new(cec_core::pndr_wallet_installed_binding::RUN_ROOT);
        directory.as_os_str() == financial_owner_root(root, "q").as_os_str()
    }
    fn selected_for_managed_start(&self, session: &Session) -> Result<&SelectedOwner> {
        let selected = self.selected(session)?;
        // Recognize the exact saved refusal even if legacy service setup is
        // unavailable. Runtime admission rechecks policy under its setup lock.
        selected
            .direct_service_route_revision()
            .map_err(|error| match error {
                WalletError::ServiceTransportRequired => error,
                _ => WalletError::RecoveryGuarded,
            })?;
        Ok(selected)
    }
    /// Same selected managed owner and session, with a bounded local native
    /// readiness handoff. The hook schedules the existing release guard only.
    pub(crate) fn start_with_native_ready(
        &mut self,
        session: &Session,
        config: OwnerRuntimeConfig,
        deadline: Instant,
        ready: crate::pndr_owner_runtime::NativeReadyHook,
    ) -> Result<()> {
        if self.recovered || self.recovery_only || self.runtime.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if self.shared_writer.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = self.selected_for_managed_start(session)?;
        let handle = selected
            .start_managed_with_native_ready(config, deadline, self.authority.clone(), ready)
            .map_err(managed_start_error)?;
        if self.authority.check_session(session).is_err() {
            let _ = handle.stop();
            return Err(WalletError::RecoveryGuarded);
        }
        self.runtime = Some(handle);
        Ok(())
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn start_with_s18_successor(
        &mut self,
        session: &Session,
        config: OwnerRuntimeConfig,
        deadline: Instant,
        review: &crate::installed_setup::ManagedSuccessorView,
        current: impl Fn() -> Result<()>,
    ) -> Result<()> {
        if self.recovered
            || self.recovery_only
            || self.runtime.is_some()
            || self.shared_writer.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = self.selected_for_managed_start(session)?;
        let route = selected.direct_service_route_revision()?;
        let admit = || {
            current()?;
            self.authority
                .check_session(session)
                .map_err(|_| WalletError::RecoveryGuarded)?;
            if Instant::now() >= deadline || selected.direct_service_route_revision()? != route {
                return Err(WalletError::RecoveryGuarded);
            }
            Ok(())
        };
        admit()?;
        let handle = selected
            .start_managed_with_s18_successor(
                config,
                deadline,
                self.authority.clone(),
                review,
                false,
                &admit,
            )
            .inspect_err(|error| eprintln!("S18_SELECTED_START class={error}"))
            .map_err(managed_start_error)?;
        if admit().is_err() {
            let _ = handle.stop();
            return Err(WalletError::RecoveryGuarded);
        }
        self.runtime = Some(handle);
        Ok(())
    }

    /// Open the exact independent peer for intake during its existing renewed
    /// receiving term. The actor and session remain restricted to observation.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn start_managed_peer_intake(
        &mut self,
        session: &Session,
        install: &crate::installed_setup::InstalledSetup,
        review: crate::installed_setup::ManagedPeerTermReview,
        config: OwnerRuntimeConfig,
        deadline: Instant,
    ) -> Result<()> {
        if self.recovered
            || self.recovery_only
            || self.runtime.is_some()
            || self.shared_writer.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = self.selected_for_managed_start(session)?;
        let route = selected.direct_service_route_revision()?;
        let deadline = deadline.min(review.deadline()?);
        let admit = || {
            install.check_managed_peer_term(self, session, &review)?;
            if Instant::now() >= deadline || selected.direct_service_route_revision()? != route {
                return Err(WalletError::RecoveryGuarded);
            }
            Ok(())
        };
        admit()?;
        let handle = selected
            .start_managed_with_s18_successor(
                config,
                deadline,
                self.authority.clone(),
                review.successor(),
                true,
                &admit,
            )
            .inspect_err(|error| eprintln!("S18_SELECTED_PEER_INTAKE class={error}"))
            .map_err(managed_start_error)?;
        if admit().is_err() {
            let _ = handle.stop();
            return Err(WalletError::RecoveryGuarded);
        }
        self.gui_receive_only = true;
        self.runtime = Some(handle);
        Ok(())
    }

    /// Publish the exact selected, stopped S18 peer's own parent-linked
    /// receiving successor. The caller supplies current native owner consent.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn renew_managed_peer_receiving(
        &self,
        session: &Session,
        install: &crate::installed_setup::InstalledSetup,
        review: crate::installed_setup::ManagedPeerTermReview,
        current: impl Fn() -> bool,
    ) -> Result<Vec<u8>> {
        if self.recovered || self.recovery_only || self.runtime.is_some() || !current() {
            return Err(WalletError::RecoveryGuarded);
        }
        let admit = || {
            if !current() {
                return Err(WalletError::RecoveryGuarded);
            }
            install.check_managed_peer_term(self, session, &review)
        };
        admit()?;
        let selected = self.selected(session)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| WalletError::RecoveryGuarded)?
            .as_secs();
        let package = setup::retain_s18_peer_receiving_successor(
            selected,
            &install.environment().genesis,
            review.successor(),
            now,
            &admit,
        )?;
        admit()?;
        self.authority
            .publish_session(session, || package)
            .map_err(|_| WalletError::RecoveryGuarded)
    }

    fn start_selected(
        &mut self,
        session: &Session,
        config: OwnerRuntimeConfig,
        deadline: Instant,
        admit: impl Fn() -> Result<()>,
    ) -> Result<()> {
        admit()?;
        let selected = self.selected_for_managed_start(session)?;
        let handle = selected
            .start_managed(config, deadline, self.authority.clone())
            .inspect_err(|_error| {
                #[cfg(test)]
                eprintln!("PNDR_MANAGED_START class={_error}");
            })
            .map_err(managed_start_error)?;
        if self.authority.check_session(session).is_err() || admit().is_err() {
            let _ = handle.stop();
            return Err(WalletError::RecoveryGuarded);
        }
        self.runtime = Some(handle);
        Ok(())
    }
    /// Preview binds the entire canonical typed command, including the original
    /// identifier and full native quote, rather than a renderer display digest.
    /// A contribution also returns its checked target and added CEC fee for display.
    pub fn preview_command(
        &self,
        session: &Session,
        command: &TypedRuntimeCommand,
    ) -> Result<ActionPreview> {
        self.runtime_records(session)?;
        #[cfg(feature = "pndr-local-network-candidate")]
        if let Some(runtime) = &self.runtime {
            runtime.check_s22_initial_funding_command(command)?;
        }
        if classify(command) != ActionClass::Ordinary
            || self.gui_receive_only
                && !crate::pndr_owner_backend::receive_only_command(command, None)
            || matches!(
                command,
                TypedRuntimeCommand::RecoveredOperationContinue { .. }
            )
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if matches!(
            command,
            TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Contribute { .. }
            }
        ) {
            // The owner actor refuses this terms path for a reviewed S06 contribution.
            return self
                .runtime
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?
                .preview_contribution(&self.authority, session, command);
        }
        self.authority
            .preview_runtime(session, command)
            .map_err(refused)
    }
    pub fn approve(&self, session: &Session, preview: &ActionPreview) -> Result<WireAuthorization> {
        self.authority
            .approve_ordinary(session, preview)
            .map_err(refused)
    }
    /// Confirm the exact target, profile and additional CEC amount displayed
    /// from a contribution preview.
    pub fn approve_contribution(
        &self,
        session: &Session,
        preview: &ActionPreview,
        displayed: &crate::pndr_api::ContributionTerms,
    ) -> Result<WireAuthorization> {
        self.runtime_records(session)?;
        self.authority
            .approve_contribution(session, preview, displayed)
            .map_err(refused)
    }
    /// Native enrolled-factor callback for one exact action. Failures leave any
    /// other valid session intact. Lock wins if it occurs during authentication.
    pub fn authorize_sensitive(
        &self,
        session: &Session,
        preview: &ActionPreview,
        current: Credential<'_>,
    ) -> Result<WireAuthorization> {
        if matches!(
            current,
            Credential::Hardware { .. } | Credential::Passkey { .. }
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authorize_sensitive_current(session, preview, current)
    }
    fn authorize_sensitive_current(
        &self,
        session: &Session,
        preview: &ActionPreview,
        current: Credential<'_>,
    ) -> Result<WireAuthorization> {
        self.authority.check_session(session).map_err(refused)?;
        let setup = ProtectedSetup::open(&self.directory, self.vault_id, current)?;
        if setup.generation() != self.configuration_generation
            || setup.is_protected()? != self.protected
        {
            return Err(WalletError::JournalRollback);
        }
        drop(setup);
        self.authority
            .approve_sensitive_authenticated(session, preview)
            .map_err(refused)
    }
    /// Explicit unprotected consent is still exact and single use. A failed
    /// password can never reach this route by fallback.
    pub fn confirm_unprotected_sensitive(
        &self,
        session: &Session,
        preview: &ActionPreview,
    ) -> Result<WireAuthorization> {
        if self.protected {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .approve_sensitive_confirmed(session, preview)
            .map_err(refused)
    }
    /// Revoke and conceal first, then stop/join before releasing selected keys.
    pub fn lock(&mut self) -> Result<Option<OwnerRuntimeReport>> {
        self.hardware_cancelled.store(true, Ordering::Release);
        self.authority.revoke();
        self.views.clear();
        self.method = None;
        #[cfg(feature = "s10-local-node-test")]
        let local_node_failed = self.stop_local_node_for_lock().is_err();
        #[cfg(not(feature = "s10-local-node-test"))]
        let local_node_failed = false;
        let stopped = self
            .runtime
            .take()
            .map(OwnerRuntimeHandle::stop)
            .transpose();
        self.selected = None;
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            self.shared_writer = None;
            self.managed_receiving_connection = None;
            self.managed_chain_binding = None;
        }
        self.cleanup_failed |= local_node_failed;
        match stopped {
            Ok(report) => {
                let terminal_error = report.as_ref().is_some_and(|r| r.terminal_error.is_some());
                // An actor can exit after abandoning a worker without a wallet
                // writer. Preserve that incomplete cleanup in host status even
                // when another Lock call has no actor left to report it.
                self.cleanup_failed |= report
                    .as_ref()
                    .is_some_and(|r| r.terminal_error.is_some() || r.unfinished_workers != 0);
                if terminal_error || local_node_failed {
                    if let Some(report) = &report {
                        eprintln!(
                            "NATIVE_OWNER_STOP error={} stage={} class={}",
                            report.terminal_error.unwrap_or("none"),
                            report.terminal_stage.unwrap_or("none"),
                            report.terminal_wallet_error.unwrap_or("none")
                        );
                    }
                    Err(WalletError::RecoveryGuarded)
                } else {
                    Ok(report)
                }
            }
            Err(_) => {
                self.cleanup_failed = true;
                Err(WalletError::RecoveryGuarded)
            }
        }
    }
    pub fn close(mut self) -> Result<Option<OwnerRuntimeReport>> {
        self.lock()
    }
    /// Clone this into the native event adapter before an asynchronous factor
    /// ceremony. Revocation never waits for that ceremony or borrows its owner.
    pub fn lifecycle_handle(&self) -> NativeLifecycle {
        NativeLifecycle {
            authority: self.authority.clone(),
            windows: self.windows.clone(),
            cancelled: self.hardware_cancelled.clone(),
        }
    }
    /// Trusted synchronous host hook: revoke/conceal, then join owned workers.
    pub fn lifecycle(&mut self, event: LifecycleEvent) -> Result<Option<OwnerRuntimeReport>> {
        if self.lifecycle_handle().notify(event)? {
            self.lock()
        } else {
            Ok(None)
        }
    }
    /// The host calls this after an asynchronous lifecycle notification or any
    /// guarded operation. Pending cleanup never claims that selected keys died.
    pub fn finish_pending_cleanup(&mut self) -> Result<Option<OwnerRuntimeReport>> {
        if !self.authority.active() {
            self.lock()
        } else {
            Ok(None)
        }
    }
}
impl Drop for NativeWallet {
    fn drop(&mut self) {
        let _ = self.lock();
    }
}
pub(crate) fn borrow_credential<'a>(current: &'a Credential<'a>) -> Credential<'a> {
    match current {
        Credential::Unprotected => Credential::Unprotected,
        Credential::Password { slot, password } => Credential::Password {
            slot: *slot,
            password,
        },
        Credential::Hardware {
            material,
            operation_id,
        } => Credential::Hardware {
            material,
            operation_id: *operation_id,
        },
        Credential::Passkey {
            material,
            operation_id,
        } => Credential::Passkey {
            material,
            operation_id: *operation_id,
        },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MethodKind {
    AddPassword,
    ReplacePassword,
    RemovePassword,
    Protect,
    Unprotect,
    AddHardware,
    ProtectHardware,
    RemoveHardware,
    AddPasskey,
    ProtectPasskey,
    RemovePasskey,
}
pub struct MethodPreview {
    id: Id,
    approval: ActionPreview,
    kind: MethodKind,
    slot: Option<[u8; 16]>,
    expected_generation: u64,
}
impl MethodPreview {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}
pub struct MethodDescription {
    pub kind: MethodKind,
    pub slot: Option<[u8; 16]>,
    pub expected_generation: u64,
    pub scope: HardwareScope,
}

/// Native result for a hosted method change with a distinct admission boundary.
#[derive(Debug, thiserror::Error)]
pub enum MethodChangeError {
    #[error("LOCAL_METHOD_REVIEW_EXPIRED")]
    Expired,
    #[error(transparent)]
    Refused(#[from] WalletError),
    #[error("LOCAL_METHOD_RESULT_GUARDED: {0}")]
    Guarded(WalletError),
}

impl NativeWallet {
    pub fn method_display(
        &self,
        session: &Session,
        action: &MethodPreview,
    ) -> Result<MethodDescription> {
        self.authority.check_session(session).map_err(refused)?;
        if self.method.as_ref().is_none_or(|m| m.id != action.id) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .publish_session(session, || MethodDescription {
                kind: action.kind,
                slot: action.slot,
                expected_generation: action.expected_generation,
                scope: HardwareScope::LocalVault,
            })
            .map_err(refused)
    }
}
enum OwnedMethod {
    Add([u8; 16], Zeroizing<Vec<u8>>),
    Replace([u8; 16], Zeroizing<Vec<u8>>),
    Remove([u8; 16]),
    Protect([u8; 16], Zeroizing<Vec<u8>>),
    Unprotect,
    Hardware { slot: [u8; 16], protect: bool },
    RemoveHardware([u8; 16]),
    Passkey { slot: [u8; 16], protect: bool },
    RemovePasskey([u8; 16]),
}
impl OwnedMethod {
    fn capture(change: MethodChange<'_>) -> Result<Self> {
        let password = |p: &[u8]| -> Result<Zeroizing<Vec<u8>>> {
            if p.is_empty() || p.len() > 1024 {
                return Err(WalletError::Request);
            }
            Ok(Zeroizing::new(p.to_vec()))
        };
        Ok(match change {
            MethodChange::AddPassword { slot, password: p } => Self::Add(slot, password(p)?),
            MethodChange::ReplacePassword { slot, password: p } => {
                Self::Replace(slot, password(p)?)
            }
            MethodChange::RemovePassword { slot } => Self::Remove(slot),
            MethodChange::Protect { slot, password: p } => Self::Protect(slot, password(p)?),
            MethodChange::Unprotect => Self::Unprotect,
            MethodChange::RemoveHardware { slot } => Self::RemoveHardware(slot),
            MethodChange::RemovePasskey { slot } => Self::RemovePasskey(slot),
            // Device enrollment must follow admission of its original native action.
            MethodChange::AddHardware { .. }
            | MethodChange::ProtectHardware { .. }
            | MethodChange::AddPasskey { .. }
            | MethodChange::ProtectPasskey { .. } => {
                return Err(WalletError::RecoveryGuarded);
            }
        })
    }
    fn borrowed(&self) -> Result<MethodChange<'_>> {
        Ok(match self {
            Self::Add(slot, password) => MethodChange::AddPassword {
                slot: *slot,
                password,
            },
            Self::Replace(slot, password) => MethodChange::ReplacePassword {
                slot: *slot,
                password,
            },
            Self::Remove(slot) => MethodChange::RemovePassword { slot: *slot },
            Self::Protect(slot, password) => MethodChange::Protect {
                slot: *slot,
                password,
            },
            Self::Unprotect => MethodChange::Unprotect,
            Self::RemoveHardware(slot) => MethodChange::RemoveHardware { slot: *slot },
            Self::RemovePasskey(slot) => MethodChange::RemovePasskey { slot: *slot },
            Self::Hardware { .. } | Self::Passkey { .. } => {
                return Err(WalletError::RecoveryGuarded);
            }
        })
    }
    fn projection(&self) -> (MethodKind, Option<[u8; 16]>) {
        match self {
            Self::Add(s, _) => (MethodKind::AddPassword, Some(*s)),
            Self::Replace(s, _) => (MethodKind::ReplacePassword, Some(*s)),
            Self::Remove(s) => (MethodKind::RemovePassword, Some(*s)),
            Self::Protect(s, _) => (MethodKind::Protect, Some(*s)),
            Self::Unprotect => (MethodKind::Unprotect, None),
            Self::Hardware { slot, protect, .. } => (
                if *protect {
                    MethodKind::ProtectHardware
                } else {
                    MethodKind::AddHardware
                },
                Some(*slot),
            ),
            Self::RemoveHardware(slot) => (MethodKind::RemoveHardware, Some(*slot)),
            Self::Passkey { slot, protect, .. } => (
                if *protect {
                    MethodKind::ProtectPasskey
                } else {
                    MethodKind::AddPasskey
                },
                Some(*slot),
            ),
            Self::RemovePasskey(slot) => (MethodKind::RemovePasskey, Some(*slot)),
        }
    }
}
struct StagedMethod {
    id: Id,
    mutation: Id,
    generation: u64,
    change: OwnedMethod,
    deadline: Instant,
    attempted: bool,
}
impl NativeWallet {
    pub fn preview_method(
        &mut self,
        session: &Session,
        mutation: Id,
        change: MethodChange<'_>,
    ) -> Result<MethodPreview> {
        self.authority.check_session(session).map_err(refused)?;
        if self
            .method
            .as_ref()
            .is_some_and(|m| m.attempted || m.deadline > Instant::now())
        {
            return Err(WalletError::Busy);
        }
        let change = OwnedMethod::capture(change)?;
        self.stage_method(session, mutation, change)
    }
    fn stage_method(
        &mut self,
        session: &Session,
        mutation: Id,
        change: OwnedMethod,
    ) -> Result<MethodPreview> {
        let (kind, slot) = change.projection();
        let id = random()?;
        // Random opaque request identity selects the wiping exact native input.
        // No password hash, password commitment or guess oracle is exposed.
        let approval = self
            .authority
            .preview_local(session, LocalAction::MethodChange, &id)
            .map_err(refused)?;
        let deadline = self
            .authority
            .pending_sensitive_deadline(session, &approval)
            .map_err(refused)?;
        self.method = Some(StagedMethod {
            id,
            mutation,
            generation: self.configuration_generation,
            change,
            deadline,
            attempted: false,
        });
        Ok(MethodPreview {
            id,
            approval,
            kind,
            slot,
            expected_generation: self.configuration_generation,
        })
    }
    pub fn cancel_method(&mut self, session: &Session, preview: &MethodPreview) -> Result<()> {
        self.authority.check_session(session).map_err(refused)?;
        self.discard_unattempted_method(preview)
    }
    /// Drop only this trusted native preview, including on CURRENT revocation.
    /// Retiring prospective bytes needs no authority to mutate custody.
    pub(crate) fn discard_unattempted_method(&mut self, preview: &MethodPreview) -> Result<()> {
        if self
            .method
            .as_ref()
            .is_none_or(|m| m.id != preview.id || m.attempted)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.method = None;
        Ok(())
    }
    /// Qualification-only observation of the exact staged attempt. This flag
    /// is set after fresh CURRENT decryption and consumption of its exact grant;
    /// an expired preview refused before authentication leaves it false.
    #[cfg(test)]
    pub(crate) fn method_attempted_for_test(
        &self,
        session: &Session,
        preview: &MethodPreview,
    ) -> Result<bool> {
        self.authority.check_session(session).map_err(refused)?;
        self.method
            .as_ref()
            .filter(|stage| stage.id == preview.id)
            .map(|stage| stage.attempted)
            .ok_or(WalletError::RecoveryGuarded)
    }
    /// Fresh CURRENT password B can replace forgotten A. No master custody is
    /// retained after success/failure. An interrupted candidate remains exact.
    pub fn change_method(
        &mut self,
        session: &Session,
        preview: &MethodPreview,
        current: Credential<'_>,
    ) -> Result<()> {
        if matches!(
            current,
            Credential::Hardware { .. } | Credential::Passkey { .. }
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.change_method_current(session, preview, current)
    }
    fn change_method_current(
        &mut self,
        session: &Session,
        preview: &MethodPreview,
        current: Credential<'_>,
    ) -> Result<()> {
        self.apply_staged_method(session, preview, current, || Ok(()))
            .map_err(|error| match error {
                MethodChangeError::Expired => WalletError::RecoveryGuarded,
                MethodChangeError::Refused(error) | MethodChangeError::Guarded(error) => error,
            })
    }
    /// Order the hosted operation after CURRENT and exact grant checks. Any
    /// failure before admission retires this preview and wipes its staged input.
    pub(crate) fn change_method_current_with_admission(
        &mut self,
        session: &Session,
        preview: &MethodPreview,
        current: Credential<'_>,
        admit: impl FnOnce() -> Result<()>,
    ) -> std::result::Result<(), MethodChangeError> {
        self.apply_staged_method(session, preview, current, admit)
            .inspect_err(|_| {
                let _ = self.discard_unattempted_method(preview);
            })
    }
    fn apply_staged_method(
        &mut self,
        session: &Session,
        preview: &MethodPreview,
        current: Credential<'_>,
        admit: impl FnOnce() -> Result<()>,
    ) -> std::result::Result<(), MethodChangeError> {
        self.authority.check_session(session).map_err(refused)?;
        let stage = self
            .method
            .as_ref()
            .filter(|m| m.id == preview.id && !m.attempted)
            .ok_or(WalletError::RecoveryGuarded)?;
        if stage.deadline <= Instant::now() {
            return Err(MethodChangeError::Expired);
        }
        let mut setup =
            ProtectedSetup::open(&self.directory, self.vault_id, borrow_credential(&current))?;
        if setup.generation() != stage.generation || setup.is_protected()? != self.protected {
            return Err(WalletError::JournalRollback.into());
        }
        let grant_error = |_| {
            if stage.deadline <= Instant::now() {
                MethodChangeError::Expired
            } else {
                WalletError::RecoveryGuarded.into()
            }
        };
        let grant = self
            .authority
            .approve_sensitive_authenticated(session, &preview.approval)
            .map_err(grant_error)?;
        self.authority
            .consume_local(&grant, LocalAction::MethodChange, &stage.id)
            .map_err(grant_error)?;
        let stage = self.method.as_mut().unwrap();
        let change = stage.change.borrowed()?;
        admit()?;
        stage.attempted = true;
        if let Err(error) = setup.change_method(stage.mutation, stage.generation, current, change) {
            if setup.configuration_check().is_ok_and(|current| current()) {
                return Err(MethodChangeError::Refused(error));
            }
            return Err(MethodChangeError::Guarded(error));
        }
        let generation = setup.generation();
        let protected = setup.is_protected().map_err(MethodChangeError::Guarded)?;
        drop(setup);
        self.configuration_generation = generation;
        self.protected = protected;
        self.authority
            .configuration_changed(configuration(generation), protected);
        self.lock().map_err(MethodChangeError::Guarded)?;
        Ok(())
    }
    /// In-process reconciliation consumes no second mutation authorization and
    /// uses only the already admitted exact original bytes and mutation ID.
    pub fn resume_method(
        &mut self,
        session: &Session,
        preview: &MethodPreview,
        current: Credential<'_>,
    ) -> Result<()> {
        if matches!(
            current,
            Credential::Hardware { .. } | Credential::Passkey { .. }
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        // This is original-only continuation: a guarded CANDIDATE can revoke
        // interaction, but cannot revoke the already admitted exact mutation.
        // Fresh CURRENT authentication and exact candidate verification remain
        // inside resume_method. Explicit close drops this in-memory request.
        let _ = session;
        let stage = self
            .method
            .as_ref()
            .filter(|m| m.id == preview.id && m.attempted)
            .ok_or(WalletError::RecoveryGuarded)?;
        let setup = ProtectedSetup::resume_method(
            &self.directory,
            self.vault_id,
            stage.mutation,
            stage.generation,
            current,
            stage.change.borrowed()?,
        )?;
        let generation = setup.generation();
        let protected = setup.is_protected()?;
        drop(setup);
        self.configuration_generation = generation;
        self.protected = protected;
        self.authority
            .configuration_changed(configuration(generation), protected);
        self.lock()?;
        Ok(())
    }
}

/// Exact reconstructed policy, not a restored preference or an acknowledgment.
pub struct RecoveredStart {
    session: Session,
    approval: ActionPreview,
    binding: Id,
    paused: bool,
    generation: u64,
    pause_first: bool,
}
pub struct RecoveredPolicy {
    pub paused: bool,
    pub local_pause_was_not_restored: bool,
    pub pause_first: bool,
}
impl RecoveredStart {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}
impl NativeWallet {
    pub fn recovered_start_display(
        &self,
        session: &Session,
        action: &RecoveredStart,
    ) -> Result<RecoveredPolicy> {
        self.authority
            .check_session(&action.session)
            .map_err(refused)?;
        self.authority
            .publish_session(session, || RecoveredPolicy {
                paused: action.paused,
                local_pause_was_not_restored: true,
                pause_first: action.pause_first,
            })
            .map_err(refused)
    }
    pub fn recovered_start_preview(
        &self,
        session: &Session,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &ServiceSettings,
        pause_first: bool,
        deadline: Instant,
    ) -> Result<RecoveredStart> {
        if !self.recovered || self.runtime.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = self.selected(session)?;
        let (mut current, _native_use) = if (env.genesis.ledger().descriptor().dpos_b06_local()
            || env.genesis.ledger().descriptor().dpos_b04_local()
            || env.genesis.ledger().descriptor().dpos_s02_candidate())
        {
            selected.restored_open_current_guarded(
                request,
                env,
                settings,
                deadline,
                self.authority.clone(),
            )?
        } else {
            (
                selected.open_current(request, env, settings, deadline)?,
                None,
            )
        };
        let context = env.genesis.ledger().context();
        // The engine keys local policy by its receiving contact root, not by
        // the distinct financial-note owner derived from the account seed.
        let owner = selected.secrets()[128..160]
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        let (paused, generation) = crate::pndr_owner_backend::read_owner_policy(
            &mut current.wallet.store,
            context.network,
            env.genesis.ledger().genesis_hash(),
            owner,
        )?;
        let mut h = Sha256::new();
        h.update(selected.interaction_scope());
        h.update(generation.to_le_bytes());
        h.update([u8::from(paused), u8::from(pause_first)]);
        let binding: Id = h.finalize().into();
        let approval = self
            .authority
            .preview_local(session, LocalAction::RecoveryStart, &binding)
            .map_err(refused)?;
        self.authority
            .publish_session(session, || RecoveredStart {
                session: session.clone(),
                approval,
                binding,
                paused,
                generation,
                pause_first,
            })
            .map_err(refused)
    }
    pub fn start_recovered(
        &mut self,
        session: &Session,
        action: RecoveredStart,
        authorization: &WireAuthorization,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &ServiceSettings,
        config: OwnerRuntimeConfig,
        deadline: Instant,
    ) -> Result<()> {
        if !self.recovered || self.runtime.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .check_session(&action.session)
            .map_err(refused)?;
        let selected = self.selected(session)?;
        let (mut current, native_use) = if (env.genesis.ledger().descriptor().dpos_b06_local()
            || env.genesis.ledger().descriptor().dpos_b04_local()
            || env.genesis.ledger().descriptor().dpos_s02_candidate())
        {
            selected.restored_open_current_guarded(
                request,
                env,
                settings,
                deadline,
                self.authority.clone(),
            )?
        } else {
            (
                selected.open_current(request, env, settings, deadline)?,
                None,
            )
        };
        let context = env.genesis.ledger().context();
        let genesis = env.genesis.ledger().genesis_hash();
        let owner = selected.secrets()[128..160]
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        if crate::pndr_owner_backend::read_owner_policy(
            &mut current.wallet.store,
            context.network,
            genesis,
            owner,
        )? != (action.paused, action.generation)
        {
            return Err(WalletError::JournalRollback);
        }
        self.authority
            .consume_local(authorization, LocalAction::RecoveryStart, &action.binding)
            .map_err(refused)?;
        if let Some(scope) = &native_use {
            // Exact Start consent precedes activation/import and the optional
            // policy publication. Preview retains only the read-only opener.
            scope.join(&mut current)?;
        }
        if action.pause_first {
            crate::pndr_owner_backend::set_owner_paused(
                &mut current.wallet.store,
                context.network,
                genesis,
                owner,
                action.generation,
                true,
            )?;
        }
        if let Some(scope) = &native_use {
            scope.check(&current)?;
        }
        drop(current);
        drop(native_use);
        let config = self.selected(session)?.configure_restored(config)?;
        self.start_selected(session, config, deadline, || Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protected_setup::Protection;
    use std::os::unix::fs::PermissionsExt;
    fn root() -> PathBuf {
        let p =
            std::env::temp_dir().join(format!("cec-s02-native-{}", hex::encode(random().unwrap())));
        std::fs::create_dir(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        p.join("vault")
    }
    #[test]
    fn final_refusal_observation_distinguishes_expiry_from_authenticated_attempt() {
        let root = root();
        let id = random().unwrap();
        let slot = [1; 16];
        let current = || Credential::Password {
            slot,
            password: b"p",
        };
        drop(
            ProtectedSetup::create(
                &root,
                id,
                Protection::Password {
                    slot,
                    password: b"p",
                },
                random().unwrap(),
                random().unwrap(),
                "authenticated final-refusal observation",
            )
            .unwrap(),
        );
        let before = std::fs::read(root.join("vault-v1/CURRENT")).unwrap();
        let (mut wallet, session) = NativeWallet::open_methods(&root, id, current()).unwrap();
        let expired = wallet
            .preview_method(
                &session,
                random().unwrap(),
                MethodChange::RemovePassword { slot },
            )
            .unwrap();
        wallet.method.as_mut().unwrap().deadline = Instant::now();
        assert!(matches!(
            wallet.change_method(&session, &expired, current()),
            Err(WalletError::RecoveryGuarded)
        ));
        assert!(
            !wallet
                .method_attempted_for_test(&session, &expired)
                .unwrap()
        );
        wallet.cancel_method(&session, &expired).unwrap();
        let fresh = wallet
            .preview_method(
                &session,
                random().unwrap(),
                MethodChange::RemovePassword { slot },
            )
            .unwrap();
        assert!(matches!(
            wallet.change_method(&session, &fresh, current()),
            Err(WalletError::RecoveryGuarded)
        ));
        assert!(wallet.method_attempted_for_test(&session, &fresh).unwrap());
        assert!(std::fs::read(root.join("vault-v1/CURRENT")).unwrap() == before);
        drop(wallet);
        std::fs::remove_dir_all(root.parent().unwrap()).unwrap();
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn hosted_password_review_expiry_and_candidate_failure_are_distinct() {
        use crate::installed_setup::INSTALLED_PASSWORD_SLOT as SLOT;

        let root = root();
        let id = random().unwrap();
        let current = || Credential::Password {
            slot: SLOT,
            password: b"initial",
        };
        drop(
            ProtectedSetup::create(
                &root,
                id,
                Protection::Password {
                    slot: SLOT,
                    password: b"initial",
                },
                random().unwrap(),
                random().unwrap(),
                "hosted method admission",
            )
            .unwrap(),
        );
        let vault = root.join("vault-v1");
        let before = std::fs::read(vault.join("CURRENT")).unwrap();
        let (mut wallet, session) = NativeWallet::open_methods(&root, id, current()).unwrap();
        let preview = |wallet: &mut NativeWallet| {
            wallet
                .preview_method(
                    &session,
                    random().unwrap(),
                    MethodChange::ReplacePassword {
                        slot: SLOT,
                        password: b"replacement",
                    },
                )
                .unwrap()
        };

        let expired = preview(&mut wallet);
        wallet.method.as_mut().unwrap().deadline = Instant::now();
        assert!(matches!(
            wallet.change_method_current_with_admission(&session, &expired, current(), || {
                panic!("expired method was admitted")
            }),
            Err(MethodChangeError::Expired)
        ));
        assert!(wallet.method.is_none());
        assert!(wallet.interaction_status().active);
        assert!(!vault.join("CANDIDATE").exists());
        assert!(std::fs::read(vault.join("CURRENT")).unwrap() == before);

        let declined = preview(&mut wallet);
        assert!(matches!(
            wallet.change_method_current_with_admission(&session, &declined, current(), || {
                Err(WalletError::RecoveryGuarded)
            }),
            Err(MethodChangeError::Refused(WalletError::RecoveryGuarded))
        ));
        assert!(wallet.method.is_none());
        assert!(wallet.interaction_status().active);
        assert!(!vault.join("CANDIDATE").exists());
        assert!(std::fs::read(vault.join("CURRENT")).unwrap() == before);

        let attempted = preview(&mut wallet);
        let mut admitted = false;
        assert!(matches!(
            wallet.change_method_current_with_admission(&session, &attempted, current(), || {
                admitted = true;
                crate::local_vault::fail_next_candidate_open();
                Ok(())
            }),
            Err(MethodChangeError::Refused(WalletError::Io))
        ));
        assert!(admitted);
        assert!(wallet.method_attempted_for_test(&session, &attempted).unwrap());
        assert!(!vault.join("CANDIDATE").exists());
        assert!(std::fs::read(vault.join("CURRENT")).unwrap() == before);
        wallet.lock().unwrap();
        assert!(wallet.method.is_none());
        assert!(NativeWallet::open_methods(&root, id, current()).is_ok());
        std::fs::remove_dir_all(root.parent().unwrap()).unwrap();
    }

    #[test]
    fn native_password_alternative_exact_replacement_and_lifecycle() {
        let root = root();
        let id = random().unwrap();
        let a = [1; 16];
        let b = [2; 16];
        let a_old = || Credential::Password {
            slot: a,
            password: b"forgotten A",
        };
        let b_current = || Credential::Password {
            slot: b,
            password: b"B",
        };
        let a_new = || Credential::Password {
            slot: a,
            password: b"new A",
        };
        let initial = ProtectedSetup::create(
            &root,
            id,
            Protection::Password {
                slot: a,
                password: b"forgotten A",
            },
            random().unwrap(),
            random().unwrap(),
            "native exact method test",
        )
        .unwrap();
        let owner = initial.public_owner().unwrap();
        drop(initial);
        let (mut wallet, session) = NativeWallet::open_methods(&root, id, a_old()).unwrap();
        assert_eq!(
            wallet.timers(),
            SessionTimers {
                idle: None,
                maximum: None
            }
        );
        let add = wallet
            .preview_method(
                &session,
                random().unwrap(),
                MethodChange::AddPassword {
                    slot: b,
                    password: b"B",
                },
            )
            .unwrap();
        assert!(
            wallet
                .authorize_sensitive(
                    &session,
                    add.authorization_preview(),
                    Credential::Password {
                        slot: a,
                        password: b"wrong"
                    }
                )
                .is_err()
        );
        assert!(wallet.interaction_status().active);
        wallet.change_method(&session, &add, a_old()).unwrap();
        assert!(!wallet.interaction_status().active);
        drop(wallet);
        let (mut wallet, session) = NativeWallet::open_methods(&root, id, b_current()).unwrap();
        let replace = wallet
            .preview_method(
                &session,
                random().unwrap(),
                MethodChange::ReplacePassword {
                    slot: a,
                    password: b"new A",
                },
            )
            .unwrap();
        wallet
            .change_method(&session, &replace, b_current())
            .unwrap();
        drop(wallet);
        assert!(ProtectedSetup::open(&root, id, a_old()).is_err());
        for credential in [a_new(), b_current()] {
            let setup = ProtectedSetup::open(&root, id, credential).unwrap();
            assert_eq!(setup.public_owner().unwrap(), owner);
        }
        let (mut wallet, session) = NativeWallet::open_methods(&root, id, a_new()).unwrap();
        for event in [
            LifecycleEvent::Minimize,
            LifecycleEvent::ApplicationSwitch,
            LifecycleEvent::ScreenUnlock,
            LifecycleEvent::WindowOpened,
            LifecycleEvent::WindowClosed,
        ] {
            wallet.lifecycle(event).unwrap();
            assert!(wallet.interaction_status().active);
        }
        let late = wallet
            .preview_method(
                &session,
                random().unwrap(),
                MethodChange::RemovePassword { slot: a },
            )
            .unwrap();
        wallet.lifecycle(LifecycleEvent::WindowClosed).unwrap();
        assert!(!wallet.interaction_status().active);
        assert!(
            wallet
                .authorize_sensitive(&session, late.authorization_preview(), b_current())
                .is_err()
        );
        drop(wallet);
        // Reopen cannot reuse the old process/session even with the same vault.
        let (mut wallet, fresh) = NativeWallet::open_methods(&root, id, b_current()).unwrap();
        assert!(wallet.authority.check_session(&session).is_err());
        let unprotect = wallet
            .preview_method(&fresh, random().unwrap(), MethodChange::Unprotect)
            .unwrap();
        wallet
            .change_method(&fresh, &unprotect, b_current())
            .unwrap();
        drop(wallet);
        assert!(
            NativeWallet::open_methods(
                &root,
                id,
                Credential::Password {
                    slot: a,
                    password: b""
                }
            )
            .is_err()
        );
        let (mut wallet, unprotected) =
            NativeWallet::open_methods(&root, id, Credential::Unprotected).unwrap();
        assert_eq!(
            wallet.interaction_status().protection,
            LocalProtection::Unprotected
        );
        let protect = wallet
            .preview_method(
                &unprotected,
                random().unwrap(),
                MethodChange::Protect {
                    slot: a,
                    password: b"restored protection",
                },
            )
            .unwrap();
        wallet
            .change_method(&unprotected, &protect, Credential::Unprotected)
            .unwrap();
        drop(wallet);
        let setup = ProtectedSetup::open(
            &root,
            id,
            Credential::Password {
                slot: a,
                password: b"restored protection",
            },
        )
        .unwrap();
        assert_eq!(setup.public_owner().unwrap(), owner);
        drop(setup);
        std::fs::remove_dir_all(root.parent().unwrap()).unwrap();
    }
    #[test]
    fn exact_interrupted_method_and_external_configuration_invalidate_sessions() {
        let root = root();
        let id = random().unwrap();
        let slot = [4; 16];
        let current = || Credential::Password {
            slot,
            password: b"A",
        };
        drop(
            ProtectedSetup::create(
                &root,
                id,
                Protection::Password {
                    slot,
                    password: b"A",
                },
                random().unwrap(),
                random().unwrap(),
                "exact method continuation",
            )
            .unwrap(),
        );
        let (mut wallet, session) = NativeWallet::open_methods(&root, id, current()).unwrap();
        let preview = wallet
            .preview_method(
                &session,
                random().unwrap(),
                MethodChange::AddPassword {
                    slot: [5; 16],
                    password: b"B",
                },
            )
            .unwrap();
        crate::local_vault::fail_next_selection();
        assert!(wallet.change_method(&session, &preview, current()).is_err());
        assert!(!wallet.interaction_status().active);
        wallet.resume_method(&session, &preview, current()).unwrap();
        drop(wallet);
        let (mut pending, pending_session) =
            NativeWallet::open_methods(&root, id, current()).unwrap();
        let mutation = random().unwrap();
        let generation = pending.configuration_generation;
        let action = pending
            .preview_method(
                &pending_session,
                mutation,
                MethodChange::AddPassword {
                    slot: [6; 16],
                    password: b"C",
                },
            )
            .unwrap();
        crate::local_vault::fail_next_selection();
        assert!(
            pending
                .change_method(&pending_session, &action, current())
                .is_err()
        );
        pending.close().unwrap();
        assert!(
            NativeWallet::resume_interrupted_method(
                &root,
                id,
                random().unwrap(),
                generation,
                current(),
                MethodChange::AddPassword {
                    slot: [6; 16],
                    password: b"C"
                }
            )
            .is_err()
        );
        let (resumed, resumed_session) = NativeWallet::resume_interrupted_method(
            &root,
            id,
            mutation,
            generation,
            current(),
            MethodChange::AddPassword {
                slot: [6; 16],
                password: b"C",
            },
        )
        .unwrap();
        assert!(resumed.authority.check_session(&pending_session).is_err());
        assert!(resumed.authority.check_session(&resumed_session).is_ok());
        drop(resumed);
        assert!(
            NativeWallet::resume_interrupted_method(
                &root,
                id,
                random().unwrap(),
                generation + 1,
                current(),
                MethodChange::AddPassword {
                    slot: [7; 16],
                    password: b"new unauthorized"
                }
            )
            .is_err()
        );
        let (wallet, stale) = NativeWallet::open_methods(&root, id, current()).unwrap();
        let mut other = ProtectedSetup::open(&root, id, current()).unwrap();
        other
            .change_method(
                random().unwrap(),
                other.generation(),
                current(),
                MethodChange::ReplacePassword {
                    slot: [5; 16],
                    password: b"new B",
                },
            )
            .unwrap();
        drop(other);
        assert!(wallet.authority.check_session(&stale).is_err());
        assert!(!wallet.interaction_status().active);
        drop(wallet);
        let reopened = ProtectedSetup::open(
            &root,
            id,
            Credential::Password {
                slot: [5; 16],
                password: b"new B",
            },
        )
        .unwrap();
        drop(reopened);
        std::fs::remove_dir_all(root.parent().unwrap()).unwrap();
    }
    #[test]
    fn native_lifecycle_revokes_without_pause_or_session_timer() {
        let root = root();
        let id = random().unwrap();
        drop(
            ProtectedSetup::create(
                &root,
                id,
                Protection::Unprotected,
                random().unwrap(),
                random().unwrap(),
                "events",
            )
            .unwrap(),
        );
        for event in [
            LifecycleEvent::ManualLock,
            LifecycleEvent::ScreenLock,
            LifecycleEvent::SessionSwitch,
            LifecycleEvent::Sleep,
            LifecycleEvent::Hibernate,
            LifecycleEvent::Restart,
        ] {
            let (mut wallet, session) =
                NativeWallet::open_methods(&root, id, Credential::Unprotected).unwrap();
            assert_eq!(wallet.timers(), SessionTimers::default());
            wallet.lifecycle(event).unwrap();
            assert!(wallet.authority.check_session(&session).is_err());
        }
        let (wallet, session) =
            NativeWallet::open_methods(&root, id, Credential::Unprotected).unwrap();
        let escaped = wallet.authority.clone();
        drop(wallet);
        assert!(escaped.check_session(&session).is_err());
        std::fs::remove_dir_all(root.parent().unwrap()).unwrap();
    }
}
