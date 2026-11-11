//! Original-master host composition. The host supplies independently checked
//! Catalog context and recovery intent; master/owner/record custody stays here.
use super::*;
use crate::{
    native_session::{LifecycleEvent, RecoveredPolicy, SessionTimers},
    native_session_recovered_master as recovered,
    pndr_owner_restore::OwnerRestoreRequest,
    pndr_owner_runtime::{OwnerRuntimeConfig, OwnerRuntimeReport},
    runtime_client::RuntimeClient,
    runtime_ipc::TypedRuntimeCommand,
    wallet_recovery_package::{IntendedCapture, OfflineChecker},
};
use cec_wallet_keys::DerivationPath;
use std::time::Instant;

/// Trusted, nonserializable construction inputs. `catalog_current`, `intended`
/// and checker/helper pins come from independent host selection, not candidates.
pub struct MasterOwnerSelection<'a> {
    pub directory: &'a Path,
    pub vault_id: Id,
    pub path: DerivationPath,
    pub intended: &'a IntendedCapture,
    pub checker: &'a OfflineChecker,
    pub helpers: Option<&'a cec_disclosure::account_view::PinnedHelpers>,
    pub catalog_current: Current,
    pub operation: Id,
    pub request: OwnerRestoreRequest,
}

/// Exact Restore action with its original master, session and Catalog cut.
/// Failed authentication leaves this original action available; a consumed or
/// uncertain Restore never becomes a replacement operation.
pub struct MasterOwnerRestore {
    master: Option<ProtectedMasterRecovery>,
    admission: recovered::NativeOwnerRestore,
    session: Session,
    action: recovered::OwnerRestoreAction,
    current: Current,
    lifecycle: CatalogLifecycle,
    directory: PathBuf,
    id: Id,
}

impl CatalogOpening {
    /// Register this opening's lifecycle before prompting for `current`.
    /// This checks original material and previews only; it performs no FENCE.
    pub fn preview_owner_restore(
        self,
        current: Credential<'_>,
        selection: MasterOwnerSelection<'_>,
    ) -> Result<MasterOwnerRestore> {
        let lifecycle = self.lifecycle_handle();
        self.finish_owner(|| {
            let master = ProtectedMasterRecovery::open(
                selection.directory,
                selection.vault_id,
                credential(&current),
            )?;
            let selected = master.select_covered_account(
                selection.path,
                selection.intended,
                selection.checker,
                selection.helpers,
                &selection.catalog_current,
            )?;
            // Opening already authenticated the same exact current credential.
            // NativeOwnerRestore still owns all selection and request checks.
            let (admission, session, action) = recovered::NativeOwnerRestore::preview(
                &master,
                current,
                selected,
                selection.operation,
                selection.request,
                &selection.catalog_current,
            )?;
            let gate = admission.lifecycle_authority();
            Ok((
                MasterOwnerRestore {
                    master: Some(master),
                    admission,
                    session,
                    action,
                    current: selection.catalog_current,
                    lifecycle,
                    directory: selection.directory.into(),
                    id: selection.vault_id,
                },
                gate,
            ))
        })
    }
}

impl MasterOwnerRestore {
    pub fn lifecycle_handle(&self) -> CatalogLifecycle {
        self.lifecycle.clone()
    }
    pub fn timers(&self) -> SessionTimers {
        SessionTimers::default()
    }
    pub fn authorization_preview(&self) -> &ActionPreview {
        self.action.authorization_preview()
    }

    pub fn restore(&mut self, current: Credential<'_>) -> Result<RecoveredMasterOwner> {
        self.lifecycle.check_pending()?;
        let master = self.master.as_mut().ok_or(WalletError::RecoveryGuarded)?;
        let owner = self.admission.restore(
            master,
            current,
            &self.session,
            &mut self.action,
            &self.current,
        )?;
        self.finish(owner)
    }
    pub fn confirm_unprotected_restore(&mut self) -> Result<RecoveredMasterOwner> {
        self.lifecycle.check_pending()?;
        let master = self.master.as_mut().ok_or(WalletError::RecoveryGuarded)?;
        let owner = self.admission.confirm_unprotected_restore(
            master,
            &self.session,
            &mut self.action,
            &self.current,
        )?;
        self.finish(owner)
    }
    fn finish(
        &mut self,
        owner: crate::protected_recovered_owner::RecoveredOwner,
    ) -> Result<RecoveredMasterOwner> {
        self.lifecycle.check_pending()?;
        Ok(RecoveredMasterOwner {
            master: self.master.take().ok_or(WalletError::RecoveryGuarded)?,
            owner,
            lifecycle: self.lifecycle.clone(),
            directory: self.directory.clone(),
            id: self.id,
        })
    }
    pub fn restore_hardware(
        &mut self,
        slot: [u8; 16],
        hint: crate::native_hardware::DeviceHint,
    ) -> Result<RecoveredMasterOwner> {
        let life = self.lifecycle.clone();
        let directory = self.directory.clone();
        with_hardware(
            &directory,
            self.id,
            slot,
            hint,
            || life.check_pending(),
            |current| self.restore(current),
        )
    }
}

/// Admitted durable recovery, still inactive. Neither a UI close nor dropping
/// this handle undoes Restore/FENCE or its on-disk uncertainty guards.
pub struct RecoveredMasterOwner {
    master: ProtectedMasterRecovery,
    owner: crate::protected_recovered_owner::RecoveredOwner,
    lifecycle: CatalogLifecycle,
    directory: PathBuf,
    id: Id,
}
impl RecoveredMasterOwner {
    pub fn lifecycle_handle(&self) -> CatalogLifecycle {
        self.lifecycle.clone()
    }
    pub fn open(self, current: Credential<'_>) -> Result<RecoveredMasterWallet> {
        self.lifecycle.check_pending()?;
        let (wallet, session) =
            recovered::NativeRecoveredWallet::open(&self.master, current, self.owner)?;
        self.lifecycle
            .bind_authority(&wallet.lifecycle_authority())?;
        Ok(RecoveredMasterWallet {
            master: self.master,
            wallet,
            session,
            lifecycle: self.lifecycle,
            directory: self.directory,
            id: self.id,
        })
    }
    pub fn open_hardware(
        self,
        slot: [u8; 16],
        hint: crate::native_hardware::DeviceHint,
    ) -> Result<RecoveredMasterWallet> {
        let life = self.lifecycle.clone();
        let directory = self.directory.clone();
        with_hardware(
            &directory,
            self.id,
            slot,
            hint,
            || life.check_pending(),
            |current| self.open(current),
        )
    }
}

/// Exact actual local policy/Start selection. Values are projected only through
/// the live wallet, rather than by serializing or inspecting this capability.
pub struct MasterStart(recovered::RecoveredStart);
pub struct RecoveredMasterWallet {
    master: ProtectedMasterRecovery,
    wallet: recovered::NativeRecoveredWallet,
    session: Session,
    lifecycle: CatalogLifecycle,
    directory: PathBuf,
    id: Id,
}
impl RecoveredMasterWallet {
    pub fn lifecycle_handle(&self) -> CatalogLifecycle {
        self.lifecycle.clone()
    }
    pub fn timers(&self) -> SessionTimers {
        SessionTimers::default()
    }
    pub fn configure_runtime(&self, config: OwnerRuntimeConfig) -> Result<OwnerRuntimeConfig> {
        self.lifecycle.check_pending()?;
        self.wallet.configure_runtime(&self.session, config)
    }
    pub fn recovered_start_preview(
        &self,
        config: &OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        pause_first: bool,
        deadline: Instant,
    ) -> Result<MasterStart> {
        self.lifecycle.check_pending()?;
        self.wallet
            .recovered_start_preview(&self.session, config, genesis, pause_first, deadline)
            .map(MasterStart)
    }
    pub fn recovered_start_policy(&self, action: &MasterStart) -> Result<RecoveredPolicy> {
        self.lifecycle.check_pending()?;
        self.wallet.publish_start_policy(&self.session, &action.0)
    }
    pub fn approve_recovered_start(
        &self,
        current: Credential<'_>,
        action: &MasterStart,
    ) -> Result<crate::interactive_authority::WireAuthorization> {
        self.lifecycle.check_pending()?;
        self.wallet
            .approve_recovered_start(&self.master, current, &self.session, &action.0)
    }
    pub fn approve_recovered_start_hardware(
        &self,
        slot: [u8; 16],
        hint: crate::native_hardware::DeviceHint,
        action: &MasterStart,
    ) -> Result<crate::interactive_authority::WireAuthorization> {
        with_hardware(
            &self.directory,
            self.id,
            slot,
            hint,
            || self.lifecycle.check_pending(),
            |current| self.approve_recovered_start(current, action),
        )
    }
    pub fn confirm_unprotected_recovered_start(
        &self,
        action: &MasterStart,
    ) -> Result<crate::interactive_authority::WireAuthorization> {
        self.lifecycle.check_pending()?;
        self.wallet
            .confirm_unprotected_recovered_start(&self.master, &self.session, &action.0)
    }
    pub fn start_recovered(
        &mut self,
        action: MasterStart,
        authorization: &crate::interactive_authority::WireAuthorization,
        config: OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        deadline: Instant,
    ) -> Result<()> {
        self.lifecycle.check_pending()?;
        self.wallet.start_recovered(
            &self.session,
            action.0,
            authorization,
            config,
            genesis,
            deadline,
        )
    }
    pub fn preview_command(&self, command: &TypedRuntimeCommand) -> Result<ActionPreview> {
        self.lifecycle.check_pending()?;
        self.wallet.preview_command(&self.session, command)
    }
    pub fn approve(
        &self,
        preview: &ActionPreview,
    ) -> Result<crate::interactive_authority::WireAuthorization> {
        self.lifecycle.check_pending()?;
        self.wallet.approve(&self.session, preview)
    }
    pub fn client(&self, socket: &Path, state: &Path) -> Result<RuntimeClient> {
        self.lifecycle.check_pending()?;
        self.wallet.client(&self.session, socket, state)
    }
    /// Revoke before joining. The host conceals projections immediately and
    /// retains this cleanup owner until stop/join returns.
    pub fn lock(&mut self) -> Result<Option<OwnerRuntimeReport>> {
        self.lifecycle.notify(LifecycleEvent::ManualLock)?;
        self.wallet.lock()
    }
    pub fn close(mut self) -> Result<Option<OwnerRuntimeReport>> {
        self.lock()
    }
}

pub(super) fn with_hardware<T>(
    directory: &Path,
    id: Id,
    slot: [u8; 16],
    hint: crate::native_hardware::DeviceHint,
    check: impl Fn() -> Result<()>,
    work: impl FnOnce(Credential<'_>) -> Result<T>,
) -> Result<T> {
    use crate::native_hardware::{HardwareWorker, MAX_OPERATION};
    check()?;
    let descriptor = ProtectedSetup::locked_hardware_descriptor(directory, id, slot, false)?;
    let operation = random()?;
    let deadline = Instant::now() + MAX_OPERATION;
    let worker = HardwareWorker::authenticate(descriptor, operation, deadline, hint)?;
    let material = super::recovery_set::wait_native(worker, &check)?;
    check()?;
    let outcome = work(Credential::Hardware {
        material: &material,
        operation_id: operation,
    });
    material.retire();
    outcome
}

impl CatalogOpening {
    /// Fresh native assertion for this original-master opening only. No factor
    /// material is returned to the host or reused for the later Restore/Start.
    pub fn preview_owner_restore_hardware(
        self,
        slot: [u8; 16],
        hint: crate::native_hardware::DeviceHint,
        selection: MasterOwnerSelection<'_>,
    ) -> Result<MasterOwnerRestore> {
        let life = self.lifecycle_handle();
        with_hardware(
            selection.directory,
            selection.vault_id,
            slot,
            hint,
            || life.check_pending(),
            |current| self.preview_owner_restore(current, selection),
        )
    }
}
