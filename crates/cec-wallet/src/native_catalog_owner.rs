//! Original-master host composition. The host supplies independently checked
//! Catalog context and recovery intent; master/owner/record custody stays here.
use super::*;
use crate::{
    native_session::{LifecycleEvent, RecoveredPolicy, SessionTimers},
    native_session_recovered_master as recovered,
    pndr_owner_restore::OwnerRestoreRequest,
    pndr_owner_runtime::{OwnerRuntimeConfig, OwnerRuntimeReport, PinnedFile},
    pndr_recovery_kit::ArchiveWorkerPin,
    runtime_client::RuntimeClient,
    runtime_ipc::TypedRuntimeCommand,
    wallet_recovery_package::{IntendedCapture, OfflineChecker},
};
use cec_wallet_keys::DerivationPath;
use std::time::Instant;

/// Independent installation pins for the receiver-only archive path. The
/// opener is separate from the original factor checker retained by Restore.
#[derive(Clone, Copy)]
pub struct ReceiverRestoreTrust<'a> {
    pub endpoint: &'a PinnedFile,
    pub archive_opener: &'a ArchiveWorkerPin,
}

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
    pub catalog_endpoints: [PathBuf; 2],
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
    catalog_endpoints: [PathBuf; 2],
    lifecycle: CatalogLifecycle,
    directory: PathBuf,
    id: Id,
    path: DerivationPath,
    operation: Id,
    destination: PathBuf,
}

impl CatalogOpening {
    /// Select a covered Derived row from the independently retained S05A
    /// capture. This authenticates destination custody; package/source files
    /// and the package-opening credential are not inputs. Restore remains a
    /// separate exact native action, including on original-request resumption.
    pub fn preview_staged_owner_restore(
        self,
        staged: &crate::native_restore_staging::StagedRestore,
        current: Credential<'_>,
        path: DerivationPath,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
        catalog_current: Current,
        catalog_endpoints: [PathBuf; 2],
        operation: Id,
        request: OwnerRestoreRequest,
    ) -> Result<MasterOwnerRestore> {
        staged.bind_catalog_lifecycle(&self.lifecycle_handle())?;
        let (directory, vault_id, material, origin) = staged.promotion_material(&current)?;
        let intended = staged.captured_intended()?.clone();
        let master = ProtectedMasterRecovery::open_v3_with_parent(
            &directory,
            vault_id,
            credential(&current),
            &material,
            &origin,
            false,
        )?;
        let owner = self.preview_owner_with_master(
            current,
            MasterOwnerSelection {
                directory: &directory,
                vault_id,
                path,
                intended: &intended,
                checker,
                helpers: Some(helpers),
                catalog_current,
                catalog_endpoints,
                operation,
                request,
            },
            master,
        )?;
        staged.publish_promotion(|| owner)
    }

    /// Register this opening's lifecycle before prompting for `current`.
    /// This checks original material and previews only; it performs no FENCE.
    pub fn preview_owner_restore(
        self,
        current: Credential<'_>,
        selection: MasterOwnerSelection<'_>,
    ) -> Result<MasterOwnerRestore> {
        let master = ProtectedMasterRecovery::open(
            selection.directory,
            selection.vault_id,
            credential(&current),
        )?;
        self.preview_owner_with_master(current, selection, master)
    }
    fn preview_owner_with_master(
        self,
        current: Credential<'_>,
        mut selection: MasterOwnerSelection<'_>,
        master: ProtectedMasterRecovery,
    ) -> Result<MasterOwnerRestore> {
        let lifecycle = self.lifecycle_handle();
        self.finish_owner(|| {
            let fresh = fresh_catalog(&master, selection.catalog_endpoints.clone())?;
            if fresh.decision().head() != selection.catalog_current.decision().head() {
                return Err(WalletError::RecoveryGuarded);
            }
            selection.catalog_current = fresh;
            let selected = master.select_covered_account(
                selection.path,
                selection.intended,
                selection.checker,
                selection.helpers,
                &selection.catalog_current,
            )?;
            let destination = selection.request.destination.clone();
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
                    catalog_endpoints: selection.catalog_endpoints,
                    lifecycle,
                    directory: selection.directory.into(),
                    id: selection.vault_id,
                    path: selection.path,
                    operation: selection.operation,
                    destination,
                },
                gate,
            ))
        })
    }
}

fn fresh_catalog(master: &ProtectedMasterRecovery, endpoints: [PathBuf; 2]) -> Result<Current> {
    let continuity = master
        .catalog_continuity()?
        .ok_or(WalletError::RecoveryGuarded)?;
    let enrollment = Enrollment::authenticate(&continuity.enrollment).map_err(refused)?;
    master.check_catalog_enrollment(&enrollment)?;
    let signer = SigningKey::from_bytes(&continuity.device_secret);
    let client = CatalogClient {
        transport: UnixTransport { endpoints },
    };
    let observed = client.current(
        &enrollment,
        &signer,
        floor_decode(&continuity.selected)?.map(|(index, head)| a::Floor { index, head }),
    )?;
    observed
        .authorize_writer(signer.verifying_key().to_bytes())
        .map_err(refused)?;
    Ok(observed)
}

fn require_catalog_head(
    master: &ProtectedMasterRecovery,
    lifecycle: &CatalogLifecycle,
    endpoints: [PathBuf; 2],
    head: Id,
) -> Result<()> {
    lifecycle.check_pending()?;
    let observed = fresh_catalog(master, endpoints)?;
    lifecycle.publish_pending(|| {
        if observed.decision().head() == head && (master.configuration_check()?)() {
            Ok(())
        } else {
            Err(WalletError::RecoveryGuarded)
        }
    })
}

impl MasterOwnerRestore {
    fn recheck_catalog(&mut self) -> Result<()> {
        self.lifecycle.check_pending()?;
        let master = self.master.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let observed = fresh_catalog(master, self.catalog_endpoints.clone())?;
        if observed.decision().head() != self.current.decision().head() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.current = observed;
        self.lifecycle.check_pending()
    }
    pub fn lifecycle_handle(&self) -> CatalogLifecycle {
        self.lifecycle.clone()
    }
    pub fn timers(&self) -> SessionTimers {
        SessionTimers::default()
    }
    pub fn authorization_preview(&self) -> &ActionPreview {
        self.action.authorization_preview()
    }

    /// Materialize only this selected original's coordinator factors. The
    /// independent admitted B04 context and current credential remain required.
    /// This separate one-use consent does not consume the pending Restore/FENCE.
    pub fn materialize_original_services(
        &mut self,
        current: Credential<'_>,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        expected: &crate::pndr_recovery_kit::ExpectedKitAccount,
    ) -> Result<crate::pndr_recovery_kit::OriginalServiceInputs> {
        self.recheck_catalog()?;
        let master = self.master.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let inputs = self.admission.materialize_original_services(
            master,
            current,
            &self.session,
            &self.action,
            &self.current,
            genesis,
            expected,
        )?;
        self.recheck_catalog()?;
        self.lifecycle.check_pending()?;
        Ok(inputs)
    }

    pub fn restore(&mut self, current: Credential<'_>) -> Result<RecoveredMasterOwner> {
        self.restore_selected(current, None)
    }

    /// The selected local receiver-only route admits an independently
    /// installed projection before the exact original FENCE.
    pub fn restore_with_endpoint_trust(
        &mut self,
        current: Credential<'_>,
        receiver: ReceiverRestoreTrust<'_>,
    ) -> Result<RecoveredMasterOwner> {
        self.restore_selected(current, Some(receiver))
    }

    fn restore_selected(
        &mut self,
        current: Credential<'_>,
        receiver: Option<ReceiverRestoreTrust<'_>>,
    ) -> Result<RecoveredMasterOwner> {
        self.lifecycle.check_pending()?;
        let master = self.master.as_mut().ok_or(WalletError::RecoveryGuarded)?;
        let endpoints = &self.catalog_endpoints;
        let expected = self.current.decision().head();
        let lifecycle = &self.lifecycle;
        let owner = self.admission.restore_with_catalog(
            master,
            current,
            &self.session,
            &mut self.action,
            &self.current,
            receiver,
            |master| require_catalog_head(master, lifecycle, endpoints.clone(), expected),
        )?;
        self.finish(owner)
    }
    /// Continue or open only the already selected original operation. A cold
    /// reauthentication cannot use this entry point to create an owner.
    pub fn reopen_original(&mut self, current: Credential<'_>) -> Result<RecoveredMasterOwner> {
        self.require_original()?;
        self.restore_selected(current, None)
    }

    pub fn reopen_original_with_endpoint_trust(
        &mut self,
        current: Credential<'_>,
        receiver: ReceiverRestoreTrust<'_>,
    ) -> Result<RecoveredMasterOwner> {
        self.require_original()?;
        self.restore_selected(current, Some(receiver))
    }

    fn require_original(&self) -> Result<()> {
        self.lifecycle.check_pending()?;
        self.master
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?
            .require_original_owner(self.path, self.operation, &self.destination)
    }
    pub fn confirm_unprotected_restore(&mut self) -> Result<RecoveredMasterOwner> {
        self.recheck_catalog()?;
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
/// Explicit native-only current observation. Counts and totals disclose no
/// notes, roots, nullifiers, paths, factors or reusable authority.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct RecoveryReadiness {
    pub verified_height: u64,
    pub writer_generation: u64,
    pub eligible_native_notes: u64,
    pub eligible_native_amount: u128,
    pub obligations_complete_and_empty: bool,
}

/// Pre-Start observation of a selected recovered writer. Amounts are absent
/// while the exact acknowledged original still needs signed inclusion accounting.
pub enum RecoveredStartReadiness {
    Current(RecoveryReadiness),
    CheckingOriginal {
        verified_height: u64,
        writer_generation: u64,
    },
}

impl RecoveredMasterOwner {
    /// Compare a fresh challenged Catalog observation with the selection used
    /// for this original account. Captured or cached views are insufficient.
    pub fn require_catalog_head(&self, endpoints: [PathBuf; 2], head: Id) -> Result<()> {
        require_catalog_head(&self.master, &self.lifecycle, endpoints, head)
    }
    /// Test-only private accounting assertion; never exported by the normal
    /// library consumer or a UI projection. Uses the same current authenticated
    /// note/eligibility boundary as recovery_readiness.
    #[cfg(test)]
    pub(crate) fn test_native_output_amounts(
        &self,
        config: &OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        deadline: Instant,
    ) -> Result<Vec<u64>> {
        self.lifecycle.check_pending()?;
        let mut observed = self.owner.open_current(config, genesis, deadline)?;
        crate::pndr_owner_backend::recovered_start_checkpoint(
            &mut observed.wallet.store,
            &mut observed.view,
            self.owner.contact_root(),
        )?;
        let mut after = None;
        let mut amounts = Vec::new();
        loop {
            if Instant::now() >= deadline {
                return Err(WalletError::RecoveryGuarded);
            }
            let notes = observed.wallet.store.nam_notes(after, 32)?;
            if notes.is_empty() {
                break;
            }
            after = notes.last().map(|n| n.nullifier);
            for note in notes {
                let opening = note.opening()?;
                if opening.asset == cec_nam::note::NATIVE
                    && observed
                        .view
                        .spend(&note.nullifier)
                        .map_err(|_| WalletError::History)?
                        .is_none()
                {
                    observed
                        .wallet
                        .pndr_eligible(&mut observed.view, note.nullifier)?;
                    amounts.push(opening.amount);
                }
            }
        }
        amounts.sort_unstable();
        self.lifecycle.publish_pending(|| {
            if !(self.master.configuration_check()?)() {
                return Err(WalletError::RecoveryGuarded);
            }
            Ok(amounts)
        })
    }
    /// Acquire actual current writer/history, eligible inputs and complete
    /// supported owning inventory. This starts no actor and grants no Start.
    pub fn recovery_readiness(
        &self,
        config: &OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        deadline: Instant,
    ) -> Result<RecoveryReadiness> {
        match self.read_start_inventory(config, genesis, deadline, false)? {
            RecoveredStartReadiness::Current(readiness) => Ok(readiness),
            RecoveredStartReadiness::CheckingOriginal { .. } => Err(WalletError::RecoveryGuarded),
        }
    }

    pub fn recovered_start_readiness(
        &self,
        config: &OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        deadline: Instant,
    ) -> Result<RecoveredStartReadiness> {
        self.read_start_inventory(config, genesis, deadline, true)
    }

    fn read_start_inventory(
        &self,
        config: &OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        deadline: Instant,
        include_acknowledged_original: bool,
    ) -> Result<RecoveredStartReadiness> {
        self.lifecycle.check_pending()?;
        let mut observed = self.owner.open_current(config, genesis.clone(), deadline)?;
        let result = crate::pndr_owner_backend::recovery_readiness_observation(
            &mut observed.wallet,
            &mut observed.view,
            self.owner.contact_root(),
            self.owner.report().writer_generation,
            deadline,
        )
        .map(RecoveredStartReadiness::Current);
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        let _ = include_acknowledged_original;
        #[cfg(feature = "pndr-local-network-candidate")]
        let result = if include_acknowledged_original
            && matches!(result, Err(WalletError::RecoveryGuarded))
            && cec_core::pndr_wallet_gui_s25_binding::is_restored_owner_root(&self.owner.report().destination)
            && crate::pndr_owner_backend::gui_s25_acknowledged_original(
                &mut observed.wallet.store,
                crate::pndr_owner_backend::gui_s25_local_original(self.owner.binding()),
            )?
            .is_some()
        {
            self.owner.check_chain_context(&genesis)?;
            crate::pndr_owner_backend::recovered_observation_checkpoint(
                &mut observed.wallet.store, &mut observed.view, self.owner.contact_root(),
            )?;
            Ok(RecoveredStartReadiness::CheckingOriginal {
                verified_height: observed.view.height(),
                writer_generation: self.owner.report().writer_generation,
            })
        } else {
            result
        };
        let result = result?;
        self.lifecycle.publish_pending(|| {
            if !(self.master.configuration_check()?)() {
                return Err(WalletError::RecoveryGuarded);
            }
            Ok(result)
        })
    }
    #[cfg(test)]
    pub(crate) fn preflight_proposed_payment(
        &self,
        config: &OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        command: Id,
        request: &crate::NamPaymentRequest,
        recipients: &[crate::pndr_send_contact::CheckedReceivingPolicy],
        sender: &crate::pndr_send_contact::CheckedReceivingPolicy,
        planned_changes: usize,
    ) -> Result<crate::pndr_owner_services::WorkflowCapacityPreflight> {
        self.lifecycle.check_pending()?;
        self.owner.preflight_proposed_payment(
            config,
            genesis,
            command,
            request,
            recipients,
            sender,
            planned_changes,
        )
    }

    /// Native-only authenticated recovery result. Paths are execution inputs,
    /// not frontend progress; this grants no policy or current Start authority.
    pub fn recovery_report(&self) -> Result<&crate::pndr_owner_restore::OwnerRestoreReport> {
        self.lifecycle.check_pending()?;
        Ok(self.owner.report())
    }
    /// Fill the existing owner's authenticated destination layout before open.
    /// Fresh recovered Start still owns current history/inventory admission.
    pub fn configure_runtime(&self, config: OwnerRuntimeConfig) -> Result<OwnerRuntimeConfig> {
        self.lifecycle.check_pending()?;
        self.owner.configure_restored(config)
    }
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
            master: Arc::new(self.master),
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

/// Exact local policy/Start selection. Its verified cut height is status DATA,
/// while the live wallet owns policy publication and approval.
pub struct MasterStart(recovered::RecoveredStart);

impl MasterStart {
    /// Verified cut bound to this exact native Start action.
    pub fn verified_height(&self) -> u64 {
        self.0.verified_height()
    }
}
pub use crate::native_session_operation_review::{
    RecoveredOperationEffect, RecoveredOperationView,
};
pub use recovered::RecoveredOperationReview;

/// Exact current Catalog cut held within a local recovered Start action.
/// The runtime receives this same check under its actual writer lease.
pub(crate) struct CatalogStartGuard {
    master: Arc<ProtectedMasterRecovery>,
    lifecycle: CatalogLifecycle,
    endpoints: [PathBuf; 2],
    pub(crate) head: Id,
}

impl CatalogStartGuard {
    pub(crate) fn check(&self, deadline: Instant) -> Result<()> {
        let _deadline = cec_abci::pndr_transport::request_deadline_scope(deadline);
        let deadline = cec_abci::pndr_transport::current_request_deadline().unwrap_or(deadline);
        if Instant::now() >= deadline {
            return Err(WalletError::RecoveryGuarded);
        }
        require_catalog_head(
            &self.master,
            &self.lifecycle,
            self.endpoints.clone(),
            self.head,
        )?;
        if Instant::now() >= deadline {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
}

pub struct RecoveredMasterWallet {
    master: Arc<ProtectedMasterRecovery>,
    wallet: recovered::NativeRecoveredWallet,
    session: Session,
    lifecycle: CatalogLifecycle,
    directory: PathBuf,
    id: Id,
}
impl RecoveredMasterWallet {
    pub fn require_catalog_head(&self, endpoints: [PathBuf; 2], head: Id) -> Result<()> {
        require_catalog_head(&self.master, &self.lifecycle, endpoints, head)
    }
    /// Acquire genuine recovered original-side custody. This does not enroll a
    /// relationship, select an epoch, or revive the old installation's grant.
    pub fn shared_writer_endpoint(
        &self,
        checker: &OfflineChecker,
    ) -> Result<crate::native_session::SharedWriterEndpoint> {
        self.lifecycle.check_pending()?;
        let binding = self
            .wallet
            .shared_endpoint_binding(&self.session, checker)?;
        Ok(crate::native_session::SharedWriterEndpoint(
            crate::native_session::shared_writer::Endpoint::recovered(binding),
        ))
    }

    pub(crate) fn check_shared_endpoint(
        &self,
        endpoint: &crate::native_session::shared_writer::Endpoint,
    ) -> Result<()> {
        self.lifecycle.check_pending()?;
        self.wallet.check_shared_endpoint(&self.session, endpoint)
    }

    pub(crate) fn prepare_shared_return(
        &self,
        request: &OwnerRestoreRequest,
        operation: Id,
        generation: u64,
    ) -> Result<crate::protected_setup::PendingSharedOwner> {
        self.lifecycle.check_pending()?;
        self.wallet
            .prepare_shared_return(&self.session, request, operation, generation)
    }

    /// Reconcile the exact retained dispatch after a missing reply. No new
    /// operation, dispatch, FENCE or actor is created by this method.
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_shared_handoff(
        &mut self,
        source: &crate::native_session::SharedWriterEndpoint,
        destination: &crate::native_session::SharedWriterEndpoint,
        relationship: &crate::native_session::SharedWriterRelationship,
        pair: &cec_core::pndr_publication::Pair,
        socket: &Path,
        operation: Id,
        deadline: Instant,
    ) -> Result<()> {
        self.lifecycle.check_pending()?;
        self.wallet.reconcile_shared_handoff(
            &self.session,
            &source.0,
            &destination.0,
            &relationship.0,
            pair,
            socket,
            operation,
            deadline,
        )
    }

    pub(crate) fn take_shared_handoff(
        &mut self,
        endpoint: &crate::native_session::shared_writer::Endpoint,
        relationship: &crate::native_session::shared_writer::Relationship,
    ) -> Result<(
        crate::pndr_owner_runtime::OwnerRuntimeHandle,
        Arc<crate::interactive_authority::InteractiveAuthority>,
        Session,
    )> {
        self.lifecycle.check_pending()?;
        self.wallet
            .take_shared_handoff(&self.session, endpoint, relationship)
    }

    pub fn preview_shared_enrollment(
        &self,
        endpoint: &crate::native_session::SharedWriterEndpoint,
        relationship: &crate::native_session::SharedWriterRelationship,
    ) -> Result<ActionPreview> {
        self.lifecycle.check_pending()?;
        self.wallet
            .preview_shared_enrollment(&self.session, &endpoint.0, &relationship.0)
    }

    /// Fresh local authentication approves this exact sensitive enrollment only.
    pub fn authorize_shared_enrollment(
        &self,
        current: Credential<'_>,
        preview: &ActionPreview,
    ) -> Result<crate::interactive_authority::WireAuthorization> {
        self.lifecycle.check_pending()?;
        self.wallet
            .authorize_shared_enrollment(&self.master, current, &self.session, preview)
    }

    pub fn enroll_shared_relationship(
        &self,
        endpoint: &crate::native_session::SharedWriterEndpoint,
        relationship: &crate::native_session::SharedWriterRelationship,
        authorization: &crate::interactive_authority::WireAuthorization,
    ) -> Result<()> {
        self.lifecycle.check_pending()?;
        self.wallet.enroll_shared_relationship(
            &self.session,
            &endpoint.0,
            &relationship.0,
            authorization,
        )
    }

    pub fn select_shared_writer(
        &mut self,
        endpoint: crate::native_session::SharedWriterEndpoint,
        relationship: crate::native_session::SharedWriterRelationship,
        coordinator: crate::native_session::SharedWriterCoordinator,
    ) -> Result<()> {
        self.lifecycle.check_pending()?;
        self.wallet
            .select_shared_writer(&self.session, endpoint.0, relationship.0, coordinator.0)
    }

    /// Normal readiness reconciles the exact retained transition, then previews
    /// the existing recovered Start policy against the real destination census.
    pub fn recovered_shared_start_preview(
        &mut self,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        pause_first: bool,
        deadline: Instant,
    ) -> Result<MasterStart> {
        self.lifecycle.check_pending()?;
        self.wallet
            .shared_start_preview(&self.session, genesis, pause_first, deadline)
            .map(MasterStart)
    }

    pub fn start_shared_writer(
        &mut self,
        action: MasterStart,
        authorization: &crate::interactive_authority::WireAuthorization,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        deadline: Instant,
    ) -> Result<()> {
        self.lifecycle.check_pending()?;
        self.wallet.start_shared_recovered(
            &self.session,
            action.0,
            authorization,
            genesis,
            deadline,
        )
    }

    pub fn stop_shared_writer(&mut self) -> Result<Option<OwnerRuntimeReport>> {
        self.lifecycle.check_pending()?;
        self.wallet.stop_shared_writer(&self.session)
    }

    /// No I/O or provider work: this is a hint for the last acquired cut only.
    pub fn shared_writer_observation(&self) -> Result<crate::native_session::SharedWriterStatus> {
        self.lifecycle.check_pending()?;
        self.wallet.shared_writer_status(&self.session)
    }

    /// Custody restoration has no chain authority. This opens only the native
    /// host's surviving independent continuity, never Create from backup DATA.
    pub fn provision_chain_trust(
        &self,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        input: &crate::native_chain_trust::NativeTrustInput,
        deadline: Instant,
    ) -> crate::native_chain_trust::Result<()> {
        self.lifecycle
            .check_pending()
            .map_err(|_| crate::native_chain_trust::NativeTrustError::Session)?;
        self.wallet
            .provision_chain_trust(&self.session, &self.directory, genesis, input, deadline)
    }
    pub fn current_chain_observation(
        &self,
    ) -> crate::native_chain_trust::Result<cec_abci::client_trust::CurrentObservation> {
        self.lifecycle
            .check_pending()
            .map_err(|_| crate::native_chain_trust::NativeTrustError::Session)?;
        self.wallet.current_chain_observation(&self.session)
    }
    /// Advance the S25 recovered original's retained signed continuity to
    /// the checked successor of its new resident private cut.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn renew_gui_s25_chain_trust(
        &self,
        engine: &Path,
        blocks: &Path,
        height: u64,
        deadline: Instant,
        still_current: impl Fn() -> bool,
        commit_current: impl FnOnce(
            &mut dyn FnMut() -> std::result::Result<(), cec_abci::client_trust::ClientTrustError>,
        ) -> std::result::Result<(), cec_abci::client_trust::ClientTrustError>,
    ) -> crate::native_chain_trust::Result<()> {
        self.lifecycle
            .check_pending()
            .map_err(|_| crate::native_chain_trust::NativeTrustError::Session)?;
        self.wallet.renew_gui_s25_chain_trust(
            &self.session,
            engine,
            blocks,
            height,
            deadline,
            still_current,
            commit_current,
        )
    }
    #[cfg(test)]
    pub(crate) fn test_backend_start_refused(
        &mut self,
        config: OwnerRuntimeConfig,
        deadline: Instant,
    ) -> Result<()> {
        self.wallet
            .test_backend_start_refused(&self.session, config, deadline)
    }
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
    /// Bind the independently selected exact Catalog head to recovered Start.
    /// Preview and both owning admission boundaries challenge current authority.
    #[allow(clippy::too_many_arguments)]
    pub fn recovered_start_preview_at_catalog(
        &self,
        config: &OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        pause_first: bool,
        deadline: Instant,
        endpoints: [PathBuf; 2],
        head: Id,
    ) -> Result<MasterStart> {
        self.lifecycle.check_pending()?;
        let catalog = CatalogStartGuard {
            master: self.master.clone(),
            lifecycle: self.lifecycle.clone(),
            endpoints,
            head,
        };
        self.wallet
            .recovered_start_preview_at_catalog(
                &self.session,
                config,
                genesis,
                pause_first,
                deadline,
                catalog,
            )
            .map(MasterStart)
    }
    /// Open the sole recovered owner with an observation-only scheduler. The
    /// separate Start grant authorizes opening, never an original's continuation.
    pub fn recovered_observation_preview(
        &self,
        config: &OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        pause_first: bool,
        deadline: Instant,
    ) -> Result<MasterStart> {
        self.lifecycle.check_pending()?;
        self.wallet
            .recovered_observation_preview(&self.session, config, genesis, pause_first, deadline)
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
    /// Confirm the exact terms displayed from a contribution preview.
    pub fn approve_contribution(
        &self,
        preview: &ActionPreview,
        displayed: &crate::pndr_api::ContributionTerms,
    ) -> Result<crate::interactive_authority::WireAuthorization> {
        self.lifecycle.check_pending()?;
        self.wallet
            .approve_contribution(&self.session, preview, displayed)
    }
    pub fn client(&self, socket: &Path, state: &Path) -> Result<RuntimeClient> {
        self.lifecycle.check_pending()?;
        self.wallet.client(&self.session, socket, state)
    }
    /// Discover the single supported payment slot from the authenticated
    /// original recovery and its independently selected signed network.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn gui_s25_payment_original(
        &self,
        genesis: &cec_abci::genesis::ApplicationGenesis,
    ) -> Result<Option<String>> {
        self.lifecycle.check_pending()?;
        self.wallet.gui_s25_payment_original(&self.session, genesis)
    }
    pub fn review_original_contact_payment(
        &self,
        client: &RuntimeClient,
        retained: &crate::runtime_client::RetainedCommand,
    ) -> Result<RecoveredOperationReview> {
        self.lifecycle.check_pending()?;
        self.wallet
            .review_original_contact_payment(&self.session, client, retained)
    }
    pub fn recovered_operation_view(
        &self,
        review: &RecoveredOperationReview,
    ) -> Result<RecoveredOperationView> {
        self.lifecycle.check_pending()?;
        self.wallet.recovered_operation_view(&self.session, review)
    }
    /// Pure support description, available before actor startup. This is not
    /// an inventory result and never implies absence of an unsupported family.
    pub fn recovered_operation_capabilities(
        &self,
    ) -> Result<crate::native_session_operation_review::RecoveredOperationCapabilities> {
        self.lifecycle.check_pending()?;
        self.wallet.recovered_operation_capabilities(&self.session)
    }
    pub fn recovered_operation_acquisition(
        &self,
    ) -> Result<Option<crate::native_session_operation_review::RecoveredOperationAcquisition>> {
        self.lifecycle.check_pending()?;
        self.wallet.recovered_operation_acquisition(&self.session)
    }
    /// An explicit native click approves this exact original and evidence cut.
    /// Unlock and the ordinary recovered Start grant cannot substitute for it.
    pub fn approve_recovered_operation(
        &self,
        review: &RecoveredOperationReview,
    ) -> Result<crate::interactive_authority::WireAuthorization> {
        self.lifecycle.check_pending()?;
        self.wallet
            .approve_recovered_operation(&self.session, review)
    }
    pub fn continue_recovered_operation(
        &self,
        client: &RuntimeClient,
        retained: &crate::runtime_client::RetainedCommand,
        review: RecoveredOperationReview,
        authorization: &crate::interactive_authority::WireAuthorization,
    ) -> Result<crate::runtime_ipc::RuntimeResponse> {
        self.lifecycle.check_pending()?;
        self.wallet.continue_recovered_operation(
            &self.session,
            client,
            retained,
            review,
            authorization,
        )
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
