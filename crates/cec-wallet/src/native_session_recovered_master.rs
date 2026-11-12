//! Native session for destination-owned original-factor recovery. Every opening
//! requires current authentication and a fresh explicit recovered Start choice.
use crate::{
    Result, WalletError,
    interactive_authority::{
        ActionClass, ActionPreview, InteractiveAuthority, LocalAction, Session, WireAuthorization,
        classify,
    },
    pndr_owner_restore::OwnerRestoreRequest,
    pndr_owner_runtime::{OwnerRuntimeConfig, OwnerRuntimeHandle, OwnerRuntimeReport},
    pndr_recovery_kit::RecoveryFactor,
    protected_master_recovery::ProtectedMasterRecovery,
    protected_recovered_owner::RecoveredOwner,
    protected_setup::Credential,
    runtime_client::RuntimeClient,
    runtime_ipc::TypedRuntimeCommand,
    wallet_recovery_package::SelectedRecoveryAccount,
};
use cec_core::{Id, pndr_catalog_authority as catalog_authority};
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Arc, time::Instant};

pub(crate) struct StartAdmission {
    checkpoint: Id,
}
impl StartAdmission {
    pub(crate) fn checkpoint(&self) -> Id {
        self.checkpoint
    }
}
pub(crate) struct RecoveredStart {
    session: Session,
    approval: ActionPreview,
    binding: Id,
    paused: bool,
    generation: u64,
    pause_first: bool,
    checkpoint: Id,
}
impl RecoveredStart {
    pub(crate) fn paused(&self) -> bool {
        self.paused
    }
    pub(crate) fn pause_first(&self) -> bool {
        self.pause_first
    }
    pub(crate) fn local_pause_was_not_restored(&self) -> bool {
        true
    }
}
pub(crate) struct NativeRecoveredWallet {
    owner: Option<RecoveredOwner>,
    authority: Arc<InteractiveAuthority>,
    runtime: Option<OwnerRuntimeHandle>,
    protected: bool,
}
fn refused<T>(_: T) -> WalletError {
    WalletError::RecoveryGuarded
}
/// One native preview owns the checked covered account and exact execution
/// inputs. It cannot be serialized, cloned or replaced by a renderer digest.
pub(crate) struct OwnerRestoreAction {
    approval: ActionPreview,
    binding: Id,
    selected: Option<SelectedRecoveryAccount>,
    operation: Id,
    request: Option<OwnerRestoreRequest>,
    catalog_head: Id,
}
pub(crate) struct NativeOwnerRestore {
    authority: Arc<InteractiveAuthority>,
    master_scope: Id,
    generation: u64,
    protected: bool,
}
impl OwnerRestoreAction {
    pub(crate) fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}
fn credential_again<'a>(current: &'a Credential<'a>) -> Credential<'a> {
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
impl NativeOwnerRestore {
    pub(crate) fn lifecycle_authority(&self) -> Arc<InteractiveAuthority> {
        self.authority.clone()
    }
    /// Session authentication and action preview have no provider/FENCE effects.
    pub(crate) fn preview(
        master: &ProtectedMasterRecovery,
        current: Credential<'_>,
        selected: SelectedRecoveryAccount,
        operation: Id,
        request: OwnerRestoreRequest,
        catalog_current: &catalog_authority::Current,
    ) -> Result<(Self, Session, OwnerRestoreAction)> {
        master.authenticate(current)?;
        master.check_recovery_selection(&selected, catalog_current)?;
        let summary = selected.summary();
        if operation == [0; 32]
            || request.kit.trust != summary.trust
            || !matches!(request.kit.factor, RecoveryFactor::SoftwareRecoveryKitV1)
            || ![
                (
                    cec_core::pndr_wallet_s05b_binding::RESTORED_OWNER_ROOT,
                    cec_core::pndr_wallet_s05b_binding::RUN_ROOT,
                ),
                (
                    cec_core::pndr_wallet_s09_binding::RESTORED_OWNER_ROOT,
                    cec_core::pndr_wallet_s09_binding::RUN_ROOT,
                ),
                (
                    cec_core::pndr_wallet_s10_binding::RESTORED_OWNER_ROOT,
                    cec_core::pndr_wallet_s10_binding::RUN_ROOT,
                ),
            ]
            .into_iter()
            .any(|(destination, root)| {
                request.destination == Path::new(destination)
                    && request.coordinator == Path::new(root).join("p/c.sock")
            })
            || !matches!(
                request.archive_codec,
                crate::pndr_owner_runtime::ArchiveCodecSettings::DposI5LocalV1
            )
            || request.timeout_seconds == 0
            || request.timeout_seconds > 7200
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let master_scope = master.interaction_scope();
        let generation = master.configuration_generation();
        let protected = master.is_protected()?;
        let catalog_head = catalog_current.decision().head();
        let exact = serde_json::json!({
            "schema":"cec-s09-native-original-owner-restore-v1",
            "master":master_scope,"generation":generation,"protected":protected,
            "catalog_head":catalog_head,"operation":operation,"allocation":selected.allocation(),
            "owner":summary.owner,"association":summary.association,
            "native_context":summary.native_context,"original":hex::encode(summary.trust.original),
            "receive":summary.trust.receive_root,"change":summary.trust.change_root,
            "required_until":summary.trust.required_until,"transport":summary.trust.transport,
            "kit_digest":summary.kit_digest,"card_digest":summary.card_digest,
            "destination":request.destination,"coordinator":request.coordinator,
            "kit":request.kit.kit,"workspace":request.kit.workspace,
            "archive":[serde_json::json!(request.kit.worker.path),serde_json::json!(request.kit.worker.sha256)],
            "verifier":[serde_json::json!(request.archive_verifier.path),serde_json::json!(request.archive_verifier.sha256)],
            "envelope":[serde_json::json!(request.envelope_worker.path),serde_json::json!(request.envelope_worker.sha256)],
            "provider":[serde_json::json!(request.provider_worker.path),serde_json::json!(request.provider_worker.sha256)],
            "history":[serde_json::json!(request.history_helper.path),serde_json::json!(request.history_helper.sha256)],
            "genesis":request.engine_genesis,"clock":request.clock,"timeout_seconds":request.timeout_seconds,
        });
        let binding: Id = Sha256::digest(serde_json::to_vec(&exact).map_err(refused)?).into();
        let authority = InteractiveAuthority::new(
            master_scope,
            protected,
            Sha256::digest(generation.to_le_bytes()).into(),
        )
        .map_err(refused)?;
        authority
            .bind_configuration_check(master.configuration_check()?)
            .map_err(refused)?;
        let stamp = authority.authentication_stamp().map_err(refused)?;
        let session = authority.open_session_if(&stamp).map_err(refused)?;
        let approval = authority
            .preview_local(&session, LocalAction::Restore, &binding)
            .map_err(refused)?;
        Ok((
            Self {
                authority,
                master_scope,
                generation,
                protected,
            },
            session,
            OwnerRestoreAction {
                approval,
                binding,
                selected: Some(selected),
                operation,
                request: Some(request),
                catalog_head,
            },
        ))
    }
    fn check_action(
        &self,
        master: &ProtectedMasterRecovery,
        session: &Session,
        action: &OwnerRestoreAction,
        catalog_current: &catalog_authority::Current,
    ) -> Result<()> {
        self.authority.check_session(session).map_err(refused)?;
        self.authority
            .pending_sensitive_deadline(session, &action.approval)
            .map_err(refused)?;
        if master.interaction_scope() != self.master_scope
            || master.configuration_generation() != self.generation
            || master.is_protected()? != self.protected
            || catalog_current.decision().head() != action.catalog_head
            || action.request.is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        master.check_recovery_selection(
            action
                .selected
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?,
            catalog_current,
        )
    }
    /// The explicit native completion authenticates the current factor and
    /// consumes this exact Restore action before destination custody or FENCE.
    pub(crate) fn restore(
        &self,
        master: &mut ProtectedMasterRecovery,
        current: Credential<'_>,
        session: &Session,
        action: &mut OwnerRestoreAction,
        catalog_current: &catalog_authority::Current,
    ) -> Result<RecoveredOwner> {
        if !self.protected || matches!(current, Credential::Unprotected) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_action(master, session, action, catalog_current)
            .inspect_err(|error| {
                eprintln!("PNDR_RECOVERED_OWNER stage=NATIVE_ACTION class={error}")
            })?;
        master.authenticate(credential_again(&current))?;
        let approved = self
            .authority
            .approve_sensitive_authenticated(session, &action.approval)
            .map_err(refused)?;
        self.authority
            .consume_local(&approved, LocalAction::Restore, &action.binding)
            .map_err(refused)?;
        self.finish(master, current, session, action, catalog_current)
    }
    /// An intentionally unprotected master needs explicit confirmed consent;
    /// failed protected authentication cannot choose this route.
    pub(crate) fn confirm_unprotected_restore(
        &self,
        master: &mut ProtectedMasterRecovery,
        session: &Session,
        action: &mut OwnerRestoreAction,
        catalog_current: &catalog_authority::Current,
    ) -> Result<RecoveredOwner> {
        if self.protected {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_action(master, session, action, catalog_current)?;
        master.authenticate(Credential::Unprotected)?;
        let approved = self
            .authority
            .approve_sensitive_confirmed(session, &action.approval)
            .map_err(refused)?;
        self.authority
            .consume_local(&approved, LocalAction::Restore, &action.binding)
            .map_err(refused)?;
        self.finish(
            master,
            Credential::Unprotected,
            session,
            action,
            catalog_current,
        )
    }
    fn finish(
        &self,
        master: &mut ProtectedMasterRecovery,
        current: Credential<'_>,
        session: &Session,
        action: &mut OwnerRestoreAction,
        catalog_current: &catalog_authority::Current,
    ) -> Result<RecoveredOwner> {
        let selected = action.selected.take().ok_or(WalletError::RecoveryGuarded)?;
        let request = action.request.take().ok_or(WalletError::RecoveryGuarded)?;
        let transition = self
            .authority
            .begin_configuration_transition(session)
            .map_err(refused)?;
        let pending = master
            .prepare_owner(
                selected,
                &request.destination,
                action.operation,
                catalog_current,
                current,
            )
            .inspect_err(|error| {
                eprintln!("PNDR_RECOVERED_OWNER stage=PREPARE_CUSTODY class={error}")
            })?;
        // First-use preparation durably adds the exact original owner custody
        // to the master payload. Adopt its authenticated CURRENT only while the
        // original interactive generation is still live; OS revocation wins.
        self.authority
            .commit_configuration_transition(
                transition,
                Sha256::digest(master.configuration_generation().to_le_bytes()).into(),
                master.is_protected()?,
                master.configuration_check()?,
            )
            .map_err(refused)?;
        self.authority.check_session(session).map_err(refused)?;
        let owner = pending.restore(request)?;
        // An admitted durable recovery can finish after an OS event, but its
        // late result cannot become interactive custody for a revoked session.
        // Dropping the returned owner preserves the original on-disk outcome.
        self.authority
            .publish_session(session, || owner)
            .map_err(refused)
    }
}
impl Drop for NativeOwnerRestore {
    fn drop(&mut self) {
        self.authority.revoke();
    }
}

impl NativeRecoveredWallet {
    pub(crate) fn publish_start_policy(
        &self,
        session: &Session,
        action: &RecoveredStart,
    ) -> Result<crate::native_session::RecoveredPolicy> {
        self.selected(session)?;
        self.authority
            .check_session(&action.session)
            .map_err(refused)?;
        self.authority
            .pending_sensitive_deadline(session, &action.approval)
            .map_err(refused)?;
        self.authority
            .publish_session(session, || crate::native_session::RecoveredPolicy {
                paused: action.paused(),
                local_pause_was_not_restored: action.local_pause_was_not_restored(),
                pause_first: action.pause_first(),
            })
            .map_err(refused)
    }
    pub(crate) fn configure_runtime(
        &self,
        session: &Session,
        config: OwnerRuntimeConfig,
    ) -> Result<OwnerRuntimeConfig> {
        self.selected(session)?.configure_restored(config)
    }
    /// Trusted native host attaches its inherited lifecycle before any preview
    /// or dispatch; this handle never crosses the renderer boundary.
    pub(crate) fn lifecycle_authority(&self) -> Arc<InteractiveAuthority> {
        self.authority.clone()
    }
    /// The independent master was adopted from a checked current package. The
    /// caller must reauthenticate that destination's current Vault here.
    pub(crate) fn open(
        master: &ProtectedMasterRecovery,
        current: Credential<'_>,
        mut owner: RecoveredOwner,
    ) -> Result<(Self, Session)> {
        master.authenticate(current)?;
        master.check_owner_custody(owner.records(), owner.binding())?;
        owner.revoke_recovered_start();
        let protected = master.is_protected()?;
        let authority = InteractiveAuthority::new(
            master.interaction_scope(),
            protected,
            Sha256::digest(master.configuration_generation().to_le_bytes()).into(),
        )
        .map_err(refused)?;
        authority
            .bind_configuration_check(master.configuration_check()?)
            .map_err(refused)?;
        let stamp = authority.authentication_stamp().map_err(refused)?;
        let session = authority.open_session_if(&stamp).map_err(refused)?;
        Ok((
            Self {
                owner: Some(owner),
                authority,
                runtime: None,
                protected,
            },
            session,
        ))
    }
    fn selected(&self, session: &Session) -> Result<&RecoveredOwner> {
        self.authority.check_session(session).map_err(refused)?;
        self.owner.as_ref().ok_or(WalletError::RecoveryGuarded)
    }
    pub(crate) fn recovered_start_preview(
        &self,
        session: &Session,
        config: &OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        pause_first: bool,
        deadline: Instant,
    ) -> Result<RecoveredStart> {
        if self.runtime.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = self.selected(session)?;
        let mut current = selected.open_current(config, genesis.clone(), deadline)?;
        let checkpoint = crate::pndr_owner_backend::recovered_start_checkpoint(
            &mut current.wallet.store,
            &current.view,
            selected.contact_root(),
        )?;
        let (paused, generation) = crate::pndr_owner_backend::read_owner_policy(
            &mut current.wallet.store,
            genesis.ledger().context().network,
            genesis.ledger().genesis_hash(),
            selected.contact_root(),
        )?;
        let mut h = Sha256::new();
        h.update(b"CEC-S09-RECOVERED-START-v1\0");
        h.update(selected.binding());
        h.update(checkpoint);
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
                checkpoint,
            })
            .map_err(refused)
    }
    pub(crate) fn approve_recovered_start(
        &self,
        master: &ProtectedMasterRecovery,
        current: Credential<'_>,
        session: &Session,
        action: &RecoveredStart,
    ) -> Result<WireAuthorization> {
        if !self.protected || matches!(current, Credential::Unprotected) {
            return Err(WalletError::RecoveryGuarded);
        }
        let owner = self.selected(session)?;
        master.check_owner_custody(owner.records(), owner.binding())?;
        if !master.is_protected()? {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .pending_sensitive_deadline(session, &action.approval)
            .map_err(refused)?;
        master.authenticate(current)?;
        self.authority
            .approve_sensitive_authenticated(session, &action.approval)
            .map_err(refused)
    }
    /// Exact explicit consent for an intentionally unprotected destination.
    /// Failed protected authentication never falls back to this route.
    pub(crate) fn confirm_unprotected_recovered_start(
        &self,
        master: &ProtectedMasterRecovery,
        session: &Session,
        action: &RecoveredStart,
    ) -> Result<WireAuthorization> {
        if self.protected || master.is_protected()? {
            return Err(WalletError::RecoveryGuarded);
        }
        let owner = self.selected(session)?;
        master.check_owner_custody(owner.records(), owner.binding())?;
        self.authority
            .approve_sensitive_confirmed(session, &action.approval)
            .map_err(refused)
    }

    pub(crate) fn start_recovered(
        &mut self,
        session: &Session,
        action: RecoveredStart,
        authorization: &WireAuthorization,
        config: OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        deadline: Instant,
    ) -> Result<()> {
        if self.runtime.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .check_session(&action.session)
            .map_err(refused)?;
        let selected = self.selected(session)?;
        let mut current = selected
            .open_current(&config, genesis.clone(), deadline)
            .inspect_err(|error| {
                eprintln!("PNDR_RECOVERED_START stage=OPEN_CURRENT class={error}");
            })?;
        let network = genesis.ledger().context().network;
        let hash = genesis.ledger().genesis_hash();
        let contact = selected.contact_root();
        if crate::pndr_owner_backend::read_owner_policy(
            &mut current.wallet.store,
            network,
            hash,
            contact,
        )? != (action.paused, action.generation)
        {
            return Err(WalletError::JournalRollback);
        }
        if crate::pndr_owner_backend::recovered_start_checkpoint(
            &mut current.wallet.store,
            &current.view,
            contact,
        )? != action.checkpoint
        {
            return Err(WalletError::JournalRollback);
        }
        self.authority
            .consume_local(authorization, LocalAction::RecoveryStart, &action.binding)
            .inspect_err(|_| {
                eprintln!("PNDR_RECOVERED_START stage=CONSUME_START class=REFUSED");
            })
            .map_err(refused)?;
        if action.pause_first {
            crate::pndr_owner_backend::set_owner_paused(
                &mut current.wallet.store,
                network,
                hash,
                contact,
                action.generation,
                true,
            )?;
        }
        let checkpoint = if action.pause_first {
            crate::pndr_owner_backend::recovered_start_checkpoint(
                &mut current.wallet.store,
                &current.view,
                contact,
            )?
        } else {
            action.checkpoint
        };
        drop(current);
        let selected = self.owner.as_mut().ok_or(WalletError::RecoveryGuarded)?;
        selected.admit_recovered_start(StartAdmission { checkpoint });
        let handle =
            OwnerRuntimeHandle::start_protected(config, selected, deadline, self.authority.clone());
        // Permission is consumed for this single opening, never retained on the
        // custody adapter or restored from its encrypted selection descriptor.
        selected.revoke_recovered_start();
        let handle = handle
            .inspect_err(|error| {
                eprintln!("PNDR_RECOVERED_START stage=START_PROTECTED class={error}");
            })
            .map_err(refused)?;
        if self.authority.check_session(session).is_err() {
            let _ = handle.stop();
            return Err(WalletError::RecoveryGuarded);
        }
        self.runtime = Some(handle);
        Ok(())
    }
    /// Exercise the actual owning entrypoint with a forged native-admission
    /// checkpoint. Test-only: this must still fail before any actor is constructed.
    #[cfg(test)]
    pub(crate) fn test_backend_start_refused(
        &mut self,
        session: &Session,
        config: OwnerRuntimeConfig,
        deadline: Instant,
    ) -> Result<()> {
        self.selected(session)?;
        if self.runtime.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = self.owner.as_mut().ok_or(WalletError::RecoveryGuarded)?;
        selected.admit_recovered_start(StartAdmission {
            checkpoint: [0; 32],
        });
        let attempted =
            OwnerRuntimeHandle::start_protected(config, selected, deadline, self.authority.clone());
        selected.revoke_recovered_start();
        match attempted {
            Err(_) => Ok(()),
            Ok(handle) => {
                let _ = handle.stop();
                Err(WalletError::Artifact)
            }
        }
    }

    /// Ordinary exact commands use the same native classification and one-use
    /// grants as an original protected owner. Recovery Start stays separate.
    pub(crate) fn preview_command(
        &self,
        session: &Session,
        command: &TypedRuntimeCommand,
    ) -> Result<ActionPreview> {
        self.selected(session)?;
        if self.runtime.is_none() || classify(command) != ActionClass::Ordinary {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .preview_runtime(session, command)
            .map_err(refused)
    }
    pub(crate) fn approve(
        &self,
        session: &Session,
        preview: &ActionPreview,
    ) -> Result<WireAuthorization> {
        self.selected(session)?;
        if self.runtime.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .approve_ordinary(session, preview)
            .map_err(refused)
    }

    pub(crate) fn client(
        &self,
        session: &Session,
        socket: &Path,
        state: &Path,
    ) -> Result<RuntimeClient> {
        let selected = self.selected(session)?;
        if self.runtime.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        RuntimeClient::open_protected_managed(
            socket,
            state,
            selected.records().clone(),
            self.authority.clone(),
            session.clone(),
        )
        .map_err(refused)
    }
    pub(crate) fn lock(&mut self) -> Result<Option<OwnerRuntimeReport>> {
        self.authority.revoke();
        let result = self
            .runtime
            .take()
            .map(|r| r.stop().map_err(refused))
            .transpose();
        self.owner = None;
        result
    }
    pub(crate) fn close(mut self) -> Result<Option<OwnerRuntimeReport>> {
        self.lock()
    }
}
impl Drop for NativeRecoveredWallet {
    fn drop(&mut self) {
        let _ = self.lock();
    }
}
