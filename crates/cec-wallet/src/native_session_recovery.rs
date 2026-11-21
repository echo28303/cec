//! Exact native access to the retained original recovery material and restore.
//! This is existing-vault recovery. No master custody survives into a worker,
//! and completion never reuses an old session or automatically starts an owner.
use super::views::CapturedDestination;
use super::*;
use crate::pndr_owner_restore::OwnerRestoreRequest;
use crate::pndr_recovery_kit::{ArchiveWorkerPin, RecoveryFactor};
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};

const KIT_BYTES: usize = 3 * 1024 * 1024;

/// Exact selected saved-source and protected destination pair. No kit, factor,
/// credential, selected key or plaintext is exposed in the native projection.
pub struct RecoveryExportAction {
    session: Session,
    approval: ActionPreview,
    source: Id,
    binding: Id,
    kit: CapturedDestination,
    card: CapturedDestination,
}
impl RecoveryExportAction {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}

/// Owns the entire backend-selected original request. There are no setters and
/// no serialized grant/request format or financial-state reconstruction here.
pub struct RecoveryAction {
    session: Session,
    approval: ActionPreview,
    binding: Id,
    source: Id,
    owner: Id,
    request: OwnerRestoreRequest,
    card: PathBuf,
    destination: RestoreDestination,
    resume_existing: bool,
}
impl NativeWallet {
    pub fn recovery_export_destinations(
        &self,
        session: &Session,
        action: &RecoveryExportAction,
    ) -> Result<(PathBuf, PathBuf)> {
        self.authority
            .check_session(&action.session)
            .map_err(refused)?;
        self.authority
            .publish_session(session, || {
                (action.kit.path.clone(), action.card.path.clone())
            })
            .map_err(refused)
    }
    pub fn recovery_destination(
        &self,
        session: &Session,
        action: &RecoveryAction,
    ) -> Result<(PathBuf, bool)> {
        self.authority
            .check_session(&action.session)
            .map_err(refused)?;
        self.authority
            .publish_session(session, || {
                (action.request.destination.clone(), action.resume_existing)
            })
            .map_err(refused)
    }
}

struct RestoreDestination {
    path: PathBuf,
    expected_root: PathBuf,
    parent_device: u64,
    parent_inode: u64,
    existing: Option<(u64, u64)>,
}
impl RestoreDestination {
    fn capture(path: &Path, resume: bool, expected_root: &Path) -> Result<Self> {
        if !([
            cec_core::pndr_wallet_s01b_binding::RESTORED_OWNER_ROOT,
            cec_core::pndr_dpos_b06_binding::RESTORED_OWNER_ROOT,
        ]
        .into_iter()
        .any(|root| expected_root.as_os_str() == Path::new(root).as_os_str())
            || cec_core::pndr_dpos_s02_binding::run_for_restored(expected_root).is_some())
            || path.as_os_str() != expected_root.as_os_str()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let parent = path.parent().ok_or(WalletError::Permissions)?;
        setup::private_directory(parent)?;
        let metadata = std::fs::symlink_metadata(parent).map_err(|_| WalletError::Permissions)?;
        let existing = match std::fs::symlink_metadata(path) {
            Ok(m) if resume => {
                setup::private_directory(path)?;
                Some((m.dev(), m.ino()))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !resume => None,
            _ => return Err(WalletError::RecoveryGuarded),
        };
        Ok(Self {
            path: path.into(),
            expected_root: expected_root.into(),
            parent_device: metadata.dev(),
            parent_inode: metadata.ino(),
            existing,
        })
    }
    fn validate(&self) -> Result<()> {
        let actual = Self::capture(&self.path, self.existing.is_some(), &self.expected_root)?;
        if actual.parent_device != self.parent_device
            || actual.parent_inode != self.parent_inode
            || actual.existing != self.existing
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
}
/// Select a destination from the already checked native operating context.
/// This does not issue custody: fresh authentication still authenticates the
/// exact allocation/backend and saved kit before any restore worker or FENCE.
fn checked_restore_root(
    source_vault: &Path,
    binding: &AccountBinding,
    owner_request: &setup::CreateWallet,
    env: &setup::SetupEnvironment<'_>,
    request: &OwnerRestoreRequest,
) -> Result<PathBuf> {
    use cec_core::{pndr_dpos_b06_binding as b06, pndr_wallet_s01b_binding as s01b};
    let descriptor = env.genesis.ledger().descriptor();
    if descriptor.dpos_s02_candidate() {
        let permit = descriptor
            .local_pndr_authorization()
            .filter(|permit| {
                descriptor.network_admission_allowed() && permit.retained_live().is_some()
            })
            .ok_or(WalletError::RecoveryGuarded)?;
        let selected = cec_core::pndr_dpos_s02_binding::verify_manifest(permit.manifest())
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let run = cec_core::pndr_dpos_s02_binding::run_for_restored(&request.destination)
            .ok_or(WalletError::RecoveryGuarded)?;
        let owner = &selected.owners[0];
        if owner.owner_root.as_os_str() != owner_request.directory.as_os_str()
            || owner_request.directory.as_os_str() != source_vault.join("account").as_os_str()
            || owner.endpoint_root.as_os_str() != run.join("p").as_os_str()
            || request.coordinator.as_os_str() != owner.endpoint_root.join("c.sock").as_os_str()
            || request.engine_genesis != env.engine_genesis
            || !matches!(
                owner_request.transport,
                crate::pndr_recovery_kit::TransportMode::Off
            )
        {
            return Err(WalletError::RecoveryGuarded);
        }
        setup::protected_request_bytes(owner_request, env)?;
        check_b06_restore_context(
            binding,
            crate::wallet_accounts::AccountContext::from_setup(env),
            &request.kit.trust.original,
        )?;
        return Ok(request.destination.clone());
    }
    // B04 independently retained FullWallet factors use NativeOwnerRestore.
    // Its destination-owned authority cannot fall back to original-vault custody.
    if descriptor.dpos_b04_local()
        || owner_request.directory == Path::new(cec_core::pndr_dpos_b04_binding::OWNER_ROOT)
        || request.destination == Path::new(cec_core::pndr_dpos_b04_binding::RESTORED_OWNER_ROOT)
    {
        return Err(WalletError::RecoveryGuarded);
    }
    if descriptor.dpos_b06_local()
        || owner_request.directory.as_os_str() == Path::new(b06::OWNER_ROOT).as_os_str()
        || request.destination.as_os_str() == Path::new(b06::RESTORED_OWNER_ROOT).as_os_str()
    {
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        return Err(WalletError::RecoveryGuarded);
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            if !descriptor.dpos_b06_local()
                || !descriptor.network_admission_allowed()
                || descriptor.staking_config().map(|c| c.local_profile)
                    != Some(cec_ledger::staking::authority_continuity_profile())
                || owner_request.directory.as_os_str() != Path::new(b06::OWNER_ROOT).as_os_str()
                || owner_request.directory.as_os_str() != source_vault.join("account").as_os_str()
                || request.destination.as_os_str()
                    != Path::new(b06::RESTORED_OWNER_ROOT).as_os_str()
                || !matches!(
                    owner_request.transport,
                    crate::pndr_recovery_kit::TransportMode::Off
                )
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let permit = descriptor
                .local_pndr_authorization()
                .ok_or(WalletError::RecoveryGuarded)?;
            if permit.manifest()["schema_version"] != b06::AUTHORIZATION_SCHEMA {
                return Err(WalletError::RecoveryGuarded);
            }
            let selected = b06::verify(&permit.manifest()["pndr_binding"])
                .map_err(|_| WalletError::RecoveryGuarded)?;
            if selected.owners.len() != 1
                || selected.owners[0].owner_root.as_os_str() != owner_request.directory.as_os_str()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            setup::protected_request_bytes(owner_request, env)?;
            check_b06_restore_context(
                binding,
                crate::wallet_accounts::AccountContext::from_setup(env),
                &request.kit.trust.original,
            )?;
            return Ok(PathBuf::from(b06::RESTORED_OWNER_ROOT));
        }
    }
    Ok(PathBuf::from(s01b::RESTORED_OWNER_ROOT))
}
fn check_b06_restore_context(
    binding: &AccountBinding,
    expected: crate::wallet_accounts::AccountContext,
    original: &[u8; 160],
) -> Result<()> {
    let context: Vec<u8> = [
        expected.network,
        expected.configuration,
        expected.profile,
        expected.genesis,
    ]
    .concat();
    if binding.context != expected
        || binding.backend.version == 0
        || binding.backend.genesis != expected.genesis
        || binding.backend.configuration != expected.configuration
        || binding.backend.profile != expected.profile
        || original[..128] != context
        || original[128..] == [0; 32]
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}
fn path_hash(hash: &mut Sha256, path: &Path) {
    let bytes = path.as_os_str().as_bytes();
    hash.update((bytes.len() as u64).to_le_bytes());
    hash.update(bytes);
}
fn destination_hash(hash: &mut Sha256, destination: &CapturedDestination) -> Result<()> {
    destination.validate()?;
    path_hash(hash, &destination.path);
    let metadata =
        std::fs::symlink_metadata(destination.path.parent().ok_or(WalletError::Permissions)?)
            .map_err(|_| WalletError::Permissions)?;
    hash.update(metadata.dev().to_le_bytes());
    hash.update(metadata.ino().to_le_bytes());
    Ok(())
}
fn export_binding(source: Id, kit: &CapturedDestination, card: &CapturedDestination) -> Result<Id> {
    let mut hash = Sha256::new();
    hash.update(b"CEC-S02-EXACT-RECOVERY-EXPORT-v1");
    hash.update(source);
    destination_hash(&mut hash, kit)?;
    destination_hash(&mut hash, card)?;
    Ok(hash.finalize().into())
}
fn owner_binding(
    binding: &AccountBinding,
    request: &setup::CreateWallet,
    env: &setup::SetupEnvironment<'_>,
    generation: u64,
) -> Result<Id> {
    let mut hash = Sha256::new();
    hash.update(b"CEC-S02-RESTORE-OWNER-v1");
    hash.update(setup::protected_request_bytes(request, env)?);
    hash.update(generation.to_le_bytes());
    for id in [
        binding.backend.opaque_id,
        binding.backend.genesis,
        binding.backend.configuration,
        binding.backend.profile,
        binding.context.network,
        binding.context.configuration,
        binding.context.profile,
        binding.context.genesis,
    ] {
        hash.update(id);
    }
    hash.update(binding.backend.version.to_le_bytes());
    Ok(hash.finalize().into())
}
fn source_binding(
    request: &OwnerRestoreRequest,
    card: &Path,
    owner_directory: &Path,
) -> Result<Id> {
    let mut hash = Sha256::new();
    hash.update(b"CEC-S02-RESTORE-ORIGINAL-SOURCES-v1");
    for (path, maximum) in [
        (
            request.kit.kit.as_path(),
            KIT_BYTES + crate::protected_records::OVERHEAD,
        ),
        (card, 233 + crate::protected_records::OVERHEAD),
    ] {
        // Only selected-owner source candidates are read; these opaque digests
        // are never a file getter and are revalidated against saved selection.
        if !path.starts_with(owner_directory) {
            return Err(WalletError::RecoveryGuarded);
        }
        setup::private_directory(path.parent().ok_or(WalletError::Permissions)?)?;
        let bytes = Zeroizing::new(crate::secret_store::read_private(path, maximum)?);
        path_hash(&mut hash, path);
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(bytes.as_slice());
    }
    Ok(hash.finalize().into())
}
fn pin_hash(hash: &mut Sha256, pin: &ArchiveWorkerPin) {
    path_hash(hash, &pin.path);
    hash.update(pin.sha256);
}
fn restore_binding(
    request: &OwnerRestoreRequest,
    card: &Path,
    owner: Id,
    source: Id,
    destination: &RestoreDestination,
    resume: bool,
) -> Result<Id> {
    if !matches!(request.kit.factor, RecoveryFactor::SoftwareRecoveryKitV1) {
        return Err(WalletError::RecoveryGuarded);
    }
    let mut hash = Sha256::new();
    hash.update(b"CEC-S02-EXACT-ORIGINAL-RESTORE-v1");
    hash.update(owner);
    hash.update(source);
    let trust = &request.kit.trust;
    hash.update(trust.original);
    hash.update(trust.receive_root);
    hash.update(trust.change_root);
    hash.update(trust.required_until.to_le_bytes());
    hash.update([match trust.transport {
        crate::pndr_recovery_kit::TransportMode::Off => 0,
        crate::pndr_recovery_kit::TransportMode::Tor => 1,
    }]);
    for path in [
        request.kit.kit.as_path(),
        request.kit.workspace.as_path(),
        request.destination.as_path(),
        request.coordinator.as_path(),
        request.engine_genesis.as_path(),
        request.clock.as_path(),
        card,
    ] {
        path_hash(&mut hash, path);
    }
    for pin in [
        &request.kit.worker,
        &request.archive_verifier,
        &request.envelope_worker,
        &request.provider_worker,
        &request.history_helper,
    ] {
        pin_hash(&mut hash, pin);
    }
    hash.update([match request.archive_codec {
        crate::pndr_owner_runtime::ArchiveCodecSettings::S28LocalV1 => 0,
        crate::pndr_owner_runtime::ArchiveCodecSettings::DposI5LocalV1 => 1,
    }]);
    hash.update(request.timeout_seconds.to_le_bytes());
    hash.update([u8::from(resume)]);
    path_hash(&mut hash, &destination.expected_root);
    hash.update(destination.parent_device.to_le_bytes());
    hash.update(destination.parent_inode.to_le_bytes());
    hash.update([u8::from(destination.existing.is_some())]);
    if let Some((device, inode)) = destination.existing {
        hash.update(device.to_le_bytes());
        hash.update(inode.to_le_bytes());
    }
    Ok(hash.finalize().into())
}

impl NativeWallet {
    /// Fresh native authentication opens only a recovery interaction. Selected
    /// operational custody is issued later, after the exact Restore admission.
    pub(crate) fn open_recovery(
        directory: &Path,
        vault_id: Id,
        current: Credential<'_>,
    ) -> Result<(Self, Session)> {
        let (mut wallet, session) = Self::open_methods(directory, vault_id, current)?;
        wallet.recovery_only = true;
        Ok((wallet, session))
    }
    /// Exact original Bob service bootstrap from its authenticated protected
    /// saved kit. No standalone kit/card, source key, or new writer is exported.
    #[allow(clippy::too_many_arguments)]
    pub fn materialize_original_services(
        &self,
        session: &Session,
        current: Credential<'_>,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        expected: &crate::pndr_recovery_kit::ExpectedKitAccount,
    ) -> Result<crate::pndr_recovery_kit::OriginalServiceInputs> {
        self.authority.check_session(session).map_err(refused)?;
        if !self.protected
            || self.recovered
            || self.recovery_only
            || self.runtime.is_some()
            || matches!(current, Credential::Unprotected)
            || request.directory.as_os_str()
                != Path::new(cec_core::pndr_dpos_b04_binding::RECIPIENT_ROOT).as_os_str()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        crate::pndr_recovery_kit::check_b04_service_context(
            &env.genesis,
            expected,
            "q",
            &env.archive_worker,
        )?;
        let original = self.selected(session)?;
        if original.directory() != request.directory
            || original.expected_kit_account()? != *expected
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let source = original.saved_recovery_binding()?;
        let mut digest = Sha256::new();
        digest.update(b"CEC-B04-ORIGINAL-RECIPIENT-SERVICES-v1\0");
        digest.update(owner_binding(
            binding,
            request,
            env,
            self.configuration_generation,
        )?);
        digest.update(source);
        digest.update(expected.owner);
        digest.update(expected.association);
        let exact: Id = digest.finalize().into();
        let preview = self
            .authority
            .preview_local(session, LocalAction::RecoveryExport, &exact)
            .map_err(refused)?;
        let setup =
            ProtectedSetup::open(&self.directory, self.vault_id, borrow_credential(&current))?;
        if setup.generation() != self.configuration_generation || !setup.is_protected()? {
            return Err(WalletError::JournalRollback);
        }
        let selected = setup.selected_owner(borrow_credential(&current), binding, request, env)?;
        if selected.saved_recovery_binding()? != source
            || selected.expected_kit_account()? != *expected
        {
            return Err(WalletError::RecoveryGuarded);
        }
        drop(setup);
        let approval = self
            .authority
            .approve_sensitive_authenticated(session, &preview)
            .map_err(refused)?;
        self.authority
            .consume_local(&approval, LocalAction::RecoveryExport, &exact)
            .map_err(refused)?;
        let inputs = selected.materialize_b04_original_services(
            &env.genesis,
            expected,
            &env.archive_worker,
        )?;
        if selected.saved_recovery_binding()? != source {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority.check_session(session).map_err(refused)?;
        Ok(inputs)
    }

    pub fn recovery_export_preview(
        &self,
        session: &Session,
        kit: &Path,
        card: &Path,
    ) -> Result<RecoveryExportAction> {
        let selected = self.selected(session)?;
        if kit == card
            || !kit.starts_with(selected.directory())
            || !card.starts_with(selected.directory())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let kit = CapturedDestination::capture(kit)?;
        let card = CapturedDestination::capture(card)?;
        let source = selected.saved_recovery_binding()?;
        let binding = export_binding(source, &kit, &card)?;
        let approval = self
            .authority
            .preview_local(session, LocalAction::RecoveryExport, &binding)
            .map_err(refused)?;
        self.authority
            .publish_session(session, || RecoveryExportAction {
                session: session.clone(),
                approval,
                source,
                binding,
                kit,
                card,
            })
            .map_err(refused)
    }
    /// Exact already admitted encrypted outputs may finish to these two captured
    /// destinations after lock. Failure retains partial protected files safely.
    pub fn export_recovery(
        &self,
        session: &Session,
        action: RecoveryExportAction,
        authorization: &WireAuthorization,
    ) -> Result<()> {
        self.authority
            .check_session(&action.session)
            .map_err(refused)?;
        let selected = self.selected(session)?;
        if selected.saved_recovery_binding()? != action.source
            || export_binding(action.source, &action.kit, &action.card)? != action.binding
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .consume_local(authorization, LocalAction::RecoveryExport, &action.binding)
            .map_err(refused)?;
        selected.export_saved_recovery(action.source, &action.kit.path, &action.card.path, |path| {
            if path == action.kit.path {
                action.kit.validate()
            } else if path == action.card.path {
                action.card.validate()
            } else {
                Err(WalletError::RecoveryGuarded)
            }
        })
    }
    #[allow(clippy::too_many_arguments)]
    pub fn recovery_preview(
        &self,
        session: &Session,
        binding: &AccountBinding,
        owner_request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        request: OwnerRestoreRequest,
        card: &Path,
        resume_existing: bool,
    ) -> Result<RecoveryAction> {
        self.authority.check_session(session).map_err(refused)?;
        if !self.recovery_only || self.runtime.is_some() || self.selected.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let expected_root =
            checked_restore_root(&self.directory, binding, owner_request, env, &request)?;
        let destination =
            RestoreDestination::capture(&request.destination, resume_existing, &expected_root)?;
        let owner = owner_binding(binding, owner_request, env, self.configuration_generation)?;
        let source = source_binding(&request, card, &owner_request.directory)?;
        let exact = restore_binding(&request, card, owner, source, &destination, resume_existing)?;
        let approval = self
            .authority
            .preview_local(session, LocalAction::Restore, &exact)
            .map_err(refused)?;
        self.authority
            .publish_session(session, || RecoveryAction {
                session: session.clone(),
                approval,
                binding: exact,
                owner,
                source,
                request,
                card: card.into(),
                destination,
                resume_existing,
            })
            .map_err(refused)
    }
    /// One fresh enrolled-method ceremony admits only this complete original.
    /// The source vault is required; it is dropped before any restore worker.
    /// Completion and failure both revoke the old interactive generation.
    #[allow(clippy::too_many_arguments)]
    pub fn restore(
        &mut self,
        session: &Session,
        action: RecoveryAction,
        current: Credential<'_>,
        binding: &AccountBinding,
        owner_request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<()> {
        self.authority
            .check_session(&action.session)
            .map_err(refused)?;
        self.authority.check_session(session).map_err(refused)?;
        if !self.recovery_only
            || self.runtime.is_some()
            || self.selected.is_some()
            || owner_binding(binding, owner_request, env, self.configuration_generation)?
                != action.owner
            || source_binding(&action.request, &action.card, &owner_request.directory)?
                != action.source
            || restore_binding(
                &action.request,
                &action.card,
                action.owner,
                action.source,
                &action.destination,
                action.resume_existing,
            )? != action.binding
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if checked_restore_root(
            &self.directory,
            binding,
            owner_request,
            env,
            &action.request,
        )?
        .as_os_str()
            != action.destination.expected_root.as_os_str()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        action.destination.validate()?;
        let mut setup =
            ProtectedSetup::open(&self.directory, self.vault_id, borrow_credential(&current))?;
        if setup.generation() != self.configuration_generation
            || setup.is_protected()? != self.protected
        {
            return Err(WalletError::JournalRollback);
        }
        // Fresh factor work ran outside the native gate. Recheck both source
        // bytes and the captured destination before consuming exact authority.
        action.destination.validate()?;
        if source_binding(&action.request, &action.card, &owner_request.directory)? != action.source
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let authorization = self
            .authority
            .approve_sensitive_authenticated(session, &action.approval)
            .map_err(refused)?;
        self.authority
            .consume_local(&authorization, LocalAction::Restore, &action.binding)
            .map_err(refused)?;
        let result = (|| {
            let selected = setup.recovery_custody_for_action(
                borrow_credential(&current),
                binding,
                owner_request,
                env,
            )?;
            selected.check_native_recovery_request(&action.request, &action.card)?;
            let records = setup.prepare_restore_records(
                current,
                binding,
                owner_request,
                env,
                &action.request.destination,
            )?;
            drop(setup);
            // The unchanged engine preserves its source checks, FENCE, exact
            // histories, durable locks and ordinary reopen. No session token is
            // passed as standing job authority or restored from its report.
            let trust = action.request.kit.trust.clone();
            let restored = selected.restore(
                action.request,
                &trust,
                &action.card,
                records,
                action.resume_existing,
            )?;
            drop(restored);
            Ok(())
        })();
        self.authority.revoke();
        self.views.clear();
        self.selected = None;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> OwnerRestoreRequest {
        let pin = || ArchiveWorkerPin {
            path: "/owned/pinned-worker".into(),
            sha256: [14; 32],
        };
        OwnerRestoreRequest {
            kit: crate::pndr_recovery_kit::KitCheckRequest {
                trust: crate::pndr_recovery_kit::KitTrust {
                    original: [10; 160],
                    receive_root: [11; 32],
                    change_root: [12; 32],
                    required_until: 1000,
                    transport: crate::pndr_recovery_kit::TransportMode::Off,
                },
                factor: RecoveryFactor::SoftwareRecoveryKitV1,
                kit: "/owned/saved/original-kit.cec".into(),
                worker: pin(),
                workspace: "/owned/unused".into(),
            },
            destination: cec_core::pndr_wallet_s01b_binding::RESTORED_OWNER_ROOT.into(),
            coordinator: "/owned/coordinator.sock".into(),
            archive_verifier: pin(),
            envelope_worker: pin(),
            provider_worker: pin(),
            history_helper: pin(),
            engine_genesis: "/owned/genesis.json".into(),
            clock: "/owned/clock".into(),
            archive_codec: crate::pndr_owner_runtime::ArchiveCodecSettings::DposI5LocalV1,
            timeout_seconds: 900,
        }
    }
    #[test]
    fn restore_destination_capture_refuses_crossed_or_nonexact_roots_before_filesystem_access() {
        let s01b = Path::new(cec_core::pndr_wallet_s01b_binding::RESTORED_OWNER_ROOT);
        let b06 = Path::new(cec_core::pndr_dpos_b06_binding::RESTORED_OWNER_ROOT);
        for (path, expected) in [
            (s01b, b06),
            (b06, s01b),
            (Path::new("/foreign/account"), b06),
            (Path::new("/foreign/account"), Path::new("/foreign/account")),
        ] {
            assert!(RestoreDestination::capture(path, false, expected).is_err());
        }
        for root in [s01b, b06] {
            let nonexact = PathBuf::from(format!("{}/.", root.display()));
            assert!(RestoreDestination::capture(&nonexact, false, root).is_err());
        }
        let captured = RestoreDestination {
            path: b06.into(),
            expected_root: s01b.into(),
            parent_device: 1,
            parent_inode: 2,
            existing: None,
        };
        assert!(captured.validate().is_err());
    }

    #[test]
    fn b06_restore_selection_context_refuses_crossed_backend_or_original() {
        let expected = crate::wallet_accounts::AccountContext {
            network: [1; 32],
            configuration: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
        };
        let mut binding = AccountBinding {
            context: expected,
            backend: cec_wallet_catalog::BackendReference {
                opaque_id: [5; 32],
                version: 1,
                configuration: expected.configuration,
                profile: expected.profile,
                genesis: expected.genesis,
            },
        };
        let mut original = [9; 160];
        original[..128].copy_from_slice(
            &[
                expected.network,
                expected.configuration,
                expected.profile,
                expected.genesis,
            ]
            .concat(),
        );
        assert!(check_b06_restore_context(&binding, expected, &original).is_ok());
        binding.context.network[0] ^= 1;
        assert!(check_b06_restore_context(&binding, expected, &original).is_err());
        binding.context = expected;
        for field in [0, 1, 2, 3] {
            let saved = binding.backend.clone();
            match field {
                0 => binding.backend.genesis[0] ^= 1,
                1 => binding.backend.configuration[0] ^= 1,
                2 => binding.backend.profile[0] ^= 1,
                _ => binding.backend.version = 0,
            }
            assert!(check_b06_restore_context(&binding, expected, &original).is_err());
            binding.backend = saved;
        }
        let mut crossed = original;
        crossed[64] ^= 1;
        assert!(check_b06_restore_context(&binding, expected, &crossed).is_err());
        crossed = original;
        crossed[128..].fill(0);
        assert!(check_b06_restore_context(&binding, expected, &crossed).is_err());
    }

    #[test]
    fn exact_restore_approval_binds_original_workers_budget_and_destination() {
        let mut request = request();
        let card = Path::new("/owned/saved/original-card.cec");
        let mut destination = RestoreDestination {
            path: request.destination.clone(),
            expected_root: cec_core::pndr_wallet_s01b_binding::RESTORED_OWNER_ROOT.into(),
            parent_device: 8,
            parent_inode: 9,
            existing: None,
        };
        let digest = |request: &OwnerRestoreRequest, destination: &RestoreDestination| {
            restore_binding(request, card, [21; 32], [22; 32], destination, false).unwrap()
        };
        let original = digest(&request, &destination);
        destination.expected_root = cec_core::pndr_dpos_b06_binding::RESTORED_OWNER_ROOT.into();
        assert_ne!(original, digest(&request, &destination));
        destination.expected_root = cec_core::pndr_wallet_s01b_binding::RESTORED_OWNER_ROOT.into();
        assert_eq!(original, digest(&request, &destination));
        request.provider_worker.sha256[0] ^= 1;
        assert_ne!(original, digest(&request, &destination));
        request.provider_worker.sha256[0] ^= 1;
        request.kit.trust.required_until += 1;
        assert_ne!(original, digest(&request, &destination));
        request.kit.trust.required_until -= 1;
        request.timeout_seconds += 1;
        assert_ne!(original, digest(&request, &destination));
        request.timeout_seconds -= 1;
        destination.parent_inode += 1;
        assert_ne!(original, digest(&request, &destination));
        destination.parent_inode -= 1;
        assert_eq!(original, digest(&request, &destination));
        let authority = InteractiveAuthority::new([31; 32], true, [32; 32]).unwrap();
        let stamp = authority.authentication_stamp().unwrap();
        let session = authority.open_session_if(&stamp).unwrap();
        let preview = authority
            .preview_local(&session, LocalAction::Restore, &original)
            .unwrap();
        let grant = authority
            .approve_sensitive_authenticated(&session, &preview)
            .unwrap();
        request.coordinator = "/owned/replacement.sock".into();
        assert!(
            authority
                .consume_local(
                    &grant,
                    LocalAction::Restore,
                    &digest(&request, &destination)
                )
                .is_err()
        );
        // A mismatching consumption burns the one-use grant; it cannot be
        // refreshed into original or recovered-owner Start authorization.
        assert!(
            authority
                .consume_local(&grant, LocalAction::Restore, &original)
                .is_err()
        );
        assert!(
            authority
                .consume_local(&grant, LocalAction::RecoveryStart, &original)
                .is_err()
        );
    }
    #[test]
    fn recovery_preview_rejects_nonsoftware_factor_and_foreign_source() {
        let mut request = request();
        let destination = RestoreDestination {
            path: request.destination.clone(),
            expected_root: cec_core::pndr_wallet_s01b_binding::RESTORED_OWNER_ROOT.into(),
            parent_device: 8,
            parent_inode: 9,
            existing: None,
        };
        request.kit.factor = RecoveryFactor::LoginOnly;
        assert!(
            restore_binding(
                &request,
                Path::new("/owned/card"),
                [1; 32],
                [2; 32],
                &destination,
                false
            )
            .is_err()
        );
        assert!(
            source_binding(
                &request,
                Path::new("/foreign/private/card"),
                Path::new("/different-selected-owner")
            )
            .is_err()
        );
    }
}
