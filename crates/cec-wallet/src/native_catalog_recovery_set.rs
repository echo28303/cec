//! Exact full-set export admission. The source retains one encrypted plan and
//! candidate; a package-only grant never exports the independent companion key.
use super::*;
use crate::{
    native_hardware::{
        DeviceHint, HardwareDescriptor, RecoverySetHardwareDescriptor, RecoverySetHardwareMaterial,
        RecoverySetHardwareWorker,
    },
    wallet_recovery_package::ValidatedMasterMaterial,
    wallet_recovery_set::{
        ComponentIdentity, MAX_COMPANION_BYTES, MAX_ENVELOPE_BYTES, RecoverySetCandidate,
        RecoverySetEnvelope, RecoverySetExpectation, VerifiedRecoverySet,
    },
};
use age::{secrecy::ExposeSecret, x25519};
use std::{os::unix::fs::MetadataExt, time::Instant};
use zeroize::Zeroize;

const PLAN_MAX: usize = 32 * 1024;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FrozenSet {
    version: u16,
    generation: u64,
    head: Id,
    expected: RecoverySetExpectation,
    header: Vec<u8>,
    identity: String,
    package: PathBuf,
    companion: PathBuf,
    opening: PathBuf,
    parent_device: u64,
    parent_inode: u64,
    operation: Id,
}
impl Drop for FrozenSet {
    fn drop(&mut self) {
        self.identity.zeroize();
    }
}
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}
impl FrozenSet {
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(refused)?);
        require(bytes.len() <= PLAN_MAX)?;
        Ok(bytes)
    }
    fn binding(&self) -> Result<Id> {
        Ok(a::identity(
            b"native-complete-hardware-recovery-set-v1",
            &self.encode()?,
        ))
    }
    fn parent(&self) -> Result<&Path> {
        self.opening.parent().ok_or(WalletError::Permissions)
    }
    fn check_paths(&self) -> Result<()> {
        require(
            self.version == 1
                && self.operation != [0; 32]
                && self.package != self.companion
                && self.package != self.opening
                && self.companion != self.opening,
        )?;
        let parent = self.parent()?;
        crate::pndr_owner_setup::private_directory(parent)?;
        require(std::fs::canonicalize(parent).map_err(refused)? == parent)?;
        for path in [&self.package, &self.companion, &self.opening] {
            require(
                path.is_absolute()
                    && path.parent() == Some(parent)
                    && path.file_name().is_some()
                    && path.as_os_str().as_encoded_bytes().len() <= 4096,
            )?;
        }
        let meta = std::fs::symlink_metadata(parent).map_err(refused)?;
        require((meta.dev(), meta.ino()) == (self.parent_device, self.parent_inode))
    }
    fn envelope(&self) -> Result<RecoverySetEnvelope> {
        RecoverySetEnvelope::decode(&self.header, &self.expected)
    }
    fn components(&self) -> Result<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>)> {
        self.check_paths()?;
        let package = files::read(
            &self.package,
            crate::wallet_recovery_package::MAX_CIPHERTEXT,
        )?;
        let companion = files::read(&self.companion, MAX_COMPANION_BYTES)?;
        require(
            ComponentIdentity::of(&package) == self.expected.package
                && ComponentIdentity::of(&companion) == self.expected.companion,
        )?;
        Ok((package, companion))
    }
    fn retained_paths(&self) -> Result<(PathBuf, PathBuf, PathBuf)> {
        let stem = format!("complete-recovery-{}", hex::encode(self.expected.set_id));
        let parent = self.parent()?;
        Ok((
            parent.join(format!("{stem}.plan")),
            parent.join(format!("{stem}.candidate")),
            parent.join(format!("{stem}.seal-attempt")),
        ))
    }
}

/// Native-owned preview. Secret opening material is never projected to a renderer.
pub struct HardwareRecoverySetAction {
    approval: ActionPreview,
    session: Session,
    binding: Id,
    plan: FrozenSet,
}
impl HardwareRecoverySetAction {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
    pub fn expectation(&self) -> &RecoverySetExpectation {
        &self.plan.expected
    }
}

fn retained_read(key: &SelectedRecordKey, path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    let encrypted = files::read(path, max + crate::protected_records::OVERHEAD)?;
    key.open(path, RecordPurpose::RecoveryArtifact, &encrypted, max)
        .map_err(refused)
}
fn retain(key: &SelectedRecordKey, path: &Path, raw: &[u8], max: usize) -> Result<()> {
    if files::exists(path)? {
        require(retained_read(key, path, max)?.as_slice() == raw)?;
        return files::resync(
            path,
            &files::read(path, max + crate::protected_records::OVERHEAD)?,
        );
    }
    let encrypted = key
        .seal(path, RecordPurpose::RecoveryArtifact, raw, max)
        .map_err(refused)?;
    files::publish_new(path, &encrypted)?;
    require(retained_read(key, path, max)?.as_slice() == raw)
}
pub(super) fn wait_native<T: Send + 'static>(
    worker: crate::native_hardware::OwnedWorker<T>,
    check: &dyn Fn() -> Result<()>,
) -> Result<T> {
    loop {
        if let Err(error) = check() {
            worker.cancel();
            let _ = worker.join();
            return Err(error);
        }
        if worker.is_finished() {
            let material = worker.join()?;
            check()?;
            return Ok(material);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}
fn wait_material(
    worker: RecoverySetHardwareWorker,
    check: &dyn Fn() -> Result<()>,
) -> Result<RecoverySetHardwareMaterial> {
    wait_native(worker, check)
}

impl NativeCatalog {
    fn check_set_plan(&self, session: &Session, plan: &FrozenSet) -> Result<()> {
        self.gate.check_session(session).map_err(refused)?;
        require(!self.closed.load(Ordering::Acquire) && !self.poisoned)?;
        let enrollment = self.e()?;
        require(
            plan.generation == self.custody.generation()
                && plan.expected.enrollment == enrollment.identity().map_err(refused)?
                && plan.expected.root_binding == enrollment.root
                && crate::wallet_recovery_package::master_scope_binding(plan.expected.scope)
                    == enrollment.scope,
        )?;
        plan.components()?;
        plan.envelope()?;
        Ok(())
    }
    fn set_action(&self, session: &Session, plan: FrozenSet) -> Result<HardwareRecoverySetAction> {
        self.check_set_plan(session, &plan)?;
        let binding = plan.binding()?;
        let approval = self
            .gate
            .preview_local(session, LocalAction::RecoveryExport, &binding)
            .map_err(refused)?;
        Ok(HardwareRecoverySetAction {
            approval,
            session: session.clone(),
            binding,
            plan,
        })
    }
    /// The already saved FullWallet and companion are authenticated against the
    /// source's own enrollment. The resulting new preview explicitly adds the
    /// companion opening identity to the exported recovery authority.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_hardware_recovery_set(
        &self,
        session: &Session,
        current: Credential<'_>,
        set_id: Id,
        slot: [u8; 16],
        hardware: &HardwareDescriptor,
        package: &Path,
        companion: &Path,
        opening: &Path,
        identity: x25519::Identity,
        inactive: crate::wallet_recovery_package::portable::InactiveImport,
    ) -> Result<HardwareRecoverySetAction> {
        self.gate.check_session(session).map_err(refused)?;
        self.custody.authenticate(&current)?;
        require(self.journal.pending.is_none() && self.journal.recovery.is_some())?;
        let package_bytes = files::read(package, crate::wallet_recovery_package::MAX_CIPHERTEXT)?;
        require(inactive.ciphertext_digest() == ComponentIdentity::of(&package_bytes).sha256)?;
        let material = inactive.into_validated_master()?;
        let enrollment = self.e()?;
        require(material.lineage()? == enrollment.root)?;
        let captured =
            crate::protected_master_recovery::open_companion(companion, &identity, &material)?;
        require(
            captured.enrollment == self.journal.enrollment
                && captured.recovery_secret == self.journal.recovery,
        )?;
        let observed = self.current()?;
        observed
            .authorize_writer(self.signer().verifying_key().to_bytes())
            .map_err(refused)?;
        let parent = opening.parent().ok_or(WalletError::Permissions)?;
        crate::pndr_owner_setup::private_directory(parent)?;
        require(!opening.starts_with(&self.directory) && !files::exists(opening)?)?;
        let metadata = std::fs::symlink_metadata(parent).map_err(refused)?;
        let companion_bytes = files::read(companion, MAX_COMPANION_BYTES)?;
        let expected = RecoverySetExpectation {
            set_id,
            root_binding: enrollment.root,
            enrollment: enrollment.identity().map_err(refused)?,
            scope: material.package().summary().catalog.scope,
            package: ComponentIdentity::of(&package_bytes),
            companion: ComponentIdentity::of(&companion_bytes),
            companion_recipient: RecoverySetExpectation::recipient_commitment(
                &identity.to_public(),
            ),
        };
        let descriptor = RecoverySetHardwareDescriptor::reuse(hardware, set_id, slot)?;
        let envelope = RecoverySetEnvelope::prepare(&expected, &descriptor)?;
        let plan = FrozenSet {
            version: 1,
            generation: self.custody.generation(),
            head: observed.decision().head(),
            expected,
            header: envelope.encode(),
            identity: identity.to_string().expose_secret().to_owned(),
            package: package.into(),
            companion: companion.into(),
            opening: opening.into(),
            parent_device: metadata.dev(),
            parent_inode: metadata.ino(),
            operation: random()?,
        };
        drop(identity);
        plan.check_paths()?;
        let key = self
            .key
            .portable_continuation(set_id, parent)
            .map_err(refused)?;
        let (pending, _, _) = plan.retained_paths()?;
        // A changed preparation never replaces an existing exact plan.
        retain(&key, &pending, &plan.encode()?, PLAN_MAX)?;
        self.set_action(session, plan)
    }
    /// Re-admit the saved original after interruption. Expected trust comes from
    /// the original independent capture, never from a candidate header.
    pub fn resume_hardware_recovery_set(
        &self,
        session: &Session,
        current: Credential<'_>,
        opening: &Path,
        expected: &RecoverySetExpectation,
    ) -> Result<HardwareRecoverySetAction> {
        self.gate.check_session(session).map_err(refused)?;
        self.custody.authenticate(&current)?;
        let parent = opening.parent().ok_or(WalletError::Permissions)?;
        let key = self
            .key
            .portable_continuation(expected.set_id, parent)
            .map_err(refused)?;
        let path = parent.join(format!(
            "complete-recovery-{}.plan",
            hex::encode(expected.set_id)
        ));
        let raw = retained_read(&key, &path, PLAN_MAX)?;
        let plan: FrozenSet = serde_json::from_slice(&raw).map_err(refused)?;
        require(plan.opening == opening && &plan.expected == expected)?;
        self.set_action(session, plan)
    }
    /// Exact sensitive admission, initial assertion, retained ciphertext, then a
    /// separate assertion after all initial opening secrets have been dropped.
    pub fn export_hardware_recovery_set(
        &self,
        session: &Session,
        action: HardwareRecoverySetAction,
        current: Credential<'_>,
        hint: DeviceHint,
    ) -> Result<VerifiedRecoverySet> {
        self.gate.check_session(&action.session).map_err(refused)?;
        self.check_set_plan(session, &action.plan)?;
        require(action.plan.binding()? == action.binding)?;
        let deadline = self
            .gate
            .pending_sensitive_deadline(session, &action.approval)
            .map_err(refused)?;
        let observed = self.current()?;
        require(observed.decision().head() == action.plan.head)?;
        self.sensitive(
            session,
            &action.approval,
            LocalAction::RecoveryExport,
            action.binding,
            &current,
            false,
        )?;
        drop(current);
        let key = self
            .key
            .portable_continuation(action.plan.expected.set_id, action.plan.parent()?)
            .map_err(refused)?;
        let (pending, retained, attempted) = action.plan.retained_paths()?;
        require(
            retained_read(&key, &pending, PLAN_MAX)?.as_slice() == action.plan.encode()?.as_slice(),
        )?;
        let (package, companion) = action.plan.components()?;
        let envelope = action.plan.envelope()?;
        let check = || {
            require(Instant::now() < deadline && !self.closed.load(Ordering::Acquire))?;
            self.gate.check_session(session).map_err(refused)
        };
        check()?;
        let candidate = if files::exists(&retained)? {
            let ciphertext = retained_read(&key, &retained, MAX_ENVELOPE_BYTES)?;
            RecoverySetCandidate::from_retained(&envelope, &ciphertext, action.plan.operation)?
        } else {
            require(!files::exists(&action.plan.opening)? && !files::exists(&attempted)?)?;
            crate::native_hardware::ceremony_notice(
                "Complete recovery set — 1 of 2: seal the companion opening record. Enter the existing key PIN, then touch once.",
            )?;
            let material = wait_material(
                RecoverySetHardwareWorker::authenticate(
                    envelope.descriptor().clone(),
                    action.plan.operation,
                    deadline,
                    hint.clone(),
                    envelope.context(),
                )?,
                &check,
            )?;
            let identity: x25519::Identity = action.plan.identity.parse().map_err(refused)?;
            check()?;
            retain(&key, &attempted, &action.binding, 32)?;
            let candidate = envelope.seal(
                &package,
                &companion,
                &identity,
                &material,
                action.plan.operation,
            )?;
            drop(identity);
            material.retire();
            drop(material);
            retain(&key, &retained, candidate.ciphertext(), MAX_ENVELOPE_BYTES)?;
            candidate
        };
        action.plan.check_paths()?;
        let saved = candidate.publish(&action.plan.opening)?;
        // The plan's only plaintext identity is erased before functional readback.
        drop(action);
        let operation = random()?;
        check()?;
        crate::native_hardware::ceremony_notice(
            "Complete recovery set — 2 of 2: reopen the saved record with a fresh assertion. Enter the same existing PIN, then touch once.",
        )?;
        let material = wait_material(
            RecoverySetHardwareWorker::authenticate(
                saved.descriptor().clone(),
                operation,
                deadline,
                hint,
                saved.context(),
            )?,
            &check,
        )?;
        check()?;
        let verified = saved.verify_readback(&package, &companion, &material, operation)?;
        material.retire();
        check()?;
        Ok(verified)
    }
}

/// A separate explicit destination-protection action. Successful package opening
/// cannot enroll local protection or authorize the later Catalog/financial FENCE.
pub struct HardwareRecoveryDestination {
    opening: Option<CatalogOpening>,
    lifecycle: CatalogLifecycle,
    gate: Arc<InteractiveAuthority>,
    session: Session,
    approval: ActionPreview,
    binding: Id,
    material: ValidatedMasterMaterial,
    continuity: CatalogContinuity,
    descriptor: crate::native_hardware::PackageHardwareDescriptor,
    directory: PathBuf,
    parent: (u64, u64),
    id: Id,
    slot: [u8; 16],
    operation: Id,
    endpoints: [PathBuf; 2],
}
impl CatalogOpening {
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_hardware_recovery(
        self,
        inactive: crate::wallet_recovery_package::portable::InactiveImport,
        package: &Path,
        companion: &Path,
        identity: &x25519::Identity,
        expected: &RecoverySetExpectation,
        descriptor: &crate::native_hardware::PackageHardwareDescriptor,
        directory: &Path,
        id: Id,
        slot: [u8; 16],
        operation: Id,
        endpoints: [PathBuf; 2],
    ) -> Result<HardwareRecoveryDestination> {
        self.check_pending()?;
        require(id != [0; 32] && slot != [0; 16] && operation != [0; 32])?;
        let package_bytes = files::read(package, crate::wallet_recovery_package::MAX_CIPHERTEXT)?;
        let companion_bytes = files::read(companion, MAX_COMPANION_BYTES)?;
        require(
            ComponentIdentity::of(&package_bytes) == expected.package
                && ComponentIdentity::of(&companion_bytes) == expected.companion
                && inactive.ciphertext_digest() == expected.package.sha256
                && inactive.package_id() == descriptor.package_id()
                && RecoverySetExpectation::recipient_commitment(&identity.to_public())
                    == expected.companion_recipient,
        )?;
        let plan = crate::wallet_recovery_package::portable::saved_plan(package)?;
        require(plan.methods().any(|method| matches!(method,
            crate::wallet_recovery_package::portable::MethodDescriptor::Hardware(saved) if saved == descriptor)))?;
        let material = inactive.into_validated_master()?;
        require(
            material.lineage()? == expected.root_binding
                && material.package().summary().catalog.scope == expected.scope,
        )?;
        let continuity =
            crate::protected_master_recovery::open_companion(companion, identity, &material)?;
        let enrollment = Enrollment::authenticate(&continuity.enrollment).map_err(refused)?;
        require(
            enrollment.identity().map_err(refused)? == expected.enrollment
                && enrollment.root == expected.root_binding
                && continuity.recovery_secret.is_some(),
        )?;
        let parent = directory.parent().ok_or(WalletError::Permissions)?;
        crate::pndr_owner_setup::private_directory(parent)?;
        require(
            directory.is_absolute()
                && directory.file_name().is_some()
                && std::fs::canonicalize(parent).map_err(refused)? == parent,
        )?;
        let metadata = std::fs::symlink_metadata(parent).map_err(refused)?;
        let exact = serde_json::json!({
            "schema":"cec-s10-destination-hardware-reuse-v1", "expected":expected,
            "credential":descriptor.encode(), "directory":directory, "id":id,
            "slot":slot,"operation":operation,"endpoints":endpoints,
            "parent_device":metadata.dev(),"parent_inode":metadata.ino(),
        });
        let binding = a::identity(
            b"destination-hardware-reuse",
            &serde_json::to_vec(&exact).map_err(refused)?,
        );
        // No local vault exists yet: explicit confirmation is the admission,
        // followed by actual possession/UV and independent saved-candidate proof.
        let gate = InteractiveAuthority::new(id, false, binding).map_err(refused)?;
        let stamp = gate.authentication_stamp().map_err(refused)?;
        let session = gate.open_session_if(&stamp).map_err(refused)?;
        let approval = gate
            .preview_local(&session, LocalAction::MethodChange, &binding)
            .map_err(refused)?;
        Ok(HardwareRecoveryDestination {
            lifecycle: self.lifecycle_handle(),
            opening: Some(self),
            gate,
            session,
            approval,
            binding,
            material,
            continuity,
            descriptor: descriptor.clone(),
            directory: directory.into(),
            parent: (metadata.dev(), metadata.ino()),
            id,
            slot,
            operation,
            endpoints,
        })
    }
}
fn wait_local(
    worker: crate::native_hardware::HardwareWorker,
    check: &dyn Fn() -> crate::native_hardware::Result<()>,
) -> crate::native_hardware::Result<crate::native_hardware::HardwareMaterial> {
    loop {
        if let Err(error) = check() {
            worker.cancel();
            let _ = worker.join();
            return Err(error);
        }
        if worker.is_finished() {
            let material = worker.join()?;
            check()?;
            return Ok(material);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}
struct DestinationReadback<'a> {
    hint: DeviceHint,
    operation: Id,
    deadline: Instant,
    check: &'a dyn Fn() -> crate::native_hardware::Result<()>,
}
impl crate::native_hardware::HardwareReadback for DestinationReadback<'_> {
    fn check_current(&self) -> crate::native_hardware::Result<()> {
        (self.check)()
    }
    fn authenticate(
        &self,
        descriptor: &HardwareDescriptor,
    ) -> crate::native_hardware::Result<crate::native_hardware::HardwareMaterial> {
        (self.check)()?;
        crate::native_hardware::ceremony_notice(
            "Destination protection: authenticate the saved original candidate. Enter the existing key PIN, then touch once.",
        )?;
        wait_local(
            crate::native_hardware::HardwareWorker::authenticate(
                descriptor.clone(),
                self.operation,
                self.deadline,
                self.hint.clone(),
            )?,
            self.check,
        )
    }
}
/// A fresh destination has no private Vault parent yet. The strict saved-file
/// helper requires that parent to exist, so inspect directories first while
/// preserving all existing private-path and leaf checks for continuation.
fn saved_destination_exists(directory: &Path) -> Result<bool> {
    crate::pndr_owner_setup::private_directory(
        directory.parent().ok_or(WalletError::Permissions)?,
    )?;
    for path in [
        directory.to_owned(),
        directory.join(cec_abci::local_custody::VAULT_DIRECTORY),
    ] {
        match std::fs::symlink_metadata(&path) {
            Ok(_) => crate::pndr_owner_setup::private_directory(&path)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(_) => return Err(WalletError::Permissions),
        }
    }
    let vault = directory.join(cec_abci::local_custody::VAULT_DIRECTORY);
    Ok(files::exists(&vault.join("CANDIDATE"))? || files::exists(&vault.join("CURRENT"))?)
}
impl HardwareRecoveryDestination {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
    pub fn confirm(
        mut self,
        confirmed: bool,
        hint: DeviceHint,
    ) -> Result<(NativeCatalog, Session)> {
        require(confirmed)?;
        self.lifecycle.check_pending()?;
        let deadline = self
            .gate
            .pending_sensitive_deadline(&self.session, &self.approval)
            .map_err(refused)?;
        let grant = self
            .gate
            .approve_sensitive_confirmed(&self.session, &self.approval)
            .map_err(refused)?;
        self.gate
            .consume_local(&grant, LocalAction::MethodChange, &self.binding)
            .map_err(refused)?;
        let parent =
            std::fs::symlink_metadata(self.directory.parent().ok_or(WalletError::Permissions)?)
                .map_err(refused)?;
        require((parent.dev(), parent.ino()) == self.parent)?;
        let opening = self.opening.take().ok_or(WalletError::RecoveryGuarded)?;
        opening.finish(|| {
            let check = || {
                if Instant::now() >= deadline {
                    return Err(crate::native_hardware::Error::Deadline);
                }
                self.lifecycle
                    .check_pending()
                    .map_err(|_| crate::native_hardware::Error::Cancelled)?;
                self.gate
                    .check_session(&self.session)
                    .map_err(|_| crate::native_hardware::Error::StaleContext)
            };
            check()?;
            let readback = DestinationReadback {
                hint: hint.clone(),
                operation: self.operation,
                deadline,
                check: &check,
            };
            if saved_destination_exists(&self.directory)? {
                let enrollment =
                    Enrollment::authenticate(&self.continuity.enrollment).map_err(refused)?;
                let recovery = SigningKey::from_bytes(
                    self.continuity
                        .recovery_secret
                        .as_ref()
                        .ok_or(WalletError::RecoveryGuarded)?,
                );
                let client = CatalogClient {
                    transport: UnixTransport {
                        endpoints: self.endpoints.clone(),
                    },
                };
                let observed = client.current(
                    &enrollment,
                    &recovery,
                    floor_decode(&self.continuity.selected)?
                        .map(|(index, head)| a::Floor { index, head }),
                )?;
                check()?;
                let source = ProtectedMasterRecovery::resume_stage_saved_hardware(
                    &self.directory,
                    self.id,
                    &self.material,
                    &self.continuity,
                    &observed,
                    self.slot,
                    self.operation,
                    &readback,
                )?;
                return NativeCatalog::open_recovered_custody(
                    source,
                    &self.directory,
                    self.endpoints.clone(),
                );
            }
            let descriptor = ProtectedMasterRecovery::prepare_hardware_reuse(
                &self.directory,
                self.id,
                &self.descriptor,
                self.slot,
                self.operation,
            )?;
            crate::native_hardware::ceremony_notice("Destination protection — 1 of 2: use the existing credential with fresh local salts. Enter the existing key PIN, then touch once.")?;
            let material = wait_local(
                crate::native_hardware::HardwareWorker::authenticate(
                    descriptor,
                    self.operation,
                    deadline,
                    hint,
                )?,
                &check,
            )?;
            check()?;
            // Copy bounded continuity without sharing mutable authority. The
            // original adoption request/writer is frozen by stage_recovery before
            // any remote recovery effect, and candidate resume never regenerates it.
            let encoded = Zeroizing::new(serde_json::to_vec(&self.continuity).map_err(refused)?);
            let continuity = serde_json::from_slice(&encoded).map_err(refused)?;
            NativeCatalog::stage_recovery(
                &self.directory,
                self.id,
                &self.material,
                continuity,
                self.endpoints.clone(),
                Protection::Hardware {
                    enrollment: &material,
                    operation_id: self.operation,
                    readback: &readback,
                },
            )
        })
    }
}
impl Drop for HardwareRecoveryDestination {
    fn drop(&mut self) {
        self.gate.revoke();
    }
}

#[cfg(test)]
mod destination_path_tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn fresh_destination_and_saved_custody_keep_strict_private_path_checks() {
        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let scratch = Scratch(std::env::temp_dir().join(format!(
            "cec-s10-destination-{}-{}",
            std::process::id(),
            hex::encode(random().unwrap()),
        )));
        crate::secret_store::create_private_dir(&scratch.0).unwrap();
        let directory = scratch.0.join("destination");
        assert!(!saved_destination_exists(&directory).unwrap());
        crate::pndr_owner_setup::new_directory(&directory).unwrap();
        assert!(!saved_destination_exists(&directory).unwrap());
        let vault = directory.join(cec_abci::local_custody::VAULT_DIRECTORY);
        crate::pndr_owner_setup::new_directory(&vault).unwrap();
        assert!(!saved_destination_exists(&directory).unwrap());
        let current = vault.join("CURRENT");
        files::publish_new(&current, b"saved-custody-presence-test").unwrap();
        assert!(saved_destination_exists(&directory).unwrap());
        std::fs::set_permissions(&current, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(saved_destination_exists(&directory).is_err());
        std::fs::set_permissions(&current, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::remove_file(&current).unwrap();
        symlink("absent", &current).unwrap();
        assert!(saved_destination_exists(&directory).is_err());
        std::fs::remove_file(&current).unwrap();
        std::fs::remove_dir(&vault).unwrap();
        symlink(&scratch.0, &vault).unwrap();
        assert!(saved_destination_exists(&directory).is_err());
        std::fs::remove_file(&vault).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(saved_destination_exists(&directory).is_err());
    }
}

impl crate::native_session::PortableOpening {
    /// Open one explicitly selected saved hardware package method. The factor
    /// and plaintext stay in Rust; the result remains an inactive import.
    #[allow(clippy::too_many_arguments)]
    pub fn open_hardware_package(
        self,
        package: &Path,
        slot: [u8; 16],
        hint: DeviceHint,
        intended: &crate::wallet_recovery_package::IntendedCapture,
        approval: &crate::wallet_recovery_package::RecoveryPreview,
        checker: &crate::wallet_recovery_package::OfflineChecker,
        helpers: Option<&cec_disclosure::account_view::PinnedHelpers>,
    ) -> Result<crate::wallet_recovery_package::portable::InactiveImport> {
        use crate::wallet_recovery_package::portable::{self, MethodDescriptor, MethodMaterial};
        self.finish(|opening| {
            opening.check_pending()?;
            let plan = portable::saved_plan(package)?;
            let descriptor = plan
                .methods()
                .find_map(|method| match method {
                    MethodDescriptor::Hardware(d) if d.slot_id() == slot => Some(d.clone()),
                    _ => None,
                })
                .ok_or(WalletError::RecoveryGuarded)?;
            let operation = random()?;
            let material = wait_native(
                crate::native_hardware::PackageHardwareWorker::authenticate(
                    descriptor.clone(),
                    operation,
                    opening.deadline(),
                    hint,
                    plan.context_commitment(),
                )?,
                &|| opening.check_pending(),
            )?;
            let method = MethodMaterial::Hardware {
                descriptor,
                material,
                operation,
            };
            match helpers {
                Some(helpers) => portable::import_file_with_imports(
                    package, &plan, method, intended, approval, checker, helpers,
                ),
                None => portable::import_file(package, &plan, method, intended, approval, checker),
            }
        })
    }
}

impl CatalogOpening {
    /// Open the exact independently expected saved companion record natively,
    /// then prepare separate destination-local protection consent. No identity
    /// getter or assertion output is exposed to an external host.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_saved_hardware_recovery(
        self,
        inactive: crate::wallet_recovery_package::portable::InactiveImport,
        package: &Path,
        companion: &Path,
        opening: &Path,
        expected: &RecoverySetExpectation,
        descriptor: &crate::native_hardware::PackageHardwareDescriptor,
        directory: &Path,
        id: Id,
        slot: [u8; 16],
        operation: Id,
        endpoints: [PathBuf; 2],
        hint: DeviceHint,
    ) -> Result<HardwareRecoveryDestination> {
        self.check_pending()?;
        let deadline = Instant::now() + crate::native_hardware::MAX_OPERATION;
        let check = || {
            require(Instant::now() < deadline)?;
            self.check_pending()
        };
        let package_bytes = files::read(package, crate::wallet_recovery_package::MAX_CIPHERTEXT)?;
        let companion_bytes = files::read(companion, MAX_COMPANION_BYTES)?;
        let envelope =
            RecoverySetEnvelope::inspect(opening, expected, &package_bytes, &companion_bytes)?;
        let assertion = random()?;
        let material = wait_material(
            RecoverySetHardwareWorker::authenticate(
                envelope.descriptor().clone(),
                assertion,
                deadline,
                hint,
                envelope.context(),
            )?,
            &check,
        )?;
        let identity = envelope.open(
            opening,
            &package_bytes,
            &companion_bytes,
            &material,
            assertion,
        )?;
        material.retire();
        check()?;
        self.prepare_hardware_recovery(
            inactive, package, companion, &identity, expected, descriptor, directory, id, slot,
            operation, endpoints,
        )
    }
}

impl NativeCatalog {
    /// Same exact source preparation, using a fresh assertion against the
    /// actual local CURRENT descriptor rather than a host-supplied factor result.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_hardware_recovery_set_with_key(
        &self,
        session: &Session,
        current_slot: [u8; 16],
        hint: DeviceHint,
        set_id: Id,
        slot: [u8; 16],
        hardware: &HardwareDescriptor,
        package: &Path,
        companion: &Path,
        opening: &Path,
        identity: x25519::Identity,
        inactive: crate::wallet_recovery_package::portable::InactiveImport,
    ) -> Result<HardwareRecoverySetAction> {
        super::owner::with_hardware(
            &self.directory,
            self.key.vault_id(),
            current_slot,
            hint,
            || self.gate.check_session(session).map_err(refused),
            |current| {
                self.prepare_hardware_recovery_set(
                    session, current, set_id, slot, hardware, package, companion, opening,
                    identity, inactive,
                )
            },
        )
    }
    pub fn export_hardware_recovery_set_with_key(
        &self,
        session: &Session,
        action: HardwareRecoverySetAction,
        current_slot: [u8; 16],
        hint: DeviceHint,
    ) -> Result<VerifiedRecoverySet> {
        super::owner::with_hardware(
            &self.directory,
            self.key.vault_id(),
            current_slot,
            hint.clone(),
            || self.gate.check_session(session).map_err(refused),
            |current| self.export_hardware_recovery_set(session, action, current, hint),
        )
    }
}

impl CatalogOpening {
    pub fn open_source_hardware(
        self,
        directory: &Path,
        id: Id,
        slot: [u8; 16],
        hint: DeviceHint,
        endpoints: [PathBuf; 2],
    ) -> Result<(NativeCatalog, Session)> {
        let life = self.lifecycle_handle();
        super::owner::with_hardware(
            directory,
            id,
            slot,
            hint,
            || life.check_pending(),
            |current| self.open_source(directory, id, current, endpoints),
        )
    }
    pub fn open_recovered_hardware(
        self,
        directory: &Path,
        id: Id,
        slot: [u8; 16],
        hint: DeviceHint,
        endpoints: [PathBuf; 2],
    ) -> Result<(NativeCatalog, Session)> {
        let life = self.lifecycle_handle();
        super::owner::with_hardware(
            directory,
            id,
            slot,
            hint,
            || life.check_pending(),
            |current| self.open_recovered(directory, id, current, endpoints),
        )
    }
}
impl NativeCatalog {
    pub fn recover_with_key(
        &mut self,
        session: &Session,
        action: CatalogRecoveryAction,
        slot: [u8; 16],
        hint: DeviceHint,
    ) -> Result<()> {
        let directory = self.directory.clone();
        let gate = self.gate.clone();
        super::owner::with_hardware(
            &directory,
            self.key.vault_id(),
            slot,
            hint,
            || gate.check_session(session).map_err(refused),
            |current| self.recover(session, action, current, false),
        )
    }
    pub fn save_companion_with_key(
        &mut self,
        session: &Session,
        action: CompanionAction,
        identity: &age::x25519::Identity,
        slot: [u8; 16],
        hint: DeviceHint,
    ) -> Result<()> {
        let directory = self.directory.clone();
        let gate = self.gate.clone();
        super::owner::with_hardware(
            &directory,
            self.key.vault_id(),
            slot,
            hint,
            || gate.check_session(session).map_err(refused),
            |current| self.save_companion(session, action, identity, current, false),
        )
    }
    pub fn resume_hardware_recovery_set_with_key(
        &self,
        session: &Session,
        slot: [u8; 16],
        hint: DeviceHint,
        opening: &Path,
        expected: &RecoverySetExpectation,
    ) -> Result<HardwareRecoverySetAction> {
        super::owner::with_hardware(
            &self.directory,
            self.key.vault_id(),
            slot,
            hint,
            || self.gate.check_session(session).map_err(refused),
            |current| self.resume_hardware_recovery_set(session, current, opening, expected),
        )
    }
}
