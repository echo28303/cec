//! Authenticated coordinator issuance of account-scoped operational authority.
//! The issued value contains no root, Catalog key, vault key, password or lease.
use super::*;
use crate::{
    protected_records::SelectedRecordKey,
    protected_worker::OriginalBackendCredential,
    wallet_store::{
        WalletStore,
        pndr_recovery::{Original, PinnedArchiveWorker},
    },
};
use std::{collections::BTreeSet, time::Instant};
#[path = "protected_views.rs"]
mod views;
pub use views::SelectedAnnotations;
#[path = "protected_restore_owner.rs"]
pub(crate) mod restore_owner;

#[path = "protected_shared_owner.rs"]
mod shared_owner;
pub(crate) use shared_owner::{
    DeviceRestoreDecision, PendingSharedOwner, SharedImportBinding, SharedOwner,
};

#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub(super) enum OperationPhase {
    Keys,
    Backend,
    Enrolled,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Operational {
    record_key: Id,
    recovery_key: Id,
    cache_key: Id,
    annotation_identity: Vec<u8>,
    backend: Option<Vec<u8>>,
    phase: OperationPhase,
    #[serde(default)]
    restore: Option<RestoreScope>,
}
impl Operational {
    pub(super) fn original_enrolled(&self) -> bool {
        self.phase == OperationPhase::Enrolled && self.backend.is_some() && self.restore.is_none()
    }
}
#[cfg(test)]
mod original_enrollment_tests {
    use super::*;

    #[test]
    fn local_recipient_trust_requires_completed_original_enrollment() {
        let mut operation = Operational {
            record_key: [1; 32],
            recovery_key: [2; 32],
            cache_key: [3; 32],
            annotation_identity: vec![],
            backend: None,
            phase: OperationPhase::Keys,
            restore: None,
        };
        assert!(!operation.original_enrolled());
        operation.backend = Some(vec![1]);
        operation.phase = OperationPhase::Backend;
        assert!(!operation.original_enrolled());
        operation.phase = OperationPhase::Enrolled;
        assert!(operation.original_enrolled());
        operation.restore = Some(RestoreScope {
            directory: PathBuf::from("unused"),
            created: false,
        });
        assert!(!operation.original_enrolled());
        operation.restore.as_mut().unwrap().created = true;
        assert!(!operation.original_enrolled());
        operation.restore = None;
        operation.backend = None;
        assert!(!operation.original_enrolled());
    }
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct RestoreScope {
    directory: PathBuf,
    created: bool,
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SavedSelection {
    kit: PathBuf,
    card: PathBuf,
    worker: PathBuf,
    worker_sha: Id,
    until: u64,
    context: Id,
}
#[cfg(test)]
impl Operational {
    /// Exact retained B06 refusal cut, with no enrollment worker effect yet.
    pub(super) fn b06_pre_protection(&self) -> bool {
        self.phase == OperationPhase::Enrolled && self.backend.is_some() && self.restore.is_none()
    }
    pub(super) fn b06_pre_enrollment(&self) -> bool {
        self.phase == OperationPhase::Keys && self.backend.is_none() && self.restore.is_none()
    }
    /// Read-only fixture eligibility for the original already-created B06
    /// destination. Production restore admission remains independently required.
    pub(super) fn b06_created_restore_scope(&self) -> bool {
        self.phase == OperationPhase::Enrolled
            && self.backend.is_some()
            && self.restore.as_ref().is_some_and(|scope| {
                scope.created
                    && scope.directory.as_path()
                        == Path::new(cec_core::pndr_dpos_b06_binding::RESTORED_OWNER_ROOT)
            })
    }
}
impl Drop for Operational {
    fn drop(&mut self) {
        self.record_key.zeroize();
        self.recovery_key.zeroize();
        self.cache_key.zeroize();
        self.annotation_identity.zeroize();
        if let Some(backend) = &mut self.backend {
            backend.zeroize();
        }
    }
}
/// A selected original account. Authentication and issuance happen under the
/// coordinator's vault -> Catalog lock order; only selected leaf authority leaves.
pub struct SelectedOwner {
    directory: PathBuf,
    vault_id: Id,
    association: Id,
    request_digest: Id,
    context: Id,
    secrets: Zeroizing<Vec<u8>>,
    wrapping: x25519::Identity,
    annotation: x25519::Identity,
    cache_key: Zeroizing<Id>,
    recovery_key: Zeroizing<Id>,
    backend: Zeroizing<Vec<u8>>,
    original: Original,
    service_policy: super::network_store::ServicePolicyReader,
    account_context: crate::wallet_accounts::AccountContext,
    records: SelectedRecordKey,
    enrolled: bool,
    restored: Option<crate::pndr_owner_restore::OwnerRestoreReport>,
}
/// Private acquisition result, never a renderer or portable-recovery record.
/// The bundle is the immutable originally enrolled receive policy, not a claim
/// about the latest externally maintained policy or current provider health.
pub(crate) struct ReceivingObservation {
    pub(crate) root: Id,
    pub(crate) destination: Id,
    pub(crate) original: [u8; 160],
    pub(crate) bundle: Option<Zeroizing<Vec<u8>>>,
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) managed_successor: Option<Zeroizing<Vec<u8>>>,
    pub(crate) setup_state: setup::SetupState,
    pub(crate) protection_retained: bool,
    pub(crate) sources: ReceivingSources,
}
// Metadata guards retain private source paths only in native RAM. They are not
// authentication evidence by themselves; the owning readers authenticate bytes.
// Their sole purpose is to reject publication after the authenticated inputs
// change, without reopening a kit or repeating cryptographic work.
#[derive(PartialEq, Eq)]
struct ReceivingFileIdentity {
    dev: u64,
    ino: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}
fn receiving_file_identity(path: &Path) -> Result<Option<ReceivingFileIdentity>> {
    use std::os::unix::fs::MetadataExt;
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(ReceivingFileIdentity {
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            uid: m.uid(),
            gid: m.gid(),
            nlink: m.nlink(),
            size: m.size(),
            mtime: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
            ctime: m.ctime(),
            ctime_nsec: m.ctime_nsec(),
        })),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(WalletError::Io),
    }
}
pub(crate) struct ReceivingSources {
    directory: PathBuf,
    vault_id: Id,
    files: Vec<(PathBuf, Option<ReceivingFileIdentity>)>,
}
impl ReceivingSources {
    /// Recheck retained source identity under the original existing lock. This
    /// capability contains no decrypted custody or operational owner authority.
    pub(crate) fn with_current<T>(&self, publish: impl FnOnce() -> T) -> Result<T> {
        let _lease = setup::protected_setup_lease(&self.directory, self.vault_id)?;
        self.check()?;
        Ok(publish())
    }
    fn add(&mut self, path: PathBuf) -> Result<()> {
        if let Some((_, expected)) = self.files.iter().find(|(p, _)| *p == path) {
            if receiving_file_identity(&path)?.as_ref() != expected.as_ref() {
                return Err(WalletError::RecoveryGuarded);
            }
        } else {
            let identity = receiving_file_identity(&path)?;
            self.files.push((path, identity));
        }
        Ok(())
    }
    fn add_record(&mut self, path: PathBuf) -> Result<()> {
        self.add(path.with_extension("authority-stage"))?;
        self.add(path.with_extension("authority-lock"))?;
        self.add(path)
    }
    fn check(&self) -> Result<()> {
        for (path, expected) in &self.files {
            if receiving_file_identity(path)?.as_ref() != expected.as_ref() {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(())
    }
}
fn parsed_identity(bytes: &[u8]) -> Result<x25519::Identity> {
    std::str::from_utf8(bytes)
        .map_err(|_| WalletError::Artifact)?
        .parse()
        .map_err(|_| WalletError::Artifact)
}
fn canonical_record_max(path: &Path, max: usize) -> usize {
    match path.file_name().and_then(|n| n.to_str()) {
        Some("recovery-backend" | "software-backend") => 234,
        Some("setup-command") => 32768,
        Some("receive-discovery" | "change-discovery") => 4096,
        Some("history-trust") => 262144,
        _ => max,
    }
}
/// Capture authenticates only fully selected Authority records. A missing main
/// record or retained stage refuses without reconciliation or installation.
fn read_portable_source(
    records: &SelectedRecordKey,
    path: &Path,
    max: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = crate::private_authority_store::read_selected_protected(
        path,
        canonical_record_max(path, max),
        records,
    )
    .map_err(|_| WalletError::RecoveryGuarded)?
    .map(Zeroizing::new)
    .ok_or(WalletError::RecoveryGuarded)?;
    if bytes.len() > max {
        return Err(WalletError::Limit);
    }
    Ok(bytes)
}
fn context_id(binding: &AccountBinding) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-S01B-SELECTED-CONTEXT\0");
    for id in [
        binding.context.network,
        binding.context.configuration,
        binding.context.profile,
        binding.context.genesis,
    ] {
        h.update(id);
    }
    h.finalize().into()
}
pub(super) fn next_phase(op: Option<&Operational>) -> Result<&'static [u8]> {
    match op.map(|o| &o.phase) {
        None => Ok(b"operation-keys"),
        Some(OperationPhase::Keys) => Ok(b"operation-backend"),
        Some(OperationPhase::Backend) => Ok(b"operation-enrolled"),
        Some(OperationPhase::Enrolled) => match op.and_then(|o| o.restore.as_ref()) {
            None => Ok(b"restore-selected"),
            Some(s) if !s.created => Ok(b"restore-created"),
            _ => Err(WalletError::RecoveryGuarded),
        },
    }
}
pub(super) fn validate_transition(old: &Payload, new: &Payload, phase: &[u8]) -> Result<bool> {
    let a = old.material.as_ref().ok_or(WalletError::RecoveryGuarded)?;
    let b = new.material.as_ref().ok_or(WalletError::RecoveryGuarded)?;
    if old.catalog_phase != CatalogPhase::Selected
        || new.catalog_phase != CatalogPhase::Selected
        || old.allocation_receipt != new.allocation_receipt
        || a.phase != FinancialPhase::Initialized
        || b.phase != a.phase
        || a.request != b.request
        || a.association != b.association
        || a.request_digest != b.request_digest
        || a.backend != b.backend
        || a.secrets != b.secrets
        || a.wrapping != b.wrapping
        || a.wallet_id != b.wallet_id
        || a.original != b.original
        || a.selected_head != b.selected_head
        || a.generation != b.generation
    {
        return Ok(false);
    }
    let next = b.operation.as_ref().ok_or(WalletError::RecoveryGuarded)?;
    if [next.record_key, next.recovery_key, next.cache_key].contains(&[0; 32])
        || next.annotation_identity.len() > 256
        || parsed_identity(&next.annotation_identity).is_err()
    {
        return Ok(false);
    }
    match phase {
        b"operation-keys" => Ok(a.operation.is_none()
            && next.phase == OperationPhase::Keys
            && next.backend.is_none()
            && next.restore.is_none()),
        b"operation-backend" | b"operation-enrolled" => {
            let prior = a.operation.as_ref().ok_or(WalletError::RecoveryGuarded)?;
            if prior.record_key != next.record_key
                || prior.recovery_key != next.recovery_key
                || prior.cache_key != next.cache_key
                || prior.annotation_identity != next.annotation_identity
                || prior.restore != next.restore
            {
                return Ok(false);
            }
            Ok(if phase == b"operation-backend" {
                prior.phase == OperationPhase::Keys
                    && next.phase == OperationPhase::Backend
                    && next
                        .backend
                        .as_ref()
                        .is_some_and(|b| OriginalBackendCredential::from_custody(b).is_ok())
            } else {
                prior.phase == OperationPhase::Backend
                    && next.phase == OperationPhase::Enrolled
                    && prior.backend == next.backend
            })
        }
        b"restore-selected" | b"restore-created" => {
            let prior = a.operation.as_ref().ok_or(WalletError::RecoveryGuarded)?;
            if prior.phase != OperationPhase::Enrolled
                || next.phase != prior.phase
                || prior.record_key != next.record_key
                || prior.recovery_key != next.recovery_key
                || prior.cache_key != next.cache_key
                || prior.annotation_identity != next.annotation_identity
                || prior.backend != next.backend
            {
                return Ok(false);
            }
            let scope = next.restore.as_ref().ok_or(WalletError::RecoveryGuarded)?;
            Ok(if phase == b"restore-selected" {
                prior.restore.is_none() && !scope.created && scope.directory.is_absolute()
            } else {
                prior
                    .restore
                    .as_ref()
                    .is_some_and(|s| !s.created && s.directory == scope.directory)
                    && scope.created
            })
        }
        _ => Ok(false),
    }
}
#[cfg(test)]
#[derive(Clone, Copy)]
enum RetainedOwnerCheckpoint {
    BeforeFirstDelivery,
    UnknownBeforeStart,
    AfterPauseReopen,
    ImportBeforeFence,
    FencedRestoration,
    CompletedRestoration,
}
#[cfg(test)]
fn validate_resume_verifier_scratch(parent: &Path, name: &str) -> Result<()> {
    let publication = name.starts_with("publication-verifier-");
    let nonce = name
        .strip_prefix("selected-import-verifier-")
        .or_else(|| name.strip_prefix("publication-verifier-"))
        .ok_or(WalletError::RecoveryGuarded)?;
    if nonce.len() != 32
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let directory = parent.join(name);
    setup::private_directory(&directory)?;
    let retained = entries(&directory)?;
    if (!publication && !retained.is_empty()) || retained.len() > 4 {
        return Err(WalletError::RecoveryGuarded);
    }
    for status in retained {
        let nonce = status
            .strip_prefix("archive-check-")
            .and_then(|value| value.strip_suffix(".status"))
            .ok_or(WalletError::RecoveryGuarded)?;
        if nonce.len() != 32
            || !nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let bytes = crate::secret_store::read_private(&directory.join(status), 512)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| WalletError::RecoveryGuarded)?;
        let fields = text.split_ascii_whitespace().collect::<Vec<_>>();
        if !(4..=5).contains(&fields.len())
            || !fields[0]
                .strip_prefix("exit=")
                .is_some_and(|value| value == "SIGNAL" || value.parse::<i32>().is_ok())
            || !matches!(fields[1], "success=true" | "success=false")
            || !matches!(fields[2], "timeout=true" | "timeout=false")
            || !fields[3]
                .strip_prefix("elapsed_ms=")
                .is_some_and(|value| value.parse::<u64>().is_ok())
            || fields.get(4).is_some_and(|field| {
                !field.strip_prefix("diagnostic=").is_some_and(|value| {
                    !value.is_empty()
                        && value.len() <= 64
                        && value.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
                })
            })
        {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    Ok(())
}
impl ProtectedSetup {
    /// Read-only reconstruction of this one current component's authenticated
    /// setup inputs. It issues no owner and cannot create or resume enrollment.
    #[cfg(test)]
    pub(crate) fn s02_retained_read_inputs(
        &self,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<(AccountBinding, setup::CreateWallet)> {
        let authority = self.directory.join("account");
        let route = cec_core::pndr_in_process::OrdinaryBalanceRoute::for_authority(&authority)
            .ok_or(WalletError::RecoveryGuarded)?;
        if !route.authority.ends_with("/case-04/custody/account") {
            return Err(WalletError::RecoveryGuarded);
        }
        let data = self.load()?;
        let material = data.material.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        if material
            .operation
            .as_ref()
            .is_none_or(|op| op.phase != OperationPhase::Enrolled || op.restore.is_some())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let tag = b"CEC-PNDR-PROTECTED-INITIALIZATION\x01";
        if !material.request.starts_with(tag) {
            return Err(WalletError::RecoveryGuarded);
        }
        let request = setup::CreateWallet {
            command_id: material
                .request
                .get(tag.len()..tag.len() + 16)
                .ok_or(WalletError::Artifact)?
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
            directory: authority,
            transport: crate::pndr_recovery_kit::TransportMode::Off,
        };
        let binding = AccountBinding {
            context: crate::wallet_accounts::AccountContext::from_setup(env),
            backend: material.backend.clone(),
        };
        self.authenticate_selected(&data, &binding, &request, env)?;
        Ok((binding, request))
    }
    /// Test-only continuation of the exact failed pre-backend enrollment. This
    /// reads authenticated custody and returns only its public account binding;
    /// it cannot create material, advance a phase, or issue operational keys.
    #[cfg(test)]
    pub(crate) fn resume_pre_enrollment_binding(
        &self,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<AccountBinding> {
        let data = self.load()?;
        let material = data.material.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let operation = material
            .operation
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        if data.catalog_phase != CatalogPhase::Selected
            || data.catalog_expected.is_none()
            || data.allocation_receipt.is_none()
            || material.phase != FinancialPhase::Initialized
            || material.selected_head.is_none()
            || material.generation.is_none()
            || operation.phase != OperationPhase::Keys
            || operation.backend.is_some()
            || operation.restore.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let binding = AccountBinding {
            context: crate::wallet_accounts::AccountContext::from_setup(env),
            backend: material.backend.clone(),
        };
        self.authenticate_selected(&data, &binding, request, env)?;
        let original = material
            .original
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let context: Vec<u8> = [
            binding.context.network,
            binding.context.configuration,
            binding.context.profile,
            binding.context.genesis,
        ]
        .concat();
        if original.len() != 160 || original[..128] != context || original[128..] == [0; 32] {
            return Err(WalletError::RecoveryGuarded);
        }
        require_marker(&request.directory, self.id)?;
        require_marker(&request.directory.join("keyring"), self.id)?;
        let allowed = [
            "custody-v1",
            "setup.lock",
            "wallet",
            "keyring",
            "public-pages",
        ];
        let found = entries(&request.directory)?;
        if found.len() != allowed.len()
            || found.iter().any(|name| !allowed.contains(&name.as_str()))
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(binding)
    }
    /// Exact enrolled continuation before the first protection context existed.
    /// The enrollment head is audited as retained; it is never compared with
    /// the earlier initialization head or replaced with that earlier selection.
    #[cfg(test)]
    pub(crate) fn resume_enrolled_before_protection_binding(
        &self,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<AccountBinding> {
        let data = self.load()?;
        let material = data.material.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let operation = material
            .operation
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        if data.catalog_phase != CatalogPhase::Selected
            || data.catalog_expected.is_none()
            || data.allocation_receipt.is_none()
            || material.phase != FinancialPhase::Initialized
            || material.selected_head.is_none()
            || material.generation.is_none()
            || operation.phase != OperationPhase::Enrolled
            || operation.restore.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        OriginalBackendCredential::from_custody(
            operation
                .backend
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?,
        )?;
        let binding = AccountBinding {
            context: crate::wallet_accounts::AccountContext::from_setup(env),
            backend: material.backend.clone(),
        };
        self.authenticate_selected(&data, &binding, request, env)?;
        require_marker(&request.directory, self.id)?;
        require_marker(&request.directory.join("keyring"), self.id)?;
        // No saved selection, protection intent, service authority, runtime,
        // annotations, or other later-stage record is accepted by this mode.
        let allowed = [
            "custody-v1",
            "setup.lock",
            "wallet",
            "keyring",
            "public-pages",
            "setup-secrets",
            "setup-command",
            "recovery-backend",
            "original",
            "receive-key.cipher",
            "change-key.cipher",
            "owner-authorities",
            "identity-ready",
            "service-captures",
        ];
        let mut allowed = allowed
            .into_iter()
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();
        for name in [
            "setup-secrets",
            "setup-command",
            "recovery-backend",
            "original",
            "receive-key.cipher",
            "change-key.cipher",
            "owner-authorities",
            "identity-ready",
        ] {
            allowed.insert(
                Path::new(name)
                    .with_extension("authority-lock")
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned(),
            );
        }
        let found = entries(&request.directory)?
            .into_iter()
            .collect::<BTreeSet<_>>();
        if found != allowed {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = self.issue(&data, &binding)?;
        for (name, expected, maximum) in [
            ("setup-secrets", material.secrets.as_slice(), 224),
            ("setup-command", material.request.as_slice(), 32768),
            ("recovery-backend", selected.backend.as_slice(), 234),
            ("original", selected.original.0.as_slice(), 160),
        ] {
            if selected
                .read(&request.directory.join(name), maximum)?
                .as_slice()
                != expected
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        if selected
            .read(&request.directory.join("identity-ready"), 32)?
            .as_slice()
            != Sha256::digest(selected.original.0).as_slice()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        for name in [
            "receive-key.cipher",
            "change-key.cipher",
            "owner-authorities",
        ] {
            selected.read(&request.directory.join(name), 65536)?;
        }
        let diagnostics = request.directory.join("service-captures");
        let allowed = [
            "coordinator.stdout.cec",
            "coordinator.stderr.cec",
            "history.stdout.cec",
            "history.stderr.cec",
            "coordinator-enrolled-continuation.stdout.cec",
            "coordinator-enrolled-continuation.stderr.cec",
            "history-enrolled-continuation.stdout.cec",
            "history-enrolled-continuation.stderr.cec",
        ];
        let found = entries(&diagnostics)?;
        if found.len() != allowed.len()
            || found.iter().any(|name| !allowed.contains(&name.as_str()))
        {
            return Err(WalletError::RecoveryGuarded);
        }
        for name in allowed {
            let path = diagnostics.join(name);
            let bytes = crate::secret_store::read_private(&path, 1024 * 1024 + 512)?;
            selected
                .records
                .open(
                    &path,
                    crate::protected_records::RecordPurpose::BinaryOutput,
                    &bytes,
                    1024 * 1024,
                )
                .map_err(|_| WalletError::RecoveryGuarded)?;
        }
        let _setup = selected.setup_lease()?;
        // This ordinary supplied-identity Local opener refuses every retained
        // publication/guard marker before opening the actual private selection.
        let (mut wallet, view) = crate::pndr_import_history::reopen_with_identity(
            &request.directory.join("wallet"),
            &request.directory.join("keyring"),
            &env.genesis,
            &request.directory.join("public-pages"),
            selected.identity(),
        )?;
        selected.check_store(&mut wallet.store)?;
        wallet.store.check_native_writable()?;
        let head = wallet.store.joint_head()?;
        let selection = head
            .selection_hash()
            .map_err(crate::indexed_store::joint_error)?;
        let generation = head
            .generation()
            .map_err(crate::indexed_store::joint_error)?;
        if head.requires_publication_archive()
            || head.publication_authority().is_some()
            || view.height() != env.original_height
        {
            return Err(WalletError::RecoveryGuarded);
        }
        crate::wallet_store::pndr_recovery::selected_financial_data(&mut wallet.store)?;
        selected.check_store(&mut wallet.store)?;
        wallet.store.check_native_writable()?;
        let head = wallet.store.joint_head()?;
        if head
            .selection_hash()
            .map_err(crate::indexed_store::joint_error)?
            != selection
            || head
                .generation()
                .map_err(crate::indexed_store::joint_error)?
                != generation
        {
            return Err(WalletError::JournalRollback);
        }
        Ok(binding)
    }
    /// One demonstrated retry of the exact retained first protection intent.
    #[cfg(test)]
    pub(crate) fn resume_protection_binding(
        &self,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<AccountBinding> {
        let data = self.load()?;
        let m = data.material.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let op = m.operation.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        if data.catalog_phase != CatalogPhase::Selected
            || data.catalog_expected.is_none()
            || data.allocation_receipt.is_none()
            || m.phase != FinancialPhase::Initialized
            || op.phase != OperationPhase::Enrolled
            || op.restore.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        OriginalBackendCredential::from_custody(
            op.backend.as_ref().ok_or(WalletError::RecoveryGuarded)?,
        )?;
        let binding = AccountBinding {
            context: crate::wallet_accounts::AccountContext::from_setup(env),
            backend: m.backend.clone(),
        };
        self.authenticate_selected(&data, &binding, request, env)?;
        require_marker(&request.directory, self.id)?;
        require_marker(&request.directory.join("keyring"), self.id)?;
        let records = [
            "setup-secrets",
            "setup-command",
            "recovery-backend",
            "original",
            "receive-key.cipher",
            "change-key.cipher",
            "owner-authorities",
            "identity-ready",
            "protection-context",
        ];
        let mut allowed = [
            "custody-v1",
            "setup.lock",
            "wallet",
            "keyring",
            "public-pages",
            "service-captures",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
        for name in records {
            allowed.insert(name.to_owned());
            allowed.insert(
                Path::new(name)
                    .with_extension("authority-lock")
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned(),
            );
        }
        let b06 = request.directory == Path::new(cec_core::pndr_dpos_b06_binding::OWNER_ROOT);
        if b06 {
            allowed.remove("service-captures");
        }
        let mut verifier_directories = 0;
        for name in entries(&request.directory)? {
            if allowed.remove(&name) {
                continue;
            }
            validate_resume_verifier_scratch(&request.directory, &name)?;
            verifier_directories += 1;
        }
        if !allowed.is_empty() || !(1..=8).contains(&verifier_directories) {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = self.issue(&data, &binding)?;
        for (name, expected, maximum) in [
            ("setup-secrets", m.secrets.as_slice(), 224),
            ("setup-command", m.request.as_slice(), 32768),
            ("recovery-backend", selected.backend.as_slice(), 234),
            ("original", selected.original.0.as_slice(), 160),
        ] {
            if selected
                .read(&request.directory.join(name), maximum)?
                .as_slice()
                != expected
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        if selected
            .read(&request.directory.join("identity-ready"), 32)?
            .as_slice()
            != Sha256::digest(selected.original.0).as_slice()
            || selected
                .read(&request.directory.join("protection-context"), 32)?
                .len()
                != 32
        {
            return Err(WalletError::RecoveryGuarded);
        }
        for name in [
            "receive-key.cipher",
            "change-key.cipher",
            "owner-authorities",
        ] {
            selected.read(&request.directory.join(name), 65536)?;
        }
        if b06 {
            // The exact F1 owner captures service diagnostics at its retained
            // fixture root. Their independent controller pins are checked by
            // the private caller before this authenticated boundary.
            for stem in ["coordinator-continuation03", "history"] {
                for kind in ["stdout", "stderr"] {
                    crate::secret_store::read_private(
                        &Path::new(cec_core::pndr_dpos_b06_binding::RUN_ROOT)
                            .join(format!("runtime-captures/{stem}.{kind}")),
                        1024 * 1024,
                    )?;
                }
            }
        } else {
            let captures = request.directory.join("service-captures");
            let found = entries(&captures)?;
            if !(4..=20).contains(&found.len()) {
                return Err(WalletError::RecoveryGuarded);
            }
            let mut stems = std::collections::BTreeMap::<String, u8>::new();
            for name in found {
                let (stem, bit) = if let Some(stem) = name.strip_suffix(".stdout.cec") {
                    (stem, 1)
                } else if let Some(stem) = name.strip_suffix(".stderr.cec") {
                    (stem, 2)
                } else {
                    return Err(WalletError::RecoveryGuarded);
                };
                if stem != "coordinator"
                    && stem != "history"
                    && stem != "verifier-diagnostic-coordinator"
                {
                    let nonce = stem
                        .strip_prefix("verifier-diagnostic-coordinator-")
                        .ok_or(WalletError::RecoveryGuarded)?;
                    if nonce.len() != 16
                        || !nonce
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    {
                        return Err(WalletError::RecoveryGuarded);
                    }
                }
                *stems.entry(stem.to_owned()).or_default() |= bit;
                let path = captures.join(name);
                let bytes = crate::secret_store::read_private(&path, 1024 * 1024 + 512)?;
                selected
                    .records
                    .open(
                        &path,
                        crate::protected_records::RecordPurpose::BinaryOutput,
                        &bytes,
                        1024 * 1024,
                    )
                    .map_err(|_| WalletError::RecoveryGuarded)?;
            }
            if stems.get("coordinator") != Some(&3)
                || stems.get("history") != Some(&3)
                || stems.values().any(|bits| *bits != 3)
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let _setup = selected.setup_lease()?;
        let marker = request.directory.join("keyring/pndr-publication-v1");
        let guarded_bytes = if b06
            && crate::secret_store::read_private(&marker, 64)
                .ok()
                .as_deref()
                == Some(b"PNDR-NATIVE-GUARDED-v1\n")
        {
            Some(crate::secret_store::read_private(&marker, 64)?)
        } else {
            None
        };
        let (mut wallet, view) = if guarded_bytes.is_some() {
            let c = env.genesis.ledger().context();
            let context = cec_abci::joint_head::Context {
                network: c.network,
                config: c.config,
                profile: c.profile,
                genesis: env.genesis.ledger().genesis_hash(),
            };
            let head = cec_abci::joint_head::OpenedJointHead::open_guarded_custodied(
                &request.directory.join("keyring"),
                &request.directory.join("wallet/indexed-objects-v2/objects"),
                context,
                selected.original.0[128..]
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?,
                selected.identity().clone(),
                |opening, identity| {
                    crate::financial_custody::authenticate_selection(
                        &request.directory.join("wallet"),
                        &request.directory.join("keyring"),
                        opening,
                        identity,
                    )
                    .map_err(|_| cec_abci::joint_head::Error::Corrupt)
                },
            )
            .map_err(crate::indexed_store::joint_error)?;
            let store = WalletStore::open_joint(
                &request.directory.join("wallet/indexed-objects-v2"),
                head,
            )?;
            let view = cec_abci::incremental::VerifiedIncremental::restore(
                &env.genesis,
                store.joint_head()?,
                &request.directory.join("public-pages"),
            )
            .map_err(|_| WalletError::History)?;
            (crate::wallet_v2::WalletV2::from_store(store), view)
        } else {
            crate::pndr_import_history::reopen_with_identity(
                &request.directory.join("wallet"),
                &request.directory.join("keyring"),
                &env.genesis,
                &request.directory.join("public-pages"),
                selected.identity(),
            )?
        };
        selected.check_store(&mut wallet.store)?;
        if guarded_bytes.is_none() {
            wallet.store.check_native_writable()?;
        }
        let head = wallet.store.joint_head()?;
        let selection = head
            .selection_hash()
            .map_err(crate::indexed_store::joint_error)?;
        let generation = head
            .generation()
            .map_err(crate::indexed_store::joint_error)?;
        if head.requires_publication_archive()
            || head.publication_authority().is_some()
            || view.height() != env.original_height
        {
            return Err(WalletError::RecoveryGuarded);
        }
        crate::wallet_store::pndr_recovery::selected_financial_data(&mut wallet.store)?;
        selected.check_store(&mut wallet.store)?;
        if guarded_bytes.is_none() {
            wallet.store.check_native_writable()?;
        }
        let head = wallet.store.joint_head()?;
        if head
            .selection_hash()
            .map_err(crate::indexed_store::joint_error)?
            != selection
            || head
                .generation()
                .map_err(crate::indexed_store::joint_error)?
                != generation
        {
            return Err(WalletError::JournalRollback);
        }
        if let Some(bytes) = guarded_bytes {
            if crate::secret_store::read_private(&marker, 64)? != bytes {
                return Err(WalletError::JournalRollback);
            }
        }
        Ok(binding)
    }
    /// The demonstrated saved-ready checkpoint before the original client's
    /// first delivery. No client, owner, kit, or enrollment is created here.
    #[cfg(test)]
    pub(crate) fn resume_owner_before_first_delivery_binding(
        &self,
        current: Credential<'_>,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<AccountBinding> {
        self.retained_owner_checkpoint_binding(
            current,
            request,
            env,
            RetainedOwnerCheckpoint::BeforeFirstDelivery,
        )
    }
    #[cfg(test)]
    pub(crate) fn resume_owner_unknown_before_start_binding(
        &self,
        current: Credential<'_>,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<AccountBinding> {
        self.retained_owner_checkpoint_binding(
            current,
            request,
            env,
            RetainedOwnerCheckpoint::UnknownBeforeStart,
        )
    }
    #[cfg(test)]
    pub(crate) fn resume_after_pause_reopen_binding(
        &self,
        current: Credential<'_>,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<AccountBinding> {
        self.retained_owner_checkpoint_binding(
            current,
            request,
            env,
            RetainedOwnerCheckpoint::AfterPauseReopen,
        )
    }
    #[cfg(test)]
    pub(crate) fn resume_import_before_fence_binding(
        &self,
        current: Credential<'_>,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<AccountBinding> {
        self.retained_owner_checkpoint_binding(
            current,
            request,
            env,
            RetainedOwnerCheckpoint::ImportBeforeFence,
        )
    }
    #[cfg(test)]
    pub(crate) fn resume_fenced_restoration_binding(
        &self,
        current: Credential<'_>,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<AccountBinding> {
        self.retained_owner_checkpoint_binding(
            current,
            request,
            env,
            RetainedOwnerCheckpoint::FencedRestoration,
        )
    }
    #[cfg(test)]
    pub(crate) fn resume_completed_restoration_binding(
        &self,
        current: Credential<'_>,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<AccountBinding> {
        self.retained_owner_checkpoint_binding(
            current,
            request,
            env,
            RetainedOwnerCheckpoint::CompletedRestoration,
        )
    }
    #[cfg(test)]
    fn retained_owner_checkpoint_binding(
        &self,
        current: Credential<'_>,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        checkpoint: RetainedOwnerCheckpoint,
    ) -> Result<AccountBinding> {
        eprintln!("S01B_OWNER_CHECKPOINT stage=AUTHENTICATING");
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let data = self.load()?;
        let m = data.material.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let op = m.operation.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        if data.catalog_phase != CatalogPhase::Selected
            || data.catalog_expected.is_none()
            || data.allocation_receipt.is_none()
            || m.phase != FinancialPhase::Initialized
            || op.phase != OperationPhase::Enrolled
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if matches!(
            checkpoint,
            RetainedOwnerCheckpoint::ImportBeforeFence
                | RetainedOwnerCheckpoint::FencedRestoration
                | RetainedOwnerCheckpoint::CompletedRestoration
        ) {
            let destination = Path::new(cec_core::pndr_wallet_s01b_binding::RESTORED_OWNER_ROOT);
            let scope = op.restore.as_ref().ok_or(WalletError::RecoveryGuarded)?;
            if !scope.created || scope.directory != destination {
                return Err(WalletError::RecoveryGuarded);
            }
            require_marker(destination, self.id)?;
            if matches!(
                checkpoint,
                RetainedOwnerCheckpoint::FencedRestoration
                    | RetainedOwnerCheckpoint::CompletedRestoration
            ) {
                if matches!(checkpoint, RetainedOwnerCheckpoint::FencedRestoration)
                    && ["restore-complete", "restored-owner-selection"]
                        .into_iter()
                        .any(|name| fs::symlink_metadata(destination.join(name)).is_ok())
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                if crate::secret_store::read_private(&destination.join("same-pair-fence"), 262144)?
                    .is_empty()
                    || crate::secret_store::read_private(
                        &destination.join("writer-context"),
                        65536,
                    )?
                    .is_empty()
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                if matches!(checkpoint, RetainedOwnerCheckpoint::FencedRestoration) {
                    let guard = destination
                        .join("reconstruction/restored/keyring")
                        .join(crate::pndr_owner_runtime::RESTORE_INCOMPLETE_MARKER);
                    if crate::secret_store::read_private(&guard, 64)?.as_slice()
                        != b"CEC-OWNER-RESTORE-INCOMPLETE\n"
                    {
                        return Err(WalletError::RecoveryGuarded);
                    }
                }
            } else {
                if !crate::pndr_owner_restore::protected_imported_guarded_resume(destination)?
                    || [
                        "same-pair-fence",
                        "writer-context",
                        "restore-complete",
                        "restored-owner-selection",
                    ]
                    .into_iter()
                    .any(|name| fs::symlink_metadata(destination.join(name)).is_ok())
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
        } else if op.restore.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        OriginalBackendCredential::from_custody(
            op.backend.as_ref().ok_or(WalletError::RecoveryGuarded)?,
        )?;
        let binding = AccountBinding {
            context: crate::wallet_accounts::AccountContext::from_setup(env),
            backend: m.backend.clone(),
        };
        self.authenticate_selected(&data, &binding, request, env)?;
        eprintln!("S01B_OWNER_CHECKPOINT stage=PUBLICATION_MARKER");
        cec_abci::joint_head::OpenedJointHead::validate_enrolled_publication_marker(
            &request.directory.join("keyring"),
        )
        .map_err(crate::indexed_store::joint_error)?;
        if matches!(checkpoint, RetainedOwnerCheckpoint::CompletedRestoration) {
            let recovered = self.selected_recovered_owner(current, &binding, request, env)?;
            let lease = recovered.restored_setup_lease()?;
            let state = recovered.directory.join("runtime-client");
            if entries(&state)? != ["context.json"] {
                return Err(WalletError::RecoveryGuarded);
            }
            let client = recovered
                .runtime_client(
                    &Path::new(cec_core::pndr_wallet_s01b_binding::RUN_ROOT).join("r"),
                    &state,
                )
                .map_err(|_| WalletError::RecoveryGuarded)?;
            drop(client);
            drop(lease);
            drop(recovered);
        }
        let selected = self.issue(&data, &binding)?;
        eprintln!("S01B_OWNER_CHECKPOINT stage=DIRECTORY_SHAPE");
        require_marker(&request.directory, self.id)?;
        require_marker(&request.directory.join("keyring"), self.id)?;
        let records = [
            "setup-secrets",
            "setup-command",
            "recovery-backend",
            "original",
            "receive-key.cipher",
            "change-key.cipher",
            "owner-authorities",
            "identity-ready",
            "protection-context",
            "receive-bundle",
            "change-bundle",
            "protection-ready",
            "saved-recovery-selection",
            "saved-kit-exported",
            "saved-kit-checked",
        ];
        let mut allowed = [
            "custody-v1",
            "setup.lock",
            "wallet",
            "keyring",
            "public-pages",
            "service-captures",
            "saved",
            "runtime-client",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
        for name in records {
            allowed.insert(name.to_owned());
            allowed.insert(
                Path::new(name)
                    .with_extension("authority-lock")
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned(),
            );
        }
        if matches!(
            checkpoint,
            RetainedOwnerCheckpoint::ImportBeforeFence
                | RetainedOwnerCheckpoint::FencedRestoration
                | RetainedOwnerCheckpoint::CompletedRestoration
        ) {
            for name in ["annotations-data", "annotations-keys", "observation-cache"] {
                setup::private_directory(&request.directory.join(name))?;
                allowed.insert(name.to_owned());
            }
        }
        let mut scratch = 0;
        for name in entries(&request.directory)? {
            if allowed.remove(&name) {
                continue;
            }
            validate_resume_verifier_scratch(&request.directory, &name)?;
            scratch += 1;
        }
        // Preserve exact validated diagnostic scratch from bounded continuations.
        if !allowed.is_empty() || !(1..=128).contains(&scratch) {
            return Err(WalletError::RecoveryGuarded);
        }
        eprintln!("S01B_OWNER_CHECKPOINT stage=SAVED_SELECTION");
        let selection: SavedSelection = serde_json::from_slice(
            &selected.read(&request.directory.join("saved-recovery-selection"), 8192)?,
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
        if selection.kit != request.directory.join("saved/original-kit.cec")
            || selection.card != request.directory.join("saved/original-card.cec")
            || selection.worker != env.archive_worker.path
            || selection.worker_sha != env.archive_worker.sha256
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut saved = entries(&request.directory.join("saved"))?;
        saved.sort();
        let expected_saved: &[&str] = if matches!(
            checkpoint,
            RetainedOwnerCheckpoint::ImportBeforeFence
                | RetainedOwnerCheckpoint::FencedRestoration
                | RetainedOwnerCheckpoint::CompletedRestoration
        ) {
            &[
                "account-view.cecav",
                "original-card.cec",
                "original-kit.cec",
                "pause-result.cec",
            ]
        } else if matches!(checkpoint, RetainedOwnerCheckpoint::AfterPauseReopen) {
            &["original-card.cec", "original-kit.cec", "pause-result.cec"]
        } else {
            &["original-card.cec", "original-kit.cec"]
        };
        if saved != expected_saved {
            return Err(WalletError::RecoveryGuarded);
        }
        selected.check_saved_recovery()?;
        eprintln!("S01B_OWNER_CHECKPOINT stage=CAPTURES");
        let captures = request.directory.join("service-captures");
        let captures = entries(&captures)?;
        if !(4..=64).contains(&captures.len()) {
            return Err(WalletError::RecoveryGuarded);
        }
        for name in captures {
            let stem = name
                .strip_suffix(".stdout.cec")
                .or_else(|| name.strip_suffix(".stderr.cec"))
                .ok_or(WalletError::RecoveryGuarded)?;
            if stem != "coordinator"
                && stem != "history"
                && stem != "verifier-diagnostic-coordinator"
            {
                let (nonce, size) = if let Some(nonce) =
                    stem.strip_prefix("verifier-diagnostic-coordinator-")
                {
                    (nonce, 16)
                } else if let Some(nonce) = stem.strip_prefix("coordinator-protection-resume-") {
                    (nonce, 32)
                } else if let Some(nonce) = stem.strip_prefix("history-protection-resume-") {
                    (nonce, 32)
                } else {
                    return Err(WalletError::RecoveryGuarded);
                };
                if nonce.len() != size
                    || !nonce
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
            let path = request.directory.join("service-captures").join(name);
            let bytes = crate::secret_store::read_private(&path, 1024 * 1024 + 512)?;
            selected
                .records
                .open(
                    &path,
                    crate::protected_records::RecordPurpose::BinaryOutput,
                    &bytes,
                    1024 * 1024,
                )
                .map_err(|_| WalletError::RecoveryGuarded)?;
        }
        let state = request.directory.join("runtime-client");
        eprintln!("S01B_OWNER_CHECKPOINT stage=CLIENT");
        let mut entries = entries(&state)?;
        entries.sort();
        // Opening a retained client must never create a missing context.
        if !entries.iter().any(|name| name == "context.json") {
            return Err(WalletError::RecoveryGuarded);
        }
        let root = Path::new(cec_core::pndr_wallet_s01b_binding::RUN_ROOT);
        if fs::symlink_metadata(root.join("o")).is_ok()
            || fs::symlink_metadata(root.join("o.control")).is_ok()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let client = selected
            .runtime_client(&root.join("o"), &state)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let unknown_id: String;
        let pause_id: String;
        let expected = if matches!(
            checkpoint,
            RetainedOwnerCheckpoint::FencedRestoration
                | RetainedOwnerCheckpoint::CompletedRestoration
        ) {
            if entries.len() != 7 {
                return Err(WalletError::RecoveryGuarded);
            }
            let ids = entries
                .iter()
                .filter_map(|name| name.strip_suffix(".request.json"))
                .collect::<Vec<_>>();
            if ids.len() != 2
                || ids.iter().any(|id| {
                    id.len() != 32
                        || !id
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let mut refund = None;
            let mut pause = None;
            for id in ids {
                let retained = client.load(id).map_err(|_| WalletError::RecoveryGuarded)?;
                let path = client
                    .request_file(&retained)
                    .map_err(|_| WalletError::RecoveryGuarded)?;
                let raw = crate::secret_store::read_private(
                    &path,
                    crate::runtime_client::RECORD_BYTES + 512,
                )?;
                let plain = selected
                    .records
                    .open(
                        &path,
                        crate::protected_records::RecordPurpose::RuntimeRecord,
                        &raw,
                        crate::runtime_client::RECORD_BYTES,
                    )
                    .map_err(|_| WalletError::RecoveryGuarded)?;
                let record: serde_json::Value =
                    serde_json::from_slice(&plain).map_err(|_| WalletError::RecoveryGuarded)?;
                let bytes = Zeroizing::new(
                    serde_json::to_vec(&record["request"])
                        .map_err(|_| WalletError::RecoveryGuarded)?,
                );
                let typed: crate::runtime_ipc::RuntimeRequest =
                    serde_json::from_slice(&bytes).map_err(|_| WalletError::RecoveryGuarded)?;
                match typed.command {
                    crate::runtime_ipc::TypedRuntimeCommand::Swap {
                        operation: crate::swap_owner::Command::Refund { fee: 1, .. },
                    } if refund.is_none() => refund = Some(id.to_owned()),
                    crate::runtime_ipc::TypedRuntimeCommand::Pause if pause.is_none() => {
                        pause = Some(id.to_owned())
                    }
                    _ => return Err(WalletError::RecoveryGuarded),
                }
            }
            unknown_id = refund.ok_or(WalletError::RecoveryGuarded)?;
            pause_id = pause.ok_or(WalletError::RecoveryGuarded)?;
            let mut expected = vec!["context.json".to_owned()];
            for id in [&unknown_id, &pause_id] {
                for suffix in ["request.json", "receipt.json", "delivery.lock"] {
                    expected.push(format!("{id}.{suffix}"));
                }
            }
            expected.sort();
            expected
        } else {
            unknown_id = "b96583ebfcec9d117a4c42e461abec60".to_owned();
            pause_id = "ba43be283032e0ddbedaab52996a3374".to_owned();
            let fixed: &[&str] = match checkpoint {
                RetainedOwnerCheckpoint::BeforeFirstDelivery => &[
                    "b96583ebfcec9d117a4c42e461abec60.request.json",
                    "context.json",
                ],
                RetainedOwnerCheckpoint::UnknownBeforeStart => &[
                    "b96583ebfcec9d117a4c42e461abec60.delivery.lock",
                    "b96583ebfcec9d117a4c42e461abec60.receipt.json",
                    "b96583ebfcec9d117a4c42e461abec60.request.json",
                    "context.json",
                ],
                RetainedOwnerCheckpoint::AfterPauseReopen
                | RetainedOwnerCheckpoint::ImportBeforeFence => &[
                    "b96583ebfcec9d117a4c42e461abec60.delivery.lock",
                    "b96583ebfcec9d117a4c42e461abec60.receipt.json",
                    "b96583ebfcec9d117a4c42e461abec60.request.json",
                    "ba43be283032e0ddbedaab52996a3374.delivery.lock",
                    "ba43be283032e0ddbedaab52996a3374.receipt.json",
                    "ba43be283032e0ddbedaab52996a3374.request.json",
                    "context.json",
                ],
                RetainedOwnerCheckpoint::FencedRestoration
                | RetainedOwnerCheckpoint::CompletedRestoration => unreachable!(),
            };
            fixed
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>()
        };
        if entries != expected {
            return Err(WalletError::RecoveryGuarded);
        }
        let retained = client
            .load(&unknown_id)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let path = client
            .request_file(&retained)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let bytes =
            crate::secret_store::read_private(&path, crate::runtime_client::RECORD_BYTES + 512)?;
        let plain = selected
            .records
            .open(
                &path,
                crate::protected_records::RecordPurpose::RuntimeRecord,
                &bytes,
                crate::runtime_client::RECORD_BYTES,
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let record: serde_json::Value =
            serde_json::from_slice(&plain).map_err(|_| WalletError::RecoveryGuarded)?;
        eprintln!("S01B_OWNER_CHECKPOINT stage=REQUEST_TYPE");
        // The wire command decoder uses RawValue; retain a JSON byte reader
        // instead of Value's in-memory deserializer for this type-only check.
        let request_bytes = Zeroizing::new(
            serde_json::to_vec(&record["request"]).map_err(|_| WalletError::RecoveryGuarded)?,
        );
        let request: crate::runtime_ipc::RuntimeRequest =
            serde_json::from_slice(&request_bytes).map_err(|_| WalletError::RecoveryGuarded)?;
        if !matches!(
            request.command,
            crate::runtime_ipc::TypedRuntimeCommand::Swap {
                operation: crate::swap_owner::Command::Refund { fee: 1, .. }
            }
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        if matches!(
            checkpoint,
            RetainedOwnerCheckpoint::UnknownBeforeStart
                | RetainedOwnerCheckpoint::AfterPauseReopen
                | RetainedOwnerCheckpoint::ImportBeforeFence
                | RetainedOwnerCheckpoint::FencedRestoration
                | RetainedOwnerCheckpoint::CompletedRestoration
        ) {
            use std::os::unix::fs::MetadataExt;
            let lock_path = state.join(format!("{unknown_id}.delivery.lock"));
            let lock = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&lock_path)
                .map_err(|_| WalletError::RecoveryGuarded)?;
            let info = lock.metadata().map_err(|_| WalletError::RecoveryGuarded)?;
            if !info.is_file()
                || info.uid() != unsafe { libc::geteuid() }
                || info.mode() & 0o7777 != 0o600
                || info.len() != 0
                || info.nlink() != 1
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let receipt = client
                .receipt_file(&retained)
                .map_err(|_| WalletError::RecoveryGuarded)?;
            let cipher = crate::secret_store::read_private(
                &receipt,
                crate::runtime_client::RECORD_BYTES + 512,
            )?;
            let plain = selected
                .records
                .open(
                    &receipt,
                    crate::protected_records::RecordPurpose::RuntimeRecord,
                    &cipher,
                    crate::runtime_client::RECORD_BYTES,
                )
                .map_err(|_| WalletError::RecoveryGuarded)?;
            let actual: serde_json::Value =
                serde_json::from_slice(&plain).map_err(|_| WalletError::RecoveryGuarded)?;
            let mut response = crate::runtime_ipc::RuntimeResponse::new(
                crate::runtime_ipc::ResponseStatus::Unknown,
            );
            response.error_code = Some(crate::runtime_ipc::ResponseCode::QueryCommand);
            response.command_id = retained.command_id().map(str::to_owned);
            let expected = serde_json::json!({"schema":"cec-wallet-runtime-client-receipt-v1","local_request_id":retained.local_request_id(),
                "request_sha256_hex":retained.request_sha256_hex(),"phase":"delivery_attempted_unknown","response":response});
            if actual != expected
                || !matches!(
                    client.deliver_once(&retained),
                    Err(crate::runtime_client::ClientError::AlreadyAttempted)
                )
            {
                return Err(WalletError::RecoveryGuarded);
            }
            if crate::secret_store::read_private(
                &receipt,
                crate::runtime_client::RECORD_BYTES + 512,
            )? != cipher
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let after =
                fs::symlink_metadata(lock_path).map_err(|_| WalletError::RecoveryGuarded)?;
            if after.dev() != info.dev()
                || after.ino() != info.ino()
                || after.len() != 0
                || after.mode() != info.mode()
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        if matches!(
            checkpoint,
            RetainedOwnerCheckpoint::AfterPauseReopen
                | RetainedOwnerCheckpoint::ImportBeforeFence
                | RetainedOwnerCheckpoint::FencedRestoration
                | RetainedOwnerCheckpoint::CompletedRestoration
        ) {
            use std::os::unix::fs::MetadataExt;
            let pause = client
                .load(&pause_id)
                .map_err(|_| WalletError::RecoveryGuarded)?;
            let read = |path: &Path, purpose, maximum| -> Result<Zeroizing<Vec<u8>>> {
                let raw = crate::secret_store::read_private(path, maximum + 512)?;
                selected
                    .records
                    .open(path, purpose, &raw, maximum)
                    .map_err(|_| WalletError::RecoveryGuarded)
            };
            let path = client
                .request_file(&pause)
                .map_err(|_| WalletError::RecoveryGuarded)?;
            let record: serde_json::Value = serde_json::from_slice(&read(
                &path,
                crate::protected_records::RecordPurpose::RuntimeRecord,
                crate::runtime_client::RECORD_BYTES,
            )?)
            .map_err(|_| WalletError::RecoveryGuarded)?;
            let request: crate::runtime_ipc::RuntimeRequest = serde_json::from_slice(
                &serde_json::to_vec(&record["request"])
                    .map_err(|_| WalletError::RecoveryGuarded)?,
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
            if !matches!(
                request.command,
                crate::runtime_ipc::TypedRuntimeCommand::Pause
            ) || pause.command_id().is_some()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let lock_path = state.join(format!("{pause_id}.delivery.lock"));
            let lock = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&lock_path)
                .map_err(|_| WalletError::RecoveryGuarded)?;
            let before = lock.metadata().map_err(|_| WalletError::RecoveryGuarded)?;
            if !before.is_file()
                || before.uid() != unsafe { libc::geteuid() }
                || before.mode() & 0o7777 != 0o600
                || before.len() != 0
                || before.nlink() != 1
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let receipt = client
                .receipt_file(&pause)
                .map_err(|_| WalletError::RecoveryGuarded)?;
            let raw = crate::secret_store::read_private(
                &receipt,
                crate::runtime_client::RECORD_BYTES + 512,
            )?;
            let actual: serde_json::Value = serde_json::from_slice(&read(
                &receipt,
                crate::protected_records::RecordPurpose::RuntimeRecord,
                crate::runtime_client::RECORD_BYTES,
            )?)
            .map_err(|_| WalletError::RecoveryGuarded)?;
            let observed = crate::runtime_ipc::RuntimeResponse::new(
                crate::runtime_ipc::ResponseStatus::Observed,
            );
            let expected = serde_json::json!({"schema":"cec-wallet-runtime-client-receipt-v1","local_request_id":pause.local_request_id(),
                "request_sha256_hex":pause.request_sha256_hex(),"phase":"reply_observed","response":observed});
            if actual != expected
                || !matches!(
                    client.deliver_once(&pause),
                    Err(crate::runtime_client::ClientError::AlreadyAttempted)
                )
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let output = read(
                &selected.directory.join("saved/pause-result.cec"),
                crate::protected_records::RecordPurpose::OperatorResult,
                crate::runtime_client::RECORD_BYTES,
            )?;
            let actual: serde_json::Value =
                serde_json::from_slice(&output).map_err(|_| WalletError::RecoveryGuarded)?;
            let mut expected =
                crate::runtime_client::OperatorResult::before_delivery(&client, &pause)
                    .map_err(|_| WalletError::RecoveryGuarded)?;
            expected.response = observed;
            if actual != serde_json::to_value(expected).map_err(|_| WalletError::RecoveryGuarded)?
                || crate::secret_store::read_private(
                    &receipt,
                    crate::runtime_client::RECORD_BYTES + 512,
                )? != raw
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let after =
                fs::symlink_metadata(lock_path).map_err(|_| WalletError::RecoveryGuarded)?;
            if after.ino() != before.ino()
                || after.dev() != before.dev()
                || after.mode() != before.mode()
                || after.len() != 0
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(binding)
    }
    /// Only the first original's public financial owner is exposed. This pure
    /// preview neither allocates a second account nor exports derivation authority.
    pub(crate) fn public_owner(&self) -> Result<Id> {
        let data = self.load()?;
        let namespace = match data.allocation.action {
            Action::Allocate { namespace, .. } => namespace,
            _ => return Err(WalletError::RecoveryGuarded),
        };
        let root = RootSecret::from_bytes(data.root);
        let leaf = root.derive_nam_account_seed(cec_wallet_keys::DerivationPath {
            version: DerivationVersion::DevV1,
            network_namespace: namespace,
            account_index: 0,
            purpose: cec_wallet_keys::Purpose::FinancialSeed,
        });
        crate::nam_owner_from_seed(leaf.borrow_for_nam())
    }
    /// Exact fresh S18 genesis proof. The authenticated root/leaf stays inside
    /// custody; the exact local genesis host receives only public ownership evidence.
    pub(crate) fn prove_genesis_ownership(
        &self,
        current: Credential<'_>,
        artifacts: &cec_nam::genesis_partition::OwnerArtifacts,
        instruction: Id,
    ) -> Result<cec_nam::genesis_partition::OwnerEvidence> {
        s18_genesis_custody_route(&self.directory)?;
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let data = self.load()?;
        if data.material.is_some()
            || data.catalog_phase != CatalogPhase::NeverCreated
            || data.allocation_receipt.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let namespace = match data.allocation.action {
            Action::Allocate { namespace, .. } => namespace,
            _ => return Err(WalletError::RecoveryGuarded),
        };
        let root = RootSecret::from_bytes(data.root);
        let leaf = root.derive_nam_account_seed(cec_wallet_keys::DerivationPath {
            version: DerivationVersion::DevV1,
            network_namespace: namespace,
            account_index: 0,
            purpose: cec_wallet_keys::Purpose::FinancialSeed,
        });
        let secret = crate::nam_spending_secret(leaf.borrow_for_nam())?;
        artifacts
            .prove(secret.field(), instruction)
            .map_err(|_| WalletError::Crypto)
    }
    fn authenticate_selected(
        &self,
        data: &Payload,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<()> {
        if request.directory != self.directory.join("account") {
            return Err(WalletError::Request);
        }
        let material = data.material.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        if material.phase != FinancialPhase::Initialized {
            return Err(WalletError::RecoveryGuarded);
        }
        let catalog = Catalog::open(
            &self.directory.join("catalog"),
            StorageKey::from_bytes(data.catalog_key),
            data.allocation.scope,
            data.catalog_expected.as_ref(),
        )
        .map_err(catalog_error)?;
        self.authenticate_selected_in_catalog(data, binding, request, env, &catalog)
    }
    pub(super) fn authenticate_selected_in_catalog(
        &self,
        data: &Payload,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        catalog: &Catalog,
    ) -> Result<()> {
        if request.directory != self.directory.join("account") {
            return Err(WalletError::Request);
        }
        let material = data.material.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        if material.phase != FinancialPhase::Initialized {
            return Err(WalletError::RecoveryGuarded);
        }
        let receipt = data
            .allocation_receipt
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        if receipt.command != data.allocation {
            return Err(WalletError::RecoveryGuarded);
        }
        let root = RootSecret::from_bytes(data.root);
        let account = AllocatedAccount::authenticate(
            catalog,
            &root,
            data.allocation.scope,
            receipt,
            receipt.path,
        )?;
        account.check_binding(catalog, binding, env)?;
        let identity = account.initialization_identity(binding, request, env)?;
        if material.request
            != setup::protected_request_bytes_for_owner(request, env, account.owner()?)?
            || material.association != identity.association
            || material.request_digest != identity.request_digest
            || material.backend != binding.backend
            || &material.secrets[..32] != identity.leaf.borrow_for_nam()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    pub(super) fn issue(&self, data: &Payload, binding: &AccountBinding) -> Result<SelectedOwner> {
        let m = data.material.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let op = m.operation.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let backend = op.backend.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        OriginalBackendCredential::from_custody(backend)?;
        let context = context_id(binding);
        let directory = self.directory.join("account");
        Ok(SelectedOwner {
            records: SelectedRecordKey::from_persisted(
                op.record_key,
                self.id,
                m.association,
                context,
                &directory,
            )
            .map_err(|_| WalletError::RecoveryGuarded)?,
            directory,
            vault_id: self.id,
            association: m.association,
            request_digest: m.request_digest,
            context,
            secrets: Zeroizing::new(m.secrets.clone()),
            wrapping: parsed_identity(&m.wrapping)?,
            annotation: parsed_identity(&op.annotation_identity)?,
            cache_key: Zeroizing::new(op.cache_key),
            recovery_key: Zeroizing::new(op.recovery_key),
            backend: Zeroizing::new(backend.clone()),
            original: Original(
                m.original
                    .as_ref()
                    .ok_or(WalletError::RecoveryGuarded)?
                    .as_slice()
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?,
            ),
            service_policy: self.service_policy_reader(data)?,
            account_context: binding.context,
            enrolled: op.phase == OperationPhase::Enrolled,
            restored: None,
        })
    }
    /// Reacquire the service-policy reader after a local metadata anchor
    /// advances CURRENT. The persisted selected payment owner must be the
    /// same original. This does not start an actor or change service policy.
    pub(crate) fn refresh_selected_service_policy(&self, owner: &mut SelectedOwner) -> Result<()> {
        if owner.restored.is_some() {
            return Ok(());
        }
        let data = self.load()?;
        let material = data.material.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        if owner.vault_id != self.id
            || owner.directory != self.directory.join("account")
            || owner.association != material.association
            || owner.request_digest != material.request_digest
            || material.original.as_deref() != Some(owner.original.0.as_slice())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        owner.service_policy = self.service_policy_reader(&data)?;
        Ok(())
    }
    /// Commit independent operational keys and the actual original backend
    /// credential before any dependent delivery factors or authority records.
    pub(crate) fn enroll(
        &mut self,
        current: Credential<'_>,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<SelectedOwner> {
        if env.original_height == 0 {
            return Err(WalletError::RecoveryGuarded);
        }
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let mut data = self.load()?;
        self.authenticate_selected(&data, binding, request, env)?;
        require_marker(&request.directory, self.id)?;
        require_marker(&request.directory.join("keyring"), self.id)?;
        if data.material.as_ref().unwrap().operation.is_none() {
            data.material.as_mut().unwrap().operation = Some(Operational {
                record_key: random()?,
                recovery_key: random()?,
                cache_key: random()?,
                annotation_identity: x25519::Identity::generate()
                    .to_string()
                    .expose_secret()
                    .as_bytes()
                    .to_vec(),
                backend: None,
                phase: OperationPhase::Keys,
                restore: None,
            });
            self.save(&data, &current, b"operation-keys")?;
        }
        if data
            .material
            .as_ref()
            .unwrap()
            .operation
            .as_ref()
            .unwrap()
            .phase
            == OperationPhase::Keys
        {
            let original = Original(
                data.material
                    .as_ref()
                    .unwrap()
                    .original
                    .as_ref()
                    .ok_or(WalletError::RecoveryGuarded)?
                    .as_slice()
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?,
            );
            let worker = PinnedArchiveWorker::pin_protected_selected(
                &env.archive_worker.path,
                env.archive_worker.sha256,
                &request.directory,
                &original,
            )?;
            let candidate = worker.enroll_protected_original(&original, &request.directory)?;
            let op = data.material.as_mut().unwrap().operation.as_mut().unwrap();
            op.backend = Some(candidate.custody_bytes().to_vec());
            op.phase = OperationPhase::Backend;
            self.save(&data, &current, b"operation-backend")?;
        }
        let selected = self.issue(&data, binding)?;
        if !selected.enrolled {
            let material = data.material.as_ref().unwrap();
            selected.retain(
                &selected.directory.join("setup-secrets"),
                &material.secrets,
                224,
            )?;
            selected.retain(
                &selected.directory.join("setup-command"),
                &material.request,
                32768,
            )?;
            selected.retain(
                &selected.directory.join("recovery-backend"),
                &selected.backend,
                234,
            )?;
            setup::enroll_selected(request, env, &selected)?;
            data.material
                .as_mut()
                .unwrap()
                .operation
                .as_mut()
                .unwrap()
                .phase = OperationPhase::Enrolled;
            self.save(&data, &current, b"operation-enrolled")?;
        }
        self.issue(&data, binding)
    }
    /// Read the original receiving evidence without reconstructing financial
    /// genesis/proving artifacts or issuing a selected operational capability.
    /// Independent account/context expectations still come from the native host.
    pub(crate) fn receiving_observation_for_account(
        &self,
        current: Credential<'_>,
        binding: &AccountBinding,
    ) -> Result<ReceivingObservation> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let configuration = self.configuration_check()?;
        if !configuration() {
            return Err(WalletError::RecoveryGuarded);
        }
        let account = self.network_account_binding(binding)?;
        let data = self.load()?;
        let material = data.material.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let operation = material
            .operation
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        if material.phase != FinancialPhase::Initialized
            || operation.phase != OperationPhase::Enrolled
            || operation.restore.is_some()
            || material.backend != binding.backend
            || material.secrets.len() != 224
            || material.wallet_id == [0; 32]
            || material.association == [0; 32]
            || material.request.is_empty()
            || material.request.len() > 32768
            || <Id>::from(Sha256::digest(&material.request)) != material.request_digest
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let expected = [
            binding.context.network,
            binding.context.configuration,
            binding.context.profile,
            binding.context.genesis,
            material.wallet_id,
        ]
        .concat();
        if material.original.as_deref() != Some(expected.as_slice()) {
            return Err(WalletError::RecoveryGuarded);
        }
        if crate::nam_owner_from_seed(
            material.secrets[..32]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        )? != account.owner
        {
            return Err(WalletError::RecoveryGuarded);
        }
        // Authenticate receiving/change public roots against canonical retained
        // owner scalars. Importing recovery material here produces no signature.
        for (secret, public) in [(96, 128), (160, 192)] {
            let root = material.secrets[public..public + 32]
                .try_into()
                .map_err(|_| WalletError::Artifact)?;
            cec_crypto::pndr_contacts::ContactIssuer::import_owner_recovery(
                cec_crypto::pndr_contacts::OwnerRecoveryMaterial::from_owner_recovery_bytes(
                    material.secrets[secret..secret + 32]
                        .try_into()
                        .map_err(|_| WalletError::Artifact)?,
                ),
                cec_crypto::pndr_contacts::ContactPublicKey::parse(root)
                    .map_err(|_| WalletError::Artifact)?,
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        }
        require_marker(&self.directory.join("account"), self.id)?;
        require_marker(&self.directory.join("account/keyring"), self.id)?;
        // issue() remains lexical: no SelectedOwner, secrets, backend or writer
        // capability escapes this observation-only method.
        let observation = self.issue(&data, binding)?.receiving_observation()?;
        if !configuration() {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(observation)
    }
    /// Reauthenticate the same Catalog receipt and setup intent. Current signed
    /// financial progress is checked by the storage/service opening engine.
    pub(crate) fn selected_owner(
        &self,
        current: Credential<'_>,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<SelectedOwner> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let data = self.load()?;
        self.authenticate_selected(&data, binding, request, env)?;
        require_marker(&request.directory, self.id)?;
        require_marker(&request.directory.join("keyring"), self.id)?;
        let selected = self.issue(&data, binding)?;
        if !selected.enrolled {
            return Err(WalletError::RecoveryGuarded);
        }
        for (name, max) in [
            ("setup-secrets", 224),
            ("setup-command", 32768),
            ("original", 160),
            ("recovery-backend", 234),
            ("identity-ready", 32),
        ] {
            selected.read(&selected.directory.join(name), max)?;
        }
        Ok(selected)
    }
    /// One retained verifier diagnosis: authenticate the existing allocation,
    /// original request and operational custody without resuming any phase.
    #[cfg(test)]
    pub(crate) fn verifier_diagnostic_selected_owner(
        &self,
        current: Credential<'_>,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<SelectedOwner> {
        let binding = self.verifier_diagnostic_account_binding(env)?;
        self.selected_owner(current, &binding, request, env)
    }

    #[cfg(test)]
    pub(crate) fn verifier_diagnostic_account_binding(
        &self,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<AccountBinding> {
        let data = self.load()?;
        let material = data.material.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        Ok(AccountBinding {
            context: crate::wallet_accounts::AccountContext::from_setup(env),
            backend: material.backend.clone(),
        })
    }

    /// Reauthenticate retained vault/Catalog and the actual saved encrypted kit.
    /// This does not read the original financial wallet or keyring.
    pub(crate) fn recovery_custody(
        &self,
        current: Credential<'_>,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<SelectedOwner> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let data = self.load()?;
        self.authenticate_selected(&data, binding, request, env)?;
        let selected = self.issue(&data, binding)?;
        if !selected.enrolled {
            return Err(WalletError::RecoveryGuarded);
        }
        selected.check_saved_recovery()?;
        Ok(selected)
    }
    /// Exact native Restore admission already occurred. Issue only the selected
    /// leaf so the coordinator can drop master custody before the unchanged
    /// restore engine's saved-kit semantic worker and financial effects.
    pub(crate) fn recovery_custody_for_action(
        &self,
        current: Credential<'_>,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<SelectedOwner> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let data = self.load()?;
        self.authenticate_selected(&data, binding, request, env)?;
        let selected = self.issue(&data, binding)?;
        if !selected.enrolled {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(selected)
    }

    /// Password reopen of the actual completed same-account restore. Current
    /// signed writer authority and encrypted financial state are rechecked on open.
    pub(crate) fn selected_recovered_owner(
        &self,
        current: Credential<'_>,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<SelectedOwner> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let data = self.load()?;
        self.authenticate_selected(&data, binding, request, env)?;
        let m = data.material.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let op = m.operation.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let scope = op
            .restore
            .as_ref()
            .filter(|s| s.created)
            .ok_or(WalletError::RecoveryGuarded)?;
        require_marker(&scope.directory, self.id)?;
        let records = SelectedRecordKey::from_persisted(
            op.recovery_key,
            self.id,
            m.association,
            context_id(binding),
            &scope.directory,
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
        self.issue(&data, binding)?
            .reopen_recovered(&scope.directory, records)
    }
    /// Select one durable same-account recovery destination before creating it.
    /// Loss of an already-created destination is guarded, never a fresh restore.
    pub(crate) fn prepare_restore_records(
        &mut self,
        current: Credential<'_>,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        destination: &Path,
    ) -> Result<SelectedRecordKey> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let mut data = self.load()?;
        self.authenticate_selected(&data, binding, request, env)?;
        if destination.starts_with(&self.directory) || self.directory.starts_with(destination) {
            return Err(WalletError::Request);
        }
        setup::private_directory(destination.parent().ok_or(WalletError::Permissions)?)?;
        let operation = data
            .material
            .as_ref()
            .unwrap()
            .operation
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        if operation.phase != OperationPhase::Enrolled {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(scope) = &operation.restore {
            if scope.directory != destination {
                return Err(WalletError::RecoveryGuarded);
            }
        } else {
            if fs::symlink_metadata(destination).is_ok() {
                return Err(WalletError::RecoveryGuarded);
            }
            data.material
                .as_mut()
                .unwrap()
                .operation
                .as_mut()
                .unwrap()
                .restore = Some(RestoreScope {
                directory: destination.into(),
                created: false,
            });
            self.save(&data, &current, b"restore-selected")?;
        }
        let scope = data
            .material
            .as_ref()
            .unwrap()
            .operation
            .as_ref()
            .unwrap()
            .restore
            .as_ref()
            .unwrap();
        if scope.created {
            require_marker(destination, self.id)?;
            setup::private_directory(destination)?;
        } else {
            match fs::symlink_metadata(destination) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    setup::new_directory(destination)?
                }
                Ok(_) => {
                    setup::private_directory(destination)?;
                    for e in fs::read_dir(destination).map_err(|_| WalletError::Io)? {
                        if e.map_err(|_| WalletError::Io)?.file_name() != MARKER {
                            return Err(WalletError::RecoveryGuarded);
                        }
                    }
                }
                Err(_) => return Err(WalletError::Io),
            }
            if !destination.join(MARKER).exists() {
                write_metadata(
                    &destination.join(MARKER),
                    &local_custody::marker_bytes(self.id),
                )?;
            }
            require_marker(destination, self.id)?;
            data.material
                .as_mut()
                .unwrap()
                .operation
                .as_mut()
                .unwrap()
                .restore
                .as_mut()
                .unwrap()
                .created = true;
            self.save(&data, &current, b"restore-created")?;
        }
        let m = data.material.as_ref().unwrap();
        let op = m.operation.as_ref().unwrap();
        SelectedRecordKey::from_persisted(
            op.recovery_key,
            self.id,
            m.association,
            context_id(binding),
            destination,
        )
        .map_err(|_| WalletError::RecoveryGuarded)
    }
}
impl SelectedOwner {
    pub(crate) fn expected_kit_account(
        &self,
    ) -> Result<crate::pndr_recovery_kit::ExpectedKitAccount> {
        let o = &self.original.0;
        Ok(crate::pndr_recovery_kit::ExpectedKitAccount {
            owner: crate::nam_owner_from_seed(
                self.secrets[..32]
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?,
            )?,
            network: o[..32].try_into().unwrap(),
            config: o[32..64].try_into().unwrap(),
            profile: o[64..96].try_into().unwrap(),
            genesis: o[96..128].try_into().unwrap(),
            association: self.association,
        })
    }
    pub(crate) fn with_kit_custody<T>(
        &self,
        trust: &crate::pndr_recovery_kit::KitTrust,
        f: impl FnOnce(&crate::pndr_recovery_kit::ProtectedKitCustody<'_>) -> Result<T>,
    ) -> Result<T> {
        if trust.original != self.original.0
            || trust.receive_root != self.secrets[128..160]
            || trust.change_root != self.secrets[192..224]
        {
            #[cfg(test)]
            eprintln!("S01B_KIT_CUSTODY stage=TRUST_BINDING class=RECOVERY_GUARDED");
            return Err(WalletError::RecoveryGuarded);
        }
        let expected = self.expected_kit_account().inspect_err(|_error| {
            #[cfg(test)]
            eprintln!("S01B_KIT_CUSTODY stage=EXPECTED_ACCOUNT class={_error}");
        })?;
        let credential =
            OriginalBackendCredential::from_custody(&self.backend).inspect_err(|_error| {
                #[cfg(test)]
                eprintln!("S01B_KIT_CUSTODY stage=CREDENTIAL class={_error}");
            })?;
        let records = SelectedRecordKey::from_persisted(
            *self.recovery_key,
            self.vault_id,
            self.association,
            self.context,
            &self.directory,
        )
        .map_err(|_| {
            #[cfg(test)]
            eprintln!("S01B_KIT_CUSTODY stage=SCOPED_KEY class=RECOVERY_GUARDED");
            WalletError::RecoveryGuarded
        })?;
        f(&crate::pndr_recovery_kit::ProtectedKitCustody {
            vault_id: self.vault_id,
            trust,
            expected: &expected,
            credential: &credential,
            identity: &self.wrapping,
            records: &records,
            authority_root: &self.directory,
        })
    }
    /// Challenge real service protection and bind the original receiving routes.
    pub(crate) fn protect(
        &self,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: crate::pndr_owner_runtime::ServiceSettings,
        history_trust: PathBuf,
    ) -> Result<setup::ProtectedEnrollment> {
        if request.directory != self.directory
            || <Id>::from(Sha256::digest(setup::protected_request_bytes_for_owner(
                request,
                env,
                self.public_owner()?,
            )?)) != self.request_digest
        {
            return Err(WalletError::RecoveryGuarded);
        }
        setup::protect_selected(request, env, settings, history_trust, self)
    }
    /// Open the same selected owner for bounded local storage operations. This
    /// acquires the existing financial writer and rechecks live signed authority.
    pub(crate) fn open_current(
        &self,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &crate::pndr_owner_runtime::ServiceSettings,
        deadline: Instant,
    ) -> Result<crate::CurrentWallet> {
        self.open_current_with(request, env, settings, deadline, || Ok(()))
            .map(|(current, ())| current)
    }
    pub(crate) fn open_current_for_direct_history_repair(
        &self,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &crate::pndr_owner_runtime::ServiceSettings,
        deadline: Instant,
        expected_revision: Option<u64>,
    ) -> Result<(crate::CurrentWallet, u64)> {
        self.open_current_with(request, env, settings, deadline, || {
            let revision = self.direct_service_route_revision()?;
            if expected_revision.is_some_and(|expected| expected != revision) {
                return Err(WalletError::RecoveryGuarded);
            }
            Ok(revision)
        })
    }
    fn open_current_with<T>(
        &self,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &crate::pndr_owner_runtime::ServiceSettings,
        deadline: Instant,
        check_route: impl Fn() -> Result<T>,
    ) -> Result<(crate::CurrentWallet, T)> {
        if self.restored.is_some() {
            check_route()?;
            let current = self.restored_open_current(request, env, settings, deadline)?;
            return Ok((current, check_route()?));
        }
        if request.directory != self.directory
            || <Id>::from(Sha256::digest(setup::protected_request_bytes_for_owner(
                request,
                env,
                self.public_owner()?,
            )?)) != self.request_digest
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let _lease = self.setup_lease()?;
        let route = check_route()?;
        let services = setup::selected_services(self, env, settings)?;
        let (mut wallet, view) = services.reopen_published(
            &self.directory.join("wallet/indexed-objects-v2"),
            &self.directory.join("keyring"),
            self.original.0[128..].try_into().unwrap(),
            Some(deadline),
        )?;
        self.check_store(&mut wallet.store)?;
        let current = crate::CurrentWallet {
            wallet,
            view,
            genesis: env.genesis.clone(),
            config: crate::cli::Config {
                wallet_dir: self.directory.join("wallet"),
                api_address: "127.0.0.1:1".parse().unwrap(),
                native_observer: env.history_helper.into(),
                engine_genesis_file: env.engine_genesis.into(),
                history_cache: env.history_blocks.into(),
                public_pages_v2: Some(self.directory.join("public-pages")),
            },
        };
        Ok((current, route))
    }
    #[cfg(test)]
    pub(crate) fn save_recovery(
        &self,
        enrollment: &setup::ProtectedEnrollment,
        output: &Path,
        card: &Path,
    ) -> Result<crate::pndr_recovery_kit::BoundKitCheckReport> {
        self.save_recovery_guarded(enrollment, output, card, &|| Ok(()))
    }

    pub(crate) fn save_recovery_guarded(
        &self,
        enrollment: &setup::ProtectedEnrollment,
        output: &Path,
        card: &Path,
        current: &dyn Fn() -> Result<()>,
    ) -> Result<crate::pndr_recovery_kit::BoundKitCheckReport> {
        if enrollment.directory != self.directory || enrollment.trust.original != self.original.0 {
            return Err(WalletError::RecoveryGuarded);
        }
        if output == card {
            return Err(WalletError::RecoveryGuarded);
        }
        for path in [output, card] {
            self.records
                .validate_path(path, 1)
                .map_err(|_| WalletError::Permissions)?;
        }
        let _lease = self.setup_lease()?;
        let exported_path = self.directory.join("saved-kit-exported");
        let checked_path = self.directory.join("saved-kit-checked");
        let selection = SavedSelection {
            kit: output.into(),
            card: card.into(),
            worker: enrollment.worker.path.clone(),
            worker_sha: enrollment.worker.sha256,
            until: enrollment.trust.required_until,
            context: enrollment.context,
        };
        let selection_path = self.directory.join("saved-recovery-selection");
        let encoded =
            Zeroizing::new(serde_json::to_vec(&selection).map_err(|_| WalletError::Artifact)?);
        // Record the exact destination pair and owning trust before the first
        // output can persist. The kit exporter resumes only this same pair and
        // preserves the already committed protected kit payload.
        let completed = self.has_record(&checked_path)?;
        if completed && !self.has_record(&selection_path)? {
            return Err(WalletError::RecoveryGuarded);
        }
        use crate::wallet_recovery_package::files;
        if !files::exists(output)? && files::exists(card)? {
            return Err(WalletError::RecoveryGuarded);
        }
        current()?;
        self.retain(&selection_path, &encoded, 8192)?;
        if completed {
            // If a prior check committed, validate the retained files. Never
            // recreate an absent original from a completed selection.
            return self.check_saved_recovery_report();
        }
        let mut files = Vec::new();
        for source in &enrollment.files {
            let bytes = if source.path.starts_with(&self.directory) {
                self.read(&source.path, 65536)?
            } else if crate::receiver_endpoint::operational_owner(&self.directory)
                && source.role == crate::pndr_recovery_kit::KitFileRole::ServiceRecovery
            {
                let proof = crate::receiver_endpoint::reopen_custody(
                    self.records(), Sha256::digest(self.original.0).into(),
                )?;
                Zeroizing::new(proof.original_service_kit()?.to_vec())
            } else {
                if !crate::pndr_owner_services::installed_provider_projection(&self.directory, &source.path) {
                    crate::protected_worker::require_tmpfs(
                        source.path.parent().ok_or(WalletError::Permissions)?,
                    )?;
                }
                Zeroizing::new(crate::secret_store::read_private(
                    &source.path,
                    4 * 1024 * 1024,
                )?)
            };
            files.push((source.role, bytes));
        }
        let report = self.with_kit_custody(&enrollment.trust, |custody| {
            crate::pndr_recovery_kit::SoftwareRecoveryKitV1::export_protected(
                custody,
                files,
                &enrollment.worker,
                output,
                card,
                current,
            )
        })?;
        current()?;
        self.retain(&exported_path, &enrollment.context, 32)?;
        current()?;
        self.retain(&checked_path, &enrollment.context, 32)?;
        Ok(report)
    }
    /// Exact authenticated saved recovery source, without returning kit material.
    /// The hash remains native correlation data and grants no recovery authority.
    pub(crate) fn saved_recovery_binding(&self) -> Result<Id> {
        let selection_raw = self.read(&self.directory.join("saved-recovery-selection"), 8192)?;
        self.saved_recovery_binding_from(&selection_raw)
    }
    fn saved_recovery_binding_from(&self, selection_raw: &[u8]) -> Result<Id> {
        let selection: SavedSelection =
            serde_json::from_slice(selection_raw).map_err(|_| WalletError::RecoveryGuarded)?;
        let mut hash = Sha256::new();
        hash.update(b"CEC-S02-SAVED-RECOVERY-v1");
        hash.update(self.interaction_scope());
        hash.update(selection_raw);
        for (path, maximum) in [
            (
                &selection.kit,
                3 * 1024 * 1024 + crate::protected_records::OVERHEAD,
            ),
            (&selection.card, 233 + crate::protected_records::OVERHEAD),
        ] {
            // Selected path admission is mandatory even for these ciphertexts.
            if !path.starts_with(&self.directory) {
                return Err(WalletError::RecoveryGuarded);
            }
            setup::private_directory(path.parent().ok_or(WalletError::Permissions)?)?;
            let bytes = Zeroizing::new(crate::secret_store::read_private(path, maximum)?);
            hash.update((bytes.len() as u64).to_le_bytes());
            hash.update(bytes.as_slice());
        }
        Ok(hash.finalize().into())
    }

    /// Native-only capture of the exact saved inner kit and authenticated card.
    /// No wrapping identity, backend key or plaintext legacy setup is exported.
    pub(crate) fn portable_original(
        &self,
        path: cec_wallet_keys::DerivationPath,
    ) -> Result<(
        crate::wallet_recovery_package::wire::Factor,
        crate::pndr_recovery_kit::KitTrust,
        crate::pndr_recovery_kit::ExpectedKitAccount,
    )> {
        use crate::protected_records::{OVERHEAD, RecordPurpose};
        if !self.enrolled {
            return Err(WalletError::RecoveryGuarded);
        }
        let selection: SavedSelection = serde_json::from_slice(&read_portable_source(
            &self.records,
            &self.directory.join("saved-recovery-selection"),
            8192,
        )?)
        .map_err(|_| WalletError::Artifact)?;
        if selection.kit == selection.card
            || !selection.kit.starts_with(&self.directory)
            || !selection.card.starts_with(&self.directory)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let trust = crate::pndr_recovery_kit::KitTrust {
            original: self.original.0,
            receive_root: self.secrets[128..160].try_into().unwrap(),
            change_root: self.secrets[192..224].try_into().unwrap(),
            required_until: selection.until,
            transport: crate::pndr_recovery_kit::TransportMode::Off,
        };
        for name in [
            "protection-context",
            "saved-kit-exported",
            "saved-kit-checked",
        ] {
            if read_portable_source(&self.records, &self.directory.join(name), 32)?.as_slice()
                != selection.context
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        if read_portable_source(&self.records, &self.directory.join("protection-ready"), 32)?
            .as_slice()
            != Sha256::digest(self.original.0).as_slice()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.with_kit_custody(&trust, |custody| {
            let kit = custody
                .records
                .open(
                    &selection.kit,
                    RecordPurpose::RecoveryKit,
                    &crate::secret_store::read_private(&selection.kit, 3 * 1024 * 1024 + OVERHEAD)?,
                    3 * 1024 * 1024,
                )
                .map_err(|_| WalletError::Encryption)?;
            let card = custody
                .records
                .open(
                    &selection.card,
                    RecordPurpose::RecoveryCard,
                    &crate::secret_store::read_private(&selection.card, 233 + OVERHEAD)?,
                    233,
                )
                .map_err(|_| WalletError::Encryption)?;
            // This is the saved CECS26KIT v2 body, unchanged. The shared checker
            // subsequently validates its framing, originals and backend proof.
            let card = super::capture::strict_card(&card, &trust)?;
            Ok((
                crate::wallet_recovery_package::wire::Factor {
                    path,
                    association: self.association,
                    kit,
                    card,
                },
                trust.clone(),
                self.expected_kit_account()?,
            ))
        })
    }

    pub(super) fn portable_record_key(&self) -> Result<SelectedRecordKey> {
        if !self.enrolled {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(self.records.clone())
    }

    /// Historical source records remain byte-for-byte bound to authenticated
    /// custody. Merely checking an active compiled genesis would establish a
    /// different claim and is not needed for this inactive capture boundary.
    pub(super) fn check_portable_source_records(
        &self,
        request: &[u8],
        archive: &crate::pndr_recovery_kit::ArchiveWorkerPin,
    ) -> Result<()> {
        if !self.enrolled {
            return Err(WalletError::RecoveryGuarded);
        }
        for (name, expected, cap) in [
            ("setup-command", request, 32768),
            ("setup-secrets", self.secrets.as_slice(), 224),
            ("original", self.original.0.as_slice(), 160),
            ("recovery-backend", self.backend.as_slice(), 234),
        ] {
            if read_portable_source(&self.records, &self.directory.join(name), cap)?.as_slice()
                != expected
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        if read_portable_source(&self.records, &self.directory.join("identity-ready"), 32)?
            .as_slice()
            != Sha256::digest(self.original.0).as_slice()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let selection: SavedSelection = serde_json::from_slice(&read_portable_source(
            &self.records,
            &self.directory.join("saved-recovery-selection"),
            8192,
        )?)
        .map_err(|_| WalletError::Artifact)?;
        // Compare the original descriptor without requiring the old executable
        // to exist. Full kit checking uses independently selected software.
        if selection.worker != archive.path || selection.worker_sha != archive.sha256 {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    /// Source generations and exact inode/byte identities, never private values.
    pub(crate) fn portable_source_binding(&self) -> Result<Id> {
        use std::os::unix::fs::MetadataExt;
        let selection_raw = read_portable_source(
            &self.records,
            &self.directory.join("saved-recovery-selection"),
            8192,
        )?;
        let selection: SavedSelection =
            serde_json::from_slice(&selection_raw).map_err(|_| WalletError::Artifact)?;
        let mut hash = Sha256::new();
        hash.update(b"CEC-W05-PROTECTED-ORIGINAL-SOURCE-v1\0");
        hash.update(self.saved_recovery_binding_from(&selection_raw)?);
        let mut paths: Vec<_> = [
            ("setup-command", 32768),
            ("setup-secrets", 224),
            ("original", 160),
            ("recovery-backend", 234),
            ("identity-ready", 32),
            ("saved-recovery-selection", 8192),
            ("protection-context", 32),
            ("saved-kit-exported", 32),
            ("saved-kit-checked", 32),
            ("protection-ready", 32),
        ]
        .into_iter()
        .map(|(name, cap)| {
            (
                self.directory.join(name),
                cap + crate::protected_records::OVERHEAD,
            )
        })
        .collect();
        paths.push((
            selection.kit,
            3 * 1024 * 1024 + crate::protected_records::OVERHEAD,
        ));
        paths.push((selection.card, 233 + crate::protected_records::OVERHEAD));
        for (path, maximum) in paths {
            let meta = fs::symlink_metadata(&path).map_err(|_| WalletError::Io)?;
            let raw = Zeroizing::new(crate::secret_store::read_private(&path, maximum)?);
            let after = fs::symlink_metadata(&path).map_err(|_| WalletError::Io)?;
            if (meta.dev(), meta.ino(), meta.len()) != (after.dev(), after.ino(), after.len()) {
                return Err(WalletError::RecoveryGuarded);
            }
            hash.update(meta.dev().to_be_bytes());
            hash.update(meta.ino().to_be_bytes());
            hash.update(meta.len().to_be_bytes());
            hash.update(Sha256::digest(raw.as_slice()));
        }
        Ok(hash.finalize().into())
    }

    pub(crate) fn materialize_b04_original_services(
        &self,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        expected: &crate::pndr_recovery_kit::ExpectedKitAccount,
        worker: &crate::pndr_recovery_kit::ArchiveWorkerPin,
    ) -> Result<crate::pndr_recovery_kit::OriginalServiceInputs> {
        if !self.enrolled
            || self.restored.is_some()
            || self.directory.as_os_str()
                != Path::new(cec_core::pndr_dpos_b04_binding::RECIPIENT_ROOT).as_os_str()
            || self.expected_kit_account()? != *expected
        {
            return Err(WalletError::RecoveryGuarded);
        }
        crate::pndr_recovery_kit::check_b04_service_context(genesis, expected, "q", worker)?;
        let selection: SavedSelection = serde_json::from_slice(
            &self.read(&self.directory.join("saved-recovery-selection"), 8192)?,
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
        if selection.worker != worker.path || selection.worker_sha != worker.sha256 {
            return Err(WalletError::RecoveryGuarded);
        }
        for name in [
            "protection-context",
            "saved-kit-exported",
            "saved-kit-checked",
        ] {
            if self.read(&self.directory.join(name), 32)?.as_slice() != selection.context {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        if self
            .read(&self.directory.join("protection-ready"), 32)?
            .as_slice()
            != Sha256::digest(self.original.0).as_slice()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let trust = crate::pndr_recovery_kit::KitTrust {
            original: self.original.0,
            receive_root: self.secrets[128..160].try_into().unwrap(),
            change_root: self.secrets[192..224].try_into().unwrap(),
            required_until: selection.until,
            transport: crate::pndr_recovery_kit::TransportMode::Off,
        };
        self.with_kit_custody(&trust, |custody| {
            let inputs = crate::pndr_recovery_kit::SoftwareRecoveryKitV1::materialize_protected(
                custody,
                worker,
                &selection.kit,
                &selection.card,
            )?;
            crate::pndr_recovery_kit::retain_b04_service_inputs(
                inputs.path(),
                genesis,
                expected,
                "q",
                worker,
            )
        })
    }

    /// Rewrap only the saved original kit/card for this selected account. The
    /// current path-bound envelope format permits destinations under this same
    /// authenticated custody root; this is not a portable plaintext export.
    pub(crate) fn export_saved_recovery(
        &self,
        expected_source: Id,
        output: &Path,
        card: &Path,
        validate_destination: impl Fn(&Path) -> Result<()>,
    ) -> Result<()> {
        if self.saved_recovery_binding()? != expected_source || output == card {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_saved_recovery()?;
        let selection: SavedSelection = serde_json::from_slice(
            &self.read(&self.directory.join("saved-recovery-selection"), 8192)?,
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
        let trust = crate::pndr_recovery_kit::KitTrust {
            original: self.original.0,
            receive_root: self.secrets[128..160].try_into().unwrap(),
            change_root: self.secrets[192..224].try_into().unwrap(),
            required_until: selection.until,
            transport: crate::pndr_recovery_kit::TransportMode::Off,
        };
        self.with_kit_custody(&trust, |custody| {
            use crate::protected_records::{OVERHEAD, RecordPurpose};
            let paths = [
                (
                    &selection.kit,
                    output,
                    RecordPurpose::RecoveryKit,
                    3 * 1024 * 1024,
                ),
                (&selection.card, card, RecordPurpose::RecoveryCard, 233),
            ];
            // Refuse either existing/substituted destination before publishing.
            for (_, destination, _, maximum) in &paths {
                validate_destination(destination)?;
                custody
                    .records
                    .validate_path(destination, *maximum)
                    .map_err(|_| WalletError::RecoveryGuarded)?;
                if fs::symlink_metadata(destination).is_ok() {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
            for (source, destination, purpose, maximum) in paths {
                let saved = Zeroizing::new(crate::secret_store::read_private(
                    source,
                    maximum + OVERHEAD,
                )?);
                let plain = custody
                    .records
                    .open(source, purpose, &saved, maximum)
                    .map_err(|_| WalletError::Encryption)?;
                let sealed = custody
                    .records
                    .seal(destination, purpose, &plain, maximum)
                    .map_err(|_| WalletError::Encryption)?;
                validate_destination(destination)?;
                write_metadata(destination, &sealed)?;
            }
            // Success still requires the original semantic/worker saved-file check.
            crate::pndr_recovery_kit::SoftwareRecoveryKitV1::check_protected(
                custody,
                &crate::pndr_recovery_kit::ArchiveWorkerPin {
                    path: selection.worker.clone(),
                    sha256: selection.worker_sha,
                },
                output,
                card,
            )
            .map(|_| ())
        })
    }

    /// Bind recovery to this actual saved original, never a caller-selected
    /// replacement file or current-device reconstruction.
    pub(crate) fn check_native_recovery_request(
        &self,
        request: &crate::pndr_owner_restore::OwnerRestoreRequest,
        card: &Path,
    ) -> Result<()> {
        let selection: SavedSelection = serde_json::from_slice(
            &self.read(&self.directory.join("saved-recovery-selection"), 8192)?,
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
        if request.kit.kit != selection.kit
            || card != selection.card
            || request.kit.worker.path != selection.worker
            || request.kit.worker.sha256 != selection.worker_sha
            || request.kit.trust.required_until != selection.until
            || request.kit.trust.transport != crate::pndr_recovery_kit::TransportMode::Off
        {
            return Err(WalletError::RecoveryGuarded);
        }
        for name in [
            "protection-context",
            "saved-kit-exported",
            "saved-kit-checked",
        ] {
            if self.read(&self.directory.join(name), 32)?.as_slice() != selection.context {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        if self
            .read(&self.directory.join("protection-ready"), 32)?
            .as_slice()
            != Sha256::digest(self.original.0).as_slice()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.with_kit_custody(&request.kit.trust, |_| Ok(()))
    }

    #[cfg(any(
        test,
        all(
            target_os = "linux",
            feature = "wallet-accounts-candidate",
            feature = "pndr-local-network-candidate"
        )
    ))]
    pub(crate) fn retained_recovery_trust(&self) -> Result<crate::pndr_recovery_kit::KitTrust> {
        self.check_saved_recovery()?;
        let selection: SavedSelection = serde_json::from_slice(
            &self.read(&self.directory.join("saved-recovery-selection"), 8192)?,
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
        Ok(crate::pndr_recovery_kit::KitTrust {
            original: self.original.0,
            receive_root: self.secrets[128..160].try_into().unwrap(),
            change_root: self.secrets[192..224].try_into().unwrap(),
            required_until: selection.until,
            transport: crate::pndr_recovery_kit::TransportMode::Off,
        })
    }
    fn check_saved_recovery(&self) -> Result<()> {
        self.check_saved_recovery_report().map(|_| ())
    }

    fn check_saved_recovery_report(&self) -> Result<crate::pndr_recovery_kit::BoundKitCheckReport> {
        let (selection, trust) = self.saved_recovery_inputs()?;
        self.with_kit_custody(&trust, |custody| {
            crate::pndr_recovery_kit::SoftwareRecoveryKitV1::check_protected(
                custody,
                &crate::pndr_recovery_kit::ArchiveWorkerPin {
                    path: selection.worker.clone(), sha256: selection.worker_sha,
                },
                &selection.kit,
                &selection.card,
            )
        })
    }

    fn with_checked_saved_recovery<T>(
        &self,
        checked: impl FnOnce(&SavedSelection, crate::pndr_recovery_kit::ProtectedKitInputs) -> Result<T>,
    ) -> Result<T> {
        let (selection, trust) = self.saved_recovery_inputs()?;
        let inputs = self.with_kit_custody(&trust, |custody| {
            crate::pndr_recovery_kit::SoftwareRecoveryKitV1::materialize_protected(
                custody,
                &crate::pndr_recovery_kit::ArchiveWorkerPin {
                    path: selection.worker.clone(),
                    sha256: selection.worker_sha,
                },
                &selection.kit,
                &selection.card,
            )
        })?;
        checked(&selection, inputs)
    }

    fn saved_recovery_inputs(&self) -> Result<(SavedSelection, crate::pndr_recovery_kit::KitTrust)> {
        let selection: SavedSelection = serde_json::from_slice(
            &self.read(&self.directory.join("saved-recovery-selection"), 8192)?,
        )
        .map_err(|_| WalletError::Artifact)?;
        let trust = crate::pndr_recovery_kit::KitTrust {
            original: self.original.0,
            receive_root: self.secrets[128..160].try_into().unwrap(),
            change_root: self.secrets[192..224].try_into().unwrap(),
            required_until: selection.until,
            transport: crate::pndr_recovery_kit::TransportMode::Off,
        };
        for name in [
            "protection-context",
            "saved-kit-exported",
            "saved-kit-checked",
        ] {
            if self.read(&self.directory.join(name), 32)?.as_slice() != selection.context {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        if self
            .read(&self.directory.join("protection-ready"), 32)?
            .as_slice()
            != Sha256::digest(self.original.0).as_slice()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok((selection, trust))
    }
    /// Derive the original owner's request payer root from selected custody.
    /// This needs no financial-store lease and opens no signer or service.
    pub(crate) fn fixed_request_payer(
        &self,
        account_context: crate::wallet_accounts::AccountContext,
        owner: Id,
    ) -> Result<Id> {
        use cec_crypto::pndr_contacts::{ContactIssuer, ContactPublicKey, OwnerRecoveryMaterial};
        if !self.enrolled
            || self.restored.is_some()
            || self.account_context != account_context
            || self.public_owner()? != owner
            || self.secrets.len() != 224
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let root: Id = self.secrets[128..160]
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        let scalar = self.secrets[96..128]
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        ContactIssuer::import_owner_recovery(
            OwnerRecoveryMaterial::from_owner_recovery_bytes(scalar),
            ContactPublicKey::parse(root).map_err(|_| WalletError::Artifact)?,
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
        Ok(root)
    }

    /// Explicit acquisition of the selected original receive identity. No
    /// initialization, staged-record repair, service call or signing occurs.
    /// A saved kit, when present, is checked semantically by its original pinned
    /// isolated crypto worker; callers must cache the result rather than repeat
    /// this acquisition while rendering.
    pub(crate) fn receiving_observation(&self) -> Result<ReceivingObservation> {
        use setup::SetupState;
        // Recovered/shared destinations have a separate original/endpoint owner.
        // Do not substitute their routes into the initial derived-owner reader.
        if self.restored.is_some() || !self.enrolled {
            return Err(WalletError::RecoveryGuarded);
        }
        let _lease = self.setup_lease()?;
        let mut sources = ReceivingSources {
            directory: self.directory.clone(),
            vault_id: self.vault_id,
            files: Vec::new(),
        };
        sources.add(self.directory.clone())?;
        sources.add(self.directory.join("setup.lock"))?;
        for name in [
            "setup-secrets",
            "setup-command",
            "original",
            "identity-ready",
            "recovery-backend",
            "receive-bundle",
            "change-bundle",
            "protection-ready",
            "protection-context",
            "saved-kit-exported",
            "saved-kit-checked",
            "saved-recovery-selection",
        ] {
            sources.add_record(self.directory.join(name))?;
        }
        let read = |sources: &ReceivingSources,
                    name: &str,
                    max: usize|
         -> Result<Option<Zeroizing<Vec<u8>>>> {
            sources.check()?;
            let bytes = self.read_selected_only(&self.directory.join(name), max)?;
            sources.check()?;
            Ok(bytes)
        };
        if read(&sources, "original", 160)?
            .as_deref()
            .map(Vec::as_slice)
            != Some(self.original.0.as_slice())
            || read(&sources, "identity-ready", 32)?
                .as_deref()
                .map(Vec::as_slice)
                != Some(Sha256::digest(self.original.0).as_slice())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if read(&sources, "setup-secrets", 224)?
            .as_deref()
            .map(Vec::as_slice)
            != Some(self.secrets.as_slice())
            || read(&sources, "setup-command", 32768)?
                .as_deref()
                .map(|bytes| <Id>::from(Sha256::digest(bytes.as_slice())))
                != Some(self.request_digest)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let original = self.original.0;
        let root: Id = self.secrets[128..160].try_into().unwrap();
        let destination = self.public_owner()?;
        let bundle = read(
            &sources,
            "receive-bundle",
            cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
        )?;
        let mut observation = ReceivingObservation {
            root,
            destination,
            original,
            bundle,
            #[cfg(feature = "pndr-local-network-candidate")]
            managed_successor: None,
            setup_state: SetupState::RecoveryNeedsAttention,
            protection_retained: false,
            sources,
        };
        let Some(backend) = read(&observation.sources, "recovery-backend", 234)? else {
            observation.setup_state = SetupState::MissingRecoveryFactor;
            observation.sources.check()?;
            return Ok(observation);
        };
        if backend.as_slice() != self.backend.as_slice() {
            return Err(WalletError::RecoveryGuarded);
        }
        let Some(protected) = read(&observation.sources, "protection-ready", 32)? else {
            observation.setup_state = SetupState::AwaitingServiceProtection;
            observation.sources.check()?;
            return Ok(observation);
        };
        if protected.as_slice() != Sha256::digest(original).as_slice() {
            return Err(WalletError::RecoveryGuarded);
        }
        let protection = read(&observation.sources, "protection-context", 32)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if protection.len() != 32 || observation.bundle.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        read(
            &observation.sources,
            "change-bundle",
            cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
        )?
        .ok_or(WalletError::RecoveryGuarded)?;
        observation.protection_retained = true;
        let Some(exported) = read(&observation.sources, "saved-kit-exported", 32)? else {
            observation.setup_state = SetupState::SaveRecoveryKit;
            observation.sources.check()?;
            return Ok(observation);
        };
        if exported.as_slice() != protection.as_slice() {
            return Err(WalletError::RecoveryGuarded);
        }
        let Some(checked) = read(&observation.sources, "saved-kit-checked", 32)? else {
            observation.setup_state = SetupState::CheckSavedKit;
            observation.sources.check()?;
            return Ok(observation);
        };
        if checked.as_slice() != protection.as_slice() {
            return Err(WalletError::RecoveryGuarded);
        }
        let Some(selection) = read(&observation.sources, "saved-recovery-selection", 8192)? else {
            observation.setup_state = SetupState::CheckSavedKit;
            observation.sources.check()?;
            return Ok(observation);
        };
        let selection: SavedSelection =
            serde_json::from_slice(&selection).map_err(|_| WalletError::RecoveryGuarded)?;
        if selection.context.as_slice() != protection.as_slice()
            || selection.kit == selection.card
            || !selection.kit.starts_with(&self.directory)
            || !selection.card.starts_with(&self.directory)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        for path in [&selection.kit, &selection.card] {
            observation.sources.add_record(path.clone())?;
        }
        for path in [&selection.kit, &selection.card] {
            match fs::symlink_metadata(path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    observation.setup_state = SetupState::MissingRecoveryFactor;
                    observation.sources.check()?;
                    return Ok(observation);
                }
                Err(_) => return Err(WalletError::Io),
                Ok(_) => (),
            }
        }
        let trust = crate::pndr_recovery_kit::KitTrust {
            original,
            receive_root: root,
            change_root: self.secrets[192..224].try_into().unwrap(),
            required_until: selection.until,
            transport: crate::pndr_recovery_kit::TransportMode::Off,
        };
        observation.sources.add(selection.worker.clone())?;
        observation.sources.check()?;
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            use crate::native_receiving::successor;
            let path = self.directory.join(successor::RECORD);
            observation.sources.add_record(path.clone())?;
            observation.managed_successor = successor::read_selected(&path, &self.records)?;
            observation.sources.check()?;
        }
        self.with_kit_custody(&trust, |custody| {
            crate::pndr_recovery_kit::SoftwareRecoveryKitV1::check_protected(
                custody,
                &crate::pndr_recovery_kit::ArchiveWorkerPin {
                    path: selection.worker,
                    sha256: selection.worker_sha,
                },
                &selection.kit,
                &selection.card,
            )
            .map(|_| ())
        })?;
        observation.sources.check()?;
        observation.setup_state = SetupState::ReadyToReceive;
        Ok(observation)
    }
    /// Durable readiness after this genuine protection handle and actual saved
    /// encrypted material have been checked. This is not a future health promise.
    pub(crate) fn protection_status(
        &self,
        enrollment: &setup::ProtectedEnrollment,
    ) -> Result<setup::SetupStatus> {
        if enrollment.directory != self.directory
            || enrollment.trust.original != self.original.0
            || self
                .read(&self.directory.join("protection-context"), 32)?
                .as_slice()
                != enrollment.context
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let state = if self.has_record(&self.directory.join("saved-kit-checked"))? {
            self.check_saved_recovery()?;
            setup::SetupState::ReadyToReceive
        } else if self.has_record(&self.directory.join("saved-kit-exported"))? {
            setup::SetupState::CheckSavedKit
        } else {
            setup::SetupState::SaveRecoveryKit
        };
        Ok(setup::SetupStatus {
            state,
            directory: self.directory.clone(),
            transport: enrollment.trust.transport,
            service_protection_verified: true,
        })
    }
    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }
    pub(crate) fn financial_keyring(&self) -> PathBuf {
        self.restored
            .as_ref()
            .map_or_else(|| self.directory.join("keyring"), |r| r.keyring.clone())
    }
    pub(crate) fn vault_id(&self) -> Id {
        self.vault_id
    }
    pub(crate) fn secrets(&self) -> &[u8] {
        &self.secrets
    }
    pub(crate) fn public_owner(&self) -> Result<Id> {
        crate::nam_owner_from_seed(
            self.secrets[..32]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        )
    }
    pub(crate) fn identity(&self) -> &x25519::Identity {
        &self.wrapping
    }
    pub(crate) fn records(&self) -> &SelectedRecordKey {
        &self.records
    }
    pub(crate) fn original(&self) -> Result<Original> {
        Ok(Original(self.original.0))
    }
    pub(crate) fn setup_lease(&self) -> Result<File> {
        if self.restored.is_some() {
            return self.restored_setup_lease();
        }
        setup::protected_setup_lease(&self.directory, self.vault_id)
    }
    pub(crate) fn direct_service_route_revision(&self) -> Result<u64> {
        self.service_policy
            .direct_revision(self.vault_id, self.public_owner()?, self.account_context)
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn installed_direct_service_binding(&self) -> Result<Option<Id>> {
        self.service_policy.installed_direct_binding(
            self.vault_id,
            self.public_owner()?,
            self.account_context,
        )
    }
    pub(crate) fn check_store(&self, store: &mut WalletStore) -> Result<()> {
        if store.seed_copy()?.as_slice() != &self.secrets[..32]
            || crate::wallet_store::pndr_recovery::joint_enrollment(store)?.0 != self.original.0
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    /// Authenticate the stopped selected financial head without opening a
    /// publication writer. The caller owns the scoped setup and head leases.
    pub(crate) fn open_guarded_financial_store(&self) -> Result<WalletStore> {
        self.open_stopped_financial_store(None)
    }

    /// Authenticate the stopped, locally retained S01 owner store under the
    /// selected custody. The caller holds the scoped setup lease throughout.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn open_local_staking_read_store(
        &self,
        genesis: &cec_abci::genesis::ApplicationGenesis,
    ) -> Result<WalletStore> {
        let ledger = genesis.ledger();
        let descriptor = ledger.descriptor();
        if !descriptor.dpos_s01_candidate()
            || descriptor
                .local_pndr_authorization()
                .and_then(|authorization| authorization.retained_live())
                .is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let context = ledger.context();
        self.open_stopped_financial_store(Some(cec_abci::joint_head::Context {
            network: context.network,
            config: context.config,
            profile: context.profile,
            genesis: ledger.genesis_hash(),
        }))
    }

    fn open_stopped_financial_store(
        &self,
        local_context: Option<cec_abci::joint_head::Context>,
    ) -> Result<WalletStore> {
        if self.restored.is_some() || !self.enrolled {
            return Err(WalletError::RecoveryGuarded);
        }
        let original = self.original()?.0;
        let binding = |start: usize| -> Id {
            original[start..start + 32]
                .try_into()
                .expect("fixed original")
        };
        let context = cec_abci::joint_head::Context {
            network: binding(0),
            config: binding(32),
            profile: binding(64),
            genesis: binding(96),
        };
        if local_context
            .as_ref()
            .is_some_and(|expected| *expected != context)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let wallet = self.directory().join("wallet");
        let keyring = self.financial_keyring();
        let indexed = wallet.join("indexed-objects-v2");
        let open = if local_context.is_some() {
            cec_abci::joint_head::OpenedJointHead::open_local_read_custodied
        } else {
            cec_abci::joint_head::OpenedJointHead::open_guarded_custodied
        };
        let head = open(
            &keyring,
            &indexed.join("objects"),
            context,
            binding(128),
            self.identity().clone(),
            |opening: &cec_abci::joint_head::OpeningSelection<'_>, identity: &x25519::Identity| {
                crate::financial_custody::authenticate_selection(
                    &wallet, &keyring, opening, identity,
                )
                .map_err(|_| cec_abci::joint_head::Error::Corrupt)
            },
        )
        .map_err(crate::indexed_store::joint_error)?;
        let mut store = crate::wallet_store::WalletStore::open_joint(&indexed, head)?;
        self.check_store(&mut store)?;
        if !matches!(
            store.check_native_writable(),
            Err(WalletError::PersistenceUncertain)
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(store)
    }
    pub(crate) fn worker(
        &self,
        pin: &crate::pndr_recovery_kit::ArchiveWorkerPin,
    ) -> Result<PinnedArchiveWorker> {
        PinnedArchiveWorker::pin_protected_selected(
            &pin.path,
            pin.sha256,
            &self.directory,
            &self.original,
        )?
        .select_protected_backend(OriginalBackendCredential::from_custody(&self.backend)?)?
        .select_protected_archive_identity(self.wrapping.clone())
    }
    pub(crate) fn service_custody(
        &self,
        settings: &crate::pndr_owner_runtime::ServiceSettings,
    ) -> Result<crate::pndr_owner_services::SelectedServiceCustody> {
        if self.restored.is_some() {
            return self.restored_service_custody(settings);
        }
        let mut encrypted_paths = BTreeSet::new();
        for name in [
            "setup-secrets",
            "setup-command",
            "original",
            "recovery-backend",
            "owner-authorities",
            "receive-key.cipher",
            "change-key.cipher",
            "protection-context",
            "history-trust",
            "identity-ready",
            "receive-bundle",
            "change-bundle",
        ] {
            encrypted_paths.insert(self.directory.join(name));
        }
        for path in [
            &settings.original.path,
            &settings.recovery_backend.path,
            &settings.enrollment.path,
            &settings.receive_enrollment.path,
            &settings.writer_context.path,
            &settings.sender_key_cipher.path,
            &settings.discovery_original.path,
            &settings.discovery_key_cipher.path,
        ] {
            if path.starts_with(&self.directory) {
                encrypted_paths.insert(path.clone());
            }
        }
        for recipient in settings.recipients.values() {
            for p in [&recipient.enrollment.path, &recipient.key_cipher.path] {
                if p.starts_with(&self.directory) {
                    encrypted_paths.insert(p.clone());
                }
            }
        }
        Ok(crate::pndr_owner_services::SelectedServiceCustody {
            financial_identity: self.wrapping.clone(),
            backend: OriginalBackendCredential::from_custody(&self.backend)?,
            records: self.records.clone(),
            encrypted_paths,
        })
    }
    pub(crate) fn pinned(
        &self,
        pin: &crate::pndr_owner_runtime::PinnedFile,
        max: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = if pin.path.starts_with(&self.directory) {
            self.read(&pin.path, max)?
        } else {
            if !crate::pndr_owner_services::installed_provider_projection(&self.directory, &pin.path) {
                crate::protected_worker::require_tmpfs(
                    pin.path.parent().ok_or(WalletError::Permissions)?,
                )?;
            }
            Zeroizing::new(setup::read(&pin.path, max)?.to_vec())
        };
        if hex::encode(Sha256::digest(&*bytes)) != pin.sha256_hex {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(bytes)
    }
    pub(crate) fn with_service_bootstrap<T>(
        &self,
        f: impl FnOnce(&[u8; 160], &[u8; 234], &[u8], &[u8], Id) -> Result<T>,
    ) -> Result<T> {
        let receive = self.read(&self.directory.join("receive-key.cipher"), 65536)?;
        let change = self.read(&self.directory.join("change-key.cipher"), 65536)?;
        f(
            &self.original.0,
            self.backend
                .as_slice()
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
            &receive,
            &change,
            crate::nam_owner_from_seed(
                self.secrets[..32]
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?,
            )?,
        )
    }
    pub(crate) fn start_managed(
        &self,
        config: crate::pndr_owner_runtime::OwnerRuntimeConfig,
        deadline: Instant,
        authority: std::sync::Arc<crate::interactive_authority::InteractiveAuthority>,
    ) -> crate::pndr_owner_runtime::Result<crate::pndr_owner_runtime::OwnerRuntimeHandle> {
        let assurance = if self.restored.is_some() {
            self.restored_check_ready().map(|()| None)
        } else if crate::receiver_endpoint::operational_owner(&self.directory) {
            self.check_saved_recovery().map(|()| None)
        } else {
            self.with_checked_saved_recovery(|selection, inputs| {
                use crate::pndr_recovery_kit::KitFileRole;
                if !matches!(
                    config.services.archive_codec,
                    crate::pndr_owner_runtime::ArchiveCodecSettings::S28LocalV1
                ) || config.services.replacement_bootstrap.is_some()
                    || !inputs.report.roles.contains(&KitFileRole::ServiceRecovery)
                {
                    return Ok(None);
                }
                let digest = |role: KitFileRole| {
                    setup::read(&inputs.path().join(role.file_name()), 16_384)
                        .ok()
                        .map(|bytes| Sha256::digest(bytes.as_slice()).into())
                };
                Ok(digest(KitFileRole::Enrollment)
                    .zip(digest(KitFileRole::ServiceRecovery))
                    .map(|(own_receive_enrollment, service_kit)| {
                        crate::pndr_owner_services::EnrolledProtectionAssurance {
                            until: selection.until,
                            own_receive_enrollment,
                            service_kit,
                        }
                    }))
            })
        }
        .map_err(|_| crate::pndr_owner_runtime::Error::PrivateState)?;
        crate::pndr_owner_runtime::OwnerRuntimeHandle::start_protected_with_assurance(
            config, self, deadline, authority, assurance,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn start_managed_swap(
        &self,
        config: crate::pndr_owner_runtime::OwnerRuntimeConfig,
        deadline: Instant,
        authority: std::sync::Arc<crate::interactive_authority::InteractiveAuthority>,
        bitcoin: crate::pndr_owner_runtime::SelectedBitcoinRuntime,
        ready: Option<crate::pndr_owner_runtime::NativeReadyHook>,
    ) -> crate::pndr_owner_runtime::Result<crate::pndr_owner_runtime::OwnerRuntimeHandle> {
        use crate::pndr_owner_runtime::{Error, OwnerRuntimeHandle};
        if self.restored.is_some() {
            return Err(Error::Configuration);
        }
        bitcoin
            .check_custody(
                self.directory(),
                self.vault_id,
                self.public_owner().map_err(|_| Error::Configuration)?,
            )
            .map_err(|_| Error::Configuration)?;
        self.check_saved_recovery()
            .map_err(|_| Error::PrivateState)?;
        OwnerRuntimeHandle::start_protected_swap(config, self, deadline, authority, bitcoin, ready)
    }

    pub(crate) fn start_managed_with_native_ready(
        &self,
        config: crate::pndr_owner_runtime::OwnerRuntimeConfig,
        deadline: Instant,
        authority: std::sync::Arc<crate::interactive_authority::InteractiveAuthority>,
        ready: crate::pndr_owner_runtime::NativeReadyHook,
    ) -> crate::pndr_owner_runtime::Result<crate::pndr_owner_runtime::OwnerRuntimeHandle> {
        (if self.restored.is_some() {
            self.restored_check_ready()
        } else {
            self.check_saved_recovery()
        })
        .map_err(|_| crate::pndr_owner_runtime::Error::PrivateState)?;
        crate::pndr_owner_runtime::OwnerRuntimeHandle::start_protected_with_native_ready(
            config, self, deadline, authority, ready,
        )
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn start_managed_with_s18_successor(
        &self,
        config: crate::pndr_owner_runtime::OwnerRuntimeConfig,
        deadline: Instant,
        authority: std::sync::Arc<crate::interactive_authority::InteractiveAuthority>,
        review: &crate::installed_setup::ManagedSuccessorView,
        peer_intake: bool,
        admit: impl Fn() -> Result<()>,
    ) -> crate::pndr_owner_runtime::Result<crate::pndr_owner_runtime::OwnerRuntimeHandle> {
        use crate::pndr_owner_runtime::{Error, OwnerRuntimeHandle};

        if self.restored.is_some() {
            return Err(Error::Configuration);
        }
        self.check_saved_recovery()
            .map_err(|_| Error::PrivateState)?;
        OwnerRuntimeHandle::start_protected_s18_contact(
            config,
            self,
            deadline,
            authority,
            review,
            peer_intake,
            admit,
        )
    }

    #[cfg(test)]
    pub(crate) fn start(
        self,
        config: crate::pndr_owner_runtime::OwnerRuntimeConfig,
        deadline: Instant,
    ) -> crate::pndr_owner_runtime::Result<crate::pndr_owner_runtime::OwnerRuntimeHandle> {
        let authority = crate::interactive_authority::InteractiveAuthority::new(
            self.interaction_scope(),
            true,
            [0; 32],
        )
        .map_err(|_| crate::pndr_owner_runtime::Error::PrivateState)?;
        self.start_managed(config, deadline, authority)
    }
    pub(crate) fn interaction_scope(&self) -> Id {
        let mut h = Sha256::new();
        h.update(b"CEC-S02-Selected-Interaction-v1");
        h.update(self.vault_id);
        h.update(self.association);
        h.update(self.context);
        h.update(self.request_digest);
        h.finalize().into()
    }
    pub(crate) fn runtime_client(
        &self,
        socket: &Path,
        state: &Path,
    ) -> crate::runtime_client::Result<crate::runtime_client::RuntimeClient> {
        crate::runtime_client::RuntimeClient::open_protected(socket, state, self.records.clone())
    }
    pub(crate) fn has_record(&self, path: &Path) -> Result<bool> {
        use crate::private_authority_store as authority;
        // Authenticate scope even when no file has ever been selected.
        authority::AuthorityProtection::validate_path(&self.records, path, 1)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let any = [
            path.to_path_buf(),
            path.with_extension("authority-stage"),
            path.with_extension("authority-lock"),
        ]
        .into_iter()
        .try_fold(false, |found, p| match fs::symlink_metadata(p) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(found),
            Err(_) => Err(WalletError::Io),
        })?;
        if !any
            && self.enrolled
            && matches!(
                path.file_name().and_then(|n| n.to_str()),
                Some(
                    "setup-secrets"
                        | "setup-command"
                        | "original"
                        | "recovery-backend"
                        | "identity-ready"
                        | "receive-key.cipher"
                        | "change-key.cipher"
                        | "owner-authorities"
                )
            )
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(any)
    }
    pub(crate) fn read(&self, path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
        let canonical_max = canonical_record_max(path, max);
        // A staged envelope is an exact retained attempt. Reinstall only its
        // authenticated inner bytes, using its original stable lock and path.
        let stage = path.with_extension("authority-stage");
        if fs::symlink_metadata(path).is_err() && fs::symlink_metadata(&stage).is_ok() {
            if fs::symlink_metadata(path.with_extension("authority-lock")).is_err() {
                return Err(WalletError::RecoveryGuarded);
            }
            let raw = crate::secret_store::read_private(
                &stage,
                canonical_max + crate::protected_records::OVERHEAD,
            )?;
            let plain = self
                .records
                .open(
                    path,
                    crate::protected_records::RecordPurpose::Authority,
                    &raw,
                    canonical_max,
                )
                .map_err(|_| WalletError::RecoveryGuarded)?;
            self.retain(path, &plain, canonical_max)?;
        }
        self.read_selected_only(path, max)?
            .ok_or(WalletError::RecoveryGuarded)
    }
    pub(crate) fn read_selected_only(
        &self,
        path: &Path,
        max: usize,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let bytes = crate::private_authority_store::read_selected_protected(
            path,
            canonical_record_max(path, max),
            &self.records,
        )
        .map_err(|_| WalletError::RecoveryGuarded)?
        .map(Zeroizing::new);
        if bytes.as_ref().is_some_and(|bytes| bytes.len() > max) {
            return Err(WalletError::Limit);
        }
        Ok(bytes)
    }
    pub(crate) fn retain(&self, path: &Path, bytes: &[u8], max: usize) -> Result<()> {
        use crate::private_authority_store as authority;
        let selected = self.has_record(path)?;
        // Existing selection must retain its stable lock inode. An explicit
        // exact staged retry is handled by the authority store under that lock.
        if selected && fs::symlink_metadata(path.with_extension("authority-lock")).is_err() {
            return Err(WalletError::RecoveryGuarded);
        }
        authority::accept_protected(path, bytes, max, &self.records, |old| {
            if old.is_some_and(|old| old != bytes) {
                return Err(std::io::Error::other("SELECTED_RECORD_CHANGED"));
            }
            Ok(())
        })
        .map_err(|_| WalletError::RecoveryGuarded)
    }
}
impl crate::pndr_owner_runtime::ProtectedRuntimeCustody for SelectedOwner {
    fn shared_writer_epoch(&self) -> Option<[u8; 40]> {
        if self.directory.as_os_str()
            != Path::new(cec_core::pndr_dpos_b06_binding::RESTORED_OWNER_ROOT).as_os_str()
        {
            return None;
        }
        self.restored_check_ready().ok()?;
        let report = self.restored.as_ref()?;
        // Readiness authenticated this generation/session against the actual
        // retained original FENCE and its destination-encrypted writer record.
        self.read(&report.writer_context, 40)
            .ok()?
            .as_slice()
            .try_into()
            .ok()
    }
    fn directory(&self) -> &Path {
        self.directory()
    }
    fn check_config(&self, c: &crate::pndr_owner_runtime::OwnerRuntimeConfig) -> Result<()> {
        if self.restored.is_some() {
            return self.restored_check_config(c);
        }
        if c.owner_root != self.directory
            || c.wallet_directory != self.directory.join("wallet")
            || c.keyring_directory != self.directory.join("keyring")
            || c.public_pages != self.directory.join("public-pages")
            || c.restored_indexed_directory.is_some()
            || !self.enrolled
        {
            return Err(WalletError::RecoveryGuarded);
        }
        require_marker(&self.directory, self.vault_id)?;
        use cec_core::pndr_dpos_s06_binding::{
            GUI_S03_R1_ROOT, GUI_S04_R1_ROOT, GUI_S05_R1_ROOT, GUI_S05_R2_ROOT, GUI_S05_R3_ROOT,
            GUI_S07_R1_ROOT, GUI_S07_R2_ROOT, GUI_S07_R3_ROOT,
            GUI_S18_R1_ROOT, financial_owner_root,
        };
        let custody = self.directory.parent().and_then(Path::parent);
        if [GUI_S03_R1_ROOT, GUI_S04_R1_ROOT, GUI_S05_R1_ROOT, GUI_S05_R2_ROOT, GUI_S05_R3_ROOT,
            GUI_S07_R1_ROOT, GUI_S07_R2_ROOT, GUI_S07_R3_ROOT]
            .into_iter()
            .any(|root| custody == Some(Path::new(root).join("custody").as_path()))
            || ["p", "q", "r"].into_iter().any(|role| {
                [GUI_S18_R1_ROOT, cec_core::pndr_wallet_gui_s25_binding::RUN_ROOT,
                    cec_core::pndr_wallet_installed_binding::RUN_ROOT]
                    .into_iter()
                    .any(|root| self.directory.as_os_str()
                        == financial_owner_root(Path::new(root), role).as_os_str())
            })
        {
            // The host's configured expiry cannot extend the authenticated
            // protection term retained when this original kit was checked.
            let saved: SavedSelection = serde_json::from_slice(
                &self.read(&self.directory.join("saved-recovery-selection"), 8192)?,
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
            if c.services.required_until != saved.until {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let s04 = Path::new(GUI_S04_R1_ROOT);
        if custody == Some(s04.join("custody").as_path()) {
            match (&c.requests, self.directory == s04.join("custody/q/account")) {
                (Some(requests), true) => {
                    let authority = &requests.authority_file;
                    if authority.path != s04.join("request-signer/authority") {
                        return Err(WalletError::RecoveryGuarded);
                    }
                    crate::protected_worker::require_tmpfs(
                        authority.path.parent().ok_or(WalletError::Permissions)?,
                    )?;
                    let bytes = Zeroizing::new(crate::secret_store::read_private(&authority.path, 32)?);
                    if bytes.as_slice() != &self.secrets()[96..128]
                        || authority.sha256_hex != hex::encode(Sha256::digest(bytes.as_slice()))
                    {
                        return Err(WalletError::RecoveryGuarded);
                    }
                }
                (None, false) => {}
                _ => return Err(WalletError::RecoveryGuarded),
            }
        }
        if !c.socket.starts_with(&self.directory) {
            crate::protected_worker::require_tmpfs(
                c.socket.parent().ok_or(WalletError::Permissions)?,
            )?;
        }
        Ok(())
    }
    fn setup_lease(&self) -> Result<File> {
        self.setup_lease()
    }
    fn check_start_service_policy(&self) -> Result<()> {
        // The legacy runtime includes provider and recovery routes that have
        // no selected Tor-required admission, even with PrivateTorV1 release.
        self.direct_service_route_revision().map(|_| ())
    }
    fn check_store(&self, store: &mut WalletStore) -> Result<()> {
        self.check_store(store)
    }
    fn read_pin(
        &self,
        pin: &crate::pndr_owner_runtime::PinnedFile,
        max: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.pinned(pin, max)
    }
    fn identity(&self) -> &x25519::Identity {
        self.identity()
    }
    fn service_custody(
        &self,
        settings: &crate::pndr_owner_runtime::ServiceSettings,
    ) -> Result<crate::pndr_owner_services::SelectedServiceCustody> {
        self.service_custody(settings)
    }
    fn restored_inputs(&self) -> Option<&Path> {
        self.restored.as_ref().map(|r| r.original_inputs.as_path())
    }
    fn restored_history_pin(&self) -> Result<Option<crate::pndr_owner_runtime::PinnedFile>> {
        let Some(report) = &self.restored else {
            return Ok(None);
        };
        self.restored_check_ready()?;
        let path = report.original_inputs.join("history-trust");
        let bytes = self.read(&path, crate::pndr_owner_restore::MAX_HISTORY_SOURCE_BYTES)?;
        Ok(Some(crate::pndr_owner_runtime::PinnedFile {
            path,
            sha256_hex: hex::encode(Sha256::digest(bytes.as_slice())),
        }))
    }
}

#[cfg(test)]
mod portable_source_tests {
    use super::*;
    use std::{
        collections::BTreeMap,
        os::unix::fs::{MetadataExt, PermissionsExt},
    };

    #[test]
    fn receiving_metadata_guard_refuses_changed_missing_and_replaced_sources() {
        let parent = std::env::var_os("CEC_S07_PRIVATE_ROOT").expect("S07 private root");
        let root = PathBuf::from(parent).join(format!("metadata-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("receive-bundle");
        fs::write(&path, b"public DATA").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let capture = || {
            let mut sources = ReceivingSources {
                directory: root.clone(),
                vault_id: [2; 32],
                files: Vec::new(),
            };
            sources.add_record(path.clone()).unwrap();
            sources
        };
        let sources = capture();
        sources.check().unwrap();
        // Same-length mutation is detected without rehashing the content.
        fs::write(&path, b"alteredDATA").unwrap();
        assert!(sources.check().is_err());
        let sources = capture();
        let stage = path.with_extension("authority-stage");
        fs::write(&stage, b"pending").unwrap();
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(sources.check().is_err());
        fs::remove_file(&stage).unwrap();
        let sources = capture();
        fs::remove_file(&path).unwrap();
        assert!(sources.check().is_err());
        let absent = capture();
        fs::write(&path, b"public DATA").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(absent.check().is_err());
        assert!(sources.check().is_err());
        // Keep the bounded disposable fixture as evidence; never reset an owner.
    }

    #[test]
    fn portable_source_reader_refuses_valid_retained_stage_without_installing() {
        let root = crate::tests::scratch();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let root = root.canonicalize().unwrap();
        let records =
            SelectedRecordKey::from_persisted([7; 32], [8; 32], [9; 32], [10; 32], &root).unwrap();
        let path = root.join("setup-command");
        let original = b"synthetic authenticated source request";
        crate::private_authority_store::accept_protected(&path, original, 32768, &records, |_| {
            Ok(())
        })
        .unwrap();
        // Canonical source cap remains 32768 even with a smaller read limit.
        assert_eq!(
            read_portable_source(&records, &path, 512)
                .unwrap()
                .as_slice(),
            original
        );
        let stage = path.with_extension("authority-stage");
        fs::rename(&path, &stage).unwrap();
        assert_eq!(
            records
                .open(
                    &path,
                    crate::protected_records::RecordPurpose::Authority,
                    &fs::read(&stage).unwrap(),
                    32768
                )
                .unwrap()
                .as_slice(),
            original
        );
        let snapshot = || {
            fs::read_dir(&root)
                .unwrap()
                .map(|entry| {
                    let entry = entry.unwrap();
                    let metadata = entry.metadata().unwrap();
                    (
                        entry.file_name(),
                        (
                            metadata.dev(),
                            metadata.ino(),
                            metadata.mode(),
                            fs::read(entry.path()).unwrap(),
                        ),
                    )
                })
                .collect::<BTreeMap<_, _>>()
        };
        let before = snapshot();
        assert!(read_portable_source(&records, &path, 512).is_err());
        assert!(!path.exists());
        assert_eq!(snapshot(), before);
        fs::remove_dir_all(root).unwrap();
    }
}

fn s18_genesis_custody_route(directory: &Path) -> Result<cec_core::pndr_swaps_s18_binding::Route> {
    let root = directory
        .parent()
        .and_then(Path::parent)
        .ok_or(WalletError::Network)?;
    let route = cec_core::pndr_swaps_s18_binding::for_root(root).ok_or(WalletError::Network)?;
    if directory.as_os_str() != Path::new(route.root).join("w/validator3").as_os_str() {
        return Err(WalletError::Network);
    }
    Ok(route)
}

#[test]
fn s18_genesis_custody_routes_keep_exact_validator3_directories() {
    for route in cec_core::pndr_swaps_s18_binding::ROUTES {
        let selected = Path::new(route.root).join("w/validator3");
        assert_eq!(s18_genesis_custody_route(&selected).unwrap(), route);
        for path in [
            Path::new(route.root).join("w/validator3/account"),
            Path::new(route.root).join("w/p"),
            Path::new(route.root).join("validator3"),
            PathBuf::from(format!("{}/w/validator3/", route.root)),
            PathBuf::from(format!("{}/w/./validator3", route.root)),
            Path::new(route.root).join("w/validator3/../validator3"),
        ] {
            assert!(s18_genesis_custody_route(&path).is_err());
        }
    }
    assert!(s18_genesis_custody_route(Path::new("/component/foreign/w/validator3")).is_err());
}
