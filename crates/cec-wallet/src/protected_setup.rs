//! Trusted local custody through checked financial initialization, before
//! recovery enrollment. Lock order: vault -> Catalog -> setup -> financial.
//! No actor, root export, serialized credential transport or recovery substitute.
#[path = "protected_setup/recipient_trust.rs"]
pub(crate) mod recipient_trust;
use crate::{
    Result, WalletError, local_vault as vault,
    native_hardware::{HardwareDescriptor, HardwareMaterial, HardwareReadback},
    native_passkey::{PasskeyDescriptor, PasskeyMaterial, PasskeyReadback},
    pndr_owner_setup as setup,
    wallet_accounts::{AccountBinding, AllocatedAccount},
};
use age::{secrecy::ExposeSecret, x25519};
use cec_abci::local_custody::{self, MARKER, VAULT_DIRECTORY};
use cec_core::Id;
use cec_wallet_catalog::{Action, Catalog, Command, Expectation, Receipt, Scope, StorageKey};
use cec_wallet_keys::{DerivationVersion, RootSecret};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};
#[path = "protected_backup_policy.rs"]
pub(crate) mod backup_policy;
#[path = "protected_catalog_source.rs"]
mod catalog_continuity;
#[path = "protected_copy_records.rs"]
pub(crate) mod copies;
#[path = "native_network_store.rs"]
pub(crate) mod network_store;
#[path = "protected_owner.rs"]
pub(crate) mod owner;
#[path = "protected_personal_records.rs"]
pub(crate) mod personal;
#[path = "protected_recovery_inventory.rs"]
mod recovery_inventory;
pub(crate) use owner::ReceivingSources;
pub(crate) use owner::{
    DeviceRestoreDecision, PendingSharedOwner, SharedImportBinding, SharedOwner,
};
pub use owner::{SelectedAnnotations, SelectedOwner};
#[path = "protected_capture.rs"]
mod capture;
pub(crate) use capture::{
    BackupSourceCut, BackupSourceWatch, ProtectedCapture, ProtectedComposedCapture,
};
#[path = "protected_imports.rs"]
pub(crate) mod imports;
pub use imports::{ImportedAccountApproval, ImportedSpending, ImportedViewing};

pub(crate) fn current_read_lease(directory: &Path) -> Result<File> {
    vault::current_read_lease(&directory.join(VAULT_DIRECTORY))
}

/// Exact bytes, including short passwords and whitespace. Blank is refused.
pub enum Protection<'a> {
    Unprotected,
    Password {
        slot: [u8; 16],
        password: &'a [u8],
    },
    Hardware {
        enrollment: &'a HardwareMaterial,
        operation_id: [u8; 32],
        readback: &'a dyn HardwareReadback,
    },
    Passkey {
        enrollment: &'a PasskeyMaterial,
        operation_id: [u8; 32],
        readback: &'a dyn PasskeyReadback,
    },
}
pub enum Credential<'a> {
    Unprotected,
    Password {
        slot: [u8; 16],
        password: &'a [u8],
    },
    Hardware {
        material: &'a HardwareMaterial,
        operation_id: [u8; 32],
    },
    Passkey {
        material: &'a PasskeyMaterial,
        operation_id: [u8; 32],
    },
}
impl Credential<'_> {
    fn unlock(&self) -> vault::Unlock<'_> {
        match self {
            Self::Unprotected => vault::Unlock::Unprotected,
            Self::Hardware {
                material,
                operation_id,
            } => vault::Unlock::Factor {
                material: vault::FactorMaterial::Hardware(material),
                operation_id: *operation_id,
            },
            Self::Passkey {
                material,
                operation_id,
            } => vault::Unlock::Factor {
                material: vault::FactorMaterial::Passkey(material),
                operation_id: *operation_id,
            },
            Self::Password { slot, password } => vault::Unlock::Password {
                slot: *slot,
                password,
            },
        }
    }
}
pub enum MethodChange<'a> {
    AddPassword {
        slot: [u8; 16],
        password: &'a [u8],
    },
    ReplacePassword {
        slot: [u8; 16],
        password: &'a [u8],
    },
    RemovePassword {
        slot: [u8; 16],
    },
    Protect {
        slot: [u8; 16],
        password: &'a [u8],
    },
    AddHardware {
        descriptor: &'a HardwareDescriptor,
        enrollment: Option<&'a HardwareMaterial>,
        operation_id: [u8; 32],
        readback: &'a dyn HardwareReadback,
    },
    AddPasskey {
        descriptor: &'a PasskeyDescriptor,
        enrollment: Option<&'a PasskeyMaterial>,
        operation_id: [u8; 32],
        readback: &'a dyn PasskeyReadback,
    },
    ProtectHardware {
        descriptor: &'a HardwareDescriptor,
        enrollment: Option<&'a HardwareMaterial>,
        operation_id: [u8; 32],
        readback: &'a dyn HardwareReadback,
    },
    ProtectPasskey {
        descriptor: &'a PasskeyDescriptor,
        enrollment: Option<&'a PasskeyMaterial>,
        operation_id: [u8; 32],
        readback: &'a dyn PasskeyReadback,
    },
    RemoveHardware {
        slot: [u8; 16],
    },
    RemovePasskey {
        slot: [u8; 16],
    },
    Unprotect,
}
impl MethodChange<'_> {
    fn change(&self) -> vault::Change<'_> {
        match self {
            Self::AddPassword { slot, password } => vault::Change::AddPassword {
                slot: *slot,
                password,
            },
            Self::ReplacePassword { slot, password } => vault::Change::ReplacePassword {
                slot: *slot,
                password,
            },
            Self::RemovePassword { slot } => vault::Change::RemovePassword { slot: *slot },
            Self::Protect { slot, password } => vault::Change::Protect {
                slot: *slot,
                password,
            },
            Self::AddHardware {
                descriptor,
                enrollment,
                operation_id,
                readback,
            } => vault::Change::AddFactor {
                descriptor: vault::FactorDescriptor::Hardware((*descriptor).clone()),
                enrollment: enrollment.map(vault::FactorMaterial::Hardware),
                operation_id: *operation_id,
                readback: vault::FactorReadback::Hardware(*readback),
            },
            Self::AddPasskey {
                descriptor,
                enrollment,
                operation_id,
                readback,
            } => vault::Change::AddFactor {
                descriptor: vault::FactorDescriptor::Passkey((*descriptor).clone()),
                enrollment: enrollment.map(vault::FactorMaterial::Passkey),
                operation_id: *operation_id,
                readback: vault::FactorReadback::Passkey(*readback),
            },
            Self::ProtectHardware {
                descriptor,
                enrollment,
                operation_id,
                readback,
            } => vault::Change::ProtectFactor {
                descriptor: vault::FactorDescriptor::Hardware((*descriptor).clone()),
                enrollment: enrollment.map(vault::FactorMaterial::Hardware),
                operation_id: *operation_id,
                readback: vault::FactorReadback::Hardware(*readback),
            },
            Self::ProtectPasskey {
                descriptor,
                enrollment,
                operation_id,
                readback,
            } => vault::Change::ProtectFactor {
                descriptor: vault::FactorDescriptor::Passkey((*descriptor).clone()),
                enrollment: enrollment.map(vault::FactorMaterial::Passkey),
                operation_id: *operation_id,
                readback: vault::FactorReadback::Passkey(*readback),
            },
            Self::RemoveHardware { slot } => vault::Change::RemoveFactor {
                slot: *slot,
                passkey: false,
            },
            Self::RemovePasskey { slot } => vault::Change::RemoveFactor {
                slot: *slot,
                passkey: true,
            },
            Self::Unprotect => vault::Change::Unprotect,
        }
    }
}
/// No readiness, spendability, current service, or recovery completeness claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    RecoveryEnrollmentRequired,
}
pub struct Status {
    pub state: State,
    pub wallet_id: Id,
    pub selected_head: Id,
    pub private_generation: u64,
    pub verified_height: u64,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
enum CatalogPhase {
    NeverCreated,
    Creating,
    Selected,
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
enum FinancialPhase {
    MaterialReady,
    Preparing,
    HeadCreated,
    Initialized,
}
// Private bounded codec, never a public root/credential serializer.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Material {
    request: Vec<u8>,
    association: Id,
    request_digest: Id,
    backend: cec_wallet_catalog::BackendReference,
    secrets: Vec<u8>,
    wrapping: Vec<u8>,
    wallet_id: Id,
    phase: FinancialPhase,
    original: Option<Vec<u8>>,
    selected_head: Option<Id>,
    generation: Option<u64>,
    #[serde(default)]
    operation: Option<owner::Operational>,
}
impl Drop for Material {
    fn drop(&mut self) {
        self.secrets.zeroize();
        self.wrapping.zeroize();
        self.request.zeroize();
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    version: u16,
    vault_id: Id,
    location: Id,
    root: Id,
    catalog_key: Id,
    allocation: Command,
    catalog_phase: CatalogPhase,
    catalog_expected: Option<Expectation>,
    allocation_receipt: Option<Receipt>,
    material: Option<Material>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    imports: Option<imports::ImportCustody>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_continuity: Option<crate::protected_catalog::CatalogContinuity>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    personal_records_initialized: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    copy_records_initialized: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    backup_policy_initialized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    network_view_initialized: Option<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    onboarding: Option<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    external_swap_custody: Option<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    external_swap_originals: Option<Id>,
}
impl Drop for Payload {
    fn drop(&mut self) {
        self.root.zeroize();
        self.catalog_key.zeroize();
    }
}

pub struct ProtectedSetup {
    directory: PathBuf,
    id: Id,
    vault: vault::Vault,
}

pub(crate) enum ExternalSwapRecord {
    Accounts,
    Originals { accounts: Id },
}

impl ExternalSwapRecord {
    fn phase(&self) -> &'static [u8] {
        match self {
            Self::Accounts => b"external-swap-custody-v1",
            Self::Originals { .. } => b"external-swap-originals-v1",
        }
    }

    fn anchor<'a>(&self, data: &'a mut Payload) -> Result<&'a mut Option<Id>> {
        match self {
            Self::Accounts if data.external_swap_originals.is_none() => {
                Ok(&mut data.external_swap_custody)
            }
            Self::Originals { accounts } if data.external_swap_custody == Some(*accounts) => {
                Ok(&mut data.external_swap_originals)
            }
            _ => Err(WalletError::JournalRollback),
        }
    }
}
#[cfg(test)]
thread_local! {
    static FAIL_AFTER_ALLOCATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_BEFORE_PREPARATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
fn vault_error(error: vault::Error) -> WalletError {
    match error {
        vault::Error::Hardware(error) => WalletError::Hardware(error),
        vault::Error::Passkey(error) => WalletError::Passkey(error),
        vault::Error::Busy => WalletError::Busy,
        vault::Error::Limit => WalletError::Limit,
        vault::Error::Authentication => WalletError::Encryption,
        vault::Error::Io => WalletError::Io,
        vault::Error::Stale => WalletError::JournalRollback,
        _ => WalletError::RecoveryGuarded,
    }
}
fn catalog_error(_: cec_wallet_catalog::Error) -> WalletError {
    WalletError::RecoveryGuarded
}
fn random() -> Result<Id> {
    let mut id = [0; 32];
    OsRng
        .try_fill_bytes(&mut id)
        .map_err(|_| WalletError::Entropy)?;
    Ok(id)
}
fn location(path: &Path) -> Id {
    Sha256::digest(path.as_os_str().as_encoded_bytes()).into()
}
fn encode(data: &Payload) -> Result<Zeroizing<Vec<u8>>> {
    serde_json::to_vec(data)
        .map(Zeroizing::new)
        .map_err(|_| WalletError::Artifact)
}
fn write_metadata(path: &Path, bytes: &[u8]) -> Result<()> {
    setup::private_directory(path.parent().ok_or(WalletError::Permissions)?)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| WalletError::Io)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| WalletError::Io)?;
    File::open(path.parent().unwrap())
        .and_then(|f| f.sync_all())
        .map_err(|_| WalletError::Io)
}
fn require_marker(path: &Path, id: Id) -> Result<()> {
    if local_custody::read_marker(path).map_err(|_| WalletError::RecoveryGuarded)? != Some(id) {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

fn payload_mutation(id: Id, allocation: Id, phase: &[u8]) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-S01A-EXACT-PAYLOAD\0");
    h.update(id);
    h.update(allocation);
    h.update(phase);
    h.finalize().into()
}
fn next_payload_phase(data: &Payload) -> Result<&'static [u8]> {
    match data.catalog_phase {
        CatalogPhase::NeverCreated => return Ok(b"catalog-creating"),
        CatalogPhase::Creating => return Ok(b"catalog-selected"),
        CatalogPhase::Selected => (),
    }
    if data.allocation_receipt.is_none() {
        return Ok(b"allocated");
    }
    match data.material.as_ref().map(|m| &m.phase) {
        None => Ok(b"setup-material"),
        Some(FinancialPhase::MaterialReady) => Ok(b"financial-preparing"),
        Some(FinancialPhase::Preparing) => Ok(b"head-created"),
        Some(FinancialPhase::HeadCreated) => Ok(b"initialized"),
        Some(FinancialPhase::Initialized) => {
            owner::next_phase(data.material.as_ref().unwrap().operation.as_ref())
        }
    }
}
fn validate_payload_transition(old: &Payload, new: &Payload, phase: &[u8]) -> Result<()> {
    if old.imports != new.imports
        || old.catalog_continuity != new.catalog_continuity
        || old.personal_records_initialized != new.personal_records_initialized
        || old.copy_records_initialized != new.copy_records_initialized
        || old.backup_policy_initialized != new.backup_policy_initialized
        || old.network_view_initialized != new.network_view_initialized
        || old.onboarding != new.onboarding
        || old.external_swap_custody != new.external_swap_custody
        || old.external_swap_originals != new.external_swap_originals
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let valid = match phase {
        b"catalog-creating" => {
            new.catalog_phase == CatalogPhase::Creating
                && new.catalog_expected.is_none()
                && new.allocation_receipt.is_none()
                && new.material.is_none()
        }
        b"catalog-selected" => {
            new.catalog_phase == CatalogPhase::Selected
                && new
                    .catalog_expected
                    .as_ref()
                    .is_some_and(|e| e.scope == new.allocation.scope && e.generation == 0)
                && new.allocation_receipt.is_none()
                && new.material.is_none()
        }
        b"allocated" => {
            new.catalog_phase == CatalogPhase::Selected
                && new
                    .allocation_receipt
                    .as_ref()
                    .is_some_and(|r| r.command == old.allocation)
                && new.material.is_none()
        }
        b"setup-material" => {
            new.catalog_phase == CatalogPhase::Selected
                && new.allocation_receipt == old.allocation_receipt
                && new.material.as_ref().is_some_and(|m| {
                    m.phase == FinancialPhase::MaterialReady
                        && m.wallet_id != [0; 32]
                        && m.secrets.len() == 224
                        && !m.wrapping.is_empty()
                        && m.wrapping.len() <= 256
                        && m.original.is_none()
                        && m.selected_head.is_none()
                        && m.generation.is_none()
                })
        }
        b"financial-preparing" | b"head-created" | b"initialized" => {
            let a = old.material.as_ref().ok_or(WalletError::RecoveryGuarded)?;
            let b = new.material.as_ref().ok_or(WalletError::RecoveryGuarded)?;
            new.catalog_phase == CatalogPhase::Selected
                && new.allocation_receipt == old.allocation_receipt
                && a.request == b.request
                && a.association == b.association
                && a.request_digest == b.request_digest
                && a.backend == b.backend
                && a.secrets == b.secrets
                && a.wrapping == b.wrapping
                && a.wallet_id == b.wallet_id
                && match phase {
                    b"financial-preparing" => {
                        b.phase == FinancialPhase::Preparing
                            && b.original.is_none()
                            && b.selected_head.is_none()
                            && b.generation.is_none()
                    }
                    b"head-created" => {
                        b.phase == FinancialPhase::HeadCreated
                            && b.original.is_none()
                            && b.selected_head.is_none()
                            && b.generation.is_none()
                    }
                    _ => {
                        b.phase == FinancialPhase::Initialized
                            && b.original
                                .as_ref()
                                .is_some_and(|o| o.len() == 160 && o[128..] == b.wallet_id)
                            && b.selected_head.is_some()
                            && b.generation.is_some()
                    }
                }
        }
        b"operation-keys"
        | b"operation-backend"
        | b"operation-enrolled"
        | b"restore-selected"
        | b"restore-created" => owner::validate_transition(old, new, phase)?,
        _ => false,
    };
    if !valid {
        return Err(WalletError::RecoveryGuarded);
    }
    if let Some(expected) = &old.catalog_expected {
        let next = new
            .catalog_expected
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        expected.check(next).map_err(catalog_error)?;
    }
    Ok(())
}
fn entries(path: &Path) -> Result<Vec<String>> {
    fs::read_dir(path)
        .map_err(|_| WalletError::Io)?
        .map(|e| {
            e.map_err(|_| WalletError::Io)?
                .file_name()
                .into_string()
                .map_err(|_| WalletError::Artifact)
        })
        .collect()
}
/// Only recognizable pre-head prefixes may be completed. Once HeadCreated is
/// durable this helper is never called, and missing files/locks cannot reset it.
fn prepare_layout(root: &Path, id: Id) -> Result<()> {
    if !root.exists() {
        setup::new_directory(root)?;
    }
    setup::private_directory(root)?;
    let mut names = entries(root)?;
    if local_custody::read_marker(root)
        .map_err(|_| WalletError::RecoveryGuarded)?
        .is_none()
    {
        if !names.is_empty() {
            return Err(WalletError::RecoveryGuarded);
        }
        write_metadata(&root.join(MARKER), &local_custody::marker_bytes(id))?;
        names = entries(root)?;
    }
    require_marker(root, id)?;
    if names.iter().any(|s| {
        !matches!(
            s.as_str(),
            "custody-v1" | "setup.lock" | "wallet" | "keyring"
        )
    }) {
        return Err(WalletError::RecoveryGuarded);
    }
    if !root.join("setup.lock").exists() {
        if names.iter().any(|s| s != MARKER) {
            return Err(WalletError::RecoveryGuarded);
        }
        write_metadata(&root.join("setup.lock"), b"")?;
    }
    let wallet = root.join("wallet");
    let keyring = root.join("keyring");
    if !wallet.exists() && keyring.exists() {
        return Err(WalletError::RecoveryGuarded);
    }
    if !keyring.exists() && wallet.exists() && !entries(&wallet)?.is_empty() {
        return Err(WalletError::RecoveryGuarded);
    }
    for path in [&wallet, &keyring] {
        if !path.exists() {
            setup::new_directory(path)?;
        } else {
            setup::private_directory(path)?;
        }
    }
    let names = entries(&keyring)?;
    if !keyring.join("writer.lock").exists() {
        if !names.is_empty() {
            return Err(WalletError::RecoveryGuarded);
        }
        write_metadata(&keyring.join("writer.lock"), b"")?;
    }
    if local_custody::read_marker(&keyring)
        .map_err(|_| WalletError::RecoveryGuarded)?
        .is_none()
    {
        if entries(&keyring)?.iter().any(|n| n != "writer.lock") {
            return Err(WalletError::RecoveryGuarded);
        }
        write_metadata(&keyring.join(MARKER), &local_custody::marker_bytes(id))?;
    }
    require_marker(&keyring, id)
}

impl ProtectedSetup {
    /// Check local create eligibility before a device-side enrollment. The real
    /// create repeats these checks; no custody or write authority is issued.
    pub fn preflight_create(directory: &Path, id: Id) -> Result<()> {
        if id == [0; 32] {
            return Err(WalletError::Request);
        }
        if fs::symlink_metadata(directory).is_ok() {
            return Err(WalletError::RecoveryGuarded);
        }
        setup::private_directory(directory.parent().ok_or(WalletError::Permissions)?)
    }
    pub fn begin_hardware_create(
        directory: &Path,
        id: Id,
        slot: [u8; 16],
        operation: Id,
    ) -> Result<()> {
        Self::preflight_create(directory, id)?;
        setup::new_directory(directory)?;
        write_metadata(&directory.join(MARKER), &local_custody::marker_bytes(id))?;
        vault::Vault::begin_factor_create(
            false,
            &directory.join(VAULT_DIRECTORY),
            id,
            slot,
            operation,
        )
        .map_err(vault_error)
    }
    /// Resume a known registration only while no vault payload, candidate or
    /// dependent setup state exists. Creation repeats this check before secrets.
    pub(crate) fn preflight_registered_hardware_create(
        directory: &Path,
        id: Id,
        slot: [u8; 16],
        operation: Id,
    ) -> Result<HardwareDescriptor> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        for entry in fs::read_dir(directory).map_err(|_| WalletError::Io)? {
            let name = entry.map_err(|_| WalletError::Io)?.file_name();
            if name != MARKER && name != VAULT_DIRECTORY {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        vault::Vault::preflight_registered_hardware_create(
            &directory.join(VAULT_DIRECTORY),
            id,
            slot,
            operation,
        )
        .map_err(vault_error)
        .and_then(|d| match d {
            vault::FactorDescriptor::Hardware(d) => Ok(d),
            _ => Err(WalletError::RecoveryGuarded),
        })
    }
    pub(crate) fn record_hardware_create_descriptor(
        directory: &Path,
        id: Id,
        descriptor: &HardwareDescriptor,
        operation: Id,
    ) -> Result<()> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        vault::Vault::record_hardware_create_descriptor(
            &directory.join(VAULT_DIRECTORY),
            id,
            &vault::FactorDescriptor::Hardware(descriptor.clone()),
            operation,
        )
        .map_err(vault_error)
    }
    /// Exact public descriptor receipt for continuation; not opening authority.
    pub fn locked_enrollment_descriptor(
        directory: &Path,
        id: Id,
        mutation: Id,
        generation: u64,
        slot: [u8; 16],
        operation: Id,
    ) -> Result<HardwareDescriptor> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        vault::Vault::locked_enrollment_descriptor(
            &directory.join(VAULT_DIRECTORY),
            id,
            mutation,
            generation,
            slot,
            operation,
        )
        .map_err(vault_error)
        .and_then(|d| match d {
            vault::FactorDescriptor::Hardware(d) => Ok(d),
            _ => Err(WalletError::RecoveryGuarded),
        })
    }
    pub(crate) fn abandon_hardware_create(
        directory: &Path,
        id: Id,
        slot: [u8; 16],
        operation: Id,
    ) -> Result<()> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        for entry in fs::read_dir(directory).map_err(|_| WalletError::Io)? {
            let name = entry.map_err(|_| WalletError::Io)?.file_name();
            if name != MARKER && name != VAULT_DIRECTORY {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        vault::Vault::abandon_hardware_create(
            &directory.join(VAULT_DIRECTORY),
            id,
            slot,
            operation,
        )
        .map_err(vault_error)?;
        fs::remove_file(directory.join(MARKER)).map_err(|_| WalletError::Io)?;
        File::open(directory)
            .and_then(|f| f.sync_all())
            .map_err(|_| WalletError::Io)?;
        fs::remove_dir(directory).map_err(|_| WalletError::Io)?;
        File::open(directory.parent().ok_or(WalletError::Permissions)?)
            .and_then(|f| f.sync_all())
            .map_err(|_| WalletError::Io)
    }
    pub(crate) fn begin_hardware_enrollment(
        &self,
        mutation: Id,
        generation: u64,
        slot: [u8; 16],
        operation: Id,
    ) -> Result<()> {
        self.vault
            .begin_factor_enrollment(false, mutation, generation, slot, operation)
            .map_err(vault_error)
    }
    pub(crate) fn record_hardware_descriptor(
        &self,
        mutation: Id,
        generation: u64,
        descriptor: &HardwareDescriptor,
        operation: Id,
    ) -> Result<()> {
        self.vault
            .record_hardware_descriptor(
                mutation,
                generation,
                &vault::FactorDescriptor::Hardware(descriptor.clone()),
                operation,
            )
            .map_err(vault_error)
    }
    pub(crate) fn abandon_hardware_enrollment(
        &self,
        mutation: Id,
        generation: u64,
        slot: [u8; 16],
        operation: Id,
    ) -> Result<()> {
        self.vault
            .cancel_hardware_enrollment(mutation, generation, slot, operation)
            .map_err(vault_error)
    }
    /// Locked public metadata is untrusted until a genuine vault unwrap.
    pub fn locked_hardware_descriptor(
        directory: &Path,
        id: Id,
        slot: [u8; 16],
        candidate: bool,
    ) -> Result<HardwareDescriptor> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        vault::Vault::locked_hardware_descriptor(
            &directory.join(VAULT_DIRECTORY),
            id,
            slot,
            candidate,
        )
        .map_err(vault_error)
        .and_then(|d| match d {
            vault::FactorDescriptor::Hardware(d) => Ok(d),
            _ => Err(WalletError::RecoveryGuarded),
        })
    }
    pub fn hardware_descriptor(&self, slot: [u8; 16]) -> Result<HardwareDescriptor> {
        self.vault
            .hardware_descriptor(slot)
            .map_err(vault_error)
            .and_then(|d| match d {
                vault::FactorDescriptor::Hardware(d) => Ok(d),
                _ => Err(WalletError::RecoveryGuarded),
            })
    }
    pub fn begin_passkey_create(
        directory: &Path,
        id: Id,
        slot: [u8; 16],
        operation: Id,
    ) -> Result<()> {
        Self::preflight_create(directory, id)?;
        setup::new_directory(directory)?;
        write_metadata(&directory.join(MARKER), &local_custody::marker_bytes(id))?;
        vault::Vault::begin_factor_create(
            true,
            &directory.join(VAULT_DIRECTORY),
            id,
            slot,
            operation,
        )
        .map_err(vault_error)
    }
    /// Resume a known registration only while no vault payload, candidate or
    /// dependent setup state exists. Creation repeats this check before secrets.
    pub(crate) fn preflight_registered_passkey_create(
        directory: &Path,
        id: Id,
        slot: [u8; 16],
        operation: Id,
    ) -> Result<PasskeyDescriptor> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        for entry in fs::read_dir(directory).map_err(|_| WalletError::Io)? {
            let name = entry.map_err(|_| WalletError::Io)?.file_name();
            if name != MARKER && name != VAULT_DIRECTORY {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        vault::Vault::preflight_registered_hardware_create(
            &directory.join(VAULT_DIRECTORY),
            id,
            slot,
            operation,
        )
        .map_err(vault_error)
        .and_then(|d| match d {
            vault::FactorDescriptor::Passkey(d) => Ok(d),
            _ => Err(WalletError::RecoveryGuarded),
        })
    }
    pub(crate) fn record_passkey_create_descriptor(
        directory: &Path,
        id: Id,
        descriptor: &PasskeyDescriptor,
        operation: Id,
    ) -> Result<()> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        vault::Vault::record_hardware_create_descriptor(
            &directory.join(VAULT_DIRECTORY),
            id,
            &vault::FactorDescriptor::Passkey(descriptor.clone()),
            operation,
        )
        .map_err(vault_error)
    }
    /// Exact public descriptor receipt for continuation; not opening authority.
    pub fn locked_passkey_enrollment_descriptor(
        directory: &Path,
        id: Id,
        mutation: Id,
        generation: u64,
        slot: [u8; 16],
        operation: Id,
    ) -> Result<PasskeyDescriptor> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        vault::Vault::locked_enrollment_descriptor(
            &directory.join(VAULT_DIRECTORY),
            id,
            mutation,
            generation,
            slot,
            operation,
        )
        .map_err(vault_error)
        .and_then(|d| match d {
            vault::FactorDescriptor::Passkey(d) => Ok(d),
            _ => Err(WalletError::RecoveryGuarded),
        })
    }
    pub(crate) fn abandon_passkey_create(
        directory: &Path,
        id: Id,
        slot: [u8; 16],
        operation: Id,
    ) -> Result<()> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        for entry in fs::read_dir(directory).map_err(|_| WalletError::Io)? {
            let name = entry.map_err(|_| WalletError::Io)?.file_name();
            if name != MARKER && name != VAULT_DIRECTORY {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        vault::Vault::abandon_hardware_create(
            &directory.join(VAULT_DIRECTORY),
            id,
            slot,
            operation,
        )
        .map_err(vault_error)?;
        fs::remove_file(directory.join(MARKER)).map_err(|_| WalletError::Io)?;
        File::open(directory)
            .and_then(|f| f.sync_all())
            .map_err(|_| WalletError::Io)?;
        fs::remove_dir(directory).map_err(|_| WalletError::Io)?;
        File::open(directory.parent().ok_or(WalletError::Permissions)?)
            .and_then(|f| f.sync_all())
            .map_err(|_| WalletError::Io)
    }
    pub(crate) fn begin_passkey_enrollment(
        &self,
        mutation: Id,
        generation: u64,
        slot: [u8; 16],
        operation: Id,
    ) -> Result<()> {
        self.vault
            .begin_factor_enrollment(true, mutation, generation, slot, operation)
            .map_err(vault_error)
    }
    pub(crate) fn record_passkey_descriptor(
        &self,
        mutation: Id,
        generation: u64,
        descriptor: &PasskeyDescriptor,
        operation: Id,
    ) -> Result<()> {
        self.vault
            .record_hardware_descriptor(
                mutation,
                generation,
                &vault::FactorDescriptor::Passkey(descriptor.clone()),
                operation,
            )
            .map_err(vault_error)
    }
    pub(crate) fn abandon_passkey_enrollment(
        &self,
        mutation: Id,
        generation: u64,
        slot: [u8; 16],
        operation: Id,
    ) -> Result<()> {
        self.vault
            .cancel_hardware_enrollment(mutation, generation, slot, operation)
            .map_err(vault_error)
    }
    /// Locked public metadata is untrusted until a genuine vault unwrap.
    pub fn locked_passkey_descriptor(
        directory: &Path,
        id: Id,
        slot: [u8; 16],
        candidate: bool,
    ) -> Result<PasskeyDescriptor> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        vault::Vault::locked_hardware_descriptor(
            &directory.join(VAULT_DIRECTORY),
            id,
            slot,
            candidate,
        )
        .map_err(vault_error)
        .and_then(|d| match d {
            vault::FactorDescriptor::Passkey(d) => Ok(d),
            _ => Err(WalletError::RecoveryGuarded),
        })
    }
    pub(crate) fn locked_passkey_resume_descriptor(
        directory: &Path,
        id: Id,
        mutation: Id,
        generation: u64,
        slot: [u8; 16],
    ) -> Result<PasskeyDescriptor> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        vault::Vault::locked_resume_descriptor(
            &directory.join(VAULT_DIRECTORY),
            id,
            mutation,
            generation,
            slot,
        )
        .map_err(vault_error)
        .and_then(|d| match d {
            vault::FactorDescriptor::Passkey(d) => Ok(d),
            _ => Err(WalletError::RecoveryGuarded),
        })
    }
    pub fn passkey_descriptor(&self, slot: [u8; 16]) -> Result<PasskeyDescriptor> {
        self.vault
            .hardware_descriptor(slot)
            .map_err(vault_error)
            .and_then(|d| match d {
                vault::FactorDescriptor::Passkey(d) => Ok(d),
                _ => Err(WalletError::RecoveryGuarded),
            })
    }

    /// Continue one authenticated pending INITIALIZATION payload transition.
    /// The original current phase determines the sole permitted mutation id;
    /// this cannot select a password/mode candidate or generate new material.
    pub fn resume_initialization(
        directory: &Path,
        id: Id,
        current: Credential<'_>,
    ) -> Result<Self> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        let vault = vault::Vault::open_for_initialization_resume(
            &directory.join(VAULT_DIRECTORY),
            id,
            current.unlock(),
        )
        .map_err(vault_error)?;
        let mut this = Self {
            directory: directory.into(),
            id,
            vault,
        };
        let data = this.load()?;
        let phase = next_payload_phase(&data)?;
        let mutation = payload_mutation(id, data.allocation.request_id, phase);
        let generation = this.vault.generation();
        this.vault
            .resume_payload(mutation, generation, current.unlock(), |old, candidate| {
                let old: Payload =
                    serde_json::from_slice(old).map_err(|_| vault::Error::Invalid)?;
                let new: Payload =
                    serde_json::from_slice(candidate).map_err(|_| vault::Error::Invalid)?;
                if new.version != old.version
                    || new.vault_id != id
                    || new.location != old.location
                    || new.root != old.root
                    || new.catalog_key != old.catalog_key
                    || new.allocation != old.allocation
                    || payload_mutation(
                        id,
                        old.allocation.request_id,
                        next_payload_phase(&old).map_err(|_| vault::Error::Invalid)?,
                    ) != mutation
                {
                    return Err(vault::Error::Invalid);
                }
                validate_payload_transition(&old, &new, phase).map_err(|_| vault::Error::Invalid)
            })
            .map_err(vault_error)?;
        this.load()?;
        Ok(this)
    }
    /// Persist root, independent Catalog key, and exact allocation command BEFORE
    /// creating or mutating Catalog. Parent must be an owner-private directory.
    pub fn create(
        directory: &Path,
        id: Id,
        protection: Protection<'_>,
        allocation_id: Id,
        namespace: Id,
        label: &str,
    ) -> Result<Self> {
        if id == [0; 32] || allocation_id == [0; 32] || label.len() > 256 {
            return Err(WalletError::Request);
        }
        if fs::symlink_metadata(directory).is_ok() {
            if let Protection::Hardware {
                enrollment,
                operation_id,
                ..
            } = &protection
            {
                let saved = Self::preflight_registered_hardware_create(
                    directory,
                    id,
                    enrollment.descriptor().slot_id(),
                    *operation_id,
                )?;
                if &saved != enrollment.descriptor() {
                    return Err(WalletError::RecoveryGuarded);
                }
            } else if let Protection::Passkey {
                enrollment,
                operation_id,
                ..
            } = &protection
            {
                let saved = Self::preflight_registered_passkey_create(
                    directory,
                    id,
                    enrollment.descriptor().slot_id(),
                    *operation_id,
                )?;
                if &saved != enrollment.descriptor() {
                    return Err(WalletError::RecoveryGuarded);
                }
            } else {
                return Err(WalletError::RecoveryGuarded);
            }
            setup::private_directory(directory)?;
            require_marker(directory, id)?;
            for entry in fs::read_dir(directory).map_err(|_| WalletError::Io)? {
                let name = entry.map_err(|_| WalletError::Io)?.file_name();
                if name != MARKER && name != VAULT_DIRECTORY {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
        } else {
            setup::new_directory(directory)?;
            // Ownership is selected before any dependent state, including the vault.
            write_metadata(&directory.join(MARKER), &local_custody::marker_bytes(id))?;
        }
        let scope = Scope {
            wallet_id: random()?,
            root_ref: random()?,
        };
        let data = Payload {
            version: 1,
            vault_id: id,
            location: location(directory),
            root: random()?,
            catalog_key: random()?,
            allocation: Command {
                scope,
                request_id: allocation_id,
                expected_generation: 0,
                action: Action::Allocate {
                    version: DerivationVersion::DevV1,
                    namespace,
                    label: label.to_owned(),
                },
            },
            catalog_phase: CatalogPhase::NeverCreated,
            catalog_expected: None,
            allocation_receipt: None,
            material: None,
            imports: None,
            catalog_continuity: None,
            personal_records_initialized: false,
            copy_records_initialized: false,
            backup_policy_initialized: false,
            network_view_initialized: None,
            onboarding: None,
            external_swap_custody: None,
            external_swap_originals: None,
        };
        let protection = match protection {
            Protection::Unprotected => vault::Protection::Unprotected,
            Protection::Hardware {
                enrollment,
                operation_id,
                readback,
            } => vault::Protection::Factor {
                enrollment: vault::FactorMaterial::Hardware(enrollment),
                operation_id,
                readback: vault::FactorReadback::Hardware(readback),
            },
            Protection::Passkey {
                enrollment,
                operation_id,
                readback,
            } => vault::Protection::Factor {
                enrollment: vault::FactorMaterial::Passkey(enrollment),
                operation_id,
                readback: vault::FactorReadback::Passkey(readback),
            },
            Protection::Password { slot, password } => {
                vault::Protection::Password { slot, password }
            }
        };
        let vault = vault::Vault::create(
            &directory.join(VAULT_DIRECTORY),
            id,
            &encode(&data)?,
            protection,
        )
        .map_err(vault_error)?;
        Ok(Self {
            directory: directory.into(),
            id,
            vault,
        })
    }
    pub(crate) fn resume_created_passkey(
        directory: &Path,
        id: Id,
        slot: [u8; 16],
        operation: Id,
        readback: &dyn PasskeyReadback,
        allocation_id: Id,
        namespace: Id,
        label: &str,
    ) -> Result<Self> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        for entry in fs::read_dir(directory).map_err(|_| WalletError::Io)? {
            let name = entry.map_err(|_| WalletError::Io)?.file_name();
            if name != MARKER && name != VAULT_DIRECTORY {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let vault=vault::Vault::resume_created_passkey(&directory.join(VAULT_DIRECTORY),id,slot,operation,readback,|bytes|{
            let data:Payload=serde_json::from_slice(bytes).map_err(|_|vault::Error::Invalid)?;
            if data.version!=1 || data.vault_id!=id || data.location!=location(directory) || data.allocation.request_id!=allocation_id || data.allocation.expected_generation!=0 || data.catalog_phase!=CatalogPhase::NeverCreated || data.catalog_expected.is_some() || data.allocation_receipt.is_some() || data.material.is_some() || data.imports.is_some() || !matches!(&data.allocation.action,Action::Allocate{version:DerivationVersion::DevV1,namespace:n,label:l} if *n==namespace && l==label) {return Err(vault::Error::Authentication)}
            Ok(())
        }).map_err(vault_error)?;
        let this = Self {
            directory: directory.into(),
            id,
            vault,
        };
        this.load()?;
        Ok(this)
    }
    /// Restricted receipt-known continuation; callers first prove the exact
    /// retained registration ownership and never use it as ordinary opening.
    pub(crate) fn open_registered_passkey_resume(
        directory: &Path,
        id: Id,
        current: Credential<'_>,
    ) -> Result<Self> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        if directory
            .join(VAULT_DIRECTORY)
            .join("CANDIDATE")
            .try_exists()
            .map_err(|_| WalletError::Io)?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let vault = vault::Vault::open_for_initialization_resume(
            &directory.join(VAULT_DIRECTORY),
            id,
            current.unlock(),
        )
        .map_err(vault_error)?;
        let this = Self {
            directory: directory.into(),
            id,
            vault,
        };
        this.load()?;
        Ok(this)
    }
    pub fn open(directory: &Path, id: Id, current: Credential<'_>) -> Result<Self> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        let vault = vault::Vault::open(&directory.join(VAULT_DIRECTORY), id, current.unlock())
            .map_err(vault_error)?;
        let this = Self {
            directory: directory.into(),
            id,
            vault,
        };
        this.load()?;
        Ok(this)
    }
    pub(crate) fn locked_passkey_context(
        directory: &Path,
        id: Id,
        candidate: bool,
    ) -> Result<(u64, Id)> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        vault::Vault::locked_context(&directory.join(VAULT_DIRECTORY), id, candidate)
            .map_err(vault_error)
    }
    pub(crate) fn passkey_create_context(
        directory: &Path,
        id: Id,
        slot: [u8; 16],
        operation: Id,
    ) -> Result<(u64, Id)> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        vault::Vault::intent_context(&directory.join(VAULT_DIRECTORY), id, slot, operation)
            .map_err(vault_error)
    }
    /// Derive a separate local record key without enrolling a persistent peer
    /// identity or mutating CURRENT during request creation.
    pub(crate) fn exchange_record_key(
        &self,
    ) -> Result<crate::protected_records::SelectedRecordKey> {
        let data = self.load()?;
        let mut key = Zeroizing::new([0; 32]);
        hkdf::Hkdf::<Sha256>::new(Some(&self.id), &data.catalog_key)
            .expand(b"CEC-S07-LOCAL-EXCHANGE-RECORD-v1", key.as_mut())
            .map_err(|_| WalletError::RecoveryGuarded)?;
        crate::protected_records::SelectedRecordKey::from_persisted(
            *key,
            self.id,
            data.allocation.scope.wallet_id,
            data.allocation.scope.root_ref,
            &self.directory,
        )
        .map_err(|_| WalletError::RecoveryGuarded)
    }

    pub(crate) fn open_onboarding(
        directory: &Path,
        id: Id,
        current: Credential<'_>,
        intent: Id,
        allocation: Id,
        namespace: Id,
        label: Id,
    ) -> Result<Self> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        let vault_directory = directory.join(VAULT_DIRECTORY);
        let vault = if !crate::wallet_recovery_package::files::exists(
            &vault_directory.join("CURRENT"),
        )? {
            // The only root-only prefix eligible for continuation is the actual
            // original create candidate, before any Catalog allocation/effects.
            vault::Vault::resume_created_original(&vault_directory,id,current.unlock(),|raw| {
                let data:Payload=serde_json::from_slice(raw).map_err(|_|vault::Error::Invalid)?;
                let valid=matches!(&data.allocation.action,Action::Allocate{version:DerivationVersion::DevV1,namespace:original,label:name}
                    if *original==namespace&&<Id>::from(Sha256::digest(name.as_bytes()))==label);
                if data.version!=1||data.vault_id!=id||data.location!=location(directory)||data.root==[0;32]||data.catalog_key==[0;32]
                    ||data.allocation.request_id!=allocation||!valid||data.catalog_phase!=CatalogPhase::NeverCreated
                    ||data.allocation_receipt.is_some()||data.material.is_some()||data.onboarding.is_some() {return Err(vault::Error::Invalid)}
                Ok(())
            }).map_err(vault_error)?
        } else {
            vault::Vault::open_for_initialization_resume(&vault_directory, id, current.unlock())
                .map_err(vault_error)?
        };
        let mut this = Self {
            directory: directory.into(),
            id,
            vault,
        };
        if crate::wallet_recovery_package::files::exists(
            &directory.join(VAULT_DIRECTORY).join("CANDIDATE"),
        )? {
            let data = this.load()?;
            if let Some(anchor) = data.onboarding {
                if anchor != intent {
                    return Err(WalletError::RecoveryGuarded);
                }
                this.check_onboarding_create(allocation, namespace, label)?;
                // Resume only an exact owning setup transition. These optional
                // local views have their own validators for an interrupted
                // first selection. The general initialization path refuses
                // arbitrary pending changes to the same vault.
                let mutation = this.vault.pending_payload_mutation().map_err(vault_error)?;
                drop(this);
                if mutation
                    == Some(payload_mutation(
                        id,
                        allocation,
                        b"copy-records-initialized-v1",
                    ))
                {
                    return Self::open_copy_records_custody(directory, id, current);
                }
                if mutation
                    == Some(payload_mutation(
                        id,
                        allocation,
                        b"network-view-initialized-v1",
                    ))
                {
                    return Self::open_network_view_custody(directory, id, current);
                }
                return Self::resume_initialization(directory, id, current);
            }
            let mutation =
                payload_mutation(id, data.allocation.request_id, b"onboarding-initialized-v1");
            let generation = this.vault.generation();
            this.vault
                .resume_payload(mutation, generation, current.unlock(), |old, new| {
                    let mut old: Payload =
                        serde_json::from_slice(old).map_err(|_| vault::Error::Invalid)?;
                    let new: Payload =
                        serde_json::from_slice(new).map_err(|_| vault::Error::Invalid)?;
                    if old.onboarding.is_some() || new.onboarding != Some(intent) {
                        return Err(vault::Error::Invalid);
                    }
                    old.onboarding = Some(intent);
                    if encode(&old).map_err(|_| vault::Error::Invalid)?.as_slice()
                        != encode(&new).map_err(|_| vault::Error::Invalid)?.as_slice()
                    {
                        return Err(vault::Error::Invalid);
                    }
                    Ok(())
                })
                .map_err(vault_error)?;
        }
        this.load()?;
        Ok(this)
    }
    // The setup anchor binds only a coordinator intent, never another root or
    // engine. Missing setup records after anchoring cannot initialize a new one.
    pub(crate) fn onboarding_anchor(&self) -> Result<Option<Id>> {
        Ok(self.load()?.onboarding)
    }
    pub(crate) fn anchor_onboarding(&mut self, current: &Credential<'_>, intent: Id) -> Result<()> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let mut data = self.load()?;
        if let Some(saved) = data.onboarding {
            if saved != intent {
                return Err(WalletError::RecoveryGuarded);
            }
            return Ok(());
        }
        data.onboarding = Some(intent);
        self.save(&data, current, b"onboarding-initialized-v1")
    }
    pub(crate) fn check_onboarding_create(
        &self,
        allocation: Id,
        namespace: Id,
        label: Id,
    ) -> Result<()> {
        let data = self.load()?;
        match &data.allocation.action {
            Action::Allocate {
                version: DerivationVersion::DevV1,
                namespace: original,
                label: name,
            } if data.allocation.request_id == allocation
                && *original == namespace
                && <Id>::from(Sha256::digest(name.as_bytes())) == label =>
            {
                Ok(())
            }
            _ => Err(WalletError::RecoveryGuarded),
        }
    }
    pub fn generation(&self) -> u64 {
        self.vault.generation()
    }

    #[cfg(all(
        test,
        feature = "pndr-local-network-candidate",
        feature = "local-fault-tests"
    ))]
    pub(crate) fn setup_audit_local_views_initialized(&self) -> Result<bool> {
        let data = self.load()?;
        Ok(data.copy_records_initialized && data.network_view_initialized.is_some())
    }
    #[cfg(all(
        test,
        feature = "pndr-local-network-candidate",
        feature = "local-fault-tests"
    ))]
    pub(crate) fn setup_audit_capture_binding(&self, expected: &Expectation) -> Result<Id> {
        let catalog = self.continuity_catalog()?;
        if catalog.identity().map_err(catalog_error)? != *expected {
            return Err(WalletError::RecoveryGuarded);
        }
        let data = self.load()?;
        Ok(crate::wallet_recovery_package::root_capture_binding(
            &data.root,
            &data.catalog_key,
            expected,
        ))
    }
    #[cfg(all(
        test,
        feature = "pndr-local-network-candidate",
        feature = "local-fault-tests"
    ))]
    pub(crate) fn setup_audit_selected_password(
        &self,
        slot: [u8; 16],
        replacement: Option<&[u8]>,
    ) -> Result<vault::SelectedPasswordAudit> {
        self.vault
            .audit_selected_password(slot, replacement)
            .map_err(vault_error)
    }
    pub(crate) fn configuration_check(
        &self,
    ) -> Result<std::sync::Arc<dyn Fn() -> bool + Send + Sync>> {
        self.vault.configuration_check().map_err(vault_error)
    }
    pub fn is_protected(&self) -> Result<bool> {
        self.vault.is_protected().map_err(vault_error)
    }
    pub(crate) fn change_method(
        &mut self,
        mutation: Id,
        expected_generation: u64,
        current: Credential<'_>,
        change: MethodChange<'_>,
    ) -> Result<()> {
        self.check_external_swap_method(&change)?;
        self.vault
            .apply(
                mutation,
                expected_generation,
                current.unlock(),
                change.change(),
            )
            .map_err(vault_error)
    }
    /// Reconcile the same interrupted configuration change. No initialization
    /// restart, factor fallback, or replacement operation is selected.
    pub(crate) fn resume_method(
        directory: &Path,
        id: Id,
        mutation: Id,
        expected_generation: u64,
        current: Credential<'_>,
        change: MethodChange<'_>,
    ) -> Result<Self> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        if matches!(change, MethodChange::Unprotect) {
            let mut this = Self::open_external_swap_pending(directory, id, &current)?;
            this.check_external_swap_method(&change)?;
            this.vault
                .apply(
                    mutation,
                    expected_generation,
                    current.unlock(),
                    change.change(),
                )
                .map_err(vault_error)?;
            return Ok(this);
        }
        let vault = vault::Vault::resume(
            &directory.join(VAULT_DIRECTORY),
            id,
            mutation,
            expected_generation,
            current.unlock(),
            change.change(),
        )
        .map_err(vault_error)?;
        let this = Self {
            directory: directory.into(),
            id,
            vault,
        };
        this.load()?;
        Ok(this)
    }
    pub(crate) fn resume_retained_method(
        directory: &Path,
        id: Id,
        mutation: Id,
        expected_generation: u64,
        current: Credential<'_>,
        change: MethodChange<'_>,
    ) -> Result<Self> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        if matches!(change, MethodChange::Unprotect) {
            let mut this = Self::open_external_swap_pending(directory, id, &current)?;
            this.check_external_swap_method(&change)?;
            this.vault
                .resume_retained_change(
                    mutation,
                    expected_generation,
                    current.unlock(),
                    change.change(),
                )
                .map_err(vault_error)?;
            return Ok(this);
        }
        let vault = vault::Vault::resume_retained(
            &directory.join(VAULT_DIRECTORY),
            id,
            mutation,
            expected_generation,
            current.unlock(),
            change.change(),
        )
        .map_err(vault_error)?;
        let this = Self {
            directory: directory.into(),
            id,
            vault,
        };
        this.load()?;
        Ok(this)
    }
    fn load(&self) -> Result<Payload> {
        require_marker(&self.directory, self.id)?;
        let data: Payload =
            serde_json::from_slice(self.vault.payload()).map_err(|_| WalletError::Artifact)?;
        if data.version != 1
            || data.vault_id != self.id
            || data.location != location(&self.directory)
            || !matches!(data.allocation.action, Action::Allocate { .. })
            || data
                .imports
                .as_ref()
                .is_some_and(|imports| !imports.valid(data.allocation.scope))
            || data.material.as_ref().is_some_and(|m| {
                m.secrets.len() != 224 || m.wrapping.len() > 256 || m.request.len() > 32768
            })
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(continuity) = &data.catalog_continuity {
            continuity.validate_bounds()?;
        }
        Ok(data)
    }

    #[cfg(all(
        target_os = "linux",
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate"
    ))]
    pub(crate) fn fixture_gui_s25_source_derivation(&self) -> Result<cec_wallet_keys::DerivationPath> {
        use cec_core::pndr_wallet_gui_s25_binding as s25;

        if self.directory.join("account").as_os_str() != Path::new(s25::OWNER_ROOT).as_os_str()
            || !self.is_protected()?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let data = self.load()?;
        let receipt = data.allocation_receipt.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let catalog = Catalog::open(
            &self.directory.join("catalog"),
            StorageKey::from_bytes(data.catalog_key),
            data.allocation.scope,
            data.catalog_expected.as_ref(),
        )
        .map_err(catalog_error)?;
        if catalog.recovery_allocation(receipt.path).map_err(catalog_error)? != Some(receipt) {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(receipt.path)
    }

    fn check_external_swap_method(&self, change: &MethodChange<'_>) -> Result<()> {
        if matches!(change, MethodChange::Unprotect)
            && (self.load()?.external_swap_custody.is_some()
                || crate::wallet_recovery_package::files::exists(
                    &self
                        .directory
                        .join(crate::native_session::swap_custody::RECORD),
                )?)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    pub(crate) fn open_external_swap_pending(
        directory: &Path,
        id: Id,
        current: &Credential<'_>,
    ) -> Result<Self> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        let vault = vault::Vault::open_for_initialization_resume(
            &directory.join(VAULT_DIRECTORY),
            id,
            current.unlock(),
        )
        .map_err(vault_error)?;
        let this = Self {
            directory: directory.into(),
            id,
            vault,
        };
        this.load()?;
        Ok(this)
    }

    pub(crate) fn external_swap_anchor(&self) -> Result<Option<Id>> {
        let data = self.load()?;
        if !self.is_protected()? || data.allocation_receipt.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(data.external_swap_custody)
    }

    pub(crate) fn external_swap_originals_anchor(&self) -> Result<Option<Id>> {
        let data = self.load()?;
        if !self.is_protected()? || data.external_swap_custody.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(data.external_swap_originals)
    }

    pub(crate) fn check_external_swap_catalog(
        &self,
        intended: &crate::wallet_recovery_package::IntendedCapture,
    ) -> Result<Catalog> {
        let catalog = self.lease_external_swap_catalog(&intended.catalog)?;
        let data = self.load()?;
        let binding = crate::wallet_recovery_package::root_capture_binding(
            &data.root,
            &data.catalog_key,
            &intended.catalog,
        );
        if intended
            .current
            .as_ref()
            .is_none_or(|inventory| inventory.root_binding != binding)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(catalog)
    }

    pub(crate) fn lease_external_swap_catalog(&self, intended: &Expectation) -> Result<Catalog> {
        let data = self.load()?;
        let catalog = Catalog::open(
            &self.directory.join("catalog"),
            StorageKey::from_bytes(data.catalog_key),
            data.allocation.scope,
            data.catalog_expected.as_ref(),
        )
        .map_err(catalog_error)?;
        if catalog.identity().map_err(catalog_error)? != *intended {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(catalog)
    }

    pub(crate) fn external_swap_record_key(
        &self,
        source: Id,
    ) -> Result<crate::protected_records::SelectedRecordKey> {
        let data = self.load()?;
        if data.allocation_receipt.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        let key = self
            .vault
            .derive_external_swap_record_key()
            .map_err(vault_error)?;
        crate::protected_records::SelectedRecordKey::from_persisted(
            *key,
            self.id,
            data.allocation.scope.wallet_id,
            source,
            &self.directory,
        )
        .map_err(|_| WalletError::RecoveryGuarded)
    }

    pub(crate) fn select_external_swap_record(
        &mut self,
        current: Credential<'_>,
        kind: ExternalSwapRecord,
        attempt: Id,
        next: Id,
    ) -> Result<()> {
        let mut data = self.load()?;
        let anchor = kind.anchor(&mut data)?;
        if next == [0; 32] || anchor.is_some() || !self.is_protected()? {
            return Err(WalletError::JournalRollback);
        }
        *anchor = Some(next);
        self.vault
            .apply(
                payload_mutation(self.id, attempt, kind.phase()),
                self.vault.generation(),
                current.unlock(),
                vault::Change::Payload(&encode(&data)?),
            )
            .map_err(vault_error)
    }

    pub(crate) fn resume_external_swap_record(
        &mut self,
        current: Credential<'_>,
        kind: ExternalSwapRecord,
        attempt: Id,
        generation: u64,
        next: Id,
    ) -> Result<()> {
        let mut data = self.load()?;
        let actual = self.vault.generation();
        let anchor = kind.anchor(&mut data)?;
        let exact_prefix = actual == generation && anchor.is_none();
        let exact_selected = generation.checked_add(1) == Some(actual) && *anchor == Some(next);
        if next == [0; 32] || !(exact_prefix || exact_selected) {
            return Err(WalletError::JournalRollback);
        }
        *anchor = Some(next);
        let expected = encode(&data)?;
        let mutation = payload_mutation(self.id, attempt, kind.phase());
        if exact_prefix
            && !crate::wallet_recovery_package::files::exists(
                &self.directory.join(VAULT_DIRECTORY).join("CANDIDATE"),
            )?
        {
            // The authenticated, already-approved sidecar is durable. Finish
            // selecting these same bytes even if no vault candidate was written.
            return self
                .vault
                .apply(
                    mutation,
                    generation,
                    current.unlock(),
                    vault::Change::Payload(&expected),
                )
                .map_err(vault_error);
        }
        self.vault
            .resume_payload(mutation, generation, current.unlock(), |_, candidate| {
                if candidate == expected.as_slice() {
                    Ok(())
                } else {
                    Err(vault::Error::Authentication)
                }
            })
            .map_err(vault_error)
    }
    fn save(&mut self, data: &Payload, current: &Credential<'_>, phase: &[u8]) -> Result<()> {
        let mutation = payload_mutation(self.id, data.allocation.request_id, phase);
        self.vault
            .apply(
                mutation,
                self.vault.generation(),
                current.unlock(),
                vault::Change::Payload(&encode(data)?),
            )
            .map_err(vault_error)
    }
    /// Execute the already retained initial Catalog allocation only. This is an
    /// explicit metadata mutation, with no financial setup, service or writer
    /// admission. Retries reconcile the same original command.
    pub fn allocate_initial_catalog(&mut self, current: Credential<'_>) -> Result<Receipt> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let mut data = self.load()?;
        let (_, receipt, _) = self.initial_catalog(&current, &mut data)?;
        Ok(receipt)
    }
    fn initial_catalog(
        &mut self,
        current: &Credential<'_>,
        data: &mut Payload,
    ) -> Result<(Catalog, Receipt, AllocatedAccount)> {
        if data
            .imports
            .as_ref()
            .is_some_and(imports::ImportCustody::has_pending)
        {
            return Err(WalletError::PersistenceUncertain);
        }
        let catalog_path = self.directory.join("catalog");
        let mut catalog = if data.catalog_phase == CatalogPhase::NeverCreated {
            if fs::symlink_metadata(&catalog_path).is_ok() {
                return Err(WalletError::RecoveryGuarded);
            }
            data.catalog_phase = CatalogPhase::Creating;
            self.save(data, current, b"catalog-creating")?;
            Catalog::create_new(
                &catalog_path,
                StorageKey::from_bytes(data.catalog_key),
                data.allocation.scope,
            )
            .map_err(catalog_error)?
        } else if data.catalog_phase == CatalogPhase::Creating && !catalog_path.exists() {
            Catalog::create_new(
                &catalog_path,
                StorageKey::from_bytes(data.catalog_key),
                data.allocation.scope,
            )
            .map_err(catalog_error)?
        } else {
            Catalog::open(
                &catalog_path,
                StorageKey::from_bytes(data.catalog_key),
                data.allocation.scope,
                data.catalog_expected.as_ref(),
            )
            .map_err(catalog_error)?
        };
        if data.catalog_phase == CatalogPhase::Creating {
            data.catalog_phase = CatalogPhase::Selected;
            data.catalog_expected = Some(catalog.identity().map_err(catalog_error)?);
            self.save(data, current, b"catalog-selected")?;
        }
        // execute() reconciles the identical original command before CAS, even
        // after an uncertain reply. Never generate a replacement allocation.
        let receipt = catalog.execute(&data.allocation).map_err(catalog_error)?;
        #[cfg(test)]
        if FAIL_AFTER_ALLOCATION.with(|f| f.replace(false)) {
            return Err(WalletError::PersistenceUncertain);
        }
        if data
            .allocation_receipt
            .as_ref()
            .is_some_and(|r| r != &receipt)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let root = RootSecret::from_bytes(data.root);
        let account = AllocatedAccount::authenticate(
            &catalog,
            &root,
            data.allocation.scope,
            &receipt,
            receipt.path,
        )?;
        if data.allocation_receipt.is_none() {
            data.allocation_receipt = Some(receipt.clone());
            data.catalog_expected = Some(catalog.identity().map_err(catalog_error)?);
            self.save(data, current, b"allocated")?;
        }
        Ok((catalog, receipt, account))
    }
    /// Actual Catalog allocation -> derived setup -> genuine native financial
    /// initialization. All output remains explicitly pre-recovery, without actor
    /// startup, identity-ready, software credential, or plaintext setup aggregate.
    pub fn initialize(
        &mut self,
        current: Credential<'_>,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<Status> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        if request.directory != self.directory.join("account")
            || request.transport != crate::pndr_recovery_kit::TransportMode::Off
        {
            return Err(WalletError::Request);
        }
        let mut data = self.load()?;
        let (mut catalog, _receipt, account) = self.initial_catalog(&current, &mut data)?;
        account.check_binding(&catalog, binding, env)?;
        let identity = account.initialization_identity(binding, request, env)?;
        let exact_request = Zeroizing::new(setup::protected_request_bytes_for_owner(
            request,
            env,
            account.owner()?,
        )?);
        if let Some(material) = &data.material {
            if material.request != *exact_request
                || material.association != identity.association
                || material.request_digest != identity.request_digest
                || material.backend != binding.backend
                || &material.secrets[..32] != identity.leaf.borrow_for_nam()
            {
                return Err(WalletError::RecoveryGuarded);
            }
        } else {
            if fs::symlink_metadata(&request.directory).is_ok() {
                return Err(WalletError::RecoveryGuarded);
            }
            let wrapping = x25519::Identity::generate();
            data.material = Some(Material {
                request: exact_request.to_vec(),
                association: identity.association,
                request_digest: identity.request_digest,
                backend: binding.backend.clone(),
                secrets: setup::generate_setup_secrets(Some(identity.leaf.borrow_for_nam()))?
                    .to_vec(),
                wrapping: wrapping.to_string().expose_secret().as_bytes().to_vec(),
                wallet_id: random()?,
                phase: FinancialPhase::MaterialReady,
                original: None,
                selected_head: None,
                generation: None,
                operation: None,
            });
            self.save(&data, &current, b"setup-material")?;
        }
        account.declare_backend(&mut catalog, binding, identity.association)?;
        if data.material.as_ref().unwrap().phase == FinancialPhase::MaterialReady {
            data.material.as_mut().unwrap().phase = FinancialPhase::Preparing;
            data.catalog_expected = Some(catalog.identity().map_err(catalog_error)?);
            self.save(&data, &current, b"financial-preparing")?;
        }
        #[cfg(test)]
        if FAIL_BEFORE_PREPARATION.with(|f| f.replace(false)) {
            return Err(WalletError::PersistenceUncertain);
        }
        let preparing = data.material.as_ref().unwrap().phase == FinancialPhase::Preparing;
        if preparing {
            prepare_layout(&request.directory, self.id)?;
        } else {
            require_marker(&request.directory, self.id)?;
            require_marker(&request.directory.join("keyring"), self.id)?;
            if !request.directory.join("keyring/current-head").exists() {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let _setup = setup::protected_setup_lease(&request.directory, self.id)?;
        let wrapping: x25519::Identity =
            std::str::from_utf8(&data.material.as_ref().unwrap().wrapping)
                .map_err(|_| WalletError::Artifact)?
                .parse()
                .map_err(|_| WalletError::Artifact)?;
        if preparing {
            let material = data.material.as_ref().unwrap();
            let context = cec_abci::joint_head::Context {
                network: binding.context.network,
                config: binding.context.configuration,
                genesis: binding.context.genesis,
                profile: binding.context.profile,
            };
            let raw = crate::financial_custody::initialization_bytes(
                identity.leaf.borrow_for_nam(),
                &context,
                env.genesis.engine_sha256(),
            )?;
            crate::secret_store::prepare_initial_with_wallet_identity(
                &request.directory.join("wallet"),
                &request.directory.join("keyring"),
                &raw,
                &wrapping,
                material.wallet_id,
            )?;
            let indexed = request.directory.join("wallet/indexed-objects-v2");
            for path in [&indexed, indexed.join("objects").as_path()] {
                if !path.exists() {
                    setup::new_directory(path)?;
                } else {
                    setup::private_directory(path)?;
                }
            }
            if fs::read_dir(indexed.join("objects"))
                .map_err(|_| WalletError::Io)?
                .next()
                .is_some()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let initial = crate::financial_custody::open_joint_head(
                &request.directory.join("wallet"),
                &request.directory.join("keyring"),
                context,
                material.wallet_id,
                &wrapping,
                true,
                None,
            )?;
            data.material.as_mut().unwrap().phase = FinancialPhase::HeadCreated;
            // No native bootstrap may run until the independent vault records
            // that a durable initial selector exists. Later absence is loss.
            self.save(&data, &current, b"head-created")?;
            drop(initial);
        }
        let material = data.material.as_ref().unwrap();
        let (wallet, view, original) = setup::initialize_financial(
            request,
            env,
            &material.secrets,
            setup::SetupIdentity::Derived(&identity),
            Some(&wrapping),
        )?;
        let head = wallet.store.joint_head()?;
        let selected = head
            .selection_hash()
            .map_err(crate::indexed_store::joint_error)?;
        let generation = head
            .generation()
            .map_err(crate::indexed_store::joint_error)?;
        let wallet_id = head
            .wallet_identity()
            .map_err(crate::indexed_store::joint_error)?;
        if wallet_id != material.wallet_id {
            return Err(WalletError::JournalRollback);
        }
        if let Some(expected) = &material.original {
            if expected.as_slice() != original.0
                || material.selected_head != Some(selected)
                || material.generation != Some(generation)
            {
                return Err(WalletError::JournalRollback);
            }
        }
        let status = Status {
            state: State::RecoveryEnrollmentRequired,
            wallet_id,
            selected_head: selected,
            private_generation: generation,
            verified_height: view.height(),
        };
        // Preserve writer exclusion while binding the actual result durably.
        let material = data.material.as_mut().unwrap();
        material.phase = FinancialPhase::Initialized;
        if material.original.is_none() {
            material.original = Some(original.0.to_vec());
            material.selected_head = Some(selected);
            material.generation = Some(generation);
            self.save(&data, &current, b"initialized")?;
        }
        for name in [
            "identity-ready",
            "recovery-backend",
            "setup-secrets",
            "setup-command",
            "original",
        ] {
            if fs::symlink_metadata(request.directory.join(name)).is_ok() {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(status)
    }
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[path = "../../cec-store/tests/nam/fixture.rs"]
mod native_fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeMap, os::unix::fs::MetadataExt, sync::Arc};
    fn password() -> Credential<'static> {
        Credential::Password {
            slot: [1; 16],
            password: b"x",
        }
    }
    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cec-s01a-{}-{}",
            std::process::id(),
            hex::encode(random().unwrap())
        ));
        crate::secret_store::create_private_dir(&dir).unwrap();
        dir
    }
    fn snapshot(root: &Path) -> BTreeMap<PathBuf, (u64, u32, Id)> {
        fn walk(root: &Path, path: &Path, out: &mut BTreeMap<PathBuf, (u64, u32, Id)>) {
            for e in fs::read_dir(path).unwrap() {
                let path = e.unwrap().path();
                let m = fs::symlink_metadata(&path).unwrap();
                if m.is_dir() {
                    walk(root, &path, out);
                } else {
                    out.insert(
                        path.strip_prefix(root).unwrap().into(),
                        (
                            m.ino(),
                            m.mode(),
                            Sha256::digest(fs::read(path).unwrap()).into(),
                        ),
                    );
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(root, root, &mut out);
        out
    }
    #[test]
    fn unsupported_start_restore_and_export_refuse_before_scratch_effects() {
        use crate::pndr_recovery_kit::{
            ArchiveWorkerPin, KitCheckRequest, KitExportRequest, KitImportRequest, KitTrust,
            RecoveryFactor, SoftwareRecoveryKitV1, TransportMode,
        };
        let root = scratch();
        let directory = root.join("wallet");
        let wallet = ProtectedSetup::create(
            &directory,
            [8; 32],
            Protection::Unprotected,
            [9; 32],
            [3; 32],
            "initial",
        )
        .unwrap();
        let before = snapshot(&root);
        assert!(matches!(
            crate::pndr_owner_runtime::OwnerRuntimeHandle::start_file(
                &directory.join("owner.json")
            ),
            Err(crate::pndr_owner_runtime::Error::Configuration)
        ));
        let trust = || KitTrust {
            original: [1; 160],
            receive_root: [2; 32],
            change_root: [3; 32],
            required_until: 100,
            transport: TransportMode::Off,
        };
        let pin = || ArchiveWorkerPin {
            path: root.join("never-run-worker"),
            sha256: [4; 32],
        };
        let workspace = root.join("must-not-create-workspace");
        let export = KitExportRequest {
            trust: trust(),
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            software_backend: directory.join("recovery-backend"),
            files: vec![],
            worker: pin(),
            output: root.join("must-not-export"),
            workspace: workspace.clone(),
        };
        assert!(matches!(
            SoftwareRecoveryKitV1::export(&export),
            Err(WalletError::RecoveryGuarded)
        ));
        let check = || KitCheckRequest {
            trust: trust(),
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            kit: root.join("not-a-kit"),
            worker: pin(),
            workspace: workspace.clone(),
        };
        assert!(matches!(
            SoftwareRecoveryKitV1::materialize(&KitImportRequest {
                check: check(),
                destination: directory.join("restore")
            }),
            Err(WalletError::RecoveryGuarded)
        ));
        let request = crate::pndr_owner_restore::OwnerRestoreRequest {
            kit: check(),
            destination: directory.join("restore"),
            coordinator: root.join("never-connect.sock"),
            archive_verifier: pin(),
            envelope_worker: pin(),
            provider_worker: pin(),
            history_helper: pin(),
            engine_genesis: root.join("not-genesis"),
            clock: root.join("not-clock"),
            archive_codec: crate::pndr_owner_runtime::ArchiveCodecSettings::S28LocalV1,
            timeout_seconds: 1,
        };
        assert!(matches!(
            crate::pndr_owner_restore::restore(request),
            Err(WalletError::RecoveryGuarded)
        ));
        assert_eq!(before, snapshot(&root));
        drop(wallet);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn interrupted_initialization_payload_resumes_only_original_phase() {
        let root = scratch();
        let directory = root.join("wallet");
        let mut wallet = ProtectedSetup::create(
            &directory,
            [8; 32],
            Protection::Password {
                slot: [1; 16],
                password: b"x",
            },
            [9; 32],
            [3; 32],
            "initial",
        )
        .unwrap();
        let mut data = wallet.load().unwrap();
        let identity = Sha256::digest(data.root);
        data.catalog_phase = CatalogPhase::Creating;
        vault::fail_next_selection();
        assert!(
            wallet
                .save(&data, &password(), b"catalog-creating")
                .is_err()
        );
        drop(data);
        drop(wallet);
        assert!(ProtectedSetup::open(&directory, [8; 32], password()).is_err());
        let mut wallet =
            ProtectedSetup::resume_initialization(&directory, [8; 32], password()).unwrap();
        let data = wallet.load().unwrap();
        assert!(data.catalog_phase == CatalogPhase::Creating);
        assert_eq!(Sha256::digest(data.root), identity);
        assert!(!directory.join("catalog").exists());
        drop(data);
        let generation = wallet.generation();
        vault::fail_next_selection();
        assert!(
            wallet
                .change_method(
                    [22; 32],
                    generation,
                    password(),
                    MethodChange::AddPassword {
                        slot: [2; 16],
                        password: b"y"
                    }
                )
                .is_err()
        );
        drop(wallet);
        let before = snapshot(&directory);
        assert!(ProtectedSetup::resume_initialization(&directory, [8; 32], password()).is_err());
        assert_eq!(snapshot(&directory), before);
        let wallet = ProtectedSetup::resume_method(
            &directory,
            [8; 32],
            [22; 32],
            generation,
            password(),
            MethodChange::AddPassword {
                slot: [2; 16],
                password: b"y",
            },
        )
        .unwrap();
        assert!(wallet.is_protected().unwrap());
        drop(wallet);
        drop(
            ProtectedSetup::open(
                &directory,
                [8; 32],
                Credential::Password {
                    slot: [2; 16],
                    password: b"y",
                },
            )
            .unwrap(),
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn protected_roots_precede_catalog_and_missing_ownership_never_falls_back() {
        let root = scratch();
        let directory = root.join("wallet");
        let wallet = ProtectedSetup::create(
            &directory,
            [8; 32],
            Protection::Password {
                slot: [1; 16],
                password: b"x",
            },
            [9; 32],
            [3; 32],
            "private label",
        )
        .unwrap();
        let data = wallet.load().unwrap();
        assert!(data.catalog_phase == CatalogPhase::NeverCreated);
        assert!(!directory.join("catalog").exists());
        let cipher = fs::read(directory.join("vault-v1/CURRENT")).unwrap();
        for secret in [
            &data.root[..],
            &data.catalog_key[..],
            b"private label".as_slice(),
        ] {
            assert!(!cipher.windows(secret.len()).any(|b| b == secret));
        }
        assert!(matches!(
            ProtectedSetup::open(&directory, [8; 32], password()),
            Err(WalletError::Busy)
        ));
        drop(data);
        drop(wallet);
        let before = snapshot(&directory);
        assert!(
            ProtectedSetup::open(
                &directory,
                [8; 32],
                Credential::Password {
                    slot: [1; 16],
                    password: b"wrong"
                }
            )
            .is_err()
        );
        assert!(ProtectedSetup::open(&directory, [7; 32], password()).is_err());
        assert_eq!(before, snapshot(&directory));
        fs::remove_file(directory.join(MARKER)).unwrap();
        let before = snapshot(&directory);
        assert!(ProtectedSetup::open(&directory, [8; 32], password()).is_err());
        assert!(
            crate::secret_store::prepare_initial(
                &directory.join("account/wallet"),
                &directory.join("account/keyring"),
                b"cannot downgrade"
            )
            .is_err()
        );
        assert!(
            ProtectedSetup::create(
                &directory,
                [8; 32],
                Protection::Unprotected,
                [9; 32],
                [3; 32],
                "replacement"
            )
            .is_err()
        );
        assert_eq!(before, snapshot(&directory));
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    #[ignore = "bounded genuine offline helper; invoke explicitly with CEC_S01A_NATIVE_HELPER"]
    fn genuine_protected_financial_initialization_reopen_bypass_and_modes() {
        use crate::pndr_recovery_kit::{ArchiveWorkerPin, TransportMode};
        use cec_abci::genesis::{ApplicationGenesis, EngineAppState};
        let root = scratch();
        let began = std::time::Instant::now();
        let helper = PathBuf::from(
            std::env::var_os("CEC_S01A_NATIVE_HELPER").expect("pinned public helper path"),
        );
        let binary = fs::read(&helper).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&binary)),
            "339586ba735a69e781ff08882cded4779832d66cd61219497a4db27cc127418d"
        );
        drop(binary);
        let signing = ed25519_dalek::SigningKey::from_bytes(&[71; 32]);
        eprintln!("S01A_OFFLINE stage=ARTIFACTS");
        let fixture = native_fixture::Fixture::new_with_artifacts(
            signing.verifying_key().to_bytes(),
            Arc::new(cec_nam::proof::Artifacts::derive().unwrap()),
        );
        let ledger = fixture.ledger(&cec_crypto::NativeCrypto::new());
        let state = EngineAppState {
            network_descriptor: fixture.descriptor.clone(),
            nam_genesis: fixture.genesis_bytes.clone(),
            config_hash: ledger.context().config,
        };
        let validators=(5..=8).map(|n|{
            let key=ed25519_dalek::SigningKey::from_bytes(&[n;32]).verifying_key().to_bytes();
            serde_json::json!({"address":hex::encode_upper(&Sha256::digest(key)[..20]),"pub_key":{"type":"tendermint/PubKeyEd25519","value":cec_api::encode(&key)},"power":"10","name":""})
        }).collect::<Vec<_>>();
        let engine = root.join("engine-genesis.json");
        let encoded=serde_json::to_vec(&serde_json::json!({
            "genesis_time":"2026-01-01T00:00:00Z","chain_id":state.chain_id(),"initial_height":"1",
            "consensus_params":{"block":{"max_bytes":"33554432","max_gas":"-1"},"evidence":{"max_age_num_blocks":"100000","max_age_duration":"172800000000000","max_bytes":"1048576"},"validator":{"pub_key_types":["ed25519"]},"version":{"app":"0"},"abci":{"vote_extensions_enable_height":"0"}},
            "validators":validators,"app_hash":hex::encode(ledger.state_hash()),"app_state":serde_json::from_slice::<serde_json::Value>(&state.encode().unwrap()).unwrap()
        })).unwrap();
        write_metadata(&engine, &encoded).unwrap();
        eprintln!(
            "S01A_OFFLINE stage=NATIVE_GENESIS elapsed_ms={}",
            began.elapsed().as_millis()
        );
        let genesis = Arc::new(
            ApplicationGenesis::load_nam(
                &helper,
                &engine,
                Sha256::digest(&encoded).into(),
                ledger.context().config,
                fixture.artifacts.clone(),
                &fixture.trust,
            )
            .unwrap(),
        );
        let blocks = root.join("empty-history");
        setup::new_directory(&blocks).unwrap();
        let directory = root.join("protected");
        let mut wallet = ProtectedSetup::create(
            &directory,
            [8; 32],
            Protection::Password {
                slot: [1; 16],
                password: b"x",
            },
            [9; 32],
            [3; 32],
            "initial account",
        )
        .unwrap();
        let request = setup::CreateWallet {
            command_id: [6; 16],
            directory: directory.join("account"),
            transport: TransportMode::Off,
        };
        let context =
            crate::wallet_accounts::AccountContext::from_setup(&setup::SetupEnvironment {
                genesis: genesis.clone(),
                history_helper: &helper,
                engine_genesis: &engine,
                history_blocks: &blocks,
                original_height: 0,
                archive_worker: ArchiveWorkerPin {
                    path: root.join("not-enrolled-archive-worker"),
                    sha256: [12; 32],
                },
            });
        let binding = AccountBinding {
            backend: cec_wallet_catalog::BackendReference {
                opaque_id: [4; 32],
                version: 1,
                genesis: context.genesis,
                configuration: context.configuration,
                profile: context.profile,
            },
            context,
        };
        let env = setup::SetupEnvironment {
            genesis: genesis.clone(),
            history_helper: &helper,
            engine_genesis: &engine,
            history_blocks: &blocks,
            original_height: 0,
            archive_worker: ArchiveWorkerPin {
                path: root.join("not-enrolled-archive-worker"),
                sha256: [12; 32],
            },
        };
        // Lost reply after an ACTUAL allocation commit, before vault receipt save.
        FAIL_AFTER_ALLOCATION.with(|f| f.set(true));
        assert!(matches!(
            wallet.initialize(password(), &binding, &request, &env),
            Err(WalletError::PersistenceUncertain)
        ));
        assert!(wallet.load().unwrap().allocation_receipt.is_none());
        drop(wallet);
        let mut wallet = ProtectedSetup::open(&directory, [8; 32], password()).unwrap();
        FAIL_BEFORE_PREPARATION.with(|f| f.set(true));
        assert!(matches!(
            wallet.initialize(password(), &binding, &request, &env),
            Err(WalletError::PersistenceUncertain)
        ));
        let prepared = wallet.load().unwrap();
        let prepared_identity = prepared.material.as_ref().unwrap().wallet_id;
        let prepared_material = Sha256::digest(&prepared.material.as_ref().unwrap().secrets);
        assert!(prepared.material.as_ref().unwrap().phase == FinancialPhase::Preparing);
        drop(prepared);
        drop(wallet);
        let mut wallet = ProtectedSetup::open(&directory, [8; 32], password()).unwrap();
        eprintln!(
            "S01A_OFFLINE stage=FINANCIAL_INITIALIZE elapsed_ms={}",
            began.elapsed().as_millis()
        );
        let status = wallet
            .initialize(password(), &binding, &request, &env)
            .unwrap();
        assert_eq!(status.wallet_id, prepared_identity);
        assert_eq!(
            Sha256::digest(&wallet.load().unwrap().material.as_ref().unwrap().secrets),
            prepared_material
        );
        assert_eq!(status.state, State::RecoveryEnrollmentRequired);
        assert_eq!(status.verified_height, 0);
        let data = wallet.load().unwrap();
        let material = data.material.as_ref().unwrap();
        let original = material.original.clone().unwrap();
        let secret_digests = [
            Sha256::digest(data.root),
            Sha256::digest(data.catalog_key),
            Sha256::digest(&material.secrets),
            Sha256::digest(&material.wrapping),
        ];
        let scope = data.allocation.scope;
        let receipt = data.allocation_receipt.clone().unwrap();
        let catalog = Catalog::open(
            &directory.join("catalog"),
            StorageKey::from_bytes(data.catalog_key),
            scope,
            data.catalog_expected.as_ref(),
        )
        .unwrap();
        assert_eq!(catalog.accounts().unwrap().len(), 1);
        assert!(catalog.lookup_request(data.allocation.request_id).unwrap() == Some(&receipt));
        drop(catalog);
        // Inspect actual persisted selected financial metadata, not a success DTO.
        let wrap: x25519::Identity = std::str::from_utf8(&material.wrapping)
            .unwrap()
            .parse()
            .unwrap();
        let joint = cec_abci::joint_head::Context {
            network: binding.context.network,
            config: binding.context.configuration,
            genesis: binding.context.genesis,
            profile: binding.context.profile,
        };
        let head = crate::financial_custody::open_joint_head(
            &request.directory.join("wallet"),
            &request.directory.join("keyring"),
            joint.clone(),
            status.wallet_id,
            &wrap,
            false,
            None,
        )
        .unwrap();
        let mut financial = crate::wallet_store::WalletStore::open_joint(
            &request.directory.join("wallet/indexed-objects-v2"),
            head,
        )
        .unwrap();
        assert!(financial.seed_copy().unwrap().as_slice() == &material.secrets[..32]);
        let metadata = financial.metadata().unwrap();
        assert_eq!(metadata.network, binding.context.network);
        assert_eq!(metadata.profile, binding.context.profile);
        assert_eq!(
            metadata.binding.as_ref().unwrap().config,
            binding.context.configuration
        );
        assert_eq!(
            metadata.binding.as_ref().unwrap().genesis,
            binding.context.genesis
        );
        assert!(
            crate::financial_custody::open_joint_head(
                &request.directory.join("wallet"),
                &request.directory.join("keyring"),
                joint.clone(),
                status.wallet_id,
                &wrap,
                false,
                None
            )
            .is_err()
        );
        assert!(
            crate::wallet_store::pndr_recovery::joint_enrollment(&mut financial)
                .unwrap()
                .0
                .as_slice()
                == original
        );
        drop(financial);
        // Inspect every produced file for all actual sensitive custody material.
        fn files(path: &Path, out: &mut Vec<PathBuf>) {
            for e in fs::read_dir(path).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    files(&p, out)
                } else {
                    out.push(p)
                }
            }
        }
        let mut produced = Vec::new();
        files(&directory, &mut produced);
        for path in produced {
            let bytes = fs::read(path).unwrap();
            for secret in [
                &data.root[..],
                &data.catalog_key[..],
                &material.secrets[..],
                &material.wrapping[..],
            ] {
                assert!(!bytes.windows(secret.len()).any(|v| v == secret));
            }
        }
        drop(data);
        drop(wallet);
        let mut wallet = ProtectedSetup::open(&directory, [8; 32], password()).unwrap();
        let reopened = wallet
            .initialize(password(), &binding, &request, &env)
            .unwrap();
        assert_eq!(reopened.wallet_id, status.wallet_id);
        assert_eq!(reopened.selected_head, status.selected_head);
        assert_eq!(reopened.private_generation, status.private_generation);
        let data = wallet.load().unwrap();
        let material = data.material.as_ref().unwrap();
        assert!(data.allocation_receipt.as_ref() == Some(&receipt));
        assert!(material.original.as_ref() == Some(&original));
        assert!(
            secret_digests
                == [
                    Sha256::digest(data.root),
                    Sha256::digest(data.catalog_key),
                    Sha256::digest(&material.secrets),
                    Sha256::digest(&material.wrapping)
                ]
        );
        let before = snapshot(&directory);
        assert!(
            wallet
                .initialize(
                    Credential::Password {
                        slot: [1; 16],
                        password: b"wrong"
                    },
                    &binding,
                    &request,
                    &env
                )
                .is_err()
        );
        assert!(setup::create_wallet(&request, &env).is_err());
        assert!(setup::prepare_wallet_identity(&request.directory).is_err());
        assert!(
            crate::runtime_client::RuntimeClient::open(
                &request.directory.join("owner.sock"),
                &request.directory
            )
            .is_err()
        );
        assert!(
            crate::private_authority_store::accept::<()>(
                &request.directory.join("authority"),
                b"no-write",
                128,
                |_| panic!("protected authority validator invoked")
            )
            .is_err()
        );
        assert_eq!(before, snapshot(&directory));
        // A correct injected disk key does not revive a file-only opener.
        let identity = request.directory.join("keyring/identity.txt");
        write_metadata(&identity, wrap.to_string().expose_secret().as_bytes()).unwrap();
        let before = snapshot(&directory);
        assert!(
            cec_abci::joint_head::OpenedJointHead::open(
                &request.directory.join("keyring"),
                &request.directory.join("wallet/indexed-objects-v2/objects"),
                joint.clone(),
                status.wallet_id
            )
            .is_err()
        );
        assert!(
            crate::secret_store::prepare_initial(
                &request.directory.join("wallet"),
                &request.directory.join("keyring"),
                b"injected-disk-route"
            )
            .is_err()
        );
        assert!(matches!(
            crate::financial_custody::open_joint_head(
                &request.directory.join("wallet"),
                &request.directory.join("keyring"),
                joint.clone(),
                status.wallet_id,
                &x25519::Identity::generate(),
                false,
                None
            ),
            Err(WalletError::Encryption)
        ));
        assert_eq!(before, snapshot(&directory));
        fs::remove_file(identity).unwrap();
        drop(data);
        let g = wallet.generation();
        wallet
            .change_method([20; 32], g, password(), MethodChange::Unprotect)
            .unwrap();
        drop(wallet);
        let mut wallet =
            ProtectedSetup::open(&directory, [8; 32], Credential::Unprotected).unwrap();
        let plain = wallet
            .initialize(Credential::Unprotected, &binding, &request, &env)
            .unwrap();
        assert_eq!(plain.selected_head, status.selected_head);
        let g = wallet.generation();
        wallet
            .change_method(
                [21; 32],
                g,
                Credential::Unprotected,
                MethodChange::Protect {
                    slot: [2; 16],
                    password: b"y",
                },
            )
            .unwrap();
        drop(wallet);
        assert!(ProtectedSetup::open(&directory, [8; 32], Credential::Unprotected).is_err());
        let mut wallet = ProtectedSetup::open(
            &directory,
            [8; 32],
            Credential::Password {
                slot: [2; 16],
                password: b"y",
            },
        )
        .unwrap();
        let final_status = wallet
            .initialize(
                Credential::Password {
                    slot: [2; 16],
                    password: b"y",
                },
                &binding,
                &request,
                &env,
            )
            .unwrap();
        assert_eq!(final_status.wallet_id, status.wallet_id);
        assert_eq!(final_status.selected_head, status.selected_head);
        for name in [
            "identity-ready",
            "setup-secrets",
            "setup-command",
            "original",
            "recovery-backend",
        ] {
            assert!(!request.directory.join(name).exists());
        }
        assert!(!request.directory.join("keyring/identity.txt").exists());
        assert_eq!(fs::read_dir(directory.join("vault-v1")).unwrap().count(), 2);
        drop(wallet);
        eprintln!(
            "S01A_OFFLINE PASS height=0 selected_generation={} elapsed_ms={}",
            status.private_generation,
            began.elapsed().as_millis()
        );
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[path = "native_hardware_tests.rs"]
mod native_hardware_tests;

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[path = "protected_setup_passkey_tests.rs"]
mod passkey_tests;

#[cfg(all(
    test,
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests"
))]
#[path = "dpos_b04_native.rs"]
mod dpos_b04_native;

#[cfg(all(
    test,
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests"
))]
#[path = "dpos_b06_f1_native.rs"]
mod dpos_b06_f1_native;

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[path = "dpos_b10_a7_native.rs"]
mod dpos_b10_a7_native;

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[path = "pndr_duplicate_tests.rs"]
mod duplicate_tests;

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[path = "pndr_request_association_tests.rs"]
mod request_association_tests;
