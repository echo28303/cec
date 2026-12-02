//! Native-only adoption of the original master. Captured material never creates
//! a new root, scope, receipt or local setup history. Remote current admission
//! and account financial recovery remain separate trust boundaries.
use crate::{
    Result, WalletError, local_vault as vault, pndr_owner_setup as setup,
    protected_catalog::CatalogContinuity,
    protected_records::{RecordPurpose, SelectedRecordKey},
    protected_setup::{Credential, Protection},
    wallet_recovery_package::{
        self as recovery, AccountExpectation, IntendedCapture, OfflineChecker,
        SelectedRecoveryAccount, ValidatedMasterMaterial, files,
    },
};
use age::{secrecy::ExposeSecret, x25519};
use cec_abci::local_custody::{self, MARKER, VAULT_DIRECTORY};
use cec_core::{Id, pndr_catalog_authority as authority};
use cec_wallet_catalog::{Catalog, Expectation, Receipt, Scope, StorageKey};
use cec_wallet_keys::DerivationPath;
use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::{Zeroize, Zeroizing};

const COMPANION: &[u8] = b"CECS09LC\x01";
const MAX_COMPANION: usize = 65536;
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}
fn refused<T>(_: T) -> WalletError {
    WalletError::RecoveryGuarded
}
fn vault_error(error: vault::Error) -> WalletError {
    match error {
        vault::Error::Hardware(e) => WalletError::Hardware(e),
        vault::Error::Passkey(e) => WalletError::Passkey(e),
        vault::Error::Busy => WalletError::Busy,
        vault::Error::Authentication => WalletError::Encryption,
        vault::Error::Io => WalletError::Io,
        vault::Error::Limit => WalletError::Limit,
        vault::Error::Stale => WalletError::JournalRollback,
        _ => WalletError::RecoveryGuarded,
    }
}
fn random() -> Result<Id> {
    let mut id = [0; 32];
    OsRng
        .try_fill_bytes(&mut id)
        .map_err(|_| WalletError::Entropy)?;
    require(id != [0; 32])?;
    Ok(id)
}
fn hash(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}
fn allocation_binding(allocation: &Receipt, association: Id, root: Id) -> Result<Id> {
    let mut bytes = b"CEC-S09-RECOVERED-ALLOCATION-v1\0".to_vec();
    bytes.extend(serde_json::to_vec(allocation).map_err(refused)?);
    bytes.extend(association);
    bytes.extend(root);
    Ok(hash(&bytes))
}
fn location(path: &Path) -> Id {
    hash(path.as_os_str().as_encoded_bytes())
}
fn unlock<'a>(credential: &'a Credential<'a>) -> vault::Unlock<'a> {
    match credential {
        Credential::Unprotected => vault::Unlock::Unprotected,
        Credential::Password { slot, password } => vault::Unlock::Password {
            slot: *slot,
            password,
        },
        Credential::Hardware {
            material,
            operation_id,
        } => vault::Unlock::Factor {
            material: vault::FactorMaterial::Hardware(material),
            operation_id: *operation_id,
        },
        Credential::Passkey {
            material,
            operation_id,
        } => vault::Unlock::Factor {
            material: vault::FactorMaterial::Passkey(material),
            operation_id: *operation_id,
        },
    }
}
fn protection(value: Protection<'_>) -> vault::Protection<'_> {
    match value {
        Protection::Unprotected => vault::Protection::Unprotected,
        Protection::Password { slot, password } => vault::Protection::Password { slot, password },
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
    }
}
#[derive(Clone, Copy)]
pub(crate) enum AdoptionKind {
    AuthorizedPeer,
    Recovery,
}
impl AdoptionKind {
    fn wire(self) -> u8 {
        match self {
            Self::AuthorizedPeer => authority::HANDOFF,
            Self::Recovery => authority::RECOVER,
        }
    }
}
/// Bind the exact replacement local custody, rather than only its signing key.
pub(crate) fn adoption_command(directory: &Path, id: Id, lineage: Id, request: Id) -> Id {
    let mut bytes = b"CEC-S09-MASTER-ADOPTION-v1\0".to_vec();
    bytes.extend(id);
    bytes.extend(lineage);
    bytes.extend(request);
    bytes.extend((directory.as_os_str().as_encoded_bytes().len() as u64).to_be_bytes());
    bytes.extend(directory.as_os_str().as_encoded_bytes());
    authority::command_identity(&bytes)
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Companion {
    version: u16,
    root_binding: Id,
    scope: Scope,
    continuity: CatalogContinuity,
}
fn check_continuity(
    continuity: &CatalogContinuity,
    root_binding: Id,
    scope: Scope,
) -> Result<authority::Enrollment> {
    continuity.validate_bounds()?;
    let enrollment =
        authority::Enrollment::authenticate(&continuity.enrollment).map_err(refused)?;
    require(
        enrollment.root == root_binding
            && enrollment.scope == recovery::master_scope_binding(scope)
            && enrollment.derivation == recovery::master_derivation_binding(),
    )?;
    if let Some(secret) = continuity.recovery_secret {
        require(SigningKey::from_bytes(&secret).verifying_key().to_bytes() == enrollment.recovery)?;
    }
    Ok(enrollment)
}
/// The caller invokes this only after the existing native sensitive export gate.
/// The saved encrypted companion, plus its independent recovery identity, must
/// survive source loss. Reusing a path accepts only identical authenticated data.
pub(crate) fn save_companion(
    path: &Path,
    continuity: &CatalogContinuity,
    root_binding: Id,
    scope: Scope,
    current: &authority::Current,
    recipient: &x25519::Recipient,
    identity: &x25519::Identity,
) -> Result<()> {
    let enrollment = check_continuity(continuity, root_binding, scope)?;
    require(
        current.decision().enrollment() == &enrollment
            && continuity.recovery_secret.is_some()
            && continuity.pending.is_none(),
    )?;
    current
        .authorize_writer(
            SigningKey::from_bytes(&continuity.device_secret)
                .verifying_key()
                .to_bytes(),
        )
        .map_err(refused)?;
    require(recipient.to_string() == identity.to_public().to_string())?;
    let encoded = Zeroizing::new(serde_json::to_vec(continuity).map_err(refused)?);
    let copied = serde_json::from_slice(&encoded).map_err(refused)?;
    let record = Companion {
        version: 1,
        root_binding,
        scope,
        continuity: copied,
    };
    let plaintext = Zeroizing::new(serde_json::to_vec(&record).map_err(refused)?);
    require(plaintext.len() <= MAX_COMPANION)?;
    if !files::exists(path)? {
        let mut bytes = COMPANION.to_vec();
        bytes.extend(age::encrypt(recipient, &plaintext).map_err(|_| WalletError::Crypto)?);
        files::publish_new(path, &bytes)?;
    }
    let bytes = files::read(path, MAX_COMPANION + 4096)?;
    let saved = decrypt_companion(&bytes, identity)?;
    require(saved.as_slice() == plaintext.as_slice())?;
    files::resync(path, &bytes)
}
fn decrypt_companion(bytes: &[u8], identity: &x25519::Identity) -> Result<Zeroizing<Vec<u8>>> {
    require(bytes.starts_with(COMPANION) && bytes.len() <= MAX_COMPANION + 4096)?;
    use std::io::Read;
    let decryptor = age::Decryptor::new_buffered(&bytes[COMPANION.len()..]).map_err(refused)?;
    let mut reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(refused)?;
    let mut plaintext = Zeroizing::new(Vec::new());
    Read::by_ref(&mut reader)
        .take(MAX_COMPANION as u64 + 1)
        .read_to_end(&mut plaintext)
        .map_err(refused)?;
    require(plaintext.len() <= MAX_COMPANION)?;
    Ok(plaintext)
}
pub(crate) fn open_companion(
    path: &Path,
    identity: &x25519::Identity,
    material: &ValidatedMasterMaterial,
) -> Result<CatalogContinuity> {
    let bytes = files::read(path, MAX_COMPANION + 4096)?;
    let plaintext = decrypt_companion(&bytes, identity)?;
    let record: Companion = serde_json::from_slice(&plaintext).map_err(refused)?;
    require(
        record.version == 1
            && record.root_binding == material.lineage()?
            && record.scope == material.package().summary().catalog.scope,
    )?;
    check_continuity(&record.continuity, record.root_binding, record.scope)?;
    files::resync(path, &bytes)?;
    Ok(record.continuity)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerCustody {
    operation: Id,
    binding: Id,
    directory: PathBuf,
    allocation: Receipt,
    association: Id,
    context: Id,
    record_key: Id,
    wrapping: Vec<u8>,
}
impl Drop for OwnerCustody {
    fn drop(&mut self) {
        self.record_key.zeroize();
        self.wrapping.zeroize();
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
    captured: Expectation,
    root_binding: Id,
    body_digest: Id,
    record_key: Id,
    adoption: Id,
    adoption_kind: u8,
    adoption_draft: Vec<u8>,
    continuity: CatalogContinuity,
    owners: Vec<OwnerCustody>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    promotion: Option<inactive::PromotionOrigin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    progress: Option<progress::ProgressRecord>,
}
impl Drop for Payload {
    fn drop(&mut self) {
        self.root.zeroize();
        self.catalog_key.zeroize();
        self.record_key.zeroize();
    }
}
/// Separate original-master custody. This is neither ProtectedSetup nor a
/// SelectedOwner and cannot satisfy their original initialization contracts.
pub(crate) struct ProtectedMasterRecovery {
    directory: PathBuf,
    id: Id,
    vault: vault::Vault,
    parent_configuration: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}
enum SavedProtection<'a> {
    Credential(Credential<'a>),
    Hardware {
        slot: [u8; 16],
        operation: Id,
        readback: &'a dyn crate::native_hardware::HardwareReadback,
    },
}
impl ProtectedMasterRecovery {
    /// After exact native destination-reuse approval, retain fresh local factor
    /// metadata before starting an assertion. Source descriptor authenticity is
    /// the caller's responsibility; this helper grants no adoption authority.
    pub(crate) fn prepare_hardware_reuse(
        directory: &Path,
        id: Id,
        package: &crate::native_hardware::PackageHardwareDescriptor,
        slot: [u8; 16],
        operation: Id,
    ) -> Result<crate::native_hardware::HardwareDescriptor> {
        require(id != [0; 32] && operation != [0; 32])?;
        setup::private_directory(directory.parent().ok_or(WalletError::Permissions)?)?;
        // Check bounded metadata before publishing even the destination marker.
        crate::native_hardware::PackageHardwareDescriptor::decode(&package.encode())
            .map_err(WalletError::Hardware)?;
        prepare_prefix(directory, id)?;
        vault::Vault::prepare_hardware_reuse_create(
            &directory.join(VAULT_DIRECTORY),
            id,
            package,
            slot,
            operation,
        )
        .map_err(vault_error)
    }
    fn load(&self) -> Result<Payload> {
        if let Some(parent) = &self.parent_configuration {
            require(parent())?;
        }
        require(local_custody::read_marker(&self.directory).map_err(refused)? == Some(self.id))?;
        self.vault.is_protected().map_err(vault_error)?;
        let data: Payload = serde_json::from_slice(self.vault.payload()).map_err(refused)?;
        require(
            (data.version == 1 && data.promotion.is_none()
                || data.version == 2 && data.promotion.is_some())
                && data.vault_id == self.id
                && data.location == location(&self.directory)
                && data.root_binding
                    == recovery::master_lineage_binding(
                        &data.root,
                        &data.catalog_key,
                        data.captured.scope,
                    )?
                && matches!(data.adoption_kind, authority::HANDOFF | authority::RECOVER)
                && data.owners.len() <= recovery::MAX_ACCOUNTS,
        )?;
        if let Some(origin) = &data.promotion {
            origin.validate(&self.directory, self.id)?;
            require(data.body_digest == origin.body && data.adoption_kind == authority::RECOVER)?;
        }
        if let Some(progress) = &data.progress {
            require(data.promotion.is_some())?;
            progress.validate()?;
        }
        check_continuity(&data.continuity, data.root_binding, data.captured.scope)?;
        Self::check_adoption_draft(&data, &self.directory, self.id)?;
        Ok(data)
    }
    fn records(&self, data: &Payload) -> Result<SelectedRecordKey> {
        SelectedRecordKey::from_persisted(
            data.record_key,
            self.id,
            data.root_binding,
            data.body_digest,
            &self.directory,
        )
        .map_err(refused)
    }
    fn check_lineage(data: &Payload, current: &authority::Current) -> Result<()> {
        let enrollment =
            check_continuity(&data.continuity, data.root_binding, data.captured.scope)?;
        require(current.decision().enrollment() == &enrollment)?;
        let captured = &data.captured;
        let matches = |state: &authority::State| {
            state.generation == captured.generation && state.digest == captured.digest
        };
        let mut captured_in_lineage = matches(&enrollment.initial);
        for raw in current.decision().records().iter().skip(1) {
            let record = authority::Record::parse(raw, &enrollment).map_err(refused)?;
            let n = record
                .authorization
                .len()
                .checked_sub(64)
                .ok_or(WalletError::RecoveryGuarded)?;
            let change = authority::Change::parse(&record.authorization[..n]).map_err(refused)?;
            captured_in_lineage |= matches(&change.after);
        }
        require(captured_in_lineage)?;
        Ok(())
    }
    fn admit(data: &Payload, current: &authority::Current) -> Result<()> {
        Self::check_lineage(data, current)?;
        current
            .authorize_writer(
                SigningKey::from_bytes(&data.continuity.device_secret)
                    .verifying_key()
                    .to_bytes(),
            )
            .map_err(refused)
    }
    /// Stage destination-owned original custody before an irreversible remote
    /// handoff/recovery. No Catalog exists and no writable capability is issued.
    pub(crate) fn stage_adoption(
        directory: &Path,
        id: Id,
        material: &ValidatedMasterMaterial,
        continuity: CatalogContinuity,
        current: &authority::Current,
        request: Id,
        kind: AdoptionKind,
        method: Protection<'_>,
    ) -> Result<Self> {
        require(material.package().summary().personal.is_none())?;
        Self::stage_adoption_inner(
            directory, id, material, None, continuity, current, request, kind, method,
        )
    }
    /// V3 promotion is admitted only by the authenticated inactive destination.
    /// Its full body and personal snapshot remain separate protected records;
    /// no v3 bytes or approved expectations are converted to a legacy package.
    pub(crate) fn stage_v3_adoption(
        directory: &Path,
        id: Id,
        material: &recovery::inactive_v3::PromotedV3Material,
        origin: inactive::PromotionOrigin,
        continuity: CatalogContinuity,
        current: &authority::Current,
        request: Id,
        method: Protection<'_>,
    ) -> Result<Self> {
        origin.validate(directory, id)?;
        require(material.master().package().summary().personal.is_some())?;
        let mut custody = Self::stage_adoption_inner(
            directory,
            id,
            material.master(),
            Some(origin),
            continuity,
            current,
            request,
            AdoptionKind::Recovery,
            method,
        )?;
        custody.parent_configuration = Some(material.parent_configuration());
        custody.load()?;
        Ok(custody)
    }
    fn stage_adoption_inner(
        directory: &Path,
        id: Id,
        material: &ValidatedMasterMaterial,
        promotion: Option<inactive::PromotionOrigin>,
        continuity: CatalogContinuity,
        current: &authority::Current,
        request: Id,
        kind: AdoptionKind,
        method: Protection<'_>,
    ) -> Result<Self> {
        require(id != [0; 32] && request != [0; 32])?;
        setup::private_directory(directory.parent().ok_or(WalletError::Permissions)?)?;
        let captured = material.package().summary().catalog.clone();
        let root_binding = material.lineage()?;
        let (root, catalog_key, body_digest) =
            material.with_original(|root, key, raw| Ok((*root, *key, hash(raw))))?;
        if let Some(origin) = &promotion {
            require(
                body_digest == origin.body
                    && material
                        .package()
                        .verified_personal_snapshot()?
                        .commitment()
                        == origin.personal,
            )?;
        }
        let mut data = Payload {
            version: if promotion.is_some() { 2 } else { 1 },
            vault_id: id,
            location: location(directory),
            root,
            catalog_key,
            captured,
            root_binding,
            body_digest,
            record_key: random()?,
            adoption: request,
            adoption_kind: kind.wire(),
            adoption_draft: Vec::new(),
            continuity,
            owners: Vec::new(),
            promotion,
            progress: None,
        };
        Self::check_lineage(&data, current)?;
        require(data.continuity.pending.is_none())?;
        let destination_writer = SigningKey::from_bytes(&data.continuity.device_secret)
            .verifying_key()
            .to_bytes();
        if matches!(kind, AdoptionKind::AuthorizedPeer) {
            require(
                current
                    .decision()
                    .enrollment()
                    .peers
                    .contains(&destination_writer),
            )?;
        }
        let command = adoption_command(directory, id, data.root_binding, request);
        let change = match current.decision().change() {
            Some(change) if change.request == request => {
                require(
                    change.command == command
                        && change.kind == kind.wire()
                        && change.next_writer == destination_writer,
                )?;
                change.clone()
            }
            _ => {
                let change = authority::Change {
                    lineage: current
                        .decision()
                        .enrollment()
                        .identity()
                        .map_err(refused)?,
                    request,
                    command,
                    predecessor: current.decision().head(),
                    epoch: current.decision().epoch(),
                    before: *current.decision().state(),
                    after: *current.decision().state(),
                    next_writer: destination_writer,
                    kind: kind.wire(),
                };
                change.check(current.decision()).map_err(refused)?;
                change
            }
        };
        data.adoption_draft = change.encode().map_err(refused)?;
        prepare_prefix(directory, id)?;
        let encoded = Zeroizing::new(serde_json::to_vec(&data).map_err(refused)?);
        drop(data);
        let vault = vault::Vault::create_recovered(
            &directory.join(VAULT_DIRECTORY),
            id,
            &encoded,
            protection(method),
        )
        .map_err(vault_error)?;
        let custody = Self {
            directory: directory.into(),
            id,
            vault,
            parent_configuration: None,
        };
        custody.retain_package(material)?;
        custody.install_promoted_personal(material)?;
        Ok(custody)
    }
    pub(crate) fn adopt(
        directory: &Path,
        id: Id,
        material: ValidatedMasterMaterial,
        continuity: CatalogContinuity,
        current: &authority::Current,
        request: Id,
        kind: AdoptionKind,
        method: Protection<'_>,
    ) -> Result<Self> {
        current
            .authorize_writer(
                SigningKey::from_bytes(&continuity.device_secret)
                    .verifying_key()
                    .to_bytes(),
            )
            .map_err(refused)?;
        let change = current
            .decision()
            .change()
            .ok_or(WalletError::RecoveryGuarded)?;
        require(
            change.kind == kind.wire()
                && change.request == request
                && change.command == adoption_command(directory, id, material.lineage()?, request),
        )?;
        let custody = Self::stage_adoption(
            directory, id, &material, continuity, current, request, kind, method,
        )?;
        custody.finish_adoption(current)?;
        Ok(custody)
    }
    /// Reopen the exact initial saved envelope, including its original DEK,
    /// local record key and original request. Factor creates use their own
    /// registration readback route and are refused by this bounded API.
    pub(crate) fn resume_stage_adoption(
        directory: &Path,
        id: Id,
        material: &ValidatedMasterMaterial,
        continuity: &CatalogContinuity,
        current: &authority::Current,
        request: Id,
        kind: AdoptionKind,
        credential: Credential<'_>,
    ) -> Result<Self> {
        setup::private_directory(directory)?;
        require(local_custody::read_marker(directory).map_err(refused)? == Some(id))?;
        let validate = |bytes: &[u8]| -> std::result::Result<(), vault::Error> {
            let data: Payload = serde_json::from_slice(bytes).map_err(|_| vault::Error::Invalid)?;
            let valid = || -> Result<()> {
                require(
                    data.version == 1
                        && data.vault_id == id
                        && data.location == location(directory)
                        && data.adoption == request
                        && data.adoption_kind == kind.wire()
                        && data.root_binding == material.lineage()?
                        && data.record_key != [0; 32]
                        && data.captured == material.package().summary().catalog
                        && data.continuity == *continuity
                        && data.owners.is_empty(),
                )?;
                material.with_original(|root, key, raw| {
                    require(
                        root == &data.root
                            && key == &data.catalog_key
                            && hash(raw) == data.body_digest,
                    )
                })?;
                Self::check_adoption_draft(&data, directory, id)?;
                Self::check_lineage(&data, current)
            };
            valid().map_err(|_| vault::Error::Authentication)
        };
        let vault = vault::Vault::resume_created_original(
            &directory.join(VAULT_DIRECTORY),
            id,
            unlock(&credential),
            validate,
        )
        .map_err(vault_error)?;
        let custody = Self {
            directory: directory.into(),
            id,
            vault,
            parent_configuration: None,
        };
        custody.retain_package(material)?;
        Ok(custody)
    }
    /// Recover an interrupted first selection using its original authenticated
    /// saved request and destination key, even when no coordinator draft exists.
    /// Independent original material and enrollment still come from the checked
    /// recovery set; no candidate-supplied provider trust is accepted.
    pub(crate) fn resume_stage_saved(
        directory: &Path,
        id: Id,
        material: &ValidatedMasterMaterial,
        trusted: &CatalogContinuity,
        current: &authority::Current,
        credential: Credential<'_>,
    ) -> Result<Self> {
        Self::resume_stage_saved_with(
            directory,
            id,
            material,
            trusted,
            current,
            SavedProtection::Credential(credential),
            None,
        )
    }
    /// Continue the original hardware-only saved adoption using a fresh native
    /// assertion. Original payload/request/writer/record key are never rebuilt.
    pub(crate) fn resume_stage_saved_hardware(
        directory: &Path,
        id: Id,
        material: &ValidatedMasterMaterial,
        trusted: &CatalogContinuity,
        current: &authority::Current,
        slot: [u8; 16],
        operation: Id,
        readback: &dyn crate::native_hardware::HardwareReadback,
    ) -> Result<Self> {
        Self::resume_stage_saved_with(
            directory,
            id,
            material,
            trusted,
            current,
            SavedProtection::Hardware {
                slot,
                operation,
                readback,
            },
            None,
        )
    }
    pub(crate) fn resume_v3_stage_saved(
        directory: &Path,
        id: Id,
        material: &recovery::inactive_v3::PromotedV3Material,
        origin: &inactive::PromotionOrigin,
        trusted: &CatalogContinuity,
        current: &authority::Current,
        credential: Credential<'_>,
    ) -> Result<Self> {
        origin.validate(directory, id)?;
        require(material.master().package().summary().personal.is_some())?;
        let mut custody = Self::resume_stage_saved_with(
            directory,
            id,
            material.master(),
            trusted,
            current,
            SavedProtection::Credential(credential),
            Some(origin),
        )?;
        custody.parent_configuration = Some(material.parent_configuration());
        custody.load()?;
        Ok(custody)
    }
    fn resume_stage_saved_with(
        directory: &Path,
        id: Id,
        material: &ValidatedMasterMaterial,
        trusted: &CatalogContinuity,
        current: &authority::Current,
        protection: SavedProtection<'_>,
        promotion: Option<&inactive::PromotionOrigin>,
    ) -> Result<Self> {
        setup::private_directory(directory)?;
        require(local_custody::read_marker(directory).map_err(refused)? == Some(id))?;
        let validate = |bytes: &[u8]| -> std::result::Result<(), vault::Error> {
            let data: Payload = serde_json::from_slice(bytes).map_err(|_| vault::Error::Invalid)?;
            let valid = || -> Result<()> {
                require(
                    (data.version == 1 && promotion.is_none()
                        || data.version == 2 && promotion.is_some())
                        && data.promotion.as_ref() == promotion
                        && data.vault_id == id
                        && data.location == location(directory)
                        && data.root_binding == material.lineage()?
                        && data.record_key != [0; 32]
                        && data.captured == material.package().summary().catalog
                        && data.owners.is_empty()
                        && data.continuity.enrollment == trusted.enrollment
                        && data.continuity.recovery_secret == trusted.recovery_secret,
                )?;
                material.with_original(|root, key, raw| {
                    require(
                        root == &data.root
                            && key == &data.catalog_key
                            && hash(raw) == data.body_digest,
                    )
                })?;
                Self::check_lineage(&data, current)?;
                Self::check_adoption_draft(&data, directory, id)?;
                Ok(())
            };
            valid().map_err(|_| vault::Error::Authentication)
        };
        let vault_directory = directory.join(VAULT_DIRECTORY);
        let vault = match protection {
            SavedProtection::Credential(credential) => vault::Vault::resume_created_original(
                &vault_directory,
                id,
                unlock(&credential),
                validate,
            ),
            SavedProtection::Hardware {
                slot,
                operation,
                readback,
            } => vault::Vault::resume_created_hardware(
                &vault_directory,
                id,
                slot,
                operation,
                readback,
                validate,
            ),
        }
        .map_err(vault_error)?;
        let custody = Self {
            directory: directory.into(),
            id,
            vault,
            parent_configuration: None,
        };
        custody.load()?;
        custody.retain_package(material)?;
        custody.install_promoted_personal(material)?;
        Ok(custody)
    }
    pub(crate) fn open(directory: &Path, id: Id, current: Credential<'_>) -> Result<Self> {
        setup::private_directory(directory)?;
        require(local_custody::read_marker(directory).map_err(refused)? == Some(id))?;
        let vault = vault::Vault::open(&directory.join(VAULT_DIRECTORY), id, unlock(&current))
            .map_err(vault_error)?;
        let mut custody = Self {
            directory: directory.into(),
            id,
            vault,
            parent_configuration: None,
        };
        let data = custody.load()?;
        if let Some(origin) = &data.promotion {
            custody.parent_configuration = Some(inactive::authenticate_promoted_parent(
                origin,
                &current,
                &data.root,
                &data.catalog_key,
                data.root_binding,
            )?);
        }
        custody.load()?;
        custody.promoted_personal(&data)?;
        Ok(custody)
    }
    /// Reuse the live inactive owner's freshly authenticated parent pin; do
    /// not recursively acquire its already-held parent Vault lease.
    pub(crate) fn open_v3_with_parent(
        directory: &Path,
        id: Id,
        current: Credential<'_>,
        material: &recovery::inactive_v3::PromotedV3Material,
        origin: &inactive::PromotionOrigin,
        resume_progress: bool,
    ) -> Result<Self> {
        require(material.parent_configuration()())?;
        origin.validate(directory, id)?;
        setup::private_directory(directory)?;
        require(local_custody::read_marker(directory).map_err(refused)? == Some(id))?;
        let vault = match vault::Vault::open(&directory.join(VAULT_DIRECTORY), id, unlock(&current))
        {
            Err(vault::Error::Pending) if resume_progress => {
                return Self::resume_recovery_progress(
                    directory, id, current, material, origin, None,
                );
            }
            result => result.map_err(vault_error)?,
        };
        Self::from_v3_with_parent(directory, id, material, origin, vault)
    }

    fn from_v3_with_parent(
        directory: &Path,
        id: Id,
        material: &recovery::inactive_v3::PromotedV3Material,
        origin: &inactive::PromotionOrigin,
        vault: vault::Vault,
    ) -> Result<Self> {
        let custody = Self {
            directory: directory.into(),
            id,
            vault,
            parent_configuration: Some(material.parent_configuration()),
        };
        let data = custody.load()?;
        require(
            data.promotion.as_ref() == Some(origin)
                && data.root_binding == material.master().lineage()?,
        )?;
        material.master().with_original(|root, key, raw| {
            require(root == &data.root && key == &data.catalog_key && hash(raw) == data.body_digest)
        })?;
        custody.promoted_personal(&data)?;
        Ok(custody)
    }

    /// The selected Catalog opener can complete only the original, already
    /// authenticated owner-preparation payload. This never opens the account
    /// or contacts its FENCE providers.
    pub(crate) fn resume_owner_preparation(
        directory: &Path,
        id: Id,
        current: Credential<'_>,
        material: &recovery::inactive_v3::PromotedV3Material,
        origin: &inactive::PromotionOrigin,
        allocation: &AccountExpectation,
        operation: Id,
        destination: &Path,
    ) -> Result<Self> {
        require(
            material.parent_configuration()() && operation != [0; 32] && destination.is_absolute(),
        )?;
        origin.validate(directory, id)?;
        setup::private_directory(directory)?;
        require(local_custody::read_marker(directory).map_err(refused)? == Some(id))?;
        let mut vault = vault::Vault::open_for_initialization_resume(
            &directory.join(VAULT_DIRECTORY),
            id,
            unlock(&current),
        )
        .map_err(vault_error)?;
        require(vault.pending_payload_mutation().map_err(vault_error)? == Some(operation))?;
        let base = vault.generation();
        vault
            .resume_payload(operation, base, unlock(&current), |old, new| {
                let verify = || -> Result<()> {
                    let before: Payload = serde_json::from_slice(old).map_err(refused)?;
                    let mut after: Payload = serde_json::from_slice(new).map_err(refused)?;
                    require(
                        before.version == 2
                            && before.promotion.as_ref() == Some(origin)
                            && before.captured.scope == allocation.allocation.command.scope
                            && before.root_binding == material.master().lineage()?
                            && before.owners.len() < recovery::MAX_ACCOUNTS
                            && !before
                                .owners
                                .iter()
                                .any(|owner| owner.allocation.path == allocation.allocation.path),
                    )?;
                    material.master().with_original(|root, key, raw| {
                        require(
                            root == &before.root
                                && key == &before.catalog_key
                                && hash(raw) == before.body_digest,
                        )
                    })?;
                    let appended = after.owners.pop().ok_or(WalletError::RecoveryGuarded)?;
                    let association = allocation.expected.association;
                    require(
                        appended.operation == operation
                            && appended.directory == destination
                            && appended.allocation == allocation.allocation
                            && appended.association == association
                            && appended.context == hash(&allocation.trust.original[..128])
                            && appended.binding
                                == allocation_binding(
                                    &allocation.allocation,
                                    association,
                                    before.root_binding,
                                )?
                            && appended.record_key != [0; 32],
                    )?;
                    std::str::from_utf8(&appended.wrapping)
                        .map_err(refused)?
                        .parse::<x25519::Identity>()
                        .map_err(refused)?;
                    let previous = Zeroizing::new(serde_json::to_vec(&before).map_err(refused)?);
                    let remainder = Zeroizing::new(serde_json::to_vec(&after).map_err(refused)?);
                    require(previous == remainder)
                };
                verify().map_err(|_| vault::Error::Authentication)
            })
            .map_err(vault_error)?;
        Self::from_v3_with_parent(directory, id, material, origin, vault)
    }
    fn install_promoted_personal(&self, material: &ValidatedMasterMaterial) -> Result<()> {
        let data = self.load()?;
        let Some(origin) = &data.promotion else {
            return require(material.package().summary().personal.is_none());
        };
        let snapshot = material.package().verified_personal_snapshot()?;
        require(snapshot.commitment() == origin.personal)?;
        let raw = Zeroizing::new(snapshot.canonical_bytes()?);
        let path = self.directory.join("promoted-personal-v1");
        let key = self.records(&data)?;
        if !files::exists(&path)? {
            let encrypted = key
                .seal(
                    &path,
                    RecordPurpose::PersonalRecords,
                    &raw,
                    crate::personal_records::MAX_SNAPSHOT_BYTES,
                )
                .map_err(refused)?;
            files::publish_new(&path, &encrypted)?;
        }
        let installed = self
            .promoted_personal(&data)?
            .ok_or(WalletError::RecoveryGuarded)?;
        require(installed == snapshot)?;
        let encrypted = files::read(
            &path,
            crate::personal_records::MAX_SNAPSHOT_BYTES + crate::protected_records::OVERHEAD,
        )?;
        files::resync(&path, &encrypted)
    }
    fn promoted_personal(
        &self,
        data: &Payload,
    ) -> Result<Option<crate::personal_records::PersonalSnapshot>> {
        let Some(origin) = &data.promotion else {
            return Ok(None);
        };
        origin.validate(&self.directory, self.id)?;
        let path = self.directory.join("promoted-personal-v1");
        let encrypted = files::read(
            &path,
            crate::personal_records::MAX_SNAPSHOT_BYTES + crate::protected_records::OVERHEAD,
        )?;
        let raw = self
            .records(data)?
            .open(
                &path,
                RecordPurpose::PersonalRecords,
                &encrypted,
                crate::personal_records::MAX_SNAPSHOT_BYTES,
            )
            .map_err(refused)?;
        let snapshot =
            crate::personal_records::PersonalSnapshot::decode(&raw, data.captured.scope)?;
        require(snapshot.commitment() == origin.personal)?;
        Ok(Some(snapshot))
    }
    fn retain_package(&self, material: &ValidatedMasterMaterial) -> Result<()> {
        let data = self.load()?;
        require(
            material.lineage()? == data.root_binding
                && material.package().summary().catalog == data.captured,
        )?;
        material.with_original(|root, key, raw| {
            require(
                root == &data.root && key == &data.catalog_key && hash(raw) == data.body_digest,
            )?;
            let path = self.directory.join("captured-master");
            let records = self.records(&data)?;
            if !files::exists(&path)? {
                let encrypted = records
                    .seal(
                        &path,
                        RecordPurpose::RecoveryArtifact,
                        raw,
                        recovery::MAX_PLAINTEXT,
                    )
                    .map_err(refused)?;
                files::publish_new(&path, &encrypted)?;
            }
            let saved = files::read(
                &path,
                recovery::MAX_PLAINTEXT + crate::protected_records::OVERHEAD,
            )?;
            require(
                records
                    .open(
                        &path,
                        RecordPurpose::RecoveryArtifact,
                        &saved,
                        recovery::MAX_PLAINTEXT,
                    )
                    .map_err(refused)?
                    .as_slice()
                    == raw,
            )?;
            files::resync(&path, &saved)
        })
    }
    /// Complete only the retained original remote decision. Before this step
    /// staged destination custody has no Catalog and grants no allocator use.
    pub(crate) fn finish_adoption(&self, current: &authority::Current) -> Result<()> {
        let data = self.load()?;
        self.promoted_personal(&data)?;
        Self::admit(&data, current)?;
        let change = current
            .decision()
            .change()
            .ok_or(WalletError::RecoveryGuarded)?;
        require(
            change.encode().map_err(refused)? == data.adoption_draft
                && change.kind == data.adoption_kind
                && change.request == data.adoption
                && change.command
                    == adoption_command(&self.directory, self.id, data.root_binding, data.adoption),
        )?;
        let path = self.directory.join("captured-master");
        let saved = files::read(
            &path,
            recovery::MAX_PLAINTEXT + crate::protected_records::OVERHEAD,
        )?;
        let raw = self
            .records(&data)?
            .open(
                &path,
                RecordPurpose::RecoveryArtifact,
                &saved,
                recovery::MAX_PLAINTEXT,
            )
            .map_err(refused)?;
        require(hash(&raw) == data.body_digest)?;
        let body = if recovery::wire::is_current(&raw) {
            recovery::wire::decode_current(&raw)?.derived
        } else {
            recovery::wire::decode_portable(&raw)?
        };
        require(
            *body.root == data.root
                && *body.key == data.catalog_key
                && body.catalog == data.captured,
        )?;
        Catalog::adopt_current(
            &self.directory.join("catalog"),
            StorageKey::from_bytes(data.catalog_key),
            data.captured.scope,
            current,
        )
        .map_err(refused)?;
        Ok(())
    }
    pub(crate) fn continue_adoption(
        &self,
        material: &ValidatedMasterMaterial,
        current: &authority::Current,
    ) -> Result<()> {
        self.retain_package(material)?;
        self.finish_adoption(current)
    }
    fn check_adoption_draft(data: &Payload, directory: &Path, id: Id) -> Result<authority::Change> {
        require(!data.adoption_draft.is_empty() && data.adoption_draft.len() <= 1024)?;
        let change = authority::Change::parse(&data.adoption_draft).map_err(refused)?;
        let enrollment =
            check_continuity(&data.continuity, data.root_binding, data.captured.scope)?;
        require(
            change.lineage == enrollment.identity().map_err(refused)?
                && change.request == data.adoption
                && change.kind == data.adoption_kind
                && change.command
                    == adoption_command(directory, id, data.root_binding, data.adoption)
                && change.before == change.after
                && change.next_writer
                    == SigningKey::from_bytes(&data.continuity.device_secret)
                        .verifying_key()
                        .to_bytes(),
        )?;
        Ok(change)
    }
    /// Original pre-dispatch transition bytes survive the gap between local
    /// Vault selection and coordinator journal publication. A saved body is
    /// required before any caller can use these bytes for remote dispatch.
    pub(crate) fn catalog_adoption_draft(&self) -> Result<Vec<u8>> {
        let data = self.load()?;
        self.promoted_personal(&data)?;
        Self::check_adoption_draft(&data, &self.directory, self.id)?;
        let path = self.directory.join("captured-master");
        let saved = files::read(
            &path,
            recovery::MAX_PLAINTEXT + crate::protected_records::OVERHEAD,
        )?;
        let raw = self
            .records(&data)?
            .open(
                &path,
                RecordPurpose::RecoveryArtifact,
                &saved,
                recovery::MAX_PLAINTEXT,
            )
            .map_err(refused)?;
        require(hash(&raw) == data.body_digest)?;
        let body = if recovery::wire::is_current(&raw) {
            recovery::wire::decode_current(&raw)?.derived
        } else {
            recovery::wire::decode_portable(&raw)?
        };
        require(
            *body.root == data.root
                && *body.key == data.catalog_key
                && body.catalog == data.captured,
        )?;
        files::resync(&path, &saved)?;
        Ok(data.adoption_draft.clone())
    }
    pub(crate) fn catalog_record_key(&self) -> Result<SelectedRecordKey> {
        let data = self.load()?;
        self.records(&data)
    }
    pub(crate) fn catalog(&self, current: &authority::Current) -> Result<Catalog> {
        let data = self.load()?;
        Self::admit(&data, current)?;
        let expected = Expectation {
            scope: data.captured.scope,
            generation: current.decision().state().generation,
            digest: current.decision().state().digest,
        };
        let catalog = Catalog::open(
            &self.directory.join("catalog"),
            StorageKey::from_bytes(data.catalog_key),
            data.captured.scope,
            Some(&expected),
        )
        .map_err(refused)?;
        require(catalog.identity().map_err(refused)? == expected)?;
        Ok(catalog)
    }
    pub(crate) fn catalog_continuity(&self) -> Result<Option<CatalogContinuity>> {
        let data = self.load()?;
        let encoded = Zeroizing::new(serde_json::to_vec(&data.continuity).map_err(refused)?);
        Ok(Some(serde_json::from_slice(&encoded).map_err(refused)?))
    }
    pub(crate) fn continuity_catalog(&self) -> Result<Catalog> {
        let data = self.load()?;
        Catalog::open(
            &self.directory.join("catalog"),
            StorageKey::from_bytes(data.catalog_key),
            data.captured.scope,
            Some(&data.captured),
        )
        .map_err(refused)
    }
    pub(crate) fn check_catalog_enrollment(
        &self,
        enrollment: &authority::Enrollment,
    ) -> Result<()> {
        let data = self.load()?;
        require(
            enrollment.root == data.root_binding
                && enrollment.scope == recovery::master_scope_binding(data.captured.scope)
                && enrollment.derivation == recovery::master_derivation_binding(),
        )
    }
    pub(crate) fn save_catalog_continuity(
        &mut self,
        mutation: Id,
        base_generation: u64,
        current: &Credential<'_>,
        continuity: CatalogContinuity,
    ) -> Result<()> {
        let mut data = self.load()?;
        check_continuity(&continuity, data.root_binding, data.captured.scope)?;
        require(
            data.continuity.enrollment == continuity.enrollment
                && data.continuity.device_secret == continuity.device_secret
                && data.continuity.recovery_secret == continuity.recovery_secret,
        )?;
        data.continuity = continuity;
        let encoded = Zeroizing::new(serde_json::to_vec(&data).map_err(refused)?);
        self.vault
            .apply(
                mutation,
                base_generation,
                unlock(current),
                vault::Change::Payload(&encoded),
            )
            .map_err(vault_error)
    }
    pub(crate) fn authenticate(&self, current: Credential<'_>) -> Result<()> {
        self.load()?;
        self.vault
            .authenticate_current(unlock(&current))
            .map_err(vault_error)
    }
    pub(crate) fn configuration_check(&self) -> Result<Arc<dyn Fn() -> bool + Send + Sync>> {
        let data = self.load()?;
        require(data.promotion.is_none() || self.parent_configuration.is_some())?;
        let local = self.vault.configuration_check().map_err(vault_error)?;
        let parent = self.parent_configuration.clone();
        Ok(Arc::new(move || {
            local() && parent.as_ref().is_none_or(|check| check())
        }))
    }
    pub(crate) fn configuration_generation(&self) -> u64 {
        self.vault.generation()
    }
    pub(crate) fn is_protected(&self) -> Result<bool> {
        self.vault.is_protected().map_err(vault_error)
    }
    pub(crate) fn interaction_scope(&self) -> Id {
        let mut bytes = b"CEC-S09-MASTER-INTERACTION-v1\0".to_vec();
        bytes.extend(self.id);
        bytes.extend(location(&self.directory));
        hash(&bytes)
    }
    pub(crate) fn select_covered_account(
        &self,
        path: DerivationPath,
        intended: &IntendedCapture,
        checker: &OfflineChecker,
        helpers: Option<&cec_disclosure::account_view::PinnedHelpers>,
        current: &authority::Current,
    ) -> Result<SelectedRecoveryAccount> {
        let data = self.load()?;
        let catalog = self.catalog(current)?;
        let record = self.directory.join("captured-master");
        let encrypted = files::read(
            &record,
            recovery::MAX_PLAINTEXT + crate::protected_records::OVERHEAD,
        )?;
        let raw = self
            .records(&data)?
            .open(
                &record,
                RecordPurpose::RecoveryArtifact,
                &encrypted,
                recovery::MAX_PLAINTEXT,
            )
            .map_err(refused)?;
        require(hash(&raw) == data.body_digest)?;
        let package = match helpers {
            Some(helpers) => {
                recovery::validate_portable_with_imports(raw, intended, checker, helpers)?
            }
            None => recovery::validate_portable(raw, intended, checker)?,
        };
        let expected: &AccountExpectation = intended
            .accounts
            .iter()
            .find(|a| a.account.path == path)
            .ok_or(WalletError::RecoveryGuarded)?;
        require(
            catalog
                .lookup_request(expected.allocation.command.request_id)
                .map_err(refused)?
                == Some(&expected.allocation),
        )?;
        let row = catalog
            .accounts()
            .map_err(refused)?
            .iter()
            .find(|a| a.path == path)
            .ok_or(WalletError::RecoveryGuarded)?;
        require(
            row.backend == expected.account.backend
                && row.dependencies == expected.account.dependencies
                && !row.archived,
        )?;
        match self.promoted_personal(&data)? {
            Some(personal) => package.select_promoted_v3_account(path, expected, &personal),
            None => package.select_portable_account(path, expected),
        }
    }
    pub(crate) fn check_owner_custody(
        &self,
        records: &SelectedRecordKey,
        binding: Id,
    ) -> Result<()> {
        let data = self.load()?;
        require(records.vault_id() == self.id)?;
        let owner = data
            .owners
            .iter()
            .find(|o| o.binding == binding && o.directory == records.root())
            .ok_or(WalletError::RecoveryGuarded)?;
        let expected = SelectedRecordKey::from_persisted(
            owner.record_key,
            self.id,
            owner.association,
            owner.context,
            &owner.directory,
        )
        .map_err(refused)?;
        require(expected.same_account_scope(records))
    }
    /// Read-only test diagnosis of an already retained owner operation. This
    /// cannot create owner custody, restore, start, or issue provider authority.
    #[cfg(any(
        test,
        all(
            target_os = "linux",
            feature = "wallet-accounts-candidate",
            feature = "pndr-local-network-candidate"
        )
    ))]
    pub(crate) fn diagnostic_owner_records(
        &self,
        operation: Id,
        directory: &Path,
    ) -> Result<SelectedRecordKey> {
        #[cfg(not(test))]
        require(cec_core::pndr_wallet_gui_s25_binding::is_restored_owner_root(directory))?;
        require(operation != [0; 32])?;
        let data = self.load()?;
        let mut owners = data
            .owners
            .iter()
            .filter(|owner| owner.operation == operation && owner.directory == directory);
        let owner = owners.next().ok_or(WalletError::RecoveryGuarded)?;
        require(owners.next().is_none())?;
        require(local_custody::read_marker(directory).map_err(refused)? == Some(self.id))?;
        let records = SelectedRecordKey::from_persisted(
            owner.record_key,
            self.id,
            owner.association,
            owner.context,
            directory,
        )
        .map_err(refused)?;
        self.check_owner_custody(&records, owner.binding)?;
        Ok(records)
    }
    /// Authenticate the exact captured Derived account against this original
    /// master and independently current Catalog before a native Restore preview.
    /// No destination custody or financial operation is created here.
    pub(crate) fn check_recovery_selection(
        &self,
        selected: &SelectedRecoveryAccount,
        current: &authority::Current,
    ) -> Result<()> {
        let data = self.load()?;
        self.promoted_personal(&data)?;
        let catalog = self.catalog(current)?;
        require(
            selected.allocation().command.scope == data.captured.scope
                && catalog
                    .lookup_request(selected.allocation().command.request_id)
                    .map_err(refused)?
                    == Some(selected.allocation()),
        )?;
        selected.with_original_material(|leaf, summary, _, _| {
            let root = cec_wallet_keys::RootSecret::from_bytes(data.root);
            let expected = root.derive_nam_account_seed(selected.allocation().path);
            require(
                expected.borrow_for_nam() == leaf
                    && crate::nam_owner_from_seed(leaf)? == summary.owner,
            )
        })?;
        let row = catalog
            .accounts()
            .map_err(refused)?
            .iter()
            .find(|row| row.path == selected.allocation().path)
            .ok_or(WalletError::RecoveryGuarded)?;
        selected.check_current_catalog_row(row)
    }
    pub(crate) fn require_original_owner(
        &self,
        path: cec_wallet_keys::DerivationPath,
        operation: Id,
        directory: &Path,
    ) -> Result<()> {
        let data = self.load()?;
        require(data.owners.iter().any(|owner| {
            owner.allocation.path == path
                && owner.operation == operation
                && owner.directory == directory
        }))
    }
    pub(crate) fn prepare_owner(
        &mut self,
        selected: SelectedRecoveryAccount,
        destination: &Path,
        operation: Id,
        catalog_current: &authority::Current,
        current: Credential<'_>,
    ) -> Result<crate::protected_recovered_owner::PendingRecoveredOwner> {
        self.vault
            .authenticate_current(unlock(&current))
            .map_err(vault_error)?;
        self.check_recovery_selection(&selected, catalog_current)?;
        let mut data = self.load()?;
        let summary = selected.summary();
        let association = summary.association;
        let context = hash(&summary.trust.original[..128]);
        let allocation = selected.allocation().clone();
        let binding = allocation_binding(&allocation, association, data.root_binding)?;
        require(operation != [0; 32] && destination.is_absolute())?;
        let found = data
            .owners
            .iter()
            .position(|o| o.allocation.path == allocation.path);
        let index = match found {
            Some(i) => i,
            None => {
                require(data.owners.len() < recovery::MAX_ACCOUNTS)?;
                let wrapping = x25519::Identity::generate();
                data.owners.push(OwnerCustody {
                    operation,
                    binding,
                    directory: destination.into(),
                    allocation: allocation.clone(),
                    association,
                    context,
                    record_key: random()?,
                    wrapping: wrapping.to_string().expose_secret().as_bytes().to_vec(),
                });
                let encoded = Zeroizing::new(serde_json::to_vec(&data).map_err(refused)?);
                self.vault
                    .apply(
                        operation,
                        self.vault.generation(),
                        unlock(&current),
                        vault::Change::Payload(&encoded),
                    )
                    .map_err(vault_error)?;
                data.owners.len() - 1
            }
        };
        let owner = &data.owners[index];
        require(
            owner.operation == operation
                && owner.binding == binding
                && owner.directory == destination
                && owner.allocation == allocation
                && owner.association == association
                && owner.context == context,
        )?;
        if !destination.exists() {
            setup::new_directory(destination)?;
        }
        setup::private_directory(destination)?;
        let marker = destination.join(MARKER);
        if !files::exists(&marker)? {
            require(
                std::fs::read_dir(destination)
                    .map_err(|_| WalletError::Io)?
                    .next()
                    .is_none(),
            )?;
            files::publish_new(&marker, &local_custody::marker_bytes(self.id))?;
        }
        require(local_custody::read_marker(destination).map_err(refused)? == Some(self.id))?;
        let records = SelectedRecordKey::from_persisted(
            owner.record_key,
            self.id,
            association,
            context,
            destination,
        )
        .map_err(refused)?;
        let wrapping = std::str::from_utf8(&owner.wrapping)
            .map_err(refused)?
            .parse()
            .map_err(refused)?;
        crate::protected_recovered_owner::PendingRecoveredOwner::new(
            selected, operation, binding, records, wrapping,
        )
    }
}
/// A pre-envelope prefix may contain only the immutable local marker and an
/// empty/LOCK-only Vault. Saved ciphertext is handled exclusively by resume.
fn prepare_prefix(directory: &Path, id: Id) -> Result<()> {
    if !directory.exists() {
        setup::new_directory(directory)?;
    }
    setup::private_directory(directory)?;
    let marker = directory.join(MARKER);
    if !files::exists(&marker)? {
        require(
            std::fs::read_dir(directory)
                .map_err(|_| WalletError::Io)?
                .next()
                .is_none(),
        )?;
        files::publish_new(&marker, &local_custody::marker_bytes(id))?;
    }
    require(local_custody::read_marker(directory).map_err(refused)? == Some(id))?;
    for entry in std::fs::read_dir(directory).map_err(|_| WalletError::Io)? {
        let name = entry.map_err(|_| WalletError::Io)?.file_name();
        require(name == MARKER || name == VAULT_DIRECTORY)?;
    }
    Ok(())
}

pub(crate) mod inactive;

pub(crate) mod progress;

#[cfg(all(
    test,
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests"
))]
#[path = "wallet_gui_s11_audit.rs"]
mod wallet_gui_s11_audit;

#[cfg(all(
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]
#[path = "wallet_gui_s25_audit.rs"]
pub(crate) mod wallet_gui_s25_audit;
