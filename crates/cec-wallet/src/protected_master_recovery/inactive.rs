//! Purpose-separated inactive v3 staging. No continuity or financial capability.
use super::*;
use recovery::{inactive_v3::InactiveV3Material, records::IntendedRecord};
use std::os::unix::fs::MetadataExt;

#[path = "inactive_external_swap.rs"]
mod external_swap;

const INTENT: &str = "restore-v3-intent";
const BODY: &str = "restore-v3-captured";
const MAX_BODY: usize = recovery::MAX_PLAINTEXT * 5 + 8 * 1024 * 1024;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SourceBinding {
    pub(crate) package_id: Id,
    pub(crate) ciphertext_digest: Id,
    pub(crate) ciphertext_len: u64,
}
/// Authenticated association to the immutable S05A original. This is a local
/// promotion binding, not a second Catalog or financial operation journal.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PromotionOrigin {
    directory: PathBuf,
    id: Id,
    operation: Id,
    intent: Id,
    source: SourceBinding,
    pub(super) body: Id,
    trust: Id,
    pub(super) personal: Id,
}
impl PromotionOrigin {
    pub(super) fn validate(&self, destination: &Path, id: Id) -> Result<()> {
        let (intent, digest) = read_intent(&self.directory, self.id)?;
        require(
            self.id == id
                && destination == self.directory.join("recovered-master")
                && self.intent == digest
                && self.operation == intent.operation
                && self.source == intent.source
                && self.body == intent.body_digest
                && self.trust == intent.trust_digest
                && self.personal != [0; 32],
        )
    }
}
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    schema: u16,
    purpose: String,
    id: Id,
    operation: Id,
    source: SourceBinding,
    location: Id,
    device: u64,
    inode: u64,
    slot: [u8; 16],
    body_digest: Id,
    trust_digest: Id,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InactivePayload {
    schema: u16,
    intent: Id,
    root: Id,
    key: Id,
    lineage: Id,
    record_key: Id,
    paused: bool,
    exposed: bool,
    acquisition: u8,
    personal_records_initialized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    onboarding: Option<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    external_swap: Option<Id>,
}
impl Drop for InactivePayload {
    fn drop(&mut self) {
        self.root.zeroize();
        self.key.zeroize();
        self.record_key.zeroize();
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Captured {
    raw: Vec<u8>,
    intended: IntendedRecord,
}
impl Drop for Captured {
    fn drop(&mut self) {
        self.raw.zeroize();
    }
}
/// One protected original; intentionally unrelated to writer-capable recovery.
pub(crate) struct InactiveMasterRecovery {
    directory: PathBuf,
    id: Id,
    vault: vault::Vault,
    material: InactiveV3Material,
}
pub(crate) struct RestoreFacts {
    pub(crate) paused: bool,
    pub(crate) exposure_declared: bool,
    pub(crate) acquisition: u8,
}
fn trust_bytes(intended: &IntendedCapture) -> Result<Vec<u8>> {
    serde_json::to_vec(&IntendedRecord::new(intended)).map_err(refused)
}
fn path_check(directory: &Path) -> Result<()> {
    require(
        directory.is_absolute() && std::fs::canonicalize(directory).map_err(refused)? == directory,
    )?;
    setup::private_directory(directory)
}
fn read_selected_intent(directory: &Path) -> Result<(Intent, Id)> {
    path_check(directory)?;
    let id = local_custody::read_marker(directory)
        .map_err(refused)?
        .ok_or(WalletError::RecoveryGuarded)?;
    let raw = files::read(&directory.join(INTENT), 16384)?;
    let intent: Intent = serde_json::from_slice(&raw).map_err(refused)?;
    let metadata = std::fs::symlink_metadata(directory).map_err(refused)?;
    require(
        intent.schema == 1
            && intent.purpose == "inactive-fullwallet-v3"
            && intent.id == id
            && id != [0; 32]
            && intent.operation != [0; 32]
            && intent.source.package_id != [0; 32]
            && intent.source.ciphertext_digest != [0; 32]
            && intent.source.ciphertext_len > 0
            && intent.location == location(directory)
            && intent.device == metadata.dev()
            && intent.inode == metadata.ino(),
    )?;
    Ok((intent, hash(&raw)))
}
fn read_intent(directory: &Path, id: Id) -> Result<(Intent, Id)> {
    let (intent, digest) = read_selected_intent(directory)?;
    require(intent.id == id)?;
    Ok((intent, digest))
}
fn onboarding_mutation(intent: Id, id: Id, setup: Id) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"CEC-S10-STAGED-SETUP-ANCHOR-v1\0");
    hash.update(intent);
    hash.update(id);
    hash.update(setup);
    hash.finalize().into()
}
fn records(directory: &Path, id: Id, data: &InactivePayload) -> Result<SelectedRecordKey> {
    SelectedRecordKey::from_persisted(data.record_key, id, data.lineage, data.intent, directory)
        .map_err(refused)
}
/// Cold promoted-master opening authenticates the still-owning parent policy.
/// A live-parent caller uses its existing authenticated configuration pin instead
/// of recursively acquiring that parent's Vault lease.
pub(super) fn authenticate_promoted_parent(
    origin: &PromotionOrigin,
    current: &Credential<'_>,
    root: &Id,
    key: &Id,
    lineage: Id,
) -> Result<Arc<dyn Fn() -> bool + Send + Sync>> {
    origin.validate(&origin.directory.join("recovered-master"), origin.id)?;
    let vault = vault::Vault::open(
        &origin.directory.join(VAULT_DIRECTORY),
        origin.id,
        unlock(current),
    )
    .map_err(vault_error)?;
    require(vault.is_protected().map_err(vault_error)?)?;
    let data: InactivePayload = serde_json::from_slice(vault.payload()).map_err(refused)?;
    require(
        data.schema == 2
            && data.intent == origin.intent
            && !data.paused
            && data.acquisition <= 3
            && data.record_key != [0; 32]
            && &data.root == root
            && &data.key == key
            && data.lineage == lineage,
    )?;
    external_swap::check_presence(&origin.directory, &data)?;
    let saved = files::read(
        &origin.directory.join(BODY),
        MAX_BODY + crate::protected_records::OVERHEAD,
    )?;
    let raw = records(&origin.directory, origin.id, &data)?
        .open(
            &origin.directory.join(BODY),
            RecordPurpose::RecoveryArtifact,
            &saved,
            MAX_BODY,
        )
        .map_err(refused)?;
    let captured: Captured = serde_json::from_slice(&raw).map_err(refused)?;
    require(
        hash(&captured.raw) == origin.body
            && hash(&serde_json::to_vec(&captured.intended).map_err(refused)?) == origin.trust,
    )?;
    let decoded = recovery::wire::decode_current(&captured.raw)?;
    require(
        *decoded.derived.root == *root
            && *decoded.derived.key == *key
            && decoded.personal.commitment() == origin.personal,
    )?;
    vault.configuration_check().map_err(vault_error)
}
impl InactiveMasterRecovery {
    pub(crate) fn select_original(directory: &Path) -> Result<(Id, Id, [u8; 16])> {
        let (intent, _) = read_selected_intent(directory)?;
        Ok((intent.id, intent.operation, intent.slot))
    }
    fn destination_parent(directory: &Path) -> Result<(u64, u64)> {
        let parent = directory.parent().ok_or(WalletError::Permissions)?;
        require(
            directory.is_absolute()
                && directory.file_name().is_some()
                && !directory.components().any(|part| {
                    matches!(
                        part,
                        std::path::Component::ParentDir | std::path::Component::CurDir
                    )
                })
                && std::fs::canonicalize(parent).map_err(refused)? == parent,
        )?;
        setup::private_directory(parent)?;
        let metadata = std::fs::symlink_metadata(parent).map_err(refused)?;
        Ok((metadata.dev(), metadata.ino()))
    }
    pub(crate) fn check_new_destination(directory: &Path) -> Result<(u64, u64)> {
        let parent = Self::destination_parent(directory)?;
        match std::fs::symlink_metadata(directory) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(parent),
            _ => Err(WalletError::RecoveryGuarded),
        }
    }

    pub(crate) fn stage(
        directory: &Path,
        expected_parent: Option<(u64, u64)>,
        id: Id,
        operation: Id,
        source: SourceBinding,
        material: InactiveV3Material,
        intended: &IntendedCapture,
        method: Protection<'_>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Self> {
        let slot = match &method {
            Protection::Password { slot, password } => {
                vault::password_limit(password).map_err(vault_error)?;
                require(*slot != [0; 16])?;
                *slot
            }
            _ => return Err(WalletError::RecoveryGuarded),
        };
        require(id != [0; 32] && operation != [0; 32])?;
        let parent = Self::check_new_destination(directory)?;
        require(expected_parent.is_none_or(|expected| expected == parent))?;
        require(
            source.package_id == material.package_id()?
                && source.ciphertext_digest == material.ciphertext_digest()?
                && source.ciphertext_len == material.ciphertext_len()?
                && trust_bytes(intended)? == trust_bytes(material.intended())?,
        )?;
        let trust = trust_bytes(intended)?;
        let captured = Captured {
            raw: material.raw().to_vec(),
            intended: IntendedRecord::new(intended),
        };
        let plaintext = Zeroizing::new(serde_json::to_vec(&captured).map_err(refused)?);
        require(plaintext.len() <= MAX_BODY)?;
        check()?;
        require(Self::check_new_destination(directory)? == parent)?;
        setup::new_directory(directory)?;
        require(Self::destination_parent(directory)? == parent)?;
        path_check(directory)?;
        let metadata = std::fs::symlink_metadata(directory).map_err(refused)?;
        let intent = Intent {
            schema: 1,
            purpose: "inactive-fullwallet-v3".into(),
            id,
            operation,
            source,
            location: location(directory),
            device: metadata.dev(),
            inode: metadata.ino(),
            slot,
            body_digest: hash(material.raw()),
            trust_digest: hash(&trust),
        };
        let intent_bytes = serde_json::to_vec(&intent).map_err(refused)?;
        let data = InactivePayload {
            schema: 2,
            intent: hash(&intent_bytes),
            root: *material.root(),
            key: *material.key(),
            lineage: material.lineage()?,
            record_key: random()?,
            paused: false,
            exposed: false,
            acquisition: 0,
            personal_records_initialized: false,
            onboarding: None,
            external_swap: None,
        };
        let encoded = Zeroizing::new(serde_json::to_vec(&data).map_err(refused)?);
        // Intent precedes original ciphertext. A prefix without a recoverable Vault
        // refuses; no resume path regenerates its key or ciphertext history.
        files::publish_new(&directory.join(MARKER), &local_custody::marker_bytes(id))?;
        files::publish_new(&directory.join(INTENT), &intent_bytes)?;
        check()?;
        let ciphertext = records(directory, id, &data)?
            .seal(
                &directory.join(BODY),
                RecordPurpose::RecoveryArtifact,
                &plaintext,
                MAX_BODY,
            )
            .map_err(refused)?;
        files::publish_new(&directory.join(BODY), &ciphertext)?;
        check()?;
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
            material,
        };
        custody.load()?;
        check()?;
        Ok(custody)
    }
    pub(crate) fn resume(
        directory: &Path,
        id: Id,
        operation: Id,
        source: &SourceBinding,
        material: InactiveV3Material,
        intended: &IntendedCapture,
        credential: Credential<'_>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Self> {
        let (intent, intent_digest) = read_intent(directory, id)?;
        require(
            intent.operation == operation
                && &intent.source == source
                && intent.body_digest == hash(material.raw())
                && intent.trust_digest == hash(&trust_bytes(intended)?),
        )?;
        require(matches!(&credential,Credential::Password{slot,..} if *slot==intent.slot))?;
        check()?;
        let vault = vault::Vault::resume_created_original(
            &directory.join(VAULT_DIRECTORY),
            id,
            unlock(&credential),
            |bytes| {
                let validate = || -> Result<()> {
                    let data: InactivePayload = serde_json::from_slice(bytes).map_err(refused)?;
                    require(
                        data.schema == 2
                            && data.intent == intent_digest
                            && !data.paused
                            && !data.exposed
                            && data.acquisition == 0
                            && !data.personal_records_initialized
                            && data.onboarding.is_none()
                            && data.external_swap.is_none()
                            && data.root == *material.root()
                            && data.key == *material.key()
                            && data.lineage == material.lineage()?,
                    )?;
                    let saved = files::read(
                        &directory.join(BODY),
                        MAX_BODY + crate::protected_records::OVERHEAD,
                    )?;
                    let plaintext = records(directory, id, &data)?
                        .open(
                            &directory.join(BODY),
                            RecordPurpose::RecoveryArtifact,
                            &saved,
                            MAX_BODY,
                        )
                        .map_err(refused)?;
                    let captured: Captured = serde_json::from_slice(&plaintext).map_err(refused)?;
                    require(
                        captured.raw == material.raw()
                            && hash(&serde_json::to_vec(&captured.intended).map_err(refused)?)
                                == intent.trust_digest,
                    )?;
                    check()
                };
                validate().map_err(|_| vault::Error::Authentication)
            },
        )
        .map_err(vault_error)?;
        let custody = Self {
            directory: directory.into(),
            id,
            vault,
            material,
        };
        custody.load()?;
        check()?;
        Ok(custody)
    }
    pub(crate) fn open(
        directory: &Path,
        id: Id,
        operation: Id,
        credential: Credential<'_>,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
        context: Option<[Id; 4]>,
        check: &dyn Fn() -> Result<()>,
        publish: &dyn Fn(&mut dyn FnMut() -> Result<()>) -> Result<()>,
    ) -> Result<Self> {
        let (intent, intent_digest) = read_intent(directory, id)?;
        require(intent.operation == operation)?;
        require(matches!(&credential,Credential::Password{slot,..} if *slot==intent.slot))?;
        check()?;
        let mut vault = vault::Vault::open_for_initialization_resume(
            &directory.join(VAULT_DIRECTORY),
            id,
            unlock(&credential),
        )
        .map_err(vault_error)?;
        let data: InactivePayload = serde_json::from_slice(vault.payload()).map_err(refused)?;
        require(data.schema == 2 && data.intent == intent_digest)?;
        external_swap::check_presence(directory, &data)?;
        let saved = files::read(
            &directory.join(BODY),
            MAX_BODY + crate::protected_records::OVERHEAD,
        )?;
        let plaintext = records(directory, id, &data)?
            .open(
                &directory.join(BODY),
                RecordPurpose::RecoveryArtifact,
                &saved,
                MAX_BODY,
            )
            .map_err(refused)?;
        let captured: Captured = serde_json::from_slice(&plaintext).map_err(refused)?;
        require(
            hash(&captured.raw) == intent.body_digest
                && hash(&serde_json::to_vec(&captured.intended).map_err(refused)?)
                    == intent.trust_digest,
        )?;
        let intended: IntendedRecord =
            serde_json::from_slice(&serde_json::to_vec(&captured.intended).map_err(refused)?)
                .map_err(refused)?;
        let intended = intended.intended()?;
        require(context.is_none_or(|context| intended.includes_context(context)))?;
        let material = InactiveV3Material::revalidate(
            Zeroizing::new(captured.raw.clone()),
            &intended,
            checker,
            helpers,
        )?;
        // Only the exact deterministic metadata-initialization candidate may
        // continue here. Pending policy writes keep their existing explicit
        // owner; they cannot be selected under this initialization identity.
        if files::exists(&directory.join(VAULT_DIRECTORY).join("CANDIDATE"))? {
            require(!data.personal_records_initialized)?;
            let key = {
                let mut local = Zeroizing::new([0; 32]);
                hkdf::Hkdf::<Sha256>::new(Some(&id), &data.record_key)
                    .expand(b"CEC-S08-STAGED-PERSONAL-LOCAL-v1\0", local.as_mut())
                    .map_err(refused)?;
                SelectedRecordKey::from_persisted(
                    *local,
                    id,
                    material.summary().catalog.scope.wallet_id,
                    material.summary().catalog.scope.root_ref,
                    directory,
                )
                .map_err(refused)?
            };
            let path = directory.join("personal-records-v1");
            let saved = files::read(
                &path,
                crate::personal_records::MAX_SNAPSHOT_BYTES + crate::protected_records::OVERHEAD,
            )?;
            let raw = key
                .open(
                    &path,
                    RecordPurpose::PersonalRecords,
                    &saved,
                    crate::personal_records::MAX_SNAPSHOT_BYTES,
                )
                .map_err(refused)?;
            require(
                crate::personal_records::PersonalSnapshot::decode(
                    &raw,
                    material.summary().catalog.scope,
                )? == material.personal()?,
            )?;
            let mut request = Sha256::new();
            request.update(b"CEC-S08-STAGED-PERSONAL-INITIALIZATION-v1\0");
            request.update(data.intent);
            request.update(id);
            let request: Id = request.finalize().into();
            publish(&mut || {
                vault
                    .resume_payload(
                        request,
                        vault.generation(),
                        unlock(&credential),
                        |old, new| {
                            let mut old: InactivePayload =
                                serde_json::from_slice(old).map_err(|_| vault::Error::Invalid)?;
                            let new: InactivePayload =
                                serde_json::from_slice(new).map_err(|_| vault::Error::Invalid)?;
                            if old.personal_records_initialized || !new.personal_records_initialized
                            {
                                return Err(vault::Error::Invalid);
                            }
                            old.personal_records_initialized = true;
                            if serde_json::to_vec(&old).map_err(|_| vault::Error::Invalid)?
                                != serde_json::to_vec(&new).map_err(|_| vault::Error::Invalid)?
                            {
                                return Err(vault::Error::Invalid);
                            }
                            Ok(())
                        },
                    )
                    .map_err(vault_error)?;
                Ok(())
            })?;
        }
        let custody = Self {
            directory: directory.into(),
            id,
            vault,
            material,
        };
        custody.load()?;
        check()?;
        Ok(custody)
    }
    fn load(&self) -> Result<InactivePayload> {
        let (_, digest) = read_intent(&self.directory, self.id)?;
        require(self.vault.is_protected().map_err(vault_error)?)?;
        let data = self.load_payload(digest)?;
        external_swap::check_presence(&self.directory, &data)?;
        Ok(data)
    }
    pub(crate) fn captured_source(&self) -> Result<(SourceBinding, Id)> {
        let (intent, digest) = read_intent(&self.directory, self.id)?;
        self.load_payload(digest)?;
        Ok((intent.source, intent.operation))
    }
    pub(crate) fn catalog_promotion_present(&self) -> Result<bool> {
        match std::fs::symlink_metadata(self.directory.join("recovered-master")) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            _ => Err(WalletError::RecoveryGuarded),
        }
    }
    fn load_payload(&self, digest: Id) -> Result<InactivePayload> {
        let data: InactivePayload =
            serde_json::from_slice(self.vault.payload()).map_err(refused)?;
        require(
            data.schema == 2
                && data.acquisition <= 3
                && data.intent == digest
                && data.record_key != [0; 32]
                && data.root == *self.material.root()
                && data.key == *self.material.key()
                && data.lineage == self.material.lineage()?,
        )?;
        Ok(data)
    }
    /// Fresh destination authentication followed by exact original association.
    /// It never reads the source package or reconstructs source custody.
    pub(crate) fn promotion(
        &self,
        current: &Credential<'_>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<(
        PathBuf,
        Id,
        recovery::inactive_v3::PromotedV3Material,
        PromotionOrigin,
    )> {
        check()?;
        self.vault
            .authenticate_current(unlock(current))
            .map_err(vault_error)?;
        let data = self.load()?;
        require(!data.paused)?;
        let (intent, digest) = read_intent(&self.directory, self.id)?;
        let saved = files::read(
            &self.directory.join(BODY),
            MAX_BODY + crate::protected_records::OVERHEAD,
        )?;
        let plaintext = records(&self.directory, self.id, &data)?
            .open(
                &self.directory.join(BODY),
                RecordPurpose::RecoveryArtifact,
                &saved,
                MAX_BODY,
            )
            .map_err(refused)?;
        let captured: Captured = serde_json::from_slice(&plaintext).map_err(refused)?;
        require(
            captured.raw == self.material.raw()
                && hash(&serde_json::to_vec(&captured.intended).map_err(refused)?)
                    == intent.trust_digest,
        )?;
        require(
            intent.body_digest == hash(self.material.raw())
                && intent.trust_digest == hash(&trust_bytes(self.material.intended())?),
        )?;
        let origin = PromotionOrigin {
            directory: self.directory.clone(),
            id: self.id,
            operation: intent.operation,
            intent: digest,
            source: intent.source,
            body: intent.body_digest,
            trust: intent.trust_digest,
            personal: self.material.personal()?.commitment(),
        };
        let destination = self.directory.join("recovered-master");
        origin.validate(&destination, self.id)?;
        let material = self
            .material
            .promotion_material(self.vault.configuration_check().map_err(vault_error)?)?;
        check()?;
        Ok((destination, self.id, material, origin))
    }
    /// Rewrap mutable personal metadata under destination-only custody. The
    /// captured FullWallet and its root/Catalog lineage remain immutable; this
    /// does not create setup, allocation, writer or financial recovery authority.
    pub(crate) fn personal_store(
        &mut self,
        current: Credential<'_>,
        check: &dyn Fn() -> Result<()>,
        confirm: impl FnOnce() -> bool,
        publish: &dyn Fn(&mut dyn FnMut() -> Result<()>) -> Result<()>,
    ) -> Result<crate::protected_setup::personal::PersonalStore> {
        use crate::protected_setup::personal::{PersonalStore, portable_sync_key};
        check()?;
        self.vault
            .authenticate_current(unlock(&current))
            .map_err(vault_error)?;
        let mut data = self.load()?;
        require(!data.paused)?;
        require(confirm())?;
        check()?;
        let scope = self.material.summary().catalog.scope;
        let mut local_key = Zeroizing::new([0; 32]);
        hkdf::Hkdf::<Sha256>::new(Some(&self.id), &data.record_key)
            .expand(b"CEC-S08-STAGED-PERSONAL-LOCAL-v1\0", local_key.as_mut())
            .map_err(refused)?;
        let key = SelectedRecordKey::from_persisted(
            *local_key,
            self.id,
            scope.wallet_id,
            scope.root_ref,
            &self.directory,
        )
        .map_err(refused)?;
        let decoded = recovery::wire::decode_current(self.material.raw())?;
        let captured = cec_wallet_catalog::ImportedSnapshot::from_bytes(
            &decoded.derived.checkpoint,
            &StorageKey::from_bytes(data.key),
            scope,
            Some(&self.material.summary().catalog),
        )
        .map_err(refused)?;
        let derived = self
            .material
            .intended()
            .accounts
            .iter()
            .map(|account| {
                (
                    account.allocation.clone(),
                    cec_wallet_catalog::ImportedIdentity {
                        owner: account.expected.owner,
                        network: account.expected.network,
                        configuration: account.expected.config,
                        profile: account.expected.profile,
                        genesis: account.expected.genesis,
                    },
                )
            })
            .collect();
        let sync_key = portable_sync_key(&data.root, &data.key, scope)?;
        // Initialization can be reconciled only against the exact immutable
        // capture. The selected Vault bit makes later absence fail closed.
        if !data.personal_records_initialized {
            let lock = self.directory.join("setup.lock");
            match std::fs::symlink_metadata(&lock) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    files::publish_new(&lock, b"")?
                }
                Ok(_) => {}
                Err(_) => return Err(WalletError::Io),
            }
            let initial = PersonalStore::from_captured(
                key.clone(),
                scope,
                captured,
                derived,
                self.vault.configuration_check().map_err(vault_error)?,
                sync_key,
            )?;
            check()?;
            let initial_snapshot = self.material.personal()?;
            data.personal_records_initialized = true;
            let mut request = Sha256::new();
            request.update(b"CEC-S08-STAGED-PERSONAL-INITIALIZATION-v1\0");
            request.update(data.intent);
            request.update(self.id);
            let request: Id = request.finalize().into();
            let encoded = Zeroizing::new(serde_json::to_vec(&data).map_err(refused)?);
            check()?;
            publish(&mut || {
                initial.initialize_captured(&initial_snapshot)?;
                self.vault
                    .apply(
                        request,
                        self.vault.generation(),
                        unlock(&current),
                        vault::Change::Payload(&encoded),
                    )
                    .map_err(vault_error)?;
                Ok(())
            })?;
            // The old configuration callback was invalidated by selection.
            let store =
                initial.with_configuration(self.vault.configuration_check().map_err(vault_error)?);
            store.validate_open(&|| check())?;
            check()?;
            return Ok(store);
        }
        let store = PersonalStore::from_captured(
            key,
            scope,
            captured,
            derived,
            self.vault.configuration_check().map_err(vault_error)?,
            sync_key,
        )?;
        // Authenticate presence and all captured-reference joins before issuing
        // the capability. A pending exact original remains for its own retry.
        store.validate_open(&|| check())?;
        check()?;
        Ok(store)
    }
    pub(crate) fn onboarding_anchor(&self) -> Result<Option<Id>> {
        Ok(self.load()?.onboarding)
    }
    pub(crate) fn anchor_onboarding(
        &mut self,
        current: Credential<'_>,
        setup: Id,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        self.vault
            .authenticate_current(unlock(&current))
            .map_err(vault_error)?;
        let mut data = self.load()?;
        if let Some(original) = data.onboarding {
            require(original == setup)?;
            return check();
        }
        require(setup != [0; 32])?;
        data.onboarding = Some(setup);
        let encoded = Zeroizing::new(serde_json::to_vec(&data).map_err(refused)?);
        check()?;
        let mutation = onboarding_mutation(data.intent, self.id, setup);
        self.vault
            .apply(
                mutation,
                self.vault.generation(),
                unlock(&current),
                vault::Change::Payload(&encoded),
            )
            .map_err(vault_error)?;
        check()
    }
    pub(crate) fn resume_onboarding(
        directory: &Path,
        id: Id,
        operation: Id,
        current: Credential<'_>,
        setup: Id,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        let (intent, digest) = read_intent(directory, id)?;
        require(intent.operation == operation)?;
        require(matches!(&current,Credential::Password{slot,..} if *slot==intent.slot))?;
        check()?;
        let mut vault = vault::Vault::open_for_initialization_resume(
            &directory.join(VAULT_DIRECTORY),
            id,
            unlock(&current),
        )
        .map_err(vault_error)?;
        let data: InactivePayload = serde_json::from_slice(vault.payload()).map_err(refused)?;
        require(
            data.schema == 2 && data.intent == digest && data.onboarding.is_none_or(|v| v == setup),
        )?;
        if files::exists(&directory.join(VAULT_DIRECTORY).join("CANDIDATE"))? {
            require(data.onboarding.is_none())?;
            let mutation = onboarding_mutation(digest, id, setup);
            let generation = vault.generation();
            vault
                .resume_payload(mutation, generation, unlock(&current), |old, new| {
                    let mut old: InactivePayload =
                        serde_json::from_slice(old).map_err(|_| vault::Error::Invalid)?;
                    let new: InactivePayload =
                        serde_json::from_slice(new).map_err(|_| vault::Error::Invalid)?;
                    if old.onboarding.is_some() || new.onboarding != Some(setup) {
                        return Err(vault::Error::Invalid);
                    }
                    old.onboarding = Some(setup);
                    if serde_json::to_vec(&old).map_err(|_| vault::Error::Invalid)?
                        != serde_json::to_vec(&new).map_err(|_| vault::Error::Invalid)?
                    {
                        return Err(vault::Error::Invalid);
                    }
                    check().map_err(|_| vault::Error::Authentication)
                })
                .map_err(vault_error)?;
        }
        check()
    }
    pub(crate) fn onboarding_records(&self) -> Result<SelectedRecordKey> {
        records(&self.directory, self.id, &self.load()?)
    }
    pub(crate) fn generation(&self) -> u64 {
        self.vault.generation()
    }
    /// Select only an authenticated original local policy candidate, never a
    /// replacement mutation. Caller retains its original mutation and base.
    pub(crate) fn resume_policy(
        directory: &Path,
        id: Id,
        restore_operation: Id,
        mutation: Id,
        expected_generation: u64,
        credential: Credential<'_>,
        paused: bool,
        exposure_declared: bool,
        acquisition: u8,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        require(acquisition <= 3)?;
        let (intent, digest) = read_intent(directory, id)?;
        require(intent.operation == restore_operation)?;
        require(matches!(&credential,Credential::Password{slot,..} if *slot==intent.slot))?;
        check()?;
        let mut vault = vault::Vault::open_for_initialization_resume(
            &directory.join(VAULT_DIRECTORY),
            id,
            unlock(&credential),
        )
        .map_err(vault_error)?;
        vault
            .resume_payload(
                mutation,
                expected_generation,
                unlock(&credential),
                |old, new| {
                    let validate = || -> Result<()> {
                        let before: InactivePayload =
                            serde_json::from_slice(old).map_err(refused)?;
                        let after: InactivePayload =
                            serde_json::from_slice(new).map_err(refused)?;
                        require(
                            before.schema == 2
                                && after.schema == 2
                                && before.intent == digest
                                && after.intent == digest
                                && before.root == after.root
                                && before.key == after.key
                                && before.lineage == after.lineage
                                && before.record_key == after.record_key
                                && before.personal_records_initialized
                                    == after.personal_records_initialized
                                && before.onboarding == after.onboarding
                                && before.external_swap == after.external_swap
                                && before.acquisition <= 3
                                && after.acquisition == acquisition
                                && after.paused == paused
                                && after.exposed == (before.exposed || exposure_declared),
                        )?;
                        check()
                    };
                    validate().map_err(|_| vault::Error::Authentication)
                },
            )
            .map_err(vault_error)?;
        check()
    }
    pub(crate) fn source_binding(&self) -> Result<SourceBinding> {
        self.load()?;
        Ok(read_intent(&self.directory, self.id)?.0.source)
    }
    pub(crate) fn matches_intended(&self, intended: &IntendedCapture) -> Result<bool> {
        Ok(trust_bytes(intended)? == trust_bytes(self.material.intended())?)
    }
    pub(crate) fn set_acquisition(
        &mut self,
        operation: Id,
        current: Credential<'_>,
        state: u8,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        require((1..=3).contains(&state))?;
        let mut data = self.load()?;
        require(!data.paused)?;
        data.acquisition = state;
        let encoded = Zeroizing::new(serde_json::to_vec(&data).map_err(refused)?);
        check()?;
        self.vault
            .apply(
                operation,
                self.vault.generation(),
                unlock(&current),
                vault::Change::Payload(&encoded),
            )
            .map_err(vault_error)?;
        check()
    }
    pub(crate) fn material(&self) -> &InactiveV3Material {
        &self.material
    }
    /// Memory-only authenticated projection. No disk, KDF or helper acquisition.
    pub(crate) fn facts(&self) -> Result<RestoreFacts> {
        let data: InactivePayload =
            serde_json::from_slice(self.vault.payload()).map_err(refused)?;
        Ok(RestoreFacts {
            paused: data.paused,
            exposure_declared: data.exposed,
            acquisition: data.acquisition,
        })
    }
    pub(crate) fn set_policy(
        &mut self,
        operation: Id,
        current: Credential<'_>,
        paused: bool,
        exposure_declared: bool,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        let mut data = self.load()?;
        data.paused = paused;
        data.exposed |= exposure_declared;
        let encoded = Zeroizing::new(serde_json::to_vec(&data).map_err(refused)?);
        check()?;
        self.vault
            .apply(
                operation,
                self.vault.generation(),
                unlock(&current),
                vault::Change::Payload(&encoded),
            )
            .map_err(vault_error)?;
        check()
    }
}

/// Exercised from the genuine saved viewing fixture; no synthetic validated
/// material is constructed and no public fault-injection API is introduced.
#[cfg(test)]
pub(crate) fn exercise_original_candidate(
    imported: &recovery::portable::InactiveImport,
    saved: &Path,
    intended: &IntendedCapture,
    checker: &OfflineChecker,
    helpers: &cec_disclosure::account_view::PinnedHelpers,
    parent: &Path,
) {
    let destination = parent.join("inactive-candidate-destination");
    let material = || InactiveV3Material::from_saved(imported, saved, intended).unwrap();
    let binding = || SourceBinding {
        package_id: material().package_id().unwrap(),
        ciphertext_digest: material().ciphertext_digest().unwrap(),
        ciphertext_len: material().ciphertext_len().unwrap(),
    };
    let credential = || Credential::Password {
        slot: [81; 16],
        password: b"S05A destination only password",
    };
    vault::fail_next_selection();
    assert!(
        InactiveMasterRecovery::stage(
            &destination,
            None,
            [82; 32],
            [83; 32],
            binding(),
            material(),
            intended,
            Protection::Password {
                slot: [81; 16],
                password: b"S05A destination only password"
            },
            &|| Ok(())
        )
        .is_err()
    );
    let candidate = destination.join(VAULT_DIRECTORY).join("CANDIDATE");
    let original = std::fs::read(&candidate).unwrap();
    let original_body = std::fs::read(destination.join(BODY)).unwrap();
    assert!(
        InactiveMasterRecovery::resume(
            &destination,
            [82; 32],
            [84; 32],
            &binding(),
            material(),
            intended,
            credential(),
            &|| Ok(())
        )
        .is_err()
    );
    assert!(
        InactiveMasterRecovery::resume(
            &destination,
            [82; 32],
            [83; 32],
            &binding(),
            material(),
            intended,
            Credential::Password {
                slot: [81; 16],
                password: b"wrong"
            },
            &|| Ok(())
        )
        .is_err()
    );
    let mut changed_source = binding();
    changed_source.ciphertext_digest[0] ^= 1;
    assert!(
        InactiveMasterRecovery::resume(
            &destination,
            [82; 32],
            [83; 32],
            &changed_source,
            material(),
            intended,
            credential(),
            &|| Ok(())
        )
        .is_err()
    );
    let changed_destination = parent.join("different-candidate-destination");
    assert!(
        InactiveMasterRecovery::resume(
            &changed_destination,
            [82; 32],
            [83; 32],
            &binding(),
            material(),
            intended,
            credential(),
            &|| Ok(())
        )
        .is_err()
    );
    assert!(!changed_destination.exists());
    assert_eq!(std::fs::read(&candidate).unwrap(), original);
    let resumed = InactiveMasterRecovery::resume(
        &destination,
        [82; 32],
        [83; 32],
        &binding(),
        material(),
        intended,
        credential(),
        &|| Ok(()),
    )
    .unwrap();
    assert_eq!(
        std::fs::read(destination.join(VAULT_DIRECTORY).join("CURRENT")).unwrap(),
        original
    );
    assert_eq!(
        std::fs::read(destination.join(BODY)).unwrap(),
        original_body
    );
    // A lost reply after selection reconciles this same original generation,
    // without changing its root, body, DEK, salts or nonce history.
    drop(resumed);
    let mut resumed = InactiveMasterRecovery::resume(
        &destination,
        [82; 32],
        [83; 32],
        &binding(),
        material(),
        intended,
        credential(),
        &|| Ok(()),
    )
    .unwrap();
    assert_eq!(
        std::fs::read(destination.join(VAULT_DIRECTORY).join("CURRENT")).unwrap(),
        original
    );
    assert_eq!(
        std::fs::read(destination.join(BODY)).unwrap(),
        original_body
    );
    // S05B authenticates custody afresh and preserves the entire approved v3
    // body. Preparing promotion material grants no Catalog or remote effect.
    let child = destination.join("recovered-master");
    assert!(
        resumed
            .promotion(
                &Credential::Password {
                    slot: [81; 16],
                    password: b"wrong",
                },
                &|| Ok(())
            )
            .is_err()
    );
    assert!(
        resumed
            .promotion(&credential(), &|| Err(WalletError::RecoveryGuarded))
            .is_err()
    );
    let (promoted_path, promoted_id, promoted, origin) =
        resumed.promotion(&credential(), &|| Ok(())).unwrap();
    assert_eq!(promoted_path, child);
    assert_eq!(promoted_id, [82; 32]);
    assert!(!child.exists());
    origin.validate(&child, promoted_id).unwrap();
    assert!(
        origin
            .validate(&destination.join("other-master"), promoted_id)
            .is_err()
    );
    let mut wrong_original = origin.clone();
    wrong_original.operation[0] ^= 1;
    assert!(wrong_original.validate(&child, promoted_id).is_err());
    promoted
        .master()
        .with_original(|root, key, raw| {
            assert_eq!(root, resumed.material().root());
            assert_eq!(key, resumed.material().key());
            assert_eq!(raw, resumed.material().raw());
            Ok(())
        })
        .unwrap();
    assert_eq!(
        promoted
            .master()
            .package()
            .verified_personal_snapshot()
            .unwrap(),
        resumed.material().personal().unwrap()
    );
    assert_eq!(
        std::fs::read(destination.join(VAULT_DIRECTORY).join("CURRENT")).unwrap(),
        original
    );
    assert_eq!(
        std::fs::read(destination.join(BODY)).unwrap(),
        original_body
    );
    let parent_pin = promoted.parent_configuration();
    assert!(parent_pin());
    // A selected parent policy mutation or its unresolved candidate invalidates
    // every previously issued promoted capability, without replacing originals.
    let generation = resumed.generation();
    vault::fail_next_selection();
    assert!(
        resumed
            .set_policy([85; 32], credential(), true, true, &|| Ok(()))
            .is_err()
    );
    assert!(!parent_pin());
    drop(resumed);
    assert!(
        InactiveMasterRecovery::open(
            &destination,
            [82; 32],
            [83; 32],
            credential(),
            checker,
            helpers,
            None,
            &|| Ok(()),
            &|work| work(),
        )
        .is_err()
    );
    assert!(
        InactiveMasterRecovery::resume_policy(
            &destination,
            [82; 32],
            [83; 32],
            [86; 32],
            generation,
            credential(),
            true,
            true,
            0,
            &|| Ok(())
        )
        .is_err()
    );
    InactiveMasterRecovery::resume_policy(
        &destination,
        [82; 32],
        [83; 32],
        [85; 32],
        generation,
        credential(),
        true,
        true,
        0,
        &|| Ok(()),
    )
    .unwrap();
    let reopened = InactiveMasterRecovery::open(
        &destination,
        [82; 32],
        [83; 32],
        credential(),
        checker,
        helpers,
        None,
        &|| Ok(()),
        &|work| work(),
    )
    .unwrap();
    let facts = reopened.facts().unwrap();
    assert!(facts.paused && facts.exposure_declared);
    assert!(reopened.promotion(&credential(), &|| Ok(())).is_err());
    assert_eq!(
        reopened.material().lineage().unwrap(),
        material().lineage().unwrap()
    );
    assert!(reopened.material().snapshot().accounts() == material().snapshot().accounts());
    drop(reopened);
    assert!(
        authenticate_promoted_parent(
            &origin,
            &credential(),
            material().root(),
            material().key(),
            material().lineage().unwrap()
        )
        .is_err()
    );
    let protected = std::fs::read(destination.join(BODY)).unwrap();
    std::fs::rename(
        destination.join(BODY),
        destination.join("retained-captured"),
    )
    .unwrap();
    assert!(
        InactiveMasterRecovery::open(
            &destination,
            [82; 32],
            [83; 32],
            credential(),
            checker,
            helpers,
            None,
            &|| Ok(()),
            &|work| work(),
        )
        .is_err()
    );
    std::fs::write(destination.join(BODY), b"corrupt").unwrap();
    std::fs::set_permissions(
        destination.join(BODY),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    assert!(
        InactiveMasterRecovery::open(
            &destination,
            [82; 32],
            [83; 32],
            credential(),
            checker,
            helpers,
            None,
            &|| Ok(()),
            &|work| work(),
        )
        .is_err()
    );
    std::fs::remove_file(destination.join(BODY)).unwrap();
    files::publish_new(&destination.join(BODY), &protected).unwrap();
    assert_eq!(
        std::fs::read(destination.join(BODY)).unwrap(),
        original_body
    );
}
