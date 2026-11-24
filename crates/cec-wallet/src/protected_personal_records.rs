//! Original-master custody for local private metadata. Lock order remains
//! Catalog -> setup. Candidate ciphertext is retained before final admission;
//! an interruption reconciles only those exact original snapshot bytes.
use super::*;
use crate::personal_records::{
    BatchTemplateLeg, MAX_SNAPSHOT_BYTES, PersonalAccount, PersonalMutation, PersonalResolution,
    PersonalSnapshot, PersonalValue,
};
use crate::protected_records::{OVERHEAD, RecordPurpose, SelectedRecordKey};
use crate::wallet_recovery_package::files;
use cec_wallet_catalog::{BackendReference, ImportedIdentity};
use std::{os::unix::fs::MetadataExt, sync::Arc};

const SELECTED: &str = "personal-records-v1";
const CANDIDATE: &str = "personal-records-v1-candidate";

/// Identity of ciphertext authenticated under the protected setup lease.
#[derive(PartialEq, Eq)]
pub(crate) struct PersonalSelection {
    device: u64,
    inode: u64,
    len: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

pub(crate) struct ActivityPersonalSource<'a> {
    pub(crate) scope: Scope,
    pub(crate) allocation: Id,
    pub(crate) identity: ImportedIdentity,
    pub(crate) backend: &'a BackendReference,
}

/// S01 record names bind the allocation receipt and full operating identity
/// to a domain-separated original. The wallet scope remains stable across a
/// verified same-wallet copy even when its local custody ID changes.
pub(crate) fn activity_record_id(
    scope: Scope,
    allocation: Id,
    identity: &ImportedIdentity,
    operation: Id,
) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"CEC-W21-ACTIVITY-ANNOTATION-RECORD-v1\0");
    hash.update(scope.wallet_id);
    hash.update(scope.root_ref);
    hash.update(allocation);
    hash.update(identity.digest());
    hash.update(operation);
    hash.finalize().into()
}

fn is_activity_record(id: Id, value: &PersonalValue) -> Result<bool> {
    let PersonalValue::Annotation {
        account: PersonalAccount::Derived {
            allocation,
            identity,
        },
        operation,
        ..
    } = value
    else {
        return Ok(false);
    };
    Ok(id
        == activity_record_id(
            allocation.command.scope,
            network_store::allocation_receipt_digest(allocation)?,
            identity,
            *operation,
        ))
}

/// Holds Catalog and setup until the caller safely publishes or drops this
/// prepared personal CAS. No candidate is written while acquiring the guard.
pub(crate) struct ActivityPersonalWrite<'a> {
    store: &'a PersonalStore,
    lease: File,
    _catalog: Option<Catalog>,
    account: PersonalAccount,
    old: PersonalSnapshot,
    candidate: PersonalSnapshot,
    revision: Id,
}

impl ActivityPersonalWrite<'_> {
    pub(crate) fn commit(
        self,
        current: impl Fn() -> Result<()>,
    ) -> Result<(PersonalAccount, PersonalSnapshot, Id)> {
        files::lease_current(&self.store.key.root().join("setup.lock"), &self.lease)?;
        self.store.publish(&self.old, &self.candidate, &current)?;
        Ok((self.account, self.candidate, self.revision))
    }
}

/// Native-issued master-metadata capability. No key, source path, root or raw
/// package serialization is exposed. Every call reopens authenticated files.
#[derive(Clone)]
pub struct PersonalStore {
    key: SelectedRecordKey,
    scope: Scope,
    catalog_key: Zeroizing<Id>,
    catalog_floor: Option<Expectation>,
    derived: Vec<(Receipt, cec_wallet_catalog::ImportedIdentity)>,
    configuration: Arc<dyn Fn() -> bool + Send + Sync>,
    captured: Option<Arc<cec_wallet_catalog::ImportedSnapshot>>,
    sync_key: Zeroizing<Id>,
    sync_lifecycle: Option<Arc<dyn crate::personal_sync::SyncLifecycle>>,
}
impl std::fmt::Debug for PersonalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PersonalStore([REDACTED])")
    }
}
fn refused() -> WalletError {
    WalletError::RecoveryGuarded
}
fn mutation_origin<'a>(
    old: &'a PersonalSnapshot,
    mutation: &'a PersonalMutation,
) -> Result<&'a PersonalValue> {
    old.record_origin(mutation.record_id)
        .or(mutation.value.as_ref())
        .ok_or(WalletError::RecoveryGuarded)
}
fn absent(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(_) => Err(WalletError::Io),
    }
}
fn sync_selected(root: &Path) -> Result<()> {
    // read() owns regular-file, permissions, no-link and bounded checks first.
    files::read(&root.join(SELECTED), MAX_SNAPSHOT_BYTES + OVERHEAD)?;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root.join(SELECTED))
        .and_then(|f| f.sync_all())
        .map_err(|_| WalletError::Io)?;
    File::open(root)
        .and_then(|f| f.sync_all())
        .map_err(|_| WalletError::Io)
}
impl ProtectedSetup {
    /// Reconcile only a retained metadata-initialization payload candidate.
    /// Other pending custody mutations retain their own owning continuation.
    pub(crate) fn open_personal_records_custody(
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
        if !absent(&directory.join(VAULT_DIRECTORY).join("CANDIDATE"))? {
            if data.personal_records_initialized {
                return Err(refused());
            }
            let _lease = setup::protected_setup_lease(directory, id)?;
            if !absent(&directory.join(CANDIDATE))? {
                return Err(refused());
            }
            let key = this.personal_key(&data)?;
            let raw = files::read(&directory.join(SELECTED), MAX_SNAPSHOT_BYTES + OVERHEAD)?;
            let bytes = key
                .open(
                    &directory.join(SELECTED),
                    RecordPurpose::PersonalRecords,
                    &raw,
                    MAX_SNAPSHOT_BYTES,
                )
                .map_err(|_| refused())?;
            if PersonalSnapshot::decode(&bytes, data.allocation.scope)?
                .summary()
                .generation
                != 0
            {
                return Err(refused());
            }
            let mutation = payload_mutation(
                id,
                data.allocation.request_id,
                b"personal-records-initialized-v1",
            );
            let base = this.vault.generation();
            this.vault
                .resume_payload(mutation, base, current.unlock(), |old, new| {
                    let mut old: Payload =
                        serde_json::from_slice(old).map_err(|_| vault::Error::Invalid)?;
                    let new: Payload =
                        serde_json::from_slice(new).map_err(|_| vault::Error::Invalid)?;
                    if old.personal_records_initialized || !new.personal_records_initialized {
                        return Err(vault::Error::Invalid);
                    }
                    old.personal_records_initialized = true;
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
    fn personal_key(&self, data: &Payload) -> Result<SelectedRecordKey> {
        let mut key = Zeroizing::new([0; 32]);
        hkdf::Hkdf::<Sha256>::new(Some(&self.id), &data.catalog_key)
            .expand(b"CEC-W06-PERSONAL-LOCAL-RECORD-v1\0", key.as_mut())
            .map_err(|_| refused())?;
        SelectedRecordKey::from_persisted(
            *key,
            self.id,
            data.allocation.scope.wallet_id,
            data.allocation.scope.root_ref,
            &self.directory,
        )
        .map_err(|_| refused())
    }
    /// Authenticated never-created is explicit empty; initialized absence,
    /// pending candidates and corruption never become empty coverage.
    pub(crate) fn personal_snapshot(&self) -> Result<PersonalSnapshot> {
        self.vault.is_protected().map_err(vault_error)?;
        let data = self.load()?;
        if !data.personal_records_initialized {
            if !absent(&self.directory.join(SELECTED))? || !absent(&self.directory.join(CANDIDATE))?
            {
                return Err(WalletError::PersistenceUncertain);
            }
            return PersonalSnapshot::empty(data.allocation.scope);
        }
        let store = self.personal_handle(&data)?;
        store.snapshot(|| Ok(()))
    }
    /// A restart continuation requires a retained original initialization fact.
    /// It cannot turn a never-started store into a new enrollment request.
    pub(crate) fn resume_personal_records(&mut self, current: Credential<'_>) -> Result<()> {
        let data = self.load()?;
        if !data.personal_records_initialized && absent(&self.directory.join(SELECTED))? {
            return Err(refused());
        }
        drop(self.open_personal_records(current)?);
        Ok(())
    }
    /// One authenticated enrollment; ordinary edits thereafter use the existing
    /// live-session handle without another credential ceremony.
    pub(crate) fn open_personal_records(
        &mut self,
        current: Credential<'_>,
    ) -> Result<PersonalStore> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let mut data = self.load()?;
        if data.catalog_phase != CatalogPhase::Selected || data.allocation_receipt.is_none() {
            return Err(refused());
        }
        if !data.personal_records_initialized {
            // This original fixed setup lease is created only before metadata
            // enrollment; an initialized store never recreates a missing lock.
            let lock = self.directory.join("setup.lock");
            if absent(&lock)? {
                write_metadata(&lock, b"")?;
            }
            let _lease = setup::protected_setup_lease(&self.directory, self.id)?;
            let key = self.personal_key(&data)?;
            let empty = PersonalSnapshot::empty(data.allocation.scope)?;
            let bytes = Zeroizing::new(empty.canonical_bytes()?);
            if !absent(&self.directory.join(CANDIDATE))? {
                return Err(WalletError::PersistenceUncertain);
            }
            if absent(&self.directory.join(SELECTED))? {
                let encrypted = key
                    .seal(
                        &self.directory.join(SELECTED),
                        RecordPurpose::PersonalRecords,
                        &bytes,
                        MAX_SNAPSHOT_BYTES,
                    )
                    .map_err(|_| refused())?;
                setup::write_new(&self.directory.join(SELECTED), &encrypted)?;
            } else {
                let raw = files::read(
                    &self.directory.join(SELECTED),
                    MAX_SNAPSHOT_BYTES + OVERHEAD,
                )?;
                let old = key
                    .open(
                        &self.directory.join(SELECTED),
                        RecordPurpose::PersonalRecords,
                        &raw,
                        MAX_SNAPSHOT_BYTES,
                    )
                    .map_err(|_| refused())?;
                if old.as_slice() != bytes.as_slice() {
                    return Err(refused());
                }
            }
            sync_selected(&self.directory)?;
            data.personal_records_initialized = true;
            self.save(&data, &current, b"personal-records-initialized-v1")?;
        }
        let handle = self.personal_handle(&data)?;
        let _lease = handle.lease()?;
        // A retained candidate is reconciled by the exact original mutate or
        // apply, never opportunistically selected while issuing a capability.
        handle.read(true)?;
        handle.pending()?;
        Ok(handle)
    }
    pub(super) fn personal_handle(&self, data: &Payload) -> Result<PersonalStore> {
        if !data.personal_records_initialized {
            return Err(refused());
        }
        let mut derived = Vec::new();
        if let (Some(allocation), Some((context, _))) = (
            &data.allocation_receipt,
            capture::retained_inventory_context(data, &self.directory)?,
        ) {
            let root = RootSecret::from_bytes(data.root);
            let leaf = root.derive_nam_account_seed(allocation.path);
            let owner = crate::nam_owner_from_seed(leaf.borrow_for_nam())?;
            derived.push((
                allocation.clone(),
                cec_wallet_catalog::ImportedIdentity {
                    owner,
                    network: context[0],
                    configuration: context[1],
                    profile: context[2],
                    genesis: context[3],
                },
            ));
        }
        Ok(PersonalStore {
            key: self.personal_key(data)?,
            scope: data.allocation.scope,
            catalog_key: Zeroizing::new(data.catalog_key),
            catalog_floor: data.catalog_expected.clone(),
            derived,
            configuration: self.configuration_check()?,
            captured: None,
            sync_key: portable_sync_key(&data.root, &data.catalog_key, data.allocation.scope)?,
            sync_lifecycle: None,
        })
    }
}
/// Stable metadata-only group secret; neither the path-bound local key nor an
/// account key can substitute. Only authenticated owning custody calls this.
pub(crate) fn portable_sync_key(
    root: &Id,
    catalog_key: &Id,
    scope: Scope,
) -> Result<Zeroizing<Id>> {
    let mut info = b"CEC-S08-PERSONAL-SYNC-TRANSPORT-v1\0".to_vec();
    info.extend(scope.wallet_id);
    info.extend(scope.root_ref);
    let mut key = Zeroizing::new([0; 32]);
    hkdf::Hkdf::<Sha256>::new(Some(root), catalog_key)
        .expand(&info, key.as_mut())
        .map_err(|_| refused())?;
    Ok(key)
}
impl PersonalStore {
    pub(crate) fn scope(&self) -> Scope {
        self.scope
    }
    pub(crate) fn sync_key(&self) -> Zeroizing<Id> {
        self.sync_key.clone()
    }
    pub(crate) fn configuration_check(&self) -> Arc<dyn Fn() -> bool + Send + Sync> {
        self.configuration.clone()
    }
    pub(crate) fn with_sync_lifecycle(
        mut self,
        life: Arc<dyn crate::personal_sync::SyncLifecycle>,
    ) -> Self {
        self.sync_lifecycle = Some(life);
        self
    }
    pub(crate) fn with_configuration(
        mut self,
        configuration: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Self {
        self.configuration = configuration;
        self
    }
    /// The authenticated immutable checkpoint supplies only reference evidence.
    /// This constructor creates no Catalog, allocation, writer or live account.
    pub(crate) fn from_captured(
        key: SelectedRecordKey,
        scope: Scope,
        captured: cec_wallet_catalog::ImportedSnapshot,
        derived: Vec<(Receipt, cec_wallet_catalog::ImportedIdentity)>,
        configuration: Arc<dyn Fn() -> bool + Send + Sync>,
        sync_key: Zeroizing<Id>,
    ) -> Result<Self> {
        if captured.identity().map_err(catalog_error)?.scope != scope {
            return Err(refused());
        }
        Ok(Self {
            key,
            scope,
            catalog_key: Zeroizing::new([0; 32]),
            catalog_floor: None,
            derived,
            configuration,
            captured: Some(Arc::new(captured)),
            sync_key,
            sync_lifecycle: None,
        })
    }
    /// Initialize the destination from its exact captured history. A selected
    /// mutable store is never copied from source or reinterpreted as a capture.
    pub(crate) fn initialize_captured(&self, captured: &PersonalSnapshot) -> Result<()> {
        captured.validate(self.scope)?;
        let _lease = self.lease()?;
        if !absent(&self.key.root().join(CANDIDATE))? {
            return Err(WalletError::PersistenceUncertain);
        }
        let path = self.key.root().join(SELECTED);
        if absent(&path)? {
            let encrypted = self
                .key
                .seal(
                    &path,
                    RecordPurpose::PersonalRecords,
                    &captured.canonical_bytes()?,
                    MAX_SNAPSHOT_BYTES,
                )
                .map_err(|_| refused())?;
            setup::write_new(&path, &encrypted)?;
        } else if self.read(false)? != *captured {
            return Err(refused());
        }
        sync_selected(self.key.root())
    }
    pub(crate) fn validate_open(&self, admit: &impl Fn() -> Result<()>) -> Result<()> {
        self.check(admit)?;
        let catalog = self.catalog()?;
        let _lease = self.lease()?;
        let snapshot = self.read(true)?;
        for value in snapshot.values() {
            self.value(value, &catalog)?;
        }
        self.pending()?;
        self.check(admit)
    }
    fn check(&self, admit: &impl Fn() -> Result<()>) -> Result<()> {
        admit()?;
        if !(self.configuration)() {
            return Err(refused());
        }
        require_marker(self.key.root(), self.key.vault_id())
    }
    fn lease(&self) -> Result<File> {
        setup::protected_setup_lease(self.key.root(), self.key.vault_id())
    }
    fn read(&self, allow_pending: bool) -> Result<PersonalSnapshot> {
        if !allow_pending && !absent(&self.key.root().join(CANDIDATE))? {
            return Err(WalletError::PersistenceUncertain);
        }
        let path = self.key.root().join(SELECTED);
        let raw = files::read(&path, MAX_SNAPSHOT_BYTES + OVERHEAD)?;
        let bytes = self
            .key
            .open(
                &path,
                RecordPurpose::PersonalRecords,
                &raw,
                MAX_SNAPSHOT_BYTES,
            )
            .map_err(|_| refused())?;
        PersonalSnapshot::decode(&bytes, self.scope)
    }
    fn pending(&self) -> Result<Option<PersonalSnapshot>> {
        let path = self.key.root().join(SELECTED);
        let stage = self.key.root().join(CANDIDATE);
        if absent(&stage)? {
            return Ok(None);
        }
        let raw = files::read(&stage, MAX_SNAPSHOT_BYTES + OVERHEAD)?;
        let bytes = self
            .key
            .open(
                &path,
                RecordPurpose::PersonalRecords,
                &raw,
                MAX_SNAPSHOT_BYTES,
            )
            .map_err(|_| refused())?;
        PersonalSnapshot::decode(&bytes, self.scope).map(Some)
    }
    /// Read the current floor for exact snapshot/destination approval without
    /// selecting an uncertain candidate. A different original cannot replace it.
    pub(crate) fn prepare_apply(
        &self,
        snapshot: &PersonalSnapshot,
        admit: impl Fn() -> Result<()>,
    ) -> Result<PersonalSnapshot> {
        self.check(&admit)?;
        snapshot.validate(self.scope)?;
        let catalog = self.catalog()?;
        let _lease = self.lease()?;
        let old = self.read(true)?;
        old.accepts(snapshot)?;
        if self.pending()?.is_some_and(|pending| pending != *snapshot) {
            return Err(WalletError::PersonalConflict);
        }
        for value in snapshot.values() {
            self.value(value, &catalog)?;
        }
        self.check(&admit)?;
        Ok(old)
    }
    pub(crate) fn snapshot(&self, admit: impl Fn() -> Result<()>) -> Result<PersonalSnapshot> {
        self.check(&admit)?;
        let _lease = self.lease()?;
        let snapshot = self.read(false)?;
        self.check(&admit)?;
        Ok(snapshot)
    }

    pub(crate) fn with_current_contact<T>(
        &self,
        id: Id,
        revision: Id,
        admit: impl Fn() -> Result<()>,
        present: impl FnOnce(&PersonalValue) -> Result<T>,
    ) -> Result<T> {
        self.check(&admit)?;
        let lease = self.lease()?;
        let snapshot = self.read(false)?;
        if !matches!(
            snapshot.record_origin(id),
            Some(PersonalValue::Contact { .. })
        ) {
            return Err(WalletError::UnknownOperation);
        }
        let row = snapshot
            .selected_records()
            .find(|row| row.id == id)
            .ok_or(WalletError::UnknownOperation)?;
        if row.conflicted {
            return Err(WalletError::PersonalConflict);
        }
        let value = row.value.ok_or(WalletError::TerminalOperation)?;
        if row.revision != revision {
            return Err(WalletError::PersonalConflict);
        }
        files::lease_current(&self.key.root().join("setup.lock"), &lease)?;
        self.check(&admit)?;
        present(value)
    }
    fn activity_selection(&self) -> Result<PersonalSelection> {
        if !absent(&self.key.root().join(CANDIDATE))? {
            return Err(WalletError::PersistenceUncertain);
        }
        let selected =
            fs::symlink_metadata(self.key.root().join(SELECTED)).map_err(|_| WalletError::Io)?;
        if !selected.is_file()
            || selected.nlink() != 1
            || selected.uid() != unsafe { libc::geteuid() }
            || selected.mode() & 0o7777 != 0o600
        {
            return Err(refused());
        }
        Ok(PersonalSelection {
            device: selected.dev(),
            inode: selected.ino(),
            len: selected.len(),
            modified: (selected.mtime(), selected.mtime_nsec()),
            changed: (selected.ctime(), selected.ctime_nsec()),
        })
    }
    pub(crate) fn activity_snapshot(
        &self,
        source: &ActivityPersonalSource<'_>,
        current: impl Fn() -> Result<()>,
    ) -> Result<(PersonalAccount, PersonalSnapshot, PersonalSelection)> {
        self.check(&current)?;
        let catalog = self.catalog()?;
        let lease = self.lease()?;
        let account = self.activity_account(source, &catalog)?;
        let selection = self.activity_selection()?;
        let snapshot = self.read(false)?;
        if self.activity_selection()? != selection {
            return Err(refused());
        }
        files::lease_current(&self.key.root().join("setup.lock"), &lease)?;
        self.check(&current)?;
        Ok((account, snapshot, selection))
    }
    /// Revalidate the ciphertext selected when this snapshot was authenticated.
    /// Keep the setup lease through publication without decoding it a second time.
    pub(crate) fn publish_activity_snapshot<T>(
        &self,
        expected: &PersonalSelection,
        publish: impl FnOnce() -> T,
    ) -> Result<T> {
        let lease = self.lease()?;
        self.check(&|| Ok(()))?;
        if self.activity_selection()? != *expected {
            return Err(WalletError::PersonalConflict);
        }
        files::lease_current(&self.key.root().join("setup.lock"), &lease)?;
        Ok(publish())
    }
    /// Hold the ordinary writer lease through the caller's native proposal or
    /// draft CAS. The caller may use the network boundary and must not reenter
    /// the personal store.
    pub(crate) fn with_current_batch_template<T>(
        &self,
        id: Id,
        revision: Id,
        backend: &cec_wallet_catalog::BackendReference,
        admit: impl Fn() -> Result<()>,
        use_template: impl FnOnce(&PersonalAccount, &[BatchTemplateLeg]) -> Result<T>,
    ) -> Result<T> {
        self.check(&admit)?;
        let catalog = self.catalog()?;
        let lease = self.lease()?;
        let snapshot = self.read(false)?;
        let PersonalValue::BatchTemplate { account, legs, .. } =
            snapshot.current_value(id, revision)?
        else {
            return Err(refused());
        };
        self.account(account, &catalog, Some(backend))?;
        self.check(&admit)?;
        let lock_path = self.key.root().join("setup.lock");
        files::lease_current(&lock_path, &lease)?;
        let result = use_template(account, legs)?;
        files::lease_current(&lock_path, &lease)?;
        self.check(&admit)?;
        Ok(result)
    }
    fn catalog(&self) -> Result<Option<Catalog>> {
        if self.captured.is_some() {
            return Ok(None);
        }
        Catalog::open(
            &self.key.root().join("catalog"),
            StorageKey::from_bytes(*self.catalog_key),
            self.scope,
            self.catalog_floor.as_ref(),
        )
        .map(Some)
        .map_err(catalog_error)
    }
    fn account(
        &self,
        account: &PersonalAccount,
        catalog: &Option<Catalog>,
        expected_backend: Option<&cec_wallet_catalog::BackendReference>,
    ) -> Result<()> {
        account.validate(self.scope)?;
        match account {
            PersonalAccount::Derived {
                allocation,
                identity,
            } => {
                let receipt_matches = if let Some(captured) = &self.captured {
                    captured.allocation_receipt(allocation.path) == Some(allocation)
                } else {
                    catalog
                        .as_ref()
                        .ok_or_else(refused)?
                        .lookup_request(allocation.command.request_id)
                        .map_err(catalog_error)?
                        == Some(allocation)
                };
                if !receipt_matches
                    || !self
                        .derived
                        .iter()
                        .any(|known| known.0 == *allocation && known.1 == *identity)
                {
                    return Err(refused());
                }
                let accounts = if let Some(captured) = &self.captured {
                    captured.accounts()
                } else {
                    catalog
                        .as_ref()
                        .ok_or_else(refused)?
                        .accounts()
                        .map_err(catalog_error)?
                };
                let row = accounts
                    .iter()
                    .find(|row| row.path == allocation.path)
                    .ok_or_else(refused)?;
                let backend = row.backend.as_ref().ok_or_else(refused)?;
                if backend.genesis != identity.genesis
                    || backend.configuration != identity.configuration
                    || backend.profile != identity.profile
                    || expected_backend.is_some_and(|expected| expected != backend)
                {
                    return Err(refused());
                }
            }
            PersonalAccount::Imported { receipt } => {
                let matches = if let Some(captured) = &self.captured {
                    captured.lookup_import_request(receipt.command.request_id) == Some(receipt)
                } else {
                    catalog
                        .as_ref()
                        .ok_or_else(refused)?
                        .lookup_import_request(receipt.command.request_id)
                        .map_err(catalog_error)?
                        == Some(receipt)
                };
                if !matches || expected_backend.is_some() {
                    // Captured custody cannot authenticate a newer Catalog row.
                    return Err(refused());
                }
            }
        }
        Ok(())
    }
    fn activity_account(
        &self,
        source: &ActivityPersonalSource<'_>,
        catalog: &Option<Catalog>,
    ) -> Result<PersonalAccount> {
        if self.scope != source.scope {
            return Err(refused());
        }
        let (allocation, identity) = self
            .derived
            .iter()
            .find(|(_, identity)| *identity == source.identity)
            .ok_or_else(refused)?;
        if network_store::allocation_receipt_digest(allocation)? != source.allocation {
            return Err(refused());
        }
        let account = PersonalAccount::Derived {
            allocation: allocation.clone(),
            identity: *identity,
        };
        self.account(&account, catalog, Some(source.backend))?;
        Ok(account)
    }
    fn value(&self, value: &PersonalValue, catalog: &Option<Catalog>) -> Result<()> {
        value.validate(self.scope)?;
        if let Some(account) = value.account() {
            self.account(account, catalog, None)?;
        }
        Ok(())
    }
    pub(crate) fn mutate(
        &self,
        mutation: &PersonalMutation,
        admit: impl Fn() -> Result<()>,
    ) -> Result<PersonalSnapshot> {
        self.mutate_guarded(mutation, |_| Ok(()), admit, |select| select())
    }

    pub(crate) fn mutate_guarded(
        &self,
        mutation: &PersonalMutation,
        check_origin: impl FnOnce(Option<&PersonalValue>) -> Result<()>,
        admit: impl Fn() -> Result<()>,
        select: impl FnMut(&mut dyn FnMut() -> Result<()>) -> Result<()>,
    ) -> Result<PersonalSnapshot> {
        self.check(&admit)?;
        let catalog = self.catalog()?;
        let _lease = self.lease()?;
        let old = self.read(true)?;
        check_origin(
            old.record_origin(mutation.record_id)
                .or(mutation.value.as_ref()),
        )?;
        for value in old
            .record_origin(mutation.record_id)
            .into_iter()
            .chain(mutation.value.as_ref())
        {
            if is_activity_record(mutation.record_id, value)? {
                return Err(refused());
            }
        }
        if let Some(value) = &mutation.value {
            self.value(value, &catalog)?;
        }
        let candidate = old.successor(mutation)?;
        self.publish_guarded(&old, &candidate, &admit, true, select)?;
        Ok(candidate)
    }

    /// The caller qualifies the exact authenticated record family and source
    /// while the selected base and pending candidate remain held.
    pub(crate) fn recover_guarded_mutation(
        &self,
        expected: Option<&PersonalMutation>,
        check_origin: impl FnOnce(&PersonalValue) -> Result<()>,
        admit: impl Fn() -> Result<()>,
        select: impl FnMut(&mut dyn FnMut() -> Result<()>) -> Result<()>,
    ) -> Result<Option<(Id, Id)>> {
        self.check(&admit)?;
        let _lease = self.lease()?;
        let Some((old, candidate, mutation)) = self.pending_mutation()? else {
            let mut receipt = None;
            if let Some(expected) = expected {
                let selected = self.read(false)?;
                if let Some(revision) = selected.matching_mutation_revision(expected)? {
                    check_origin(mutation_origin(&selected, expected)?)?;
                    self.check(&admit)?;
                    sync_selected(self.key.root())?;
                    receipt = Some((expected.record_id, revision));
                }
            }
            self.check(&admit)?;
            return Ok(receipt);
        };
        if expected.is_some_and(|expected| *expected != mutation) {
            return Err(WalletError::PersistenceUncertain);
        }
        check_origin(mutation_origin(&old, &mutation)?)?;
        let revision = candidate.mutation_revision(mutation.request_id)?;
        self.publish_guarded(&old, &candidate, &admit, false, select)?;
        Ok(Some((mutation.record_id, revision)))
    }

    pub(crate) fn pending_contact_mutation(&self, admit: impl Fn() -> Result<()>) -> Result<bool> {
        self.check(&admit)?;
        let _lease = self.lease()?;
        let pending = match self.pending_mutation()? {
            Some((old, _, mutation)) => matches!(
                mutation_origin(&old, &mutation)?,
                PersonalValue::Contact { .. }
            ),
            None => false,
        };
        self.check(&admit)?;
        Ok(pending)
    }

    fn pending_mutation(
        &self,
    ) -> Result<Option<(PersonalSnapshot, PersonalSnapshot, PersonalMutation)>> {
        let Some(candidate) = self.pending()? else {
            return Ok(None);
        };
        let old = self.read(true)?;
        let mutation = old.retained_mutation(&candidate, None)?;
        Ok(Some((old, candidate, mutation)))
    }
    /// Lock Catalog and setup before taking the checked Activity session and
    /// network selection in the caller. A captured sync store uses a separate
    /// lifecycle path and cannot enter this managed native writer.
    pub(crate) fn prepare_activity_write(
        &self,
        source: &ActivityPersonalSource<'_>,
        operation: Id,
        record_id: Id,
        mutation: impl FnOnce(&PersonalAccount) -> PersonalMutation,
        current: impl Fn() -> Result<()>,
    ) -> Result<ActivityPersonalWrite<'_>> {
        self.prepare_activity_change(
            source,
            operation,
            record_id,
            |account, _| Ok(Some(mutation(account))),
            current,
        )?
        .ok_or(WalletError::RecoveryGuarded)
    }

    pub(crate) fn prepare_activity_recovery(
        &self,
        source: &ActivityPersonalSource<'_>,
        operation: Id,
        record_id: Id,
        current: impl Fn() -> Result<()>,
    ) -> Result<Option<ActivityPersonalWrite<'_>>> {
        self.prepare_activity_change(
            source,
            operation,
            record_id,
            |_, old| {
                self.pending()?
                    .map(|candidate| old.retained_successor(&candidate, record_id))
                    .transpose()
            },
            current,
        )
    }

    fn prepare_activity_change(
        &self,
        source: &ActivityPersonalSource<'_>,
        operation: Id,
        record_id: Id,
        mutation: impl FnOnce(&PersonalAccount, &PersonalSnapshot) -> Result<Option<PersonalMutation>>,
        current: impl Fn() -> Result<()>,
    ) -> Result<Option<ActivityPersonalWrite<'_>>> {
        if self.sync_lifecycle.is_some() || self.captured.is_some() {
            return Err(refused());
        }
        self.check(&current)?;
        let catalog = self.catalog()?;
        let lease = self.lease()?;
        let account = self.activity_account(source, &catalog)?;
        if record_id
            != activity_record_id(source.scope, source.allocation, &source.identity, operation)
        {
            return Err(refused());
        }
        let old = self.read(true)?;
        if old.record_origin(record_id).is_some_and(|value| {
            !matches!(value, PersonalValue::Annotation { account: candidate, operation: original, .. }
                if *candidate == account && *original == operation)
        }) {
            return Err(refused());
        }
        let Some(mutation) = mutation(&account, &old)? else {
            self.check(&current)?;
            return Ok(None);
        };
        if mutation.record_id != record_id || mutation.value.as_ref().is_some_and(|value| {
            !matches!(value, PersonalValue::Annotation { account: candidate, operation: original, .. }
                if *candidate == account && *original == operation)
        }) {
            return Err(refused());
        }
        let candidate = old.successor(&mutation)?;
        let revision = candidate.mutation_revision(mutation.request_id)?;
        self.check(&current)?;
        Ok(Some(ActivityPersonalWrite {
            store: self,
            lease,
            _catalog: catalog,
            account,
            old,
            candidate,
            revision,
        }))
    }
    pub(crate) fn apply(
        &self,
        snapshot: &PersonalSnapshot,
        admit: impl Fn() -> Result<()>,
    ) -> Result<PersonalSnapshot> {
        self.check(&admit)?;
        snapshot.validate(self.scope)?;
        let catalog = self.catalog()?;
        let _lease = self.lease()?;
        let old = self.read(true)?;
        old.accepts(snapshot)?;
        for value in snapshot.values() {
            self.value(value, &catalog)?;
        }
        self.publish(&old, snapshot, &admit)?;
        Ok(snapshot.clone())
    }
    /// Network merge remains distinct from strict backup snapshot application.
    pub(crate) fn prepare_merge(
        &self,
        incoming: &PersonalSnapshot,
        bundle: Id,
        digest: Id,
        admit: impl Fn() -> Result<()>,
    ) -> Result<(PersonalSnapshot, PersonalSnapshot)> {
        self.check(&admit)?;
        let catalog = self.catalog()?;
        let _lease = self.lease()?;
        let old = self.read(true)?;
        let candidate = old.merge_sync(incoming, bundle, digest)?;
        for value in candidate.values() {
            self.value(value, &catalog)?;
        }
        if self.pending()?.is_some_and(|pending| pending != candidate) {
            return Err(WalletError::PersistenceUncertain);
        }
        self.check(&admit)?;
        Ok((old, candidate))
    }
    /// Recheck the exact preview cut under the same lock as final selection.
    pub(crate) fn select_merge(
        &self,
        expected: &PersonalSnapshot,
        candidate: &PersonalSnapshot,
        admit: impl Fn() -> Result<()>,
    ) -> Result<PersonalSnapshot> {
        self.check(&admit)?;
        candidate.validate(self.scope)?;
        let catalog = self.catalog()?;
        let _lease = self.lease()?;
        let old = self.read(true)?;
        if old != *expected && old != *candidate {
            return Err(WalletError::PersonalConflict);
        }
        for value in candidate.values() {
            self.value(value, &catalog)?;
        }
        self.publish(&old, candidate, &admit)?;
        Ok(candidate.clone())
    }
    pub(crate) fn resolve(
        &self,
        resolution: &PersonalResolution,
        admit: impl Fn() -> Result<()>,
    ) -> Result<PersonalSnapshot> {
        self.check(&admit)?;
        let catalog = self.catalog()?;
        let _lease = self.lease()?;
        let old = self.read(true)?;
        let candidate = old.resolve(resolution)?;
        for value in candidate.values() {
            self.value(value, &catalog)?;
        }
        self.publish(&old, &candidate, &admit)?;
        Ok(candidate)
    }
    fn export_path(&self, bundle: Id) -> Result<PathBuf> {
        if bundle == [0; 32] {
            return Err(refused());
        }
        Ok(self
            .key
            .root()
            .join("personal-sync-exports-v1")
            .join(hex::encode(bundle)))
    }
    pub(crate) fn retained_export(&self, bundle: Id) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.check(&|| Ok(()))?;
        let _lease = self.lease()?;
        let old = self.read(true)?;
        let pending = self.pending()?;
        let known = old
            .bundle_digest(bundle)
            .or_else(|| pending.as_ref().and_then(|p| p.bundle_digest(bundle)));
        let path = self.export_path(bundle)?;
        if absent(path.parent().ok_or_else(refused)?)? || absent(&path)? {
            // The selected/pending fact is not permission to recreate a missing
            // original under a fresh nonce, including after reply loss.
            if known.is_some() {
                return Err(WalletError::PersistenceUncertain);
            }
            return Ok(None);
        }
        setup::private_directory(path.parent().ok_or_else(refused)?)?;
        let bytes = files::read(&path, crate::personal_sync::MAX_CARRIER_BYTES)?;
        let digest: Id = Sha256::digest(&bytes).into();
        if known.is_some_and(|known| known != digest) {
            return Err(WalletError::PersonalConflict);
        }
        self.check(&|| Ok(()))?;
        Ok(Some(bytes))
    }
    pub(crate) fn retain_export(
        &self,
        bundle: Id,
        bytes: &[u8],
        admit: impl Fn() -> Result<()>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.check(&admit)?;
        if bytes.len() > crate::personal_sync::MAX_CARRIER_BYTES {
            return Err(WalletError::Limit);
        }
        let _lease = self.lease()?;
        let old = self.read(true)?;
        let digest: Id = Sha256::digest(bytes).into();
        let candidate = old.merge_sync(&old.sync_projection()?, bundle, digest)?;
        if self.pending()?.is_some_and(|pending| pending != candidate) {
            return Err(WalletError::PersistenceUncertain);
        }
        let path = self.export_path(bundle)?;
        let parent = path.parent().ok_or_else(refused)?;
        if absent(parent)? {
            if old.bundle_digest(bundle).is_some() {
                return Err(WalletError::PersistenceUncertain);
            }
            setup::new_directory(parent)?;
        }
        setup::private_directory(parent)?;
        if !absent(&path)? {
            let saved = files::read(&path, crate::personal_sync::MAX_CARRIER_BYTES)?;
            if saved.as_slice() != bytes {
                return Err(WalletError::PersonalConflict);
            }
        } else {
            if old.bundle_digest(bundle).is_some() {
                return Err(WalletError::PersistenceUncertain);
            }
            // Finite retained originals; the shared selected bundle-fact bound
            // also covers imports. No admitted uncertain original is evicted.
            let mut count = 0usize;
            for entry in fs::read_dir(parent).map_err(|_| WalletError::Io)? {
                let entry = entry.map_err(|_| WalletError::Io)?;
                count += 1;
                if count >= 128 {
                    return Err(WalletError::Limit);
                }
                let name = entry.file_name();
                let name = name.to_str().ok_or_else(refused)?;
                if name.len() != 64 || hex::decode(name).map_err(|_| refused())?.len() != 32 {
                    return Err(refused());
                }
            }
            self.check(&admit)?;
            files::publish_new(&path, bytes)?;
        }
        let saved = files::read(&path, crate::personal_sync::MAX_CARRIER_BYTES)?;
        if saved.as_slice() != bytes {
            return Err(WalletError::PersistenceUncertain);
        }
        // Original bytes precede one authenticated candidate/selection. A
        // retained file without its receipt can only reconcile those bytes.
        self.publish(&old, &candidate, &admit)?;
        self.check(&admit)?;
        Ok(saved)
    }
    fn publish(
        &self,
        old: &PersonalSnapshot,
        candidate: &PersonalSnapshot,
        admit: &impl Fn() -> Result<()>,
    ) -> Result<()> {
        self.publish_guarded(old, candidate, admit, true, |select| select())
    }

    fn publish_guarded(
        &self,
        old: &PersonalSnapshot,
        candidate: &PersonalSnapshot,
        admit: &impl Fn() -> Result<()>,
        stage_if_missing: bool,
        mut admit_selection: impl FnMut(&mut dyn FnMut() -> Result<()>) -> Result<()>,
    ) -> Result<()> {
        self.check(admit)?;
        let path = self.key.root().join(SELECTED);
        let stage = self.key.root().join(CANDIDATE);
        let bytes = Zeroizing::new(candidate.canonical_bytes()?);
        if !absent(&stage)? {
            let raw = files::read(&stage, MAX_SNAPSHOT_BYTES + OVERHEAD)?;
            let pending = self
                .key
                .open(
                    &path,
                    RecordPurpose::PersonalRecords,
                    &raw,
                    MAX_SNAPSHOT_BYTES,
                )
                .map_err(|_| refused())?;
            if pending.as_slice() != bytes.as_slice() {
                return Err(WalletError::PersistenceUncertain);
            }
        } else if !stage_if_missing {
            return Err(WalletError::PersistenceUncertain);
        } else if old != candidate {
            let encrypted = self
                .key
                .seal(
                    &path,
                    RecordPurpose::PersonalRecords,
                    &bytes,
                    MAX_SNAPSHOT_BYTES,
                )
                .map_err(|_| refused())?;
            setup::write_new(&stage, &encrypted)?;
        }
        #[cfg(test)]
        if FAIL_AFTER_CANDIDATE.with(|f| f.replace(false)) {
            return Err(WalletError::PersistenceUncertain);
        }
        // Current revocation/configuration is checked after candidate durability
        // and immediately before the single atomic selection.
        self.check(admit)?;
        let mut select = || -> Result<()> {
            // The lifecycle publication lock spans the last CURRENT sample and
            // the actual atomic selection; Lock cannot win in the gap.
            if self.read(true)? != *old {
                return Err(WalletError::PersonalConflict);
            }
            let staged = !absent(&stage)?;
            if staged {
                files::read(&stage, MAX_SNAPSHOT_BYTES + OVERHEAD)?;
                OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(&stage)
                    .and_then(|f| f.sync_all())
                    .map_err(|_| WalletError::Io)?;
            }
            admit_selection(&mut || {
                if staged {
                    fs::rename(&stage, &path).map_err(|_| WalletError::PersistenceUncertain)?;
                }
                Ok(())
            })?;
            sync_selected(self.key.root()).map_err(|_| WalletError::PersistenceUncertain)
        };
        if let Some(life) = &self.sync_lifecycle {
            life.publish(&mut select)?;
        } else {
            select()?;
        }
        #[cfg(test)]
        if FAIL_AFTER_SELECTION.with(|f| f.replace(false)) {
            return Err(WalletError::PersistenceUncertain);
        }
        if self.read(false)? != *candidate {
            return Err(WalletError::PersistenceUncertain);
        }
        self.check(admit)
    }
}
#[cfg(test)]
thread_local! {
    static FAIL_AFTER_CANDIDATE: std::cell::Cell<bool> = const {std::cell::Cell::new(false)};
    static FAIL_AFTER_SELECTION: std::cell::Cell<bool> = const {std::cell::Cell::new(false)};
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::personal_records::PersonalValue;
    fn credential() -> Credential<'static> {
        Credential::Password {
            slot: [1; 16],
            password: b"s02-disposable",
        }
    }

    #[test]
    fn guarded_contact_recovery_reopens_exact_candidate_and_preserves_successor() {
        use crate::{native_session::NativeWallet, personal_records::ContactProvenance};

        let root = std::env::temp_dir().join(format!(
            "cec-personal-contact-{}-{}",
            std::process::id(),
            hex::encode(random().unwrap())
        ));
        crate::secret_store::create_private_dir(&root).unwrap();
        let directory = root.join("custody");
        let vault = [8; 32];
        let mut custody = ProtectedSetup::create(
            &directory,
            vault,
            Protection::Password {
                slot: [1; 16],
                password: b"s02-disposable",
            },
            [9; 32],
            [3; 32],
            "initial",
        )
        .unwrap();
        custody.allocate_initial_catalog(credential()).unwrap();
        drop(custody);
        let open = || {
            let (mut wallet, session) = NativeWallet::begin_open(&directory, vault)
                .unwrap()
                .open_methods(credential())
                .unwrap();
            let records = wallet
                .open_personal_records(&session, credential())
                .unwrap();
            (wallet, session, records)
        };
        let (wallet, session, records) = open();
        let destination = [1; 32];
        let original = PersonalMutation {
            request_id: [11; 32],
            record_id: [12; 32],
            expected_parent: None,
            value: Some(PersonalValue::Contact {
                name: "Saved recipient".into(),
                recipient: destination,
                identity: ImportedIdentity {
                    owner: destination,
                    network: [2; 32],
                    configuration: [3; 32],
                    profile: [4; 32],
                    genesis: [5; 32],
                },
                provenance: ContactProvenance::UserEntered,
                additional_destinations: vec![],
                favorite: false,
                private_note: String::new(),
            }),
        };
        let selected = fs::read(directory.join(SELECTED)).unwrap();
        assert!(
            wallet
                .recover_contact_mutation_guarded(&session, &records, Some(&original), |_| {
                    panic!("confirmed absence must never invoke a selection guard")
                })
                .unwrap()
                .is_none()
        );
        assert!(!directory.join(CANDIDATE).exists());
        assert_eq!(fs::read(directory.join(SELECTED)).unwrap(), selected);
        let refused = wallet.mutate_personal_records_guarded(&session, &records, &original, |_| {
            assert!(directory.join(CANDIDATE).is_file());
            assert_eq!(fs::read(directory.join(SELECTED)).unwrap(), selected);
            Err(WalletError::RecoveryGuarded)
        });
        assert!(matches!(refused, Err(WalletError::RecoveryGuarded)));
        let retained = fs::read(directory.join(CANDIDATE)).unwrap();
        drop((wallet, session, records));

        let (wallet, session, records) = open();
        assert!(wallet.pending_contact_mutation(&session, &records).unwrap());
        let (foreign, foreign_session, foreign_records) = open();
        assert!(matches!(
            wallet.recover_contact_mutation_guarded(
                &foreign_session,
                &foreign_records,
                None,
                |select| { select() }
            ),
            Err(WalletError::RecoveryGuarded)
        ));
        drop((foreign, foreign_session, foreign_records));
        assert_eq!(fs::read(directory.join(CANDIDATE)).unwrap(), retained);
        let receipt = wallet
            .recover_contact_mutation_guarded(&session, &records, None, |select| select())
            .unwrap()
            .unwrap();
        assert_eq!(receipt.record_id, original.record_id);
        assert_eq!(fs::read(directory.join(SELECTED)).unwrap(), retained);
        let selected_destination = wallet
            .selected_contact_destination(
                &session,
                &records,
                receipt.record_id,
                receipt.revision,
                0,
            )
            .unwrap();
        assert_eq!(selected_destination.recipient, destination);
        assert!(!wallet.pending_contact_mutation(&session, &records).unwrap());

        let mut successor = original.clone();
        successor.request_id = [13; 32];
        successor.expected_parent = Some(receipt.revision);
        let Some(PersonalValue::Contact { favorite, .. }) = &mut successor.value else {
            unreachable!()
        };
        *favorite = true;
        assert!(matches!(
            wallet.mutate_personal_records_guarded(&session, &records, &successor, |_| {
                Err(WalletError::RecoveryGuarded)
            }),
            Err(WalletError::RecoveryGuarded)
        ));
        let newer = wallet
            .recover_contact_mutation_guarded(&session, &records, Some(&successor), |select| {
                select()
            })
            .unwrap()
            .unwrap();
        assert_ne!(newer.revision, receipt.revision);
        let replay = wallet
            .recover_contact_mutation_guarded(&session, &records, Some(&original), |_| {
                panic!("selected receipt read must never invoke a selection guard")
            })
            .unwrap()
            .unwrap();
        assert!(replay == receipt);
        assert!(matches!(
            wallet.selected_contact_destination(
                &session,
                &records,
                receipt.record_id,
                receipt.revision,
                0
            ),
            Err(WalletError::PersonalConflict)
        ));
        assert_eq!(
            wallet
                .search_contacts(&session, &records, "saved", true, 1)
                .unwrap()[0]
                .revision,
            newer.revision
        );

        let unrelated = PersonalMutation {
            request_id: [14; 32],
            record_id: [15; 32],
            expected_parent: None,
            value: Some(PersonalValue::Category {
                name: "unrelated".into(),
            }),
        };
        assert!(
            wallet
                .mutate_personal_records_guarded(&session, &records, &unrelated, |_| Err(
                    WalletError::RecoveryGuarded
                ))
                .is_err()
        );
        let retained = fs::read(directory.join(CANDIDATE)).unwrap();
        assert!(!wallet.pending_contact_mutation(&session, &records).unwrap());
        assert!(matches!(
            wallet.recover_contact_mutation_guarded(&session, &records, None, |select| select()),
            Err(WalletError::UnknownOperation)
        ));
        assert!(matches!(
            wallet.recover_contact_mutation_guarded(&session, &records, Some(&original), |_| {
                panic!("an unrelated pending candidate has its own recovery")
            }),
            Err(WalletError::PersistenceUncertain)
        ));
        assert_eq!(fs::read(directory.join(CANDIDATE)).unwrap(), retained);
        drop((wallet, session, records));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn native_reopens_only_the_exact_personal_initialization_candidate() {
        use crate::native_session::NativeWallet;
        let root = std::env::temp_dir().join(format!(
            "cec-personal-init-{}-{}",
            std::process::id(),
            hex::encode(random().unwrap())
        ));
        crate::secret_store::create_private_dir(&root).unwrap();
        let directory = root.join("custody");
        let mut custody = ProtectedSetup::create(
            &directory,
            [8; 32],
            Protection::Password {
                slot: [1; 16],
                password: b"s02-disposable",
            },
            [9; 32],
            [3; 32],
            "initial",
        )
        .unwrap();
        custody.allocate_initial_catalog(credential()).unwrap();
        drop(custody);
        assert!(
            NativeWallet::begin_open(&directory, [8; 32])
                .unwrap()
                .resume_personal_records(credential())
                .is_err()
        );
        assert!(!directory.join(SELECTED).exists());
        let (mut wallet, session) = NativeWallet::begin_open(&directory, [8; 32])
            .unwrap()
            .open_methods(credential())
            .unwrap();
        vault::fail_next_selection();
        assert!(
            wallet
                .open_personal_records(&session, credential())
                .is_err()
        );
        let candidate_path = directory.join(VAULT_DIRECTORY).join("CANDIDATE");
        let original = fs::read(&candidate_path).unwrap();
        drop(wallet);
        assert!(
            NativeWallet::begin_open(&directory, [8; 32])
                .unwrap()
                .open_methods(credential())
                .is_err()
        );
        assert_eq!(fs::read(&candidate_path).unwrap(), original);
        let (mut wallet, session) = NativeWallet::begin_open(&directory, [8; 32])
            .unwrap()
            .resume_personal_records(credential())
            .unwrap();
        let records = wallet
            .open_personal_records(&session, credential())
            .unwrap();
        assert_eq!(
            wallet
                .personal_records(&session, &records)
                .unwrap()
                .summary
                .generation,
            0
        );
        assert!(!candidate_path.exists());
        drop(records);
        drop(wallet);
        // A different pending credential mutation cannot use metadata recovery
        // to select or reset its original retained candidate.
        let mut custody = ProtectedSetup::open(&directory, [8; 32], credential()).unwrap();
        let generation = custody.generation();
        vault::fail_next_selection();
        assert!(
            custody
                .change_method(
                    [88; 32],
                    generation,
                    credential(),
                    MethodChange::AddPassword {
                        slot: [2; 16],
                        password: b"unrelated retained change"
                    }
                )
                .is_err()
        );
        let unrelated = fs::read(&candidate_path).unwrap();
        drop(custody);
        assert!(
            NativeWallet::begin_open(&directory, [8; 32])
                .unwrap()
                .resume_personal_records(credential())
                .is_err()
        );
        assert_eq!(fs::read(&candidate_path).unwrap(), unrelated);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn sync_merge_reconciles_exact_retained_candidate_after_reopen() {
        let root = std::env::temp_dir().join(format!(
            "cec-sync-candidate-{}-{}",
            std::process::id(),
            hex::encode(random().unwrap())
        ));
        crate::secret_store::create_private_dir(&root).unwrap();
        let directory = root.join("custody");
        let mut custody = ProtectedSetup::create(
            &directory,
            [8; 32],
            Protection::Password {
                slot: [1; 16],
                password: b"s02-disposable",
            },
            [9; 32],
            [3; 32],
            "initial",
        )
        .unwrap();
        custody.allocate_initial_catalog(credential()).unwrap();
        let store = custody.open_personal_records(credential()).unwrap();
        let common = store
            .mutate(
                &PersonalMutation {
                    request_id: [41; 32],
                    record_id: [42; 32],
                    expected_parent: None,
                    value: Some(PersonalValue::Note {
                        account: None,
                        text: "local".into(),
                        categories: vec![],
                    }),
                },
                || Ok(()),
            )
            .unwrap();
        let incoming = common
            .successor(&PersonalMutation {
                request_id: [43; 32],
                record_id: [44; 32],
                expected_parent: None,
                value: Some(PersonalValue::Category {
                    name: "remote".into(),
                }),
            })
            .unwrap()
            .sync_projection()
            .unwrap();
        let (base, candidate) = store
            .prepare_merge(&incoming, [45; 32], [46; 32], || Ok(()))
            .unwrap();
        let selected = fs::read(directory.join(SELECTED)).unwrap();
        FAIL_AFTER_CANDIDATE.with(|f| f.set(true));
        assert!(matches!(
            store.select_merge(&base, &candidate, || Ok(())),
            Err(WalletError::PersistenceUncertain)
        ));
        let retained = fs::read(directory.join(CANDIDATE)).unwrap();
        assert_eq!(fs::read(directory.join(SELECTED)).unwrap(), selected);
        assert!(store.snapshot(|| Ok(())).is_err());
        assert!(
            store
                .prepare_merge(&incoming, [47; 32], [46; 32], || Ok(()))
                .is_err()
        );
        assert_eq!(fs::read(directory.join(CANDIDATE)).unwrap(), retained);
        drop(store);
        drop(custody);
        let mut custody =
            ProtectedSetup::open_personal_records_custody(&directory, [8; 32], credential())
                .unwrap();
        let store = custody.open_personal_records(credential()).unwrap();
        store.validate_open(&|| Ok(())).unwrap();
        let (base, retry) = store
            .prepare_merge(&incoming, [45; 32], [46; 32], || Ok(()))
            .unwrap();
        assert_eq!(retry, candidate);
        let merged = store.select_merge(&base, &retry, || Ok(())).unwrap();
        assert_eq!(merged.summary().live_records, 2);
        assert_eq!(fs::read(directory.join(SELECTED)).unwrap(), retained);
        let (base, duplicate) = store
            .prepare_merge(&incoming, [45; 32], [46; 32], || Ok(()))
            .unwrap();
        assert_eq!(base, duplicate);
        store.select_merge(&base, &duplicate, || Ok(())).unwrap();
        assert_eq!(fs::read(directory.join(SELECTED)).unwrap(), retained);
        assert!(
            store
                .prepare_merge(&incoming, [45; 32], [48; 32], || Ok(()))
                .is_err()
        );
        assert_eq!(fs::read(directory.join(SELECTED)).unwrap(), retained);
        // Export originals and their receipt share the same atomic snapshot.
        let raw = store
            .key
            .seal(
                &directory.join("private-component-carrier"),
                RecordPurpose::RecoveryArtifact,
                b"retained component bytes",
                1024,
            )
            .unwrap();
        FAIL_AFTER_CANDIDATE.with(|f| f.set(true));
        assert!(store.retain_export([49; 32], &raw, || Ok(())).is_err());
        assert_eq!(
            store.retained_export([49; 32]).unwrap().unwrap().as_slice(),
            raw.as_slice()
        );
        let pending = fs::read(directory.join(CANDIDATE)).unwrap();
        let exact = store.retain_export([49; 32], &raw, || Ok(())).unwrap();
        assert_eq!(exact.as_slice(), raw.as_slice());
        assert_eq!(fs::read(directory.join(SELECTED)).unwrap(), pending);
        assert_eq!(
            store
                .retain_export([49; 32], &raw, || Ok(()))
                .unwrap()
                .as_slice(),
            raw.as_slice()
        );
        fs::remove_file(store.export_path([49; 32]).unwrap()).unwrap();
        assert!(matches!(
            store.retained_export([49; 32]),
            Err(WalletError::PersistenceUncertain)
        ));
        assert!(matches!(
            store.retain_export([49; 32], &raw, || Ok(())),
            Err(WalletError::PersistenceUncertain)
        ));
        assert_eq!(fs::read(directory.join(SELECTED)).unwrap(), pending);
        drop(store);
        drop(custody);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn protected_store_reconciles_exact_candidates_and_never_resets_missing_state() {
        let root = std::env::temp_dir().join(format!(
            "cec-personal-{}-{}",
            std::process::id(),
            hex::encode(random().unwrap())
        ));
        crate::secret_store::create_private_dir(&root).unwrap();
        let directory = root.join("custody");
        let mut custody = ProtectedSetup::create(
            &directory,
            [8; 32],
            Protection::Password {
                slot: [1; 16],
                password: b"s02-disposable",
            },
            [9; 32],
            [3; 32],
            "initial",
        )
        .unwrap();
        assert_eq!(custody.personal_snapshot().unwrap().summary().generation, 0);
        custody.allocate_initial_catalog(credential()).unwrap();
        let store = custody.open_personal_records(credential()).unwrap();
        let request = PersonalMutation {
            request_id: [21; 32],
            record_id: [22; 32],
            expected_parent: None,
            value: Some(PersonalValue::Note {
                account: None,
                text: "private-s02-persistence-marker".into(),
                categories: vec![],
            }),
        };
        FAIL_AFTER_CANDIDATE.with(|f| f.set(true));
        assert!(matches!(
            store.mutate(&request, || Ok(())),
            Err(WalletError::PersistenceUncertain)
        ));
        let pending = fs::read(directory.join(CANDIDATE)).unwrap();
        assert!(store.snapshot(|| Ok(())).is_err());
        let changed = PersonalMutation {
            request_id: [23; 32],
            ..request.clone()
        };
        assert!(store.mutate(&changed, || Ok(())).is_err());
        assert_eq!(fs::read(directory.join(CANDIDATE)).unwrap(), pending);
        drop(store);
        drop(custody);
        let mut custody =
            ProtectedSetup::open_personal_records_custody(&directory, [8; 32], credential())
                .unwrap();
        let store = custody.open_personal_records(credential()).unwrap();
        let old = store.read(true).unwrap();
        let candidate = store.pending().unwrap().unwrap();
        assert!(matches!(
            old.retained_successor(&candidate, [99; 32]),
            Err(WalletError::UnknownOperation)
        ));
        assert_eq!(fs::read(directory.join(CANDIDATE)).unwrap(), pending);
        let recovered = old
            .retained_successor(&candidate, request.record_id)
            .unwrap();
        assert!(recovered == request);
        let first = store.mutate(&recovered, || Ok(())).unwrap();
        assert_eq!(fs::read(directory.join(SELECTED)).unwrap(), pending);
        assert_eq!(first, store.mutate(&request, || Ok(())).unwrap());
        let mut deletion = PersonalMutation {
            request_id: [24; 32],
            record_id: request.record_id,
            expected_parent: Some(first.records()[0].revision),
            value: None,
        };
        FAIL_AFTER_SELECTION.with(|f| f.set(true));
        assert!(store.mutate(&deletion, || Ok(())).is_err());
        let tombstone = store.mutate(&deletion, || Ok(())).unwrap();
        assert_eq!(tombstone.summary().tombstones, 1);
        assert!(store.apply(&first, || Ok(())).is_err());
        deletion.request_id = [25; 32];
        deletion.expected_parent = Some(tombstone.records()[0].revision);
        deletion.value = request.value.clone();
        assert!(store.mutate(&deletion, || Ok(())).is_err());
        // Revocation after candidate durability denies late selection and keeps
        // exact original intent available for a subsequent authorized retry.
        let after = PersonalMutation {
            request_id: [26; 32],
            record_id: [27; 32],
            expected_parent: None,
            value: request.value.clone(),
        };
        let calls = std::cell::Cell::new(0);
        assert!(
            store
                .mutate(&after, || {
                    let n = calls.get() + 1;
                    calls.set(n);
                    if n >= 3 {
                        Err(WalletError::RecoveryGuarded)
                    } else {
                        Ok(())
                    }
                })
                .is_err()
        );
        assert!(directory.join(CANDIDATE).exists());
        store.mutate(&after, || Ok(())).unwrap();
        let persisted = fs::read(directory.join(SELECTED)).unwrap();
        assert!(
            !persisted
                .windows(b"private-s02-persistence-marker".len())
                .any(|w| w == b"private-s02-persistence-marker")
        );
        let path = directory.join(SELECTED);
        let mut tampered = persisted.clone();
        *tampered.last_mut().unwrap() ^= 1;
        fs::write(&path, &tampered).unwrap();
        assert!(store.snapshot(|| Ok(())).is_err());
        fs::write(&path, &persisted).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(store.snapshot(|| Ok(())).is_err());
        assert!(custody.personal_snapshot().is_err());
        assert!(custody.open_personal_records(credential()).is_err());
        assert!(!path.exists());
        drop(store);
        drop(custody);
        fs::remove_dir_all(root).unwrap();
    }
}
