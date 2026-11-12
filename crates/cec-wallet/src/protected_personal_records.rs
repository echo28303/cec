//! Original-master custody for local private metadata. Lock order remains
//! Catalog -> setup. Candidate ciphertext is retained before final admission;
//! an interruption reconciles only those exact original snapshot bytes.
use super::*;
use crate::personal_records::{
    MAX_SNAPSHOT_BYTES, PersonalAccount, PersonalMutation, PersonalSnapshot, PersonalValue,
};
use crate::protected_records::{OVERHEAD, RecordPurpose, SelectedRecordKey};
use crate::wallet_recovery_package::files;
use std::sync::Arc;

const SELECTED: &str = "personal-records-v1";
const CANDIDATE: &str = "personal-records-v1-candidate";

/// Native-issued master-metadata capability. No key, source path, root or raw
/// package serialization is exposed. Every call reopens authenticated files.
pub struct PersonalStore {
    key: SelectedRecordKey,
    scope: Scope,
    catalog_key: Zeroizing<Id>,
    catalog_floor: Option<Expectation>,
    derived: Vec<(Receipt, cec_wallet_catalog::ImportedIdentity)>,
    configuration: Arc<dyn Fn() -> bool + Send + Sync>,
}
impl std::fmt::Debug for PersonalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PersonalStore([REDACTED])")
    }
}
fn refused() -> WalletError {
    WalletError::RecoveryGuarded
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
        })
    }
}
impl PersonalStore {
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
    fn catalog(&self) -> Result<Catalog> {
        Catalog::open(
            &self.key.root().join("catalog"),
            StorageKey::from_bytes(*self.catalog_key),
            self.scope,
            self.catalog_floor.as_ref(),
        )
        .map_err(catalog_error)
    }
    fn account(&self, account: &PersonalAccount, catalog: &Catalog) -> Result<()> {
        account.validate(self.scope)?;
        match account {
            PersonalAccount::Derived {
                allocation,
                identity,
            } => {
                if catalog
                    .lookup_request(allocation.command.request_id)
                    .map_err(catalog_error)?
                    != Some(allocation)
                    || !self
                        .derived
                        .iter()
                        .any(|known| known.0 == *allocation && known.1 == *identity)
                {
                    return Err(refused());
                }
                let row = catalog
                    .accounts()
                    .map_err(catalog_error)?
                    .iter()
                    .find(|row| row.path == allocation.path)
                    .ok_or_else(refused)?;
                let backend = row.backend.as_ref().ok_or_else(refused)?;
                if backend.genesis != identity.genesis
                    || backend.configuration != identity.configuration
                    || backend.profile != identity.profile
                {
                    return Err(refused());
                }
            }
            PersonalAccount::Imported { receipt } => {
                if catalog
                    .lookup_import_request(receipt.command.request_id)
                    .map_err(catalog_error)?
                    != Some(receipt)
                {
                    return Err(refused());
                }
            }
        }
        Ok(())
    }
    fn value(&self, value: &PersonalValue, catalog: &Catalog) -> Result<()> {
        value.validate(self.scope)?;
        match value {
            PersonalValue::Annotation { account, .. } | PersonalValue::Template { account, .. } => {
                self.account(account, catalog)
            }
            PersonalValue::Note {
                account: Some(account),
                ..
            } => self.account(account, catalog),
            _ => Ok(()),
        }
    }
    pub(crate) fn mutate(
        &self,
        mutation: &PersonalMutation,
        admit: impl Fn() -> Result<()>,
    ) -> Result<PersonalSnapshot> {
        self.check(&admit)?;
        let catalog = self.catalog()?;
        let _lease = self.lease()?;
        let old = self.read(true)?;
        if let Some(value) = &mutation.value {
            self.value(value, &catalog)?;
        }
        let candidate = old.successor(mutation)?;
        self.publish(&old, &candidate, &admit)?;
        Ok(candidate)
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
    fn publish(
        &self,
        old: &PersonalSnapshot,
        candidate: &PersonalSnapshot,
        admit: &impl Fn() -> Result<()>,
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
        if !absent(&stage)? {
            files::read(&stage, MAX_SNAPSHOT_BYTES + OVERHEAD)?;
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&stage)
                .and_then(|f| f.sync_all())
                .map_err(|_| WalletError::Io)?;
            fs::rename(&stage, &path).map_err(|_| WalletError::PersistenceUncertain)?;
        }
        sync_selected(self.key.root()).map_err(|_| WalletError::PersistenceUncertain)?;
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
        let first = store.mutate(&request, || Ok(())).unwrap();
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
