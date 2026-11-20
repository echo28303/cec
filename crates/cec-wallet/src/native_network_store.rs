//! Bounded local S11 view records. The selector owns the private draft schema;
//! this adapter owns authenticated custody, exact-original CAS and durability.
//! No personal-record synchronization or financial actor is involved.
use super::*;
use crate::protected_records::{OVERHEAD, RecordPurpose, SelectedRecordKey};
use crate::wallet_recovery_package::files;
use std::{os::fd::AsRawFd, os::unix::fs::MetadataExt, sync::Arc};

const SELECTED: &str = "network-view-v1";
const CANDIDATE: &str = "network-view-v1-candidate";
const LOCK: &str = "network-view-v1-lock";
/// Includes the canonical envelope, base64 body and finite mutation history.
pub(crate) const MAX_ENCODED_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_BODY_BYTES: usize = 768 * 1024;
pub(crate) const MAX_OPERATIONS: usize = 256;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Operation {
    id: Id,
    intent: Id,
    request: Id,
    parent: Id,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NetworkSnapshot {
    version: u8,
    scope: Scope,
    initial: Id,
    revision: u64,
    parent: Option<Id>,
    operations: Vec<Operation>,
    #[serde(with = "body_codec")]
    body: Vec<u8>,
}
mod body_codec {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Deserializer, Serializer};
    pub(super) fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let encoded = String::deserialize(d)?;
        STANDARD.decode(encoded).map_err(serde::de::Error::custom)
    }
}
impl Drop for NetworkSnapshot {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}
#[derive(Clone)]
pub(crate) struct NetworkStore {
    key: SelectedRecordKey,
    scope: Scope,
    initial: Id,
    current: Arc<dyn Fn() -> bool + Send + Sync>,
}
/// Authenticated allocation identity, with an independently supplied local
/// descriptor mapping. An uninitialized account does not imply runtime readiness.
pub(crate) struct NetworkAccountBinding {
    pub(crate) custody: Id,
    pub(crate) wallet: Id,
    pub(crate) origin: Id,
    pub(crate) owner: Id,
    pub(crate) allocation: Id,
    pub(crate) backend: cec_wallet_catalog::BackendReference,
    pub(crate) context: crate::wallet_accounts::AccountContext,
    pub(crate) key: SelectedRecordKey,
    pub(crate) current: Arc<dyn Fn() -> bool + Send + Sync>,
}
macro_rules! redacted_debug { ($($t:ty),*) => { $( impl std::fmt::Debug for $t {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {f.write_str(concat!(stringify!($t),"([REDACTED])"))}
})* }; }
redacted_debug!(NetworkSnapshot, NetworkStore, NetworkAccountBinding);
fn refused() -> WalletError {
    WalletError::RecoveryGuarded
}
fn digest(domain: &[u8], bytes: &[u8]) -> Id {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(bytes);
    h.finalize().into()
}
impl NetworkSnapshot {
    fn new(scope: Scope, body: &[u8]) -> Result<Self> {
        if body.len() > MAX_BODY_BYTES {
            return Err(WalletError::Limit);
        }
        let mut initial = Sha256::new();
        initial.update(b"CEC-S11-VIEW-INITIAL-v1\0");
        initial.update(scope.wallet_id);
        initial.update(scope.root_ref);
        initial.update(body);
        let snapshot = Self {
            version: 1,
            scope,
            initial: initial.finalize().into(),
            revision: 0,
            parent: None,
            operations: vec![],
            body: body.to_vec(),
        };
        snapshot.encode()?;
        Ok(snapshot)
    }
    pub(crate) fn digest(&self) -> Id {
        digest(
            b"CEC-S11-VIEW-SNAPSHOT-v1\0",
            &self.encode().expect("validated snapshot"),
        )
    }
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.body
    }
    #[cfg(test)]
    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }
    fn validate(&self, scope: Scope, initial: Id) -> Result<()> {
        if self.version != 1
            || self.scope != scope
            || self.initial != initial
            || initial == [0; 32]
            || self.revision != self.operations.len() as u64
            || (self.revision == 0) != self.parent.is_none()
            || self
                .operations
                .last()
                .is_some_and(|o| Some(o.parent) != self.parent)
        {
            return Err(refused());
        }
        if self.body.len() > MAX_BODY_BYTES || self.operations.len() > MAX_OPERATIONS {
            return Err(WalletError::Limit);
        }
        let mut ids = std::collections::BTreeSet::new();
        for op in &self.operations {
            if [op.id, op.intent, op.parent, op.request].contains(&[0; 32]) || !ids.insert(op.id) {
                return Err(refused());
            }
        }
        Ok(())
    }
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate(self.scope, self.initial)?;
        let raw = Zeroizing::new(serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?);
        if raw.len() > MAX_ENCODED_BYTES {
            return Err(WalletError::Limit);
        }
        Ok(raw)
    }
    fn decode(raw: &[u8], scope: Scope, initial: Id) -> Result<Self> {
        if raw.len() > MAX_ENCODED_BYTES {
            return Err(WalletError::Limit);
        }
        let snapshot: Self = serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
        snapshot.validate(scope, initial)?;
        if snapshot.encode()?.as_slice() != raw {
            return Err(refused());
        }
        Ok(snapshot)
    }
    fn successor_of(&self, old: &Self) -> bool {
        self.parent == Some(old.digest())
            && self.revision == old.revision + 1
            && self.operations.len() == old.operations.len() + 1
            && self.operations[..old.operations.len()] == old.operations[..]
    }
}
fn lease(root: &Path) -> Result<File> {
    let path = root.join(LOCK);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|_| refused())?;
    let m = file.metadata().map_err(|_| WalletError::Io)?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o7777 != 0o600
        || unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
    {
        return Err(refused());
    }
    files::lease_current(&path, &file)?;
    Ok(file)
}
pub(crate) fn allocation_receipt_digest(receipt: &cec_wallet_catalog::Receipt) -> Result<Id> {
    Ok(digest(
        b"CEC-S11-ALLOCATION-RECEIPT-v1\0",
        &serde_json::to_vec(receipt).map_err(|_| WalletError::Artifact)?,
    ))
}

impl ProtectedSetup {
    /// A fixed read-only selection is available only before a saved selector
    /// exists. Never bypass an existing selection or a partial initialization.
    pub(crate) fn absent_network_view_check(&self) -> Result<Arc<dyn Fn() -> bool + Send + Sync>> {
        if self.load()?.network_view_initialized.is_some() {
            return Err(refused());
        }
        let current = self.configuration_check()?;
        let directory = self.directory.clone();
        let check: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
            current()
                && [SELECTED, CANDIDATE, LOCK].iter().all(|name| {
                    matches!(fs::symlink_metadata(directory.join(name)),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound)
                })
        });
        if !check() {
            return Err(refused());
        }
        Ok(check)
    }
    fn network_view_key(&self, data: &Payload) -> Result<SelectedRecordKey> {
        let mut key = Zeroizing::new([0; 32]);
        hkdf::Hkdf::<Sha256>::new(Some(&self.id), &data.catalog_key)
            .expand(b"CEC-S11-LOCAL-NETWORK-VIEW-KEY-v1\0", key.as_mut())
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
    fn network_view_handle(&self, data: &Payload) -> Result<NetworkStore> {
        Ok(NetworkStore {
            key: self.network_view_key(data)?,
            scope: data.allocation.scope,
            initial: data.network_view_initialized.ok_or_else(refused)?,
            current: self.configuration_check()?,
        })
    }
    /// This separate cold-open path resumes only the exact optional S11 anchor.
    /// A selected/candidate draft mutation is reconciled explicitly by operation.
    pub(crate) fn open_network_view_custody(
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
        if files::exists(&directory.join(VAULT_DIRECTORY).join("CANDIDATE"))? {
            if data.network_view_initialized.is_some() || files::exists(&directory.join(CANDIDATE))?
            {
                return Err(refused());
            }
            let _lease = lease(directory)?;
            let key = this.network_view_key(&data)?;
            let path = directory.join(SELECTED);
            let raw = files::read(&path, MAX_ENCODED_BYTES + OVERHEAD)?;
            let bytes = key
                .open(&path, RecordPurpose::NetworkView, &raw, MAX_ENCODED_BYTES)
                .map_err(|_| refused())?;
            let initial: NetworkSnapshot =
                serde_json::from_slice(&bytes).map_err(|_| WalletError::Artifact)?;
            if initial.revision != 0
                || NetworkSnapshot::new(data.allocation.scope, initial.bytes())? != initial
            {
                return Err(refused());
            }
            NetworkSnapshot::decode(&bytes, data.allocation.scope, initial.initial)?;
            let anchor = initial.initial;
            let mutation = payload_mutation(
                id,
                data.allocation.request_id,
                b"network-view-initialized-v1",
            );
            let generation = this.vault.generation();
            this.vault
                .resume_payload(mutation, generation, current.unlock(), |old, new| {
                    let mut old: Payload =
                        serde_json::from_slice(old).map_err(|_| vault::Error::Invalid)?;
                    let new: Payload =
                        serde_json::from_slice(new).map_err(|_| vault::Error::Invalid)?;
                    if old.network_view_initialized.is_some()
                        || new.network_view_initialized != Some(anchor)
                    {
                        return Err(vault::Error::Invalid);
                    }
                    old.network_view_initialized = Some(anchor);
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
    /// First opening initializes only exact supplied local DATA. Once the anchor
    /// exists, absence/corruption is a refusal and cannot create an empty reset.
    pub(crate) fn open_network_view(
        &mut self,
        current: Credential<'_>,
        initial: &[u8],
    ) -> Result<NetworkStore> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let mut data = self.load()?;
        if data.catalog_phase != CatalogPhase::Selected || data.allocation_receipt.is_none() {
            return Err(refused());
        }
        if data.network_view_initialized.is_none() {
            let first = NetworkSnapshot::new(data.allocation.scope, initial)?;
            let path = self.directory.join(SELECTED);
            if !files::exists(&self.directory.join(LOCK))? {
                if files::exists(&path)? || files::exists(&self.directory.join(CANDIDATE))? {
                    return Err(refused());
                }
                files::publish_new(&self.directory.join(LOCK), b"")?;
            }
            let guard = lease(&self.directory)?;
            if files::exists(&self.directory.join(CANDIDATE))? {
                return Err(WalletError::PersistenceUncertain);
            }
            let key = self.network_view_key(&data)?;
            let bytes = first.encode()?;
            if files::exists(&path)? {
                let raw = files::read(&path, MAX_ENCODED_BYTES + OVERHEAD)?;
                if key
                    .open(&path, RecordPurpose::NetworkView, &raw, MAX_ENCODED_BYTES)
                    .map_err(|_| refused())?
                    .as_slice()
                    != bytes.as_slice()
                {
                    return Err(refused());
                }
                files::resync(&path, &raw)?;
            } else {
                let raw = key
                    .seal(&path, RecordPurpose::NetworkView, &bytes, MAX_ENCODED_BYTES)
                    .map_err(|_| refused())?;
                files::publish_new(&path, &raw)?;
            }
            files::lease_current(&self.directory.join(LOCK), &guard)?;
            data.network_view_initialized = Some(first.initial);
            self.save(&data, &current, b"network-view-initialized-v1")?;
        }
        let store = self.network_view_handle(&data)?;
        store.snapshot_for_reconciliation()?;
        Ok(store)
    }
    /// Authenticate the actual original local allocation. No service setup,
    /// Catalog allocation/recovery, backend mutation or owner actor is performed.
    pub(crate) fn network_account_binding(
        &self,
        binding: &AccountBinding,
    ) -> Result<NetworkAccountBinding> {
        let current = self.configuration_check()?;
        if !current() {
            return Err(refused());
        }
        let data = self.load()?;
        if data.catalog_phase != CatalogPhase::Selected {
            return Err(refused());
        }
        let receipt = data.allocation_receipt.as_ref().ok_or_else(refused)?;
        let catalog = Catalog::open(
            &self.directory.join("catalog"),
            StorageKey::from_bytes(data.catalog_key),
            data.allocation.scope,
            data.catalog_expected.as_ref(),
        )
        .map_err(catalog_error)?;
        let account = AllocatedAccount::authenticate(
            &catalog,
            &RootSecret::from_bytes(data.root),
            data.allocation.scope,
            receipt,
            receipt.path,
        )?;
        let context = binding.context;
        if [
            context.network,
            context.configuration,
            context.profile,
            context.genesis,
            binding.backend.opaque_id,
        ]
        .contains(&[0; 32])
            || binding.backend.version == 0
            || binding.backend.configuration != context.configuration
            || binding.backend.profile != context.profile
            || binding.backend.genesis != context.genesis
        {
            return Err(WalletError::Network);
        }
        let row = catalog
            .accounts()
            .map_err(catalog_error)?
            .iter()
            .find(|a| a.path == receipt.path)
            .ok_or_else(refused)?;
        if row.backend.as_ref().is_some_and(|b| b != &binding.backend) {
            return Err(WalletError::Network);
        }
        let result = NetworkAccountBinding {
            custody: self.id,
            wallet: data.allocation.scope.wallet_id,
            origin: data.allocation.scope.root_ref,
            owner: account.owner()?,
            allocation: allocation_receipt_digest(receipt)?,
            backend: binding.backend.clone(),
            context,
            key: self.exchange_record_key()?,
            current: current.clone(),
        };
        if !current() {
            return Err(refused());
        }
        Ok(result)
    }
}
impl NetworkStore {
    pub(crate) fn current(&self) -> Arc<dyn Fn() -> bool + Send + Sync> {
        self.current.clone()
    }
    fn check(&self) -> Result<()> {
        if !(self.current)() {
            return Err(refused());
        }
        require_marker(self.key.root(), self.key.vault_id())
    }
    fn read_path(&self, path: &Path) -> Result<NetworkSnapshot> {
        let raw = files::read(path, MAX_ENCODED_BYTES + OVERHEAD)?;
        let bytes = self
            .key
            .open(
                &self.key.root().join(SELECTED),
                RecordPurpose::NetworkView,
                &raw,
                MAX_ENCODED_BYTES,
            )
            .map_err(|_| refused())?;
        NetworkSnapshot::decode(&bytes, self.scope, self.initial)
    }
    fn pending(&self) -> Result<Option<NetworkSnapshot>> {
        let path = self.key.root().join(CANDIDATE);
        if files::exists(&path)? {
            self.read_path(&path).map(Some)
        } else {
            Ok(None)
        }
    }
    pub(crate) fn snapshot(&self) -> Result<NetworkSnapshot> {
        let (selected, pending) = self.snapshot_for_reconciliation()?;
        if pending.is_some() {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(selected)
    }
    pub(crate) fn snapshot_for_reconciliation(&self) -> Result<(NetworkSnapshot, Option<Id>)> {
        self.check()?;
        let guard = lease(self.key.root())?;
        let selected = self.read_path(&self.key.root().join(SELECTED))?;
        let pending = self
            .pending()?
            .map(|p| {
                if !p.successor_of(&selected) {
                    return Err(WalletError::PersistenceUncertain);
                }
                Ok(p.operations.last().ok_or_else(refused)?.id)
            })
            .transpose()?;
        files::lease_current(&self.key.root().join(LOCK), &guard)?;
        self.check()?;
        Ok((selected, pending))
    }
    /// Hold the protected revision stable through a render-only callback.
    /// Lifecycle is held by the caller, in the same order as a durable update.
    pub(crate) fn publish_snapshot<T>(
        &self,
        expected: &NetworkSnapshot,
        publish: impl FnOnce() -> T,
    ) -> Result<T> {
        self.check()?;
        let guard = lease(self.key.root())?;
        let selected = self.read_path(&self.key.root().join(SELECTED))?;
        if &selected != expected || self.pending()?.is_some() {
            return Err(refused());
        }
        files::lease_current(&self.key.root().join(LOCK), &guard)?;
        self.check()?;
        Ok(publish())
    }

    /// Replay an authenticated native command intent without reconstructing an
    /// obsolete aggregate. Later selected edits remain selected unchanged.
    /// This is bookkeeping only; the selector owns command-specific intent hashes.
    pub(crate) fn retry_intent(
        &self,
        operation: Id,
        intent: Id,
    ) -> Result<Option<NetworkSnapshot>> {
        self.check()?;
        if operation == [0; 32] || intent == [0; 32] {
            return Err(refused());
        }
        let guard = lease(self.key.root())?;
        let selected = self.read_path(&self.key.root().join(SELECTED))?;
        // Uncertainty always stays explicit, even for an unknown operation.
        if self.pending()?.is_some() {
            return Err(WalletError::PersistenceUncertain);
        }
        let Some(known) = selected.operations.iter().find(|o| o.id == operation) else {
            files::lease_current(&self.key.root().join(LOCK), &guard)?;
            self.check()?;
            return Ok(None);
        };
        if known.intent != intent {
            return Err(refused());
        }
        self.resync_selected()?;
        files::lease_current(&self.key.root().join(LOCK), &guard)?;
        self.check()?;
        Ok(Some(selected))
    }
    /// Query an already selected exact-original mutation using its retained
    /// parent. This never admits a new mutation or bypasses a new caller's CAS.
    #[cfg(test)]
    pub(crate) fn retry_current(
        &self,
        operation: Id,
        body: &[u8],
    ) -> Result<Option<NetworkSnapshot>> {
        self.check()?;
        if operation == [0; 32] {
            return Err(refused());
        }
        if body.len() > MAX_BODY_BYTES {
            return Err(WalletError::Limit);
        }
        let guard = lease(self.key.root())?;
        let selected = self.read_path(&self.key.root().join(SELECTED))?;
        let Some(known) = selected.operations.iter().find(|o| o.id == operation) else {
            files::lease_current(&self.key.root().join(LOCK), &guard)?;
            self.check()?;
            return Ok(None);
        };
        let mut request = Sha256::new();
        request.update(b"CEC-S11-VIEW-MUTATION-v1\0");
        request.update(operation);
        request.update(known.parent);
        request.update(body);
        if known.request != <Id>::from(request.finalize()) {
            return Err(refused());
        }
        if self.pending()?.is_some() {
            return Err(WalletError::PersistenceUncertain);
        }
        self.resync_selected()?;
        files::lease_current(&self.key.root().join(LOCK), &guard)?;
        self.check()?;
        Ok(Some(selected))
    }
    #[cfg(test)]
    pub(crate) fn update(&self, operation: Id, parent: Id, body: &[u8]) -> Result<NetworkSnapshot> {
        let intent = digest(b"CEC-S11-OPAQUE-VIEW-INTENT-v1\0", body);
        self.update_intent(operation, parent, intent, body)
    }
    /// Admit one new aggregate with the caller's exact semantic command intent.
    /// Explicit retries still require the original parent and complete body;
    /// semantic replay uses retry_intent before constructing a fresh aggregate.
    pub(crate) fn update_intent(
        &self,
        operation: Id,
        parent: Id,
        intent: Id,
        body: &[u8],
    ) -> Result<NetworkSnapshot> {
        self.check()?;
        if body.len() > MAX_BODY_BYTES {
            return Err(WalletError::Limit);
        }
        if operation == [0; 32] || parent == [0; 32] || intent == [0; 32] {
            return Err(refused());
        }
        let guard = lease(self.key.root())?;
        let old = self.read_path(&self.key.root().join(SELECTED))?;
        let mut request = Sha256::new();
        request.update(b"CEC-S11-VIEW-MUTATION-v1\0");
        request.update(operation);
        request.update(parent);
        request.update(body);
        let request: Id = request.finalize().into();
        if let Some(known) = old.operations.iter().find(|o| o.id == operation) {
            if known.request != request || known.intent != intent {
                return Err(refused());
            }
            if self.pending()?.is_some() {
                return Err(WalletError::PersistenceUncertain);
            }
            self.resync_selected()?;
            files::lease_current(&self.key.root().join(LOCK), &guard)?;
            self.check()?;
            return Ok(old);
        }
        if old.digest() != parent {
            return Err(refused());
        }
        if old.operations.len() >= MAX_OPERATIONS {
            return Err(WalletError::Limit);
        }
        let mut next = old.clone();
        next.body.zeroize();
        next.body = body.to_vec();
        next.revision += 1;
        next.parent = Some(parent);
        next.operations.push(Operation {
            id: operation,
            intent,
            request,
            parent,
        });
        next.encode()?; // Aggregate limit is checked before candidate mutation.
        if self.pending()?.is_some_and(|candidate| candidate != next) {
            return Err(WalletError::PersistenceUncertain);
        }
        self.publish(&next, &guard)?;
        Ok(next)
    }
    pub(crate) fn reconcile(&self, operation: Id) -> Result<Option<NetworkSnapshot>> {
        self.check()?;
        if operation == [0; 32] {
            return Err(refused());
        }
        let guard = lease(self.key.root())?;
        let selected = self.read_path(&self.key.root().join(SELECTED))?;
        let Some(candidate) = self.pending()? else {
            self.resync_selected()?;
            files::lease_current(&self.key.root().join(LOCK), &guard)?;
            self.check()?;
            return Ok(selected
                .operations
                .iter()
                .any(|o| o.id == operation)
                .then_some(selected));
        };
        if !candidate.successor_of(&selected)
            || candidate
                .operations
                .last()
                .is_none_or(|o| o.id != operation)
        {
            return Err(WalletError::PersistenceUncertain);
        }
        self.publish(&candidate, &guard)?;
        Ok(Some(candidate))
    }
    fn resync_selected(&self) -> Result<()> {
        let path = self.key.root().join(SELECTED);
        let bytes = files::read(&path, MAX_ENCODED_BYTES + OVERHEAD)?;
        files::resync(&path, &bytes)
    }
    fn publish(&self, next: &NetworkSnapshot, guard: &File) -> Result<()> {
        self.check()?;
        let selected = self.key.root().join(SELECTED);
        let candidate = self.key.root().join(CANDIDATE);
        if !files::exists(&candidate)? {
            let raw = self
                .key
                .seal(
                    &selected,
                    RecordPurpose::NetworkView,
                    &next.encode()?,
                    MAX_ENCODED_BYTES,
                )
                .map_err(|_| refused())?;
            files::publish_new(&candidate, &raw)?;
        }
        #[cfg(test)]
        if FAIL_AFTER_CANDIDATE.with(|f| f.replace(false)) {
            return Err(WalletError::PersistenceUncertain);
        }
        if self.read_path(&candidate)? != *next {
            return Err(WalletError::PersistenceUncertain);
        }
        let raw = files::read(&candidate, MAX_ENCODED_BYTES + OVERHEAD)?;
        files::resync(&candidate, &raw)?;
        self.check()?;
        files::lease_current(&self.key.root().join(LOCK), guard)?;
        fs::rename(&candidate, &selected).map_err(|_| WalletError::PersistenceUncertain)?;
        self.resync_selected()
            .map_err(|_| WalletError::PersistenceUncertain)?;
        self.check()?;
        Ok(())
    }
}
#[cfg(test)]
pub(crate) fn fail_after_next_candidate() {
    FAIL_AFTER_CANDIDATE.with(|f| f.set(true));
}
#[cfg(test)]
thread_local! {
    static FAIL_AFTER_CANDIDATE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
mod tests {
    use super::*;
    fn credential() -> Credential<'static> {
        Credential::Password {
            slot: [1; 16],
            password: b"s11-disposable-secret",
        }
    }
    fn custody() -> (PathBuf, ProtectedSetup) {
        let root = std::env::temp_dir().join(format!(
            "cec-s11-network-store-{}-{}",
            std::process::id(),
            hex::encode(random().unwrap())
        ));
        crate::secret_store::create_private_dir(&root).unwrap();
        let mut custody = ProtectedSetup::create(
            &root.join("custody"),
            [8; 32],
            Protection::Password {
                slot: [1; 16],
                password: b"s11-disposable-secret",
            },
            [9; 32],
            [3; 32],
            "initial",
        )
        .unwrap();
        custody.allocate_initial_catalog(credential()).unwrap();
        (root, custody)
    }
    #[test]
    fn encrypted_cold_original_interruption_and_cas() {
        let (root, mut custody) = custody();
        let store = custody
            .open_network_view(credential(), b"initial independent A/B drafts")
            .unwrap();
        let first = store.snapshot().unwrap();
        let a = b"sensitive A original draft; B remains independent";
        let selected = store.update([21; 32], first.digest(), a).unwrap();
        let path = root.join("custody").join(SELECTED);
        let before = fs::read(&path).unwrap();
        assert!(!before.windows(a.len()).any(|w| w == a));
        assert_eq!(store.update([21; 32], first.digest(), a).unwrap(), selected);
        assert!(
            store
                .update([21; 32], first.digest(), b"changed original")
                .is_err()
        );
        assert!(
            store
                .update([22; 32], first.digest(), b"stale conflict")
                .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), before);
        let b = b"sensitive A original draft; distinct sensitive B edited draft";
        FAIL_AFTER_CANDIDATE.with(|f| f.set(true));
        assert!(matches!(
            store.update([23; 32], selected.digest(), b),
            Err(WalletError::PersistenceUncertain)
        ));
        assert!(store.retry_current([21; 32], a).is_err());
        let a_intent = digest(b"CEC-S11-OPAQUE-VIEW-INTENT-v1\0", a);
        assert!(store.retry_intent([21; 32], a_intent).is_err());
        let candidate_path = root.join("custody").join(CANDIDATE);
        let candidate = fs::read(&candidate_path).unwrap();
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(store.snapshot().is_err());
        drop(first);
        drop(selected);
        drop(store);
        drop(custody);
        let mut custody =
            ProtectedSetup::open_network_view_custody(&root.join("custody"), [8; 32], credential())
                .unwrap();
        let store = custody
            .open_network_view(credential(), b"ignored after anchored initialization")
            .unwrap();
        let (selected, pending) = store.snapshot_for_reconciliation().unwrap();
        assert_eq!(selected.bytes(), a);
        assert_eq!(pending, Some([23; 32]));
        assert!(store.reconcile([24; 32]).is_err());
        assert_eq!(fs::read(&candidate_path).unwrap(), candidate);
        let done = store.reconcile([23; 32]).unwrap().unwrap();
        assert_eq!(done.bytes(), b);
        assert_eq!(done.revision(), 2);
        assert_eq!(
            store.retry_intent([21; 32], a_intent).unwrap(),
            Some(done.clone())
        );
        assert!(store.retry_intent([21; 32], [91; 32]).is_err());
        assert_eq!(store.retry_intent([24; 32], [92; 32]).unwrap(), None);
        assert_eq!(
            store.retry_current([21; 32], a).unwrap(),
            Some(done.clone())
        );
        assert!(store.retry_current([21; 32], b).is_err());
        assert_eq!(store.retry_current([24; 32], b).unwrap(), None);
        assert_eq!(fs::read(&path).unwrap(), candidate);
        assert!(!candidate_path.exists());
        assert_eq!(store.reconcile([23; 32]).unwrap(), Some(done.clone()));
        assert_eq!(store.update([23; 32], selected.digest(), b).unwrap(), done);
        let explicit = store
            .update_intent([25; 32], done.digest(), [93; 32], b"third edited aggregate")
            .unwrap();
        assert_eq!(
            store.retry_intent([25; 32], [93; 32]).unwrap(),
            Some(explicit.clone())
        );
        assert_eq!(
            store.retry_intent([21; 32], a_intent).unwrap(),
            Some(explicit.clone())
        );
        assert!(
            store
                .update_intent([25; 32], done.digest(), [94; 32], b"third edited aggregate")
                .is_err()
        );
        assert!(
            store
                .update_intent(
                    [25; 32],
                    done.digest(),
                    [93; 32],
                    b"changed original aggregate"
                )
                .is_err()
        );
        assert_eq!(store.snapshot().unwrap(), explicit);
        drop(store);
        drop(custody);
        assert!(
            ProtectedSetup::open(
                &root.join("custody"),
                [8; 32],
                Credential::Password {
                    slot: [1; 16],
                    password: b"wrong password"
                }
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn initialized_missing_corrupt_foreign_and_missing_lock_refuse_without_reset() {
        let (root, mut custody) = custody();
        let store = custody
            .open_network_view(credential(), b"sensitive original")
            .unwrap();
        let path = root.join("custody").join(SELECTED);
        let original = fs::read(&path).unwrap();
        let (other_root, mut other) = self::custody();
        let other_store = other
            .open_network_view(credential(), b"foreign sensitive original")
            .unwrap();
        let foreign = fs::read(other_root.join("custody").join(SELECTED)).unwrap();
        for bad in [b"corrupt".to_vec(), foreign] {
            fs::write(&path, &bad).unwrap();
            assert!(store.snapshot().is_err());
            assert!(
                custody
                    .open_network_view(credential(), b"empty reset forbidden")
                    .is_err()
            );
            assert_eq!(fs::read(&path).unwrap(), bad);
        }
        fs::remove_file(&path).unwrap();
        assert!(
            custody
                .open_network_view(credential(), b"empty reset forbidden")
                .is_err()
        );
        assert!(!path.exists());
        files::publish_new(&path, &original).unwrap();
        let lock = root.join("custody").join(LOCK);
        fs::remove_file(&lock).unwrap();
        assert!(store.snapshot().is_err());
        assert!(
            custody
                .open_network_view(credential(), b"empty reset forbidden")
                .is_err()
        );
        assert!(!lock.exists());
        assert_eq!(fs::read(&path).unwrap(), original);
        drop(store);
        drop(custody);
        drop(other_store);
        drop(other);
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(other_root).unwrap();
    }
    #[test]
    fn actual_aggregate_exhaustion_leaves_selected_and_candidate_unchanged() {
        let (root, mut custody) = custody();
        let store = custody
            .open_network_view(credential(), b"retained sensitive drafts")
            .unwrap();
        let snapshot = store.snapshot().unwrap();
        let path = root.join("custody").join(SELECTED);
        let before = fs::read(&path).unwrap();
        // Exactly the raw-body cap base64-encodes to 1 MiB before the envelope
        // and history: this exercises encoded aggregate exhaustion, not raw cap.
        let body = vec![42; MAX_BODY_BYTES];
        assert!(matches!(
            store.update([21; 32], snapshot.digest(), &body),
            Err(WalletError::Limit)
        ));
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(!root.join("custody").join(CANDIDATE).exists());
        drop(store);
        drop(custody);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn stable_lock_excludes_concurrent_writer_and_is_never_recreated() {
        let (root, mut custody) = custody();
        let store = custody
            .open_network_view(credential(), b"retained")
            .unwrap();
        let snapshot = store.snapshot().unwrap();
        let guard = lease(&root.join("custody")).unwrap();
        assert!(
            store
                .update([21; 32], snapshot.digest(), b"conflicting writer")
                .is_err()
        );
        drop(guard);
        assert_eq!(store.snapshot().unwrap(), snapshot);
        drop(store);
        drop(custody);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn local_account_binding_authenticates_original_allocation_without_financial_setup() {
        let (root, custody) = custody();
        let binding = AccountBinding {
            backend: cec_wallet_catalog::BackendReference {
                opaque_id: [61; 32],
                version: 1,
                genesis: [62; 32],
                configuration: [63; 32],
                profile: [64; 32],
            },
            context: crate::wallet_accounts::AccountContext {
                network: [65; 32],
                genesis: [62; 32],
                configuration: [63; 32],
                profile: [64; 32],
            },
        };
        let authenticated = custody.network_account_binding(&binding).unwrap();
        assert_ne!(authenticated.owner, [0; 32]);
        assert_ne!(authenticated.allocation, [0; 32]);
        assert_eq!(authenticated.custody, [8; 32]);
        assert!(authenticated.context == binding.context);
        assert!(authenticated.backend == binding.backend);
        assert!((authenticated.current)());
        assert!(!root.join("custody").join("account").exists());
        let mut invalid = binding;
        invalid.context.genesis = [99; 32];
        assert!(matches!(
            custody.network_account_binding(&invalid),
            Err(WalletError::Network)
        ));
        // The record is authenticated from Catalog rather than a receipt map;
        // changing its directory to unrelated bytes cannot issue another handle.
        fs::rename(
            root.join("custody").join("catalog"),
            root.join("custody").join("retained-catalog"),
        )
        .unwrap();
        assert!(custody.network_account_binding(&invalid).is_err());
        drop(authenticated);
        drop(custody);
        fs::remove_dir_all(root).unwrap();
    }
}
