//! Protected local view and batch organization. The selector owns private
//! draft and payment terms. This adapter owns authenticated CAS and durability.
use super::*;
use crate::native_amounts::Precision;
use crate::native_batch_import::MAX_IMPORT_ROWS;
use crate::protected_records::{OVERHEAD, RecordPurpose, SelectedRecordKey};
use crate::wallet_recovery_package::files;
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
    os::fd::AsRawFd,
    os::unix::fs::MetadataExt,
    sync::Arc,
};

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

/// Immutable disposition for one exact multi-row draft revision. Child
/// request hashes are references into the independently owned original store.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BatchRecord {
    pub(crate) id: Id,
    pub(crate) source: Id,
    pub(crate) draft: Id,
    pub(crate) revision: Id,
    pub(crate) plan: Id,
    pub(crate) rows: usize,
    pub(crate) precision: Vec<u8>,
    pub(crate) parts: Vec<BatchPartRecord>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BatchPartRecord {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) intent: Id,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) request_hash: Option<Id>,
}

impl BatchRecord {
    pub(crate) fn new(
        source: Id,
        draft: Id,
        revision: Id,
        plan: Id,
        rows: usize,
        precision: Vec<u8>,
        parts: Vec<(Range<usize>, Id)>,
    ) -> Result<Self> {
        let record = Self {
            id: Self::group_id(source, draft, revision),
            source,
            draft,
            revision,
            plan,
            rows,
            precision,
            parts: parts
                .into_iter()
                .map(|(range, intent)| BatchPartRecord {
                    start: range.start,
                    end: range.end,
                    intent,
                    request_hash: None,
                })
                .collect(),
        };
        record.validate()?;
        Ok(record)
    }

    fn group_id(source: Id, draft: Id, revision: Id) -> Id {
        let mut h = Sha256::new();
        h.update(b"CEC-S05-BATCH-v1\0");
        h.update(source);
        h.update(draft);
        h.update(revision);
        h.finalize().into()
    }

    fn part_digest(&self, index: usize, domain: &[u8], binding: &[u8]) -> Option<Id> {
        self.parts.get(index)?;
        let mut h = Sha256::new();
        h.update(domain);
        h.update(self.id);
        h.update((index as u64).to_le_bytes());
        h.update(binding);
        Some(h.finalize().into())
    }

    pub(crate) fn child_id(&self, index: usize) -> Option<String> {
        let digest = self.part_digest(index, b"CEC-S05-BATCH-CHILD-v1\0", &[])?;
        Some(hex::encode(&digest[..16]))
    }

    pub(crate) fn fix_operation(&self) -> Id {
        self.disposition_operation().0
    }

    pub(crate) fn association_operation(&self, index: usize, request_hash: Id) -> Option<Id> {
        self.part_digest(index, b"CEC-S05-BATCH-ASSOCIATE-v1\0", &request_hash)
    }

    fn disposition_operation(&self) -> (Id, Id) {
        let intent = self.disposition_intent();
        (digest(b"CEC-S05-BATCH-FIX-v1\0", &intent), intent)
    }

    fn disposition_intent(&self) -> Id {
        let mut h = Sha256::new();
        h.update(b"CEC-S05-BATCH-DISPOSITION-v1\0");
        h.update(self.id);
        h.update(self.plan);
        h.update((self.rows as u64).to_le_bytes());
        h.update(&self.precision);
        for part in &self.parts {
            h.update((part.start as u64).to_le_bytes());
            h.update((part.end as u64).to_le_bytes());
            h.update(part.intent);
        }
        h.finalize().into()
    }

    fn validate(&self) -> Result<()> {
        if [self.id, self.source, self.draft, self.revision, self.plan].contains(&[0; 32])
            || self.id != Self::group_id(self.source, self.draft, self.revision)
            || !(2..=MAX_IMPORT_ROWS).contains(&self.rows)
            || self.precision.len() != self.rows
            || self
                .precision
                .iter()
                .any(|&digits| Precision::new(digits).is_err())
            || self.parts.is_empty()
            || self.parts.len() > self.rows
        {
            return Err(refused());
        }
        let mut next = 0;
        for part in &self.parts {
            if part.start != next
                || !(part.start + 1..=self.rows).contains(&part.end)
                || part.intent == [0; 32]
                || part.request_hash == Some([0; 32])
            {
                return Err(refused());
            }
            next = part.end;
        }
        if next != self.rows {
            return Err(refused());
        }
        Ok(())
    }
}

fn batch_mutation_request(operation: Id, parent: Id, intent: Id) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-S05-BATCH-MUTATION-v1\0");
    h.update(operation);
    h.update(parent);
    h.update(intent);
    h.finalize().into()
}

fn view_mutation_request(operation: Id, parent: Id, body: &[u8]) -> Id {
    let mut request = Sha256::new();
    request.update(b"CEC-S11-VIEW-MUTATION-v1\0");
    request.update(operation);
    request.update(parent);
    request.update(body);
    request.finalize().into()
}

pub(crate) struct PendingServiceSelection {
    operation: Id,
    intent: Id,
    candidate: Id,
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
    // With no batches the original snapshot and its digest stay byte-identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    batches: Vec<BatchRecord>,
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

pub(crate) enum ServicePolicyReader {
    Absent(Arc<dyn Fn() -> bool + Send + Sync>),
    Saved(NetworkStore),
}

impl ServicePolicyReader {
    pub(crate) fn direct_revision(
        &self,
        custody: Id,
        owner: Id,
        context: crate::wallet_accounts::AccountContext,
    ) -> Result<u64> {
        match self {
            Self::Absent(current) if current() => Ok(0),
            Self::Absent(_) => Err(refused()),
            Self::Saved(store) => {
                let snapshot = store.snapshot()?;
                if crate::native_network::stored_tor_required(
                    snapshot.bytes(),
                    custody,
                    owner,
                    context,
                )? {
                    return Err(WalletError::ServiceTransportRequired);
                }
                // The empty, uninitialized view has its own revision (zero).
                Ok(snapshot.revision + 1)
            }
        }
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn installed_direct_binding(
        &self,
        custody: Id,
        owner: Id,
        context: crate::wallet_accounts::AccountContext,
    ) -> Result<Option<Id>> {
        match self {
            Self::Absent(current) if current() => Ok(None),
            Self::Absent(_) => Err(refused()),
            Self::Saved(store) => {
                let snapshot = store.snapshot()?;
                crate::native_network::stored_direct_service_binding(
                    snapshot.bytes(),
                    custody,
                    owner,
                    context,
                    |intent| {
                        snapshot
                            .operations
                            .iter()
                            .rev()
                            .find(|operation| operation.intent == intent)
                            .map(|operation| operation.id)
                    },
                )
                .map(Some)
            }
        }
    }
}
/// Authenticated allocation identity, with an independently supplied local
/// descriptor mapping. An uninitialized account does not imply runtime readiness.
pub(crate) struct NetworkAccountBinding {
    pub(crate) custody: Id,
    pub(crate) wallet: Id,
    pub(crate) origin: Id,
    pub(crate) owner: Id,
    pub(crate) allocation: Id,
    pub(crate) allocation_revision: u64,
    pub(crate) backend: cec_wallet_catalog::BackendReference,
    pub(crate) context: crate::wallet_accounts::AccountContext,
    pub(crate) key: SelectedRecordKey,
    pub(crate) initialized_backend: bool,
    pub(crate) current: Arc<dyn Fn() -> bool + Send + Sync>,
}
macro_rules! redacted_debug { ($($t:ty),*) => { $( impl std::fmt::Debug for $t {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {f.write_str(concat!(stringify!($t),"([REDACTED])"))}
})* }; }
redacted_debug!(
    NetworkSnapshot,
    NetworkStore,
    NetworkAccountBinding,
    BatchRecord,
    BatchPartRecord
);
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
    pub(crate) fn external_swap_pin(&self) -> Result<Id> {
        Ok(digest(
            b"CEC-W21-S07-NETWORK-SELECTION-v1\0",
            &self.encode()?,
        ))
    }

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
            batches: vec![],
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
    pub(crate) fn has_intent(&self, operation: Id, intent: Id) -> Result<bool> {
        match self.operations.iter().find(|entry| entry.id == operation) {
            Some(entry) if entry.intent == intent => Ok(true),
            Some(_) => Err(refused()),
            None => Ok(false),
        }
    }
    pub(crate) fn batch(&self, source: Id, draft: Id, revision: Id) -> Option<&BatchRecord> {
        self.batch_by_id(BatchRecord::group_id(source, draft, revision))
    }
    pub(crate) fn account_batches(&self, source: Id) -> impl Iterator<Item = &BatchRecord> {
        self.batches
            .iter()
            .filter(move |batch| batch.source == source)
    }

    pub(crate) fn batch_by_id(&self, id: Id) -> Option<&BatchRecord> {
        self.batches.iter().find(|batch| batch.id == id)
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
        let mut operations = BTreeMap::new();
        for (index, op) in self.operations.iter().enumerate() {
            if [op.id, op.intent, op.parent, op.request].contains(&[0; 32])
                || operations.insert(op.id, (index, op)).is_some()
            {
                return Err(refused());
            }
        }
        let lookup = |id, intent| {
            let (index, operation) = operations.get(&id).ok_or_else(refused)?;
            if operation.intent != intent
                || operation.request != batch_mutation_request(id, operation.parent, intent)
            {
                return Err(refused());
            }
            Ok(*index)
        };
        let mut next_fix = 0;
        let mut bound_batches = BTreeSet::new();
        let mut bound_requests = BTreeSet::new();
        for batch in &self.batches {
            batch.validate()?;
            let (operation, intent) = batch.disposition_operation();
            let fixed = lookup(operation, intent)?;
            if fixed < next_fix || !bound_batches.insert(batch.id) {
                return Err(refused());
            }
            next_fix = fixed + 1;
            let mut prior_association = Some(fixed);
            for (index, part) in batch.parts.iter().enumerate() {
                if let Some(request_hash) = part.request_hash {
                    let operation = batch
                        .association_operation(index, request_hash)
                        .ok_or_else(refused)?;
                    let associated = lookup(operation, request_hash)?;
                    if prior_association.is_none_or(|prior| associated <= prior)
                        || !bound_requests.insert(request_hash)
                    {
                        return Err(refused());
                    }
                    prior_association = Some(associated);
                } else {
                    prior_association = None;
                }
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
            && self.batch_successor_of(old)
    }

    fn batch_successor_of(&self, old: &Self) -> bool {
        let operation = self.operations.last().expect("successor operation").id;
        if let Some(new_records) = self.batches.strip_prefix(old.batches.as_slice()) {
            return match new_records {
                [] => true,
                [batch] => {
                    self.body == old.body
                        && batch.fix_operation() == operation
                        && batch.parts.iter().all(|part| part.request_hash.is_none())
                }
                _ => false,
            };
        }
        if self.body != old.body || self.batches.len() != old.batches.len() {
            return false;
        }
        let mut changed = self
            .batches
            .iter()
            .zip(&old.batches)
            .filter(|(new, old)| new != old);
        let Some((new, old)) = changed.next() else {
            return false;
        };
        if changed.next().is_some()
            || new.disposition_intent() != old.disposition_intent()
            || new.parts.len() != old.parts.len()
        {
            return false;
        }
        let mut associations = new
            .parts
            .iter()
            .zip(&old.parts)
            .enumerate()
            .filter(|(_, (new, old))| new.request_hash != old.request_hash);
        associations
            .next()
            .is_some_and(|(index, (new_part, old_part))| {
                old_part.request_hash.is_none()
                    && new_part
                        .request_hash
                        .and_then(|request_hash| new.association_operation(index, request_hash))
                        == Some(operation)
            })
            && associations.next().is_none()
    }
}
fn lease(root: &Path) -> Result<File> {
    acquire_lease(root, libc::LOCK_EX)
}
fn acquire_lease(root: &Path, mode: libc::c_int) -> Result<File> {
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
        || unsafe { libc::flock(file.as_raw_fd(), mode | libc::LOCK_NB) } != 0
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
    pub(crate) fn lease_external_swap_network(&self) -> Result<(File, Id)> {
        let data = self.load()?;
        let initial = data.network_view_initialized.ok_or_else(refused)?;
        let guard = acquire_lease(&self.directory, libc::LOCK_SH)?;
        if files::exists(&self.directory.join(CANDIDATE))? {
            return Err(WalletError::PersistenceUncertain);
        }
        let path = self.directory.join(SELECTED);
        let raw = files::read(&path, MAX_ENCODED_BYTES + OVERHEAD)?;
        let opened = self
            .network_view_key(&data)?
            .open(&path, RecordPurpose::NetworkView, &raw, MAX_ENCODED_BYTES)
            .map_err(|_| refused())?;
        let snapshot = NetworkSnapshot::decode(&opened, data.allocation.scope, initial)?;
        files::lease_current(&self.directory.join(LOCK), &guard)?;
        Ok((guard, snapshot.external_swap_pin()?))
    }

    /// A fixed read-only selection is available only before a saved selector
    /// exists. Never bypass an existing selection or a partial initialization.
    pub(crate) fn absent_network_view_check(&self) -> Result<Arc<dyn Fn() -> bool + Send + Sync>> {
        if self.load()?.network_view_initialized.is_some() {
            return Err(refused());
        }
        let check = self.network_view_absence_check()?;
        if !check() {
            return Err(refused());
        }
        Ok(check)
    }
    fn network_view_absence_check(&self) -> Result<Arc<dyn Fn() -> bool + Send + Sync>> {
        let current = self.configuration_check()?;
        let directory = self.directory.clone();
        let check: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
            current()
                && [SELECTED, CANDIDATE, LOCK].iter().all(|name| {
                    matches!(fs::symlink_metadata(directory.join(name)),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound)
                })
        });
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
    pub(super) fn service_policy_reader(&self, data: &Payload) -> Result<ServicePolicyReader> {
        match data.network_view_initialized {
            Some(_) => self
                .network_view_handle(data)
                .map(ServicePolicyReader::Saved),
            None => self
                .network_view_absence_check()
                .map(ServicePolicyReader::Absent),
        }
    }
    /// Read the batch candidate of an already anchored view. The caller opens
    /// existing protected custody with its current credential first.
    pub(crate) fn pending_batch_operation(&self) -> Result<Option<Id>> {
        let data = self.load()?;
        self.network_view_handle(&data)?.pending_batch_operation()
    }
    pub(crate) fn pending_network_local_app_draft(&self) -> Result<Option<Id>> {
        let data = self.load()?;
        self.network_view_handle(&data)?.pending_local_app_draft()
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
            allocation_revision: receipt.generation,
            backend: binding.backend.clone(),
            context,
            key: self.exchange_record_key()?,
            initialized_backend: row.backend.is_some(),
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
        let (selected, candidate) = self.snapshot_and_candidate()?;
        let operation = candidate
            .map(|pending| {
                pending
                    .operations
                    .last()
                    .map(|op| op.id)
                    .ok_or_else(refused)
            })
            .transpose()?;
        Ok((selected, operation))
    }

    pub(crate) fn pending_service_selection(
        &self,
        account: &crate::native_network::AccountRoute,
        expected_network: Id,
    ) -> Result<Option<PendingServiceSelection>> {
        let (selected, candidate) = self.snapshot_and_candidate()?;
        let Some(candidate) = candidate else {
            return Ok(None);
        };
        let op = candidate.operations.last().ok_or_else(refused)?;
        if !crate::native_network::NativeNetwork::recognize_interrupted_service_selection(
            selected.bytes(),
            candidate.bytes(),
            account,
            expected_network,
            op.intent,
        )? {
            return Ok(None);
        }
        if selected.batches != candidate.batches
            || op.request != view_mutation_request(op.id, op.parent, candidate.bytes())
        {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(Some(PendingServiceSelection {
            operation: op.id,
            intent: op.intent,
            candidate: candidate.digest(),
        }))
    }

    pub(crate) fn reconcile_service_selection(
        &self,
        pending: PendingServiceSelection,
    ) -> Result<NetworkSnapshot> {
        self.reconcile_matching(
            pending.operation,
            Some(pending.intent),
            Some(pending.candidate),
        )?
        .ok_or(WalletError::PersistenceUncertain)
    }

    pub(crate) fn pending_local_app_draft(&self) -> Result<Option<Id>> {
        let (selected, candidate) = self.snapshot_and_candidate()?;
        let Some(candidate) = candidate else {
            return Ok(None);
        };
        let op = candidate.operations.last().ok_or_else(refused)?;
        crate::native_network::local_apps::pending_draft_revision(
            selected.bytes(),
            candidate.bytes(),
            op.id,
            op.intent,
        )
    }

    /// Discover the exact batch write after an interrupted process without
    /// selecting it or disclosing an unrelated draft mutation's identity.
    pub(crate) fn pending_batch_operation(&self) -> Result<Option<Id>> {
        let (selected, candidate) = self.snapshot_and_candidate()?;
        let Some(candidate) = candidate else {
            return Ok(None);
        };
        if selected.batches == candidate.batches {
            return Err(WalletError::PersistenceUncertain);
        }
        let operation = candidate.operations.last().ok_or_else(refused)?.id;
        Ok(Some(operation))
    }

    fn snapshot_and_candidate(&self) -> Result<(NetworkSnapshot, Option<NetworkSnapshot>)> {
        self.check()?;
        let guard = acquire_lease(self.key.root(), libc::LOCK_SH)?;
        let selected = self.read_path(&self.key.root().join(SELECTED))?;
        let pending = self.pending()?;
        if pending.as_ref().is_some_and(|p| !p.successor_of(&selected)) {
            return Err(WalletError::PersistenceUncertain);
        }
        files::lease_current(&self.key.root().join(LOCK), &guard)?;
        self.check()?;
        Ok((selected, pending))
    }
    /// Pin one authenticated revision against preference changes. Both shared
    /// and exclusive acquisitions of this file use nonblocking flock.
    pub(crate) fn lease_snapshot(&self, expected: &NetworkSnapshot) -> Result<File> {
        self.lease_selected_snapshot(expected, false, libc::LOCK_SH)
    }

    /// Order publication of the managed original route against draft writes
    /// and against another original on this exact working revision.
    pub(crate) fn lease_send_retention(&self, expected: &NetworkSnapshot) -> Result<File> {
        self.lease_selected_snapshot(expected, false, libc::LOCK_EX)
    }

    /// Owner permission administration may fence the selected revision while a
    /// valid draft candidate still awaits recovery. The shared lease keeps
    /// that exact selection stable and blocks publication of the candidate.
    pub(crate) fn lease_app_admin_snapshot(&self, expected: &NetworkSnapshot) -> Result<File> {
        self.lease_selected_snapshot(expected, true, libc::LOCK_SH)
    }

    fn lease_selected_snapshot(
        &self,
        expected: &NetworkSnapshot,
        allow_pending: bool,
        lock: i32,
    ) -> Result<File> {
        self.check()?;
        let guard = acquire_lease(self.key.root(), lock)?;
        let selected = self.read_path(&self.key.root().join(SELECTED))?;
        if &selected != expected
            || self
                .pending()?
                .is_some_and(|pending| !allow_pending || !pending.successor_of(&selected))
        {
            return Err(refused());
        }
        files::lease_current(&self.key.root().join(LOCK), &guard)?;
        self.check()?;
        Ok(guard)
    }

    /// Hold the protected revision stable through a render-only callback.
    /// Lifecycle is held by the caller, in the same order as a durable update.
    pub(crate) fn publish_snapshot<T>(
        &self,
        expected: &NetworkSnapshot,
        publish: impl FnOnce() -> T,
    ) -> Result<T> {
        let _guard = self.lease_snapshot(expected)?;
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
        if known.request != view_mutation_request(operation, known.parent, body) {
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
    #[cfg(test)]
    pub(crate) fn update_intent(
        &self,
        operation: Id,
        parent: Id,
        intent: Id,
        body: &[u8],
    ) -> Result<NetworkSnapshot> {
        self.update_intent_checked(operation, parent, intent, body, || Ok(()))
    }

    pub(crate) fn update_intent_checked(
        &self,
        operation: Id,
        parent: Id,
        intent: Id,
        body: &[u8],
        check: impl FnOnce() -> Result<()>,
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
        let request = view_mutation_request(operation, parent, body);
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
        check()?;
        let mut next = old;
        next.body.zeroize();
        next.body = body.to_vec();
        let op = Operation {
            id: operation,
            intent,
            request,
            parent,
        };
        self.publish_update(next, op, self.pending()?, &guard)
    }

    /// Bind the disposition before consequential approval. An exact replay
    /// uses the selected record or explicit reconciliation, never a new claim.
    pub(crate) fn fix_batch(&self, parent: Id, record: &BatchRecord) -> Result<NetworkSnapshot> {
        record.validate()?;
        self.update_batch(parent, |next| {
            if next.batch_by_id(record.id).is_some()
                || record.parts.iter().any(|part| part.request_hash.is_some())
            {
                return Err(refused());
            }
            next.batches.push(record.clone());
            Ok(record.disposition_operation())
        })
    }

    /// Before publishing an approved native original, durably fix its exact
    /// request hash. Reopening uses the owning original route and request. A
    /// missing original after this boundary remains uncertain.
    pub(crate) fn associate_batch_original(
        &self,
        parent: Id,
        batch_id: Id,
        index: usize,
        request_hash: Id,
    ) -> Result<NetworkSnapshot> {
        if request_hash == [0; 32] {
            return Err(refused());
        }
        self.update_batch(parent, |next| {
            let batch = next
                .batches
                .iter_mut()
                .find(|batch| batch.id == batch_id)
                .ok_or_else(refused)?;
            let operation = batch
                .association_operation(index, request_hash)
                .ok_or_else(refused)?;
            let (prior, remaining) = batch.parts.split_at_mut(index);
            let part = remaining.first_mut().ok_or_else(refused)?;
            if part.request_hash.is_some() || prior.iter().any(|part| part.request_hash.is_none()) {
                return Err(refused());
            }
            part.request_hash = Some(request_hash);
            Ok((operation, request_hash))
        })
    }

    fn update_batch(
        &self,
        parent: Id,
        update: impl FnOnce(&mut NetworkSnapshot) -> Result<(Id, Id)>,
    ) -> Result<NetworkSnapshot> {
        self.check()?;
        let guard = lease(self.key.root())?;
        let mut next = self.read_path(&self.key.root().join(SELECTED))?;
        if self.pending()?.is_some() {
            return Err(WalletError::PersistenceUncertain);
        }
        if next.digest() != parent {
            return Err(refused());
        }
        let (id, intent) = update(&mut next)?;
        let operation = Operation {
            id,
            intent,
            request: batch_mutation_request(id, parent, intent),
            parent,
        };
        self.publish_update(next, operation, None, &guard)
    }

    fn publish_update(
        &self,
        mut next: NetworkSnapshot,
        operation: Operation,
        pending: Option<NetworkSnapshot>,
        guard: &File,
    ) -> Result<NetworkSnapshot> {
        next.revision += 1;
        next.parent = Some(operation.parent);
        next.operations.push(operation);
        if pending.is_some_and(|candidate| candidate != next) {
            return Err(WalletError::PersistenceUncertain);
        }
        self.publish(&next, guard)?;
        Ok(next)
    }
    pub(crate) fn reconcile(&self, operation: Id) -> Result<Option<NetworkSnapshot>> {
        self.reconcile_matching(operation, None, None)
    }
    pub(crate) fn reconcile_intent(
        &self,
        operation: Id,
        intent: Id,
    ) -> Result<Option<NetworkSnapshot>> {
        self.reconcile_matching(operation, Some(intent), None)
    }
    pub(crate) fn reconcile_verified_draft(
        &self,
        account: &crate::native_network::AccountRoute,
        expected_network: Id,
        payer: Option<Id>,
    ) -> Result<(
        NetworkSnapshot,
        Option<crate::native_network::DraftMutation>,
    )> {
        self.check()?;
        let guard = lease(self.key.root())?;
        let selected = self.read_path(&self.key.root().join(SELECTED))?;
        let pending = self.pending()?;
        files::lease_current(&self.key.root().join(LOCK), &guard)?;
        self.check()?;
        let Some(candidate) = pending else {
            return Ok((selected, None));
        };
        if !candidate.successor_of(&selected) {
            return Err(WalletError::PersistenceUncertain);
        }
        let operation = candidate.operations.last().ok_or_else(refused)?;
        use crate::native_network::NativeNetwork;
        let receipt = if selected.batches != candidate.batches {
            // The authenticated successor validates the exact batch fix or
            // ordered association operation. Also bind the unchanged working
            // draft to the freshly opened account and installed network.
            let changed = candidate
                .batches
                .iter()
                .find(|record| selected.batch_by_id(record.id) != Some(*record))
                .ok_or(WalletError::PersistenceUncertain)?;
            NativeNetwork::check_batch_handoff_candidate(
                selected.bytes(),
                account,
                expected_network,
                changed,
            )?;
            None
        } else if let Some(finish) = NativeNetwork::recognize_batch_finish_candidate(
            &selected,
            &candidate,
            account,
            expected_network,
            operation.id,
            operation.intent,
        )? {
            Some(finish)
        } else if NativeNetwork::recognize_interrupted_app_draft(
            selected.bytes(),
            candidate.bytes(),
            account,
            expected_network,
            operation.id,
            operation.intent,
        )? {
            None
        } else {
            Some(NativeNetwork::recognize_verified_draft_candidate(
                selected.bytes(),
                candidate.bytes(),
                account,
                expected_network,
                operation.id,
                operation.intent,
                payer,
            )?)
        };
        self.publish(&candidate, &guard)?;
        Ok((candidate, receipt))
    }
    fn reconcile_matching(
        &self,
        operation: Id,
        intent: Option<Id>,
        bound_candidate: Option<Id>,
    ) -> Result<Option<NetworkSnapshot>> {
        self.check()?;
        if operation == [0; 32] {
            return Err(refused());
        }
        let guard = lease(self.key.root())?;
        let selected = self.read_path(&self.key.root().join(SELECTED))?;
        let Some(candidate) = self.pending()? else {
            if bound_candidate.is_some_and(|bound| selected.digest() != bound) {
                return Err(WalletError::PersistenceUncertain);
            }
            let found = match intent {
                Some(intent) => selected.has_intent(operation, intent)?,
                None => selected
                    .operations
                    .iter()
                    .any(|entry| entry.id == operation),
            };
            self.resync_selected()?;
            files::lease_current(&self.key.root().join(LOCK), &guard)?;
            self.check()?;
            return Ok(found.then_some(selected));
        };
        if !candidate.successor_of(&selected)
            || bound_candidate.is_some_and(|bound| candidate.digest() != bound)
            || candidate
                .operations
                .last()
                .is_none_or(|o| o.id != operation || intent.is_some_and(|i| o.intent != i))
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
        assert!(matches!(
            custody.pending_batch_operation(),
            Err(WalletError::PersistenceUncertain)
        ));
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
    fn batch_disposition_and_exact_original_survive_candidate_interruption() {
        let (root, mut custody) = custody();
        let store = custody
            .open_network_view(credential(), b"canonical draft retained separately")
            .unwrap();
        let initial = store.snapshot().unwrap();
        assert!(
            !std::str::from_utf8(&initial.encode().unwrap())
                .unwrap()
                .contains("\"batches\"")
        );
        let (source, draft, revision, plan) = ([31; 32], [32; 32], [33; 32], [34; 32]);
        assert!(
            BatchRecord::new(
                source,
                draft,
                revision,
                plan,
                1,
                vec![0],
                vec![(0..1, [35; 32])]
            )
            .is_err()
        );
        for invalid_precision in [vec![0, 2], vec![0, 2, u8::MAX]] {
            assert!(
                BatchRecord::new(
                    source,
                    draft,
                    revision,
                    plan,
                    3,
                    invalid_precision,
                    vec![(0..3, [35; 32])]
                )
                .is_err()
            );
        }
        let precision = vec![0, 2, 2];
        for bad in [1..3, 3..3] {
            assert!(
                BatchRecord::new(
                    source,
                    draft,
                    revision,
                    plan,
                    3,
                    precision.clone(),
                    vec![(0..2, [35; 32]), (bad, [36; 32])],
                )
                .is_err()
            );
        }
        let split = BatchRecord::new(
            source,
            draft,
            revision,
            plan,
            3,
            precision.clone(),
            vec![(0..2, [35; 32]), (2..3, [36; 32])],
        )
        .unwrap();
        let atomic = BatchRecord::new(
            source,
            draft,
            revision,
            [37; 32],
            3,
            precision.clone(),
            vec![(0..3, [38; 32])],
        )
        .unwrap();
        assert_eq!(split.id, atomic.id);
        assert_ne!(split.fix_operation(), atomic.fix_operation());
        assert_ne!(split.child_id(0), split.child_id(1));
        assert_eq!(split.child_id(0).unwrap().len(), 32);

        fail_after_next_candidate();
        assert!(matches!(
            store.fix_batch(initial.digest(), &split),
            Err(WalletError::PersistenceUncertain)
        ));
        assert!(matches!(
            store.fix_batch(initial.digest(), &atomic),
            Err(WalletError::PersistenceUncertain)
        ));
        let (still_initial, pending) = store.snapshot_for_reconciliation().unwrap();
        assert_eq!(still_initial, initial);
        assert_eq!(pending, Some(split.fix_operation()));
        assert_eq!(custody.pending_batch_operation().unwrap(), pending);
        assert!(store.reconcile(atomic.fix_operation()).is_err());
        let fixed = store.reconcile(split.fix_operation()).unwrap().unwrap();
        assert_eq!(fixed.batch(source, draft, revision), Some(&split));
        assert_eq!(fixed.bytes(), initial.bytes());
        assert!(store.fix_batch(fixed.digest(), &atomic).is_err());
        let next_revision = BatchRecord::new(
            source,
            draft,
            [39; 32],
            plan,
            3,
            precision.clone(),
            vec![(0..3, [38; 32])],
        )
        .unwrap();
        assert_ne!(split.child_id(0), next_revision.child_id(0));
        let request = [40; 32];
        assert!(
            store
                .associate_batch_original(initial.digest(), split.id, 0, request)
                .is_err()
        );
        assert!(
            store
                .associate_batch_original(fixed.digest(), split.id, 1, request)
                .is_err()
        );
        fail_after_next_candidate();
        assert!(matches!(
            store.associate_batch_original(fixed.digest(), split.id, 0, request),
            Err(WalletError::PersistenceUncertain)
        ));
        drop(store);
        drop(custody);

        let original_operation = split.association_operation(0, request).unwrap();
        let mut custody =
            ProtectedSetup::open(&root.join("custody"), [8; 32], credential()).unwrap();
        assert_eq!(
            custody.pending_batch_operation().unwrap(),
            Some(original_operation)
        );
        let store = custody.open_network_view(credential(), b"unused").unwrap();
        assert_eq!(
            store.snapshot_for_reconciliation().unwrap(),
            (fixed, Some(original_operation))
        );
        for wrong in [
            split.association_operation(0, [41; 32]),
            split.association_operation(1, request),
        ] {
            assert!(store.reconcile(wrong.unwrap()).is_err());
        }
        let selected = store.reconcile(original_operation).unwrap().unwrap();
        assert_eq!(custody.pending_batch_operation().unwrap(), None);
        let record = selected.batch_by_id(split.id).unwrap();
        assert_eq!(record.child_id(0), split.child_id(0));
        assert_eq!(record.precision, precision);
        assert_eq!(record.parts[0].request_hash, Some(request));
        assert_eq!(record.parts[1].request_hash, None);
        for repeated in [request, [41; 32]] {
            assert!(
                store
                    .associate_batch_original(selected.digest(), record.id, 0, repeated)
                    .is_err()
            );
        }
        assert!(
            store
                .associate_batch_original(selected.digest(), record.id, 1, request)
                .is_err()
        );
        let updated = store
            .update(
                [42; 32],
                selected.digest(),
                b"original draft body no longer present",
            )
            .unwrap();
        let renewed = store.fix_batch(updated.digest(), &next_revision).unwrap();
        assert_eq!(renewed.batch(source, draft, revision), Some(record));
        assert_eq!(
            renewed.batch(source, draft, next_revision.revision),
            Some(&next_revision)
        );
        drop(store);
        drop(custody);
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
