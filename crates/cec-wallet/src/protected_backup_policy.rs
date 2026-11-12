//! Original-wallet protected standing consent and finite no-prune revision lineage.
//! Native admission owns approval, scope, credential and directory validation.
//! This DATA record never unlocks custody or grants independent export authority.
use super::copies::{CopySnapshot, CopyVerification};
use super::*;
use crate::protected_records::{OVERHEAD, RecordPurpose, SelectedRecordKey};
use crate::wallet_recovery_package::files;
use std::sync::Arc;

const SELECTED: &str = "backup-policy-v1";
const CANDIDATE: &str = "backup-policy-v1-candidate";
const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_TERMS: usize = 128 * 1024;
const MAX_FROZEN: usize = 1024 * 1024;
pub(crate) const MAX_ORIGINALS: usize = 4;
const MAX_REVISIONS: usize = 16;
const MAX_OPERATIONS: usize = 64;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PolicyRevision {
    pub(crate) id: Id,
    pub(crate) policy_id: Id,
    pub(crate) revision: u64,
    pub(crate) parent: Option<Id>,
    pub(crate) approval: Id,
    pub(crate) enabled: bool,
    pub(crate) terms: Vec<u8>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RevisionOriginal {
    pub(crate) id: Id,
    pub(crate) policy_revision: Id,
    pub(crate) destination: Id,
    pub(crate) source_change: Id,
    pub(crate) package_id: Id,
    pub(crate) copy_id: Id,
    pub(crate) capture_id: Id,
    pub(crate) parent_selected: Option<Id>,
    /// Small exact association to the owning protected export plan, never the
    /// full portable body or a persistent opening credential.
    pub(crate) frozen: Vec<u8>,
    pub(crate) verified: Option<CopyVerification>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Operation {
    id: Id,
    request: Id,
    parent: Id,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    destination: Id,
    original: Id,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BackupPolicySnapshot {
    version: u8,
    scope: Scope,
    generation: u64,
    parent: Option<Id>,
    revisions: Vec<PolicyRevision>,
    originals: Vec<RevisionOriginal>,
    selections: Vec<Selection>,
    operations: Vec<Operation>,
}
#[derive(Clone, Serialize)]
pub(crate) enum PolicyChange {
    Approve {
        policy_id: Id,
        approval: Id,
        terms: Vec<u8>,
    },
    Disable,
    Prepare {
        original: RevisionOriginal,
    },
}
#[derive(Clone, Serialize)]
pub(crate) struct PolicyMutation {
    pub(crate) operation: Id,
    pub(crate) expected_parent: Id,
    pub(crate) change: PolicyChange,
}
#[derive(Serialize)]
enum Change<'a> {
    Ordinary(&'a PolicyChange),
    Verified {
        original: Id,
        receipt: &'a CopyVerification,
    },
}
macro_rules! redacted_debug { ($($t:ty),*) => { $( impl std::fmt::Debug for $t {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {f.write_str(concat!(stringify!($t),"([REDACTED])"))}
})* }; }
redacted_debug!(
    PolicyRevision,
    RevisionOriginal,
    BackupPolicySnapshot,
    BackupPolicyStore,
    PolicyChange,
    PolicyMutation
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
fn absent(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(_) => Err(WalletError::Io),
    }
}
impl BackupPolicySnapshot {
    fn empty(scope: Scope) -> Self {
        Self {
            version: 1,
            scope,
            generation: 0,
            parent: None,
            revisions: vec![],
            originals: vec![],
            selections: vec![],
            operations: vec![],
        }
    }
    pub(crate) fn digest(&self) -> Id {
        digest(
            b"CEC-S04-POLICY-SNAPSHOT-v1\0",
            &serde_json::to_vec(self).expect("closed codec"),
        )
    }
    pub(crate) fn scope(&self) -> Scope {
        self.scope
    }
    pub(crate) fn policy(&self) -> Option<&PolicyRevision> {
        self.revisions.last()
    }
    pub(crate) fn revisions(&self) -> &[PolicyRevision] {
        &self.revisions
    }
    pub(crate) fn originals(&self) -> &[RevisionOriginal] {
        &self.originals
    }
    pub(crate) fn original(&self, id: Id) -> Result<&RevisionOriginal> {
        self.originals
            .iter()
            .find(|o| o.id == id)
            .ok_or_else(refused)
    }
    pub(crate) fn selected(&self, destination: Id) -> Option<&RevisionOriginal> {
        self.selections
            .iter()
            .find(|s| s.destination == destination)
            .and_then(|s| self.original(s.original).ok())
    }
    pub(crate) fn operation_parent(&self, operation: Id) -> Option<Id> {
        self.operations
            .iter()
            .find(|o| o.id == operation)
            .map(|o| o.parent)
    }
    fn validate(&self, scope: Scope) -> Result<()> {
        if self.version != 1
            || self.scope != scope
            || (self.generation == 0) != self.parent.is_none()
            || self.generation as usize != self.operations.len()
        {
            return Err(refused());
        }
        if self.revisions.len() > MAX_REVISIONS
            || self.originals.len() > MAX_ORIGINALS
            || self.operations.len() > MAX_OPERATIONS
        {
            return Err(WalletError::Limit);
        }
        let mut ids = std::collections::BTreeSet::new();
        for o in &self.operations {
            if [o.id, o.request, o.parent].contains(&[0; 32]) || !ids.insert(o.id) {
                return Err(refused());
            }
        }
        if self
            .operations
            .last()
            .is_some_and(|o| Some(o.parent) != self.parent)
        {
            return Err(refused());
        }
        let mut previous: Option<&PolicyRevision> = None;
        for (n, r) in self.revisions.iter().enumerate() {
            if [r.id, r.policy_id, r.approval].contains(&[0; 32])
                || !ids.contains(&r.id)
                || r.revision != n as u64 + 1
                || r.parent != previous.map(|p| p.id)
                || r.terms.is_empty()
                || previous.is_some_and(|p| p.policy_id != r.policy_id)
                || (!r.enabled
                    && previous.is_none_or(|p| {
                        !p.enabled || p.approval != r.approval || p.terms != r.terms
                    }))
            {
                return Err(refused());
            }
            if r.terms.len() > MAX_TERMS {
                return Err(WalletError::Limit);
            }
            previous = Some(r);
        }
        let mut originals = std::collections::BTreeSet::new();
        let mut packages = std::collections::BTreeSet::new();
        let mut copies = std::collections::BTreeSet::new();
        for o in &self.originals {
            if [
                o.id,
                o.policy_revision,
                o.destination,
                o.source_change,
                o.package_id,
                o.copy_id,
                o.capture_id,
            ]
            .contains(&[0; 32])
                || !ids.contains(&o.id)
                || !originals.insert(o.id)
                || !packages.insert(o.package_id)
                || !copies.insert(o.copy_id)
                || !self
                    .revisions
                    .iter()
                    .any(|r| r.id == o.policy_revision && r.enabled)
                || o.frozen.is_empty()
            {
                return Err(refused());
            }
            if o.frozen.len() > MAX_FROZEN {
                return Err(WalletError::Limit);
            }
            if let Some(parent) = o.parent_selected {
                let p = self.original(parent)?;
                if p.destination != o.destination
                    || p.verified.is_none()
                    || !originals.contains(&parent)
                    || parent == o.id
                {
                    return Err(refused());
                }
            }
            if let Some(f) = &o.verified {
                if f.operation == [0; 32]
                    || f.slot == [0; 16]
                    || f.digest == [0; 32]
                    || f.len == 0
                    || f.len > crate::wallet_recovery_package::MAX_CIPHERTEXT as u64
                {
                    return Err(refused());
                }
            }
        }
        let mut destinations = std::collections::BTreeSet::new();
        for s in &self.selections {
            let o = self.original(s.original)?;
            if !destinations.insert(s.destination)
                || o.destination != s.destination
                || o.verified.is_none()
            {
                return Err(refused());
            }
        }
        Ok(())
    }
    fn bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate(self.scope)?;
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?);
        if bytes.len() > MAX_BYTES {
            return Err(WalletError::Limit);
        }
        Ok(bytes)
    }
    /// Check the encoded remaining tail, including a maximum-width receipt
    /// for every unresolved original and a final disable revision.
    fn check_tail_capacity(&self) -> Result<()> {
        let mut tail = self.clone();
        let fresh = |snapshot: &BackupPolicySnapshot| -> Id {
            let mut id = [255; 32];
            while snapshot.operations.iter().any(|o| o.id == id) {
                for byte in &mut id {
                    if *byte > 0 {
                        *byte -= 1;
                        break;
                    }
                    *byte = 255;
                }
            }
            id
        };
        let append = |snapshot: &mut BackupPolicySnapshot, id: Id| {
            let parent = snapshot.digest();
            snapshot.operations.push(Operation {
                id,
                request: [255; 32],
                parent,
            });
            snapshot.generation += 1;
            snapshot.parent = Some(parent);
        };
        for index in 0..tail.originals.len() {
            if tail.originals[index].verified.is_some() {
                continue;
            }
            let operation = fresh(&tail);
            tail.originals[index].verified = Some(CopyVerification {
                operation,
                verified_at_unix_ms: u64::MAX,
                method: super::copies::CopyMethod::Password,
                slot: [255; 16],
                digest: [255; 32],
                len: crate::wallet_recovery_package::MAX_CIPHERTEXT as u64,
            });
            let original = tail.originals[index].id;
            let destination = tail.originals[index].destination;
            if let Some(s) = tail
                .selections
                .iter_mut()
                .find(|s| s.destination == destination)
            {
                s.original = original;
            } else {
                tail.selections.push(Selection {
                    destination,
                    original,
                });
            }
            append(&mut tail, operation);
        }
        if let Some(mut policy) = tail.policy().filter(|p| p.enabled).cloned() {
            let operation = fresh(&tail);
            policy.parent = Some(policy.id);
            policy.id = operation;
            policy.revision += 1;
            policy.enabled = false;
            tail.revisions.push(policy);
            append(&mut tail, operation);
        }
        tail.bytes().map(|_| ())
    }
    fn decode(bytes: &[u8], scope: Scope) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(WalletError::Limit);
        }
        let value: Self = serde_json::from_slice(bytes).map_err(|_| WalletError::Artifact)?;
        value.validate(scope)?;
        if value.bytes()?.as_slice() != bytes {
            return Err(refused());
        }
        Ok(value)
    }
}
pub(crate) struct BackupPolicyStore {
    key: SelectedRecordKey,
    scope: Scope,
    configuration: Arc<dyn Fn() -> bool + Send + Sync>,
}
impl ProtectedSetup {
    fn backup_policy_key(&self, data: &Payload) -> Result<SelectedRecordKey> {
        let mut key = Zeroizing::new([0; 32]);
        hkdf::Hkdf::<Sha256>::new(Some(&self.id), &data.root)
            .expand(b"CEC-S04-MASTER-BACKUP-POLICY-v1\0", key.as_mut())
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
    fn backup_policy_handle(&self, data: &Payload) -> Result<BackupPolicyStore> {
        if !data.backup_policy_initialized {
            return Err(refused());
        }
        Ok(BackupPolicyStore {
            key: self.backup_policy_key(data)?,
            scope: data.allocation.scope,
            configuration: self.configuration_check()?,
        })
    }
    pub(crate) fn open_backup_policy_custody(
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
            if data.backup_policy_initialized {
                return Err(refused());
            }
            let _lease = setup::protected_setup_lease(directory, id)?;
            if !absent(&directory.join(CANDIDATE))? {
                return Err(refused());
            }
            let key = this.backup_policy_key(&data)?;
            let path = directory.join(SELECTED);
            let raw = files::read(&path, MAX_BYTES + OVERHEAD)?;
            let bytes = key
                .open(&path, RecordPurpose::BackupPolicy, &raw, MAX_BYTES)
                .map_err(|_| refused())?;
            if BackupPolicySnapshot::decode(&bytes, data.allocation.scope)?
                != BackupPolicySnapshot::empty(data.allocation.scope)
            {
                return Err(refused());
            }
            let mutation = payload_mutation(
                id,
                data.allocation.request_id,
                b"backup-policy-initialized-v1",
            );
            let base = this.vault.generation();
            this.vault
                .resume_payload(mutation, base, current.unlock(), |old, new| {
                    let mut old: Payload =
                        serde_json::from_slice(old).map_err(|_| vault::Error::Invalid)?;
                    let new: Payload =
                        serde_json::from_slice(new).map_err(|_| vault::Error::Invalid)?;
                    if old.backup_policy_initialized || !new.backup_policy_initialized {
                        return Err(vault::Error::Invalid);
                    }
                    old.backup_policy_initialized = true;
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
    pub(crate) fn resume_backup_policy(&mut self, current: Credential<'_>) -> Result<()> {
        let data = self.load()?;
        if !data.backup_policy_initialized && absent(&self.directory.join(SELECTED))? {
            return Err(refused());
        }
        drop(self.open_backup_policy(current)?);
        Ok(())
    }
    pub(crate) fn open_backup_policy(
        &mut self,
        current: Credential<'_>,
    ) -> Result<BackupPolicyStore> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let mut data = self.load()?;
        if data.catalog_phase != CatalogPhase::Selected || data.allocation_receipt.is_none() {
            return Err(refused());
        }
        if !data.backup_policy_initialized {
            if absent(&self.directory.join("setup.lock"))? {
                write_metadata(&self.directory.join("setup.lock"), b"")?;
            }
            let _lease = setup::protected_setup_lease(&self.directory, self.id)?;
            let key = self.backup_policy_key(&data)?;
            let path = self.directory.join(SELECTED);
            let bytes = BackupPolicySnapshot::empty(data.allocation.scope).bytes()?;
            if !absent(&self.directory.join(CANDIDATE))? {
                return Err(WalletError::PersistenceUncertain);
            }
            if absent(&path)? {
                let encrypted = key
                    .seal(&path, RecordPurpose::BackupPolicy, &bytes, MAX_BYTES)
                    .map_err(|_| refused())?;
                setup::write_new(&path, &encrypted)?;
            } else {
                let raw = files::read(&path, MAX_BYTES + OVERHEAD)?;
                if key
                    .open(&path, RecordPurpose::BackupPolicy, &raw, MAX_BYTES)
                    .map_err(|_| refused())?
                    .as_slice()
                    != bytes.as_slice()
                {
                    return Err(refused());
                }
            }
            sync_selected(&self.directory)?;
            data.backup_policy_initialized = true;
            self.save(&data, &current, b"backup-policy-initialized-v1")?;
        }
        let store = self.backup_policy_handle(&data)?;
        let _lease = store.lease()?;
        store.read(true)?;
        store.pending()?;
        Ok(store)
    }
}
fn sync_selected(root: &Path) -> Result<()> {
    files::read(&root.join(SELECTED), MAX_BYTES + OVERHEAD)?;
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
impl BackupPolicyStore {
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
    fn read(&self, allow_pending: bool) -> Result<BackupPolicySnapshot> {
        if !allow_pending && !absent(&self.key.root().join(CANDIDATE))? {
            return Err(WalletError::PersistenceUncertain);
        }
        self.read_path(&self.key.root().join(SELECTED))
    }
    fn read_path(&self, path: &Path) -> Result<BackupPolicySnapshot> {
        let raw = files::read(path, MAX_BYTES + OVERHEAD)?;
        let bytes = self
            .key
            .open(
                &self.key.root().join(SELECTED),
                RecordPurpose::BackupPolicy,
                &raw,
                MAX_BYTES,
            )
            .map_err(|_| refused())?;
        BackupPolicySnapshot::decode(&bytes, self.scope)
    }
    fn pending(&self) -> Result<Option<BackupPolicySnapshot>> {
        let path = self.key.root().join(CANDIDATE);
        if absent(&path)? {
            Ok(None)
        } else {
            self.read_path(&path).map(Some)
        }
    }
    pub(crate) fn snapshot(&self, admit: impl Fn() -> Result<()>) -> Result<BackupPolicySnapshot> {
        self.check(&admit)?;
        let _lease = self.lease()?;
        let value = self.read(false)?;
        self.check(&admit)?;
        Ok(value)
    }
    /// Explicit acquisition exposes the authenticated selected predecessor and
    /// uncertainty separately. It never treats a pending success as selected.
    pub(crate) fn snapshot_for_reconciliation(
        &self,
        admit: impl Fn() -> Result<()>,
    ) -> Result<(BackupPolicySnapshot, Option<Id>)> {
        self.check(&admit)?;
        let _lease = self.lease()?;
        let selected = self.read(true)?;
        let pending = self
            .pending()?
            .map(|p| p.operations.last().map(|o| o.id).ok_or_else(refused))
            .transpose()?;
        self.check(&admit)?;
        Ok((selected, pending))
    }
    /// Serialize the final bounded admission marker with policy disable. The
    /// callback must not acquire this setup lease, perform KDF/helper work or
    /// create a replacement original. Lifecycle remains checked at both edges.
    pub(crate) fn with_enabled<T>(
        &self,
        policy_revision: Id,
        original_id: Id,
        admit: impl Fn() -> Result<()>,
        effect: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.check(&admit)?;
        let _lease = self.lease()?;
        let snapshot = self.read(false)?;
        let policy = snapshot
            .policy()
            .filter(|p| p.enabled && p.id == policy_revision)
            .ok_or_else(refused)?;
        let original = snapshot.original(original_id)?;
        if original.policy_revision != policy.id || original.verified.is_some() {
            return Err(refused());
        }
        self.check(&admit)?;
        let result = effect()?;
        self.check(&admit)?;
        Ok(result)
    }
    /// Resume only the already encrypted original mutation. This bookkeeping
    /// creates no new package, factor work, observation timestamp or approval.
    pub(crate) fn reconcile(
        &self,
        operation: Id,
        admit: impl Fn() -> Result<()>,
    ) -> Result<Option<BackupPolicySnapshot>> {
        self.reconcile_checked(operation, admit, || Ok(()))
    }
    pub(crate) fn reconcile_checked(
        &self,
        operation: Id,
        admit: impl Fn() -> Result<()>,
        before_select: impl Fn() -> Result<()>,
    ) -> Result<Option<BackupPolicySnapshot>> {
        self.check(&admit)?;
        let _lease = self.lease()?;
        let selected = self.read(true)?;
        if operation == [0; 32] {
            return Err(refused());
        }
        let Some(candidate) = self.pending()? else {
            before_select()?;
            self.check(&admit)?;
            return Ok(selected
                .operations
                .iter()
                .any(|o| o.id == operation)
                .then_some(selected));
        };
        if candidate.parent != Some(selected.digest())
            || candidate.generation != selected.generation + 1
            || candidate.operations.len() != selected.operations.len() + 1
            || candidate.operations[..selected.operations.len()] != selected.operations[..]
            || candidate
                .operations
                .last()
                .is_none_or(|o| o.id != operation || o.parent != selected.digest())
        {
            return Err(WalletError::PersistenceUncertain);
        }
        self.publish(&candidate, &admit, &before_select)?;
        Ok(Some(candidate))
    }
    pub(crate) fn mutate(
        &self,
        m: &PolicyMutation,
        admit: impl Fn() -> Result<()>,
    ) -> Result<BackupPolicySnapshot> {
        self.update(
            m.operation,
            m.expected_parent,
            Change::Ordinary(&m.change),
            &admit,
        )
    }
    /// Join the actual authenticated S03 selected receipt. The native caller
    /// obtains it through the owning current-session reconcile/read path.
    /// Disabled policy bookkeeping may retain an already admitted historical
    /// result; it neither re-enables the policy nor authorizes another effect.
    pub(crate) fn select_verified(
        &self,
        operation: Id,
        expected_parent: Id,
        original: Id,
        copies: &CopySnapshot,
        admit: impl Fn() -> Result<()>,
    ) -> Result<BackupPolicySnapshot> {
        self.select_verified_checked(operation, expected_parent, original, copies, admit, || {
            Ok(())
        })
    }
    pub(crate) fn select_verified_checked(
        &self,
        operation: Id,
        expected_parent: Id,
        original: Id,
        copies: &CopySnapshot,
        admit: impl Fn() -> Result<()>,
        before_select: impl Fn() -> Result<()>,
    ) -> Result<BackupPolicySnapshot> {
        self.check(&admit)?;
        let snapshot = self.read(true)?;
        let o = snapshot.original(original)?;
        let copy = copies.copy(o.copy_id)?;
        let capture = copies.capture(copy.capture)?;
        if copy.capture != o.capture_id
            || capture.package_id != o.package_id
            || copy.last_success.is_none()
        {
            return Err(refused());
        }
        crate::native_session::validate_copy_capture(
            &capture.expectations,
            capture.package_id,
            self.scope,
            None,
        )?;
        let fact = copy.last_success.as_ref().ok_or_else(refused)?;
        if copy.ciphertext != Some((fact.digest, fact.len)) {
            return Err(refused());
        }
        self.update_checked(
            operation,
            expected_parent,
            Change::Verified {
                original,
                receipt: fact,
            },
            &admit,
            &before_select,
        )
    }
    fn update(
        &self,
        operation: Id,
        expected_parent: Id,
        change: Change<'_>,
        admit: &impl Fn() -> Result<()>,
    ) -> Result<BackupPolicySnapshot> {
        self.update_checked(operation, expected_parent, change, admit, &|| Ok(()))
    }
    fn update_checked(
        &self,
        operation: Id,
        expected_parent: Id,
        change: Change<'_>,
        admit: &impl Fn() -> Result<()>,
        before_select: &impl Fn() -> Result<()>,
    ) -> Result<BackupPolicySnapshot> {
        self.check(admit)?;
        let _lease = self.lease()?;
        let old = self.read(true)?;
        if operation == [0; 32] {
            return Err(refused());
        }
        let request = digest(
            b"CEC-S04-POLICY-REQUEST-v1\0",
            &serde_json::to_vec(&(operation, expected_parent, &change))
                .map_err(|_| WalletError::Artifact)?,
        );
        if let Some(known) = old.operations.iter().find(|o| o.id == operation) {
            if known.request != request {
                return Err(refused());
            }
            if self.pending()?.is_some() {
                return Err(WalletError::PersistenceUncertain);
            }
            before_select()?;
            sync_selected(self.key.root())?;
            self.check(admit)?;
            return Ok(old);
        }
        if old.digest() != expected_parent {
            return Err(refused());
        }
        let mut next = old.clone();
        match &change {
            Change::Ordinary(PolicyChange::Approve {
                policy_id,
                approval,
                terms,
            }) => {
                // Reserve one policy revision for stopping authority.
                if next.revisions.len() >= MAX_REVISIONS - 1 {
                    return Err(WalletError::Limit);
                }
                if *policy_id == [0; 32]
                    || *approval == [0; 32]
                    || terms.is_empty()
                    || next.policy().is_some_and(|p| p.policy_id != *policy_id)
                    || next.revisions.iter().any(|p| p.approval == *approval)
                {
                    return Err(refused());
                }
                if terms.len() > MAX_TERMS {
                    return Err(WalletError::Limit);
                }
                next.revisions.push(PolicyRevision {
                    id: operation,
                    policy_id: *policy_id,
                    revision: next.revisions.len() as u64 + 1,
                    parent: next.policy().map(|p| p.id),
                    approval: *approval,
                    enabled: true,
                    terms: terms.clone(),
                });
            }
            Change::Ordinary(PolicyChange::Disable) => {
                let mut policy = next
                    .policy()
                    .filter(|p| p.enabled)
                    .cloned()
                    .ok_or_else(refused)?;
                policy.parent = Some(policy.id);
                policy.id = operation;
                policy.revision += 1;
                policy.enabled = false;
                next.revisions.push(policy);
            }
            Change::Ordinary(PolicyChange::Prepare { original }) => {
                let policy = next.policy().filter(|p| p.enabled).ok_or_else(refused)?;
                if original.policy_revision != policy.id
                    || original.id != operation
                    || original.verified.is_some()
                    || original.parent_selected != next.selected(original.destination).map(|o| o.id)
                    || next
                        .originals
                        .iter()
                        .any(|o| o.destination == original.destination && o.verified.is_none())
                {
                    return Err(refused());
                }
                if next.originals.len() >= MAX_ORIGINALS {
                    return Err(WalletError::Limit);
                }
                next.originals.push(original.clone());
            }
            Change::Verified { original, receipt } => {
                let original_index = next
                    .originals
                    .iter()
                    .position(|o| o.id == *original)
                    .ok_or_else(refused)?;
                let o = &next.originals[original_index];
                if o.verified.is_some()
                    || o.parent_selected != next.selected(o.destination).map(|s| s.id)
                {
                    return Err(refused());
                }
                let destination = o.destination;
                next.originals[original_index].verified = Some((*receipt).clone());
                if let Some(s) = next
                    .selections
                    .iter_mut()
                    .find(|s| s.destination == destination)
                {
                    s.original = *original;
                } else {
                    next.selections.push(Selection {
                        destination,
                        original: *original,
                    });
                }
            }
        }
        next.generation += 1;
        next.parent = Some(expected_parent);
        next.operations.push(Operation {
            id: operation,
            request,
            parent: expected_parent,
        });
        next.bytes()?;
        next.check_tail_capacity()?;
        if let Some(candidate) = self.pending()? {
            if candidate != next {
                return Err(WalletError::PersistenceUncertain);
            }
        }
        self.publish(&next, admit, before_select)?;
        Ok(next)
    }
    fn publish(
        &self,
        candidate: &BackupPolicySnapshot,
        admit: &impl Fn() -> Result<()>,
        before_select: &impl Fn() -> Result<()>,
    ) -> Result<()> {
        self.check(admit)?;
        before_select()?;
        let path = self.key.root().join(SELECTED);
        let stage = self.key.root().join(CANDIDATE);
        if absent(&stage)? {
            let encrypted = self
                .key
                .seal(
                    &path,
                    RecordPurpose::BackupPolicy,
                    &candidate.bytes()?,
                    MAX_BYTES,
                )
                .map_err(|_| refused())?;
            setup::write_new(&stage, &encrypted)?;
        }
        #[cfg(test)]
        if FAIL_AFTER_CANDIDATE.with(|f| f.replace(false)) {
            return Err(WalletError::PersistenceUncertain);
        }
        self.check(admit)?;
        if self.read_path(&stage)? != *candidate {
            return Err(WalletError::PersistenceUncertain);
        }
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&stage)
            .and_then(|f| f.sync_all())
            .map_err(|_| WalletError::Io)?;
        // File identity is an observation at this selection cut. After the
        // rename, only lifecycle authority may refuse publication; a later
        // file problem must be a new explicit observation, not an unrecorded
        // failure of this already selected historical receipt.
        before_select()?;
        self.check(admit)?;
        fs::rename(&stage, &path).map_err(|_| WalletError::PersistenceUncertain)?;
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
    static FAIL_AFTER_CANDIDATE:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};
    static FAIL_AFTER_SELECTION:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};
}
#[cfg(test)]
pub(crate) fn fail_next_candidate_selection() {
    FAIL_AFTER_CANDIDATE.with(|f| f.set(true));
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn credential() -> Credential<'static> {
        Credential::Password {
            slot: [1; 16],
            password: b"s04-disposable",
        }
    }
    pub(super) fn custody() -> (PathBuf, ProtectedSetup) {
        let root = std::env::temp_dir().join(format!(
            "cec-s04-policy-store-{}-{}",
            std::process::id(),
            hex::encode(random().unwrap())
        ));
        crate::secret_store::create_private_dir(&root).unwrap();
        let mut custody = ProtectedSetup::create(
            &root.join("custody"),
            [8; 32],
            Protection::Password {
                slot: [1; 16],
                password: b"s04-disposable",
            },
            [9; 32],
            [3; 32],
            "initial",
        )
        .unwrap();
        custody.allocate_initial_catalog(credential()).unwrap();
        (root, custody)
    }
    pub(super) fn approve(parent: Id) -> PolicyMutation {
        PolicyMutation {
            operation: [21; 32],
            expected_parent: parent,
            change: PolicyChange::Approve {
                policy_id: [22; 32],
                approval: [23; 32],
                terms: b"exact-native-approved-terms".to_vec(),
            },
        }
    }
    pub(super) fn original(
        id: u8,
        destination: u8,
        revision: Id,
        parent: Option<Id>,
    ) -> RevisionOriginal {
        RevisionOriginal {
            id: [id; 32],
            policy_revision: revision,
            destination: [destination; 32],
            source_change: [61; 32],
            package_id: [id + 1; 32],
            copy_id: [id + 2; 32],
            capture_id: [id + 3; 32],
            parent_selected: parent,
            frozen: b"exact-plan-digest-and-binding".to_vec(),
            verified: None,
        }
    }
    pub(super) fn prepare(parent: Id, original: RevisionOriginal) -> PolicyMutation {
        PolicyMutation {
            operation: original.id,
            expected_parent: parent,
            change: PolicyChange::Prepare { original },
        }
    }
    #[test]
    fn policy_store_encrypts_refuses_other_purpose_and_missing_initialized_state() {
        let (root, mut custody) = custody();
        assert!(custody.resume_backup_policy(credential()).is_err());
        let store = custody.open_backup_policy(credential()).unwrap();
        let first = store.snapshot(|| Ok(())).unwrap();
        let approved = store.mutate(&approve(first.digest()), || Ok(())).unwrap();
        let path = store.key.root().join(SELECTED);
        let encrypted = fs::read(&path).unwrap();
        assert!(
            !encrypted
                .windows(b"exact-native-approved-terms".len())
                .any(|w| w == b"exact-native-approved-terms")
        );
        assert!(
            store
                .key
                .open(&path, RecordPurpose::CopyRecords, &encrypted, MAX_BYTES)
                .is_err()
        );
        let data = custody.load().unwrap();
        let mut shared = Zeroizing::new([0; 32]);
        hkdf::Hkdf::<Sha256>::new(Some(&custody.id), &data.catalog_key)
            .expand(b"CEC-S04-MASTER-BACKUP-POLICY-v1\0", shared.as_mut())
            .unwrap();
        let shared = SelectedRecordKey::from_persisted(
            *shared,
            custody.id,
            store.scope.wallet_id,
            store.scope.root_ref,
            store.key.root(),
        )
        .unwrap();
        assert!(
            shared
                .open(&path, RecordPurpose::BackupPolicy, &encrypted, MAX_BYTES)
                .is_err()
        );
        let mut corrupt = encrypted.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        fs::write(&path, corrupt).unwrap();
        assert!(store.snapshot(|| Ok(())).is_err());
        fs::write(&path, encrypted).unwrap();
        assert_eq!(store.snapshot(|| Ok(())).unwrap(), approved);
        fs::remove_file(&path).unwrap();
        assert!(custody.open_backup_policy(credential()).is_err());
        assert!(!path.exists());
        drop(data);
        drop(store);
        drop(custody);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn policy_initialization_resume_rejects_unrelated_custody_candidate() {
        let (root, mut custody) = custody();
        vault::fail_next_selection();
        assert!(custody.open_backup_policy(credential()).is_err());
        drop(custody);
        let mut custody = ProtectedSetup::open_backup_policy_custody(
            &root.join("custody"),
            [8; 32],
            credential(),
        )
        .unwrap();
        custody.resume_backup_policy(credential()).unwrap();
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
                        password: b"unrelated-method"
                    }
                )
                .is_err()
        );
        let path = root.join("custody").join(VAULT_DIRECTORY).join("CANDIDATE");
        let old = fs::read(&path).unwrap();
        drop(custody);
        assert!(
            ProtectedSetup::open_backup_policy_custody(
                &root.join("custody"),
                [8; 32],
                credential()
            )
            .is_err()
        );
        assert_eq!(fs::read(path).unwrap(), old);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn policy_original_candidate_resume_replay_parent_and_disable_are_exact() {
        let (root, mut custody) = custody();
        let store = custody.open_backup_policy(credential()).unwrap();
        let first = store.snapshot(|| Ok(())).unwrap();
        let approval = approve(first.digest());
        let approved = store.mutate(&approval, || Ok(())).unwrap();
        assert_eq!(store.mutate(&approval, || Ok(())).unwrap(), approved);
        let mut changed = approval.clone();
        if let PolicyChange::Approve { terms, .. } = &mut changed.change {
            terms.push(1);
        }
        assert!(store.mutate(&changed, || Ok(())).is_err());
        let retained = original(31, 41, [21; 32], None);
        let mutation = prepare(approved.digest(), retained.clone());
        fail_next_candidate_selection();
        assert!(store.mutate(&mutation, || Ok(())).is_err());
        let candidate = fs::read(store.key.root().join(CANDIDATE)).unwrap();
        let prior = fs::read(store.key.root().join(SELECTED)).unwrap();
        let (selected, pending) = store.snapshot_for_reconciliation(|| Ok(())).unwrap();
        assert_eq!(selected, approved);
        assert_eq!(pending, Some(retained.id));
        assert!(store.reconcile([32; 32], || Ok(())).is_err());
        let mut wrong = mutation.clone();
        if let PolicyChange::Prepare { original } = &mut wrong.change {
            original.frozen.push(9);
        }
        assert!(store.mutate(&wrong, || Ok(())).is_err());
        assert_eq!(
            fs::read(store.key.root().join(CANDIDATE)).unwrap(),
            candidate
        );
        assert_eq!(fs::read(store.key.root().join(SELECTED)).unwrap(), prior);
        drop(store);
        drop(custody);
        let mut custody = ProtectedSetup::open_backup_policy_custody(
            &root.join("custody"),
            [8; 32],
            credential(),
        )
        .unwrap();
        let store = custody.open_backup_policy(credential()).unwrap();
        let resumed = store.reconcile(retained.id, || Ok(())).unwrap().unwrap();
        assert_eq!(resumed.original(retained.id).unwrap(), &retained);
        assert_eq!(
            fs::read(store.key.root().join(SELECTED)).unwrap(),
            candidate
        );
        assert_eq!(store.mutate(&mutation, || Ok(())).unwrap(), resumed);
        assert!(
            store
                .mutate(
                    &prepare(approved.digest(), original(35, 45, [21; 32], None)),
                    || Ok(())
                )
                .is_err()
        );
        let effects = std::cell::Cell::new(0);
        store
            .with_enabled(
                [21; 32],
                [31; 32],
                || Ok(()),
                || {
                    effects.set(1);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(effects.get(), 1);
        let disabled = store
            .mutate(
                &PolicyMutation {
                    operation: [71; 32],
                    expected_parent: resumed.digest(),
                    change: PolicyChange::Disable,
                },
                || Ok(()),
            )
            .unwrap();
        assert!(!disabled.policy().unwrap().enabled);
        assert_eq!(disabled.original([31; 32]).unwrap(), &retained);
        assert_eq!(disabled.revisions().len(), 2);
        assert!(
            store
                .with_enabled(
                    [21; 32],
                    [31; 32],
                    || Ok(()),
                    || {
                        effects.set(2);
                        Ok(())
                    }
                )
                .is_err()
        );
        assert_eq!(effects.get(), 1);
        assert!(
            store
                .mutate(
                    &prepare(disabled.digest(), original(35, 45, [21; 32], None)),
                    || Ok(())
                )
                .is_err()
        );
        drop(store);
        drop(custody);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn policy_capacity_defers_before_candidate_or_history_change() {
        let (root, mut custody) = custody();
        let store = custody.open_backup_policy(credential()).unwrap();
        let first = store.snapshot(|| Ok(())).unwrap();
        let mut snapshot = store.mutate(&approve(first.digest()), || Ok(())).unwrap();
        for n in 0..MAX_ORIGINALS {
            let o = original(80 + n as u8 * 4, 120 + n as u8, [21; 32], None);
            snapshot = store
                .mutate(&prepare(snapshot.digest(), o), || Ok(()))
                .unwrap();
        }
        let path = store.key.root().join(SELECTED);
        let before = fs::read(&path).unwrap();
        assert!(matches!(
            store.mutate(
                &prepare(snapshot.digest(), original(110, 130, [21; 32], None)),
                || Ok(())
            ),
            Err(WalletError::Limit)
        ));
        assert_eq!(fs::read(path).unwrap(), before);
        assert!(!store.key.root().join(CANDIDATE).exists());
        let mut oversized = snapshot.originals()[0].clone();
        oversized.frozen = vec![0; MAX_FROZEN + 1];
        assert!(matches!(
            BackupPolicySnapshot {
                originals: vec![oversized],
                ..snapshot.clone()
            }
            .bytes(),
            Err(WalletError::Limit)
        ));
        let stopped = store
            .mutate(
                &PolicyMutation {
                    operation: [140; 32],
                    expected_parent: snapshot.digest(),
                    change: PolicyChange::Disable,
                },
                || Ok(()),
            )
            .unwrap();
        assert_eq!(stopped.originals().len(), MAX_ORIGINALS);
        drop(store);
        drop(custody);
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod selection_tests {
    use super::*;
    #[test]
    fn policy_selection_keeps_destination_parent_and_disabled_history_separate() {
        let (root, mut custody) = super::tests::custody();
        let store = custody
            .open_backup_policy(super::tests::credential())
            .unwrap();
        let first = store.snapshot(|| Ok(())).unwrap();
        let approved = store
            .mutate(&super::tests::approve(first.digest()), || Ok(()))
            .unwrap();
        let predecessor = super::tests::original(31, 41, [21; 32], None);
        let prepared = store
            .mutate(
                &super::tests::prepare(approved.digest(), predecessor.clone()),
                || Ok(()),
            )
            .unwrap();
        assert!(
            store
                .mutate(
                    &super::tests::prepare(
                        prepared.digest(),
                        super::tests::original(35, 41, [21; 32], None)
                    ),
                    || Ok(())
                )
                .is_err()
        );
        let fact = CopyVerification {
            operation: [71; 32],
            verified_at_unix_ms: 12345,
            method: super::copies::CopyMethod::Password,
            slot: [1; 16],
            digest: [81; 32],
            len: 1024,
        };
        // This component tests the authenticated local CAS; the public select
        // adapter additionally requires the owning S03 genuine copy receipt.
        let selected = store
            .update(
                [72; 32],
                prepared.digest(),
                Change::Verified {
                    original: predecessor.id,
                    receipt: &fact,
                },
                &|| Ok(()),
            )
            .unwrap();
        assert_eq!(selected.selected([41; 32]).unwrap().id, predecessor.id);
        assert!(selected.selected([42; 32]).is_none());
        let successor = super::tests::original(35, 41, [21; 32], Some(predecessor.id));
        let next = store
            .mutate(
                &super::tests::prepare(selected.digest(), successor.clone()),
                || Ok(()),
            )
            .unwrap();
        assert!(
            store
                .update(
                    [73; 32],
                    prepared.digest(),
                    Change::Verified {
                        original: successor.id,
                        receipt: &fact
                    },
                    &|| Ok(())
                )
                .is_err()
        );
        let disabled = store
            .mutate(
                &PolicyMutation {
                    operation: [74; 32],
                    expected_parent: next.digest(),
                    change: PolicyChange::Disable,
                },
                || Ok(()),
            )
            .unwrap();
        let done = store
            .update(
                [75; 32],
                disabled.digest(),
                Change::Verified {
                    original: successor.id,
                    receipt: &fact,
                },
                &|| Ok(()),
            )
            .unwrap();
        assert!(!done.policy().unwrap().enabled);
        assert_eq!(done.selected([41; 32]).unwrap().id, successor.id);
        assert_eq!(
            done.original(predecessor.id)
                .unwrap()
                .verified
                .as_ref()
                .unwrap()
                .verified_at_unix_ms,
            12345
        );
        assert!(
            store
                .update(
                    [76; 32],
                    done.digest(),
                    Change::Verified {
                        original: predecessor.id,
                        receipt: &fact
                    },
                    &|| Ok(())
                )
                .is_err()
        );
        assert_eq!(store.snapshot(|| Ok(())).unwrap(), done);
        drop(store);
        drop(custody);
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod final_identity_tests {
    use super::*;
    #[test]
    fn policy_final_identity_refusal_retains_predecessor_and_exact_candidate() {
        let (root, mut custody) = super::tests::custody();
        let store = custody
            .open_backup_policy(super::tests::credential())
            .unwrap();
        let first = store.snapshot(|| Ok(())).unwrap();
        let approved = store
            .mutate(&super::tests::approve(first.digest()), || Ok(()))
            .unwrap();
        let predecessor = super::tests::original(31, 41, [21; 32], None);
        let prepared = store
            .mutate(
                &super::tests::prepare(approved.digest(), predecessor.clone()),
                || Ok(()),
            )
            .unwrap();
        let fact = CopyVerification {
            operation: [71; 32],
            verified_at_unix_ms: 12345,
            method: super::copies::CopyMethod::Password,
            slot: [1; 16],
            digest: [81; 32],
            len: 1024,
        };
        let selected = store
            .update(
                [72; 32],
                prepared.digest(),
                Change::Verified {
                    original: predecessor.id,
                    receipt: &fact,
                },
                &|| Ok(()),
            )
            .unwrap();
        let successor = super::tests::original(35, 41, [21; 32], Some(predecessor.id));
        let before = store
            .mutate(
                &super::tests::prepare(selected.digest(), successor.clone()),
                || Ok(()),
            )
            .unwrap();
        let path = store.key.root().join(SELECTED);
        let old_bytes = fs::read(&path).unwrap();
        let calls = std::cell::Cell::new(0);
        assert!(
            store
                .update_checked(
                    [75; 32],
                    before.digest(),
                    Change::Verified {
                        original: successor.id,
                        receipt: &fact
                    },
                    &|| Ok(()),
                    &|| {
                        calls.set(calls.get() + 1);
                        if calls.get() == 2 {
                            Err(refused())
                        } else {
                            Ok(())
                        }
                    }
                )
                .is_err()
        );
        assert_eq!(calls.get(), 2);
        assert_eq!(fs::read(&path).unwrap(), old_bytes);
        let (still_selected, pending) = store.snapshot_for_reconciliation(|| Ok(())).unwrap();
        assert_eq!(still_selected, before);
        assert_eq!(
            still_selected.selected([41; 32]).unwrap().id,
            predecessor.id
        );
        assert_eq!(pending, Some([75; 32]));
        let candidate = fs::read(store.key.root().join(CANDIDATE)).unwrap();
        let calls = std::cell::Cell::new(0);
        assert!(
            store
                .reconcile_checked(
                    [75; 32],
                    || Ok(()),
                    || {
                        calls.set(calls.get() + 1);
                        if calls.get() == 2 {
                            Err(refused())
                        } else {
                            Ok(())
                        }
                    }
                )
                .is_err()
        );
        assert_eq!(calls.get(), 2);
        assert_eq!(fs::read(&path).unwrap(), old_bytes);
        assert_eq!(
            fs::read(store.key.root().join(CANDIDATE)).unwrap(),
            candidate
        );
        let done = store
            .reconcile_checked([75; 32], || Ok(()), || Ok(()))
            .unwrap()
            .unwrap();
        assert_eq!(done.selected([41; 32]).unwrap().id, successor.id);
        assert_eq!(
            done.original(successor.id)
                .unwrap()
                .verified
                .as_ref()
                .unwrap()
                .verified_at_unix_ms,
            12345
        );
        assert_eq!(fs::read(&path).unwrap(), candidate);
        drop(store);
        drop(custody);
        fs::remove_dir_all(root).unwrap();
    }
}
