//! Bounded original-master private saved-copy observations. This is local DATA,
//! never financial, export, credential or recovery authority. Selected snapshots
//! use the S02 candidate/selection pattern; no original is pruned or overwritten.
use super::*;
use crate::protected_records::{OVERHEAD, RecordPurpose, SelectedRecordKey};
use crate::wallet_recovery_package::{files, portable::SavedFileVerification};
use std::sync::Arc;

const SELECTED: &str = "saved-copy-records-v1";
const CANDIDATE: &str = "saved-copy-records-v1-candidate";
const MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_EXPECTATIONS: usize = 8 * 1024 * 1024;
const MAX_CAPTURES: usize = 4;
const MAX_COPIES: usize = 32;
const MAX_OPERATIONS: usize = 256;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CopyCapture {
    pub(crate) package_id: Id,
    pub(crate) body_version: u8,
    pub(crate) expectations: Vec<u8>,
}
impl CopyCapture {
    /// Only the authenticated native frozen-export adapter constructs this.
    pub(crate) fn new(package_id: Id, body_version: u8, expectations: Vec<u8>) -> Result<Self> {
        let value = Self {
            package_id,
            body_version,
            expectations,
        };
        value.validate()?;
        Ok(value)
    }
    fn validate(&self) -> Result<()> {
        if self.package_id == [0; 32] || self.body_version != 3 || self.expectations.is_empty() {
            return Err(refused());
        }
        if self.expectations.len() > MAX_EXPECTATIONS {
            return Err(WalletError::Limit);
        }
        Ok(())
    }
    pub(crate) fn id(&self) -> Id {
        digest(
            b"CEC-S03-CAPTURE-v1\0",
            &serde_json::to_vec(self).expect("closed codec"),
        )
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CopyFailure {
    MissingOrUnavailable,
    OpeningRefused,
    ChangedBytes,
    PublicationFailed,
    Cancelled,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CopyMethod {
    Password,
    Passkey,
    Hardware,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyVerification {
    pub operation: Id,
    pub verified_at_unix_ms: u64,
    pub method: CopyMethod,
    pub slot: [u8; 16],
    pub(crate) digest: Id,
    pub(crate) len: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CopyObservation {
    Prepared {
        observed_at_unix_ms: u64,
    },
    Saved {
        observed_at_unix_ms: u64,
    },
    Verified {
        observed_at_unix_ms: u64,
    },
    Failed {
        observed_at_unix_ms: u64,
        kind: CopyFailure,
    },
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CopyRecord {
    pub(crate) id: Id,
    pub(crate) capture: Id,
    pub(crate) path: PathBuf,
    pub(crate) label: String,
    pub(crate) revision: Id,
    pub(crate) original_operation: Id,
    pub(crate) ciphertext: Option<(Id, u64)>,
    pub(crate) latest: CopyObservation,
    pub(crate) last_success: Option<CopyVerification>,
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
pub(crate) struct CopySnapshot {
    version: u8,
    scope: Scope,
    generation: u64,
    parent: Option<Id>,
    captures: Vec<CopyCapture>,
    copies: Vec<CopyRecord>,
    operations: Vec<Operation>,
    pub(crate) postponed: bool,
    pub(crate) last_successful: Option<Id>,
}
#[derive(Clone, Serialize)]
pub(crate) enum CopyChange {
    Prepare {
        capture: CopyCapture,
        copy_id: Id,
        path: PathBuf,
        label: String,
    },
    Saved {
        copy_id: Id,
        digest: Id,
        len: u64,
    },
    Failed {
        copy_id: Id,
        kind: CopyFailure,
    },
    Postpone {
        postponed: bool,
    },
}
#[derive(Clone, Serialize)]
pub(crate) struct CopyMutation {
    pub(crate) operation: Id,
    pub(crate) expected_parent: Id,
    pub(crate) change: CopyChange,
}
#[derive(Serialize)]
enum Change<'a> {
    Ordinary(&'a CopyChange),
    Verified {
        copy_id: Id,
        fact: &'a CopyVerification,
    },
}

macro_rules! redacted_debug { ($($t:ty),*) => { $( impl std::fmt::Debug for $t {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {f.write_str(concat!(stringify!($t),"([REDACTED])"))}
})* }; }
redacted_debug!(
    CopyCapture,
    CopyRecord,
    CopySnapshot,
    CopyChange,
    CopyMutation,
    CopyVerification,
    CopyStore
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
fn now() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .ok_or_else(refused)
}
fn absent(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(_) => Err(WalletError::Io),
    }
}
impl CopySnapshot {
    fn empty(scope: Scope) -> Self {
        Self {
            version: 1,
            scope,
            generation: 0,
            parent: None,
            captures: vec![],
            copies: vec![],
            operations: vec![],
            postponed: false,
            last_successful: None,
        }
    }
    pub(crate) fn digest(&self) -> Id {
        digest(
            b"CEC-S03-COPY-SNAPSHOT-v1\0",
            &serde_json::to_vec(self).expect("closed codec"),
        )
    }
    pub(crate) fn copies(&self) -> &[CopyRecord] {
        &self.copies
    }
    pub(crate) fn operation_parent(&self, operation: Id) -> Option<Id> {
        self.operations
            .iter()
            .find(|o| o.id == operation)
            .map(|o| o.parent)
    }
    pub(crate) fn capture(&self, id: Id) -> Result<&CopyCapture> {
        self.captures
            .iter()
            .find(|c| c.id() == id)
            .ok_or_else(refused)
    }
    pub(crate) fn copy(&self, id: Id) -> Result<&CopyRecord> {
        self.copies.iter().find(|c| c.id == id).ok_or_else(refused)
    }
    /// Reserve the finite saved/verification/failure bookkeeping tail for every
    /// outstanding original. This changes admission only, never v1 AAD or bytes.
    fn ensure_pending_tails(&self) -> Result<()> {
        let mut projected = self.clone();
        let pending: Vec<usize> = projected
            .copies
            .iter()
            .enumerate()
            .filter(|(_, c)| c.last_success.is_none())
            .map(|(i, _)| i)
            .collect();
        if projected.operations.len().saturating_add(3 * pending.len()) > MAX_OPERATIONS {
            return Err(WalletError::Limit);
        }
        for i in pending {
            let mut last = [0; 32];
            for stage in 0..3 {
                let mut id = [255u8; 32];
                id[..8].copy_from_slice(&(projected.operations.len() as u64).to_le_bytes());
                if projected.operations.iter().any(|o| o.id == id) {
                    return Err(WalletError::Limit);
                }
                let parent = [255; 32];
                projected.operations.push(Operation {
                    id,
                    request: [255; 32],
                    parent,
                });
                last = id;
                if stage == 0 {
                    projected.copies[i].revision = id;
                }
            }
            projected.copies[i].revision = last;
            projected.copies[i].ciphertext = Some((
                [255; 32],
                crate::wallet_recovery_package::MAX_CIPHERTEXT as u64,
            ));
            projected.copies[i].latest = CopyObservation::Verified {
                observed_at_unix_ms: u64::MAX,
            };
            projected.copies[i].last_success = Some(CopyVerification {
                operation: last,
                verified_at_unix_ms: u64::MAX,
                method: CopyMethod::Password,
                slot: [255; 16],
                digest: [255; 32],
                len: crate::wallet_recovery_package::MAX_CIPHERTEXT as u64,
            });
        }
        projected.generation = projected.operations.len() as u64;
        projected.parent = projected.operations.last().map(|o| o.parent);
        projected.bytes()?;
        Ok(())
    }
    pub(crate) fn ensure_backup_tail(
        &self,
        capture: &CopyCapture,
        copy: Id,
        path: &Path,
        label: &str,
    ) -> Result<()> {
        let mut projected = self.clone();
        if projected.captures.len() >= MAX_CAPTURES
            || projected.copies.len() >= MAX_COPIES
            || projected.operations.len() >= MAX_OPERATIONS
        {
            return Err(WalletError::Limit);
        }
        projected.captures.push(capture.clone());
        let operation = copy;
        projected.operations.push(Operation {
            id: operation,
            request: [255; 32],
            parent: self.digest(),
        });
        projected.copies.push(CopyRecord {
            id: copy,
            capture: capture.id(),
            path: path.to_owned(),
            label: label.to_owned(),
            revision: operation,
            original_operation: operation,
            ciphertext: None,
            latest: CopyObservation::Prepared {
                observed_at_unix_ms: u64::MAX,
            },
            last_success: None,
        });
        projected.generation += 1;
        projected.parent = Some(self.digest());
        projected.ensure_pending_tails()
    }
    fn validate(&self, scope: Scope) -> Result<()> {
        if self.version != 1
            || self.scope != scope
            || (self.generation == 0) != self.parent.is_none()
            || self.generation as usize != self.operations.len()
        {
            return Err(refused());
        }
        if self.captures.len() > MAX_CAPTURES
            || self.copies.len() > MAX_COPIES
            || self.operations.len() > MAX_OPERATIONS
        {
            return Err(WalletError::Limit);
        }
        let mut ids = std::collections::BTreeSet::new();
        for c in &self.captures {
            c.validate()?;
            crate::native_session::validate_copy_capture(
                &c.expectations,
                c.package_id,
                scope,
                None,
            )?;
            if !ids.insert(c.id()) {
                return Err(refused());
            }
        }
        ids.clear();
        for c in &self.copies {
            self.capture(c.capture)?;
            if c.id == [0; 32]
                || c.revision == [0; 32]
                || c.original_operation == [0; 32]
                || !ids.insert(c.id)
                || !c.path.is_absolute()
                || c.path.components().any(|p| {
                    matches!(
                        p,
                        std::path::Component::CurDir | std::path::Component::ParentDir
                    )
                })
                || c.path.as_os_str().len() > 4096
                || c.label.len() > 256
                || c.label.chars().any(char::is_control)
            {
                return Err(refused());
            }
            if let Some((d, n)) = c.ciphertext {
                if d == [0; 32]
                    || n == 0
                    || n > crate::wallet_recovery_package::MAX_CIPHERTEXT as u64
                {
                    return Err(refused());
                }
            }
            if let Some(f) = &c.last_success {
                if c.ciphertext != Some((f.digest, f.len))
                    || f.slot == [0; 16]
                    || f.operation == [0; 32]
                {
                    return Err(refused());
                }
            }
            if matches!(c.latest, CopyObservation::Verified { .. }) && c.last_success.is_none() {
                return Err(refused());
            }
        }
        ids.clear();
        for o in &self.operations {
            if o.id == [0; 32] || o.request == [0; 32] || o.parent == [0; 32] || !ids.insert(o.id) {
                return Err(refused());
            }
        }
        for c in &self.copies {
            if !ids.contains(&c.original_operation)
                || !ids.contains(&c.revision)
                || c.last_success
                    .as_ref()
                    .is_some_and(|f| !ids.contains(&f.operation))
            {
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
        if let Some(id) = self.last_successful {
            if self.copy(id)?.last_success.is_none() {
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

pub(crate) struct CopyStore {
    key: SelectedRecordKey,
    scope: Scope,
    configuration: Arc<dyn Fn() -> bool + Send + Sync>,
}
impl ProtectedSetup {
    fn copy_key(&self, data: &Payload) -> Result<SelectedRecordKey> {
        let mut key = Zeroizing::new([0; 32]);
        hkdf::Hkdf::<Sha256>::new(Some(&self.id), &data.root)
            .expand(b"CEC-S03-MASTER-COPY-RECORD-v1\0", key.as_mut())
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
    fn copy_handle(&self, data: &Payload) -> Result<CopyStore> {
        if !data.copy_records_initialized {
            return Err(refused());
        }
        Ok(CopyStore {
            key: self.copy_key(data)?,
            scope: data.allocation.scope,
            configuration: self.configuration_check()?,
        })
    }
    pub(crate) fn open_copy_records_custody(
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
            if data.copy_records_initialized {
                return Err(refused());
            }
            let _lease = setup::protected_setup_lease(directory, id)?;
            if !absent(&directory.join(CANDIDATE))? {
                return Err(refused());
            }
            let key = this.copy_key(&data)?;
            let path = directory.join(SELECTED);
            let raw = files::read(&path, MAX_BYTES + OVERHEAD)?;
            let bytes = key
                .open(&path, RecordPurpose::CopyRecords, &raw, MAX_BYTES)
                .map_err(|_| refused())?;
            if CopySnapshot::decode(&bytes, data.allocation.scope)?
                != CopySnapshot::empty(data.allocation.scope)
            {
                return Err(refused());
            }
            let mutation = payload_mutation(
                id,
                data.allocation.request_id,
                b"copy-records-initialized-v1",
            );
            let base = this.vault.generation();
            this.vault
                .resume_payload(mutation, base, current.unlock(), |old, new| {
                    let mut old: Payload =
                        serde_json::from_slice(old).map_err(|_| vault::Error::Invalid)?;
                    let new: Payload =
                        serde_json::from_slice(new).map_err(|_| vault::Error::Invalid)?;
                    if old.copy_records_initialized || !new.copy_records_initialized {
                        return Err(vault::Error::Invalid);
                    }
                    old.copy_records_initialized = true;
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
    pub(crate) fn resume_copy_records(&mut self, current: Credential<'_>) -> Result<()> {
        let data = self.load()?;
        if !data.copy_records_initialized && absent(&self.directory.join(SELECTED))? {
            return Err(refused());
        }
        drop(self.open_copy_records(current)?);
        Ok(())
    }
    pub(crate) fn open_copy_records(&mut self, current: Credential<'_>) -> Result<CopyStore> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let mut data = self.load()?;
        if data.catalog_phase != CatalogPhase::Selected || data.allocation_receipt.is_none() {
            return Err(refused());
        }
        if !data.copy_records_initialized {
            if absent(&self.directory.join("setup.lock"))? {
                write_metadata(&self.directory.join("setup.lock"), b"")?;
            }
            let _lease = setup::protected_setup_lease(&self.directory, self.id)?;
            let key = self.copy_key(&data)?;
            let path = self.directory.join(SELECTED);
            let bytes = CopySnapshot::empty(data.allocation.scope).bytes()?;
            if !absent(&self.directory.join(CANDIDATE))? {
                return Err(WalletError::PersistenceUncertain);
            }
            if absent(&path)? {
                let encrypted = key
                    .seal(&path, RecordPurpose::CopyRecords, &bytes, MAX_BYTES)
                    .map_err(|_| refused())?;
                setup::write_new(&path, &encrypted)?;
            } else {
                let raw = files::read(&path, MAX_BYTES + OVERHEAD)?;
                if key
                    .open(&path, RecordPurpose::CopyRecords, &raw, MAX_BYTES)
                    .map_err(|_| refused())?
                    .as_slice()
                    != bytes.as_slice()
                {
                    return Err(refused());
                }
            }
            sync_selected(&self.directory)?;
            data.copy_records_initialized = true;
            self.save(&data, &current, b"copy-records-initialized-v1")?;
        }
        let store = self.copy_handle(&data)?;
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
impl CopyStore {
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
    fn read(&self, allow_pending: bool) -> Result<CopySnapshot> {
        if !allow_pending && !absent(&self.key.root().join(CANDIDATE))? {
            return Err(WalletError::PersistenceUncertain);
        }
        self.read_path(&self.key.root().join(SELECTED))
    }
    fn read_path(&self, path: &Path) -> Result<CopySnapshot> {
        let raw = files::read(path, MAX_BYTES + OVERHEAD)?;
        let bytes = self
            .key
            .open(
                &self.key.root().join(SELECTED),
                RecordPurpose::CopyRecords,
                &raw,
                MAX_BYTES,
            )
            .map_err(|_| refused())?;
        CopySnapshot::decode(&bytes, self.scope)
    }
    fn pending(&self) -> Result<Option<CopySnapshot>> {
        let path = self.key.root().join(CANDIDATE);
        if absent(&path)? {
            Ok(None)
        } else {
            self.read_path(&path).map(Some)
        }
    }
    pub(crate) fn snapshot(&self, admit: impl Fn() -> Result<()>) -> Result<CopySnapshot> {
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
    ) -> Result<(CopySnapshot, Option<(Id, Option<Id>)>)> {
        self.check(&admit)?;
        let _lease = self.lease()?;
        let selected = self.read(true)?;
        let pending = self
            .pending()?
            .map(|p| {
                let operation = p.operations.last().ok_or_else(refused)?.id;
                let copy = p
                    .copies
                    .iter()
                    .find(|c| c.revision == operation)
                    .map(|c| c.id);
                Ok::<_, WalletError>((operation, copy))
            })
            .transpose()?;
        self.check(&admit)?;
        Ok((selected, pending))
    }
    /// Continue only this retained admitted operation. No opening, seal or fresh
    /// timestamp is generated; a saved success retains its original observation.
    pub(crate) fn reconcile(
        &self,
        operation: Id,
        admit: impl Fn() -> Result<()>,
    ) -> Result<Option<CopySnapshot>> {
        self.check(&admit)?;
        let _lease = self.lease()?;
        let selected = self.read(true)?;
        if operation == [0; 32] {
            return Err(refused());
        }
        let Some(candidate) = self.pending()? else {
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
        // A retained save or opening must still identify exact bytes until
        // its observation is selected. Recheck ciphertext without reopening
        // the package, acquiring a factor or replacing the original timestamp.
        let before_select = || {
            for copy in &candidate.copies {
                let identity = if copy.revision == operation
                    && matches!(copy.latest, CopyObservation::Saved { .. })
                {
                    copy.ciphertext
                } else {
                    copy.last_success
                        .as_ref()
                        .filter(|fact| fact.operation == operation)
                        .map(|fact| (fact.digest, fact.len))
                };
                if let Some((digest, len)) = identity {
                    let raw =
                        files::read(&copy.path, crate::wallet_recovery_package::MAX_CIPHERTEXT)?;
                    let actual: Id = Sha256::digest(&raw).into();
                    if raw.len() as u64 != len || actual != digest {
                        return Err(refused());
                    }
                }
            }
            Ok(())
        };
        self.publish(&candidate, &admit, &before_select)?;
        Ok(Some(candidate))
    }
    pub(crate) fn mutate(
        &self,
        m: &CopyMutation,
        admit: impl Fn() -> Result<()>,
    ) -> Result<CopySnapshot> {
        self.update(
            m.operation,
            m.expected_parent,
            Change::Ordinary(&m.change),
            &admit,
            &|| Ok(()),
        )
    }
    pub(crate) fn verify(
        &self,
        operation: Id,
        expected_parent: Id,
        copy_id: Id,
        receipt: &SavedFileVerification,
        admit: impl Fn() -> Result<()>,
    ) -> Result<CopySnapshot> {
        self.check(&admit)?;
        let original = self.read(true)?;
        let copy = original.copy(copy_id)?;
        let capture = original.capture(copy.capture)?;
        if receipt.package_id() != capture.package_id
            || receipt.body_version() != capture.body_version
        {
            return Err(refused());
        }
        crate::native_session::validate_copy_capture(
            &capture.expectations,
            capture.package_id,
            self.scope,
            Some(receipt.summary()),
        )?;
        receipt.verify_location(&copy.path)?;
        let method = match receipt.exercised_method() {
            crate::native_session::OpeningMethod::Password => CopyMethod::Password,
            crate::native_session::OpeningMethod::Passkey => CopyMethod::Passkey,
            crate::native_session::OpeningMethod::Hardware => CopyMethod::Hardware,
            _ => return Err(refused()),
        };
        let fact = CopyVerification {
            operation,
            verified_at_unix_ms: receipt.verified_at_unix_ms(),
            method,
            slot: receipt.exercised_slot(),
            digest: receipt.ciphertext_digest(),
            len: receipt.ciphertext_len(),
        };
        self.update(
            operation,
            expected_parent,
            Change::Verified {
                copy_id,
                fact: &fact,
            },
            &admit,
            &|| receipt.verify_location(&copy.path),
        )
    }
    fn update(
        &self,
        operation: Id,
        expected_parent: Id,
        change: Change<'_>,
        admit: &impl Fn() -> Result<()>,
        before_select: &impl Fn() -> Result<()>,
    ) -> Result<CopySnapshot> {
        self.check(admit)?;
        let _lease = self.lease()?;
        let old = self.read(true)?;
        if operation == [0; 32] {
            return Err(refused());
        }
        let request = digest(
            b"CEC-S03-COPY-REQUEST-v1\0",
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
            sync_selected(self.key.root())?;
            self.check(admit)?;
            return Ok(old);
        }
        if old.digest() != expected_parent {
            return Err(refused());
        }
        let candidate = if let Some(p) = self.pending()? {
            if p.parent != Some(expected_parent)
                || p.generation != old.generation + 1
                || p.operations.len() != old.operations.len() + 1
                || p.operations[..old.operations.len()] != old.operations[..]
                || p.operations.last()
                    != Some(&Operation {
                        id: operation,
                        request,
                        parent: expected_parent,
                    })
            {
                return Err(WalletError::PersistenceUncertain);
            }
            p
        } else {
            if old.operations.len() >= MAX_OPERATIONS {
                return Err(WalletError::Limit);
            }
            let mut next = old.clone();
            let at = now()?;
            match &change {
                Change::Ordinary(CopyChange::Prepare {
                    capture,
                    copy_id,
                    path,
                    label,
                }) => {
                    if next.operations.len() > MAX_OPERATIONS - 4 {
                        return Err(WalletError::Limit);
                    }
                    capture.validate()?;
                    if next
                        .copies
                        .iter()
                        .any(|c| c.id == *copy_id || c.path == *path)
                    {
                        return Err(refused());
                    }
                    let id = capture.id();
                    if !next.captures.iter().any(|c| c.id() == id) {
                        next.captures.push(capture.clone());
                    }
                    next.copies.push(CopyRecord {
                        id: *copy_id,
                        capture: id,
                        path: path.clone(),
                        label: label.clone(),
                        revision: operation,
                        original_operation: operation,
                        ciphertext: None,
                        latest: CopyObservation::Prepared {
                            observed_at_unix_ms: at,
                        },
                        last_success: None,
                    });
                }
                Change::Ordinary(CopyChange::Postpone { postponed }) => next.postponed = *postponed,
                _ => {
                    let id = match &change {
                        Change::Ordinary(
                            CopyChange::Saved { copy_id, .. } | CopyChange::Failed { copy_id, .. },
                        )
                        | Change::Verified { copy_id, .. } => *copy_id,
                        _ => return Err(refused()),
                    };
                    let index = next
                        .copies
                        .iter()
                        .position(|c| c.id == id)
                        .ok_or_else(refused)?;
                    let copy = &mut next.copies[index];
                    copy.revision = operation;
                    match &change {
                        Change::Ordinary(CopyChange::Saved { digest, len, .. }) => {
                            if copy.ciphertext.is_some_and(|old| old != (*digest, *len)) {
                                return Err(refused());
                            }
                            copy.ciphertext = Some((*digest, *len));
                            copy.latest = CopyObservation::Saved {
                                observed_at_unix_ms: at,
                            };
                        }
                        Change::Ordinary(CopyChange::Failed { kind, .. }) => {
                            copy.latest = CopyObservation::Failed {
                                observed_at_unix_ms: at,
                                kind: *kind,
                            }
                        }
                        Change::Verified { fact, .. } => {
                            if copy
                                .ciphertext
                                .is_some_and(|old| old != (fact.digest, fact.len))
                            {
                                return Err(refused());
                            }
                            copy.ciphertext = Some((fact.digest, fact.len));
                            copy.last_success = Some((*fact).clone());
                            copy.latest = CopyObservation::Verified {
                                observed_at_unix_ms: fact.verified_at_unix_ms,
                            };
                            next.last_successful = Some(id);
                        }
                        _ => return Err(refused()),
                    }
                    // Ciphertext identity belongs to one capture, not each path.
                    if let Some(identity) = next.copies[index].ciphertext {
                        if next.copies.iter().any(|c| {
                            c.capture == next.copies[index].capture
                                && c.ciphertext.is_some_and(|v| v != identity)
                        }) {
                            return Err(refused());
                        }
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
            next.ensure_pending_tails()?;
            next
        };
        self.publish(&candidate, admit, before_select)?;
        Ok(candidate)
    }
    fn publish(
        &self,
        candidate: &CopySnapshot,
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
                    RecordPurpose::CopyRecords,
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
    fn credential() -> Credential<'static> {
        Credential::Password {
            slot: [1; 16],
            password: b"s03-disposable",
        }
    }
    fn custody() -> (PathBuf, ProtectedSetup) {
        let root = std::env::temp_dir().join(format!(
            "cec-s03-copy-store-{}-{}",
            std::process::id(),
            hex::encode(random().unwrap())
        ));
        crate::secret_store::create_private_dir(&root).unwrap();
        let mut setup = ProtectedSetup::create(
            &root.join("custody"),
            [8; 32],
            Protection::Password {
                slot: [1; 16],
                password: b"s03-disposable",
            },
            [9; 32],
            [3; 32],
            "initial",
        )
        .unwrap();
        setup.allocate_initial_catalog(credential()).unwrap();
        (root, setup)
    }
    fn postpone(operation: u8, parent: Id, postponed: bool) -> CopyMutation {
        CopyMutation {
            operation: [operation; 32],
            expected_parent: parent,
            change: CopyChange::Postpone { postponed },
        }
    }
    #[test]
    fn copy_store_reconciles_only_original_candidates_and_preserves_uncertainty() {
        let (root, mut custody) = custody();
        let store = custody.open_copy_records(credential()).unwrap();
        let first = store.snapshot(|| Ok(())).unwrap();
        let request = postpone(21, first.digest(), true);
        FAIL_AFTER_CANDIDATE.with(|f| f.set(true));
        assert!(matches!(
            store.mutate(&request, || Ok(())),
            Err(WalletError::PersistenceUncertain)
        ));
        let pending = fs::read(store.key.root().join(CANDIDATE)).unwrap();
        let selected = fs::read(store.key.root().join(SELECTED)).unwrap();
        assert!(store.snapshot(|| Ok(())).is_err());
        let (predecessor, uncertain) = store.snapshot_for_reconciliation(|| Ok(())).unwrap();
        assert_eq!(predecessor, first);
        assert!(uncertain.is_some());
        let changed = postpone(21, first.digest(), false);
        assert!(store.mutate(&changed, || Ok(())).is_err());
        assert!(store.reconcile([22; 32], || Ok(())).is_err());
        assert_eq!(fs::read(store.key.root().join(CANDIDATE)).unwrap(), pending);
        assert_eq!(fs::read(store.key.root().join(SELECTED)).unwrap(), selected);
        drop(store);
        drop(custody);
        let mut custody =
            ProtectedSetup::open_copy_records_custody(&root.join("custody"), [8; 32], credential())
                .unwrap();
        let store = custody.open_copy_records(credential()).unwrap();
        let done = store.reconcile([21; 32], || Ok(())).unwrap().unwrap();
        assert!(done.postponed);
        assert!(done.copies().is_empty());
        assert_eq!(done.last_successful, None);
        assert_eq!(fs::read(store.key.root().join(SELECTED)).unwrap(), pending);
        assert_eq!(store.mutate(&request, || Ok(())).unwrap(), done);
        assert!(store.mutate(&changed, || Ok(())).is_err());
        let next = postpone(23, done.digest(), false);
        FAIL_AFTER_SELECTION.with(|f| f.set(true));
        assert!(store.mutate(&next, || Ok(())).is_err());
        let retained = store.reconcile([23; 32], || Ok(())).unwrap().unwrap();
        assert!(!retained.postponed);
        assert_eq!(store.mutate(&next, || Ok(())).unwrap(), retained);
        // Late revocation refuses selection and publication, retaining the exact
        // admitted candidate for explicit original reconciliation.
        let calls = std::cell::Cell::new(0);
        let last = postpone(24, retained.digest(), true);
        assert!(
            store
                .mutate(&last, || {
                    let n = calls.get() + 1;
                    calls.set(n);
                    if n >= 3 { Err(refused()) } else { Ok(()) }
                })
                .is_err()
        );
        assert!(store.key.root().join(CANDIDATE).exists());
        store.reconcile([24; 32], || Ok(())).unwrap().unwrap();
        fs::remove_file(store.key.root().join(SELECTED)).unwrap();
        assert!(store.snapshot(|| Ok(())).is_err());
        assert!(custody.open_copy_records(credential()).is_err());
        assert!(!store.key.root().join(SELECTED).exists());
        drop(store);
        drop(custody);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn copy_initialization_resume_does_not_select_an_unrelated_custody_candidate() {
        let (root, mut custody) = custody();
        assert!(custody.resume_copy_records(credential()).is_err());
        assert!(!root.join("custody").join(SELECTED).exists());
        vault::fail_next_selection();
        assert!(custody.open_copy_records(credential()).is_err());
        let path = root.join("custody").join(VAULT_DIRECTORY).join("CANDIDATE");
        let original = fs::read(&path).unwrap();
        drop(custody);
        let mut custody =
            ProtectedSetup::open_copy_records_custody(&root.join("custody"), [8; 32], credential())
                .unwrap();
        custody.resume_copy_records(credential()).unwrap();
        assert!(!path.exists());
        assert!(!original.is_empty());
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
                        password: b"unrelated retained method"
                    }
                )
                .is_err()
        );
        let unrelated = fs::read(&path).unwrap();
        drop(custody);
        assert!(
            ProtectedSetup::open_copy_records_custody(&root.join("custody"), [8; 32], credential())
                .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), unrelated);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn copy_record_domain_corruption_and_capacity_refuse_without_reset() {
        let (root, mut custody) = custody();
        let store = custody.open_copy_records(credential()).unwrap();
        let initial = store.snapshot(|| Ok(())).unwrap();
        let path = store.key.root().join(SELECTED);
        let encrypted = fs::read(&path).unwrap();
        assert!(
            store
                .key
                .open(&path, RecordPurpose::PersonalRecords, &encrypted, MAX_BYTES)
                .is_err()
        );
        // An account/Catalog sharing key cannot derive this master local key.
        let data = custody.load().unwrap();
        let mut shared = Zeroizing::new([0; 32]);
        hkdf::Hkdf::<Sha256>::new(Some(&custody.id), &data.catalog_key)
            .expand(b"CEC-S03-MASTER-COPY-RECORD-v1\0", shared.as_mut())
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
                .open(&path, RecordPurpose::CopyRecords, &encrypted, MAX_BYTES)
                .is_err()
        );
        let mut corrupt = encrypted.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        fs::write(&path, &corrupt).unwrap();
        assert!(store.snapshot(|| Ok(())).is_err());
        fs::write(&path, &encrypted).unwrap();
        let mut full = initial;
        full.generation = MAX_OPERATIONS as u64;
        full.parent = Some([3; 32]);
        full.operations = (0..MAX_OPERATIONS)
            .map(|i| {
                let mut id = [1; 32];
                id[..8].copy_from_slice(&(i as u64).to_le_bytes());
                Operation {
                    id,
                    request: [2; 32],
                    parent: [3; 32],
                }
            })
            .collect();
        store.publish(&full, &|| Ok(()), &|| Ok(())).unwrap();
        let before = fs::read(&path).unwrap();
        assert!(matches!(
            store.mutate(&postpone(98, full.digest(), true), || Ok(())),
            Err(WalletError::Limit)
        ));
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(!store.key.root().join(CANDIDATE).exists());
        drop(store);
        drop(custody);
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod backup_capacity_tests {
    use super::*;
    fn credential() -> Credential<'static> {
        Credential::Password {
            slot: [1; 16],
            password: b"s04-capacity-disposable",
        }
    }
    fn custody() -> (PathBuf, ProtectedSetup) {
        let root = std::env::temp_dir().join(format!(
            "cec-s04-copy-capacity-{}-{}",
            std::process::id(),
            hex::encode(random().unwrap())
        ));
        crate::secret_store::create_private_dir(&root).unwrap();
        let mut custody = ProtectedSetup::create(
            &root.join("custody"),
            [8; 32],
            Protection::Password {
                slot: [1; 16],
                password: b"s04-capacity-disposable",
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
    fn backup_operation_tail_exhaustion_preserves_selected_history() {
        let (root, mut custody) = custody();
        let store = custody.open_copy_records(credential()).unwrap();
        let mut selected = store.snapshot(|| Ok(())).unwrap();
        selected.operations = (0..MAX_OPERATIONS - 2)
            .map(|n| {
                let mut id = [1; 32];
                id[..8].copy_from_slice(&(n as u64).to_le_bytes());
                Operation {
                    id,
                    request: [2; 32],
                    parent: [3; 32],
                }
            })
            .collect();
        selected.generation = selected.operations.len() as u64;
        selected.parent = Some([3; 32]);
        store.publish(&selected, &|| Ok(()), &|| Ok(())).unwrap();
        let path = store.key.root().join(SELECTED);
        let before = fs::read(&path).unwrap();
        // Count admission precedes owning capture validation. This deliberately
        // opaque bounded probe cannot become an admitted cryptographic capture.
        let capture = CopyCapture::new([71; 32], 3, b"capacity probe".to_vec()).unwrap();
        assert!(matches!(
            selected.ensure_backup_tail(&capture, [72; 32], &root.join("backup.cecrp"), "backup"),
            Err(WalletError::Limit)
        ));
        // The actual store's Prepare guard must also refuse before a candidate
        // can consume the remaining receipt/reconciliation operation budget.
        let mutation = CopyMutation {
            operation: [73; 32],
            expected_parent: selected.digest(),
            change: CopyChange::Prepare {
                capture,
                copy_id: [72; 32],
                path: root.join("backup.cecrp"),
                label: "backup".into(),
            },
        };
        assert!(matches!(
            store.mutate(&mutation, || Ok(())),
            Err(WalletError::Limit)
        ));
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(store.snapshot(|| Ok(())).unwrap(), selected);
        assert!(!store.key.root().join(CANDIDATE).exists());
        drop(store);
        drop(custody);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn backup_expectation_byte_exhaustion_preserves_selected_history() {
        let (root, mut custody) = custody();
        let store = custody.open_copy_records(credential()).unwrap();
        let selected = store.snapshot(|| Ok(())).unwrap();
        let path = store.key.root().join(SELECTED);
        let before = fs::read(&path).unwrap();
        // Exercise the actual per-capture byte gate; no 64-MiB full-store
        // fixture or mock valid expectation is needed for this refusal.
        let capture = CopyCapture {
            package_id: [81; 32],
            body_version: 3,
            expectations: vec![0; MAX_EXPECTATIONS + 1],
        };
        assert!(matches!(
            selected.ensure_backup_tail(&capture, [82; 32], &root.join("backup.cecrp"), "backup"),
            Err(WalletError::Limit)
        ));
        let mutation = CopyMutation {
            operation: [83; 32],
            expected_parent: selected.digest(),
            change: CopyChange::Prepare {
                capture,
                copy_id: [82; 32],
                path: root.join("backup.cecrp"),
                label: "backup".into(),
            },
        };
        assert!(matches!(
            store.mutate(&mutation, || Ok(())),
            Err(WalletError::Limit)
        ));
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(store.snapshot(|| Ok(())).unwrap(), selected);
        assert!(!store.key.root().join(CANDIDATE).exists());
        drop(store);
        drop(custody);
        fs::remove_dir_all(root).unwrap();
    }
}
