//! Explicitly enabled, separable encrypted display annotations. No financial
//! record refers to this allocation; annotations grant no financial authority.
//! Removal rewrites this mutable allocation, never a selected native object.
//! Historical exports, filesystem remnants and copied keys may still exist.
use crate::{Id, Result, WalletError, secret_store::EncryptedStore, wallet_store::WalletStore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Component, Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

const SCHEMA: &str = "cec-pndr-optional-display-history-v1";
const MAX_ROWS: usize = 64;
const MAX_TEXT: usize = 4096;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Annotation {
    id: Id,
    command: Id,
    text: Vec<u8>,
}
impl Drop for Annotation {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Records {
    schema: String,
    wallet: Id,
    rows: Vec<Annotation>,
}

/// Closed object classes: there is no raw native key/path deletion interface.
pub(crate) enum HistoryTarget {
    Annotation(Id),
    FinancialRecord(Id),
}

pub(crate) struct OptionalHistory {
    encrypted: EncryptedStore,
    records: Records,
    uncommitted: bool,
}

// Reject aliases, symlink ancestors, nested critical allocations and caller
// paths that select the financial wallet/keyring, before opening any files.
fn resolved(path: &Path, creating: bool) -> Result<PathBuf> {
    if !path.is_absolute()
        || path
            .components()
            .any(|p| !matches!(p, Component::RootDir | Component::Normal(_)))
    {
        return Err(WalletError::Permissions);
    }
    let mut checked = PathBuf::from("/");
    let parts: Vec<_> = path.components().skip(1).collect();
    for (index, part) in parts.iter().enumerate() {
        checked.push(part.as_os_str());
        match std::fs::symlink_metadata(&checked) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => (),
            Err(error)
                if creating
                    && index + 1 == parts.len()
                    && error.kind() == std::io::ErrorKind::NotFound =>
            {
                ()
            }
            _ => return Err(WalletError::Permissions),
        }
    }
    Ok(checked)
}
fn separate(
    wallet: &mut WalletStore,
    data: &Path,
    keys: &Path,
    creating: bool,
    supplied: bool,
) -> Result<()> {
    if !supplied {
        crate::secret_store::refuse_managed(wallet.joint_head()?.keyring_directory())?;
        crate::secret_store::refuse_managed(data)?;
        crate::secret_store::refuse_managed(keys)?;
    }
    let data = resolved(data, creating)?;
    let keys = resolved(keys, creating)?;
    let head = wallet.joint_head()?;
    let indexed = head
        .objects_directory()
        .parent()
        .ok_or(WalletError::Artifact)?;
    // The maintained wallet factory retains its original encrypted allocation
    // alongside indexed-objects-v2. Both belong to the financial wallet; a
    // sibling under that wallet is not an independent optional allocation.
    let native = if indexed
        .file_name()
        .is_some_and(|name| name == "indexed-objects-v2")
    {
        indexed.parent().ok_or(WalletError::Artifact)?
    } else {
        indexed
    };
    let critical = [
        resolved(native, false)?,
        resolved(head.keyring_directory(), false)?,
    ];
    let overlaps = |a: &Path, b: &Path| a.starts_with(b) || b.starts_with(a);
    if overlaps(&data, &keys)
        || critical
            .iter()
            .any(|p| overlaps(&data, p) || overlaps(&keys, p))
    {
        return Err(WalletError::Permissions);
    }
    Ok(())
}
fn wallet_binding(wallet: &mut WalletStore) -> Result<Id> {
    wallet.check_native_writable()?;
    let seed = wallet.seed_copy()?;
    let metadata = wallet.metadata()?;
    let binding = metadata.binding.as_ref().ok_or(WalletError::Network)?;
    let mut hash = Sha256::new();
    hash.update(b"CEC-PNDR-OPTIONAL-HISTORY-WALLET-v1");
    hash.update(seed.as_slice());
    hash.update(metadata.network);
    hash.update(metadata.profile);
    hash.update(binding.config);
    hash.update(binding.genesis);
    Ok(hash.finalize().into())
}
fn native_command(wallet: &mut WalletStore, command: &Id) -> Result<()> {
    let intent = wallet.intent_data(command)?;
    let request = wallet
        .pndr_send_request(command)?
        .ok_or(WalletError::Artifact)?;
    if intent.id != *command || request.command != *command || !request.matches_intent(&intent)? {
        return Err(WalletError::Artifact);
    }
    Ok(())
}
impl OptionalHistory {
    /// Owner opt-in only. No normal wallet open implicitly creates this store.
    pub(crate) fn create(wallet: &mut WalletStore, data: &Path, keys: &Path) -> Result<Self> {
        Self::create_material(wallet, data, keys, None)
    }
    /// Selected protected owner only; never an implicit startup allocation.
    pub(crate) fn create_with_identity(
        wallet: &mut WalletStore,
        data: &Path,
        keys: &Path,
        identity: &age::x25519::Identity,
    ) -> Result<Self> {
        Self::create_material(wallet, data, keys, Some(identity))
    }
    fn create_material(
        wallet: &mut WalletStore,
        data: &Path,
        keys: &Path,
        identity: Option<&age::x25519::Identity>,
    ) -> Result<Self> {
        separate(wallet, data, keys, true, identity.is_some())?;
        let records = Records {
            schema: SCHEMA.into(),
            wallet: wallet_binding(wallet)?,
            rows: vec![],
        };
        let bytes =
            Zeroizing::new(serde_json::to_vec(&records).map_err(|_| WalletError::Artifact)?);
        let encrypted = if let Some(identity) = identity {
            EncryptedStore::create_with_identity(data, keys, &bytes, identity)?
        } else {
            EncryptedStore::create(data, keys, &bytes)?
        };
        Ok(Self {
            encrypted,
            records,
            uncommitted: false,
        })
    }
    /// Missing keyring/head or changed wallet fails closed; no regeneration.
    pub(crate) fn open(wallet: &mut WalletStore, data: &Path, keys: &Path) -> Result<Self> {
        Self::open_material(wallet, data, keys, None)
    }
    pub(crate) fn open_with_identity(
        wallet: &mut WalletStore,
        data: &Path,
        keys: &Path,
        identity: &age::x25519::Identity,
    ) -> Result<Self> {
        Self::open_material(wallet, data, keys, Some(identity))
    }
    fn open_material(
        wallet: &mut WalletStore,
        data: &Path,
        keys: &Path,
        identity: Option<&age::x25519::Identity>,
    ) -> Result<Self> {
        separate(wallet, data, keys, false, identity.is_some())?;
        let expected = wallet_binding(wallet)?;
        let (encrypted, bytes) = if let Some(identity) = identity {
            EncryptedStore::open_with_identity(data, keys, identity)?
        } else {
            EncryptedStore::open(data, keys)?
        };
        let records: Records = serde_json::from_slice(&bytes).map_err(|_| WalletError::Artifact)?;
        if records.schema != SCHEMA
            || records.wallet != expected
            || records.rows.len() > MAX_ROWS
            || records.rows.iter().enumerate().any(|(index, row)| {
                row.text.len() > MAX_TEXT
                    || records.rows[..index]
                        .iter()
                        .any(|previous| previous.id == row.id)
            })
        {
            return Err(WalletError::Artifact);
        }
        for row in &records.rows {
            native_command(wallet, &row.command)?;
        }
        Ok(Self {
            encrypted,
            records,
            uncommitted: false,
        })
    }
    fn check(&mut self, wallet: &mut WalletStore) -> Result<()> {
        if self.uncommitted {
            return Err(WalletError::PersistenceUncertain);
        }
        if self.records.wallet != wallet_binding(wallet)? {
            return Err(WalletError::Artifact);
        }
        self.encrypted.check_current()
    }
    fn save(&mut self) -> Result<()> {
        // Any error, including stale ciphertext discovered before save starts,
        // poisons this handle. Uncommitted in-memory removal is never success.
        self.uncommitted = true;
        let bytes =
            Zeroizing::new(serde_json::to_vec(&self.records).map_err(|_| WalletError::Artifact)?);
        self.encrypted.save(&bytes)?;
        self.uncommitted = false;
        Ok(())
    }
    pub(crate) fn annotate(
        &mut self,
        wallet: &mut WalletStore,
        id: Id,
        command: Id,
        text: &[u8],
    ) -> Result<()> {
        self.check(wallet)?;
        native_command(wallet, &command)?;
        if text.len() > MAX_TEXT {
            return Err(WalletError::Limit);
        }
        if let Some(row) = self.records.rows.iter().find(|row| row.id == id) {
            return if row.command == command && row.text == text {
                Ok(())
            } else {
                Err(WalletError::Artifact)
            };
        }
        if self.records.rows.len() >= MAX_ROWS {
            return Err(WalletError::Limit);
        }
        self.records.rows.push(Annotation {
            id,
            command,
            text: text.to_vec(),
        });
        self.save()
    }
    pub(crate) fn annotation(
        &mut self,
        wallet: &mut WalletStore,
        id: Id,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.check(wallet)?;
        let Some(row) = self.records.rows.iter().find(|row| row.id == id) else {
            return Ok(None);
        };
        native_command(wallet, &row.command)?;
        Ok(Some(Zeroizing::new(row.text.clone())))
    }
    /// User policy applies only to the independent display copy. Eligibility
    /// comes from its closed class and retained native command, never a caller
    /// `optional`/`spent`/`imported` flag. Pending financial state is untouched.
    pub(crate) fn remove(
        &mut self,
        wallet: &mut WalletStore,
        target: HistoryTarget,
    ) -> Result<bool> {
        self.check(wallet)?;
        let id = match target {
            HistoryTarget::Annotation(id) => id,
            HistoryTarget::FinancialRecord(_id) => return Err(WalletError::Permissions),
        };
        let Some(index) = self.records.rows.iter().position(|row| row.id == id) else {
            return Ok(false);
        };
        native_command(wallet, &self.records.rows[index].command)?;
        self.records.rows.remove(index);
        self.save()?;
        Ok(true)
    }
}

/// Normal default-off wallet methods. Callers cannot supply native deletion
/// paths or bypass the wallet/command check by operating the sidecar directly.
impl crate::wallet_v2::WalletV2 {
    pub(crate) fn pndr_optional_history_create(
        &mut self,
        data: &Path,
        keys: &Path,
    ) -> Result<OptionalHistory> {
        OptionalHistory::create(&mut self.store, data, keys)
    }
    pub(crate) fn pndr_optional_history_open(
        &mut self,
        data: &Path,
        keys: &Path,
    ) -> Result<OptionalHistory> {
        OptionalHistory::open(&mut self.store, data, keys)
    }
    pub(crate) fn pndr_optional_annotate(
        &mut self,
        history: &mut OptionalHistory,
        id: Id,
        command: Id,
        text: &[u8],
    ) -> Result<()> {
        history.annotate(&mut self.store, id, command, text)
    }
    pub(crate) fn pndr_optional_annotation(
        &mut self,
        history: &mut OptionalHistory,
        id: Id,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        history.annotation(&mut self.store, id)
    }
    pub(crate) fn pndr_optional_history_remove(
        &mut self,
        history: &mut OptionalHistory,
        target: HistoryTarget,
    ) -> Result<bool> {
        history.remove(&mut self.store, target)
    }
}
