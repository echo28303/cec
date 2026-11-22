//! Protected installation-local app authority. The independent fence sits
//! outside the wallet directory and its backups, so restoring the wallet cannot
//! rewind the fence. Rollback of the entire outer installation is outside this model.
use crate::{
    Result, WalletError,
    protected_records::{OVERHEAD, RecordPurpose, SelectedRecordKey},
    wallet_recovery_package::files,
};
use cec_core::Id;
use ed25519_dalek::VerifyingKey;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const REGISTRY: &str = "local-app-grants-v1";
const FENCE: &str = "local-app-grant-fence-v1";
const FENCE_AAD: &str = ".local-app-grant-fence-anchor-v1";
const LOCK: &str = "local-app-grants-v1-lock";
const MAX_GRANTS: usize = 128;
pub(super) const MAX_LABEL_BYTES: usize = 96;
const MAX_REGISTRY_BYTES: usize = 192 * 1024;
const MAX_FENCE_BYTES: usize = 1024;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Grant {
    pub(super) label: String,
    pub(super) public_key: Id,
    pub(super) generation: Id,
    pub(super) scope: Id,
    pub(super) ready: bool,
    pub(super) read_own_draft: bool,
    pub(super) create_draft: bool,
    pub(super) revoked: bool,
}

impl Grant {
    pub(super) fn valid(&self) -> bool {
        self.valid_fields()
            && VerifyingKey::from_bytes(&self.public_key).is_ok_and(|key| {
                !key.is_weak()
                    && key.to_edwards().is_torsion_free()
                    && key.to_edwards().compress().to_bytes() == self.public_key
            })
    }

    fn valid_fields(&self) -> bool {
        self.generation != [0; 32]
            && self.scope != [0; 32]
            && self.public_key != [0; 32]
            && !self.label.is_empty()
            && self.label.len() <= MAX_LABEL_BYTES
            && self.label.trim() == self.label
            && !self.label.chars().any(char::is_control)
            && (self.ready || self.read_own_draft || self.create_draft)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    version: u8,
    lineage: Id,
    epoch: u64,
    grants: Vec<Grant>,
}

impl Registry {
    fn valid(&self) -> bool {
        self.version == 1
            && self.lineage != [0; 32]
            && self.epoch
                == (self.grants.len() + self.grants.iter().filter(|grant| grant.revoked).count())
                    as u64
            && !self.grants.is_empty()
            && self.grants.len() <= MAX_GRANTS
            && self.grants.iter().enumerate().all(|(index, grant)| {
                grant.valid_fields()
                    && self.grants[..index].iter().all(|earlier| {
                        earlier.generation != grant.generation
                            && (earlier.revoked
                                || grant.revoked
                                || earlier.scope != grant.scope
                                || earlier.public_key != grant.public_key)
                    })
            })
    }
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fence {
    version: u8,
    lineage: Id,
    epoch: u64,
    registry: Id,
    installation_inode: u64,
    outer_inode: u64,
    anchor_inode: u64,
    lock_inode: u64,
    lock_token: Id,
}

impl Fence {
    fn new(
        registry: &Registry,
        bytes: &[u8],
        store: &GrantStore,
        anchor: &FenceDirectory,
        lock: (u64, Id),
    ) -> Self {
        let mut digest = Sha256::new();
        digest.update(b"CEC-S14-LOCAL-APP-GRANTS-FENCE-v1\0");
        digest.update(bytes);
        Self {
            version: 1,
            lineage: registry.lineage,
            epoch: registry.epoch,
            registry: digest.finalize().into(),
            installation_inode: store.parent.1,
            outer_inode: store.outer.1,
            anchor_inode: anchor.identity.1,
            lock_inode: lock.0,
            lock_token: lock.1,
        }
    }
}

#[derive(Clone)]
pub(super) struct GrantStore {
    key: SelectedRecordKey,
    parent: (u64, u64),
    outer: (u64, u64),
    fence_directory: PathBuf,
}

struct FenceDirectory {
    path: PathBuf,
    file: File,
    identity: (u64, u64),
}

enum GrantLease {
    Absent(File),
    Present(File),
}

/// Keeps grant authority stable through the caller's dispatch or publication.
pub(super) struct GrantRead {
    _lease: File,
    registry: Option<Registry>,
    revision: Option<Id>,
}

impl GrantRead {
    pub(super) fn revision(&self) -> Option<Id> {
        self.revision
    }

    pub(super) fn grants(&self) -> &[Grant] {
        self.registry
            .as_ref()
            .map_or(&[], |registry| &registry.grants)
    }

    pub(super) fn active(&self, scope: Id, public_key: Id, generation: Id) -> Option<&Grant> {
        self.grants().iter().find(|grant| {
            !grant.revoked
                && grant.scope == scope
                && grant.public_key == public_key
                && grant.generation == generation
        })
    }
}

fn random() -> Result<Id> {
    let mut id = [0; 32];
    OsRng
        .try_fill_bytes(&mut id)
        .map_err(|_| WalletError::Entropy)?;
    if id == [0; 32] {
        return Err(WalletError::Entropy);
    }
    Ok(id)
}

impl GrantStore {
    pub(super) fn new(key: SelectedRecordKey) -> Result<Self> {
        let root_path = key.root();
        let root = fs::symlink_metadata(root_path).map_err(|_| WalletError::Permissions)?;
        let outer_path = root_path.parent().ok_or(WalletError::Permissions)?;
        let outer = fs::symlink_metadata(outer_path).map_err(|_| WalletError::Permissions)?;
        let name = Sha256::new()
            .chain_update(b"CEC-S14-LOCAL-APP-FENCE-DIRECTORY-v1\0")
            .chain_update(key.vault_id())
            .chain_update(root_path.as_os_str().as_encoded_bytes())
            .finalize();
        let fence_directory = outer_path.join(format!(
            ".cec-local-app-grant-fence-v1-{}",
            hex::encode(name)
        ));
        let store = Self {
            key,
            parent: (root.dev(), root.ino()),
            outer: (outer.dev(), outer.ino()),
            fence_directory,
        };
        store.check_root()?;
        Ok(store)
    }

    pub(super) fn read(&self) -> Result<GrantRead> {
        match self.acquire(libc::LOCK_SH, false)? {
            GrantLease::Absent(lease) => Ok(GrantRead {
                _lease: lease,
                registry: None,
                revision: None,
            }),
            GrantLease::Present(lease) => {
                let (registry, revision) = self.read_pair(&lease, &self.required_anchor()?)?;
                Ok(GrantRead {
                    _lease: lease,
                    registry: Some(registry),
                    revision: Some(revision),
                })
            }
        }
    }

    /// Only the owner action calls this method. Where continuity is lost it
    /// authorizes a fresh lineage containing just the independently approved grant.
    pub(super) fn enroll<G>(&self, grant: Grant, check: impl FnOnce() -> Result<G>) -> Result<()> {
        if !grant.valid() || grant.revoked {
            return Err(WalletError::Request);
        }
        let GrantLease::Present(lease) = self.acquire(libc::LOCK_EX, true)? else {
            return Err(WalletError::Permissions);
        };
        let anchor = self.anchor(false)?;
        let retained = match &anchor {
            Some(anchor) => self.read_pair(&lease, anchor),
            None => Err(WalletError::PersistenceUncertain),
        };
        let mut registry = match retained {
            Ok((registry, _)) => registry,
            Err(WalletError::PersistenceUncertain) => Registry {
                version: 1,
                lineage: random()?,
                epoch: 0,
                grants: Vec::new(),
            },
            Err(error) => return Err(error),
        };
        if registry.grants.iter().any(|old| {
            old.generation == grant.generation
                || (!old.revoked && old.scope == grant.scope && old.public_key == grant.public_key)
        }) {
            return Err(WalletError::RecoveryGuarded);
        }
        if registry.grants.len() == MAX_GRANTS {
            return Err(WalletError::Limit);
        }
        let _guard = check()?;
        let selected_anchor = self
            .anchor(true)?
            .ok_or(WalletError::PersistenceUncertain)?;
        if anchor.is_some_and(|anchor| anchor.identity != selected_anchor.identity) {
            return Err(WalletError::PersistenceUncertain);
        }
        registry.grants.push(grant);
        self.publish(registry, &lease, &selected_anchor)
    }

    pub(super) fn revoke<G>(
        &self,
        scope: Id,
        public_key: Id,
        generation: Id,
        check: impl FnOnce() -> Result<G>,
    ) -> Result<()> {
        let GrantLease::Present(lease) = self.acquire(libc::LOCK_EX, false)? else {
            return Err(WalletError::RecoveryGuarded);
        };
        let anchor = self.required_anchor()?;
        let (mut registry, _) = self.read_pair(&lease, &anchor)?;
        let grant = registry
            .grants
            .iter_mut()
            .find(|grant| {
                !grant.revoked
                    && grant.scope == scope
                    && grant.public_key == public_key
                    && grant.generation == generation
            })
            .ok_or(WalletError::RecoveryGuarded)?;
        let _guard = check()?;
        grant.revoked = true;
        self.publish(registry, &lease, &anchor)
    }

    fn check_root(&self) -> Result<()> {
        let root = fs::symlink_metadata(self.key.root()).map_err(|_| WalletError::Permissions)?;
        if (root.dev(), root.ino()) != self.parent {
            return Err(WalletError::Permissions);
        }
        self.key
            .validate_path(&self.key.root().join(REGISTRY), MAX_REGISTRY_BYTES)
            .map_err(|_| WalletError::Permissions)
    }

    fn check_lease(&self, lease: &File) -> Result<(u64, Id)> {
        self.check_root()?;
        files::lease_current(&self.key.root().join(LOCK), lease)?;
        let metadata = lease.metadata().map_err(|_| WalletError::Io)?;
        if metadata.dev() != self.parent.0 || metadata.len() != 32 {
            return Err(WalletError::Permissions);
        }
        let mut token = [0; 32];
        lease
            .read_exact_at(&mut token, 0)
            .map_err(|_| WalletError::Io)?;
        if token == [0; 32] {
            return Err(WalletError::Permissions);
        }
        Ok((metadata.ino(), token))
    }

    fn open_outer(&self) -> Result<File> {
        let path = self
            .fence_directory
            .parent()
            .ok_or(WalletError::Permissions)?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| WalletError::Permissions)?;
        let metadata = directory.metadata().map_err(|_| WalletError::Io)?;
        if !metadata.is_dir()
            || (metadata.dev(), metadata.ino()) != self.outer
            || fs::canonicalize(path).map_err(|_| WalletError::Permissions)? != path
        {
            return Err(WalletError::Permissions);
        }
        Ok(directory)
    }

    fn check_anchor(&self, anchor: &FenceDirectory) -> Result<()> {
        self.open_outer()?;
        let selected = fs::symlink_metadata(&anchor.path).map_err(|_| WalletError::Permissions)?;
        let opened = anchor.file.metadata().map_err(|_| WalletError::Io)?;
        if !selected.is_dir()
            || selected.uid() != unsafe { libc::geteuid() }
            || selected.mode() & 0o7777 != 0o700
            || (selected.dev(), selected.ino()) != anchor.identity
            || (opened.dev(), opened.ino()) != anchor.identity
            || selected.dev() != self.outer.0
        {
            return Err(WalletError::Permissions);
        }
        Ok(())
    }

    fn anchor(&self, create: bool) -> Result<Option<FenceDirectory>> {
        let outer = self.open_outer()?;
        let name = self
            .fence_directory
            .file_name()
            .ok_or(WalletError::Permissions)?;
        let name = CString::new(name.as_encoded_bytes()).map_err(|_| WalletError::Permissions)?;
        if create && unsafe { libc::mkdirat(outer.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(WalletError::Io);
            }
        }
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.fence_directory)
        {
            Ok(file) => file,
            Err(error) if !create && error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(_) => return Err(WalletError::Permissions),
        };
        let metadata = file.metadata().map_err(|_| WalletError::Io)?;
        let anchor = FenceDirectory {
            path: self.fence_directory.clone(),
            file,
            identity: (metadata.dev(), metadata.ino()),
        };
        self.check_anchor(&anchor)?;
        if create {
            anchor
                .file
                .sync_all()
                .and_then(|()| outer.sync_all())
                .map_err(|_| WalletError::Io)?;
            self.check_anchor(&anchor)?;
        }
        Ok(Some(anchor))
    }

    fn required_anchor(&self) -> Result<FenceDirectory> {
        self.anchor(false)?.ok_or(WalletError::PersistenceUncertain)
    }

    fn acquire(&self, mode: libc::c_int, initialize: bool) -> Result<GrantLease> {
        self.check_root()?;
        let root = self.key.root();
        let lock = root.join(LOCK);
        let initialization = if files::exists(&lock)? {
            None
        } else {
            // The wallet directory already exists even before any grant.
            // Share its lease for absence and hold it exclusively to publish
            // the first grant lock. Reads never create a lock or registry.
            let directory = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(root)
                .map_err(|_| WalletError::Permissions)?;
            let metadata = directory.metadata().map_err(|_| WalletError::Io)?;
            if (metadata.dev(), metadata.ino()) != self.parent {
                return Err(WalletError::Permissions);
            }
            if unsafe { libc::flock(directory.as_raw_fd(), mode | libc::LOCK_NB) } != 0 {
                return Err(WalletError::Busy);
            }
            self.check_root()?;
            Some(directory)
        };
        if let Some(directory) = initialization
            && !files::exists(&lock)?
        {
            if !initialize {
                if files::exists(&root.join(REGISTRY))? || self.anchor(false)?.is_some() {
                    return Err(WalletError::PersistenceUncertain);
                }
                return Ok(GrantLease::Absent(directory));
            }
            files::publish_new_bound(&lock, &random()?, self.parent)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&lock)
            .map_err(|_| WalletError::Permissions)?;
        if unsafe { libc::flock(file.as_raw_fd(), mode | libc::LOCK_NB) } != 0 {
            return Err(WalletError::Busy);
        }
        self.check_lease(&file)?;
        Ok(GrantLease::Present(file))
    }

    fn read_pair(&self, lease: &File, anchor: &FenceDirectory) -> Result<(Registry, Id)> {
        let lock = self.check_lease(lease)?;
        self.check_anchor(anchor)?;
        let registry = self.key.root().join(REGISTRY);
        let fence = anchor.path.join(FENCE);
        if !files::exists(&registry)? || !files::exists(&fence)? {
            return Err(WalletError::PersistenceUncertain);
        }
        let (registry, bytes): (Registry, _) = self.read_record(
            &registry,
            &registry,
            self.parent,
            RecordPurpose::LocalAppGrants,
            MAX_REGISTRY_BYTES,
        )?;
        let (fence, _): (Fence, _) = self.read_record(
            &fence,
            &self.key.root().join(FENCE_AAD),
            anchor.identity,
            RecordPurpose::LocalAppGrantFence,
            MAX_FENCE_BYTES,
        )?;
        if !registry.valid() || fence != Fence::new(&registry, &bytes, self, anchor, lock) {
            return Err(WalletError::PersistenceUncertain);
        }
        self.check_anchor(anchor)?;
        if self.check_lease(lease)? != lock {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok((registry, fence.registry))
    }

    fn read_record<T: DeserializeOwned + Serialize>(
        &self,
        path: &Path,
        logical: &Path,
        parent: (u64, u64),
        purpose: RecordPurpose,
        max: usize,
    ) -> Result<(T, Zeroizing<Vec<u8>>)> {
        let raw = files::read_bound(path, max + OVERHEAD, parent)?;
        let bytes = self
            .key
            .open(logical, purpose, &raw, max)
            .map_err(|_| WalletError::PersistenceUncertain)?;
        let record =
            serde_json::from_slice(&bytes).map_err(|_| WalletError::PersistenceUncertain)?;
        if serde_json::to_vec(&record)
            .map_err(|_| WalletError::PersistenceUncertain)?
            .as_slice()
            != bytes.as_slice()
        {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok((record, bytes))
    }

    fn publish(&self, mut registry: Registry, lease: &File, anchor: &FenceDirectory) -> Result<()> {
        let lock = self.check_lease(lease)?;
        self.check_anchor(anchor)?;
        registry.epoch = registry.epoch.checked_add(1).ok_or(WalletError::Limit)?;
        if !registry.valid() {
            return Err(WalletError::RecoveryGuarded);
        }
        let bytes =
            Zeroizing::new(serde_json::to_vec(&registry).map_err(|_| WalletError::Artifact)?);
        let fence = Fence::new(&registry, &bytes, self, anchor, lock);
        let fence = serde_json::to_vec(&fence).map_err(|_| WalletError::Artifact)?;
        let root = self.key.root();
        let registry_path = root.join(REGISTRY);
        let fence_path = anchor.path.join(FENCE);
        let registry = self
            .key
            .seal(
                &registry_path,
                RecordPurpose::LocalAppGrants,
                &bytes,
                MAX_REGISTRY_BYTES,
            )
            .map_err(|_| WalletError::Crypto)?;
        let fence = self
            .key
            .seal(
                &root.join(FENCE_AAD),
                RecordPurpose::LocalAppGrantFence,
                &fence,
                MAX_FENCE_BYTES,
            )
            .map_err(|_| WalletError::Crypto)?;
        // Advance the independent fence durably first. An interrupted pair
        // leaves the previous registry unable to authorize any app requests.
        self.replace(&fence_path, &fence, lease, anchor.identity)?;
        let selected_lock = self
            .replace(&registry_path, &registry, lease, self.parent)
            .and_then(|()| self.check_anchor(anchor))
            .and_then(|()| self.check_lease(lease))
            .map_err(|_| WalletError::PersistenceUncertain)?;
        if selected_lock != lock {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(())
    }

    fn replace(&self, path: &Path, bytes: &[u8], lease: &File, parent: (u64, u64)) -> Result<()> {
        let parent_path = path.parent().ok_or(WalletError::Permissions)?;
        let stage = parent_path.join(format!(
            ".local-app-grants-stage-{}",
            hex::encode(random()?)
        ));
        let check_parent = || {
            let current =
                fs::symlink_metadata(parent_path).map_err(|_| WalletError::Permissions)?;
            if (current.dev(), current.ino()) != parent || !current.is_dir() {
                return Err(WalletError::Permissions);
            }
            Ok(())
        };
        let result = (|| {
            files::publish_new_bound(&stage, bytes, parent)?;
            self.check_lease(lease)?;
            check_parent()?;
            files::exists(path)?;
            fs::rename(&stage, path).map_err(|_| WalletError::PersistenceUncertain)?;
            files::resync_bound(path, bytes, parent).map_err(|_| WalletError::PersistenceUncertain)
        })();
        if result.is_err()
            && self.check_lease(lease).is_ok()
            && check_parent().is_ok()
            && files::exists(&stage).unwrap_or(false)
        {
            let _ = files::remove_exact(&stage, bytes);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn store(root: &Path) -> GrantStore {
        GrantStore::new(
            SelectedRecordKey::from_persisted([1; 32], [2; 32], [3; 32], [4; 32], root).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn independent_fence_refuses_old_grants_and_exact_reenrollment_starts_fresh() {
        let outer = std::env::temp_dir().join(format!(
            "cec-s14-app-grants-{}",
            hex::encode(random().unwrap())
        ));
        crate::secret_store::create_private_dir(&outer).unwrap();
        let outer = fs::canonicalize(outer).unwrap();
        let root = outer.join("wallet");
        crate::secret_store::create_private_dir(&root).unwrap();
        let grants = store(&root);
        let app = Grant {
            label: "App A".into(),
            public_key: SigningKey::from_bytes(&[6; 32]).verifying_key().to_bytes(),
            generation: [7; 32],
            scope: [8; 32],
            ready: true,
            read_own_draft: false,
            create_draft: true,
            revoked: false,
        };
        let absent = grants.read().unwrap();
        assert!(absent.grants().is_empty());
        assert_eq!(absent.revision(), None);
        let current = store(&root);
        assert!(matches!(
            current.enroll(app.clone(), || Ok(())),
            Err(WalletError::Busy)
        ));
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        assert_eq!(fs::read_dir(&outer).unwrap().count(), 1);
        drop(absent);

        grants.enroll(app.clone(), || Ok(())).unwrap();
        let fence_path = grants.fence_directory.join(FENCE);
        assert_eq!(
            fence_path.parent().unwrap().parent().unwrap(),
            outer.as_path()
        );
        assert_eq!(
            fs::symlink_metadata(&grants.fence_directory)
                .unwrap()
                .mode()
                & 0o7777,
            0o700
        );
        let old = fs::read(root.join(REGISTRY)).unwrap();
        let old_fence = fs::read(&fence_path).unwrap();
        let old_lock = fs::read(root.join(LOCK)).unwrap();
        let read = current.read().unwrap();
        assert_eq!(read.grants().len(), 1);
        let enrolled_revision = read.revision().unwrap();
        assert_eq!(grants.read().unwrap().revision(), Some(enrolled_revision));
        assert!(
            read.active(app.scope, app.public_key, app.generation)
                .is_some()
        );
        assert!(matches!(
            grants.revoke(app.scope, app.public_key, app.generation, || Ok(())),
            Err(WalletError::Busy)
        ));
        drop(read);
        grants
            .revoke(app.scope, app.public_key, app.generation, || Ok(()))
            .unwrap();
        assert!(matches!(
            current.enroll(app.clone(), || Ok(())),
            Err(WalletError::RecoveryGuarded)
        ));
        let read = store(&root).read().unwrap();
        assert_eq!(read.grants().len(), 1);
        assert_ne!(read.revision().unwrap(), enrolled_revision);
        assert!(read.grants()[0].revoked);
        assert!(
            read.active(app.scope, app.public_key, app.generation)
                .is_none()
        );
        drop(read);

        let revoked_fence = fs::read(&fence_path).unwrap();
        assert_ne!(revoked_fence, old_fence);
        fs::write(root.join(REGISTRY), old).unwrap();
        fs::write(root.join(LOCK), old_lock).unwrap();
        // Installing a complete old authority bundle in the wallet cannot
        // replace the trusted fence at its independent exterior location.
        files::publish_new(&root.join(FENCE), &old_fence).unwrap();
        assert_eq!(fs::read(&fence_path).unwrap(), revoked_fence);
        assert!(matches!(
            store(&root).read(),
            Err(WalletError::PersistenceUncertain)
        ));
        fs::remove_file(root.join(LOCK)).unwrap();
        assert!(matches!(
            store(&root).read(),
            Err(WalletError::PersistenceUncertain)
        ));
        let replacement = Grant {
            generation: [9; 32],
            ..app.clone()
        };
        let current = store(&root);
        current.enroll(replacement.clone(), || Ok(())).unwrap();
        let read = store(&root).read().unwrap();
        assert_eq!(read.grants().len(), 1);
        assert!(
            read.active(app.scope, app.public_key, app.generation)
                .is_none()
        );
        assert!(
            read.active(app.scope, app.public_key, replacement.generation)
                .is_some()
        );
        drop(read);
        fs::remove_file(fence_path).unwrap();
        assert!(matches!(
            current.read(),
            Err(WalletError::PersistenceUncertain)
        ));
        fs::remove_dir_all(outer).unwrap();
    }
}
