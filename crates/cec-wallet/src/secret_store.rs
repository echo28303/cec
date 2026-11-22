//! Established age encryption and conservative, synchronized local persistence.
//! Development wrappers retain a plaintext wrapping identity. The explicit
//! supplied-material initialization route never loads that file. Neither route
//! establishes consumer protection against host or process-memory/swap access.
use crate::{Result, WalletError};
use age::{secrecy::ExposeSecret, x25519};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub const MAX_SECRET_BYTES: usize = 64 * 1024 * 1024;
const MAX_CIPHERTEXT_BYTES: usize = MAX_SECRET_BYTES + 1024 * 1024;
const SUPPLIED_ANNOTATIONS: &[u8] = b"CEC-PNDR-OPTIONAL-SUPPLIED-IDENTITY-v1\n";
const SUPPLIED_HEAD_PREFIX: &[u8] = b"CEC-PNDR-OPTIONAL-SUPPLIED-HEAD-v1\n";
const HEAD_PREFIX: &[u8] = b"CEC-PNDR-OPTIONAL-HISTORY-HEAD-v1\n";

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failpoint {
    AfterCiphertextDurable,
    AfterHeadDurable,
    KillAfterCiphertextDurable,
    KillAfterHeadDurable,
}

const INITIAL_PURPOSE: &[u8] = b"CEC-PNDR-FRESH-SETUP-v1\0";

fn supported_initial_head(keyring: &Path) -> Result<()> {
    match fs::symlink_metadata(keyring.join("current-head")) {
        Ok(_) => {
            let bytes = read_private(&keyring.join("current-head"), 4096)?;
            if !bytes.starts_with(b"CEC-PNDR-JOINT-INITIAL-v1\n")
                && !bytes.starts_with(b"CEC-WALLET-JOINT-HEAD-v2\n")
            {
                return Err(WalletError::JournalRollback);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(_) => return Err(WalletError::Io),
    }
    Ok(())
}

/// Establish a fresh wrapping identity and exact purpose-tagged setup record.
/// This record is not a serialized wallet or public replay authority. Re-entry
/// requires the original plaintext, including its context and seed identity.
pub(crate) fn prepare_initial(wallet: &Path, keyring: &Path, plaintext: &[u8]) -> Result<()> {
    prepare_initial_material(wallet, keyring, plaintext, None, None)
}

/// Caller must durably custody this independent wrapping identity before use.
/// This explicit path never reads, writes or falls back to identity.txt.
pub(crate) fn prepare_initial_with_identity(
    wallet: &Path,
    keyring: &Path,
    plaintext: &[u8],
    identity: &x25519::Identity,
) -> Result<()> {
    prepare_initial_material(wallet, keyring, plaintext, Some(identity), None)
}

/// New-format custody already retained this independent random wallet identity.
pub(crate) fn prepare_initial_with_wallet_identity(
    wallet: &Path,
    keyring: &Path,
    plaintext: &[u8],
    identity: &x25519::Identity,
    wallet_id: [u8; 32],
) -> Result<()> {
    if wallet_id == [0; 32] {
        return Err(WalletError::Request);
    }
    prepare_initial_material(wallet, keyring, plaintext, Some(identity), Some(wallet_id))
}

fn prepare_initial_material(
    wallet: &Path,
    keyring: &Path,
    plaintext: &[u8],
    supplied: Option<&x25519::Identity>,
    expected_wallet: Option<[u8; 32]>,
) -> Result<()> {
    if supplied.is_none() {
        refuse_managed(wallet)?;
        refuse_managed(keyring)?;
    }
    let managed = if supplied.is_some() {
        cec_abci::local_custody::managed_keyring(keyring)
            .map_err(crate::indexed_store::joint_error)?
    } else {
        false
    };
    if plaintext.len() > MAX_SECRET_BYTES - INITIAL_PURPOSE.len() {
        return Err(WalletError::Limit);
    }
    // Reject retired selections before creating any missing companion directory.
    if fs::symlink_metadata(keyring).is_ok() {
        private_dir(keyring)?;
        supported_initial_head(keyring)?;
        if fs::symlink_metadata(keyring.join("current-head")).is_ok() {
            // Selected wallets cannot recreate a missing companion allocation.
            private_dir(wallet)?;
            read_private(&wallet.join("enrollment.age"), MAX_CIPHERTEXT_BYTES)?;
        }
    }
    for (allocation, companion) in [(wallet, keyring), (keyring, wallet)] {
        if matches!(fs::symlink_metadata(allocation), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        {
            match fs::symlink_metadata(companion) {
                Ok(_) => {
                    private_dir(companion)?;
                    if fs::read_dir(companion)
                        .map_err(|_| WalletError::Io)?
                        .next()
                        .is_some()
                    {
                        return Err(WalletError::JournalRollback);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(_) => return Err(WalletError::Io),
            }
        }
    }
    for dir in [wallet, keyring] {
        match fs::symlink_metadata(dir) {
            Ok(_) => private_dir(dir)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => create_private_dir(dir)?,
            Err(_) => return Err(WalletError::Io),
        }
    }
    separate_locations(wallet, keyring)?;
    let _lock = match fs::symlink_metadata(keyring.join("writer.lock")) {
        Ok(_) => acquire_lock(keyring, false)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if fs::read_dir(keyring)
                .map_err(|_| WalletError::Io)?
                .next()
                .is_some()
                || fs::read_dir(wallet)
                    .map_err(|_| WalletError::Io)?
                    .next()
                    .is_some()
            {
                return Err(WalletError::JournalRollback);
            }
            acquire_lock(keyring, true)?
        }
        Err(_) => return Err(WalletError::Io),
    };
    supported_initial_head(keyring)?;
    if fs::symlink_metadata(keyring.join("current-head")).is_err() {
        // Only recognizable partial CURRENT initialization may resume without
        // a selector. Unknown or retired companions are preserved and refused.
        for (directory, allowed) in [
            (wallet, &["enrollment.age"][..]),
            (
                keyring,
                &["writer.lock", "identity.txt", "llwr-wallet-id"][..],
            ),
        ] {
            for entry in fs::read_dir(directory).map_err(|_| WalletError::Io)? {
                let entry = entry.map_err(|_| WalletError::Io)?;
                let name = entry.file_name();
                let name = name.to_str().ok_or(WalletError::Artifact)?;
                if directory == wallet && name == "indexed-objects-v2" {
                    // A crash may follow creation of this empty shell but precede
                    // the first initial selector. Require both retained secrets;
                    // their exact purpose/plaintext is authenticated below before
                    // any record can be created. Nonempty private state is loss,
                    // never a fresh-start opportunity.
                    open_private(&wallet.join("enrollment.age"))?;
                    if supplied.is_none() {
                        open_private(&keyring.join("identity.txt"))?;
                    }
                    private_dir(&entry.path())?;
                    for child in fs::read_dir(entry.path()).map_err(|_| WalletError::Io)? {
                        let child = child.map_err(|_| WalletError::Io)?;
                        if child.file_name() != "objects" {
                            return Err(WalletError::JournalRollback);
                        }
                        private_dir(&child.path())?;
                        if fs::read_dir(child.path())
                            .map_err(|_| WalletError::Io)?
                            .next()
                            .is_some()
                        {
                            return Err(WalletError::JournalRollback);
                        }
                    }
                    continue;
                }
                if !allowed.contains(&name)
                    && !name.starts_with(".initial-")
                    && !(managed && directory == keyring && name == cec_abci::local_custody::MARKER)
                {
                    return Err(WalletError::JournalRollback);
                }
                if supplied.is_none() || name != "identity.txt" {
                    open_private(&entry.path())?;
                }
            }
        }
    }
    let cipher_path = wallet.join("enrollment.age");
    let disk_identity;
    let identity = if let Some(identity) = supplied {
        identity
    } else {
        disk_identity = match fs::symlink_metadata(keyring.join("identity.txt")) {
            Ok(_) => read_identity(keyring)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if fs::symlink_metadata(&cipher_path).is_ok()
                    || fs::symlink_metadata(keyring.join("current-head")).is_ok()
                    || fs::symlink_metadata(keyring.join("llwr-wallet-id")).is_ok()
                {
                    return Err(WalletError::JournalRollback);
                }
                #[cfg(all(test, feature = "pndr-recovery-candidate"))]
                crate::pndr_key_metrics::record(crate::pndr_key_metrics::Event::WrappingAttempt);
                let identity = x25519::Identity::generate();
                #[cfg(all(test, feature = "pndr-recovery-candidate"))]
                crate::pndr_key_metrics::record(crate::pndr_key_metrics::Event::WrappingSuccess);
                let encoded = identity.to_string();
                write_new_atomic(
                    &keyring.join("identity.txt"),
                    encoded.expose_secret().as_bytes(),
                )?;
                identity
            }
            Err(_) => return Err(WalletError::Io),
        };
        &disk_identity
    };
    let mut expected = Zeroizing::new(INITIAL_PURPOSE.to_vec());
    expected.extend_from_slice(plaintext);
    match fs::symlink_metadata(&cipher_path) {
        Ok(_) => {
            let cipher = read_private(&cipher_path, MAX_CIPHERTEXT_BYTES)?;
            if *decrypt(identity, &cipher)? != *expected {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if fs::symlink_metadata(keyring.join("current-head")).is_ok()
                || fs::symlink_metadata(keyring.join("llwr-wallet-id")).is_ok()
            {
                return Err(WalletError::JournalRollback);
            }
            let cipher = age::encrypt(&identity.to_public(), &expected)
                .map_err(|_| WalletError::Encryption)?;
            write_new_atomic(&cipher_path, &cipher)?;
        }
        Err(_) => return Err(WalletError::Io),
    }
    let path = keyring.join("llwr-wallet-id");
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            let retained: [u8; 32] = read_private(&path, 32)?
                .try_into()
                .map_err(|_| WalletError::Artifact)?;
            if expected_wallet.is_some_and(|id| id != retained) {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if fs::symlink_metadata(keyring.join("current-head")).is_ok() {
                return Err(WalletError::JournalRollback);
            }
            let id = if let Some(id) = expected_wallet {
                id
            } else {
                let mut id = [0u8; 32];
                OsRng
                    .try_fill_bytes(&mut id)
                    .map_err(|_| WalletError::Entropy)?;
                id
            };
            write_new_atomic(&path, &id)?;
        }
        Err(_) => return Err(WalletError::Io),
    }
    Ok(())
}

pub(crate) fn initial_wallet_identity(keyring: &Path) -> Result<[u8; 32]> {
    private_dir(keyring)?;
    let _lock = acquire_lock(keyring, false)?;
    supported_initial_head(keyring)?;
    read_private(&keyring.join("llwr-wallet-id"), 32)?
        .try_into()
        .map_err(|_| WalletError::Artifact)
}

pub(crate) fn initial_plaintext(wallet: &Path, keyring: &Path) -> Result<Zeroizing<Vec<u8>>> {
    refuse_managed(wallet)?;
    refuse_managed(keyring)?;
    private_dir(wallet)?;
    private_dir(keyring)?;
    separate_locations(wallet, keyring)?;
    let _lock = acquire_lock(keyring, false)?;
    supported_initial_head(keyring)?;
    let identity = read_identity(keyring)?;
    initial_plaintext_with_identity(wallet, &identity)
}

/// DATA authentication only. Caller owns the joint/setup writer lease and must
/// check the selected context; this helper neither locks nor creates anything.
pub(crate) fn initial_plaintext_with_identity(
    wallet: &Path,
    identity: &x25519::Identity,
) -> Result<Zeroizing<Vec<u8>>> {
    private_dir(wallet)?;
    let cipher = read_private(&wallet.join("enrollment.age"), MAX_CIPHERTEXT_BYTES)?;
    let plaintext = decrypt(identity, &cipher)?;
    let payload = plaintext
        .strip_prefix(INITIAL_PURPOSE)
        .ok_or(WalletError::Artifact)?;
    Ok(Zeroizing::new(payload.to_vec()))
}

/// Separate mutable encrypted display-history allocation; never a financial
/// wallet serializer or a Joint initialization adapter. No Debug/Clone.
pub(crate) struct EncryptedStore {
    wallet_dir: PathBuf,
    keyring_dir: PathBuf,
    identity: x25519::Identity,
    _lock: File,
    current_hash: [u8; 32],
    supplied: bool,
    poisoned: bool,
    #[cfg(test)]
    failpoint: Option<Failpoint>,
}

impl EncryptedStore {
    pub fn create(wallet_dir: &Path, keyring_dir: &Path, plaintext: &[u8]) -> Result<Self> {
        refuse_managed(wallet_dir)?;
        refuse_managed(keyring_dir)?;
        if plaintext.len() > MAX_SECRET_BYTES {
            return Err(WalletError::Limit);
        }
        create_private_dir(wallet_dir)?;
        create_private_dir(keyring_dir)?;
        separate_locations(wallet_dir, keyring_dir)?;
        let lock = acquire_lock(keyring_dir, true)?;
        #[cfg(all(test, feature = "pndr-recovery-candidate"))]
        crate::pndr_key_metrics::record(crate::pndr_key_metrics::Event::WrappingAttempt);
        let identity = x25519::Identity::generate();
        #[cfg(all(test, feature = "pndr-recovery-candidate"))]
        crate::pndr_key_metrics::record(crate::pndr_key_metrics::Event::WrappingSuccess);
        let encoded = identity.to_string();
        write_new_sync(
            &keyring_dir.join("identity.txt"),
            encoded.expose_secret().as_bytes(),
        )?;
        let mut store = Self {
            wallet_dir: wallet_dir.to_path_buf(),
            keyring_dir: keyring_dir.to_path_buf(),
            identity,
            _lock: lock,
            current_hash: [0; 32],
            supplied: false,
            poisoned: false,
            #[cfg(test)]
            failpoint: None,
        };
        store.persist(plaintext, false)?;
        Ok(store)
    }

    /// Trusted optional-data adapter. The independent identity must already be
    /// retained by the selected vault. It is never persisted beside this store.
    pub(crate) fn create_with_identity(
        wallet_dir: &Path,
        keyring_dir: &Path,
        plaintext: &[u8],
        identity: &x25519::Identity,
    ) -> Result<Self> {
        if plaintext.len() > MAX_SECRET_BYTES {
            return Err(WalletError::Limit);
        }
        create_private_dir(wallet_dir)?;
        create_private_dir(keyring_dir)?;
        separate_locations(wallet_dir, keyring_dir)?;
        let lock = acquire_lock(keyring_dir, true)?;
        write_new_sync(
            &keyring_dir.join("supplied-annotations"),
            SUPPLIED_ANNOTATIONS,
        )?;
        let mut store = Self {
            wallet_dir: wallet_dir.to_path_buf(),
            keyring_dir: keyring_dir.to_path_buf(),
            identity: identity.clone(),
            _lock: lock,
            current_hash: [0; 32],
            supplied: true,
            poisoned: false,
            #[cfg(test)]
            failpoint: None,
        };
        store.persist(plaintext, false)?;
        Ok(store)
    }

    pub(crate) fn open_with_identity(
        wallet_dir: &Path,
        keyring_dir: &Path,
        identity: &x25519::Identity,
    ) -> Result<(Self, Zeroizing<Vec<u8>>)> {
        Self::open_material(wallet_dir, keyring_dir, Some(identity))
    }

    pub fn open(wallet_dir: &Path, keyring_dir: &Path) -> Result<(Self, Zeroizing<Vec<u8>>)> {
        Self::open_material(wallet_dir, keyring_dir, None)
    }

    fn open_material(
        wallet_dir: &Path,
        keyring_dir: &Path,
        supplied: Option<&x25519::Identity>,
    ) -> Result<(Self, Zeroizing<Vec<u8>>)> {
        if supplied.is_none() {
            refuse_managed(wallet_dir)?;
            refuse_managed(keyring_dir)?;
        }
        private_dir(wallet_dir)?;
        private_dir(keyring_dir)?;
        separate_locations(wallet_dir, keyring_dir)?;
        let lock = acquire_lock(keyring_dir, false)?;
        let identity = if let Some(identity) = supplied {
            if read_private(
                &keyring_dir.join("supplied-annotations"),
                SUPPLIED_ANNOTATIONS.len(),
            )? != SUPPLIED_ANNOTATIONS
                || fs::symlink_metadata(keyring_dir.join("identity.txt")).is_ok()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            identity.clone()
        } else {
            match fs::symlink_metadata(keyring_dir.join("supplied-annotations")) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                _ => return Err(WalletError::RecoveryGuarded),
            }
            read_identity(keyring_dir)?
        };
        let current_hash = read_head(keyring_dir, supplied.is_some())?;
        let ciphertext = read_private(&wallet_dir.join("annotations.age"), MAX_CIPHERTEXT_BYTES)?;
        if digest(&ciphertext) != current_hash {
            return Err(WalletError::JournalRollback);
        }
        let plaintext = decrypt(&identity, &ciphertext)?;
        Ok((
            Self {
                wallet_dir: wallet_dir.to_path_buf(),
                keyring_dir: keyring_dir.to_path_buf(),
                identity,
                _lock: lock,
                current_hash,
                supplied: supplied.is_some(),
                poisoned: false,
                #[cfg(test)]
                failpoint: None,
            },
            plaintext,
        ))
    }

    pub fn save(&mut self, plaintext: &[u8]) -> Result<()> {
        self.check_current()?;
        // Any write uncertainty disables this handle. Reopening still requires
        // exact agreement with the independently retained keyring head.
        self.poisoned = true;
        self.persist(plaintext, true)?;
        self.poisoned = false;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn fail_once(&mut self, failpoint: Failpoint) {
        self.failpoint = Some(failpoint);
    }

    #[cfg(test)]
    fn trip(&mut self, failpoint: Failpoint) -> Result<()> {
        if matches!(
            (self.failpoint, failpoint),
            (
                Some(Failpoint::KillAfterCiphertextDurable),
                Failpoint::AfterCiphertextDurable
            ) | (
                Some(Failpoint::KillAfterHeadDurable),
                Failpoint::AfterHeadDurable
            )
        ) {
            // Test-only actual crash: no Rust, age or filesystem destructors.
            unsafe {
                libc::kill(libc::getpid(), libc::SIGKILL);
            }
            unreachable!("test-only wallet SIGKILL failed");
        }
        if self.failpoint == Some(failpoint) {
            self.failpoint = None;
            Err(WalletError::PersistenceUncertain)
        } else {
            Ok(())
        }
    }

    fn persist(&mut self, plaintext: &[u8], replace: bool) -> Result<()> {
        if plaintext.len() > MAX_SECRET_BYTES {
            return Err(WalletError::Limit);
        }
        let ciphertext = age::encrypt(&self.identity.to_public(), plaintext)
            .map_err(|_| WalletError::Encryption)?;
        if ciphertext.len() > MAX_CIPHERTEXT_BYTES {
            return Err(WalletError::Limit);
        }
        let hash = digest(&ciphertext);
        if replace {
            atomic_replace(&self.wallet_dir, "annotations.age", &ciphertext)?;
        } else {
            write_new_sync(&self.wallet_dir.join("annotations.age"), &ciphertext)?;
        }
        #[cfg(test)]
        self.trip(Failpoint::AfterCiphertextDurable)?;
        let mut head = if self.supplied {
            SUPPLIED_HEAD_PREFIX
        } else {
            HEAD_PREFIX
        }
        .to_vec();
        head.extend(hash);
        if replace {
            atomic_replace(&self.keyring_dir, "current-head", &head)?;
        } else {
            write_new_sync(&self.keyring_dir.join("current-head"), &head)?;
        }
        self.current_hash = hash;
        #[cfg(test)]
        self.trip(Failpoint::AfterHeadDurable)?;
        Ok(())
    }

    pub(crate) fn check_current(&self) -> Result<()> {
        if self.poisoned {
            return Err(WalletError::PersistenceUncertain);
        }
        let original = self._lock.metadata().map_err(|_| WalletError::Io)?;
        let selected = open_private(&self.keyring_dir.join("writer.lock"))?
            .metadata()
            .map_err(|_| WalletError::Io)?;
        if original.dev() != selected.dev() || original.ino() != selected.ino() {
            return Err(WalletError::JournalRollback);
        }
        if self.supplied
            && (read_private(
                &self.keyring_dir.join("supplied-annotations"),
                SUPPLIED_ANNOTATIONS.len(),
            )? != SUPPLIED_ANNOTATIONS
                || fs::symlink_metadata(self.keyring_dir.join("identity.txt")).is_ok())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if read_head(&self.keyring_dir, self.supplied)? != self.current_hash
            || digest(&read_private(
                &self.wallet_dir.join("annotations.age"),
                MAX_CIPHERTEXT_BYTES,
            )?) != self.current_hash
        {
            return Err(WalletError::JournalRollback);
        }
        Ok(())
    }

    /// Actual retained paths under this store's original writer lease. A
    /// transport configuration cannot substitute different census roots.
    pub(crate) fn native_census_paths(&self) -> Result<(PathBuf, PathBuf)> {
        self.check_current()?;
        Ok((self.wallet_dir.clone(), self.keyring_dir.clone()))
    }
}

fn decrypt(identity: &x25519::Identity, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if ciphertext.len() > MAX_CIPHERTEXT_BYTES {
        return Err(WalletError::Limit);
    }
    cec_swap_core::private_io::decrypt(identity, ciphertext, MAX_SECRET_BYTES)
        .map_err(WalletError::from)
}

fn read_identity(dir: &Path) -> Result<x25519::Identity> {
    let encoded = Zeroizing::new(read_private(&dir.join("identity.txt"), 256)?);
    std::str::from_utf8(&encoded)
        .map_err(|_| WalletError::Encryption)?
        .parse()
        .map_err(|_| WalletError::Encryption)
}

fn read_head(dir: &Path, supplied: bool) -> Result<[u8; 32]> {
    let prefix = if supplied {
        SUPPLIED_HEAD_PREFIX
    } else {
        HEAD_PREFIX
    };
    let raw = read_private(&dir.join("current-head"), prefix.len() + 32)
        .map_err(|_| WalletError::JournalRollback)?;
    if raw.len() != prefix.len() + 32 || !raw.starts_with(prefix) {
        return Err(WalletError::JournalRollback);
    }
    raw[prefix.len()..]
        .try_into()
        .map_err(|_| WalletError::JournalRollback)
}

fn acquire_lock(dir: &Path, create: bool) -> Result<File> {
    let path = dir.join("writer.lock");
    #[cfg(feature = "local-fault-tests")]
    let measurement = if create {
        Some(
            cec_swap_core::store::retention_measurement::PathMutation::begin(&[&path])
                .map_err(|_| WalletError::Io)?,
        )
    } else {
        None
    };
    let file = if create {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map_err(|_| WalletError::Io)?
    } else {
        open_private(&path)?
    };
    #[cfg(feature = "local-fault-tests")]
    drop(measurement);
    file.try_lock().map_err(|_| WalletError::Busy)?;
    Ok(file)
}

pub(crate) fn create_private_dir(path: &Path) -> Result<()> {
    let parent = path.parent().ok_or(WalletError::Io)?;
    let absolute = if parent.is_absolute() {
        parent.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| WalletError::Io)?
            .join(parent)
    };
    let mut cursor = PathBuf::new();
    for component in absolute.components() {
        if matches!(component, std::path::Component::ParentDir) {
            return Err(WalletError::Permissions);
        }
        cursor.push(component);
        let meta = fs::symlink_metadata(&cursor).map_err(|_| WalletError::Io)?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(WalletError::Permissions);
        }
    }
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| WalletError::Io)?;
    private_dir(path)?;
    sync_parent(path)
}

pub(crate) fn private_dir(path: &Path) -> Result<()> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| WalletError::Io)?
            .join(path)
    };
    let mut cursor = PathBuf::new();
    for component in absolute.components() {
        if matches!(component, std::path::Component::ParentDir) {
            return Err(WalletError::Permissions);
        }
        cursor.push(component);
        let ancestor = fs::symlink_metadata(&cursor).map_err(|_| WalletError::Io)?;
        if !ancestor.is_dir() || ancestor.file_type().is_symlink() {
            return Err(WalletError::Permissions);
        }
    }
    let meta = fs::symlink_metadata(path).map_err(|_| WalletError::Io)?;
    if !meta.is_dir()
        || meta.permissions().mode() & 0o077 != 0
        || meta.uid() != unsafe { libc::geteuid() }
    {
        return Err(WalletError::Permissions);
    }
    Ok(())
}

pub(crate) fn separate_locations(wallet: &Path, keyring: &Path) -> Result<()> {
    let wallet = wallet.canonicalize().map_err(|_| WalletError::Io)?;
    let keyring = keyring.canonicalize().map_err(|_| WalletError::Io)?;
    if wallet.starts_with(&keyring) || keyring.starts_with(&wallet) {
        return Err(WalletError::Permissions);
    }
    Ok(())
}

pub(crate) fn refuse_managed(path: &Path) -> Result<()> {
    cec_abci::local_custody::refuse_legacy(path).map_err(|_| WalletError::RecoveryGuarded)
}

pub(crate) fn open_private(path: &Path) -> Result<File> {
    cec_swap_core::private_io::open_private(path).map_err(WalletError::from)
}

pub(crate) fn read_private(path: &Path, max: usize) -> Result<Vec<u8>> {
    cec_swap_core::private_io::read_private(path, max).map_err(WalletError::from)
}

pub(crate) fn write_new_sync(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or(WalletError::Io)?;
    private_dir(parent)?;
    #[cfg(feature = "local-fault-tests")]
    let mut measurement = cec_swap_core::store::retention_measurement::PathMutation::begin(&[path])
        .map_err(|_| WalletError::Io)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| WalletError::Io)?;
    #[cfg(feature = "local-fault-tests")]
    measurement.checkpoint().map_err(|_| WalletError::Io)?;
    file.write_all(bytes).map_err(|_| WalletError::Io)?;
    #[cfg(feature = "local-fault-tests")]
    measurement.checkpoint().map_err(|_| WalletError::Io)?;
    file.sync_all().map_err(|_| WalletError::Io)?;
    sync_parent(path)
}

/// First-enrollment records become visible only after the complete bytes are
/// durable. A lost process may leave an unreferenced private temporary inode;
/// it cannot leave a truncated identity, ciphertext, or head at the live path.
pub(crate) fn write_new_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or(WalletError::Io)?;
    private_dir(parent)?;
    let mut random = [0; 16];
    OsRng
        .try_fill_bytes(&mut random)
        .map_err(|_| WalletError::Entropy)?;
    let temporary = parent.join(format!(".initial-{}.tmp", hex::encode(random)));
    write_new_sync(&temporary, bytes)?;
    fs::hard_link(&temporary, path).map_err(|_| WalletError::Io)?;
    sync_parent(path)?;
    fs::remove_file(&temporary).map_err(|_| WalletError::Io)?;
    sync_parent(path)
}

pub(crate) fn atomic_replace(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    private_dir(dir)?;
    let mut random = [0; 16];
    OsRng
        .try_fill_bytes(&mut random)
        .map_err(|_| WalletError::Entropy)?;
    let temporary = dir.join(format!(".{}.{}.tmp", name, hex::encode(random)));
    write_new_sync(&temporary, bytes)?;
    // Temporary files contain ciphertext or a public hash, never plaintext.
    let target = dir.join(name);
    #[cfg(feature = "local-fault-tests")]
    let _measurement =
        cec_swap_core::store::retention_measurement::PathMutation::begin(&[&temporary, &target])
            .map_err(|_| WalletError::Io)?;
    fs::rename(&temporary, &target).map_err(|_| WalletError::Io)?;
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|_| WalletError::Io)
}

fn sync_parent(path: &Path) -> Result<()> {
    File::open(path.parent().ok_or(WalletError::Io)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| WalletError::Io)
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

#[cfg(test)]
mod initial_enrollment_tests {
    use super::*;
    #[test]
    fn shared_private_io_preserves_wallet_ancestor_policy_and_error_mapping() {
        use cec_swap_core::private_io::Error as Shared;
        use std::os::unix::fs::symlink;
        for (source, expected) in [
            (Shared::Io, "WALLET_IO_ERROR"),
            (Shared::Permissions, "PRIVATE_FILE_PERMISSIONS_REQUIRED"),
            (Shared::Limit, "LOCAL_WALLET_RESOURCE_LIMIT"),
            (Shared::Encryption, "AGE_ENCRYPTION_ERROR"),
        ] {
            assert_eq!(WalletError::from(source).to_string(), expected);
        }
        let root = scratch();
        create_private_dir(&root.join("actual")).unwrap();
        let child = root.join("actual/child");
        create_private_dir(&child).unwrap();
        write_new_sync(&child.join("data"), b"abc").unwrap();
        private_dir(&child).unwrap();
        symlink(root.join("actual"), root.join("alias")).unwrap();
        assert!(matches!(
            private_dir(&root.join("alias/child")),
            Err(WalletError::Permissions)
        ));
        assert!(matches!(
            create_private_dir(&root.join("alias/new")),
            Err(WalletError::Permissions)
        ));
        assert!(matches!(
            private_dir(&root.join("actual/../actual/child")),
            Err(WalletError::Permissions)
        ));
        // The generic reader retains its leaf-only policy; the wallet keeps
        // its stronger directory check at the caller boundary.
        assert_eq!(
            read_private(&root.join("alias/child/data"), 3).unwrap(),
            b"abc"
        );
        assert!(matches!(
            read_private(&child.join("missing"), 3),
            Err(WalletError::Io)
        ));
        assert!(matches!(
            read_private(&child.join("data"), 2),
            Err(WalletError::Limit)
        ));
        fs::set_permissions(child.join("data"), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            read_private(&child.join("data"), 0),
            Err(WalletError::Permissions)
        ));
        let identity = x25519::Identity::generate();
        assert!(matches!(
            decrypt(&identity, b"invalid"),
            Err(WalletError::Encryption)
        ));
    }
    fn scratch() -> PathBuf {
        let mut bytes = [0; 16];
        OsRng.try_fill_bytes(&mut bytes).unwrap();
        let path =
            std::env::temp_dir().join(format!("cec-fresh-enrollment-{}", hex::encode(bytes)));
        create_private_dir(&path).unwrap();
        path
    }
    #[test]
    fn supplied_annotations_reopen_refuses_wrong_key_legacy_injection_and_missing_selection() {
        let root = scratch();
        let data = root.join("data");
        let keys = root.join("keys");
        let identity = x25519::Identity::generate();
        let mut store =
            EncryptedStore::create_with_identity(&data, &keys, b"private annotation", &identity)
                .unwrap();
        assert!(!keys.join("identity.txt").exists());
        assert!(matches!(
            EncryptedStore::open_with_identity(&data, &keys, &identity),
            Err(WalletError::Busy)
        ));
        store.save(b"updated annotation").unwrap();
        drop(store);
        assert!(
            EncryptedStore::open_with_identity(&data, &keys, &x25519::Identity::generate())
                .is_err()
        );
        let (store, actual) = EncryptedStore::open_with_identity(&data, &keys, &identity).unwrap();
        assert_eq!(actual.as_slice(), b"updated annotation");
        drop(store);
        // Correct injected material cannot make the disk-key route supported.
        write_new_sync(
            &keys.join("identity.txt"),
            identity.to_string().expose_secret().as_bytes(),
        )
        .unwrap();
        assert!(EncryptedStore::open(&data, &keys).is_err());
        assert!(EncryptedStore::open_with_identity(&data, &keys, &identity).is_err());
        fs::remove_file(keys.join("supplied-annotations")).unwrap();
        assert!(EncryptedStore::open(&data, &keys).is_err());
        fs::remove_file(keys.join("identity.txt")).unwrap();
        assert!(EncryptedStore::open_with_identity(&data, &keys, &identity).is_err());
        write_new_sync(&keys.join("supplied-annotations"), SUPPLIED_ANNOTATIONS).unwrap();
        fs::remove_file(data.join("annotations.age")).unwrap();
        assert!(EncryptedStore::open_with_identity(&data, &keys, &identity).is_err());
        assert!(EncryptedStore::create_with_identity(&data, &keys, b"reset", &identity).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn supplied_annotations_under_selected_account_keep_legacy_routes_closed() {
        let root = scratch();
        write_new_sync(
            &root.join(cec_abci::local_custody::MARKER),
            &cec_abci::local_custody::marker_bytes([31; 32]),
        )
        .unwrap();
        let data = root.join("optional-display");
        let keys = root.join("optional-keys");
        let identity = x25519::Identity::generate();
        let mut store =
            EncryptedStore::create_with_identity(&data, &keys, b"optional", &identity).unwrap();
        store.save(b"retained display").unwrap();
        drop(store);
        let (store, bytes) = EncryptedStore::open_with_identity(&data, &keys, &identity).unwrap();
        assert_eq!(bytes.as_slice(), b"retained display");
        drop(store);
        write_new_sync(
            &keys.join("identity.txt"),
            identity.to_string().expose_secret().as_bytes(),
        )
        .unwrap();
        assert!(matches!(
            EncryptedStore::open(&data, &keys),
            Err(WalletError::RecoveryGuarded)
        ));
        assert!(!root.join("legacy-display").exists());
        assert!(
            EncryptedStore::create(
                &root.join("legacy-display"),
                &root.join("legacy-keys"),
                b"no"
            )
            .is_err()
        );
        assert!(!root.join("legacy-display").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn supplied_annotations_uncertainty_and_writer_inode_never_reset() {
        let root = scratch();
        let data = root.join("data");
        let keys = root.join("keys");
        let identity = x25519::Identity::generate();
        let mut store =
            EncryptedStore::create_with_identity(&data, &keys, b"old", &identity).unwrap();
        store.fail_once(Failpoint::AfterCiphertextDurable);
        assert!(matches!(
            store.save(b"unknown"),
            Err(WalletError::PersistenceUncertain)
        ));
        assert!(matches!(
            store.save(b"replacement"),
            Err(WalletError::PersistenceUncertain)
        ));
        drop(store);
        assert!(matches!(
            EncryptedStore::open_with_identity(&data, &keys, &identity),
            Err(WalletError::JournalRollback)
        ));
        let second = root.join("second-data");
        let second_keys = root.join("second-keys");
        let mut store =
            EncryptedStore::create_with_identity(&second, &second_keys, b"original", &identity)
                .unwrap();
        fs::rename(
            second_keys.join("writer.lock"),
            second_keys.join("original-lock"),
        )
        .unwrap();
        write_new_sync(&second_keys.join("writer.lock"), b"").unwrap();
        assert!(matches!(
            store.save(b"replacement"),
            Err(WalletError::JournalRollback)
        ));
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn exact_initial_retry_preserves_identity_ciphertext_and_wallet_identity() {
        let root = scratch();
        let wallet = root.join("wallet");
        let keyring = root.join("keyring");
        prepare_initial(&wallet, &keyring, b"current-context-and-original-seed").unwrap();
        let identity = read_private(&keyring.join("identity.txt"), 256).unwrap();
        let ciphertext =
            read_private(&wallet.join("enrollment.age"), MAX_CIPHERTEXT_BYTES).unwrap();
        let wallet_id = initial_wallet_identity(&keyring).unwrap();
        prepare_initial(&wallet, &keyring, b"current-context-and-original-seed").unwrap();
        assert_eq!(
            read_private(&keyring.join("identity.txt"), 256).unwrap(),
            identity
        );
        assert_eq!(
            read_private(&wallet.join("enrollment.age"), MAX_CIPHERTEXT_BYTES).unwrap(),
            ciphertext
        );
        assert_eq!(initial_wallet_identity(&keyring).unwrap(), wallet_id);
        assert_eq!(
            &*initial_plaintext(&wallet, &keyring).unwrap(),
            b"current-context-and-original-seed"
        );
        assert!(matches!(
            prepare_initial(&wallet, &keyring, b"replacement-seed"),
            Err(WalletError::RecoveryGuarded)
        ));
        assert!(!wallet.join("wallet.age").exists());
        assert!(!keyring.join("current-head").exists());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn interrupted_empty_current_shell_resumes_exactly_but_private_state_loss_refuses() {
        let root = scratch();
        let wallet = root.join("wallet");
        let keyring = root.join("keyring");
        prepare_initial(&wallet, &keyring, b"exact-current-context-and-seed").unwrap();
        let cipher = read_private(&wallet.join("enrollment.age"), MAX_CIPHERTEXT_BYTES).unwrap();
        let identity = read_private(&keyring.join("identity.txt"), 256).unwrap();
        let id = initial_wallet_identity(&keyring).unwrap();
        let indexed = wallet.join("indexed-objects-v2");
        create_private_dir(&indexed).unwrap();
        prepare_initial(&wallet, &keyring, b"exact-current-context-and-seed").unwrap();
        let objects = indexed.join("objects");
        create_private_dir(&objects).unwrap();
        prepare_initial(&wallet, &keyring, b"exact-current-context-and-seed").unwrap();
        assert!(matches!(
            prepare_initial(&wallet, &keyring, b"foreign-context-or-seed"),
            Err(WalletError::RecoveryGuarded)
        ));
        write_new_sync(&objects.join("retained-object"), b"do-not-reset").unwrap();
        assert!(matches!(
            prepare_initial(&wallet, &keyring, b"exact-current-context-and-seed"),
            Err(WalletError::JournalRollback)
        ));
        assert_eq!(
            read_private(&wallet.join("enrollment.age"), MAX_CIPHERTEXT_BYTES).unwrap(),
            cipher
        );
        assert_eq!(
            read_private(&keyring.join("identity.txt"), 256).unwrap(),
            identity
        );
        assert_eq!(initial_wallet_identity(&keyring).unwrap(), id);
        assert_eq!(
            read_private(&objects.join("retained-object"), 32).unwrap(),
            b"do-not-reset"
        );
        assert_eq!(fs::read_dir(&objects).unwrap().count(), 1);
        assert!(!keyring.join("current-head").exists());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn missing_head_with_retired_ciphertext_refuses_without_writes() {
        let root = scratch();
        let wallet = root.join("wallet");
        let keyring = root.join("keyring");
        create_private_dir(&wallet).unwrap();
        create_private_dir(&keyring).unwrap();
        drop(acquire_lock(&keyring, true).unwrap());
        let identity = x25519::Identity::generate();
        write_new_sync(
            &keyring.join("identity.txt"),
            identity.to_string().expose_secret().as_bytes(),
        )
        .unwrap();
        write_new_sync(
            &wallet.join("wallet.age"),
            b"unsupported-retained-ciphertext",
        )
        .unwrap();
        let identity_before = read_private(&keyring.join("identity.txt"), 256).unwrap();
        let wallet_before = read_private(&wallet.join("wallet.age"), 1024).unwrap();
        assert!(matches!(
            prepare_initial(&wallet, &keyring, b"current"),
            Err(WalletError::JournalRollback)
        ));
        assert_eq!(
            read_private(&keyring.join("identity.txt"), 256).unwrap(),
            identity_before
        );
        assert_eq!(
            read_private(&wallet.join("wallet.age"), 1024).unwrap(),
            wallet_before
        );
        assert_eq!(fs::read_dir(&keyring).unwrap().count(), 2);
        assert_eq!(fs::read_dir(&wallet).unwrap().count(), 1);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn missing_allocation_with_nonempty_companion_refuses_before_creation() {
        let root = scratch();
        for (allocation_name, companion_name) in [("wallet1", "keyring1"), ("keyring2", "wallet2")]
        {
            let allocation = root.join(allocation_name);
            let companion = root.join(companion_name);
            create_private_dir(&companion).unwrap();
            write_new_sync(&companion.join("retained-foreign-data"), b"preserve").unwrap();
            let (wallet, keyring) = if allocation_name.starts_with("wallet") {
                (&allocation, &companion)
            } else {
                (&companion, &allocation)
            };
            assert!(matches!(
                prepare_initial(wallet, keyring, b"current"),
                Err(WalletError::JournalRollback)
            ));
            assert!(!allocation.exists());
            assert_eq!(fs::read_dir(&companion).unwrap().count(), 1);
            assert_eq!(
                read_private(&companion.join("retained-foreign-data"), 32).unwrap(),
                b"preserve"
            );
        }
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn retired_head_refuses_before_creating_or_mutating_companions() {
        let root = scratch();
        let wallet = root.join("wallet");
        let keyring = root.join("keyring");
        create_private_dir(&keyring).unwrap();
        write_new_sync(
            &keyring.join("current-head"),
            b"CEC-WALLET-HEAD-v1\nunsupported",
        )
        .unwrap();
        let before = read_private(&keyring.join("current-head"), 4096).unwrap();
        assert!(matches!(
            prepare_initial(&wallet, &keyring, b"current"),
            Err(WalletError::JournalRollback)
        ));
        assert!(!wallet.exists());
        assert_eq!(
            read_private(&keyring.join("current-head"), 4096).unwrap(),
            before
        );
        assert_eq!(fs::read_dir(&keyring).unwrap().count(), 1);
        fs::remove_dir_all(root).unwrap();
    }
}
