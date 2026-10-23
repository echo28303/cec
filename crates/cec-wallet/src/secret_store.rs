//! Established age encryption and conservative, synchronized local persistence.
//! The separate wrapping identity is plaintext; this is not protection against
//! a compromised host, copied keyring, or process-memory/swap access.
use crate::{Result, WalletError};
use age::{secrecy::ExposeSecret, x25519};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub const MAX_SECRET_BYTES: usize = 64 * 1024 * 1024;
const MAX_CIPHERTEXT_BYTES: usize = MAX_SECRET_BYTES + 1024 * 1024;
const HEAD_PREFIX: &[u8] = b"CEC-WALLET-HEAD-v1\n";

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failpoint {
    AfterCiphertextDurable,
    AfterHeadDurable,
    KillAfterCiphertextDurable,
    KillAfterHeadDurable,
}

/// Holds the only local writer lock for a wrapping identity. No Debug/Clone.
pub(crate) struct EncryptedStore {
    wallet_dir: PathBuf,
    keyring_dir: PathBuf,
    identity: x25519::Identity,
    _lock: File,
    current_hash: [u8; 32],
    poisoned: bool,
    #[cfg(test)]
    failpoint: Option<Failpoint>,
}

impl EncryptedStore {
    /// Resume only the original, purpose-tagged enrollment plaintext. Existing
    /// identity and ciphertext are checked in place; neither is replaced. A
    /// torn private record remains guarded rather than becoming a new wallet.
    pub(crate) fn create_or_resume_initial(
        wallet_dir: &Path,
        keyring_dir: &Path,
        plaintext: &[u8],
    ) -> Result<Self> {
        if plaintext.len() > MAX_SECRET_BYTES {
            return Err(WalletError::Limit);
        }
        for dir in [wallet_dir, keyring_dir] {
            match fs::symlink_metadata(dir) {
                Ok(_) => private_dir(dir)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => create_private_dir(dir)?,
                Err(_) => return Err(WalletError::Io),
            }
        }
        separate_locations(wallet_dir, keyring_dir)?;
        let lock_path = keyring_dir.join("writer.lock");
        let lock = match fs::symlink_metadata(&lock_path) {
            Ok(_) => acquire_lock(keyring_dir, false)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // The lock is the first record of an enrollment. Missing it
                // beside later records is an inconsistent or replaced keyring.
                if fs::read_dir(keyring_dir)
                    .map_err(|_| WalletError::Io)?
                    .next()
                    .is_some()
                    || fs::read_dir(wallet_dir)
                        .map_err(|_| WalletError::Io)?
                        .next()
                        .is_some()
                {
                    return Err(WalletError::JournalRollback);
                }
                acquire_lock(keyring_dir, true)?
            }
            Err(_) => return Err(WalletError::Io),
        };
        let identity_path = keyring_dir.join("identity.txt");
        let identity = match fs::symlink_metadata(&identity_path) {
            Ok(_) => read_identity(keyring_dir)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if wallet_dir.join("wallet.age").exists()
                    || keyring_dir.join("current-head").exists()
                    || keyring_dir.join("llwr-wallet-id").exists()
                    || wallet_dir.join("indexed-objects-v2").exists()
                {
                    return Err(WalletError::JournalRollback);
                }
                let identity = x25519::Identity::generate();
                let encoded = identity.to_string();
                write_new_atomic(&identity_path, encoded.expose_secret().as_bytes())?;
                identity
            }
            Err(_) => return Err(WalletError::Io),
        };
        let cipher_path = wallet_dir.join("wallet.age");
        let head_path = keyring_dir.join("current-head");
        let cipher = match fs::symlink_metadata(&cipher_path) {
            Ok(_) => {
                let cipher = read_private(&cipher_path, MAX_CIPHERTEXT_BYTES)?;
                if decrypt(&identity, &cipher)?.as_slice() != plaintext {
                    return Err(WalletError::RecoveryGuarded);
                }
                cipher
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if fs::symlink_metadata(&head_path).is_ok()
                    || keyring_dir.join("llwr-wallet-id").exists()
                    || wallet_dir.join("indexed-objects-v2").exists()
                {
                    return Err(WalletError::JournalRollback);
                }
                let cipher = age::encrypt(&identity.to_public(), plaintext)
                    .map_err(|_| WalletError::Encryption)?;
                if cipher.len() > MAX_CIPHERTEXT_BYTES {
                    return Err(WalletError::Limit);
                }
                write_new_atomic(&cipher_path, &cipher)?;
                cipher
            }
            Err(_) => return Err(WalletError::Io),
        };
        let current_hash = digest(&cipher);
        match fs::symlink_metadata(&head_path) {
            Ok(_) => {
                if read_head(keyring_dir)? != current_hash {
                    return Err(WalletError::JournalRollback);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if keyring_dir.join("llwr-wallet-id").exists()
                    || wallet_dir.join("indexed-objects-v2").exists()
                {
                    return Err(WalletError::JournalRollback);
                }
                let mut head = HEAD_PREFIX.to_vec();
                head.extend(current_hash);
                write_new_atomic(&head_path, &head)?;
            }
            Err(_) => return Err(WalletError::Io),
        }
        Ok(Self {
            wallet_dir: wallet_dir.to_path_buf(),
            keyring_dir: keyring_dir.to_path_buf(),
            identity,
            _lock: lock,
            current_hash,
            poisoned: false,
            #[cfg(test)]
            failpoint: None,
        })
    }

    pub fn create(wallet_dir: &Path, keyring_dir: &Path, plaintext: &[u8]) -> Result<Self> {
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
            poisoned: false,
            #[cfg(test)]
            failpoint: None,
        };
        store.persist(plaintext, false)?;
        Ok(store)
    }

    pub fn open(wallet_dir: &Path, keyring_dir: &Path) -> Result<(Self, Zeroizing<Vec<u8>>)> {
        private_dir(wallet_dir)?;
        private_dir(keyring_dir)?;
        separate_locations(wallet_dir, keyring_dir)?;
        let lock = acquire_lock(keyring_dir, false)?;
        let identity = read_identity(keyring_dir)?;
        let current_hash = read_head(keyring_dir)?;
        let ciphertext = read_private(&wallet_dir.join("wallet.age"), MAX_CIPHERTEXT_BYTES)?;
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
            atomic_replace(&self.wallet_dir, "wallet.age", &ciphertext)?;
        } else {
            write_new_sync(&self.wallet_dir.join("wallet.age"), &ciphertext)?;
        }
        #[cfg(test)]
        self.trip(Failpoint::AfterCiphertextDurable)?;
        let mut head = HEAD_PREFIX.to_vec();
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
        if read_head(&self.keyring_dir)? != self.current_hash
            || digest(&read_private(
                &self.wallet_dir.join("wallet.age"),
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

    pub fn export_journal(&self, path: &Path) -> Result<()> {
        self.check_current()?;
        let ciphertext = read_private(&self.wallet_dir.join("wallet.age"), MAX_CIPHERTEXT_BYTES)?;
        write_new_sync(path, &ciphertext)
    }

    pub fn export_secret(&self, path: &Path, plaintext: &[u8]) -> Result<()> {
        self.check_current()?;
        if plaintext.len() > MAX_SECRET_BYTES {
            return Err(WalletError::Limit);
        }
        let ciphertext = age::encrypt(&self.identity.to_public(), plaintext)
            .map_err(|_| WalletError::Encryption)?;
        write_new_sync(path, &ciphertext)
    }

    pub fn restore_journal<T>(
        wallet_dir: &Path,
        keyring_dir: &Path,
        archive: &Path,
        decode: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<(Self, T)> {
        private_dir(keyring_dir)?;
        let lock = acquire_lock(keyring_dir, false)?;
        let identity = read_identity(keyring_dir)?;
        let current_hash = read_head(keyring_dir)?;
        let ciphertext = read_private(archive, MAX_CIPHERTEXT_BYTES)?;
        if digest(&ciphertext) != current_hash {
            return Err(WalletError::JournalRollback);
        }
        let plaintext = decrypt(&identity, &ciphertext)?;
        // Validate the same decrypted bytes while retaining the source writer
        // lock, before creating the destination or copying any journal bytes.
        let decoded = decode(&plaintext)?;
        create_private_dir(wallet_dir)?;
        separate_locations(wallet_dir, keyring_dir)?;
        write_new_sync(&wallet_dir.join("wallet.age"), &ciphertext)?;
        Ok((
            Self {
                wallet_dir: wallet_dir.to_path_buf(),
                keyring_dir: keyring_dir.to_path_buf(),
                identity,
                _lock: lock,
                current_hash,
                poisoned: false,
                #[cfg(test)]
                failpoint: None,
            },
            decoded,
        ))
    }

    /// Seed-only recovery does not certify operation-journal completeness.
    pub fn read_seed_archive(keyring_dir: &Path, archive: &Path) -> Result<Zeroizing<Vec<u8>>> {
        private_dir(keyring_dir)?;
        // A backed-up wrapping identity can recover a guarded seed even when
        // operation-history metadata is gone. This path never restores an
        // unguarded wallet or treats a missing head as complete recovery.
        // A backup-only wrapping keyring may have no writer metadata. Reading
        // it must not create files before the wallet accepts its profile. When
        // a live-store lock exists, keep the original exclusive-reader check.
        let _lock = match fs::symlink_metadata(keyring_dir.join("writer.lock")) {
            Ok(_) => Some(acquire_lock(keyring_dir, false)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err(WalletError::Io),
        };
        let identity = read_identity(keyring_dir)?;
        let ciphertext = read_private(archive, MAX_CIPHERTEXT_BYTES)?;
        decrypt(&identity, &ciphertext)
    }
}

fn decrypt(identity: &x25519::Identity, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if ciphertext.len() > MAX_CIPHERTEXT_BYTES {
        return Err(WalletError::Limit);
    }
    let decryptor =
        age::Decryptor::new_buffered(ciphertext).map_err(|_| WalletError::Encryption)?;
    let reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|_| WalletError::Encryption)?;
    let mut plaintext = Zeroizing::new(Vec::new());
    reader
        .take((MAX_SECRET_BYTES + 1) as u64)
        .read_to_end(&mut plaintext)
        .map_err(|_| WalletError::Encryption)?;
    if plaintext.len() > MAX_SECRET_BYTES {
        return Err(WalletError::Limit);
    }
    Ok(plaintext)
}

fn read_identity(dir: &Path) -> Result<x25519::Identity> {
    let encoded = Zeroizing::new(read_private(&dir.join("identity.txt"), 256)?);
    std::str::from_utf8(&encoded)
        .map_err(|_| WalletError::Encryption)?
        .parse()
        .map_err(|_| WalletError::Encryption)
}

fn read_head(dir: &Path) -> Result<[u8; 32]> {
    let raw = read_private(&dir.join("current-head"), HEAD_PREFIX.len() + 32)
        .map_err(|_| WalletError::JournalRollback)?;
    if raw.len() != HEAD_PREFIX.len() + 32 || !raw.starts_with(HEAD_PREFIX) {
        return Err(WalletError::JournalRollback);
    }
    raw[HEAD_PREFIX.len()..]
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
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| WalletError::Io)?;
    private_dir(path)?;
    sync_parent(path)
}

pub(crate) fn private_dir(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|_| WalletError::Io)?;
    if !meta.is_dir()
        || meta.permissions().mode() & 0o077 != 0
        || meta.uid() != unsafe { libc::geteuid() }
    {
        return Err(WalletError::Permissions);
    }
    Ok(())
}

fn separate_locations(wallet: &Path, keyring: &Path) -> Result<()> {
    let wallet = wallet.canonicalize().map_err(|_| WalletError::Io)?;
    let keyring = keyring.canonicalize().map_err(|_| WalletError::Io)?;
    if wallet.starts_with(&keyring) || keyring.starts_with(&wallet) {
        return Err(WalletError::Permissions);
    }
    Ok(())
}

pub(crate) fn open_private(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| WalletError::Io)?;
    let meta = file.metadata().map_err(|_| WalletError::Io)?;
    if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
        return Err(WalletError::Permissions);
    }
    Ok(file)
}

pub(crate) fn read_private(path: &Path, max: usize) -> Result<Vec<u8>> {
    let file = open_private(path)?;
    if file.metadata().map_err(|_| WalletError::Io)?.len() > max as u64 {
        return Err(WalletError::Limit);
    }
    let mut out = Vec::new();
    file.take((max + 1) as u64)
        .read_to_end(&mut out)
        .map_err(|_| WalletError::Io)?;
    if out.len() > max {
        return Err(WalletError::Limit);
    }
    Ok(out)
}

fn write_new_sync(path: &Path, bytes: &[u8]) -> Result<()> {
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
fn write_new_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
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

// STAGED ONLY: include in a reviewed secret_store.rs copy; baseline stays frozen.
impl EncryptedStore {
    /// Stable random wallet identity, created only while the original writer
    /// lease owns this keyring; interrupted activation reuses the exact bytes.
    pub(crate) fn migration_wallet_identity(&self) -> Result<[u8; 32]> {
        self.check_current()?;
        let path = self.keyring_dir.join("llwr-wallet-id");
        let bytes = match fs::symlink_metadata(&path) {
            Ok(_) => read_private(&path, 32)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut id = [0u8; 32];
                OsRng
                    .try_fill_bytes(&mut id)
                    .map_err(|_| WalletError::Entropy)?;
                write_new_atomic(&path, &id)?;
                id.to_vec()
            }
            Err(_) => return Err(WalletError::Io),
        };
        self.check_current()?;
        bytes.try_into().map_err(|_| WalletError::Artifact)
    }
    /// Existing owner lease remains live throughout this exact-byte snapshot.
    /// It neither generates a key nor updates the retained v1 anchor.
    pub(crate) fn migration_snapshot(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        self.check_current()?;
        let anchor = read_private(
            &self.keyring_dir.join("current-head"),
            HEAD_PREFIX.len() + 32,
        )?;
        if anchor.len() != HEAD_PREFIX.len() + 32
            || !anchor.starts_with(HEAD_PREFIX)
            || anchor[HEAD_PREFIX.len()..] != self.current_hash
        {
            return Err(WalletError::JournalRollback);
        }
        let ciphertext = Zeroizing::new(read_private(
            &self.wallet_dir.join("wallet.age"),
            MAX_CIPHERTEXT_BYTES,
        )?);
        if digest(&ciphertext) != self.current_hash {
            return Err(WalletError::JournalRollback);
        }
        Ok((anchor, ciphertext))
    }
}

#[cfg(test)]
mod initial_enrollment_tests {
    use super::*;

    #[test]
    fn interrupted_initial_records_keep_identity_and_ciphertext() {
        let root = crate::tests::scratch();
        let wallet = root.join("wallet");
        let keyring = root.join("keyring");
        create_private_dir(&wallet).unwrap();
        create_private_dir(&keyring).unwrap();
        drop(acquire_lock(&keyring, true).unwrap());
        let identity = x25519::Identity::generate();
        let encoded = identity.to_string();
        write_new_sync(
            &keyring.join("identity.txt"),
            encoded.expose_secret().as_bytes(),
        )
        .unwrap();
        let retained_identity = read_private(&keyring.join("identity.txt"), 256).unwrap();
        let first =
            EncryptedStore::create_or_resume_initial(&wallet, &keyring, b"original").unwrap();
        let retained_cipher =
            read_private(&wallet.join("wallet.age"), MAX_CIPHERTEXT_BYTES).unwrap();
        drop(first);
        let reopened =
            EncryptedStore::create_or_resume_initial(&wallet, &keyring, b"original").unwrap();
        assert_eq!(
            read_private(&keyring.join("identity.txt"), 256).unwrap(),
            retained_identity
        );
        assert_eq!(
            read_private(&wallet.join("wallet.age"), MAX_CIPHERTEXT_BYTES).unwrap(),
            retained_cipher
        );
        drop(reopened);
        assert!(matches!(
            EncryptedStore::create_or_resume_initial(&wallet, &keyring, b"replacement"),
            Err(WalletError::RecoveryGuarded)
        ));

        let wallet2 = root.join("wallet2");
        let keyring2 = root.join("keyring2");
        create_private_dir(&wallet2).unwrap();
        create_private_dir(&keyring2).unwrap();
        drop(acquire_lock(&keyring2, true).unwrap());
        let identity2 = x25519::Identity::generate();
        let encoded2 = identity2.to_string();
        write_new_sync(
            &keyring2.join("identity.txt"),
            encoded2.expose_secret().as_bytes(),
        )
        .unwrap();
        let cipher = age::encrypt(&identity2.to_public(), b"original").unwrap();
        write_new_sync(&wallet2.join("wallet.age"), &cipher).unwrap();
        let resumed =
            EncryptedStore::create_or_resume_initial(&wallet2, &keyring2, b"original").unwrap();
        assert_eq!(read_head(&keyring2).unwrap(), digest(&cipher));
        assert_eq!(
            read_private(&wallet2.join("wallet.age"), MAX_CIPHERTEXT_BYTES).unwrap(),
            cipher
        );
        drop(resumed);
    }
}
