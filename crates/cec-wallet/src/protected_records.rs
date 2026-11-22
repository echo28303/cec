//! Selected-account authenticated envelopes. The coordinator alone constructs a
//! handle after authenticating custody; no root key or password enters readers.
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::os::unix::fs::MetadataExt;
use std::{
    io,
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"CECREC01";
#[derive(Clone, Copy)]
pub enum RecordPurpose {
    Authority,
    RuntimeRecord,
    OperatorResult,
    OperatorAction,
    BinaryOutput,
    Projection,
    RecoveryArtifact,
    RecoveryKit,
    RecoveryCard,
    PairedExchange,
    CatalogContinuity,
    PersonalRecords,
    CopyRecords,
    BackupPolicy,
    Setup,
    NetworkView,
    ExternalSwapCustody,
    InactiveExternalSwap,
    LocalAppGrants,
    LocalAppGrantFence,
}
impl RecordPurpose {
    fn label(self) -> &'static str {
        match self {
            Self::Authority => "authority",
            Self::RuntimeRecord => "runtime-record",
            Self::OperatorResult => "operator-result",
            Self::OperatorAction => "operator-action-v1",
            Self::BinaryOutput => "binary-output",
            Self::Projection => "projection",
            Self::RecoveryArtifact => "recovery-artifact",
            Self::RecoveryKit => "recovery-kit",
            Self::RecoveryCard => "recovery-card",
            Self::PairedExchange => "paired-exchange-v1",
            Self::CatalogContinuity => "catalog-continuity-v1",
            Self::PersonalRecords => "personal-records-v1",
            Self::CopyRecords => "saved-copy-records-v1",
            Self::BackupPolicy => "backup-policy-v1",
            Self::Setup => "native-setup-v1",
            Self::NetworkView => "native-network-view-v1",
            Self::ExternalSwapCustody => "external-swap-custody-v1",
            Self::InactiveExternalSwap => "inactive-external-swap-v1",
            Self::LocalAppGrants => "local-app-grants-v1",
            Self::LocalAppGrantFence => "local-app-grant-fence-v1",
        }
    }
}
pub const OVERHEAD: usize = 8 + 24 + 16;
struct SelectedKey {
    key: Zeroizing<[u8; 32]>,
    binding: [u8; 32],
    vault: [u8; 32],
    root: PathBuf,
    device: u64,
    inode: u64,
    portable_only: bool,
}
#[derive(Clone)]
pub struct SelectedRecordKey(Arc<SelectedKey>);
fn denied() -> io::Error {
    io::Error::other("PROTECTED_RECORD_REFUSED")
}
impl SelectedRecordKey {
    /// Only authenticated coordinator code may issue this account capability.
    /// The independent key must already be durably retained in selected custody.
    pub(crate) fn from_persisted(
        key: [u8; 32],
        vault: [u8; 32],
        account: [u8; 32],
        context: [u8; 32],
        root: &Path,
    ) -> io::Result<Self> {
        if key == [0; 32]
            || vault == [0; 32]
            || account == [0; 32]
            || context == [0; 32]
            || !root.is_absolute()
            || std::fs::canonicalize(root)? != root
        {
            return Err(denied());
        }
        let metadata = std::fs::symlink_metadata(root)?;
        if !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o7777 != 0o700
        {
            return Err(denied());
        }
        let mut hash = Sha256::new();
        hash.update(b"cec-selected-record-scope-v1");
        hash.update(vault);
        hash.update(account);
        hash.update(context);
        Ok(Self(Arc::new(SelectedKey {
            key: Zeroizing::new(key),
            binding: hash.finalize().into(),
            vault,
            root: root.to_owned(),
            device: metadata.dev(),
            inode: metadata.ino(),
            portable_only: false,
        })))
    }
    /// Separate location-bound continuation custody. The source record key is
    /// never exported and no source directory is written during package export.
    pub(crate) fn portable_continuation(&self, package: [u8; 32], root: &Path) -> io::Result<Self> {
        use std::os::unix::ffi::OsStrExt;
        if self.0.portable_only
            || package == [0; 32]
            || !root.is_absolute()
            || std::fs::canonicalize(root)? != root
        {
            return Err(denied());
        }
        self.aad(
            &self.0.root.join("portable-continuation-scope"),
            RecordPurpose::RecoveryArtifact,
            1,
        )?;
        let metadata = std::fs::symlink_metadata(root)?;
        if !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o7777 != 0o700
        {
            return Err(denied());
        }
        let mut info = b"CEC-S05-PORTABLE-CONTINUATION-KEY-v1\0".to_vec();
        info.extend(self.0.binding);
        info.extend((root.as_os_str().as_bytes().len() as u64).to_le_bytes());
        info.extend(root.as_os_str().as_bytes());
        info.extend(metadata.dev().to_le_bytes());
        info.extend(metadata.ino().to_le_bytes());
        let mut key = Zeroizing::new([0; 32]);
        hkdf::Hkdf::<Sha256>::new(Some(&package), self.0.key.as_ref())
            .expand(&info, key.as_mut())
            .map_err(|_| denied())?;
        let mut scope = Sha256::new();
        scope.update(b"CEC-S05-PORTABLE-CONTINUATION-SCOPE-v1\0");
        scope.update(self.0.binding);
        scope.update(package);
        Ok(Self(Arc::new(SelectedKey {
            key,
            binding: scope.finalize().into(),
            vault: self.0.vault,
            root: root.to_owned(),
            device: metadata.dev(),
            inode: metadata.ino(),
            portable_only: true,
        })))
    }
    /// Match authenticated vault/account/context only. Recovery artifacts and
    /// operational records intentionally use independent keys and roots.
    pub(crate) fn same_account_scope(&self, other: &Self) -> bool {
        self.0
            .binding
            .iter()
            .zip(other.0.binding.iter())
            .fold(0u8, |difference, (left, right)| difference | (left ^ right))
            == 0
    }
    pub(crate) fn root(&self) -> &Path {
        &self.0.root
    }
    /// Nonsecret selected vault identity; this exposes no key material.
    pub(crate) fn vault_id(&self) -> [u8; 32] {
        self.0.vault
    }
    /// Validate selected path admission without reading or creating a record.
    pub(crate) fn validate_path(&self, path: &Path, max: usize) -> io::Result<()> {
        self.aad(path, RecordPurpose::Authority, max).map(|_| ())
    }
    fn aad(&self, path: &Path, purpose: RecordPurpose, max: usize) -> io::Result<Vec<u8>> {
        use std::os::unix::ffi::OsStrExt;
        if self.0.portable_only && !matches!(purpose, RecordPurpose::RecoveryArtifact) {
            return Err(denied());
        }
        let purpose = purpose.label();
        if purpose.is_empty()
            || purpose.len() > 128
            || max == 0
            || !path.is_absolute()
            || path
                .components()
                .any(|p| matches!(p, Component::ParentDir | Component::CurDir))
        {
            return Err(denied());
        }
        let relative = path.strip_prefix(&self.0.root).map_err(|_| denied())?;
        if relative.as_os_str().is_empty()
            || std::fs::canonicalize(path.parent().ok_or_else(denied)?)?
                != path.parent().ok_or_else(denied)?
        {
            return Err(denied());
        }
        let root = std::fs::symlink_metadata(&self.0.root)?;
        let parent = std::fs::symlink_metadata(path.parent().ok_or_else(denied)?)?;
        if !root.is_dir()
            || root.dev() != self.0.device
            || root.ino() != self.0.inode
            || !parent.is_dir()
            || parent.uid() != unsafe { libc::geteuid() }
            || parent.mode() & 0o7777 != 0o700
        {
            return Err(denied());
        }
        let mut aad = b"cec-selected-record-v1".to_vec();
        aad.extend((self.0.root.as_os_str().as_bytes().len() as u64).to_le_bytes());
        aad.extend(self.0.root.as_os_str().as_bytes());
        aad.extend(self.0.binding);
        aad.extend((purpose.len() as u32).to_le_bytes());
        aad.extend(purpose.as_bytes());
        aad.extend((relative.as_os_str().as_bytes().len() as u64).to_le_bytes());
        aad.extend(relative.as_os_str().as_bytes());
        aad.extend((max as u64).to_le_bytes());
        Ok(aad)
    }
    pub fn seal(
        &self,
        path: &Path,
        purpose: RecordPurpose,
        bytes: &[u8],
        max: usize,
    ) -> io::Result<Vec<u8>> {
        if bytes.len() > max {
            return Err(denied());
        }
        let aad = self.aad(path, purpose, max)?;
        let mut nonce = [0; 24];
        OsRng.try_fill_bytes(&mut nonce).map_err(|_| denied())?;
        let cipher =
            XChaCha20Poly1305::new_from_slice(self.0.key.as_ref()).map_err(|_| denied())?;
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: bytes,
                    aad: &aad,
                },
            )
            .map_err(|_| denied())?;
        let mut out = Vec::with_capacity(bytes.len() + OVERHEAD);
        out.extend(MAGIC);
        out.extend(nonce);
        out.extend(ciphertext);
        Ok(out)
    }
    pub fn open(
        &self,
        path: &Path,
        purpose: RecordPurpose,
        bytes: &[u8],
        max: usize,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        if bytes.len() < OVERHEAD
            || bytes.len() > max.checked_add(OVERHEAD).ok_or_else(denied)?
            || &bytes[..8] != MAGIC
        {
            return Err(denied());
        }
        let aad = self.aad(path, purpose, max)?;
        let cipher =
            XChaCha20Poly1305::new_from_slice(self.0.key.as_ref()).map_err(|_| denied())?;
        cipher
            .decrypt(
                XNonce::from_slice(&bytes[8..32]),
                Payload {
                    msg: &bytes[32..],
                    aad: &aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| denied())
    }
}
impl crate::private_authority_store::AuthorityProtection for SelectedRecordKey {
    fn validate_path(&self, path: &Path, max: usize) -> io::Result<()> {
        self.aad(path, RecordPurpose::Authority, max).map(|_| ())
    }
    fn seal(&self, path: &Path, bytes: &[u8], max: usize) -> io::Result<Vec<u8>> {
        self.seal(path, RecordPurpose::Authority, bytes, max)
    }
    fn open(&self, path: &Path, bytes: &[u8], max: usize) -> io::Result<Vec<u8>> {
        self.open(path, RecordPurpose::Authority, bytes, max)
            .map(|v| v.to_vec())
    }
    fn overhead(&self) -> usize {
        OVERHEAD
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};
    fn root() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "cec-protected-record-{}-{}",
            std::process::id(),
            rand_core::OsRng.next_u64()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }
    fn key(root: &Path) -> SelectedRecordKey {
        SelectedRecordKey::from_persisted([7; 32], [8; 32], [9; 32], [10; 32], root).unwrap()
    }
    #[test]
    fn selected_record_exact_inner_is_bound_and_randomized() {
        let root = root();
        let key = key(&root);
        let path = root.join("record");
        let bytes = b"private canonical inner bytes";
        let first = key
            .seal(&path, RecordPurpose::Projection, bytes, 128)
            .unwrap();
        let second = key
            .seal(&path, RecordPurpose::Projection, bytes, 128)
            .unwrap();
        assert_ne!(first, second);
        assert_eq!(first.len(), bytes.len() + OVERHEAD);
        assert_eq!(
            key.open(&path, RecordPurpose::Projection, &first, 128)
                .unwrap()
                .as_slice(),
            bytes
        );
        assert!(
            key.open(&root.join("other"), RecordPurpose::Projection, &first, 128)
                .is_err()
        );
        assert!(
            key.open(&path, RecordPurpose::Authority, &first, 128)
                .is_err()
        );
        assert!(
            key.open(&path, RecordPurpose::Projection, &first, 129)
                .is_err()
        );
        let wrong =
            SelectedRecordKey::from_persisted([7; 32], [8; 32], [11; 32], [10; 32], &root).unwrap();
        assert!(
            wrong
                .open(&path, RecordPurpose::Projection, &first, 128)
                .is_err()
        );
        let mut changed = first;
        *changed.last_mut().unwrap() ^= 1;
        assert!(
            key.open(&path, RecordPurpose::Projection, &changed, 128)
                .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn protected_authority_missing_stable_lock_never_creates_replacement() {
        use crate::private_authority_store::accept_protected;
        use std::os::fd::AsRawFd;
        for staged in [false, true] {
            let root = root();
            let key = key(&root);
            let path = root.join("floor");
            let lock_path = path.with_extension("authority-lock");
            accept_protected(&path, b"selected-inner", 128, &key, |_| Ok(())).unwrap();
            let holder = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&lock_path)
                .unwrap();
            assert_eq!(
                unsafe { libc::flock(holder.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                0
            );
            if staged {
                let sealed = key
                    .seal(&path, RecordPurpose::Authority, b"staged-inner", 128)
                    .unwrap();
                let stage = path.with_extension("authority-stage");
                fs::write(&stage, sealed).unwrap();
                fs::set_permissions(&stage, fs::Permissions::from_mode(0o600)).unwrap();
                fs::remove_file(&path).unwrap();
            }
            let retained_path = if staged {
                path.with_extension("authority-stage")
            } else {
                path.clone()
            };
            let retained = fs::read(&retained_path).unwrap();
            fs::remove_file(&lock_path).unwrap();
            let mut validated = false;
            assert!(
                accept_protected(&path, b"candidate", 128, &key, |_| {
                    validated = true;
                    Ok(())
                })
                .is_err()
            );
            assert!(!validated);
            assert!(!lock_path.exists());
            assert_eq!(fs::read(&retained_path).unwrap(), retained);
            // An unreadable/tampered selected ciphertext is also not absence.
            fs::write(&retained_path, b"malformed ciphertext").unwrap();
            assert!(accept_protected(&path, b"candidate", 128, &key, |_| Ok(())).is_err());
            assert!(!lock_path.exists());
            drop(holder);
            fs::remove_dir_all(root).unwrap();
        }
    }
    #[test]
    fn protected_signed_authority_interruption_uses_actual_floor_and_exact_stage() {
        use crate::private_authority_store::{accept_protected, read_selected_protected};
        use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
        let root = root();
        let key = key(&root);
        let path = root.join("floor");
        let signer = SigningKey::from_bytes(&[61; 32]);
        let signed = |height: u64| {
            let mut bytes = height.to_le_bytes().to_vec();
            bytes.extend(signer.sign(&bytes).to_bytes());
            bytes
        };
        let verify = |bytes: &[u8]| -> io::Result<u64> {
            if bytes.len() != 72 {
                return Err(denied());
            }
            VerifyingKey::verify_strict(
                &signer.verifying_key(),
                &bytes[..8],
                &Signature::from_slice(&bytes[8..]).map_err(|_| denied())?,
            )
            .map_err(|_| denied())?;
            Ok(u64::from_le_bytes(bytes[..8].try_into().unwrap()))
        };
        let first = signed(1);
        let second = signed(2);
        accept_protected(&path, &first, 100, &key, |old| {
            assert!(old.is_none());
            verify(&first)
        })
        .unwrap();
        let stage = path.with_extension("authority-stage");
        let exact_stage = key
            .seal(&path, RecordPurpose::Authority, &second, 100)
            .unwrap();
        fs::write(&stage, &exact_stage).unwrap();
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_selected_protected(&path, 100, &key).is_err());
        assert!(
            accept_protected(&path, &signed(3), 100, &key, |old| {
                assert_eq!(verify(old.unwrap())?, 1);
                Ok(())
            })
            .is_err()
        );
        assert_eq!(fs::read(&stage).unwrap(), exact_stage);
        accept_protected(&path, &second, 100, &key, |old| {
            assert_eq!(verify(old.unwrap())?, 1);
            assert_eq!(verify(&second)?, 2);
            Ok(())
        })
        .unwrap();
        assert_eq!(fs::read(&path).unwrap(), exact_stage);
        assert_eq!(
            read_selected_protected(&path, 100, &key).unwrap().unwrap(),
            second
        );
        assert!(
            accept_protected(&path, &first, 100, &key, |old| {
                if verify(old.unwrap())? >= verify(&first)? {
                    return Err(denied());
                }
                Ok(())
            })
            .is_err()
        );
        assert_eq!(
            read_selected_protected(&path, 100, &key).unwrap().unwrap(),
            second
        );
        fs::remove_dir_all(root).unwrap();
    }
}
