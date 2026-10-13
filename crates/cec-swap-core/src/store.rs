//! Age-encrypted immutable append journal, independently retained head and one
//! OS writer lease. Same standard vault primitive/permissions as cec-wallet.
//! The wrapping identity is plaintext owner-only keyring material, not host-
//! compromise protection. Backup BOTH journal exports and wrapping identity.
use crate::{Error, Hash, Result, hash};
use age::{secrecy::ExposeSecret, x25519};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[cfg(feature = "local-fault-tests")]
#[path = "retention_measurement.rs"]
pub mod retention_measurement;

pub const MAX_PLAINTEXT: usize = 16 * 1024 * 1024;
const MAX_CIPHER: usize = MAX_PLAINTEXT + 1024 * 1024;
const PREFIX: &[u8] = b"CEC-SWAP-JOURNAL-HEAD-v1\0";
/// The existing head and its atomic replacement have the same serialized size.
/// A replacement temporarily retains one additional named file of this length.
pub(crate) const JOURNAL_HEAD_BYTES: u64 = (PREFIX.len() + 8 + 32) as u64;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    domain: String,
    sequence: u64,
    previous: Hash,
    payload: Vec<u8>,
}
impl Drop for Entry {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.payload.zeroize();
    }
}

pub struct EncryptedJournal {
    directory: PathBuf,
    keyring: PathBuf,
    identity: x25519::Identity,
    _lease: File,
    sequence: u64,
    head: Hash,
    poisoned: bool,
    domain: String,
    #[cfg(test)]
    pub(crate) fail_after_append: bool,
}
impl EncryptedJournal {
    pub fn create(directory: &Path, keyring: &Path, initial: &[u8]) -> Result<Self> {
        Self::create_domain(
            directory,
            keyring,
            initial,
            "CEC-SWAP-JOURNAL-v1",
            |_, _| Ok(()),
        )
    }
    pub(crate) fn create_domain(
        directory: &Path,
        keyring: &Path,
        initial: &[u8],
        domain: &str,
        mut preflight: impl FnMut(u64, &[u8]) -> Result<()>,
    ) -> Result<Self> {
        if initial.len() > MAX_PLAINTEXT / 2 {
            return Err(Error::Limit);
        }
        create_dir(directory)?;
        create_dir(keyring)?;
        separate(directory, keyring)?;
        let lease = lock(keyring, true)?;
        let identity = x25519::Identity::generate();
        write_new(
            &keyring.join("identity.txt"),
            identity.to_string().expose_secret().as_bytes(),
        )?;
        let mut s = Self {
            directory: directory.into(),
            keyring: keyring.into(),
            identity,
            _lease: lease,
            sequence: 0,
            head: [0; 32],
            poisoned: false,
            domain: domain.into(),
            #[cfg(test)]
            fail_after_append: false,
        };
        s.append_inner_checked(initial, false, &mut preflight)?;
        Ok(s)
    }
    /// Corrected public accounting prepares every authority byte before its
    /// quota callback. Empty directories are the only publication before it.
    pub(crate) fn create_domain_accounted(
        directory: &Path,
        keyring: &Path,
        initial: &[u8],
        domain: &str,
        mut preflight: impl FnMut(u64, &[u8], u64) -> Result<()>,
    ) -> Result<Self> {
        if initial.len() > MAX_PLAINTEXT / 2 {
            return Err(Error::Limit);
        }
        let identity = x25519::Identity::generate();
        let identity_bytes =
            Zeroizing::new(identity.to_string().expose_secret().as_bytes().to_vec());
        let entry = Entry {
            domain: domain.into(),
            sequence: 1,
            previous: [0; 32],
            payload: initial.to_vec(),
        };
        let raw = Zeroizing::new(serde_json::to_vec(&entry).map_err(|_| Error::Limit)?);
        let cipher = age::encrypt(&identity.to_public(), &raw).map_err(|_| Error::Encryption)?;
        if cipher.len() > MAX_CIPHER {
            return Err(Error::Limit);
        }
        let head = hash(&cipher);
        let mut head_bytes = PREFIX.to_vec();
        head_bytes.extend(1u64.to_be_bytes());
        head_bytes.extend(head);
        let companions = u64::try_from(
            identity_bytes
                .len()
                .checked_add(head_bytes.len())
                .ok_or(Error::Limit)?,
        )
        .map_err(|_| Error::Limit)?;
        create_dir(directory)?;
        create_dir(keyring)?;
        separate(directory, keyring)?;
        preflight(1, &cipher, companions)?;
        let lease = lock(keyring, true)?;
        write_new(&keyring.join("identity.txt"), &identity_bytes)?;
        write_new(
            &directory.join(format!("{}.age", hex::encode(head))),
            &cipher,
        )?;
        write_new(&keyring.join("current-head"), &head_bytes)?;
        Ok(Self {
            directory: directory.into(),
            keyring: keyring.into(),
            identity,
            _lease: lease,
            sequence: 1,
            head,
            poisoned: false,
            domain: domain.into(),
            #[cfg(test)]
            fail_after_append: false,
        })
    }
    pub fn open(directory: &Path, keyring: &Path) -> Result<(Self, Zeroizing<Vec<u8>>)> {
        let mut latest = None;
        let journal = Self::open_replay(
            directory,
            keyring,
            "CEC-SWAP-JOURNAL-v1",
            |_, payload, _, _| {
                latest = Some(Zeroizing::new(payload.to_vec()));
                Ok(())
            },
        )?;
        Ok((journal, latest.ok_or(Error::Rollback)?))
    }
    /// Authenticate every committed historical link before yielding any record.
    /// Only hashes/lengths are indexed; plaintext records are streamed in order.
    pub(crate) fn open_replay(
        directory: &Path,
        keyring: &Path,
        domain: &str,
        mut visit: impl FnMut(u64, &[u8], usize, Hash) -> Result<()>,
    ) -> Result<Self> {
        Self::open_replay_inner(
            directory,
            keyring,
            domain,
            false,
            |seq, raw, cipher, digest, _| visit(seq, raw, cipher, digest),
        )
    }
    pub(crate) fn open_replay_accounted(
        directory: &Path,
        keyring: &Path,
        domain: &str,
        visit: impl FnMut(u64, &[u8], usize, Hash, u64) -> Result<()>,
    ) -> Result<Self> {
        Self::open_replay_inner(directory, keyring, domain, true, visit)
    }
    fn open_replay_inner(
        directory: &Path,
        keyring: &Path,
        domain: &str,
        accounted: bool,
        mut visit: impl FnMut(u64, &[u8], usize, Hash, u64) -> Result<()>,
    ) -> Result<Self> {
        private_dir(directory)?;
        private_dir(keyring)?;
        separate(directory, keyring)?;
        let lease = lock(keyring, false)?;
        let identity = read_identity(keyring)?;
        let (sequence, head) = read_head(keyring)?;
        let companions = if accounted {
            measured_companions(keyring)?
        } else {
            0
        };
        let mut expected = head;
        let mut seq = sequence;
        let mut links = Vec::new();
        while seq > 0 {
            let cipher = read_private(
                &directory.join(format!("{}.age", hex::encode(expected))),
                MAX_CIPHER,
            )?;
            if hash(&cipher) != expected {
                return Err(Error::Rollback);
            }
            let raw = decrypt(&identity, &cipher)?;
            let e: Entry = serde_json::from_slice(&raw).map_err(|_| Error::Rollback)?;
            if e.domain != domain || e.sequence != seq {
                return Err(Error::Rollback);
            }
            links.push((expected, cipher.len()));
            expected = e.previous;
            seq -= 1;
        }
        if sequence == 0 || expected != [0; 32] {
            return Err(Error::Rollback);
        }
        for (index, (digest, length)) in links.iter().rev().enumerate() {
            let cipher = read_private(
                &directory.join(format!("{}.age", hex::encode(digest))),
                MAX_CIPHER,
            )?;
            if hash(&cipher) != *digest {
                return Err(Error::Rollback);
            }
            let raw = decrypt(&identity, &cipher)?;
            let e: Entry = serde_json::from_slice(&raw).map_err(|_| Error::Rollback)?;
            visit(index as u64 + 1, &e.payload, *length, *digest, companions)?;
        }
        Ok(Self {
            directory: directory.into(),
            keyring: keyring.into(),
            identity,
            _lease: lease,
            sequence,
            head,
            poisoned: false,
            domain: domain.into(),
            #[cfg(test)]
            fail_after_append: false,
        })
    }
    /// Account for immutable ciphertexts left by interrupted appends. They are
    /// not committed transitions/audit events, but still consume retained space.
    pub(crate) fn inspect_orphans(
        &self,
        mut visit: impl FnMut(&[u8], usize) -> Result<()>,
    ) -> Result<()> {
        let mut committed = std::collections::BTreeSet::new();
        let mut current = self.head;
        for _ in 0..self.sequence {
            committed.insert(current);
            let cipher = read_private(
                &self.directory.join(format!("{}.age", hex::encode(current))),
                MAX_CIPHER,
            )?;
            if hash(&cipher) != current {
                return Err(Error::Rollback);
            }
            let raw = decrypt(&self.identity, &cipher)?;
            let e: Entry = serde_json::from_slice(&raw).map_err(|_| Error::Rollback)?;
            current = e.previous;
        }
        for item in fs::read_dir(&self.directory).map_err(|_| Error::Io)? {
            let item = item.map_err(|_| Error::Io)?;
            let name = item.file_name();
            let Some(name) = name.to_str() else {
                return Err(Error::Permissions);
            };
            if name.len() != 68 || !name.ends_with(".age") {
                continue;
            }
            let digest: Hash = hex::decode(&name[..64])
                .map_err(|_| Error::Rollback)?
                .try_into()
                .map_err(|_| Error::Rollback)?;
            if committed.contains(&digest) {
                continue;
            }
            let cipher = read_private(&item.path(), MAX_CIPHER)?;
            if hash(&cipher) != digest {
                return Err(Error::Rollback);
            }
            let raw = decrypt(&self.identity, &cipher)?;
            let e: Entry = serde_json::from_slice(&raw).map_err(|_| Error::Rollback)?;
            if e.domain != self.domain {
                return Err(Error::Rollback);
            }
            visit(&e.payload, cipher.len())?;
        }
        Ok(())
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn head(&self) -> Hash {
        self.head
    }
    pub fn check_current(&self) -> Result<()> {
        if self.poisoned {
            return Err(Error::Persistence);
        }
        if read_head(&self.keyring)? != (self.sequence, self.head) {
            return Err(Error::Rollback);
        }
        let bytes = read_private(
            &self
                .directory
                .join(format!("{}.age", hex::encode(self.head))),
            MAX_CIPHER,
        )?;
        if hash(&bytes) != self.head {
            return Err(Error::Rollback);
        }
        Ok(())
    }
    pub fn append(&mut self, expected_sequence: u64, payload: &[u8]) -> Result<()> {
        self.append_checked(expected_sequence, payload, |_, _| Ok(()))
            .map(|_| ())
    }
    pub(crate) fn append_checked(
        &mut self,
        expected_sequence: u64,
        payload: &[u8],
        mut preflight: impl FnMut(u64, &[u8]) -> Result<()>,
    ) -> Result<usize> {
        self.check_current()?;
        if self.sequence != expected_sequence {
            return Err(Error::Cas);
        }
        self.poisoned = true;
        let length = self.append_inner_checked(payload, true, &mut preflight)?;
        self.poisoned = false;
        Ok(length)
    }
    fn append_inner_checked(
        &mut self,
        payload: &[u8],
        replace: bool,
        preflight: &mut impl FnMut(u64, &[u8]) -> Result<()>,
    ) -> Result<usize> {
        if payload.len() > MAX_PLAINTEXT / 2 {
            return Err(Error::Limit);
        }
        let sequence = self.sequence.checked_add(1).ok_or(Error::Limit)?;
        let entry = Entry {
            domain: self.domain.clone(),
            sequence,
            previous: self.head,
            payload: payload.to_vec(),
        };
        let raw = Zeroizing::new(serde_json::to_vec(&entry).map_err(|_| Error::Limit)?);
        let cipher =
            age::encrypt(&self.identity.to_public(), &raw).map_err(|_| Error::Encryption)?;
        if cipher.len() > MAX_CIPHER {
            return Err(Error::Limit);
        }
        // Measure encrypted bytes before any durable mutation. A rejected quota
        // check is reversible and must not poison a healthy writer.
        if let Err(error) = preflight(sequence, &cipher) {
            self.poisoned = false;
            return Err(error);
        }
        let head = hash(&cipher);
        write_new(
            &self.directory.join(format!("{}.age", hex::encode(head))),
            &cipher,
        )?;
        #[cfg(test)]
        if self.fail_after_append {
            self.fail_after_append = false;
            return Err(Error::Persistence);
        }
        let mut bytes = PREFIX.to_vec();
        bytes.extend(sequence.to_be_bytes());
        bytes.extend(head);
        if replace {
            replace_sync(&self.keyring, "current-head", &bytes)?;
        } else {
            write_new(&self.keyring.join("current-head"), &bytes)?;
        }
        self.sequence = sequence;
        self.head = head;
        Ok(cipher.len())
    }
    pub fn export(&self, path: &Path, payload: &[u8]) -> Result<()> {
        self.export_to(path, payload, &self.identity.to_public())
    }
    pub fn export_to(
        &self,
        path: &Path,
        payload: &[u8],
        recipient: &x25519::Recipient,
    ) -> Result<()> {
        self.check_current()?;
        if payload.len() > MAX_PLAINTEXT {
            return Err(Error::Limit);
        }
        let cipher = age::encrypt(recipient, payload).map_err(|_| Error::Encryption)?;
        write_new(path, &cipher)
    }
    /// Decrypt only; import MUST mark active records disclosure-uncertain. An
    /// archive decrypting does not prove that it includes the latest exposure.
    pub fn read_archive(keyring: &Path, path: &Path) -> Result<Zeroizing<Vec<u8>>> {
        private_dir(keyring)?;
        let _lease = lock(keyring, false)?;
        decrypt(&read_identity(keyring)?, &read_private(path, MAX_CIPHER)?)
    }
}

fn decrypt(identity: &x25519::Identity, cipher: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let d = age::Decryptor::new_buffered(cipher).map_err(|_| Error::Encryption)?;
    let r = d
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|_| Error::Encryption)?;
    let mut raw = Zeroizing::new(Vec::new());
    r.take((MAX_PLAINTEXT + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| Error::Encryption)?;
    if raw.len() > MAX_PLAINTEXT {
        return Err(Error::Limit);
    }
    Ok(raw)
}
/// The held writer must have exactly the accounted authority shape. A failed
/// head-replacement temporary or modified lock is never silently omitted.
fn measured_companions(keyring: &Path) -> Result<u64> {
    let names = ["identity.txt", "current-head", "writer.lock"];
    let mut seen = 0usize;
    for entry in fs::read_dir(keyring).map_err(|_| Error::Io)? {
        let entry = entry.map_err(|_| Error::Io)?;
        if !names.iter().any(|name| entry.file_name() == *name) {
            return Err(Error::Rollback);
        }
        seen += 1;
    }
    if seen != names.len() {
        return Err(Error::Rollback);
    }
    let mut total = 0u64;
    for name in names {
        let bytes = open_private(&keyring.join(name))?
            .metadata()
            .map_err(|_| Error::Io)?
            .len();
        if name == "writer.lock" && bytes != 0 {
            return Err(Error::Rollback);
        }
        total = total.checked_add(bytes).ok_or(Error::Limit)?;
    }
    Ok(total)
}
fn read_identity(keyring: &Path) -> Result<x25519::Identity> {
    let bytes = Zeroizing::new(read_private(&keyring.join("identity.txt"), 256)?);
    std::str::from_utf8(&bytes)
        .map_err(|_| Error::Encryption)?
        .parse()
        .map_err(|_| Error::Encryption)
}
fn read_head(keyring: &Path) -> Result<(u64, Hash)> {
    let b = read_private(&keyring.join("current-head"), PREFIX.len() + 40)
        .map_err(|_| Error::Rollback)?;
    if b.len() != PREFIX.len() + 40 || !b.starts_with(PREFIX) {
        return Err(Error::Rollback);
    }
    Ok((
        u64::from_be_bytes(
            b[PREFIX.len()..PREFIX.len() + 8]
                .try_into()
                .map_err(|_| Error::Rollback)?,
        ),
        b[PREFIX.len() + 8..]
            .try_into()
            .map_err(|_| Error::Rollback)?,
    ))
}
fn lock(keyring: &Path, create: bool) -> Result<File> {
    #[cfg(feature = "local-fault-tests")]
    let _measurement = retention_measurement::PathMutation::begin(&[&keyring.join("writer.lock")])
        .map_err(|_| Error::Io)?;
    let f = if create {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(keyring.join("writer.lock"))
            .map_err(|_| Error::Io)?
    } else {
        open_private(&keyring.join("writer.lock"))?
    };
    f.try_lock().map_err(|_| Error::Busy)?;
    Ok(f)
}
pub(crate) fn create_dir(path: &Path) -> Result<()> {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| Error::Io)?;
    private_dir(path)?;
    sync_parent(path)
}
fn separate(a: &Path, b: &Path) -> Result<()> {
    let a = a.canonicalize().map_err(|_| Error::Io)?;
    let b = b.canonicalize().map_err(|_| Error::Io)?;
    if a.starts_with(&b) || b.starts_with(&a) {
        return Err(Error::Permissions);
    }
    Ok(())
}
fn private_dir(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path).map_err(|_| Error::Io)?;
    if !m.is_dir() || m.mode() & 0o077 != 0 || m.uid() != unsafe { libc::geteuid() } {
        return Err(Error::Permissions);
    }
    Ok(())
}
pub(crate) fn open_private(path: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::Io)?;
    let m = f.metadata().map_err(|_| Error::Io)?;
    if !m.is_file() || m.mode() & 0o077 != 0 || m.uid() != unsafe { libc::geteuid() } {
        return Err(Error::Permissions);
    }
    Ok(f)
}
fn read_private(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let f = open_private(path)?;
    if f.metadata().map_err(|_| Error::Io)?.len() > limit as u64 {
        return Err(Error::Limit);
    }
    let mut b = Vec::new();
    f.take((limit + 1) as u64)
        .read_to_end(&mut b)
        .map_err(|_| Error::Io)?;
    if b.len() > limit {
        return Err(Error::Limit);
    }
    Ok(b)
}
pub(crate) fn write_new(path: &Path, b: &[u8]) -> Result<()> {
    private_dir(path.parent().ok_or(Error::Io)?)?;
    #[cfg(feature = "local-fault-tests")]
    let _measurement =
        retention_measurement::PathMutation::begin(&[path]).map_err(|_| Error::Io)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::Io)?;
    f.write_all(b).map_err(|_| Error::Io)?;
    f.sync_all().map_err(|_| Error::Io)?;
    sync_parent(path)
}
fn replace_sync(directory: &Path, name: &str, b: &[u8]) -> Result<()> {
    let mut nonce = [0; 16];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| Error::Entropy)?;
    let path = directory.join(format!(".{}.{}.tmp", name, hex::encode(nonce)));
    write_new(&path, b)?;
    #[cfg(feature = "local-fault-tests")]
    let _measurement = retention_measurement::PathMutation::begin(&[&path, &directory.join(name)])
        .map_err(|_| Error::Io)?;
    fs::rename(path, directory.join(name)).map_err(|_| Error::Io)?;
    File::open(directory)
        .and_then(|f| f.sync_all())
        .map_err(|_| Error::Io)
}
fn sync_parent(path: &Path) -> Result<()> {
    File::open(path.parent().ok_or(Error::Io)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| Error::Io)
}
