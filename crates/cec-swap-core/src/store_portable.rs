//! Fixed-record complete journal transfer. This is secret material, intended
//! only inside a separately encrypted recovery composition, never a public log.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

#[path = "store_portable_decode.rs"]
mod decode;

/// Selected transfer limits bound work without pruning financial history.
/// Exceeding them refuses capture/import; it never truncates a journal.
const MAX_ENTRIES: usize = 4096;
const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalCheckpoint {
    pub sequence: u64,
    pub head: Hash,
    pub digest: Hash,
}

#[derive(Serialize)]
pub struct PortableJournal {
    version: u32,
    domain: String,
    identity: String,
    head: Vec<u8>,
    /// Original bytes in chronological committed order, not latest payload.
    entries: Vec<Vec<u8>>,
    /// Authenticated immutable residue from interrupted, uncommitted appends.
    orphans: Vec<Vec<u8>>,
}
impl Drop for PortableJournal {
    fn drop(&mut self) {
        self.identity.zeroize();
    }
}
impl PortableJournal {
    /// Acquire the normal sole writer exclusion and retain it through capture.
    pub fn capture(directory: &Path, keyring: &Path) -> Result<Self> {
        let (journal, _) = EncryptedJournal::open(directory, keyring)?;
        journal.capture_complete()
    }
    fn identity(&self) -> Result<x25519::Identity> {
        if self.identity.len() > 256 {
            return Err(Error::Limit);
        }
        self.identity.parse().map_err(|_| Error::Encryption)
    }
    fn digest(&self) -> Result<Hash> {
        // Length framing makes identity, chain/residue distinction and order
        // part of the receipt commitment without a serialization self-hash.
        let mut bytes = Zeroizing::new(Vec::new());
        bytes.extend_from_slice(b"CEC-SWAPS-COMPLETE-JOURNAL-v1\0");
        for field in [self.domain.as_bytes(), self.identity.as_bytes(), &self.head] {
            bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
            bytes.extend_from_slice(field);
        }
        for group in [&self.entries, &self.orphans] {
            bytes.extend_from_slice(&(group.len() as u64).to_be_bytes());
            for field in group {
                bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
                bytes.extend_from_slice(field);
            }
        }
        Ok(hash(&bytes))
    }
    /// Entirely in-memory authentication. No actor, files, providers or signing.
    pub fn validate(&self) -> Result<JournalCheckpoint> {
        if self.version != 1 || self.domain != "CEC-SWAP-JOURNAL-v1" {
            return Err(Error::Rollback);
        }
        if self.entries.is_empty()
            || self
                .entries
                .len()
                .checked_add(self.orphans.len())
                .ok_or(Error::Limit)?
                > MAX_ENTRIES
            || self.head.len() != PREFIX.len() + 40
            || !self.head.starts_with(PREFIX)
        {
            return Err(Error::Rollback);
        }
        let total = self
            .entries
            .iter()
            .chain(&self.orphans)
            .try_fold(0usize, |n, b| {
                if b.len() > MAX_CIPHER {
                    return Err(Error::Limit);
                }
                n.checked_add(b.len())
                    .filter(|n| *n <= MAX_TOTAL_BYTES)
                    .ok_or(Error::Limit)
            })?;
        let _ = total;
        let identity = self.identity()?;
        let mut previous = [0; 32];
        let mut seen = BTreeSet::new();
        let mut committed_sequence = BTreeMap::new();
        committed_sequence.insert([0; 32], 0u64);
        for (index, cipher) in self.entries.iter().enumerate() {
            let digest = hash(cipher);
            if !seen.insert(digest) {
                return Err(Error::Rollback);
            }
            let raw = decrypt(&identity, cipher)?; // read through authenticated EOF
            let e: Entry = serde_json::from_slice(&raw).map_err(|_| Error::Rollback)?;
            let canonical = Zeroizing::new(serde_json::to_vec(&e).map_err(|_| Error::Limit)?);
            if canonical.as_slice() != raw.as_slice() {
                return Err(Error::Rollback);
            }
            if e.domain != self.domain || e.sequence != index as u64 + 1 || e.previous != previous {
                return Err(Error::Rollback);
            }
            committed_sequence.insert(digest, e.sequence);
            previous = digest;
        }
        let sequence = u64::from_be_bytes(
            self.head[PREFIX.len()..PREFIX.len() + 8]
                .try_into()
                .map_err(|_| Error::Rollback)?,
        );
        if sequence != self.entries.len() as u64 || self.head[PREFIX.len() + 8..] != previous {
            return Err(Error::Rollback);
        }
        let mut prior_orphan = None;
        for cipher in &self.orphans {
            let digest = hash(cipher);
            if !seen.insert(digest) || prior_orphan.is_some_and(|p| p >= digest) {
                return Err(Error::Rollback);
            }
            prior_orphan = Some(digest);
            let raw = decrypt(&identity, cipher)?;
            let e: Entry = serde_json::from_slice(&raw).map_err(|_| Error::Rollback)?;
            let canonical = Zeroizing::new(serde_json::to_vec(&e).map_err(|_| Error::Limit)?);
            if canonical.as_slice() != raw.as_slice() {
                return Err(Error::Rollback);
            }
            if e.domain != self.domain
                || committed_sequence
                    .get(&e.previous)
                    .and_then(|parent| parent.checked_add(1))
                    != Some(e.sequence)
            {
                return Err(Error::Rollback);
            }
        }
        Ok(JournalCheckpoint {
            sequence,
            head: previous,
            digest: self.digest()?,
        })
    }
    pub fn checkpoint(&self) -> Result<JournalCheckpoint> {
        self.validate()
    }
    /// Retained identity/Terms may be checked without installing a journal.
    pub fn latest_payload(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.checked_latest().map(|(_, payload)| payload)
    }
    /// Check the complete append chain and return its checkpoint and payload
    /// together, with no separate replay for the checkpoint.
    pub fn checked_latest(&self) -> Result<(JournalCheckpoint, Zeroizing<Vec<u8>>)> {
        let checkpoint = self.validate()?;
        Ok((checkpoint, self.checked_latest_payload()?))
    }
    /// Authenticate an untouched initial cut without dropping interrupted
    /// append residue or installing a journal.
    pub fn initial_payload(&self) -> Result<(JournalCheckpoint, Zeroizing<Vec<u8>>)> {
        let checkpoint = self.validate()?;
        if checkpoint.sequence != 1 || !self.orphans.is_empty() {
            return Err(Error::Rollback);
        }
        Ok((checkpoint, self.checked_latest_payload()?))
    }
    fn checked_latest_payload(&self) -> Result<Zeroizing<Vec<u8>>> {
        let raw = decrypt(
            &self.identity()?,
            self.entries.last().ok_or(Error::Rollback)?,
        )?;
        let e: Entry = serde_json::from_slice(&raw).map_err(|_| Error::Rollback)?;
        Ok(Zeroizing::new(e.payload.clone()))
    }
    /// Fixed names only; caller independently selects two absent directories.
    /// The original head is published last. Any interruption leaves incomplete
    /// state that normal opening refuses, rather than a new empty history.
    pub fn restore(&self, directory: &Path, keyring: &Path) -> Result<()> {
        let checkpoint = self.validate()?;
        if !directory.is_absolute() || !keyring.is_absolute() {
            return Err(Error::Permissions);
        }
        create_dir(directory)?;
        create_dir(keyring)?;
        separate(directory, keyring)?;
        let _lease = lock(keyring, true)?;
        write_new(&keyring.join("identity.txt"), self.identity.as_bytes())?;
        for cipher in self.entries.iter().chain(&self.orphans) {
            write_new(
                &directory.join(format!("{}.age", hex::encode(hash(cipher)))),
                cipher,
            )?;
        }
        write_new(&keyring.join("recovery-checkpoint"), &checkpoint.digest)?;
        write_new(&keyring.join("current-head"), &self.head)
    }
}
impl EncryptedJournal {
    pub fn capture_complete(&self) -> Result<PortableJournal> {
        self.check_current()?;
        // Incomplete head replacement/residue in the authority directory must
        // be diagnosed, never silently omitted from a purported full capture.
        for item in fs::read_dir(&self.keyring).map_err(|_| Error::Io)? {
            let item = item.map_err(|_| Error::Io)?;
            let name = item.file_name();
            if ![
                "identity.txt",
                "current-head",
                "writer.lock",
                "recovery-checkpoint",
            ]
            .iter()
            .any(|allowed| name == *allowed)
            {
                return Err(Error::Rollback);
            }
            if name == "writer.lock"
                && open_private(&item.path())?
                    .metadata()
                    .map_err(|_| Error::Io)?
                    .len()
                    != 0
            {
                return Err(Error::Rollback);
            }
        }
        self.restored_checkpoint()?;
        if read_identity(&self.keyring)?.to_public().to_string()
            != self.identity.to_public().to_string()
        {
            return Err(Error::Rollback);
        }
        if self.domain != "CEC-SWAP-JOURNAL-v1" {
            return Err(Error::State);
        }
        let mut entries = Vec::new();
        let mut current = self.head;
        let mut total = 0usize;
        let mut committed = BTreeSet::new();
        for _ in 0..self.sequence {
            if entries.len() >= MAX_ENTRIES {
                return Err(Error::Limit);
            }
            let cipher = read_private(
                &self.directory.join(format!("{}.age", hex::encode(current))),
                MAX_CIPHER,
            )?;
            total = total
                .checked_add(cipher.len())
                .filter(|n| *n <= MAX_TOTAL_BYTES)
                .ok_or(Error::Limit)?;
            if hash(&cipher) != current || !committed.insert(current) {
                return Err(Error::Rollback);
            }
            let raw = decrypt(&self.identity, &cipher)?;
            let e: Entry = serde_json::from_slice(&raw).map_err(|_| Error::Rollback)?;
            current = e.previous;
            entries.push(cipher);
        }
        entries.reverse();
        let mut orphans = Vec::new();
        for item in fs::read_dir(&self.directory).map_err(|_| Error::Io)? {
            let item = item.map_err(|_| Error::Io)?;
            let name = item.file_name();
            let name = name.to_str().ok_or(Error::Permissions)?;
            if name.len() != 68 || !name.ends_with(".age") {
                return Err(Error::Rollback);
            }
            let digest: Hash = hex::decode(&name[..64])
                .map_err(|_| Error::Rollback)?
                .try_into()
                .map_err(|_| Error::Rollback)?;
            if name != format!("{}.age", hex::encode(digest)) {
                return Err(Error::Rollback);
            }
            if committed.contains(&digest) {
                continue;
            }
            if entries.len() + orphans.len() >= MAX_ENTRIES {
                return Err(Error::Limit);
            }
            let cipher = read_private(&item.path(), MAX_CIPHER)?;
            total = total
                .checked_add(cipher.len())
                .filter(|n| *n <= MAX_TOTAL_BYTES)
                .ok_or(Error::Limit)?;
            if hash(&cipher) != digest {
                return Err(Error::Rollback);
            }
            orphans.push(cipher);
        }
        orphans.sort_by_key(|c| hash(c));
        let snapshot = PortableJournal {
            version: 1,
            domain: self.domain.clone(),
            identity: self.identity.to_string().expose_secret().to_owned(),
            head: read_private(&self.keyring.join("current-head"), PREFIX.len() + 40)?,
            entries,
            orphans,
        };
        snapshot.validate()?;
        self.check_current()?;
        Ok(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn root() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "cec-portable-journal-{}-{}",
            std::process::id(),
            rand_core::OsRng.next_u64()
        ));
        create_dir(&path).unwrap();
        path
    }
    fn copy(p: &PortableJournal) -> PortableJournal {
        let raw = Zeroizing::new(serde_json::to_vec(p).unwrap());
        serde_json::from_slice(&raw).unwrap()
    }
    #[test]
    fn complete_history_roundtrip_preserves_original_cipher_head_and_exclusion() {
        let root = root();
        let mut journal =
            EncryptedJournal::create(&root.join("journal"), &root.join("keys"), b"original")
                .unwrap();
        journal.append(1, b"signed-attempt").unwrap();
        journal.append(2, b"unknown-reservation").unwrap();
        assert!(matches!(
            PortableJournal::capture(&root.join("journal"), &root.join("keys")),
            Err(Error::Busy)
        ));
        let snapshot = journal.capture_complete().unwrap();
        let checkpoint = snapshot.validate().unwrap();
        assert_eq!(checkpoint.sequence, 3);
        assert_eq!(checkpoint.head, journal.head());
        assert_eq!(&*snapshot.latest_payload().unwrap(), b"unknown-reservation");
        snapshot
            .restore(&root.join("restored"), &root.join("restored-keys"))
            .unwrap();
        let (restored, payload) =
            EncryptedJournal::open(&root.join("restored"), &root.join("restored-keys")).unwrap();
        assert_eq!(&*payload, b"unknown-reservation");
        assert_eq!(restored.sequence(), 3);
        assert_eq!(restored.head(), journal.head());
        assert_eq!(
            restored.restored_checkpoint().unwrap(),
            Some(checkpoint.digest)
        );
        assert_eq!(
            restored.capture_complete().unwrap().checkpoint().unwrap(),
            checkpoint
        );
        assert!(
            snapshot
                .restore(&root.join("restored"), &root.join("restored-keys"))
                .is_err()
        );
        drop((journal, restored));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn corrupt_incomplete_crossed_and_trailing_history_refuse_before_install() {
        let root = root();
        let mut journal =
            EncryptedJournal::create(&root.join("journal"), &root.join("keys"), b"one").unwrap();
        journal.append(1, b"two").unwrap();
        let snapshot = journal.capture_complete().unwrap();
        let mut crossed = copy(&snapshot);
        crossed.identity = x25519::Identity::generate()
            .to_string()
            .expose_secret()
            .to_owned();
        assert!(crossed.validate().is_err());
        let mut missing = copy(&snapshot);
        missing.entries.remove(0);
        assert!(missing.validate().is_err());
        let mut reordered = copy(&snapshot);
        reordered.entries.reverse();
        assert!(reordered.validate().is_err());
        for suffix in [None, Some(b"trailing".as_slice())] {
            let mut altered = copy(&snapshot);
            let last = altered.entries.last_mut().unwrap();
            if let Some(suffix) = suffix {
                last.extend_from_slice(suffix);
            } else {
                last.pop();
            }
            let digest = hash(last);
            altered.head[PREFIX.len() + 8..].copy_from_slice(&digest);
            assert!(altered.validate().is_err());
            assert!(
                altered
                    .restore(&root.join("bad"), &root.join("bad-keys"))
                    .is_err()
            );
            assert!(!root.join("bad").exists());
        }
        let mut whitespace = copy(&snapshot);
        let mut raw = decrypt(
            &snapshot.identity().unwrap(),
            whitespace.entries.last().unwrap(),
        )
        .unwrap();
        raw.push(b' ');
        let cipher = age::encrypt(&snapshot.identity().unwrap().to_public(), &raw).unwrap();
        let digest = hash(&cipher);
        *whitespace.entries.last_mut().unwrap() = cipher;
        whitespace.head[PREFIX.len() + 8..].copy_from_slice(&digest);
        assert!(whitespace.validate().is_err());
        let mut bad = copy(&snapshot);
        bad.head.push(0);
        assert!(bad.validate().is_err());
        create_dir(&root.join("partial")).unwrap();
        create_dir(&root.join("partial-keys")).unwrap();
        let _lock = lock(&root.join("partial-keys"), true).unwrap();
        write_new(
            &root.join("partial-keys/identity.txt"),
            snapshot.identity.as_bytes(),
        )
        .unwrap();
        drop(_lock);
        assert!(EncryptedJournal::open(&root.join("partial"), &root.join("partial-keys")).is_err());
        drop(journal);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn interrupted_cipher_residue_is_preserved_not_promoted_or_deleted() {
        let root = root();
        let mut journal =
            EncryptedJournal::create(&root.join("journal"), &root.join("keys"), b"one").unwrap();
        let (checkpoint, initial) = journal.capture_complete().unwrap().initial_payload().unwrap();
        assert_eq!(checkpoint.sequence, 1);
        assert_eq!(initial.as_slice(), b"one");
        journal.fail_after_append = true;
        assert_eq!(
            journal.append(1, b"uncertain-append"),
            Err(Error::Persistence)
        );
        assert!(journal.capture_complete().is_err());
        drop(journal);
        let snapshot = PortableJournal::capture(&root.join("journal"), &root.join("keys")).unwrap();
        assert_eq!(snapshot.entries.len(), 1);
        assert_eq!(snapshot.orphans.len(), 1);
        assert!(snapshot.initial_payload().is_err());
        snapshot
            .restore(&root.join("restored"), &root.join("restored-keys"))
            .unwrap();
        let (restored, _) =
            EncryptedJournal::open(&root.join("restored"), &root.join("restored-keys")).unwrap();
        assert_eq!(
            restored.capture_complete().unwrap().checkpoint().unwrap(),
            snapshot.checkpoint().unwrap()
        );
        let mut wrong_parent = copy(&snapshot);
        let invalid = Entry {
            domain: snapshot.domain.clone(),
            sequence: 2,
            previous: [91; 32],
            payload: b"unrelated".to_vec(),
        };
        let raw = Zeroizing::new(serde_json::to_vec(&invalid).unwrap());
        wrong_parent.orphans =
            vec![age::encrypt(&snapshot.identity().unwrap().to_public(), &raw).unwrap()];
        assert!(wrong_parent.validate().is_err());
        let mut duplicate = copy(&snapshot);
        duplicate.orphans.push(duplicate.orphans[0].clone());
        assert!(duplicate.validate().is_err());
        write_new(&root.join("keys/.current-head.interrupted.tmp"), b"residue").unwrap();
        assert!(PortableJournal::capture(&root.join("journal"), &root.join("keys")).is_err());
        drop(restored);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn capture_refuses_replaced_writer_lock_and_directory_identity() {
        let root = root();
        let journal =
            EncryptedJournal::create(&root.join("journal"), &root.join("keys"), b"original")
                .unwrap();
        assert_eq!(
            journal.source_paths(),
            (root.join("journal").as_path(), root.join("keys").as_path())
        );
        fs::rename(root.join("keys/writer.lock"), root.join("retained-lock")).unwrap();
        let replacement = lock(&root.join("keys"), true).unwrap();
        assert_eq!(journal.check_current(), Err(Error::Rollback));
        assert!(journal.capture_complete().is_err());
        drop(replacement);
        fs::remove_file(root.join("keys/writer.lock")).unwrap();
        fs::rename(root.join("retained-lock"), root.join("keys/writer.lock")).unwrap();
        assert!(journal.check_current().is_ok());
        fs::rename(root.join("journal"), root.join("original-journal")).unwrap();
        create_dir(&root.join("journal")).unwrap();
        assert_eq!(journal.check_current(), Err(Error::Rollback));
        assert!(journal.capture_complete().is_err());
        drop(journal);
        fs::remove_dir_all(root).unwrap();
    }
}
