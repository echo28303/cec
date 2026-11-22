//! Prospective owner-local kind1 intent. This is authenticated DATA, never a
//! serialized writer/replay permit. Public replay remains the selected record.
use super::*;
use cec_core::pndr_private_intent as authentication;
use cec_crypto::Zeroizing;

const HISTORY_MAGIC: &[u8] = b"CEC-PNDR-PREPARED-HISTORY-v1\0";
const MAGIC: &[u8] = b"CEC-PNDR-PREPARED-PRIVATE-v1\0";
const ARCHIVE_LIMIT: usize = 64 * 1024 * 1024;
const DESCRIPTOR_LIMIT: usize = 24576;
const INTENT_LIMIT: usize = ARCHIVE_LIMIT + MAX_HEAD + DESCRIPTOR_LIMIT + 256;

pub(super) struct Intent {
    pub(super) epoch: Hash,
    pub(super) head: Vec<u8>,
    pub(super) descriptor: Vec<u8>,
    pub(super) archive: Zeroizing<Vec<u8>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn prospective_intent_requires_owner_authentication_and_exact_bounded_bytes() {
        let root = temporary(&std::env::temp_dir(), "prepared-intent-unit");
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let keyring = root.join("keyring");
        let objects = root.join("objects");
        for path in [&keyring, &objects] {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        durable_new(
            &keyring.join("identity.txt"),
            b"disposable-structural-owner",
            0o600,
        )
        .unwrap();
        durable_new(&keyring.join("writer.lock"), b"", 0o600).unwrap();
        let head = OpenedJointHead::create_fresh(
            &keyring,
            &objects,
            Context {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
                genesis: [4; 32],
            },
            [5; 32],
        )
        .unwrap();
        let parent = head.selected_hash;
        assert!(head.read_intent(parent).unwrap().is_none());
        let mut frame = MAGIC.to_vec();
        frame.extend([6; 32]);
        frame.extend(3u32.to_be_bytes());
        frame.extend(b"abc");
        frame.extend(4u32.to_be_bytes());
        frame.extend(b"desc");
        frame.extend(4u64.to_be_bytes());
        frame.extend(b"data");
        let tag = head.intent_tag(&frame).unwrap();
        frame.extend_from_slice(&tag);
        let path = head.intent_path(parent);
        durable_new(&path, &frame, 0o400).unwrap();
        let checked = head.read_intent(parent).unwrap().unwrap();
        assert_eq!(checked.head, b"abc");
        assert_eq!(&*checked.archive, b"data");
        assert!(matches!(
            head.require_no_pending_private_publication(),
            Err(Error::Poisoned)
        ));
        // Only this disposable test file is replaced; a controller's matching
        // filename/unsigned data does not establish an authorized intent.
        fs::remove_file(&path).unwrap();
        frame[MAGIC.len() + 1] ^= 1;
        durable_new(&path, &frame, 0o400).unwrap();
        assert!(matches!(head.read_intent(parent), Err(Error::Corrupt)));
        drop(head);
        fs::remove_dir_all(root).unwrap();
    }
}

fn private_resume_failure(stage: &'static str, error: Error) -> Error {
    #[cfg(feature = "pndr-local-network-candidate")]
    {
        let class = match error {
            Error::Io => "IO",
            Error::Permissions => "PERMISSIONS",
            Error::Busy => "BUSY",
            Error::Codec => "CODEC",
            Error::Limit => "LIMIT",
            Error::Foreign => "FOREIGN",
            Error::Stale => "STALE",
            Error::Corrupt => "CORRUPT",
            Error::InitializationRequired => "INITIALIZATION_REQUIRED",
            Error::Poisoned => "POISONED",
            Error::Unsupported => "UNSUPPORTED",
        };
        eprintln!("PNDR_PRIVATE_REOPEN stage={stage} class={class}");
    }
    #[cfg(not(feature = "pndr-local-network-candidate"))]
    let _ = stage;
    error
}

fn intent_path(keyring: &Path, parent: Hash, history: bool) -> PathBuf {
    keyring.join(format!(
        "pndr-prepared-{}-{}",
        if history { "history" } else { "private" },
        hex_hash(parent)
    ))
}

pub(super) fn require_no_pending_publication(keyring: &Path, parent: Hash) -> Result<()> {
    for history in [false, true] {
        match fs::symlink_metadata(intent_path(keyring, parent, history)) {
            Ok(_) => return Err(Error::Poisoned),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err(Error::Io),
        }
    }
    Ok(())
}

impl OpenedJointHead {
    fn intent_path(&self, parent: Hash) -> PathBuf {
        self.intent_path_kind(parent, false)
    }

    fn intent_path_kind(&self, parent: Hash, history: bool) -> PathBuf {
        intent_path(&self.keyring, parent, history)
    }

    pub(super) fn require_no_pending_private_publication(&self) -> Result<()> {
        require_no_pending_publication(&self.keyring, self.selected_hash)
    }

    fn with_intent_owner<T>(&self, operation: impl FnOnce(&[u8]) -> Result<T>) -> Result<T> {
        self.with_retained_identity_reader(|file| {
            let mut secret = Zeroizing::new(Vec::new());
            file.take(257)
                .read_to_end(&mut secret)
                .map_err(|_| Error::Io)?;
            if secret.is_empty() || secret.len() > 256 {
                return Err(Error::Corrupt);
            }
            operation(&secret)
        })
    }
    fn intent_tag(&self, bytes: &[u8]) -> Result<[u8; 64]> {
        self.with_intent_owner(|owner| authentication::sign(owner, bytes).ok_or(Error::Corrupt))
    }

    fn encode_intent(
        &self,
        prepared: &PreparedPublication,
        protected: &crate::pndr_archive::ProtectedArchive,
        history: bool,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let archive = protected.bytes();
        let descriptor = protected.descriptor();
        if prepared.binding.command_kind != if history { 2 } else { 1 }
            || prepared.source != self.selected_hash
            || archive.is_empty()
            || archive.len() > ARCHIVE_LIMIT
            || prepared.encoded.len() > MAX_HEAD
            || prepared.binding.archive_digest != crate::pndr_archive::digest(archive)
            || prepared.binding.archive_length != archive.len() as u64
            || descriptor.is_empty()
            || descriptor.len() > DESCRIPTOR_LIMIT
        {
            return Err(Error::Corrupt);
        }
        let mut bytes = Zeroizing::new(if history { HISTORY_MAGIC } else { MAGIC }.to_vec());
        bytes.extend(prepared.authority_epoch.ok_or(Error::Poisoned)?);
        bytes.extend((prepared.encoded.len() as u32).to_be_bytes());
        bytes.extend(&prepared.encoded);
        bytes.extend((descriptor.len() as u32).to_be_bytes());
        bytes.extend(descriptor);
        bytes.extend((archive.len() as u64).to_be_bytes());
        bytes.extend(archive);
        let tag = self.intent_tag(&bytes)?;
        bytes.extend_from_slice(&tag);
        Ok(bytes)
    }

    fn read_intent(&self, parent: Hash) -> Result<Option<Intent>> {
        self.read_intent_kind(parent, false)
    }
    pub(super) fn read_history_intent(&self, parent: Hash) -> Result<Option<Intent>> {
        self.read_intent_kind(parent, true)
    }
    fn read_intent_kind(&self, parent: Hash, history: bool) -> Result<Option<Intent>> {
        let magic = if history { HISTORY_MAGIC } else { MAGIC };
        let path = self.intent_path_kind(parent, history);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Error::Io),
            Ok(_) => (),
        }
        let bytes = Zeroizing::new(read_counted(
            &path,
            0o400,
            INTENT_LIMIT,
            &self._lock.work,
            ContentKind::Object,
        )?);
        if !bytes.starts_with(magic) || bytes.len() < magic.len() + 32 + 4 + 8 + 64 {
            return Err(Error::Corrupt);
        }
        let end = bytes.len() - 64;
        self.with_intent_owner(|owner| {
            if authentication::verify(owner, &bytes[..end], &bytes[end..]) {
                Ok(())
            } else {
                Err(Error::Corrupt)
            }
        })?;
        let mut pos = magic.len();
        let epoch = bytes[pos..pos + 32].try_into().map_err(|_| Error::Codec)?;
        pos += 32;
        let n =
            u32::from_be_bytes(bytes[pos..pos + 4].try_into().map_err(|_| Error::Codec)?) as usize;
        pos += 4;
        if n == 0 || n > MAX_HEAD || pos + n + 4 > end {
            return Err(Error::Limit);
        }
        let head = bytes[pos..pos + n].to_vec();
        pos += n;
        let n =
            u32::from_be_bytes(bytes[pos..pos + 4].try_into().map_err(|_| Error::Codec)?) as usize;
        pos += 4;
        if n == 0 || n > DESCRIPTOR_LIMIT || pos + n + 8 > end {
            return Err(Error::Limit);
        }
        let descriptor = bytes[pos..pos + n].to_vec();
        pos += n;
        let n = u64::from_be_bytes(bytes[pos..pos + 8].try_into().map_err(|_| Error::Codec)?);
        pos += 8;
        if n == 0 || n > ARCHIVE_LIMIT as u64 || n != (end - pos) as u64 {
            return Err(Error::Limit);
        }
        Ok(Some(Intent {
            epoch,
            head,
            descriptor,
            archive: Zeroizing::new(bytes[pos..end].to_vec()),
        }))
    }

    pub(super) fn retain_private_publication(
        &self,
        prepared: &PreparedPublication,
        archive: &crate::pndr_archive::ProtectedArchive,
    ) -> Result<()> {
        self.retain_publication_intent(prepared, archive, false)
    }
    pub(super) fn retain_history_publication(
        &self,
        prepared: &PreparedPublication,
        archive: &crate::pndr_archive::ProtectedArchive,
    ) -> Result<()> {
        self.retain_publication_intent(prepared, archive, true)
    }
    fn retain_publication_intent(
        &self,
        prepared: &PreparedPublication,
        archive: &crate::pndr_archive::ProtectedArchive,
        history: bool,
    ) -> Result<()> {
        let bytes = self.encode_intent(prepared, archive, history)?;
        let path = self.intent_path_kind(prepared.source, history);
        if path.try_exists().map_err(|_| Error::Io)? {
            if read_counted(
                &path,
                0o400,
                INTENT_LIMIT,
                &self._lock.work,
                ContentKind::Object,
            )? != *bytes
            {
                return Err(Error::Corrupt);
            }
            // Existence is not an fsync acknowledgement after an interrupted link.
            self._lock
                .work
                .sync_file(&open_file(&path, false, 0o400, INTENT_LIMIT as u64)?)?;
            return self.sync_directory(&self.keyring);
        }
        let budget = cec_ledger::page_store::publication_budget(
            &self.keyring,
            self.publication_budget.clone(),
        );
        let permit = budget
            .as_ref()
            .map(|callback| {
                callback(
                    &self.keyring,
                    cec_ledger::page_store::PublicationGrowth {
                        bytes: 2 * bytes.len() as u64,
                        files: 2,
                        retained_bytes: 2 * bytes.len() as i64,
                        retained_files: 2,
                        height: None,
                    },
                )
            })
            .transpose()
            .map_err(|_| Error::Limit)?;
        let temp = temporary(&self.keyring, "prepared-private");
        durable_counted(
            &temp,
            &bytes,
            0o400,
            &self._lock.work,
            ContentKind::Object,
            permit.as_deref(),
            0,
            0,
        )?;
        self.sync_directory(&self.keyring)?;
        fs::hard_link(&temp, &path).map_err(|_| Error::Io)?;
        if let Some(p) = &permit {
            p.materialized(2 * bytes.len() as i64, 2)
                .map_err(|_| Error::Limit)?;
        }
        self.sync_directory(&self.keyring)?;
        if let Some(p) = permit {
            p.published().map_err(|_| Error::Limit)?;
        }
        Ok(())
    }

    /// This factory accepts only owner-authenticated prospective intent read
    /// under the genuine lock. It repeats native checks and the pinned complete
    /// archive validator; decoded heads do not establish public history.
    pub(super) fn resume_private_publication(&mut self) -> Result<()> {
        if let Selected::Joint(head, _) = &self.selected {
            if let Some(done) = self.read_history_intent(head.previous_head)? {
                if done.head != self.selected_bytes {
                    return Err(Error::Stale);
                }
            }
        }
        let authority = match &self.publication {
            PublicationMode::Enrolled(a) => a.clone(),
            _ => return Err(Error::Poisoned),
        };
        let Some(intent) = self.read_intent(self.selected_hash)? else {
            // Selected completion re-entry must still authenticate retained
            // intent if one exists; do not publish or regenerate anything.
            if let Selected::Joint(head, _) = &self.selected {
                if let Some(done) = self.read_intent(head.previous_head)? {
                    if done.head != self.selected_bytes {
                        return Err(Error::Stale);
                    }
                }
            }
            return Ok(());
        };
        authority
            .check_native_context(&self.expected_context, self.expected_wallet)
            .map_err(publication_error)?;
        authority
            .check_retained_epoch(&self.keyring)
            .map_err(publication_error)?;
        if intent.epoch != authority.epoch_identity().map_err(publication_error)? {
            return Err(Error::Stale);
        }
        let (head, _) =
            match decode_selection(&intent.head, &self.expected_context, self.expected_wallet)? {
                Selected::Joint(head, record) => (head, record),
                _ => return Err(Error::Corrupt),
            };
        let (old, record) = match &self.selected {
            Selected::Joint(head, record) => (head, record.clone()),
            _ => return Err(Error::InitializationRequired),
        };
        if head.public_record != old.public_record
            || head.private_kind != 2
            || head.previous_head != self.selected_hash
            || old.generation.checked_add(1) != Some(head.generation)
        {
            return Err(Error::Stale);
        }
        let private = self.read_rooted_private(head.private_closure)?;
        self.validate_rooted_private(&private, head.generation)?;
        let mut prepared = self.prepare_install(head, record)?;
        if prepared.encoded != intent.head
            || prepared.binding.command_kind != 1
            || prepared.authority_epoch != Some(intent.epoch)
        {
            return Err(Error::Corrupt);
        }
        let archive = self
            .verify_retained_publication_archive(&mut prepared, intent.archive.to_vec())
            .map_err(|error| private_resume_failure("VERIFY_ARCHIVE", error))?;
        if archive.descriptor() != intent.descriptor {
            return Err(Error::Corrupt);
        }
        // Bind retained floors without granting ordinary writer admission.
        // Only exact reconciliation follows; providers enforce epoch/parent and
        // the shared decision/current observations still precede local selection.
        authority
            .attach_prepared(&self.keyring, prepared.binding())
            .map_err(publication_error)
            .map_err(|error| private_resume_failure("ATTACH_PREPARED", error))?;
        self.finish_retained_publication(prepared, Some(archive))
            .map_err(|error| private_resume_failure("FINISH_PRIVATE", error))?;
        Ok(())
    }
}
