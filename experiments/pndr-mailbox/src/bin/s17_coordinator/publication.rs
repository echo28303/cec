//! Prospective exact-byte publication recovery. These files are retained DATA;
//! provider signatures and the original owner worker remain the authorities.
use super::*;

pub(super) const S25_J4_MODE: &[u8] = b"CEC-S25-PENDING-NATIVE2-J4\x01";
pub(super) struct S25J4Selection {
    pub worker: PathBuf,
    pub worker_hash: p::Id,
    pub binding: w::NativeBinding,
    pub descriptor_digest: p::Id,
}
impl S25J4Selection {
    pub(super) fn parse(r: &mut l::Cursor<'_>) -> Result<Self> {
        r.tag(S25_J4_MODE)?;
        Self::parse_fields(r)
    }
    pub(super) fn parse_fields(r: &mut l::Cursor<'_>) -> Result<Self> {
        let worker = PathBuf::from(std::str::from_utf8(r.blob(1000)?).map_err(|_| Error::Invalid)?);
        let worker_hash = r.array()?;
        let binding = checked(w::NativeBinding::parse(r.take(201)?))?;
        let descriptor_digest = r.array()?;
        r.end()?;
        l::need(immutable_executable_hash(&worker)? == worker_hash)?;
        Ok(Self {
            worker,
            worker_hash,
            binding,
            descriptor_digest,
        })
    }
    pub(super) fn encoded(&self) -> Result<Vec<u8>> {
        let mut raw = S25_J4_MODE.to_vec();
        path_blob(&mut raw, &self.worker)?;
        raw.extend(self.worker_hash);
        raw.extend(self.binding.encode());
        raw.extend(self.descriptor_digest);
        Ok(raw)
    }
    fn path() -> PathBuf {
        Path::new(l::PRIVATE_S25).join("p/native2-j4-selection-01")
    }
    pub(super) fn retained() -> Result<Self> {
        let raw = l::read(&Self::path(), 8192)?;
        Self::parse(&mut l::Cursor::new(&raw))
    }
    pub(super) fn validate_pending(&self, driver: &Driver) -> Result<()> {
        self.validate_stage(driver, false)
    }
    pub(super) fn validate_committed(&self, driver: &Driver) -> Result<()> {
        self.validate_stage(driver, true)
    }
    fn validate_stage(&self, driver: &Driver, committed: bool) -> Result<()> {
        l::need(driver.sender.work == Path::new(l::PRIVATE_S25).join("p/send"))?;
        let dir = driver.sender.work.join("native-2");
        pndr_mailbox::private_root(&dir)?;
        let binding = checked(w::NativeBinding::parse(&l::read(
            &dir.join("native-binding"),
            201,
        )?))?;
        let archive = l::read(
            &dir.join("archive"),
            current_local::raw_limit(driver.sender.pair.capacity),
        )?;
        let descriptor = l::read(&dir.join("descriptor"), 24576)?;
        l::need(
            binding == self.binding
                && archive.len() == 1_302_984
                && binding.archive_length == archive.len() as u64
                && binding.archive_digest == p::hash(&archive, &driver.sender.m)
                && p::hash(&descriptor, &driver.sender.m) == self.descriptor_digest,
        )?;
        let first = checked(w::NativeBinding::parse(&l::read(
            &driver.sender.work.join("native-1/native-binding"),
            201,
        )?))?;
        l::need(
            binding.parent == first.head
                && binding.head != binding.parent
                && binding.public_record == first.public_record
                && binding.command_kind == 1,
        )?;
        for domain in 0..2 {
            let old = l::read(
                &driver.sender.work.join(format!("native-1/writer-{domain}")),
                j::CAP_LEN12,
            )?;
            let saved = l::read(&dir.join(format!("writer-{domain}")), j::CAP_LEN12)?;
            l::need(
                old.as_slice() == saved.as_slice()
                    && driver.sender.services[domain]
                        .writer
                        .as_ref()
                        .is_some_and(|w| w.bytes() == saved.as_slice()),
            )?;
        }
        let mut expected = b"PNDRS17A\x02\x02".to_vec();
        for path in [
            &driver.sender.original,
            &driver.owner_backend,
            &dir.join("descriptor"),
            &dir.join("archive"),
            &dir.join("capsule"),
            &dir.join("stream"),
        ] {
            path_blob(&mut expected, path)?;
        }
        l::need(
            l::read(&dir.join("owner-2.request"), 8192)?.as_slice() == expected
                && l::read(&dir.join("owner-2.stdout"), 128)?.as_slice()
                    == b"S17_ARCHIVE_OWNER_REFUSED_CLASS=1\n"
                && l::read(&dir.join("owner-2.stderr"), 4096)?.is_empty(),
        )?;
        let exit = l::read(&dir.join("owner-2.exit"), 64)?;
        let mut r = l::Cursor::new(&exit);
        r.tag(b"PNDR-CHILD-EXIT-v1\n")?;
        l::need(i32::from_be_bytes(r.array()?) == 10 << 8)?;
        r.take(8)?;
        l::need(r.byte()? == 0)?;
        r.end()?;
        let retry = dir.join("owner-2-s25-j4-01");
        if !retry.try_exists().map_err(|_| Error::StorageUnavailable)? {
            l::need(!committed)?;
            // Exact first retry is before ciphertext or any native2 admission.
            let allowed = [
                "native-binding",
                "descriptor",
                "archive",
                "writer-0",
                "writer-1",
                "owner-2.request",
                "owner-2.stdout",
                "owner-2.stderr",
                "owner-2.exit",
            ];
            for entry in std::fs::read_dir(&dir).map_err(|_| Error::StorageUnavailable)? {
                let name = entry
                    .map_err(|_| Error::StorageUnavailable)?
                    .file_name()
                    .into_string()
                    .map_err(|_| Error::Invalid)?;
                l::need(allowed.contains(&name.as_str()))?;
            }
        } else {
            pndr_mailbox::private_root(&retry)?;
            let mut retry_expected = expected.clone();
            retry_expected[8] = 3;
            l::need(l::read(&retry.join("owner-2.request"), 8192)?.as_slice() == retry_expected)?;
            child_exit_success(&l::read(&retry.join("owner-2.exit"), 64)?)?;
            l::need(
                l::read(&retry.join("owner-2.stdout"), 128)?.as_slice()
                    == b"S17_ARCHIVE_OWNER_COMPLETE=2\n"
                    && l::read(&retry.join("owner-2.stderr"), 4096)?.is_empty(),
            )?;
        }
        if committed {
            l::need(l::read(&Self::path(), 8192)?.as_slice() == self.encoded()?)?;
            let capsule = l::read(&dir.join("capsule"), 5623)?;
            let stream = l::read(&dir.join("stream"), 1_500_000)?;
            l::need(capsule.starts_with(b"PNDRS12R\x04") && stream.starts_with(b"PNDRS12J\x04"))?;
            let tx = v::Transaction::parse(
                &l::read(
                    &dir.join("committed"),
                    driver.sender.pair.capacity.max_body(),
                )?,
                &driver.sender.pair,
            )?;
            certificate(&driver.sender.pair, &tx)?;
            l::need(
                tx.statement.kind == w::PUBLISH
                    && tx.statement.native == self.binding
                    && l::read(
                        &dir.join("parent-committed"),
                        driver.sender.pair.capacity.max_body(),
                    )?
                    .as_slice()
                        == l::read(
                            &driver.sender.work.join("native-1/committed"),
                            driver.sender.pair.capacity.max_body(),
                        )?
                        .as_slice(),
            )
        } else {
            // Pending retry never adopts an already committed publication.
            l::need(
                !dir.join("committed")
                    .try_exists()
                    .map_err(|_| Error::StorageUnavailable)?,
            )
        }
    }
}

pub(super) const S25_J5_MODE: &[u8] = b"CEC-S25-HISTORY-COMPLETION-J5\x01";
pub(super) struct S25J5Selection {
    pub worker: PathBuf,
    pub worker_hash: p::Id,
    pub parent: w::NativeBinding,
}
impl S25J5Selection {
    pub(super) fn parse_fields(r: &mut l::Cursor<'_>) -> Result<Self> {
        let worker = PathBuf::from(std::str::from_utf8(r.blob(1000)?).map_err(|_| Error::Invalid)?);
        let worker_hash = r.array()?;
        let parent = checked(w::NativeBinding::parse(r.take(201)?))?;
        r.end()?;
        l::need(immutable_executable_hash(&worker)? == worker_hash)?;
        Ok(Self {
            worker,
            worker_hash,
            parent,
        })
    }
    fn encoded(&self) -> Result<Vec<u8>> {
        let mut raw = S25_J5_MODE.to_vec();
        path_blob(&mut raw, &self.worker)?;
        raw.extend(self.worker_hash);
        raw.extend(self.parent.encode());
        Ok(raw)
    }
    fn path() -> PathBuf {
        Path::new(l::PRIVATE_S25).join("p/history-j5-selection-01")
    }
    pub(super) fn retained() -> Result<Self> {
        let raw = l::read(&Self::path(), 8192)?;
        let mut r = l::Cursor::new(&raw);
        r.tag(S25_J5_MODE)?;
        Self::parse_fields(&mut r)
    }
    pub(super) fn validate_parent(&self, driver: &Driver) -> Result<()> {
        l::need(driver.sender.work == Path::new(l::PRIVATE_S25).join("p/send"))?;
        let old = S25J4Selection::retained()?;
        old.validate_committed(driver)?;
        l::need(
            self.parent == old.binding
                && self.worker != old.worker
                && self.worker_hash != old.worker_hash
                && immutable_executable_hash(&self.worker)? == self.worker_hash,
        )
    }
}

pub(super) const S25_J6_MODE: &[u8] = b"CEC-S25-RETAINED-PRIVATE-J6\x01";
pub(super) struct S25J6Selection {
    pub worker: PathBuf,
    pub worker_hash: p::Id,
    pub parent: w::NativeBinding,
}
impl S25J6Selection {
    pub(super) fn parse_fields(r: &mut l::Cursor<'_>) -> Result<Self> {
        let worker = PathBuf::from(std::str::from_utf8(r.blob(1000)?).map_err(|_| Error::Invalid)?);
        let worker_hash = r.array()?;
        let parent = checked(w::NativeBinding::parse(r.take(201)?))?;
        r.end()?;
        l::need(immutable_executable_hash(&worker)? == worker_hash)?;
        Ok(Self {
            worker,
            worker_hash,
            parent,
        })
    }
    fn encoded(&self) -> Result<Vec<u8>> {
        let mut raw = S25_J6_MODE.to_vec();
        path_blob(&mut raw, &self.worker)?;
        raw.extend(self.worker_hash);
        raw.extend(self.parent.encode());
        Ok(raw)
    }
    fn path() -> PathBuf {
        Path::new(l::PRIVATE_S25).join("p/private-j6-selection-01")
    }
    pub(super) fn retained() -> Result<Self> {
        let raw = l::read(&Self::path(), 8192)?;
        let mut r = l::Cursor::new(&raw);
        r.tag(S25_J6_MODE)?;
        Self::parse_fields(&mut r)
    }
    pub(super) fn validate_parent(&self, driver: &Driver) -> Result<()> {
        l::need(driver.sender.work == Path::new(l::PRIVATE_S25).join("p/send"))?;
        let old = S25J5Selection::retained()?;
        l::need(
            self.parent.command_kind == 1
                && l::read(&driver.sender.work.join("native-4/native-binding"), 201)?.as_slice()
                    == self.parent.encode()
                && self.worker != old.worker
                && self.worker_hash != old.worker_hash
                && immutable_executable_hash(&self.worker)? == self.worker_hash,
        )
    }
}
pub(super) fn final_observation_carrier(capture: &Path) -> Option<&'static str> {
    let root = Path::new(l::PRIVATE_S25).join("p");
    if capture == root.join("financial-services-10") {
        Some("isolated-local-carrier-08")
    } else if capture == root.join("financial-services-11") {
        Some("isolated-local-carrier-09")
    } else if capture == root.join("financial-services-12") {
        Some("isolated-local-carrier-10")
    } else if capture == root.join("financial-services-13") {
        Some("isolated-local-carrier-11")
    } else if capture == root.join("financial-services-14") {
        Some("isolated-local-carrier-12")
    } else {
        None
    }
}
pub(super) fn final_observation_context(work: &Path, capture: &Path) -> bool {
    work == Path::new(l::PRIVATE_S25).join("p/send") && final_observation_carrier(capture).is_some()
}
pub(super) fn final_observation_operation_allowed(op: u8) -> bool {
    matches!(op, 1 | 2 | 21 | 23 | 24)
}
pub(super) fn j6_service_operation_allowed(op: u8) -> bool {
    matches!(op, 1 | 2 | 3 | 4 | 21 | 23 | 24)
}
pub(super) fn j6_private_publication_allowed(
    parent: &w::NativeBinding,
    binding: &w::NativeBinding,
    serial: u64,
) -> bool {
    matches!(serial, 5 | 6)
        && binding.command_kind == 1
        && binding.public_record == parent.public_record
        && binding.head != binding.parent
        && (serial != 5 || binding.parent == parent.head)
}

impl Driver {
    pub(super) fn install_s25_j4_worker(&mut self, selection: &S25J4Selection) -> Result<()> {
        selection.validate_pending(self)?;
        l::need(immutable_executable_hash(&selection.worker)? == selection.worker_hash)?;
        let raw = selection.encoded()?;
        let path = S25J4Selection::path();
        match std::fs::symlink_metadata(&path) {
            Ok(_) => l::need(l::read(&path, 8192)?.as_slice() == raw)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => l::write(&path, &raw)?,
            Err(_) => return Err(Error::StorageUnavailable),
        }
        self.owner_worker = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&selection.worker)
            .map_err(|_| Error::StorageUnavailable)?;
        l::need(self.s25_j4_worker_selected()?)
    }
    pub(super) fn install_s25_j4_committed_worker(
        &mut self,
        selection: &S25J4Selection,
    ) -> Result<()> {
        selection.validate_committed(self)?;
        self.owner_worker = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&selection.worker)
            .map_err(|_| Error::StorageUnavailable)?;
        l::need(self.s25_j4_worker_selected()?)
    }
    pub(super) fn install_s25_j5_worker(&mut self, selection: &S25J5Selection) -> Result<()> {
        selection.validate_parent(self)?;
        l::need(self.publication_serial == 2 && self.s25_j4_worker_selected()?)?;
        let raw = selection.encoded()?;
        let path = S25J5Selection::path();
        match std::fs::symlink_metadata(&path) {
            Ok(_) => l::need(l::read(&path, 8192)?.as_slice() == raw)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => l::write(&path, &raw)?,
            Err(_) => return Err(Error::StorageUnavailable),
        }
        self.owner_worker = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&selection.worker)
            .map_err(|_| Error::StorageUnavailable)?;
        l::need(self.s25_j5_worker_selected()?)
    }
    pub(super) fn install_s25_j5_retained_worker(
        &mut self,
        selection: &S25J5Selection,
    ) -> Result<()> {
        selection.validate_parent(self)?;
        l::need(
            self.publication_serial == 2
                && self.s25_j4_worker_selected()?
                && l::read(&S25J5Selection::path(), 8192)?.as_slice() == selection.encoded()?,
        )?;
        self.owner_worker = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&selection.worker)
            .map_err(|_| Error::StorageUnavailable)?;
        l::need(self.s25_j5_worker_selected()?)
    }
    pub(super) fn s25_j5_worker_selected(&self) -> Result<bool> {
        use std::os::unix::fs::MetadataExt;
        if self.sender.work != Path::new(l::PRIVATE_S25).join("p/send") {
            return Ok(false);
        }
        match std::fs::symlink_metadata(S25J5Selection::path()) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(_) => return Err(Error::StorageUnavailable),
            Ok(_) => (),
        }
        let selection = S25J5Selection::retained()?;
        let held = self
            .owner_worker
            .metadata()
            .map_err(|_| Error::StorageUnavailable)?;
        let named =
            std::fs::symlink_metadata(&selection.worker).map_err(|_| Error::StorageUnavailable)?;
        Ok(held.dev() == named.dev() && held.ino() == named.ino())
    }
    pub(super) fn install_s25_j6_worker(&mut self, selection: &S25J6Selection) -> Result<()> {
        selection.validate_parent(self)?;
        l::need(self.publication_serial == 4 && self.s25_j5_worker_selected()?)?;
        let raw = selection.encoded()?;
        let path = S25J6Selection::path();
        match std::fs::symlink_metadata(&path) {
            Ok(_) => l::need(l::read(&path, 8192)?.as_slice() == raw)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => l::write(&path, &raw)?,
            Err(_) => return Err(Error::StorageUnavailable),
        }
        self.owner_worker = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&selection.worker)
            .map_err(|_| Error::StorageUnavailable)?;
        l::need(self.s25_j6_worker_selected()?)
    }
    pub(super) fn install_s25_j6_retained_worker(
        &mut self,
        selection: &S25J6Selection,
    ) -> Result<()> {
        selection.validate_parent(self)?;
        l::need(
            self.publication_serial == 4
                && self.s25_j5_worker_selected()?
                && l::read(&S25J6Selection::path(), 8192)?.as_slice() == selection.encoded()?,
        )?;
        self.owner_worker = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&selection.worker)
            .map_err(|_| Error::StorageUnavailable)?;
        l::need(self.s25_j6_worker_selected()?)
    }
    pub(super) fn s25_j6_worker_selected(&self) -> Result<bool> {
        use std::os::unix::fs::MetadataExt;
        if self.sender.work != Path::new(l::PRIVATE_S25).join("p/send") {
            return Ok(false);
        }
        match std::fs::symlink_metadata(S25J6Selection::path()) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(_) => return Err(Error::StorageUnavailable),
            Ok(_) => (),
        }
        let selection = S25J6Selection::retained()?;
        let held = self
            .owner_worker
            .metadata()
            .map_err(|_| Error::StorageUnavailable)?;
        let named =
            std::fs::symlink_metadata(&selection.worker).map_err(|_| Error::StorageUnavailable)?;
        Ok(held.dev() == named.dev() && held.ino() == named.ino())
    }
    pub(super) fn check_j6_private_publication(
        &self,
        binding: &w::NativeBinding,
        serial: u64,
    ) -> Result<()> {
        if self.s25_j6_worker_selected()? {
            let selection = S25J6Selection::retained()?;
            l::need(j6_private_publication_allowed(
                &selection.parent,
                binding,
                serial,
            ))?;
        }
        Ok(())
    }
    pub(super) fn native_stream_limit(&self) -> Result<u32> {
        if current_local::upload_only(&self.sender.work, &self.recipient.work) {
            return Ok(current_local::stream_limit(&self.sender.work));
        }
        Ok(
            if s26::j6(&self.sender.work) || self.s25_j6_worker_selected()? {
                1_638_400
            } else if s26::j5(&self.sender.work) || self.s25_j5_worker_selected()? {
                1_572_864
            } else {
                1_500_000
            },
        )
    }
    pub(super) fn s25_j4_worker_selected(&self) -> Result<bool> {
        use std::os::unix::fs::MetadataExt;
        if self.sender.work != Path::new(l::PRIVATE_S25).join("p/send") {
            return Ok(false);
        }
        match std::fs::symlink_metadata(S25J4Selection::path()) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(_) => return Err(Error::StorageUnavailable),
            Ok(_) => (),
        }
        let selection = S25J4Selection::retained()?;
        let held = self
            .owner_worker
            .metadata()
            .map_err(|_| Error::StorageUnavailable)?;
        let named =
            std::fs::symlink_metadata(&selection.worker).map_err(|_| Error::StorageUnavailable)?;
        Ok(held.dev() == named.dev() && held.ino() == named.ino())
    }
    pub(super) fn s25_j4_owner_capture(&self, dir: &Path, role: u8) -> Result<PathBuf> {
        if role != 2
            || dir != self.sender.work.join("native-2")
            || !self.s25_j4_worker_selected()?
        {
            return Ok(dir.to_path_buf());
        }
        let selection = S25J4Selection::retained()?;
        selection.validate_pending(self)?;
        let retry = dir.join("owner-2-s25-j4-01");
        self.sender.private_dir(&retry)?;
        Ok(retry)
    }

    pub(super) fn has_prospective_native_operation(
        &self,
        binding: &w::NativeBinding,
    ) -> Result<bool> {
        for serial in 1..=self.sender.pair.capacity.max_members() {
            let dir = self.sender.work.join(format!("native-{serial}"));
            if !dir.join("native-binding").exists() || !dir.join("writer-0").exists() {
                continue;
            }
            let retained = checked(w::NativeBinding::parse(&l::read(
                &dir.join("native-binding"),
                201,
            )?))?;
            if retained.head == binding.head {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn native_operation_serial(
        &mut self,
        binding: &w::NativeBinding,
        descriptor: &[u8],
        archive: &[u8],
    ) -> Result<u64> {
        l::need(
            archive.len() as u64 == binding.archive_length
                && p::hash(archive, &self.sender.m) == binding.archive_digest,
        )?;
        let mut operations = Vec::new();
        for entry in std::fs::read_dir(&self.sender.work).map_err(|_| Error::StorageUnavailable)? {
            let entry = entry.map_err(|_| Error::StorageUnavailable)?;
            let name = entry.file_name();
            let Some(suffix) = name.to_str().and_then(|name| name.strip_prefix("native-")) else {
                continue;
            };
            let serial = suffix.parse::<u64>().map_err(|_| Error::Denied)?;
            l::need(
                serial > 0
                    && serial <= self.sender.pair.capacity.max_members() as u64
                    && suffix == serial.to_string(),
            )?;
            operations.push((serial, entry.path()));
        }
        operations.sort_by_key(|(serial, _)| *serial);
        let mut matching = None;
        let mut pending = None;
        for (serial, dir) in operations {
            pndr_mailbox::private_root(&dir)?;
            // Historical captures predate durable intent. They remain governed
            // by their separately authenticated bootstrap, never promoted here.
            if !dir.join("native-binding").exists() {
                l::need(serial <= self.publication_serial)?;
                continue;
            }
            let saved = checked(w::NativeBinding::parse(&l::read(
                &dir.join("native-binding"),
                201,
            )?))?;
            if saved == *binding {
                l::need(
                    matching.is_none()
                        && l::read(&dir.join("descriptor"), 24576)?.as_slice() == descriptor
                        && l::read(
                            &dir.join("archive"),
                            current_local::raw_limit(self.sender.pair.capacity),
                        )?
                        .as_slice()
                            == archive,
                )?;
                matching = Some(serial);
            }
            if dir.join("committed").exists() {
                let tx = v::Transaction::parse(
                    &l::read(&dir.join("committed"), self.sender.pair.capacity.max_body())?,
                    &self.sender.pair,
                )?;
                certificate(&self.sender.pair, &tx)?;
                l::need(tx.statement.native == saved && tx.statement.kind == w::PUBLISH)?;
                if serial > self.publication_serial {
                    self.hydrate_native_publication(&dir, &tx.statement)?;
                }
                self.publication_serial = self.publication_serial.max(serial);
            } else {
                l::need(pending.is_none())?;
                pending = Some((serial, saved));
            }
        }
        if let Some((serial, saved)) = pending {
            l::need(
                saved == *binding
                    && matching == Some(serial)
                    && serial == self.publication_serial.checked_add(1).ok_or(Error::Busy)?,
            )?;
        }
        match matching {
            Some(serial) => Ok(serial),
            None => self.publication_serial.checked_add(1).ok_or(Error::Busy),
        }
    }

    pub(super) fn resume_committed_native(
        &mut self,
        dir: &Path,
        binding: &w::NativeBinding,
        descriptor: &[u8],
        archive: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let path = dir.join("committed");
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Error::StorageUnavailable),
            Ok(_) => (),
        }
        l::need(
            l::read(&dir.join("native-binding"), 201)?.as_slice() == binding.encode()
                && l::read(&dir.join("descriptor"), 24576)?.as_slice() == descriptor
                && l::read(
                    &dir.join("archive"),
                    current_local::raw_limit(self.sender.pair.capacity),
                )?
                .as_slice()
                    == archive,
        )?;
        let raw = l::read(&path, self.sender.pair.capacity.max_body())?;
        let retained = v::Transaction::parse(&raw, &self.sender.pair)?;
        certificate(&self.sender.pair, &retained)?;
        l::need(retained.statement.kind == w::PUBLISH && retained.statement.native == *binding)?;
        #[cfg(test)]
        let unchanged = self.kind2_reentry_snapshot(dir, binding)?;
        for domain in 0..2 {
            // A committed operation must already have retained both original
            // signed writer credentials before its first external reservation.
            l::read(&dir.join(format!("writer-{domain}")), j::CAP_LEN12)?;
        }
        self.retain_native_writer(dir)?;
        self.native_parent(dir, binding)?;
        // Recheck exact owner-opened ciphertext and every signed obligation;
        // hydration cannot reserve/protect when the required receipts are absent.
        self.hydrate_native_publication(dir, &retained.statement)?;
        let reconciled = checked_committed_replay(&self.sender, &retained.statement, &raw)?;
        #[cfg(test)]
        if let Some(before) = unchanged {
            l::need(self.kind2_reentry_snapshot(dir, binding)?.as_ref() == Some(&before))?;
            let signals = PathBuf::from(
                std::env::var_os("CEC_PNDR_READINESS_SIGNAL_DIR").ok_or(Error::Denied)?,
            );
            self.sender.stable(
                &signals.join("kind2-reentry-unchanged"),
                b"CATALOG_ACCOUNTING_PUBLICATION_UNCHANGED\n",
            )?;
        }
        Ok(Some(reconciled))
    }

    /// Disposable kind2 test only: observe the live providers' WAL-backed view
    /// sequentially around exact replay. No writable Store or repair/flush is
    /// opened. Catalog signatures and current decisions are verified by the
    /// ordinary reconciliation above; these counters measure additional effects.
    #[cfg(test)]
    fn kind2_reentry_snapshot(
        &self,
        dir: &Path,
        binding: &w::NativeBinding,
    ) -> Result<Option<Vec<u8>>> {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::DirBuilderExt;
        if binding.command_kind != 2
            || std::env::var("CEC_PNDR_READINESS_BARRIER").as_deref() != Ok("kind2-control")
        {
            return Ok(None);
        }
        let root = self.sender.work.parent().ok_or(Error::Denied)?;
        l::need(
            root.starts_with(Path::new(l::PRIVATE_S19).join("s23-kind2-01"))
                && l::is_s19_path(root),
        )?;
        let signals =
            PathBuf::from(std::env::var_os("CEC_PNDR_READINESS_SIGNAL_DIR").ok_or(Error::Denied)?);
        l::need(signals.parent() == root.parent())?;
        pndr_mailbox::private_root(&signals)?;
        let mut result = Vec::new();
        result.extend(self.publication_serial.to_be_bytes());
        for (domain, name) in ["sa", "sb"].into_iter().enumerate() {
            let catalog = self.sender.catalog(domain)?;
            result.extend(catalog.count().to_be_bytes());
            result.extend(catalog.renewal_count().to_be_bytes());
            for receipt in catalog.objects() {
                l::blob(&mut result, receipt.bytes())?;
            }
            for protected in catalog.retained_sets() {
                l::blob(&mut result, protected.bytes())?;
            }
            let diagnostics = signals.join(format!("read-only-{}", hex_id(&l::random()?)));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&diagnostics)
                .map_err(|_| Error::StorageUnavailable)?;
            let mut options = rocksdb::Options::default();
            options.create_if_missing(false);
            options.set_db_log_dir(&diagnostics);
            options.set_wal_recovery_mode(rocksdb::DBRecoveryMode::AbsoluteConsistency);
            options.set_paranoid_checks(true);
            let db = rocksdb::DB::open_for_read_only(&options, root.join(name).join("db"), false)
                .map_err(|_| Error::StorageUnavailable)?;
            for (key, length) in [
                (a::ACCOUNTING, 128),
                (b"h\x01".as_slice(), 32),
                (b"w\x01".as_slice(), 208),
            ] {
                let value = db
                    .get(key)
                    .map_err(|_| Error::StorageUnavailable)?
                    .ok_or(Error::MissingObject)?;
                l::need(value.len() == length)?;
                l::blob(&mut result, &value)?;
            }
        }
        let mut files = std::collections::BTreeMap::new();
        for entry in std::fs::read_dir(dir).map_err(|_| Error::StorageUnavailable)? {
            let entry = entry.map_err(|_| Error::StorageUnavailable)?;
            let name = entry.file_name().into_string().map_err(|_| Error::Denied)?;
            l::need(files.len() < 512)?;
            let kind = entry.file_type().map_err(|_| Error::StorageUnavailable)?;
            l::need(kind.is_file() || kind.is_dir())?;
            let digest: [u8; 32] = if kind.is_file() {
                Sha256::digest(l::read(&entry.path(), 4 * 1024 * 1024)?).into()
            } else {
                [0; 32]
            };
            files.insert(name, digest);
        }
        for (name, digest) in files {
            l::blob(&mut result, name.as_bytes())?;
            result.extend(digest);
        }
        let mut siblings = std::collections::BTreeSet::new();
        for entry in std::fs::read_dir(&self.sender.work).map_err(|_| Error::StorageUnavailable)? {
            let name = entry
                .map_err(|_| Error::StorageUnavailable)?
                .file_name()
                .into_string()
                .map_err(|_| Error::Denied)?;
            l::need(siblings.len() < 512)?;
            siblings.insert(name);
        }
        for name in siblings {
            l::blob(&mut result, name.as_bytes())?;
        }
        Ok(Some(result))
    }

    /// Reopen healthy Alice's existing original writer after full startup
    /// history authentication. Original kits intentionally carry no writer.
    pub(super) fn restore_healthy_nam_original_writer(&mut self) -> Result<()> {
        let root = Path::new(l::PRIVATE_NAM_S09).join("p");
        l::need(self.sender.work == root.join("send") && self.publication_serial > 0)?;
        let current = self.sender.current()?;
        certificate(&self.sender.pair, &current)?;
        let statement = &current.statement;
        l::need(statement.kind == w::PUBLISH)?;
        let mut context = statement.generation.to_be_bytes().to_vec();
        context.extend(statement.session);
        l::need(l::read(&root.join("writer-context"), 40)?.as_slice() == context)?;
        let dir = self
            .sender
            .work
            .join(format!("native-{}", self.publication_serial));
        let retained = v::Transaction::parse(
            &l::read(&dir.join("committed"), self.sender.pair.capacity.max_body())?,
            &self.sender.pair,
        )?;
        certificate(&self.sender.pair, &retained)?;
        l::need(retained.encode()? == current.encode()?)?;
        for domain in 0..2 {
            let service = &self.sender.services[domain];
            let lane = &service.enrollment.lane;
            l::need(
                statement.generation == lane.writer_generation
                    && statement.session == lane.writer_session,
            )?;
            // Missing private delegation/history refuses; public replay never
            // recreates a writer, FENCE or a grant for this healthy owner.
            let saved = l::read(&dir.join(format!("writer-{domain}")), j::CAP_LEN12)?;
            let writer = j::Capability12::parse(&saved, &service.enrollment.pin, &self.sender.m)?;
            l::need(
                *writer.fields()
                    == cap_fields(
                        &service.enrollment,
                        j::WRITER,
                        lane.writer_generation,
                        lane.writer_session,
                        lane.writer_grant,
                    ),
            )?;
        }
        self.retain_native_writer(&dir)?;
        // Service currentness remains live at this boundary; installing saved
        // capabilities cannot conceal a concurrent change to the signed head.
        let after = self.sender.current()?;
        certificate(&self.sender.pair, &after)?;
        l::need(after.encode()? == current.encode()?)
    }

    pub(super) fn retain_native_writer(&mut self, dir: &Path) -> Result<()> {
        let mut writers = Vec::new();
        for domain in 0..2 {
            let service = &self.sender.services[domain];
            let path = dir.join(format!("writer-{domain}"));
            let raw = if path.exists() {
                l::read(&path, j::CAP_LEN12)?.to_vec()
            } else {
                service
                    .writer
                    .as_ref()
                    .ok_or(Error::Denied)?
                    .bytes()
                    .to_vec()
            };
            let writer = j::Capability12::parse(&raw, &service.enrollment.pin, &self.sender.m)?;
            let fields = writer.fields();
            l::need(
                *fields
                    == cap_fields(
                        &service.enrollment,
                        j::WRITER,
                        fields.generation,
                        fields.session,
                        fields.grant,
                    )
                    && fields.generation > 0
                    && service
                        .writer
                        .as_ref()
                        .is_none_or(|existing| existing.bytes() == raw),
            )?;
            self.sender.stable(&path, &raw)?;
            writers.push(writer);
        }
        l::need(
            writers[0].fields().generation == writers[1].fields().generation
                && writers[0].fields().session == writers[1].fields().session,
        )?;
        for (domain, writer) in writers.into_iter().enumerate() {
            self.sender.services[domain].writer = Some(writer);
        }
        Ok(())
    }

    pub(super) fn native_parent(
        &self,
        dir: &Path,
        binding: &w::NativeBinding,
    ) -> Result<Option<v::Transaction>> {
        checked_native_parent(&self.sender, dir, binding)
    }

    pub(super) fn publication_validation_dir(&self) -> Result<PathBuf> {
        // Diagnostic crypto reopening is local bookkeeping, not another funded
        // snapshot. Fresh outputs prevent an old success marker authorizing use.
        let dir = self
            .child_receipt_root
            .join(format!("publication-validation-{}", hex_id(&l::random()?)));
        self.sender.private_dir(&dir)?;
        Ok(dir)
    }

    pub(super) fn prepare_native_archive(
        &self,
        dir: &Path,
        descriptor: &[u8],
        archive: &[u8],
    ) -> Result<()> {
        let capsule = dir.join("capsule");
        let stream = dir.join("stream");
        if !capsule.exists() && !stream.exists() {
            self.invoke_owner(
                dir,
                2,
                &[
                    &dir.join("descriptor"),
                    &dir.join("archive"),
                    &capsule,
                    &stream,
                ],
            )?;
        }
        l::need(capsule.exists() && stream.exists())?;
        // Always authenticate exact retained ciphertext through the original
        // worker, even after a fresh-process reopen with unsigned local files.
        let (check, archive_name, descriptor_name) = if !dir.join("restored-archive").exists()
            && !dir.join("restored-descriptor").exists()
        {
            (dir.to_path_buf(), "restored-archive", "restored-descriptor")
        } else {
            (self.publication_validation_dir()?, "archive", "descriptor")
        };
        self.invoke_owner(
            &check,
            3,
            &[
                &capsule,
                &stream,
                &check.join(archive_name),
                &check.join(descriptor_name),
            ],
        )?;
        l::need(
            l::read(
                &check.join(archive_name),
                current_local::raw_limit(self.sender.pair.capacity),
            )?
            .as_slice()
                == archive
                && l::read(&check.join(descriptor_name), 24576)?.as_slice() == descriptor,
        )
    }

    pub(super) fn prepare_native_control(&self, dir: &Path, intent: &[u8]) -> Result<()> {
        if !dir.join("control").exists() {
            self.invoke_owner(dir, 4, &[&dir.join("intent"), &dir.join("control")])?;
        }
        let (check, name) = if !dir.join("control-restored").exists() {
            (dir.to_path_buf(), "control-restored")
        } else {
            (self.publication_validation_dir()?, "intent")
        };
        self.invoke_owner(&check, 5, &[&dir.join("control"), &check.join(name)])?;
        l::need(
            l::read(
                &check.join(name),
                control_plain_bytes(self.sender.pair.capacity),
            )?
            .as_slice()
                == intent,
        )
    }

    pub(super) fn planned_native_member(
        &self,
        dir: &Path,
        domain: usize,
        ordinal: usize,
        slot: usize,
        bytes: &[u8],
    ) -> Result<a::Association> {
        let request = self
            .sender
            .id(&dir.join(format!("request-{domain}-{ordinal:02}")))?;
        Ok(a::Association {
            object: request,
            length: u32::try_from(bytes.len()).map_err(|_| Error::Invalid)?,
            digest: p::hash(bytes, &self.sender.m),
            grant: self.sender.services[domain].puts[slot].grant().id,
            generation: 1,
            request,
        })
    }

    pub(super) fn prepare_native_request_times(&self, dir: &Path, blobs: &[Vec<u8>]) -> Result<()> {
        let now = self.sender.now()?.to_be_bytes();
        for domain in 0..2 {
            for ordinal in (0..blobs.len()).chain(std::iter::once(127)) {
                // Current local reserves retain each original time if present;
                // otherwise deposit durably chooses it immediately before its
                // own unchanged 40-tick request, after all bytes/IDs are bound.
                if l::is_s28_path(&self.sender.work) {
                    continue;
                }
                let path = dir.join(format!("admission-{domain}-{ordinal:02}"));
                if !path.exists() {
                    self.sender.stable(&path, &now)?;
                }
            }
            for batch in (0..blobs.len().div_ceil(8)).chain(std::iter::once(127)) {
                let path = dir.join(format!("set-time-{domain}-{batch}"));
                if !path.exists() {
                    self.sender.stable(&path, &now)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn retain_native_protection(
        &self,
        dir: &Path,
        domain: usize,
        batch: usize,
        reference: [u8; 64],
        upload: &mut Upload,
    ) -> Result<()> {
        upload.sets.push(reference);
        upload.receipts.push((
            l::read(
                &current_local::expected_path(&self.sender.work, dir, domain, batch),
                a::MAX_PROTECTED,
            )?
            .to_vec(),
            l::read(
                &dir.join(format!("protected-{domain}-{batch}")),
                a::MAX_PROTECTED,
            )?
            .to_vec(),
        ));
        Ok(())
    }

    pub(super) fn hydrate_native_publication(
        &mut self,
        dir: &Path,
        statement: &w::Statement,
    ) -> Result<()> {
        l::need(
            l::read(
                &dir.join("statement"),
                self.sender.pair.capacity.max_statement(),
            )?
            .as_slice()
                == checked(statement.encode())?
                && l::read(&dir.join("publication-request"), 32)?.as_slice() == statement.request,
        )?;
        let parent = if statement.native.parent == [0; 32] {
            None
        } else {
            let tx = v::Transaction::parse(
                &l::read(
                    &dir.join("parent-committed"),
                    self.sender.pair.capacity.max_body(),
                )?,
                &self.sender.pair,
            )?;
            let proof = certificate(&self.sender.pair, &tx)?;
            let successor =
                if successor_fence_parent(&self.sender, &proof, statement.native.parent)? {
                    let mut writers = [(0, [0; 32], [0; 32]); 2];
                    for (domain, service) in self.sender.services.iter().enumerate() {
                        let fields = service.writer.as_ref().ok_or(Error::Denied)?.fields();
                        writers[domain] = (fields.generation, fields.session, fields.grant);
                    }
                    successor_fence_child_matches(&self.sender.work, &proof, statement, writers)
                } else {
                    false
                };
            l::need(
                tx.statement.native.head == statement.native.parent
                    && (successor
                        || (tx.statement.generation == statement.generation
                            && tx.statement.session == statement.session)),
            )?;
            if statement.native.command_kind == 1 {
                l::need(
                    tx.statement.native.public_record == statement.native.public_record
                        && tx.statement.native.private_manifest
                            != statement.native.private_manifest,
                )?;
            }
            Some(tx)
        };
        let descriptor = l::read(&dir.join("descriptor"), 24576)?;
        let archive = l::read(
            &dir.join("archive"),
            current_local::raw_limit(self.sender.pair.capacity),
        )?;
        l::need(
            archive.len() as u64 == statement.native.archive_length
                && p::hash(&archive, &self.sender.m) == statement.native.archive_digest,
        )?;
        // Committed hydration must never manufacture missing sealed material.
        // Its absence is incomplete retained DATA, even with a valid decision.
        let capsule = l::read(&dir.join("capsule"), 65536)?;
        let stream = l::read(
            &dir.join("stream"),
            current_local::sealed_limit(self.sender.pair.capacity),
        )?;
        let control = l::read(
            &dir.join("control"),
            control_bytes(self.sender.pair.capacity) as usize,
        )?;
        require_retained_native_requests(
            dir,
            1 + stream
                .len()
                .div_ceil(current_local::chunk_bytes(self.sender.pair.capacity)),
        )?;
        self.prepare_native_archive(dir, &descriptor, &archive)?;
        let intent = l::read(
            &dir.join("intent"),
            self.sender.pair.capacity.max_statement(),
        )?;
        l::need(
            checked(
                checked(w::Intent::parse_for_capacity(
                    &intent,
                    self.sender.pair.capacity,
                ))?
                .finish(statement.intents),
            )? == *statement,
        )?;
        self.prepare_native_control(dir, &intent)?;
        let mut blobs = vec![capsule.to_vec()];
        blobs.extend(
            stream
                .chunks(current_local::chunk_bytes(self.sender.pair.capacity))
                .map(|chunk| chunk.to_vec()),
        );
        let mut uploads: [Upload; 2] = std::array::from_fn(|_| Upload {
            members: vec![],
            sets: vec![],
            receipts: vec![],
        });
        for domain in 0..2 {
            let raw_slot = l::read(&dir.join(format!("archive-slot-{domain}")), 1)?;
            let slot = usize::from(*raw_slot.first().ok_or(Error::Denied)?);
            l::need(slot < self.sender.services[domain].puts.len())?;
            for (index, bytes) in blobs
                .iter()
                .map(Vec::as_slice)
                .chain(std::iter::once(control.as_slice()))
                .enumerate()
            {
                let ordinal = if index == blobs.len() { 127 } else { index };
                let selected = if ordinal == 127 { 2 } else { slot };
                let request: p::Id =
                    l::read(&dir.join(format!("request-{domain}-{ordinal:02}")), 32)?
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::Invalid)?;
                let original_admitted_at = u64::from_be_bytes(
                    l::read(&dir.join(format!("admission-{domain}-{ordinal:02}")), 8)?
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::Invalid)?,
                );
                let admitted_at = current_local::retained_admission_time(
                    &self.sender.work,
                    dir,
                    domain,
                    ordinal,
                    original_admitted_at,
                )?;
                let service = &self.sender.services[domain];
                let stage = service
                    .funded
                    .iter()
                    .find(|permission| {
                        permission.fields().right == 1
                            && permission.fields().grant == service.puts[selected].grant().id
                    })
                    .ok_or(Error::Denied)?;
                let ticket_fields = a::TicketFields {
                    namespace: *service.catalog.namespace(),
                    account: *service.catalog.account(),
                    policy: *service.catalog.policy(),
                    stage: stage.fields().grant,
                    request,
                    object: request,
                    digest: p::hash(bytes, &self.sender.m),
                    generation: 1,
                    length: u32::try_from(bytes.len()).map_err(|_| Error::Invalid)?,
                    admitted_at,
                    expires: admitted_at.checked_add(40).ok_or(Error::Invalid)?,
                };
                let ticket_raw = l::read(
                    &dir.join(format!("ticket-{domain}-{ordinal:02}")),
                    a::TICKET_LEN,
                )?;
                if l::is_s28_path(&self.sender.work) {
                    a::Ticket::verify_retained_request_timing(
                        &ticket_raw,
                        service.catalog.pin(),
                        &ticket_fields,
                        self.sender.now()?,
                        &self.sender.m,
                    )?;
                } else {
                    a::Ticket::verify(
                        &ticket_raw,
                        service.catalog.pin(),
                        &ticket_fields,
                        &self.sender.m,
                    )?;
                }
                let expected = self.planned_native_member(dir, domain, ordinal, selected, bytes)?;
                let receipt = p::Receipt::verify(
                    &l::read(
                        &dir.join(format!("receipt-{domain}-{ordinal:02}")),
                        p::RECEIPT_LEN,
                    )?,
                    self.sender.services[domain].catalog.pin(),
                    self.sender.services[domain].catalog.namespace(),
                    &expected.request,
                    &self.sender.m,
                )?;
                receipt.verify_bytes(bytes, &self.sender.m)?;
                l::need(
                    a::Association::from_receipt(&receipt) == expected
                        && statement.closure[domain]
                            .members
                            .contains(&encode_association(&expected)),
                )?;
                uploads[domain].members.push(expected);
            }
            l::need(
                encode_association(uploads[domain].members.last().ok_or(Error::Denied)?)
                    == statement.intents[domain],
            )?;
            for batch in (0..blobs.len().div_ceil(8)).chain(std::iter::once(127)) {
                let selected = if batch == 127 { 2 } else { slot };
                let members = if batch == 127 {
                    &uploads[domain].members[blobs.len()..]
                } else {
                    &uploads[domain].members[batch * 8..((batch + 1) * 8).min(blobs.len())]
                };
                // Cached protect rechecks every expected signed obligation and
                // cannot perform a fresh operation when this receipt exists.
                l::need(dir.join(format!("protected-{domain}-{batch}")).exists())?;
                let reference = self.sender.protect(dir, domain, batch, selected, members)?;
                l::need(statement.closure[domain].sets.contains(&reference))?;
                self.retain_native_protection(dir, domain, batch, reference, &mut uploads[domain])?;
            }
        }
        for domain in 0..2 {
            let mut members = parent
                .as_ref()
                .map_or_else(Vec::new, |tx| tx.statement.closure[domain].members.clone());
            let mut sets = parent
                .as_ref()
                .map_or_else(Vec::new, |tx| tx.statement.closure[domain].sets.clone());
            members.extend(uploads[domain].members.iter().map(encode_association));
            sets.extend(uploads[domain].sets.iter().copied());
            l::need(
                statement.closure[domain].members == members
                    && statement.closure[domain].sets == sets
                    && statement.closure[domain].root
                        == encode_association(
                            uploads[domain].members.first().ok_or(Error::Denied)?,
                        )
                    && members
                        .iter()
                        .collect::<std::collections::BTreeSet<_>>()
                        .len()
                        == members.len()
                    && sets.iter().collect::<std::collections::BTreeSet<_>>().len() == sets.len(),
            )?;
        }
        self.record_native_uploads(&uploads)?;
        let mut copies = vec![(0, blobs.remove(0))];
        copies.extend(blobs.into_iter().map(|bytes| (1, bytes)));
        copies.push((2, control.to_vec()));
        for copy in copies {
            if !self.native_copies.contains(&copy) {
                self.native_copies.push(copy);
            }
        }
        Ok(())
    }
}

// Read-only completeness gate before hydration calls ordinary helpers whose
// fresh-operation behavior may allocate IDs/times. Missing retained material
// stays missing and guarded; filenames themselves supply no authority.
fn require_retained_native_requests(dir: &Path, archive_objects: usize) -> Result<()> {
    l::need(archive_objects > 0 && archive_objects <= 65)?;
    let mut ids = std::collections::BTreeSet::new();
    let publication: p::Id = l::read(&dir.join("publication-request"), 32)?
        .as_slice()
        .try_into()
        .map_err(|_| Error::Invalid)?;
    l::need(publication != [0; 32] && ids.insert(publication))?;
    for domain in 0..2 {
        for ordinal in (0..archive_objects).chain(std::iter::once(127)) {
            let request: p::Id = l::read(&dir.join(format!("request-{domain}-{ordinal:02}")), 32)?
                .as_slice()
                .try_into()
                .map_err(|_| Error::Invalid)?;
            let time = u64::from_be_bytes(
                l::read(&dir.join(format!("admission-{domain}-{ordinal:02}")), 8)?
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Invalid)?,
            );
            l::need(request != [0; 32] && ids.insert(request) && time > 0)?;
            l::read(
                &dir.join(format!("ticket-{domain}-{ordinal:02}")),
                a::TICKET_LEN,
            )?;
        }
        for batch in (0..archive_objects.div_ceil(8)).chain(std::iter::once(127)) {
            let request: p::Id = l::read(&dir.join(format!("set-{domain}-{batch}")), 32)?
                .as_slice()
                .try_into()
                .map_err(|_| Error::Invalid)?;
            let time = u64::from_be_bytes(
                l::read(&dir.join(format!("set-time-{domain}-{batch}")), 8)?
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Invalid)?,
            );
            l::need(request != [0; 32] && ids.insert(request) && time > 0)?;
        }
    }
    Ok(())
}

// A complete local certificate is historical DATA. Only the matching signed
// current selection and retained writer epoch permit this exact continuation.
// Validate that reconciliation is already settled before invoking it, so this
// path cannot allocate a publication or repair provider state with old authority.
fn checked_committed_replay(
    sender: &Coordinator,
    statement: &w::Statement,
    raw: &[u8],
) -> Result<Vec<u8>> {
    let retained = v::Transaction::parse(raw, &sender.pair)?;
    certificate(&sender.pair, &retained)?;
    l::need(retained.statement == *statement)?;
    for service in &sender.services {
        let writer = service.writer.as_ref().ok_or(Error::Denied)?.fields();
        l::need(statement.generation == writer.generation && statement.session == writer.session)?;
    }
    let current = sender.current()?;
    certificate(&sender.pair, &current)?;
    l::need(current.statement == *statement && current.encode()?.as_slice() == raw)?;
    let reconciled = sender.reconcile(statement, false)?;
    certificate(&sender.pair, &reconciled)?;
    let encoded = reconciled.encode()?;
    l::need(encoded.as_slice() == raw)?;
    let current = sender.current()?;
    certificate(&sender.pair, &current)?;
    l::need(current.statement == *statement && current.encode()?.as_slice() == raw)?;
    Ok(encoded)
}

fn successor_fence_work(work: &Path, capacity: w::Capacity) -> bool {
    if capacity == w::Capacity::DposI5LocalV1 {
        return work == Path::new(l::PRIVATE_DPOS_I5).join("r/send")
            || [l::PRIVATE_DPOS_P10, l::PRIVATE_DPOS_P11]
                .into_iter()
                .any(|root| work.as_os_str() == Path::new(root).join("p/send").as_os_str());
    }
    s26::j6(work)
        || (capacity == w::Capacity::S28LocalV1
            && l::current_local_root(work).is_some_and(|root| {
                (s30::is_root(&root)
                    && ["recovery/q/send", "recovery/r/send"]
                        .iter()
                        .any(|name| work == root.join(name)))
                    || (root == Path::new(l::PRIVATE_S30)
                        && [
                            "recovery/q/arrangement-2/send",
                            "recovery/r/arrangement-2/send",
                        ]
                        .iter()
                        .any(|name| work == root.join(name)))
            }))
}

/// A complete authenticated FENCE authorizes exactly its declared successor.
/// Only S26, current S30, or the exact I5/P10/P11 restored service uses this parent;
/// other retained paths keep their original signed-FENCE refusal behavior.
pub(super) fn s26_successor_fence_matches(
    work: &Path,
    proof: &w::Committed,
    parent: p::Id,
    writers: [(u64, p::Id, p::Id); 2],
) -> bool {
    let statement = proof.statement();
    successor_fence_work(work, statement.capacity)
        && statement.kind == w::FENCE
        && statement.native.head == parent
        && statement.native.parent == parent
        && writers
            .iter()
            .enumerate()
            .all(|(domain, (generation, session, grant))| {
                statement.generation.checked_add(1) == Some(*generation)
                    && statement.next_session == *session
                    && statement.next_grants[domain] == *grant
            })
}
fn successor_fence_child_matches(
    work: &Path,
    proof: &w::Committed,
    child: &w::Statement,
    writers: [(u64, p::Id, p::Id); 2],
) -> bool {
    child.kind == w::PUBLISH
        && child.capacity == proof.statement().capacity
        && child.pair == proof.statement().pair
        && writers.iter().all(|(generation, session, _)| {
            child.generation == *generation && child.session == *session
        })
        && s26_successor_fence_matches(work, proof, child.native.parent, writers)
}
fn successor_fence_parent(
    sender: &Coordinator,
    proof: &w::Committed,
    parent: p::Id,
) -> Result<bool> {
    if !successor_fence_work(&sender.work, sender.pair.capacity)
        || proof.statement().kind != w::FENCE
    {
        return Ok(false);
    }
    let mut writers = [(0, [0; 32], [0; 32]); 2];
    for (domain, service) in sender.services.iter().enumerate() {
        let fields = service.writer.as_ref().ok_or(Error::Denied)?.fields();
        l::need(
            *fields
                == cap_fields(
                    &service.enrollment,
                    j::WRITER,
                    proof
                        .statement()
                        .generation
                        .checked_add(1)
                        .ok_or(Error::Invalid)?,
                    proof.statement().next_session,
                    proof.statement().next_grants[domain],
                ),
        )?;
        writers[domain] = (fields.generation, fields.session, fields.grant);
    }
    Ok(s26_successor_fence_matches(
        &sender.work,
        proof,
        parent,
        writers,
    ))
}
fn checked_native_parent(
    sender: &Coordinator,
    dir: &Path,
    binding: &w::NativeBinding,
) -> Result<Option<v::Transaction>> {
    let path = dir.join("parent-committed");
    let current = if binding.parent == [0; 32] {
        // Bootstrap is still checked by normal provider PREPARE.
        return Ok(None);
    } else if path.exists() {
        v::Transaction::parse(
            &l::read(&path, sender.pair.capacity.max_body())?,
            &sender.pair,
        )?
    } else {
        let current = preflight::at(preflight::Stage::ParentInitial, || sender.current())?;
        certificate(&sender.pair, &current)?;
        l::need(current.statement.native.head == binding.parent)?;
        sender.stable(&path, &current.encode()?)?;
        current
    };
    let current_proof = certificate(&sender.pair, &current)?;
    let writer = sender.services[0]
        .writer
        .as_ref()
        .ok_or(Error::Denied)?
        .fields();
    let current_successor = successor_fence_parent(sender, &current_proof, binding.parent)?;
    l::need(
        current.statement.native.head == binding.parent
            && (current_successor
                || (current.statement.kind == w::PUBLISH
                    && current.statement.generation == writer.generation
                    && current.statement.session == writer.session)),
    )?;
    let selected = preflight::at(preflight::Stage::ParentRechecked, || sender.current())?;
    let selected_proof = certificate(&sender.pair, &selected)?;
    let selected_successor = successor_fence_parent(sender, &selected_proof, binding.parent)?;
    // An old writer still refuses a FENCE. Only the already installed exact
    // successor may continue that same authenticated parent/selection.
    l::need(
        ((selected.statement.kind == w::PUBLISH
            && selected.statement.generation == writer.generation
            && selected.statement.session == writer.session)
            || (selected_successor
                && current_successor
                && selected.statement == current.statement))
            && (selected.statement.native.head == binding.parent
                || selected.statement.native == *binding),
    )?;
    if binding.command_kind == 1 {
        l::need(
            binding.public_record == current.statement.native.public_record
                && binding.private_manifest != current.statement.native.private_manifest,
        )?;
    }
    Ok(Some(current))
}

#[cfg(test)]
mod successor_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    // Disposable public component data. All five actual publication-record
    // signatures and links are authenticated before the successor predicate.
    fn signed_fence() -> (w::Pair, w::Statement, [Vec<u8>; 5]) {
        signed_fence_for_capacity(w::Capacity::S18LabV1)
    }
    fn signed_fence_for_capacity(capacity: w::Capacity) -> (w::Pair, w::Statement, [Vec<u8>; 5]) {
        signed_native_for_capacity(capacity, w::FENCE)
    }
    fn signed_native_for_capacity(
        capacity: w::Capacity,
        kind: u8,
    ) -> (w::Pair, w::Statement, [Vec<u8>; 5]) {
        let keys = [
            SigningKey::from_bytes(&[41; 32]),
            SigningKey::from_bytes(&[42; 32]),
        ];
        let pair = w::Pair {
            capacity,
            original: [9; 160],
            domains: std::array::from_fn(|domain| w::Domain {
                service: [domain as u8 + 1; 32],
                key: keys[domain].verifying_key().to_bytes(),
                enrollment: [domain as u8 + 3; 32],
            }),
        };
        let intents = [[11; 140], [12; 140]];
        let statement = w::Statement {
            capacity: pair.capacity,
            pair: pair.identity().unwrap(),
            request: [13; 32],
            kind,
            generation: 1,
            session: [14; 32],
            native: w::NativeBinding {
                parent: [15; 32],
                head: if kind == w::FENCE { [15; 32] } else { [30; 32] },
                private_manifest: [16; 32],
                public_record: [17; 32],
                command: [18; 32],
                command_kind: if kind == w::FENCE { 3 } else { 1 },
                archive_digest: [19; 32],
                archive_length: 1,
            },
            intents,
            closure: std::array::from_fn(|domain| w::Closure {
                root: intents[domain],
                members: vec![intents[domain]],
                sets: vec![[domain as u8 + 20; 64]],
            }),
            expected: [[0; 112]; 2],
            next_session: if kind == w::FENCE { [22; 32] } else { [0; 32] },
            next_grants: if kind == w::FENCE {
                [[23; 32], [24; 32]]
            } else {
                [[0; 32]; 2]
            },
        };
        let mut raw: [Vec<u8>; 5] = std::array::from_fn(|_| Vec::new());
        for index in 0..5 {
            let domain = [0, 1, 0, 1, 0][index];
            let previous = match index {
                0 | 1 => statement.pair,
                2 => w::digest(&raw[0]),
                3 => w::digest(&raw[1]),
                _ => w::digest(&raw[2]),
            };
            let fields = w::RecordFields {
                pair: statement.pair,
                request: statement.request,
                statement: statement.identity().unwrap(),
                revision: [1, 1, 2, 2, 3][index],
                previous,
                peer_record: if index == 0 {
                    [0; 32]
                } else {
                    w::digest(&raw[index - 1])
                },
                phase: [
                    w::PREPARED_A,
                    w::PREPARED_B,
                    w::COMMIT,
                    w::RESOLVED_COMMIT,
                    w::SETTLED_COMMIT,
                ][index],
                domain: domain as u8,
            };
            let mut body = fields.body().unwrap();
            let signature = keys[domain].sign(&w::signature_message(&body));
            body.extend(signature.to_bytes());
            raw[index] = body;
        }
        (pair, statement, raw)
    }

    #[test]
    fn authenticated_s26_successor_requires_exact_epoch_grants_and_head() {
        let (pair, statement, raw) = signed_fence();
        let proof =
            w::Committed::verify(&pair, statement.clone(), raw.each_ref().map(Vec::as_slice))
                .unwrap();
        let work = Path::new(l::PRIVATE_S26).join("q/send");
        let parent = statement.native.head;
        let writers = [
            (2, statement.next_session, statement.next_grants[0]),
            (2, statement.next_session, statement.next_grants[1]),
        ];
        assert!(s26_successor_fence_matches(&work, &proof, parent, writers));
        for domain in 0..2 {
            let mut wrong = writers;
            wrong[domain].0 = 1;
            assert!(!s26_successor_fence_matches(&work, &proof, parent, wrong));
            wrong[domain].0 = 3;
            assert!(!s26_successor_fence_matches(&work, &proof, parent, wrong));
            wrong = writers;
            wrong[domain].1 = statement.session;
            assert!(!s26_successor_fence_matches(&work, &proof, parent, wrong));
            wrong = writers;
            wrong[domain].2 = statement.next_grants[1 - domain];
            assert!(!s26_successor_fence_matches(&work, &proof, parent, wrong));
        }
        assert!(!s26_successor_fence_matches(
            &work, &proof, [99; 32], writers
        ));
        assert!(!s26_successor_fence_matches(
            &Path::new(l::PRIVATE_S26).join("p/send"),
            &proof,
            parent,
            writers
        ));
        assert!(!s26_successor_fence_matches(
            &Path::new(l::PRIVATE_S25).join("p/send"),
            &proof,
            parent,
            writers
        ));
        let old = [
            (
                statement.generation,
                statement.session,
                statement.next_grants[0],
            ),
            (
                statement.generation,
                statement.session,
                statement.next_grants[1],
            ),
        ];
        assert!(!s26_successor_fence_matches(&work, &proof, parent, old));
    }

    #[test]
    fn authenticated_p10_successor_requires_exact_original_pair_epoch_grants_and_head() {
        check_original_pair_successor(l::PRIVATE_DPOS_P10);
    }
    #[test]
    fn authenticated_p11_successor_requires_exact_original_pair_epoch_grants_and_head() {
        check_original_pair_successor(l::PRIVATE_DPOS_P11);
    }
    fn check_original_pair_successor(selected_root: &str) {
        // Genuine publication authentication: all five original-pair records
        // are signed and verified before the path/epoch predicate is exercised.
        let (pair, statement, raw) = signed_fence_for_capacity(w::Capacity::DposI5LocalV1);
        let proof =
            w::Committed::verify(&pair, statement.clone(), raw.each_ref().map(Vec::as_slice))
                .unwrap();
        let run = Path::new(selected_root);
        let work = run.join("p/send");
        let parent = statement.native.head;
        let writers = [
            (2, statement.next_session, statement.next_grants[0]),
            (2, statement.next_session, statement.next_grants[1]),
        ];
        assert!(s26_successor_fence_matches(&work, &proof, parent, writers));
        for domain in 0..2 {
            for generation in [statement.generation, 3] {
                let mut wrong = writers;
                wrong[domain].0 = generation;
                assert!(!s26_successor_fence_matches(&work, &proof, parent, wrong));
            }
            let mut wrong = writers;
            wrong[domain].1 = statement.session;
            assert!(!s26_successor_fence_matches(&work, &proof, parent, wrong));
            wrong = writers;
            wrong[domain].2 = statement.next_grants[1 - domain];
            assert!(!s26_successor_fence_matches(&work, &proof, parent, wrong));
        }
        assert!(!s26_successor_fence_matches(
            &work, &proof, [99; 32], writers
        ));
        for tail in [
            "q/send",
            "r/send",
            "p/recv",
            "recovery/p/send",
            "p/./send",
            "p/../p/send",
        ] {
            assert!(!s26_successor_fence_matches(
                &run.join(tail),
                &proof,
                parent,
                writers
            ));
        }
        for foreign in ["run-00", "run-01", "run-02", "run-03", "run-04", "run-05"]
            .into_iter()
            .map(|name| run.parent().unwrap().join(name).join("p/send"))
            .filter(|path| path != &work)
            .chain([PathBuf::from(format!("{}-other/p/send", run.display()))])
        {
            assert!(!s26_successor_fence_matches(
                &foreign, &proof, parent, writers
            ));
        }
        let (other_pair, other_statement, other_raw) =
            signed_fence_for_capacity(w::Capacity::S28LocalV1);
        let other = w::Committed::verify(
            &other_pair,
            other_statement,
            other_raw.each_ref().map(Vec::as_slice),
        )
        .unwrap();
        assert!(!s26_successor_fence_matches(&work, &other, parent, writers));
        for index in 0..5 {
            let mut changed = raw.clone();
            changed[index][100] ^= 1;
            assert!(
                w::Committed::verify(
                    &pair,
                    statement.clone(),
                    changed.each_ref().map(Vec::as_slice)
                )
                .is_err()
            );
        }
    }

    #[test]
    fn authenticated_i5_successor_requires_exact_service_epoch_grants_and_head() {
        let (pair, statement, raw) = signed_fence_for_capacity(w::Capacity::DposI5LocalV1);
        let proof =
            w::Committed::verify(&pair, statement.clone(), raw.each_ref().map(Vec::as_slice))
                .unwrap();
        let work = Path::new(l::PRIVATE_DPOS_I5).join("r/send");
        let parent = statement.native.head;
        let writers = [
            (2, statement.next_session, statement.next_grants[0]),
            (2, statement.next_session, statement.next_grants[1]),
        ];
        assert!(s26_successor_fence_matches(&work, &proof, parent, writers));
        for domain in 0..2 {
            for generation in [statement.generation, 3] {
                let mut wrong = writers;
                wrong[domain].0 = generation;
                assert!(!s26_successor_fence_matches(&work, &proof, parent, wrong));
            }
            let mut wrong = writers;
            wrong[domain].1 = statement.session;
            assert!(!s26_successor_fence_matches(&work, &proof, parent, wrong));
            wrong = writers;
            wrong[domain].2 = statement.next_grants[1 - domain];
            assert!(!s26_successor_fence_matches(&work, &proof, parent, wrong));
        }
        assert!(!s26_successor_fence_matches(
            &work, &proof, [99; 32], writers
        ));
        for name in ["p/send", "q/send", "recovery/r/send", "r/recv"] {
            assert!(!s26_successor_fence_matches(
                &Path::new(l::PRIVATE_DPOS_I5).join(name),
                &proof,
                parent,
                writers
            ));
        }
        assert!(!s26_successor_fence_matches(
            &Path::new(l::PRIVATE_DPOS_I5)
                .parent()
                .unwrap()
                .join("run-01/r/send"),
            &proof,
            parent,
            writers
        ));
        for index in 0..5 {
            let mut tampered = raw.clone();
            tampered[index][100] ^= 1;
            assert!(
                w::Committed::verify(
                    &pair,
                    statement.clone(),
                    tampered.each_ref().map(Vec::as_slice)
                )
                .is_err()
            );
        }
        let mut foreign = pair.clone();
        foreign.original[0] ^= 1;
        assert!(
            w::Committed::verify(
                &foreign,
                statement.clone(),
                raw.each_ref().map(Vec::as_slice)
            )
            .is_err()
        );
        assert!(!successor_fence_work(&work, w::Capacity::S28LocalV1));
        assert!(!successor_fence_work(&work, w::Capacity::S18LabV1));
    }

    #[test]
    fn authenticated_s30_successor_requires_restored_path_and_exact_writer() {
        let (pair, statement, raw) = signed_fence_for_capacity(w::Capacity::S28LocalV1);
        let proof =
            w::Committed::verify(&pair, statement.clone(), raw.each_ref().map(Vec::as_slice))
                .unwrap();
        let writers = [
            (2, statement.next_session, statement.next_grants[0]),
            (2, statement.next_session, statement.next_grants[1]),
        ];
        for name in ["recovery/q/send", "recovery/r/send"] {
            let work = Path::new(l::PRIVATE_S30).join(name);
            assert!(s26_successor_fence_matches(
                &work,
                &proof,
                statement.native.head,
                writers
            ));
            for domain in 0..2 {
                let mut wrong = writers;
                wrong[domain].0 = statement.generation;
                assert!(!s26_successor_fence_matches(
                    &work,
                    &proof,
                    statement.native.head,
                    wrong
                ));
                wrong = writers;
                wrong[domain].1 = statement.session;
                assert!(!s26_successor_fence_matches(
                    &work,
                    &proof,
                    statement.native.head,
                    wrong
                ));
                wrong = writers;
                wrong[domain].2 = statement.next_grants[1 - domain];
                assert!(!s26_successor_fence_matches(
                    &work,
                    &proof,
                    statement.native.head,
                    wrong
                ));
            }
        }
        for name in ["p/send", "q/send", "recovery/p/send"] {
            assert!(!s26_successor_fence_matches(
                &Path::new(l::PRIVATE_S30).join(name),
                &proof,
                statement.native.head,
                writers
            ));
        }
        let (old_pair, old_statement, old_raw) = signed_fence();
        let old_proof = w::Committed::verify(
            &old_pair,
            old_statement,
            old_raw.each_ref().map(Vec::as_slice),
        )
        .unwrap();
        assert!(!s26_successor_fence_matches(
            &Path::new(l::PRIVATE_S30).join("recovery/q/send"),
            &old_proof,
            statement.native.head,
            writers
        ));
    }

    #[test]
    fn authenticated_s30_fence_hydration_requires_exact_child_epoch() {
        let (pair, statement, raw) = signed_fence_for_capacity(w::Capacity::S28LocalV1);
        let proof =
            w::Committed::verify(&pair, statement.clone(), raw.each_ref().map(Vec::as_slice))
                .unwrap();
        let work = Path::new(l::PRIVATE_S30).join("recovery/q/send");
        let writers = [
            (2, statement.next_session, statement.next_grants[0]),
            (2, statement.next_session, statement.next_grants[1]),
        ];
        let mut child = statement.clone();
        child.kind = w::PUBLISH;
        child.generation = 2;
        child.session = statement.next_session;
        child.native.head = [30; 32];
        child.native.command_kind = 1;
        child.next_session = [0; 32];
        child.next_grants = [[0; 32]; 2];
        assert!(successor_fence_child_matches(
            &work, &proof, &child, writers
        ));
        let mut wrong_generation = child.clone();
        wrong_generation.generation = statement.generation;
        let mut wrong_session = child.clone();
        wrong_session.session = statement.session;
        let mut wrong_head = child.clone();
        wrong_head.native.parent = [99; 32];
        for wrong in [wrong_generation, wrong_session, wrong_head] {
            assert!(!successor_fence_child_matches(
                &work, &proof, &wrong, writers
            ));
        }
        let (publish_pair, publish, publish_raw) =
            signed_native_for_capacity(w::Capacity::S28LocalV1, w::PUBLISH);
        let publish_proof = w::Committed::verify(
            &publish_pair,
            publish,
            publish_raw.each_ref().map(Vec::as_slice),
        )
        .unwrap();
        child.native.parent = publish_proof.statement().native.head;
        assert!(!successor_fence_child_matches(
            &work,
            &publish_proof,
            &child,
            writers
        ));
    }

    #[test]
    fn s26_successor_refuses_incomplete_or_changed_certificate() {
        let (pair, statement, raw) = signed_fence();
        let mut changed = raw.clone();
        changed[4].pop();
        assert!(
            w::Committed::verify(
                &pair,
                statement.clone(),
                changed.each_ref().map(Vec::as_slice)
            )
            .is_err()
        );
        let mut changed = statement.clone();
        changed.native.head = [99; 32];
        changed.native.parent = changed.native.head;
        assert!(w::Committed::verify(&pair, changed, raw.each_ref().map(Vec::as_slice)).is_err());
        let mut changed = raw;
        changed[3][40] ^= 1;
        assert!(
            w::Committed::verify(&pair, statement, changed.each_ref().map(Vec::as_slice)).is_err()
        );
    }
}

#[cfg(test)]
pub(super) fn test_barrier(operation: &Path, boundary: &str) -> Result<()> {
    if std::env::var_os("CEC_PNDR_READINESS_BARRIER").as_deref()
        != Some(std::ffi::OsStr::new(boundary))
    {
        return Ok(());
    }
    let signal =
        PathBuf::from(std::env::var_os("CEC_PNDR_READINESS_SIGNAL_DIR").ok_or(Error::Denied)?);
    l::inside(&signal)?;
    pndr_mailbox::private_root(&signal)?;
    let reached = signal.join(format!("{boundary}-reached"));
    if reached.exists() {
        return Ok(());
    }
    // The signal contains no private operation or wallet identity.
    let _ = operation;
    l::write(&reached, b"DURABLE_BOUNDARY_REACHED\n")?;
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if signal.join(format!("{boundary}-release")).exists() {
            // Explicit injected refusal after the real durable effect. A parent
            // may kill this process while parked to exercise process restart.
            return Err(Error::StorageUnavailable);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err(Error::StorageUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Provider {
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<Result<()>>>,
    }
    impl Provider {
        fn open(root: &Path, clock: &Path) -> Result<Self> {
            let node = Node::open_with_clock(
                root,
                Arc::new(Metrics::default()),
                Arc::new(l::LogicalClock(clock.to_path_buf())),
            )?;
            let stop = Arc::new(AtomicBool::new(false));
            let run = stop.clone();
            Ok(Self {
                stop,
                thread: Some(std::thread::spawn(move || node.serve(run))),
            })
        }
        fn close(mut self) -> Result<()> {
            self.stop.store(true, Ordering::SeqCst);
            self.thread
                .take()
                .ok_or(Error::Invalid)?
                .join()
                .map_err(|_| Error::Invalid)?
        }
    }
    impl Drop for Provider {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }
    fn counts(root: &Path, clock: &Path) -> Result<[u64; 16]> {
        let store = Store::open_with_clock(
            root,
            Arc::new(Metrics::default()),
            Arc::new(l::LogicalClock(clock.to_path_buf())),
        )
        .map_err(|error| {
            eprintln!("S23_GUARD_ACCOUNTING_FAIL stage=open error={error:?}");
            error
        })?;
        store.audit().map_err(|error| {
            eprintln!("S23_GUARD_ACCOUNTING_FAIL stage=audit error={error:?}");
            error
        })?;
        drop(store);
        // Read the maintained durable ledger only while this fresh provider is
        // stopped, after its ordinary full integrity audit; no test-only service
        // or unauthenticated response supplies accounting evidence.
        let db =
            rocksdb::DB::open_for_read_only(&rocksdb::Options::default(), root.join("db"), false)
                .map_err(|_| Error::StorageUnavailable)?;
        let raw = db
            .get(a::ACCOUNTING)
            .map_err(|_| Error::StorageUnavailable)?
            .ok_or(Error::MissingObject)?;
        l::need(raw.len() == 128)?;
        let mut result = [0; 16];
        for (index, bytes) in raw.chunks_exact(8).enumerate() {
            result[index] = u64::from_be_bytes(bytes.try_into().map_err(|_| Error::Invalid)?);
        }
        Ok(result)
    }

    #[test]
    #[ignore = "explicit fresh S19 owner-private component directory required"]
    fn interrupted_upload_recovers_signed_receipts_after_provider_reopen_without_recharge()
    -> Result<()> {
        let parent =
            PathBuf::from(std::env::var_os("CEC_PNDR_S19_PRIVATE_DIR").ok_or(Error::Denied)?);
        l::need(l::is_s19_path(&parent))?;
        pndr_mailbox::private_root(&parent)?;
        let root = parent.join(format!("u-{}", &hex_id(&l::random()?)[..8]));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|_| Error::StorageUnavailable)?;
        let clock = root.join("clock");
        l::write(&clock, &100u64.to_be_bytes())?;
        let network = l::random()?;
        let session = l::random()?;
        let capacity = w::Capacity::S18LabV1;
        let a = l::provision_s18_capacity_domain(
            &root.join("a"),
            network,
            session,
            &clock,
            &l::random()?,
            false,
            capacity,
        )?;
        let b = l::provision_s18_capacity_domain(
            &root.join("b"),
            network,
            session,
            &clock,
            &l::random()?,
            false,
            capacity,
        )?;
        let provider_root = a.root.clone();
        let mut original = [7; 160];
        original[..32].copy_from_slice(&network);
        let pair = pair(original, &a, &b, &Metrics::default());
        let coordinator = coordinator(
            pair,
            [service(a), service(b)],
            root.join("send"),
            root.join("original"),
            clock.clone(),
        );
        coordinator.private_dir(&coordinator.work)?;
        let operation = coordinator.work.join("native-1");
        coordinator.private_dir(&operation)?;
        let renew = coordinator.services[0]
            .funded
            .iter()
            .find(|cap| cap.fields().right == 3)
            .ok_or(Error::Denied)?
            .clone();
        // Use the fixture's genuinely granted renewal identity for this set.
        coordinator.stable(&operation.join("set-0-0"), &renew.fields().set_request)?;
        let first = vec![37; 8192];
        let second = vec![43; 4096];
        let server = Provider::open(&provider_root, &clock)?;
        let member = coordinator.deposit(&operation, 0, 0, 2, &first)?;
        let reference = coordinator.protect(&operation, 0, 0, 2, std::slice::from_ref(&member))?;
        server.close()?;
        let before = counts(&provider_root, &clock)?;
        l::need(before[0] == 1 && before[5] == 1)?;
        // Preserve actual returned evidence while reproducing the missing-local
        // reply boundary. No provider bytes or accounting are modified.
        std::fs::rename(
            operation.join("receipt-0-00"),
            operation.join("lost-reply-receipt"),
        )
        .map_err(|_| Error::StorageUnavailable)?;
        std::fs::rename(
            operation.join("protected-0-0"),
            operation.join("lost-reply-protected"),
        )
        .map_err(|_| Error::StorageUnavailable)?;
        let server = Provider::open(&provider_root, &clock)?;
        let prefix = coordinator.catalog(0)?;
        let proposed = coordinator.proposed_set(&operation, 0, 0, 2, vec![first.len() as u32])?;
        l::schedule_preflight_for_capacity(&prefix, std::slice::from_ref(&proposed), 0, capacity)?;
        let mut plan = coordinator.native_protection_plan(
            &operation,
            0,
            0,
            2,
            &prefix,
            &proposed,
            std::slice::from_ref(&member),
        )?;
        for field in 0..3 {
            let mut changed = proposed.clone();
            match field {
                0 => changed.0[0] ^= 1,
                1 => changed.1[0] ^= 1,
                _ => changed.2[0] += 1,
            }
            l::need(
                coordinator
                    .native_protection_plan(
                        &operation,
                        0,
                        0,
                        2,
                        &prefix,
                        &changed,
                        std::slice::from_ref(&member),
                    )
                    .is_err(),
            )?;
        }
        let resumed = coordinator.deposit(&operation, 0, 0, 2, &first)?;
        l::need(resumed == member)?;
        l::need(
            coordinator.protect_preflighted(
                &operation,
                0,
                0,
                2,
                std::slice::from_ref(&resumed),
                &plan,
            )? == reference,
        )?;
        l::need(
            l::read(&operation.join("receipt-0-00"), p::RECEIPT_LEN)?
                == l::read(&operation.join("lost-reply-receipt"), p::RECEIPT_LEN)?,
        )?;
        l::need(
            l::read(&operation.join("protected-0-0"), a::MAX_PROTECTED)?
                == l::read(&operation.join("lost-reply-protected"), a::MAX_PROTECTED)?,
        )?;
        // Cached evidence authenticates exact content, associations and members.
        l::need(coordinator.deposit(&operation, 0, 0, 2, &second).is_err())?;
        let mut foreign = resumed.clone();
        foreign.digest = [93; 32];
        l::need(
            coordinator
                .protect_preflighted(&operation, 0, 0, 2, &[foreign.clone()], &plan)
                .is_err(),
        )?;
        let original_until = plan.fields.until;
        plan.fields.until += 1;
        l::need(
            coordinator
                .protect_preflighted(&operation, 0, 0, 2, std::slice::from_ref(&resumed), &plan)
                .is_err(),
        )?;
        plan.fields.until = original_until;
        // The service, independently of the local plan, also refuses changed
        // members/term under this original exact PROTECT identity.
        let sponsor = coordinator.services[0]
            .funded
            .iter()
            .find(|cap| cap.fields().right == 2 && cap.fields().grant == proposed.0)
            .ok_or(Error::Denied)?;
        l::need(matches!(
            coordinator.ten(
                0,
                3,
                sponsor,
                proposed.1,
                &a::protect_body(original_until, &[foreign])?,
            ),
            Err(Error::ImmutableConflict)
        ))?;
        l::need(matches!(
            coordinator.ten(
                0,
                3,
                sponsor,
                proposed.1,
                &a::protect_body(original_until + 1, std::slice::from_ref(&resumed))?,
            ),
            Err(Error::ImmutableConflict)
        ))?;
        server.close()?;
        l::need(counts(&provider_root, &clock)? == before)?;
        // Only the missing continuation consumes a new finite reservation/set.
        let server = Provider::open(&provider_root, &clock)?;
        let prefix = coordinator.catalog(0)?;
        let next_proposed =
            coordinator.proposed_set(&operation, 0, 1, 0, vec![second.len() as u32])?;
        l::schedule_preflight_for_capacity(
            &prefix,
            std::slice::from_ref(&next_proposed),
            1,
            capacity,
        )?;
        let request = coordinator.id(&operation.join("request-0-08"))?;
        let next_member = a::Association {
            object: request,
            request,
            length: second.len() as u32,
            digest: p::hash(&second, &coordinator.m),
            grant: coordinator.services[0].puts[0].grant().id,
            generation: 1,
        };
        let next_plan = coordinator.native_protection_plan(
            &operation,
            0,
            1,
            0,
            &prefix,
            &next_proposed,
            std::slice::from_ref(&next_member),
        )?;
        let next = coordinator.deposit(&operation, 0, 8, 0, &second)?;
        l::need(next == next_member)?;
        coordinator.protect_preflighted(&operation, 0, 1, 0, &[next], &next_plan)?;
        server.close()?;
        let after = counts(&provider_root, &clock)?;
        l::need(
            after[0] == before[0] + 1
                && after[5] == before[5] + 1
                && after[6] == before[6] + 1
                && after[7] == before[7] + second.len() as u64
                && after[8] > before[8],
        )?;
        let server = Provider::open(&provider_root, &clock)?;
        let original = a::Protected::verify(
            &l::read(&operation.join("protected-0-0"), a::MAX_PROTECTED)?,
            &coordinator.services[0].enrollment.pin,
            &plan.fields,
            &coordinator.m,
        )?;
        coordinator.ten(
            0,
            4,
            &renew,
            l::random()?,
            &a::renew_body(
                proposed.0,
                proposed.1,
                original.body_identity(&coordinator.m),
                original_until + 80,
            ),
        )?;
        server.close()?;
        let after_renewal = counts(&provider_root, &clock)?;
        let server = Provider::open(&provider_root, &clock)?;
        let prefix = coordinator.catalog(0)?;
        l::need(prefix.renewal_count() == 1)?;
        l::schedule_preflight_for_capacity(&prefix, std::slice::from_ref(&proposed), 0, capacity)?;
        let renewed_plan = coordinator.native_protection_plan(
            &operation,
            0,
            0,
            2,
            &prefix,
            &proposed,
            std::slice::from_ref(&resumed),
        )?;
        std::fs::rename(
            operation.join("protected-0-0"),
            operation.join("before-renewal"),
        )
        .map_err(|_| Error::StorageUnavailable)?;
        l::need(
            coordinator
                .protect_preflighted(
                    &operation,
                    0,
                    0,
                    2,
                    std::slice::from_ref(&resumed),
                    &renewed_plan,
                )
                .is_err(),
        )?;
        l::need(
            coordinator
                .protect(&operation, 0, 0, 2, std::slice::from_ref(&resumed))
                .is_err(),
        )?;
        l::need(!operation.join("protected-0-0").exists())?;
        server.close()?;
        l::need(counts(&provider_root, &clock)? == after_renewal)?;
        // Non-S28 recovery may use its exact retained receipt after expiry to
        // finish an already signed decision. Only S28 requires current timing.
        std::fs::rename(
            operation.join("before-renewal"),
            operation.join("protected-0-0"),
        )
        .map_err(|_| Error::StorageUnavailable)?;
        std::fs::write(&clock, original_until.to_be_bytes())
            .map_err(|_| Error::StorageUnavailable)?;
        l::need(
            coordinator.protect_preflighted(
                &operation,
                0,
                0,
                2,
                std::slice::from_ref(&resumed),
                &renewed_plan,
            )? == reference,
        )?;
        eprintln!(
            "S23_UPLOAD_RESUME_COMPONENT=PASS exact_receipts=true native_preflight=true renewed_refused=true retained_expired_recovery=true duplicate_reservations=0 duplicate_sets=0 duplicate_charge=0"
        );
        Ok(())
    }
    #[test]
    #[ignore = "explicit fresh S19 owner-private component directory required"]
    fn sender_upload_preflight_preserves_two_domain_exact_retry_and_refusals() -> Result<()> {
        let parent =
            PathBuf::from(std::env::var_os("CEC_PNDR_S19_PRIVATE_DIR").ok_or(Error::Denied)?);
        l::need(l::is_s19_path(&parent))?;
        pndr_mailbox::private_root(&parent)?;
        let root = parent.join(format!("s-{}", &hex_id(&l::random()?)[..8]));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|_| Error::StorageUnavailable)?;
        let clock = root.join("clock");
        l::write(&clock, &100u64.to_be_bytes())?;
        let network = l::random()?;
        let session = l::random()?;
        let a = l::provision_s18_capacity_domain(
            &root.join("a"),
            network,
            session,
            &clock,
            &l::random()?,
            false,
            w::Capacity::S18LabV1,
        )?;
        let b = l::provision_s18_capacity_domain(
            &root.join("b"),
            network,
            session,
            &clock,
            &l::random()?,
            false,
            w::Capacity::S18LabV1,
        )?;
        let roots = [a.root.clone(), b.root.clone()];
        let mut original = [7; 160];
        original[..32].copy_from_slice(&network);
        let pair = pair(original, &a, &b, &Metrics::default());
        let mut sender = coordinator(
            pair.clone(),
            [service(a), service(b)],
            root.join("send"),
            root.join("original"),
            clock.clone(),
        );
        // The fixture genuinely grants renewal for its third stage. Select that
        // actual signed PUT/sponsor pair as slot0; no test signer mints authority.
        for service in &mut sender.services {
            service.puts.swap(0, 2);
        }
        sender.private_dir(&sender.work)?;
        let receiver_services = sender
            .services
            .each_ref()
            .map(|service| {
                Ok(delivery::DeliveryService {
                    endpoint: service.endpoint.clone(),
                    catalog: service.catalog.clone(),
                    put: service.puts[0].clone(),
                    stage: service
                        .funded
                        .iter()
                        .find(|cap| {
                            cap.fields().right == 1
                                && cap.fields().grant == service.puts[0].grant().id
                        })
                        .ok_or(Error::Denied)?
                        .clone(),
                    sponsor: service
                        .funded
                        .iter()
                        .find(|cap| {
                            cap.fields().right == 2
                                && cap.fields().stage == service.puts[0].grant().id
                        })
                        .ok_or(Error::Denied)?
                        .clone(),
                })
            })
            .into_iter()
            .collect::<Result<Vec<_>>>()?
            .try_into()
            .map_err(|_| Error::Invalid)?;
        // Recipient credentials are unused: this exercises the shared Sender
        // implementation directly, without bypassing the NAM/S28 wire gate.
        let recipient = RecipientDelivery::from_recovery(
            pair,
            receiver_services,
            root.join("recv"),
            clock.clone(),
            false,
        )?;
        let command = l::random()?;
        let key = vec![37; 2048];
        let frame = vec![43; 4096];
        let mut driver = Driver {
            replacement: None,
            sender,
            recipient,
            own_receive: None,
            routes: Default::default(),
            route_sender_uploads: Default::default(),
            route_sender_key: Some(p::hash(&key, &Metrics::default())),
            aggregate_routes: Default::default(),
            active_route: Some([0; 32]),
            delivery_command: Some(command),
            domains: [[1; 32], [2; 32]],
            children: vec![],
            child_receipt_root: root.clone(),
            upload: Some(std::array::from_fn(|_| Upload {
                members: vec![],
                sets: vec![],
                receipts: vec![],
            })),
            draft: None,
            owner_backend: PathBuf::new(),
            owner_worker: File::open(&clock).map_err(|_| Error::StorageUnavailable)?,
            publication_serial: 0,
            native_upload: std::array::from_fn(|_| Upload {
                members: vec![],
                sets: vec![],
                receipts: vec![],
            }),
            native_copies: vec![],
            startup_pending: None,
            evidence_fault: controls::EvidenceFault::None,
            same_failure_domain: false,
            lose_escape_ack: false,
            omit_reply: false,
            upload_domains: 3,
            skip_upload: None,
        };
        let key_dir = driver.sender.work.join("sender-key");
        driver.sender.private_dir(&key_dir)?;
        let parent = driver.sender.work.join("admitted-delivery");
        driver.sender.private_dir(&parent)?;
        let dir = parent.join(hex_id(&command));
        driver.sender.private_dir(&dir)?;
        let providers = [
            Provider::open(&roots[0], &clock)?,
            Provider::open(&roots[1], &clock)?,
        ];
        for domain in 0..2 {
            let member = driver.sender.deposit(&key_dir, domain, 0, 0, &key)?;
            let reference =
                driver
                    .sender
                    .protect(&key_dir, domain, 0, 0, std::slice::from_ref(&member))?;
            let upload = &mut driver.upload.as_mut().ok_or(Error::Invalid)?[domain * 2 + 1];
            upload.members.push(member);
            upload.sets.push(reference);
            upload.receipts.push((
                l::read(
                    &key_dir.join(format!("expected-{domain}-0")),
                    a::MAX_PROTECTED,
                )?
                .to_vec(),
                l::read(
                    &key_dir.join(format!("protected-{domain}-0")),
                    a::MAX_PROTECTED,
                )?
                .to_vec(),
            ));
            let renewal = driver.sender.services[domain]
                .funded
                .iter()
                .find(|cap| cap.fields().right == 3)
                .ok_or(Error::Denied)?;
            driver.sender.stable(
                &dir.join(format!("set-{domain}-1")),
                &renewal.fields().set_request,
            )?;
        }
        for provider in providers {
            provider.close()?;
        }
        let baseline = [counts(&roots[0], &clock)?, counts(&roots[1], &clock)?];
        let selected = driver.upload.clone();
        let mut body = vec![2];
        for (slot, bytes) in [(0, &key), (1, &frame)] {
            body.extend([1, slot]);
            l::blob(&mut body, bytes)?;
        }
        let providers = [
            Provider::open(&roots[0], &clock)?,
            Provider::open(&roots[1], &clock)?,
        ];
        // An independently valid catalog from the wrong second domain refuses
        // before domain0's first reserve, after its complete local projection.
        let wrong = [driver.sender.catalog(0)?, driver.sender.catalog(0)?];
        l::need(driver.upload_sender_objects(&body, Some(wrong)).is_err())?;
        for provider in providers {
            provider.close()?;
        }
        l::need([counts(&roots[0], &clock)?, counts(&roots[1], &clock)?] == baseline)?;
        let providers = [
            Provider::open(&roots[0], &clock)?,
            Provider::open(&roots[1], &clock)?,
        ];
        let prefixes = [driver.sender.catalog(0)?, driver.sender.catalog(1)?];
        driver.upload_sender_objects(&body, Some(prefixes))?;
        let mut signed = Vec::new();
        for domain in 0..2 {
            let raw =
                l::read(&dir.join(format!("protected-{domain}-1")), a::MAX_PROTECTED)?.to_vec();
            let expected = l::read(&dir.join(format!("expected-{domain}-1")), a::MAX_PROTECTED)?;
            a::Protected::verify_saved_body(
                &raw,
                &driver.sender.services[domain].enrollment.pin,
                &expected,
                &driver.sender.m,
            )?;
            signed.push(raw);
        }
        for provider in providers {
            provider.close()?;
        }
        let after = [counts(&roots[0], &clock)?, counts(&roots[1], &clock)?];
        for domain in 0..2 {
            l::need(
                after[domain][0] == baseline[domain][0] + 1
                    && after[domain][5] == baseline[domain][5] + 1
                    && after[domain][6] == baseline[domain][6] + 1
                    && after[domain][7] == baseline[domain][7] + frame.len() as u64
                    && after[domain][8] > baseline[domain][8],
            )?;
        }
        // Lost whole-command ACK: the exact completed in-memory selection can
        // reply with both providers stopped, without another mutation/catalog.
        driver.upload_sender_objects(&body, None)?;
        // Lost local S10 result: keep every original request/time/ticket/object
        // receipt, and recover the exact signed protection through real S10.
        let mut partial = driver.upload.clone().ok_or(Error::Invalid)?;
        partial[3] = selected.as_ref().ok_or(Error::Invalid)?[3].clone();
        driver.upload = Some(partial);
        for domain in [1] {
            std::fs::rename(
                dir.join(format!("protected-{domain}-1")),
                dir.join(format!("lost-{domain}")),
            )
            .map_err(|_| Error::StorageUnavailable)?;
        }
        let providers = [
            Provider::open(&roots[0], &clock)?,
            Provider::open(&roots[1], &clock)?,
        ];
        driver.upload_sender_objects(&body, None)?;
        for domain in 0..2 {
            l::need(
                l::read(&dir.join(format!("protected-{domain}-1")), a::MAX_PROTECTED)?.as_slice()
                    == signed[domain].as_slice(),
            )?;
        }
        // A changed member under the same original object request is refused.
        driver.upload = selected.clone();
        let mut changed = body.clone();
        *changed.last_mut().ok_or(Error::Invalid)? ^= 1;
        let prefixes = [driver.sender.catalog(0)?, driver.sender.catalog(1)?];
        l::need(
            driver
                .upload_sender_objects(&changed, Some(prefixes))
                .is_err(),
        )?;
        // A changed original time/term in domain1 is also refused before any
        // new deposit; preserve the original bytes for the exact continuation.
        let time = dir.join("set-time-1-1");
        std::fs::rename(&time, dir.join("original-time")).map_err(|_| Error::StorageUnavailable)?;
        l::write(&time, &101u64.to_be_bytes())?;
        let prefixes = [driver.sender.catalog(0)?, driver.sender.catalog(1)?];
        l::need(driver.upload_sender_objects(&body, Some(prefixes)).is_err())?;
        std::fs::rename(&time, dir.join("changed-time"))
            .and_then(|()| std::fs::rename(dir.join("original-time"), &time))
            .map_err(|_| Error::StorageUnavailable)?;
        for provider in providers {
            provider.close()?;
        }
        l::need([counts(&roots[0], &clock)?, counts(&roots[1], &clock)?] == after)?;
        let providers = [
            Provider::open(&roots[0], &clock)?,
            Provider::open(&roots[1], &clock)?,
        ];
        let service = &driver.sender.services[1];
        let renewal = service
            .funded
            .iter()
            .find(|cap| cap.fields().right == 3)
            .ok_or(Error::Denied)?;
        let original = a::Protected::verify_saved_body(
            &signed[1],
            &service.enrollment.pin,
            &l::read(&dir.join("expected-1-1"), a::MAX_PROTECTED)?,
            &driver.sender.m,
        )?;
        driver.sender.ten(
            1,
            4,
            renewal,
            l::random()?,
            &a::renew_body(
                original.fields().original_grant,
                original.fields().original_request,
                original.body_identity(&driver.sender.m),
                original.fields().until + 80,
            ),
        )?;
        for provider in providers {
            provider.close()?;
        }
        let renewed = [counts(&roots[0], &clock)?, counts(&roots[1], &clock)?];
        let providers = [
            Provider::open(&roots[0], &clock)?,
            Provider::open(&roots[1], &clock)?,
        ];
        for domain in 0..2 {
            std::fs::rename(
                dir.join(format!("protected-{domain}-1")),
                dir.join(format!("before-renewal-{domain}")),
            )
            .map_err(|_| Error::StorageUnavailable)?;
        }
        driver.upload = selected;
        let prefixes = [driver.sender.catalog(0)?, driver.sender.catalog(1)?];
        l::need(driver.upload_sender_objects(&body, Some(prefixes)).is_err())?;
        for provider in providers {
            provider.close()?;
        }
        l::need([counts(&roots[0], &clock)?, counts(&roots[1], &clock)?] == renewed)?;
        eprintln!(
            "SENDER_UPLOAD_PREFLIGHT_COMPONENT=PASS domains=2 exact_lost_reply=true duplicate_charge=0 mismatches_refused=true renewed_refused=true"
        );
        Ok(())
    }
    #[test]
    #[ignore = "explicit fresh S19 owner-private component directory required"]
    fn committed_request_completeness_never_replaces_missing_or_conflicting_material() -> Result<()>
    {
        let parent =
            PathBuf::from(std::env::var_os("CEC_PNDR_S19_PRIVATE_DIR").ok_or(Error::Denied)?);
        l::need(l::is_s19_path(&parent))?;
        pndr_mailbox::private_root(&parent)?;
        let dir = parent.join(format!("m-{}", &hex_id(&l::random()?)[..8]));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|_| Error::StorageUnavailable)?;
        l::write(&dir.join("publication-request"), &[1; 32])?;
        let mut next = 2u8;
        for domain in 0..2 {
            for ordinal in [0, 127] {
                l::write(
                    &dir.join(format!("request-{domain}-{ordinal:02}")),
                    &[next; 32],
                )?;
                next += 1;
                l::write(
                    &dir.join(format!("admission-{domain}-{ordinal:02}")),
                    &100u64.to_be_bytes(),
                )?;
                // File-completeness DATA only; full signed ticket verification
                // is a separate mandatory step in committed hydration.
                l::write(
                    &dir.join(format!("ticket-{domain}-{ordinal:02}")),
                    &vec![1; a::TICKET_LEN],
                )?;
            }
            for batch in [0, 127] {
                l::write(&dir.join(format!("set-{domain}-{batch}")), &[next; 32])?;
                next += 1;
                l::write(
                    &dir.join(format!("set-time-{domain}-{batch}")),
                    &100u64.to_be_bytes(),
                )?;
            }
        }
        require_retained_native_requests(&dir, 1)?;
        for name in [
            "request-0-00",
            "set-1-127",
            "admission-0-127",
            "set-time-1-0",
            "ticket-1-00",
        ] {
            let path = dir.join(name);
            let retained = dir.join(format!("{name}.retained-control"));
            std::fs::rename(&path, &retained).map_err(|_| Error::StorageUnavailable)?;
            let before = std::fs::read_dir(&dir)
                .map_err(|_| Error::StorageUnavailable)?
                .count();
            l::need(require_retained_native_requests(&dir, 1).is_err())?;
            l::need(
                !path.try_exists().map_err(|_| Error::StorageUnavailable)?
                    && std::fs::read_dir(&dir)
                        .map_err(|_| Error::StorageUnavailable)?
                        .count()
                        == before,
            )?;
            std::fs::rename(&retained, &path).map_err(|_| Error::StorageUnavailable)?;
        }
        let path = dir.join("request-1-00");
        let retained = dir.join("request-1-00.retained-control");
        std::fs::rename(&path, &retained).map_err(|_| Error::StorageUnavailable)?;
        l::write(&path, &[1; 32])?; // Duplicate publication identity is refused.
        l::need(
            require_retained_native_requests(&dir, 1).is_err()
                && l::read(&path, 32)?.as_slice() == [1; 32],
        )?;
        std::fs::rename(&path, dir.join("request-1-00.conflicting-control"))
            .map_err(|_| Error::StorageUnavailable)?;
        std::fs::rename(&retained, &path).map_err(|_| Error::StorageUnavailable)?;
        require_retained_native_requests(&dir, 1)
    }

    pub(super) fn fixture_publication(
        c: &Coordinator,
        dir: &Path,
        native: w::NativeBinding,
        previous: Option<&w::Statement>,
        fence: bool,
    ) -> Result<v::Transaction> {
        c.private_dir(dir)?;
        let mut closures = Vec::new();
        let mut intents = [[0; 140]; 2];
        for domain in 0..2 {
            let member = c.deposit(dir, domain, 127, 2, b"authenticated-provider-gate-fixture")?;
            let reference = c.protect(dir, domain, 127, 2, std::slice::from_ref(&member))?;
            intents[domain] = encode_association(&member);
            let mut members = previous.map_or_else(Vec::new, |s| s.closure[domain].members.clone());
            let mut sets = previous.map_or_else(Vec::new, |s| s.closure[domain].sets.clone());
            members.push(intents[domain]);
            sets.push(reference);
            closures.push(w::Closure {
                root: if fence {
                    previous.ok_or(Error::Invalid)?.closure[domain].root
                } else {
                    intents[domain]
                },
                members,
                sets,
            });
        }
        let mut expected = [[0; 112]; 2];
        if fence {
            for domain in 0..2 {
                let service = &c.services[domain];
                let query = l::random()?;
                let response = l::exchange(
                    &service.endpoint,
                    &j::request(j::OBSERVE, &service.read, query, &[])?,
                    j::MAX_WIRE,
                )?;
                let raw = j::response_body(&response, j::OBSERVE, &query)?;
                let observation =
                    j::Observation::verify(raw, &service.enrollment, &query, None, &c.m)?;
                let value = observation.expected();
                let mut bytes = value.revision.to_be_bytes().to_vec();
                bytes.extend(value.cut);
                bytes.extend(value.selected);
                bytes.extend(value.generation.to_be_bytes());
                bytes.extend(value.session);
                expected[domain] = bytes.try_into().map_err(|_| Error::Invalid)?;
            }
        }
        let writer = c.services[0].writer.as_ref().ok_or(Error::Denied)?.fields();
        let statement = w::Statement {
            capacity: c.pair.capacity,
            pair: checked(c.pair.identity())?,
            request: c.id(&dir.join("publication-request"))?,
            kind: if fence { w::FENCE } else { w::PUBLISH },
            generation: writer.generation,
            session: writer.session,
            native,
            intents,
            closure: closures.try_into().map_err(|_| Error::Invalid)?,
            expected,
            next_session: if fence { l::random()? } else { [0; 32] },
            next_grants: if fence {
                [l::random()?, l::random()?]
            } else {
                [[0; 32]; 2]
            },
        };
        let tx = c.reconcile(&statement, false)?;
        certificate(&c.pair, &tx)?;
        Ok(tx)
    }

    #[test]
    #[ignore = "explicit fresh S19 owner-private component directory required"]
    fn exact_resume_refuses_changed_parent_and_signed_fence_without_effects() -> Result<()> {
        let parent =
            PathBuf::from(std::env::var_os("CEC_PNDR_S19_PRIVATE_DIR").ok_or(Error::Denied)?);
        l::need(l::is_s19_path(&parent))?;
        pndr_mailbox::private_root(&parent)?;
        let root = parent.join(format!("f-{}", &hex_id(&l::random()?)[..8]));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|_| Error::StorageUnavailable)?;
        let clock = root.join("clock");
        l::write(&clock, &100u64.to_be_bytes())?;
        let network = l::random()?;
        let session = l::random()?;
        let a = l::provision_s18_capacity_domain(
            &root.join("a"),
            network,
            session,
            &clock,
            &l::random()?,
            false,
            w::Capacity::S18LabV1,
        )?;
        let b = l::provision_s18_capacity_domain(
            &root.join("b"),
            network,
            session,
            &clock,
            &l::random()?,
            false,
            w::Capacity::S18LabV1,
        )?;
        let roots = [a.root.clone(), b.root.clone()];
        let mut original = [7; 160];
        original[..32].copy_from_slice(&network);
        let pair = pair(original, &a, &b, &Metrics::default());
        for (domain, provider) in roots.iter().enumerate() {
            Store::open_with_clock(
                provider,
                Arc::new(Metrics::default()),
                Arc::new(l::LogicalClock(clock.clone())),
            )?
            .enroll_publication(&pair, domain as u8, [0; 32])?;
        }
        let c = coordinator(
            pair,
            [service(a), service(b)],
            root.join("send"),
            root.join("original"),
            clock.clone(),
        );
        c.private_dir(&c.work)?;
        eprintln!("S23_GUARD_STAGE=open-providers");
        let servers = [
            Provider::open(&roots[0], &clock)?,
            Provider::open(&roots[1], &clock)?,
        ];
        let first = w::NativeBinding {
            parent: [0; 32],
            head: [1; 32],
            private_manifest: [2; 32],
            public_record: [3; 32],
            command: [4; 32],
            command_kind: 3,
            archive_digest: [5; 32],
            archive_length: 1,
        };
        eprintln!("S23_GUARD_STAGE=bootstrap");
        let initial = fixture_publication(&c, &c.work.join("p1"), first.clone(), None, false)?;
        let candidate = w::NativeBinding {
            parent: first.head,
            head: [6; 32],
            private_manifest: [7; 32],
            public_record: first.public_record,
            command: [8; 32],
            command_kind: 1,
            archive_digest: [9; 32],
            archive_length: 1,
        };
        let pending = c.work.join("pending");
        c.private_dir(&pending)?;
        eprintln!("S23_GUARD_STAGE=parent-positive");
        l::need(checked_native_parent(&c, &pending, &candidate)?.is_some())?;
        let other = w::NativeBinding {
            head: [10; 32],
            private_manifest: [11; 32],
            command: [12; 32],
            ..candidate.clone()
        };
        eprintln!("S23_GUARD_STAGE=changed-publication");
        let changed = fixture_publication(
            &c,
            &c.work.join("p2"),
            other.clone(),
            Some(&initial.statement),
            false,
        )?;
        eprintln!("S23_GUARD_STAGE=close-providers");
        for server in servers {
            server.close()?;
        }
        eprintln!("S23_GUARD_STAGE=audit-counts");
        let before = [counts(&roots[0], &clock)?, counts(&roots[1], &clock)?];
        eprintln!("S23_GUARD_STAGE=open-providers");
        let servers = [
            Provider::open(&roots[0], &clock)?,
            Provider::open(&roots[1], &clock)?,
        ];
        eprintln!("S23_GUARD_STAGE=negative-parent");
        l::need(matches!(
            checked_native_parent(&c, &pending, &candidate),
            Err(Error::Invalid)
        ))?;
        l::need(c.current()?.statement == changed.statement)?;
        eprintln!("S23_GUARD_STAGE=close-providers");
        for server in servers {
            server.close()?;
        }
        l::need([counts(&roots[0], &clock)?, counts(&roots[1], &clock)?] == before)?;
        eprintln!("S23_GUARD_STAGE=open-providers");
        let servers = [
            Provider::open(&roots[0], &clock)?,
            Provider::open(&roots[1], &clock)?,
        ];
        // Exact COMMIT replay is admissible while that same head/epoch is
        // current. This isolates the subsequent FENCE refusal from the earlier
        // changed-parent branch.
        l::need(checked_native_parent(&c, &pending, &other)?.is_some())?;
        l::need(
            checked_committed_replay(&c, &changed.statement, &changed.encode()?)?
                == changed.encode()?,
        )?;
        l::need(c.current()?.encode()? == changed.encode()?)?;
        let mut fenced_native = other.clone();
        fenced_native.parent = other.head;
        eprintln!("S23_GUARD_STAGE=fence-publication");
        let fence = fixture_publication(
            &c,
            &c.work.join("fence"),
            fenced_native,
            Some(&changed.statement),
            true,
        )?;
        eprintln!("S23_GUARD_STAGE=close-providers");
        for server in servers {
            server.close()?;
        }
        let before = [counts(&roots[0], &clock)?, counts(&roots[1], &clock)?];
        eprintln!("S23_GUARD_STAGE=open-providers");
        let servers = [
            Provider::open(&roots[0], &clock)?,
            Provider::open(&roots[1], &clock)?,
        ];
        eprintln!("S23_GUARD_STAGE=negative-parent");
        l::need(matches!(
            checked_native_parent(&c, &pending, &candidate),
            Err(Error::Invalid)
        ))?;
        l::need(matches!(
            checked_native_parent(&c, &pending, &other),
            Err(Error::Invalid)
        ))?;
        l::need(matches!(
            checked_committed_replay(&c, &changed.statement, &changed.encode()?),
            Err(Error::Invalid)
        ))?;
        let historical = c.reconcile(&changed.statement, false)?;
        certificate(&c.pair, &historical)?;
        l::need(historical.encode()? == changed.encode()?)?;
        l::need(c.current()?.statement == fence.statement)?;
        eprintln!("S23_GUARD_STAGE=close-providers");
        for server in servers {
            server.close()?;
        }
        l::need([counts(&roots[0], &clock)?, counts(&roots[1], &clock)?] == before)?;
        eprintln!(
            "S23_RESUME_GUARDS_COMPONENT=PASS changed_parent=refused signed_fence=refused selection_unchanged=true accounting_unchanged=true"
        );
        Ok(())
    }
}

#[cfg(test)]
mod j6_completion_scope_tests {
    use super::*;
    #[test]
    fn final_capture_permits_only_five_read_operations() {
        let root = Path::new(l::PRIVATE_S25).join("p");
        assert!(final_observation_context(
            &root.join("send"),
            &root.join("financial-services-10")
        ));
        assert!(!final_observation_context(
            &root.join("send"),
            &root.join("financial-services-09")
        ));
        assert!(!final_observation_context(
            &root.join("recv"),
            &root.join("financial-services-10")
        ));
        assert!(final_observation_context(
            &root.join("send"),
            &root.join("financial-services-11")
        ));
        assert_eq!(
            final_observation_carrier(&root.join("financial-services-10")),
            Some("isolated-local-carrier-08")
        );
        assert_eq!(
            final_observation_carrier(&root.join("financial-services-11")),
            Some("isolated-local-carrier-09")
        );
        assert!(final_observation_context(
            &root.join("send"),
            &root.join("financial-services-12")
        ));
        assert_eq!(
            final_observation_carrier(&root.join("financial-services-12")),
            Some("isolated-local-carrier-10")
        );
        assert!(final_observation_context(
            &root.join("send"),
            &root.join("financial-services-13")
        ));
        assert_eq!(
            final_observation_carrier(&root.join("financial-services-13")),
            Some("isolated-local-carrier-11")
        );
        assert!(final_observation_context(
            &root.join("send"),
            &root.join("financial-services-14")
        ));
        assert_eq!(
            final_observation_carrier(&root.join("financial-services-14")),
            Some("isolated-local-carrier-12")
        );
        assert!(final_observation_carrier(&root.join("financial-services-15")).is_none());
        for op in 0u8..=u8::MAX {
            assert_eq!(
                final_observation_operation_allowed(op),
                [1, 2, 21, 23, 24].contains(&op)
            );
        }
    }
    #[test]
    fn j6_retained_gate_permits_only_private_native5_and6() {
        let parent = w::NativeBinding {
            parent: [1; 32],
            head: [2; 32],
            private_manifest: [3; 32],
            public_record: [4; 32],
            command: [5; 32],
            command_kind: 1,
            archive_digest: [6; 32],
            archive_length: 1_355_401,
        };
        let mut next = parent.clone();
        next.parent = parent.head;
        next.head = [7; 32];
        assert!(j6_private_publication_allowed(&parent, &next, 5));
        assert!(j6_private_publication_allowed(&parent, &next, 6));
        for serial in [0, 1, 2, 3, 4, 7, u64::MAX] {
            assert!(!j6_private_publication_allowed(&parent, &next, serial));
        }
        next.command_kind = 2;
        assert!(!j6_private_publication_allowed(&parent, &next, 5));
        next.command_kind = 1;
        next.public_record = [8; 32];
        assert!(!j6_private_publication_allowed(&parent, &next, 5));
        for op in [17, 18, 19, 20, 22, 25, 32, 33, 34, 35] {
            assert!(!j6_service_operation_allowed(op));
        }
        for op in [1, 2, 3, 4, 21, 23, 24] {
            assert!(j6_service_operation_allowed(op));
        }
    }
}

#[cfg(test)]
#[path = "publication_p11_tests.rs"]
mod p11_frozen_tests;
