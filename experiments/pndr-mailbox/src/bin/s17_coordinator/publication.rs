//! Current native publication, retained exact requests and authenticated FENCE joins.
use super::*;

/// Retain the original failed capture bytes. A pre-statement history attempt
/// made after a FENCE may have captured the old original writer before startup
/// restored the successor. Resolve only that exact signed same-head transition
/// to the already saved successor; publication/currentness checks remain live.
pub(super) fn retained_native_writer(
    sender: &Coordinator,
    dir: &Path,
    domain: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    l::need(domain < 2)?;
    let raw = l::read(&dir.join(format!("writer-{domain}")), j::CAP_LEN12)?;
    let Some(root) = l::current_local_root(&sender.work).filter(|root| {
        l::is_bob_same_pair_recovery_root(root)
            || l::is_dpos_s02_root(root)
            || (l::is_dpos_b04_root(root) || l::is_dpos_b06_root(root))
    }) else {
        return Ok(raw);
    };
    let role =
        if l::is_dpos_b04_root(&root) || l::is_dpos_b06_root(&root) || l::is_dpos_s02_root(&root) {
            "p/send"
        } else {
            "q/send"
        };
    if sender.work.as_os_str() != root.join(role).as_os_str() {
        return Ok(raw);
    }
    let serial = dir
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("native-"))
        .and_then(|name| name.parse::<u64>().ok())
        .ok_or(Error::Denied)?;
    l::need(
        serial > 0 && dir.as_os_str() == sender.work.join(format!("native-{serial}")).as_os_str(),
    )?;
    let parent_path = dir.join("parent-committed");
    if serial == 1
        || !parent_path
            .try_exists()
            .map_err(|_| Error::StorageUnavailable)?
    {
        return Ok(raw);
    }
    let parent = v::Transaction::parse(
        &l::read(&parent_path, sender.pair.capacity.max_body())?,
        &sender.pair,
    )?;
    let proof = certificate(&sender.pair, &parent)?;
    if proof.statement().kind != w::FENCE {
        return Ok(raw);
    }
    let binding = checked(w::NativeBinding::parse(&l::read(
        &dir.join("native-binding"),
        201,
    )?))?;
    let service = &sender.services[domain];
    let captured = j::Capability12::parse(&raw, &service.enrollment.pin, &sender.m)?;
    let fence = proof.statement();
    if captured.fields().generation != fence.generation {
        return Ok(raw);
    }
    let previous = sender.work.join(format!("native-{}", serial - 1));
    let predecessor = v::Transaction::parse(
        &l::read(&previous.join("committed"), sender.pair.capacity.max_body())?,
        &sender.pair,
    )?;
    certificate(&sender.pair, &predecessor)?;
    l::need(
        binding.command_kind == 2
            && binding.parent == fence.native.head
            && binding.head != binding.parent
            && fence.native.parent == fence.native.head
            && predecessor.statement.kind == w::PUBLISH
            && predecessor.statement.generation == fence.generation
            && predecessor.statement.session == fence.session
            && predecessor.statement.native.head == fence.native.head
            && predecessor.statement.native.private_manifest == fence.native.private_manifest
            && predecessor.statement.native.public_record == fence.native.public_record
            && l::read(&previous.join(format!("writer-{domain}")), j::CAP_LEN12)?.as_slice()
                == raw.as_slice()
            && l::read(
                &sender.work.join("fence/committed"),
                sender.pair.capacity.max_body(),
            )?
            .as_slice()
                == parent.encode()?
            && *captured.fields()
                == cap_fields(
                    &service.enrollment,
                    j::WRITER,
                    service.enrollment.lane.writer_generation,
                    service.enrollment.lane.writer_session,
                    service.enrollment.lane.writer_grant,
                )
            && captured.fields().generation == fence.generation
            && captured.fields().session == fence.session,
    )?;
    let writers = s19::saved_fence_writers(sender, &proof)?;
    Ok(Zeroizing::new(writers[domain].bytes().to_vec()))
}
impl Driver {
    pub(super) fn native_stream_limit(&self) -> Result<u32> {
        Ok(current_local::stream_limit(&self.sender.work))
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
        Ok(Some(reconciled))
    }

    /// Reopen healthy Alice's existing original writer after full startup
    /// history authentication. Original kits intentionally carry no writer.
    pub(super) fn restore_healthy_nam_original_writer(&mut self) -> Result<()> {
        let root = Path::new(l::PRIVATE_NAM_S09).join("p");
        l::need(self.sender.work == root.join("send"))?;
        self.restore_healthy_original_writer(&root)
    }

    /// Mode3's authenticated original kit deliberately contains no writer.
    /// Healthy B04 Bob may reuse only his existing original signed delegation;
    /// Alice's recovered writer remains governed by the separate FENCE path.
    pub(super) fn restore_healthy_b04_recipient_writer(&mut self) -> Result<()> {
        l::need(s19::b04_healthy_recipient_work(&self.sender.work))?;
        let root = self
            .sender
            .work
            .parent()
            .ok_or(Error::Denied)?
            .to_path_buf();
        self.restore_healthy_original_writer(&root)
    }

    fn restore_healthy_original_writer(&mut self, root: &Path) -> Result<()> {
        l::need(self.publication_serial > 0)?;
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
            let captured = if path.exists() {
                Some(l::read(&path, j::CAP_LEN12)?)
            } else {
                None
            };
            let raw = if captured.is_some() {
                retained_native_writer(&self.sender, dir, domain)?.to_vec()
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
            if captured
                .as_ref()
                .is_none_or(|saved| saved.as_slice() == raw.as_slice())
            {
                self.sender.stable(&path, &raw)?;
            }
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

pub(super) fn gui_s25_q_sender(work: &Path) -> bool {
    work.as_os_str()
        == Path::new(pndr_mailbox::pndr_s28_grant::WALLET_GUI_S25_ROOT)
            .join("q/send")
            .as_os_str()
}

pub(super) fn successor_fence_work(work: &Path, capacity: w::Capacity) -> bool {
    if capacity == w::Capacity::DposI5LocalV1 {
        return gui_s25_q_sender(work)
            || work.as_os_str() == Path::new(l::PRIVATE_DPOS_I5).join("r/send").as_os_str()
            || l::current_local_root(work).is_some_and(|root| {
                (l::is_wallet_s08_root(&root)
                    || l::is_dpos_s02_root(&root)
                    || (((l::is_dpos_b04_root(&root) || l::is_dpos_b06_root(&root))
                        || l::is_wallet_s09_root(&root)
                        || l::is_wallet_s05b_root(&root)
                        || l::is_wallet_gui_s11_root(&root)
                        || (l::is_wallet_w06_s06_root(&root) || l::is_wallet_w06_s09_root(&root)))
                        || l::is_wallet_s10_root(&root)))
                    && work == root.join("p/send")
            })
            || work.as_os_str()
                == Path::new(pndr_mailbox::pndr_s28_grant::WALLET_W04_W05_S01B_ROOT)
                    .join("p/send")
                    .as_os_str()
            || [l::PRIVATE_DPOS_P10, l::PRIVATE_DPOS_P11]
                .into_iter()
                .any(|root| work.as_os_str() == Path::new(root).join("p/send").as_os_str())
            || [
                l::PRIVATE_NAM_S12_PREFLIGHT,
                l::PRIVATE_NAM_S12,
                l::PRIVATE_DPOS_S06_PREFLIGHT,
                l::PRIVATE_DPOS_S06,
            ]
            .into_iter()
            .chain(l::PRIVATE_SWAPS_S04_ROOTS)
            .chain(l::PRIVATE_SWAPS_S05_ROOTS)
            .chain(l::PRIVATE_SWAPS_S06_ROOTS)
            .chain(l::PRIVATE_SWAPS_S08_ROOTS)
            .chain(l::PRIVATE_SWAPS_S18_ROOTS)
            .chain(l::PRIVATE_SWAPS_S07_ROOTS)
            .any(|root| work.as_os_str() == Path::new(root).join("q/send").as_os_str())
            || pndr_mailbox::pndr_s28_grant::WALLET_W03_S07_ROOTS
                .into_iter()
                .any(|root| {
                    ["p/send", "q/send"]
                        .into_iter()
                        .any(|role| work.as_os_str() == Path::new(root).join(role).as_os_str())
                });
    }
    capacity == w::Capacity::S28LocalV1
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
        })
}

/// A complete authenticated FENCE authorizes exactly its declared successor.
/// Only S26, current S30, or the exact selected restored service uses this parent;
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
        signed_fence_for_capacity(w::Capacity::S28LocalV1)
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
    fn authenticated_p10_successor_requires_exact_original_pair_epoch_grants_and_head() {
        check_original_pair_successor(l::PRIVATE_DPOS_P10);
    }
    #[test]
    fn authenticated_p11_successor_requires_exact_original_pair_epoch_grants_and_head() {
        check_original_pair_successor(l::PRIVATE_DPOS_P11);
    }
    #[test]
    fn dpos_s06_bob_successor_requires_exact_pair_epoch_grants_and_head() {
        check_original_pair_successor(l::PRIVATE_DPOS_S06_PREFLIGHT);
        check_original_pair_successor(l::PRIVATE_DPOS_S06);
    }
    #[test]
    fn authenticated_s01b_successor_requires_exact_original_pair_epoch_grants_and_head() {
        check_original_pair_successor(pndr_mailbox::pndr_s28_grant::WALLET_W04_W05_S01B_ROOT);
    }
    #[test]
    fn authenticated_nam_s12_bob_successor_requires_exact_pair_epoch_grants_and_head() {
        check_original_pair_successor(l::PRIVATE_NAM_S12_PREFLIGHT);
        check_original_pair_successor(l::PRIVATE_NAM_S12);
    }
    #[test]
    fn authenticated_swaps_s04_bob_successor_requires_exact_pair_epoch_grants_and_head() {
        for root in l::PRIVATE_SWAPS_S04_ROOTS {
            check_original_pair_successor(root);
            assert!(!successor_fence_work(
                &PathBuf::from(format!("{root}-other/q/send")),
                w::Capacity::DposI5LocalV1,
            ));
        }
        assert!(!successor_fence_work(
            &Path::new(l::PRIVATE_SWAPS_S04)
                .parent()
                .unwrap()
                .join("r17/q/send"),
            w::Capacity::DposI5LocalV1,
        ));
    }
    #[test]
    fn authenticated_swaps_s18_bob_successor_requires_exact_pair_epoch_grants_and_head() {
        for root in l::PRIVATE_SWAPS_S18_ROOTS {
            // Reuse genuine five-record FENCE authentication and its stale/
            // foreign writer, grant, parent, capacity and signature refusals.
            check_original_pair_successor(root);
            let run = Path::new(root);
            assert!(successor_fence_work(
                &run.join("q/send"),
                w::Capacity::DposI5LocalV1,
            ));
            for work in [
                run.join("validator3/send"),
                run.join("restored/bob/send"),
                run.join("q/send/other"),
                PathBuf::from(format!("{root}-other/q/send")),
            ] {
                assert!(!successor_fence_work(&work, w::Capacity::DposI5LocalV1));
            }
        }
    }
    #[test]
    fn authenticated_gui_s25_successor_requires_exact_q_pair_epoch_grants_and_head() {
        check_original_pair_successor(pndr_mailbox::pndr_s28_grant::WALLET_GUI_S25_ROOT);
    }

    fn check_original_pair_successor(selected_root: &str) {
        // Genuine publication authentication: all five original-pair records
        // are signed and verified before the path/epoch predicate is exercised.
        let (pair, statement, raw) = signed_fence_for_capacity(w::Capacity::DposI5LocalV1);
        let proof =
            w::Committed::verify(&pair, statement.clone(), raw.each_ref().map(Vec::as_slice))
                .unwrap();
        let run = Path::new(selected_root);
        let role = if l::is_bob_same_pair_recovery_root(run) || l::is_wallet_gui_s25_root(run) {
            "q"
        } else {
            "p"
        };
        let work = run.join(role).join("send");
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
            if role == "q" { "p/send" } else { "q/send" },
            "r/send",
            if role == "q" { "q/recv" } else { "p/recv" },
            "recovery/p/send",
            if role == "q" { "q/./send" } else { "p/./send" },
            if role == "q" {
                "q/../q/send"
            } else {
                "p/../p/send"
            },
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
            .chain([PathBuf::from(format!("{}-other/{role}/send", run.display()))])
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
        assert!(successor_fence_work(&work, w::Capacity::DposI5LocalV1));
    }

    #[test]
    fn wallet_w03_s07_successor_requires_exact_route_capacity_and_writer() {
        let (pair, statement, raw) = signed_fence_for_capacity(w::Capacity::DposI5LocalV1);
        let proof =
            w::Committed::verify(&pair, statement.clone(), raw.each_ref().map(Vec::as_slice))
                .unwrap();
        let parent = statement.native.head;
        let writers = [
            (2, statement.next_session, statement.next_grants[0]),
            (2, statement.next_session, statement.next_grants[1]),
        ];
        for root in pndr_mailbox::pndr_s28_grant::WALLET_W03_S07_ROOTS {
            for role in ["p/send", "q/send"] {
                let work = Path::new(root).join(role);
                assert!(s26_successor_fence_matches(&work, &proof, parent, writers));
                assert!(!successor_fence_work(&work, w::Capacity::S28LocalV1));
                assert!(!s26_successor_fence_matches(
                    &work, &proof, [99; 32], writers
                ));
                for domain in 0..2 {
                    let mut wrong = writers;
                    wrong[domain].0 = statement.generation;
                    assert!(!s26_successor_fence_matches(&work, &proof, parent, wrong));
                    wrong = writers;
                    wrong[domain].1 = statement.session;
                    assert!(!s26_successor_fence_matches(&work, &proof, parent, wrong));
                    wrong = writers;
                    wrong[domain].2 = statement.next_grants[1 - domain];
                    assert!(!s26_successor_fence_matches(&work, &proof, parent, wrong));
                }
                let foreign = Path::new(root).parent().unwrap().join("r3").join(role);
                assert!(!s26_successor_fence_matches(
                    &foreign, &proof, parent, writers
                ));
                assert!(!successor_fence_work(
                    &work.join("other"),
                    w::Capacity::DposI5LocalV1
                ));
            }
            for wrong in [
                "r/send",
                "p/recv",
                "q/recv",
                "recovery/p/send",
                "recovery/q/send",
            ] {
                assert!(!s26_successor_fence_matches(
                    &Path::new(root).join(wrong),
                    &proof,
                    parent,
                    writers
                ));
            }
        }
    }

    #[test]
    fn wallet_s08_successor_requires_exact_operation_epoch_and_original_route() {
        let (pair, statement, raw) = signed_fence_for_capacity(w::Capacity::DposI5LocalV1);
        let proof =
            w::Committed::verify(&pair, statement.clone(), raw.each_ref().map(Vec::as_slice))
                .unwrap();
        let root = Path::new(pndr_mailbox::pndr_s28_grant::WALLET_W04_W05_S08_ROOT);
        let work = root.join("p/send");
        let writers = [
            (
                statement.generation + 1,
                statement.next_session,
                statement.next_grants[0],
            ),
            (
                statement.generation + 1,
                statement.next_session,
                statement.next_grants[1],
            ),
        ];
        assert!(s26_successor_fence_matches(
            &work,
            &proof,
            statement.native.head,
            writers
        ));
        for domain in 0..2 {
            let mut stale = writers;
            stale[domain].0 -= 1;
            assert!(!s26_successor_fence_matches(
                &work,
                &proof,
                statement.native.head,
                stale
            ));
            let mut wrong = writers;
            wrong[domain].2 = [99; 32];
            assert!(!s26_successor_fence_matches(
                &work,
                &proof,
                statement.native.head,
                wrong
            ));
        }
        assert!(!s26_successor_fence_matches(
            &root.join("q/send"),
            &proof,
            statement.native.head,
            writers
        ));
        assert!(!successor_fence_work(&work, w::Capacity::S28LocalV1));
        assert!(!s26_successor_fence_matches(
            &work, &proof, [99; 32], writers
        ));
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
        let (old_pair, old_statement, old_raw) =
            signed_fence_for_capacity(w::Capacity::DposI5LocalV1);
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
}

#[cfg(test)]
mod j6_completion_scope_tests {
    use super::*;
}

#[cfg(test)]
#[path = "publication_p11_tests.rs"]
mod p11_frozen_tests;
