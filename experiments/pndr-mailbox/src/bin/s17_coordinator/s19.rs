//! S19 original-enrollment recovery. The kit contains scoped signed service
//! permissions, never provider signing seeds or ordinary writer credentials.
fn current_local_path(path: &std::path::Path) -> bool {
    super::l::is_s28_path(path)
}
use super::*;

const KIT: &[u8] = b"PNDRS19SK\x01";

pub(super) fn save_catalog(out: &mut Vec<u8>, e: &c::Enrollment) {
    for id in [
        e.pin().network(),
        e.pin().public_key(),
        e.namespace(),
        e.catalog(),
        e.config_digest(),
        e.account(),
        e.policy(),
    ] {
        out.extend(id);
    }
    out.extend(e.max_events().to_be_bytes());
    out.extend(e.generation().to_be_bytes());
    out.extend(e.discover().bytes());
    out.extend(e.read().bytes());
}

pub(super) fn load_catalog(
    r: &mut l::Cursor<'_>,
    pair: &w::Pair,
    domain: usize,
    m: &Metrics,
) -> Result<c::Enrollment> {
    let pin = p::Pin::new(
        pair.original[..32].try_into().map_err(|_| Error::Invalid)?,
        pair.domains[domain].key,
        m,
    )?;
    l::need(
        *pin.service() == pair.domains[domain].service
            && r.array::<32>()? == *pin.network()
            && r.array::<32>()? == *pin.public_key(),
    )?;
    let namespace = r.array()?;
    let catalog = r.array()?;
    let config = r.array()?;
    let account = r.array()?;
    let policy = r.array()?;
    let max = u64::from_be_bytes(r.array()?);
    let generation = u64::from_be_bytes(r.array()?);
    let discover = c::Discover::parse(r.take(c::CAP_LEN11)?, &pin, m)?;
    let read = p::Capability::parse_for_capacity(r.take(p::CAP_LEN)?, &pin, m, pair.capacity)?;
    c::Enrollment::new(
        pin, namespace, catalog, config, max, account, policy, generation, discover, read, m,
    )
}

pub(super) fn save_sender(out: &mut Vec<u8>, s: &Service) -> Result<()> {
    path_blob(out, &s.endpoint)?;
    save_catalog(out, &s.catalog);
    out.extend(s.enrollment.encode());
    out.extend(s.read.bytes());
    out.extend(s.recovery.bytes());
    l::need(matches!(s.puts.len(), 1 | 3) && s.funded.len() <= 16)?;
    out.push(s.puts.len() as u8);
    for cap in &s.puts {
        out.extend(cap.bytes());
    }
    out.push(s.funded.len() as u8);
    for permission in &s.funded {
        out.extend(permission.bytes());
    }
    Ok(())
}

pub(super) fn encode_original(d: &Driver) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    l::need(d.publication_serial == 0 && d.upload.is_none())?;
    let mut out = zeroize::Zeroizing::new(KIT.to_vec());
    l::blob(&mut out, &checked(d.sender.pair.encode())?)?;
    l::blob(&mut out, &checked(d.recipient.pair.encode())?)?;
    for domain in 0..2 {
        out.extend(d.domains[domain]);
        save_sender(&mut out, &d.sender.services[domain])?;
        let recipient = &d.recipient.services[domain];
        path_blob(&mut out, &recipient.endpoint)?;
        save_catalog(&mut out, &recipient.catalog);
        out.extend(recipient.put.bytes());
        out.extend(recipient.stage.bytes());
        out.extend(recipient.sponsor.bytes());
    }
    l::need(out.len() <= 16 * 1024)?;
    Ok(out)
}

#[cfg(test)]
#[path = "s19_tests.rs"]
mod tests;

pub(super) fn load_sender(
    r: &mut l::Cursor<'_>,
    pair: &w::Pair,
    domain: usize,
    m: &Metrics,
) -> Result<Service> {
    load_sender_scoped(r, pair, domain, m, j::RECOVERY)
}
pub(super) fn load_sender_scoped(
    r: &mut l::Cursor<'_>,
    pair: &w::Pair,
    domain: usize,
    m: &Metrics,
    recovery_right: u8,
) -> Result<Service> {
    let endpoint = r.path()?;
    let catalog = load_catalog(r, pair, domain, m)?;
    let pin = catalog.pin();
    let enrollment = j::Enrollment::parse(r.take(444)?, pin, m)?;
    let read = j::Capability12::parse(r.take(j::CAP_LEN12)?, pin, m)?;
    let recovery = j::Capability12::parse(r.take(j::CAP_LEN12)?, pin, m)?;
    l::need(
        enrollment.identity(m) == pair.domains[domain].enrollment
            && enrollment.namespace == *catalog.namespace()
            && enrollment.account == *catalog.account()
            && enrollment.policy == *catalog.policy()
            && *read.fields()
                == cap_fields(&enrollment, j::READ, 0, [0; 32], enrollment.lane.read_grant)
            && *recovery.fields()
                == cap_fields(
                    &enrollment,
                    recovery_right,
                    0,
                    [0; 32],
                    if recovery_right == j::READ {
                        enrollment.lane.read_grant
                    } else {
                        enrollment.lane.recovery_grant
                    },
                )
            && enrollment.lane.config
                == pair.capacity.config_binding(
                    enrollment.namespace,
                    enrollment.account,
                    enrollment.policy,
                    enrollment.lane.lane,
                ),
    )?;
    let puts_count = r.byte()?;
    l::need(matches!(puts_count, 1 | 3))?;
    let mut puts = Vec::new();
    let mut grants = std::collections::BTreeSet::new();
    for _ in 0..puts_count {
        let cap = p::Capability::parse_for_capacity(r.take(p::CAP_LEN)?, pin, m, pair.capacity)?;
        let g = cap.grant();
        l::need(
            g.right == 1
                && g.namespace == enrollment.namespace
                && g.generation == catalog.generation()
                && grants.insert(g.id),
        )?;
        puts.push(cap);
    }
    let count = r.byte()? as usize;
    l::need(count > 0 && count <= 16)?;
    let mut funded = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..count {
        let permission = a::Permission::verify(r.take(a::PERMISSION_LEN)?, pin, m)?;
        let fields = permission.fields();
        let generation = puts
            .iter()
            .find(|p| p.grant().id == fields.stage)
            .ok_or(Error::Denied)?
            .grant()
            .generation;
        l::need(
            fields.namespace == enrollment.namespace
                && fields.account == enrollment.account
                && fields.policy == enrollment.policy
                && grants.contains(&fields.stage)
                && fields.generation == generation
                && seen.insert((fields.right, fields.grant)),
        )?;
        funded.push(permission);
    }
    for put in &puts {
        let grant = put.grant();
        for right in [1, 2] {
            l::need(
                funded
                    .iter()
                    .filter(|p| {
                        p.fields().right == right
                            && p.fields().stage == grant.id
                            && (right != 1 || p.fields().grant == grant.id)
                    })
                    .count()
                    == 1,
            )?;
        }
    }
    Ok(Service {
        endpoint,
        enrollment,
        catalog,
        read,
        recovery,
        writer: None,
        puts,
        funded,
    })
}

pub(super) fn load_recipient(
    r: &mut l::Cursor<'_>,
    pair: &w::Pair,
    domain: usize,
    m: &Metrics,
) -> Result<delivery::DeliveryService> {
    let endpoint = r.path()?;
    let catalog = load_catalog(r, pair, domain, m)?;
    let pin = catalog.pin();
    let put = p::Capability::parse_for_capacity(r.take(p::CAP_LEN)?, pin, m, pair.capacity)?;
    let stage = a::Permission::verify(r.take(a::PERMISSION_LEN)?, pin, m)?;
    let sponsor = a::Permission::verify(r.take(a::PERMISSION_LEN)?, pin, m)?;
    let maximum = l::delivery_object_allowance(&endpoint);
    l::need(
        put.grant().namespace == *catalog.namespace()
            && put.grant().right == 1
            && put.grant().max_objects == maximum
            && put.grant().max_bytes == u64::from(maximum) * 65536
            && put.grant().generation == catalog.generation(),
    )?;
    for permission in [&stage, &sponsor] {
        let f = permission.fields();
        l::need(
            f.namespace == *catalog.namespace()
                && f.account == *catalog.account()
                && f.policy == *catalog.policy()
                && f.stage == put.grant().id
                && f.generation == put.grant().generation,
        )?;
    }
    l::need(
        stage.fields().right == 1
            && stage.fields().grant == put.grant().id
            && sponsor.fields().right == 2,
    )?;
    Ok(delivery::DeliveryService {
        endpoint,
        catalog,
        put,
        stage,
        sponsor,
    })
}

// The caller has already authenticated the original kit binding, both signed
// pairs/credential sets and worker pin. This retains only their exact public
// context/wallet160 DATA, never a signer, writer permit or prepared candidate.
fn retain_original_context(path: &Path, original: &[u8; 160]) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => l::need(l::read(path, 160)?.as_slice() == original),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => l::write(path, original),
        Err(_) => Err(Error::StorageUnavailable),
    }
}

/// S23 callers supply only bytes opened by the original owner carrier worker.
/// This decoder still independently verifies every original service credential.
pub(super) fn load_original_bytes(
    raw: &[u8],
    root: &Path,
    backend: PathBuf,
    clock: PathBuf,
    worker: &Path,
    worker_hash: p::Id,
    existing: bool,
) -> Result<Driver> {
    l::need(current_local_path(root) && current_local_path(&backend))?;
    l::need(raw.len() <= 16 * 1024)?;
    pndr_mailbox::private_root(root)?;
    l::need(
        existing
            || std::fs::read_dir(root)
                .map_err(|_| Error::StorageUnavailable)?
                .next()
                .is_none(),
    )?;
    let binding = p::hash(raw, &Metrics::default());
    let binding_path = root.join("original-kit-binding");
    if existing {
        l::need(l::read(&binding_path, 32)?.as_slice() == binding)?;
    } else {
        l::write(&binding_path, &binding)?;
    }
    let mut r = l::Cursor::new(raw);
    r.tag(KIT)?;
    let pair = checked(w::Pair::parse_for_capacity(
        r.blob(4096)?,
        current_local::capacity(root),
    ))?;
    let recipient_pair = checked(w::Pair::parse_for_capacity(r.blob(4096)?, pair.capacity))?;
    l::need(
        pair.original[..128] == recipient_pair.original[..128]
            && (pair.original != recipient_pair.original || current_local_path(root)),
    )?;
    let m = Metrics::default();
    let mut services = Vec::new();
    let mut recipients = Vec::new();
    let mut domains = [[0; 32]; 2];
    for domain in 0..2 {
        domains[domain] = r.array()?;
        services.push(load_sender(&mut r, &pair, domain, &m).inspect_err(|error| {
            if current_local_path(root) {
                eprintln!(
                    "S26_ORIGINAL_KIT_FAIL role=sender domain={domain} class={}",
                    *error as u8
                );
            }
        })?);
        recipients.push(
            load_recipient(&mut r, &recipient_pair, domain, &m).inspect_err(|error| {
                if current_local_path(root) {
                    eprintln!(
                        "S26_ORIGINAL_KIT_FAIL role=recipient domain={domain} class={}",
                        *error as u8
                    );
                }
            })?,
        );
    }
    r.end()?;
    l::need(domains[0] != domains[1] && immutable_executable_hash(worker)? == worker_hash)?;
    let original = root.join("original");
    // Initial S19 provisioning may point directly to alice-original rather
    // than retaining root/original. Same-root reopen may fill that absent DATA
    // leaf only after all original authentication above; an existing leaf must
    // still match exactly and is never replaced.
    retain_original_context(&original, &pair.original)?;
    let sender = coordinator(
        pair,
        services.try_into().map_err(|_| Error::Invalid)?,
        root.join("send"),
        original,
        clock.clone(),
    );
    sender.private_dir(&sender.work)?;
    let recipient = RecipientDelivery::from_recovery(
        recipient_pair,
        recipients.try_into().map_err(|_| Error::Invalid)?,
        root.join("recv"),
        clock,
        existing,
    )?;
    let owner_worker = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(worker)
        .map_err(|_| Error::Denied)?;
    Ok(Driver {
        replacement: None,
        sender,
        recipient,
        own_receive: None,
        routes: Default::default(),
        route_sender_uploads: Default::default(),
        route_sender_key: None,
        aggregate_routes: Default::default(),
        active_route: None,
        delivery_command: None,
        domains,
        children: vec![],
        child_receipt_root: root.to_path_buf(),
        upload: None,
        draft: None,
        owner_backend: backend,
        owner_worker,
        restored_s02: false,
        publication_serial: 0,
        native_upload: std::array::from_fn(|_| empty_upload()),
        native_copies: vec![],
        coverage_cache: CoverageCache::default(),
        startup_pending: None,
        evidence_fault: controls::EvidenceFault::None,
        same_failure_domain: false,
        lose_escape_ack: false,
        omit_reply: false,
        upload_domains: 3,
        skip_upload: None,
    })
}

fn empty_upload() -> Upload {
    Upload {
        members: vec![],
        sets: vec![],
        receipts: vec![],
    }
}

pub(super) fn discovered_upload(
    prefix: &c::VerifiedCatalogPrefix,
    pin: &p::Pin,
    now: u64,
) -> Result<Upload> {
    let mut upload = empty_upload();
    upload
        .members
        .extend(prefix.objects().iter().map(a::Association::from_receipt));
    for protected in prefix.retained_sets() {
        protected.current_at(now)?;
        let fields = protected.fields();
        let mut reference = [0; 64];
        reference[..32].copy_from_slice(&fields.original_grant);
        reference[32..].copy_from_slice(&fields.original_request);
        upload.sets.push(reference);
        upload
            .receipts
            .push((fields.expected_body(pin)?, protected.bytes().to_vec()));
    }
    Ok(upload)
}

#[derive(Clone)]
pub(super) struct StartupPendingNative {
    pub(super) serial: u64,
    pub(super) reconciled: bool,
    // Derived only from the exact three-file I5 pre-seal phase at startup.
    unsealed: bool,
    // None is an exact pre-statement DATA binding, never a protected or
    // committed obligation. NAM staging and I5 history have separate guards.
    statement: Option<w::Statement>,
    binding: w::NativeBinding,
    descriptor: Vec<u8>,
    // Exact sealed DATA seen before a statement existed. It is owner-opened
    // separately, never converted into a statement or provider obligation.
    pre_statement: Option<PreStatementData>,
    intent: Vec<u8>,
    control: p::Id,
}
impl StartupPendingNative {
    pub(super) fn permits_s12_pending_discovery(
        &self,
        op: u8,
        body: &[u8],
        work: &Path,
        capacity: w::Capacity,
    ) -> bool {
        op == 32 && body.is_empty() && self.is_s12_fenced_pre_statement_history(work, capacity)
    }
    pub(super) fn is_s12_fenced_pre_statement_history(
        &self,
        work: &Path,
        capacity: w::Capacity,
    ) -> bool {
        (s12_same_pair_work(work) || s08_sender(work))
            && capacity == w::Capacity::DposI5LocalV1
            && self.serial > 1
            && self.serial <= w::S28Local::MAX_PUBLICATIONS as u64
            && !self.unsealed
            && !self.reconciled
            && self.statement.is_none()
            && (self.binding.command_kind == 2
                || s08_sender(work) && self.binding.command_kind == 1)
            && self.binding.parent != [0; 32]
            && self.binding.head != self.binding.parent
            && self.intent.is_empty()
            && self.control == [0; 32]
            && self.pre_statement.as_ref().is_some_and(|data| {
                data.stage == PreStatementStage::ParentBound && data.preflight.is_none()
            })
    }
    fn is_i5_sealed_private(&self, work: &Path, capacity: w::Capacity) -> bool {
        capacity == w::Capacity::DposI5LocalV1
            && sealed_private_restart_work(work)
            && self.serial > 1
            && self.serial <= w::S28Local::MAX_PUBLICATIONS as u64
            && !self.unsealed
            && !self.reconciled
            && self.statement.as_ref().is_some_and(|statement| {
                statement.capacity == capacity
                    && statement.kind == w::PUBLISH
                    && statement.native == self.binding
                    && self.binding.command_kind == 1
            })
    }

    pub(super) fn is_i5_bare_history(&self, work: &Path, capacity: w::Capacity) -> bool {
        capacity == w::Capacity::DposI5LocalV1
            && work == Path::new(l::PRIVATE_DPOS_I5).join("r/send")
            && self.serial == 15
            && !self.unsealed
            && self.statement.is_none()
            && self.binding.command_kind == 2
            && self.binding.parent != [0; 32]
            && self.binding.head != self.binding.parent
            && self.intent.is_empty()
            && self.control == [0; 32]
    }

    pub(super) fn is_i5_unsealed_history(&self, work: &Path, capacity: w::Capacity) -> bool {
        capacity == w::Capacity::DposI5LocalV1
            && work == Path::new(l::PRIVATE_DPOS_I5).join("r/send")
            && self.serial > 1
            && self.unsealed
            && self.serial <= w::S28Local::MAX_PUBLICATIONS as u64
            && self.statement.is_none()
            && self.binding.command_kind == 2
            && self.binding.parent != [0; 32]
            && self.binding.head != self.binding.parent
            && self.intent.is_empty()
            && self.control == [0; 32]
    }

    fn check_i5_unsealed_parent(
        &self,
        work: &Path,
        pair: &w::Pair,
        current: &v::Transaction,
    ) -> Result<()> {
        l::need(self.is_i5_unsealed_history(work, pair.capacity) && current.records.len() == 5)?;
        let proof = certificate(pair, current)?;
        l::need(i5_unsealed_parent_matches(
            &self.binding,
            proof.statement(),
            checked(pair.identity())?,
        ))
    }

    fn check_i5_bare_parent(
        &self,
        work: &Path,
        pair: &w::Pair,
        current: &v::Transaction,
    ) -> Result<w::Committed> {
        l::need(self.is_i5_bare_history(work, pair.capacity) && current.records.len() == 5)?;
        let proof = certificate(pair, current)?;
        let parent = proof.statement();
        l::need(
            parent.kind == w::FENCE
                && parent.pair == checked(pair.identity())?
                && parent.native.head == self.binding.parent
                && parent.native.parent == self.binding.parent
                && parent.native.public_record != self.binding.public_record
                && parent.native.private_manifest != self.binding.private_manifest,
        )?;
        Ok(proof)
    }

    fn matching<'a>(
        pending: Option<&'a Self>,
        statement: &w::Statement,
        control: &[u8],
        intent: &[u8],
    ) -> Option<&'a Self> {
        pending.filter(|pending| {
            pending.statement.as_ref() == Some(statement)
                && pending.intent == intent
                && pending.control == p::hash(control, &Metrics::default())
        })
    }
    pub(super) fn check_request(&self, body: &[u8]) -> Result<()> {
        let mut r = l::Cursor::new(body);
        l::need(
            checked(w::NativeBinding::parse(r.take(201)?))? == self.binding
                && r.blob(24576)? == self.descriptor,
        )?;
        let length = u64::from_be_bytes(r.array()?);
        l::need(length == self.binding.archive_length && length <= w::S28Local::RAW_ARCHIVE_BYTES)?;
        let archive = r.take(usize::try_from(length).map_err(|_| Error::Invalid)?)?;
        r.end()?;
        l::need(p::hash(archive, &Metrics::default()) == self.binding.archive_digest)?;
        if let Some(prefix) = self
            .pre_statement
            .as_ref()
            .and_then(|data| data.preflight.as_ref())
        {
            // Original op3 may have made legitimate forward progress since
            // startup. Preserve every observed pre-reserve value even then;
            // normal publication guards own any later statement/effect files.
            startup_pending_stage("PRE_RESERVE_REQUEST_VALUES", || prefix.check_values())?;
        }
        Ok(())
    }
    fn authenticate_retained_material(&self, driver: &mut Driver) -> Result<()> {
        let statement = self.statement.as_ref().ok_or(Error::Denied)?;
        let dir = driver.sender.work.join(format!("native-{}", self.serial));
        // These helpers must find every original receipt/time/ID and open the
        // exact retained ciphertext. They cannot regenerate missing material.
        for name in ["capsule", "stream", "control", "writer-0", "writer-1"] {
            l::need(dir.join(name).is_file())?;
        }
        driver.retain_native_writer(&dir).inspect_err(|error| {
            eprintln!(
                "S28_STARTUP_PENDING_FAIL stage=WRITER serial={} class={}",
                self.serial, *error as u8
            );
        })?;
        for service in &driver.sender.services {
            let writer = service.writer.as_ref().ok_or(Error::Denied)?.fields();
            l::need(
                writer.generation == statement.generation && writer.session == statement.session,
            )?;
        }
        let uploads = driver.native_upload.clone();
        let copies = driver.native_copies.clone();
        let result = driver.hydrate_native_publication(&dir, statement);
        // Authenticated pending physical obligations remain in upload/catalog,
        // but are never advertised as a completed native publication.
        driver.native_upload = uploads;
        driver.native_copies = copies;
        result
    }
    fn check_uncommitted_parent(
        &self,
        work: &Path,
        pair: &w::Pair,
        current: &v::Transaction,
    ) -> Result<()> {
        certificate(pair, current)?;
        let pair_id = checked(pair.identity())?;
        let Some(statement) = self.statement.as_ref() else {
            return l::need(
                pre_statement_sender(work, &self.binding)
                    && (!b04_healthy_recipient_work(work)
                        || self
                            .pre_statement
                            .as_ref()
                            .is_some_and(|data| data.stage == PreStatementStage::Bare))
                    && pre_statement_parent_matches(
                        work,
                        &self.binding,
                        &current.statement,
                        pair_id,
                    ),
            );
        };
        let matches = (if self.binding.command_kind == 1 {
            current_nam_sender(work)
                && (pending_parent_matches(statement, &self.binding, &current.statement, pair_id)
                    || s08_private_statement_parent_matches(
                        work,
                        statement,
                        &self.binding,
                        &current.statement,
                        pair_id,
                    ))
                && statement.native.head != statement.native.parent
        } else {
            nam_history_pending_parent_matches(
                work,
                statement,
                &self.binding,
                &current.statement,
                pair_id,
            )
        }) || (self.is_i5_sealed_private(work, pair.capacity)
            && current.records.len() == 5
            && i5_sealed_pending_parent_matches(
                work,
                statement,
                &self.binding,
                &current.statement,
                pair_id,
            ));
        l::need(matches)
    }
    fn check_uncommitted_serial(&self, completed_serial: u64) -> Result<()> {
        l::need(completed_serial > 0 && completed_serial.checked_add(1) == Some(self.serial))
    }
    fn authenticate_uncommitted_data(
        &self,
        driver: &mut Driver,
        current: &v::Transaction,
    ) -> Result<()> {
        let statement = self.statement.as_ref().ok_or(Error::Denied)?;
        let dir = driver.sender.work.join(format!("native-{}", self.serial));
        l::need(
            l::read(&dir.join("parent-committed"), statement.capacity.max_body())?.as_slice()
                == current.encode()?,
        )?;
        let descriptor = l::read(&dir.join("descriptor"), 24576)?;
        let archive = l::read(
            &dir.join("archive"),
            current_local::raw_limit(statement.capacity),
        )?;
        l::need(
            descriptor.as_slice() == self.descriptor
                && archive.len() as u64 == self.binding.archive_length
                && p::hash(&archive, &driver.sender.m) == self.binding.archive_digest,
        )?;
        // Read all original sealed bytes and identities before helpers that can
        // allocate them for a fresh request. Admission times/tickets need not
        // exist before the first reserve and are not created during discovery.
        let capsule = l::read(&dir.join("capsule"), 65536)?;
        let stream = l::read(
            &dir.join("stream"),
            current_local::sealed_limit(statement.capacity),
        )?;
        let control = l::read(
            &dir.join("control"),
            control_bytes(statement.capacity) as usize,
        )?;
        l::need(p::hash(&control, &driver.sender.m) == self.control)?;
        let mut blobs = vec![capsule.as_slice()];
        blobs.extend(stream.chunks(current_local::chunk_bytes(statement.capacity)));
        for domain in 0..2 {
            l::read(&dir.join(format!("writer-{domain}")), j::CAP_LEN12)?;
            for ordinal in (0..blobs.len()).chain(std::iter::once(127)) {
                let request = l::read(&dir.join(format!("request-{domain}-{ordinal:02}")), 32)?;
                l::need(request.len() == 32 && request.as_slice() != [0; 32])?;
            }
            for batch in (0..blobs.len().div_ceil(8)).chain(std::iter::once(127)) {
                let request = l::read(&dir.join(format!("set-{domain}-{batch}")), 32)?;
                l::need(request.len() == 32 && request.as_slice() != [0; 32])?;
            }
            let raw_slot = l::read(&dir.join(format!("archive-slot-{domain}")), 1)?;
            let slot = usize::from(*raw_slot.first().ok_or(Error::Denied)?);
            l::need(slot < 2 && driver.sender.services[domain].puts.len() == 3)?;
            let mut members = current.statement.closure[domain].members.clone();
            let mut sets = current.statement.closure[domain].sets.clone();
            for (ordinal, bytes) in blobs.iter().enumerate() {
                members.push(encode_association(
                    &driver.planned_native_member(&dir, domain, ordinal, slot, bytes)?,
                ));
            }
            let root = members[current.statement.closure[domain].members.len()];
            let intent =
                encode_association(&driver.planned_native_member(&dir, domain, 127, 2, &control)?);
            members.push(intent);
            for (batch, chunk) in blobs.chunks(8).enumerate().chain(std::iter::once((
                127,
                std::slice::from_ref(&control.as_slice()),
            ))) {
                let (grant, request, _) = driver.sender.proposed_set(
                    &dir,
                    domain,
                    batch,
                    if batch == 127 { 2 } else { slot },
                    chunk.iter().map(|bytes| bytes.len() as u32).collect(),
                )?;
                let mut reference = [0; 64];
                reference[..32].copy_from_slice(&grant);
                reference[32..].copy_from_slice(&request);
                sets.push(reference);
            }
            l::need(
                statement.intents[domain] == intent
                    && statement.closure[domain]
                        == w::Closure {
                            root,
                            members,
                            sets,
                        },
            )?;
        }
        driver.retain_native_writer(&dir)?;
        for service in &driver.sender.services {
            let writer = service.writer.as_ref().ok_or(Error::Denied)?.fields();
            l::need(
                writer.generation == statement.generation && writer.session == statement.session,
            )?;
        }
        let intent = checked(w::Intent::parse_for_capacity(
            &self.intent,
            statement.capacity,
        ))?;
        l::need(checked(intent.finish(statement.intents))? == *statement)?;
        driver.prepare_native_archive(&dir, &descriptor, &archive)?;
        driver.prepare_native_control(&dir, &self.intent)
    }
}

fn pending_control_reference(expected: &a::Association, actual: &a::Association) -> bool {
    actual.digest == expected.digest
        || actual.object == expected.object
        || actual.request == expected.request
}

fn no_retained_transaction(transactions: [Result<v::Transaction>; 2]) -> Result<bool> {
    let mut absent = true;
    for transaction in transactions {
        match transaction {
            // GET absence is unsigned. It only permits retaining quarantined
            // DATA; it supplies no permission to PREPARE or COMMIT.
            Err(Error::MissingObject) => (),
            Ok(_) => absent = false,
            Err(error) => return Err(error),
        }
    }
    Ok(absent)
}

fn check_uncommitted_control(
    expected: &a::Association,
    control: &[u8],
    receipts: &[p::Receipt],
    fetched: &[Vec<u8>],
    retained_receipt: Option<&[u8]>,
) -> Result<bool> {
    l::need(
        receipts.len() == fetched.len()
            && expected.length as usize == control.len()
            && expected.digest == p::hash(control, &Metrics::default()),
    )?;
    let mut observed = None;
    for (receipt, bytes) in receipts.iter().zip(fetched) {
        let actual = a::Association::from_receipt(receipt);
        if pending_control_reference(expected, &actual) {
            l::need(observed.is_none() && actual == *expected && bytes == control)?;
            observed = Some(receipt);
        }
    }
    if let Some(retained) = retained_receipt {
        // Equality to the fresh verified receipt authenticates the original
        // bytes too. A local receipt with no catalog object is evidence loss.
        l::need(observed.is_some_and(|receipt| receipt.bytes() == retained))?;
    }
    Ok(observed.is_some())
}
fn check_uncommitted_control_protection(
    expected: &a::Association,
    visible: bool,
    reference: &[u8; 64],
    retained: &[u8],
    sets: &[a::Protected],
) -> Result<()> {
    l::need(
        visible
            && sets.iter().any(|set| {
                set.fields().original_grant.as_slice() == &reference[..32]
                    && set.fields().original_request.as_slice() == &reference[32..]
                    && set.fields().members == [expected.clone()]
                    && set.bytes() == retained
            }),
    )
}
fn pending_parent_matches(
    statement: &w::Statement,
    binding: &w::NativeBinding,
    parent: &w::Statement,
    pair: p::Id,
) -> bool {
    statement.capacity == w::Capacity::S28LocalV1
        && private_pending_parent_matches(statement, binding, parent, pair)
}
fn sealed_private_restart_work(work: &Path) -> bool {
    // Scope DATA only. The signed parent/FENCE, original successor writers and
    // exact retained publication material still authenticate every restart.
    [
        Path::new(l::PRIVATE_DPOS_I5).join("r/send"),
        Path::new(l::PRIVATE_DPOS_S06_PREFLIGHT).join("q/send"),
        Path::new(l::PRIVATE_DPOS_S06).join("q/send"),
    ]
    .iter()
    .any(|selected| work.as_os_str() == selected.as_os_str())
}
fn i5_sealed_pending_parent_matches(
    work: &Path,
    statement: &w::Statement,
    binding: &w::NativeBinding,
    parent: &w::Statement,
    pair: p::Id,
) -> bool {
    statement.capacity == w::Capacity::DposI5LocalV1
        && sealed_private_restart_work(work)
        && private_pending_parent_matches(statement, binding, parent, pair)
}
fn private_pending_parent_matches(
    statement: &w::Statement,
    binding: &w::NativeBinding,
    parent: &w::Statement,
    pair: p::Id,
) -> bool {
    parent.capacity == statement.capacity
        && statement.kind == w::PUBLISH
        && parent.kind == w::PUBLISH
        && statement.native.command_kind == 1
        && statement.native == *binding
        && statement.pair == pair
        && parent.pair == pair
        && statement.native.parent == parent.native.head
        && statement.native.head != statement.native.parent
        && statement.generation == parent.generation
        && statement.session == parent.session
        && statement.native.public_record == parent.native.public_record
        && statement.native.private_manifest != parent.native.private_manifest
}
fn current_nam_sender(work: &Path) -> bool {
    l::current_local_root(work).is_some_and(|root| {
        (l::is_current_nam_root(&root)
            || l::is_dpos_s06_root(&root)
            || l::is_swaps_local_root(&root))
            && l::current_owner_names(&root)
                .iter()
                .any(|owner| work == root.join(owner).join("send"))
    }) || s08_sender(work)
        || b06_same_pair_work(work)
        || l::current_local_root(work)
            .is_some_and(|root| l::is_dpos_b04_root(&root) && work == root.join("q/send"))
}
fn pre_statement_sender(work: &Path, binding: &w::NativeBinding) -> bool {
    current_nam_sender(work) || (binding.command_kind == 2 && publication::gui_s25_q_sender(work))
}
// Exact protected DPoS original-owner service staging only. Original enrollments, complete
// signed ancestry and retained successor credentials still authorize the join.
fn b06_same_pair_work(work: &Path) -> bool {
    l::current_local_root(work).is_some_and(|root| {
        (l::is_dpos_b04_root(&root) || l::is_dpos_b06_root(&root) || l::is_dpos_s02_root(&root))
            && work.as_os_str() == root.join("p/send").as_os_str()
    })
}
fn s08_sender(work: &Path) -> bool {
    l::current_local_root(work).is_some_and(|root| {
        (l::is_wallet_s08_root(&root) || l::is_wallet_w06_s09_root(&root))
            && work == root.join("p/send")
    })
}
fn s09_sender(work: &Path) -> bool {
    l::current_local_root(work)
        .is_some_and(|root| l::is_wallet_w06_s09_root(&root) && work == root.join("p/send"))
}
fn w03_imported_sender(work: &Path) -> bool {
    pndr_mailbox::pndr_s28_grant::WALLET_W03_S07_ROOTS
        .into_iter()
        .any(|root| {
            ["p/send", "q/send"]
                .into_iter()
                .any(|role| work.as_os_str() == Path::new(root).join(role).as_os_str())
        })
}
fn s12_same_pair_work(work: &Path) -> bool {
    w03_imported_sender(work)
        || b06_same_pair_work(work)
        || publication::gui_s25_q_sender(work)
        || l::current_local_root(work).is_some_and(|root| {
            l::is_bob_same_pair_recovery_root(&root)
                && work.as_os_str() == root.join("q/send").as_os_str()
        })
}
pub(super) fn b04_healthy_recipient_work(work: &Path) -> bool {
    l::current_local_root(work).is_some_and(|root| {
        l::is_dpos_b04_root(&root) && work.as_os_str() == root.join("q/send").as_os_str()
    })
}
fn b04_healthy_history_parent_matches(
    work: &Path,
    binding: &w::NativeBinding,
    parent: &w::Statement,
    pair: p::Id,
) -> bool {
    b04_healthy_recipient_work(work)
        && parent.capacity == w::Capacity::DposI5LocalV1
        && parent.kind == w::PUBLISH
        && parent.pair == pair
        && binding.command_kind == 2
        && binding.parent == parent.native.head
        && binding.head != binding.parent
        && binding.public_record != parent.native.public_record
        && binding.private_manifest != parent.native.private_manifest
}
fn s12_history_parent_matches(
    work: &Path,
    binding: &w::NativeBinding,
    parent: &w::Statement,
    pair: p::Id,
) -> bool {
    (s12_same_pair_work(work) || s08_sender(work))
        && parent.capacity == w::Capacity::DposI5LocalV1
        && matches!(parent.kind, w::PUBLISH | w::FENCE)
        && parent.pair == pair
        && binding.command_kind == 2
        && binding.parent == parent.native.head
        && binding.head != binding.parent
        && binding.public_record != parent.native.public_record
        && binding.private_manifest != parent.native.private_manifest
        && (parent.kind != w::FENCE || parent.native.parent == parent.native.head)
}
fn s08_private_parent_matches(
    work: &Path,
    binding: &w::NativeBinding,
    parent: &w::Statement,
    pair: p::Id,
) -> bool {
    s08_sender(work)
        && parent.capacity == w::Capacity::DposI5LocalV1
        && matches!(parent.kind, w::PUBLISH | w::FENCE)
        && parent.pair == pair
        && binding.command_kind == 1
        && binding.parent == parent.native.head
        && binding.head != binding.parent
        && binding.public_record == parent.native.public_record
        && binding.private_manifest != parent.native.private_manifest
        && (parent.kind != w::FENCE || parent.native.parent == parent.native.head)
}
fn s08_private_statement_parent_matches(
    work: &Path,
    statement: &w::Statement,
    binding: &w::NativeBinding,
    parent: &w::Statement,
    pair: p::Id,
) -> bool {
    s08_private_parent_matches(work, binding, parent, pair)
        && statement.capacity == parent.capacity
        && statement.pair == pair
        && statement.kind == w::PUBLISH
        && statement.native == *binding
        && (if parent.kind == w::FENCE {
            parent.generation.checked_add(1) == Some(statement.generation)
                && parent.next_session == statement.session
        } else {
            parent.generation == statement.generation && parent.session == statement.session
        })
}
fn pre_statement_parent_matches(
    work: &Path,
    binding: &w::NativeBinding,
    parent: &w::Statement,
    pair: p::Id,
) -> bool {
    bare_pending_parent_matches(binding, parent, pair)
        || s12_history_parent_matches(work, binding, parent, pair)
        || s08_private_parent_matches(work, binding, parent, pair)
        || b04_healthy_history_parent_matches(work, binding, parent, pair)
}
// A NAM history candidate may be retained as quarantined DATA on same-owner
// startup. This does not authorize its public change: discovery can finish an
// existing signed COMMIT, but an undecided candidate waits for the original
// owner's exact request after genuine history replay through its retained WAL.
fn nam_history_pending_parent_matches(
    work: &Path,
    statement: &w::Statement,
    binding: &w::NativeBinding,
    parent: &w::Statement,
    pair: p::Id,
) -> bool {
    l::current_local_root(work).is_some_and(|root| {
        l::is_current_local_owner_root(&root)
            && statement.capacity == current_local::capacity(&root)
            && l::current_owner_names(&root)
                .iter()
                .any(|owner| work == root.join(owner).join("send"))
    }) && parent.capacity == statement.capacity
        && statement.kind == w::PUBLISH
        && (parent.kind == w::PUBLISH
            || (s12_same_pair_work(work) || s08_sender(work)) && parent.kind == w::FENCE)
        && statement.native.command_kind == 2
        && statement.native == *binding
        && statement.pair == pair
        && parent.pair == pair
        && statement.native.parent == parent.native.head
        && statement.native.head != statement.native.parent
        && (if parent.kind == w::FENCE {
            parent.generation.checked_add(1) == Some(statement.generation)
                && statement.session == parent.next_session
        } else {
            statement.generation == parent.generation && statement.session == parent.session
        })
        && statement.native.public_record != parent.native.public_record
        && statement.native.private_manifest != parent.native.private_manifest
}
fn original_pending_successor_matches(
    pending_serial: u64,
    completed_serial: u64,
    statement: &w::Statement,
    binding: &w::NativeBinding,
    parent: &w::Statement,
    pair: p::Id,
) -> bool {
    completed_serial > 0
        && completed_serial.checked_add(1) == Some(pending_serial)
        && pending_parent_matches(statement, binding, parent, pair)
}
fn bare_pending_parent_matches(
    binding: &w::NativeBinding,
    parent: &w::Statement,
    pair: p::Id,
) -> bool {
    parent.capacity == w::Capacity::S28LocalV1
        && parent.kind == w::PUBLISH
        && parent.pair == pair
        && binding.command_kind == 1
        && binding.parent == parent.native.head
        && binding.head != binding.parent
        && binding.public_record == parent.native.public_record
        && binding.private_manifest != parent.native.private_manifest
}
fn bare_pending_entry_allowed(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .is_some_and(|name| ["native-binding", "descriptor", "archive"].contains(&name))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PreStatementStage {
    Bare,
    Writers(usize),
    Sealed,
    Opened,
    ParentBound,
    Preflight { blobs: usize, entries: usize },
}

#[derive(Clone, PartialEq, Eq)]
struct PreStatementData {
    stage: PreStatementStage,
    sealed: Option<[p::Id; 2]>,
    preflight: Option<PreflightPrefix>,
}

fn startup_pending_stage<T>(name: &'static str, action: impl FnOnce() -> Result<T>) -> Result<T> {
    action().inspect_err(|error| {
        eprintln!(
            "S28_STARTUP_PENDING_FAIL stage={name} class={}",
            *error as u8
        );
    })
}

#[derive(Clone, Copy)]
enum PreflightEntry {
    Slot(usize),
    Set(usize, usize),
    Request(usize, usize),
}
impl PreflightEntry {
    fn name(self) -> String {
        match self {
            Self::Slot(domain) => format!("archive-slot-{domain}"),
            Self::Set(domain, batch) => format!("set-{domain}-{batch}"),
            Self::Request(domain, ordinal) => format!("request-{domain}-{ordinal:02}"),
        }
    }
}
fn preflight_entries(blobs: usize) -> Result<Vec<PreflightEntry>> {
    let maximum = 1 + current_local::sealed_limit(w::Capacity::S28LocalV1)
        .div_ceil(current_local::chunk_bytes(w::Capacity::S28LocalV1));
    l::need((2..=maximum).contains(&blobs))?;
    let mut entries = Vec::new();
    // Exact native_publish_selected order. These are only local prospective
    // identities; intent/control creation and every reserve follow both domains.
    for domain in 0..2 {
        entries.push(PreflightEntry::Slot(domain));
        for batch in 0..blobs.div_ceil(8) {
            entries.push(PreflightEntry::Set(domain, batch));
        }
        entries.push(PreflightEntry::Set(domain, 127));
        for ordinal in 0..blobs {
            entries.push(PreflightEntry::Request(domain, ordinal));
        }
        entries.push(PreflightEntry::Request(domain, 127));
    }
    Ok(entries)
}

/// Same-call observation, never a signed historical claim or persisted grant.
#[derive(Clone, PartialEq, Eq)]
struct PreflightPrefix {
    dir: PathBuf,
    blobs: usize,
    entries: usize,
    identity: p::Id,
}
impl PreflightPrefix {
    fn read(dir: &Path, blobs: usize, count: usize) -> Result<Self> {
        let entries = preflight_entries(blobs)?;
        l::need(count > 0 && count <= entries.len())?;
        pndr_mailbox::private_root(dir)?;
        let mut requests = std::array::from_fn::<_, 2, _>(|_| std::collections::BTreeSet::new());
        let mut archive_sets =
            std::array::from_fn::<_, 2, _>(|_| std::collections::BTreeSet::new());
        let mut raw = Zeroizing::new(b"CEC-NAM-PRESTATEMENT-PREFLIGHT-OBSERVATION-v1".to_vec());
        raw.extend((blobs as u64).to_be_bytes());
        raw.extend((count as u64).to_be_bytes());
        for entry in entries.into_iter().take(count) {
            let name = entry.name();
            let value = read_preflight_value(
                dir,
                &name,
                if matches!(entry, PreflightEntry::Slot(_)) {
                    1
                } else {
                    32
                },
            )?;
            match entry {
                PreflightEntry::Slot(_) => l::need(value.len() == 1 && value[0] < 2)?,
                PreflightEntry::Set(domain, batch) => {
                    let id: p::Id = value.as_slice().try_into().map_err(|_| Error::Invalid)?;
                    // Archive batches share one sponsor grant in this namespace.
                    // The control sponsor and the other domain are distinct
                    // operation scopes; their IDs may legitimately coincide.
                    if batch != 127 {
                        l::need(archive_sets[domain].insert(id))?;
                    }
                }
                PreflightEntry::Request(domain, _) => {
                    let id: p::Id = value.as_slice().try_into().map_err(|_| Error::Invalid)?;
                    l::need(requests[domain].insert(id))?;
                }
            }
            // The protocol admits zero object/set IDs. Do not manufacture a
            // stronger global ID rule than the original namespace operations.
            raw.extend((name.len() as u32).to_be_bytes());
            raw.extend(name.as_bytes());
            raw.extend((value.len() as u32).to_be_bytes());
            raw.extend_from_slice(&value);
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            blobs,
            entries: count,
            identity: p::hash(&raw, &Metrics::default()),
        })
    }
    fn check_values(&self) -> Result<()> {
        l::need(Self::read(&self.dir, self.blobs, self.entries)? == *self)
    }
    fn check_staging(&self) -> Result<()> {
        l::need(
            pre_statement_stage(&self.dir)?
                == PreStatementStage::Preflight {
                    blobs: self.blobs,
                    entries: self.entries,
                },
        )?;
        self.check_values()
    }
}

fn read_preflight_value(dir: &Path, name: &str, length: usize) -> Result<Zeroizing<Vec<u8>>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    pndr_mailbox::private_root(dir)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir.join(name))
        .map_err(|_| Error::StorageUnavailable)?;
    let metadata = file.metadata().map_err(|_| Error::StorageUnavailable)?;
    l::need(
        metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o777 == 0o600
            && metadata.len() == length as u64,
    )?;
    let mut value = Zeroizing::new(Vec::with_capacity(length + 1));
    (&mut file)
        .take(length as u64 + 1)
        .read_to_end(&mut value)
        .map_err(|_| Error::StorageUnavailable)?;
    l::need(value.len() == length)?;
    Ok(value)
}

fn pre_statement_stage(dir: &Path) -> Result<PreStatementStage> {
    let maximum_blobs = 1 + current_local::sealed_limit(w::Capacity::S28LocalV1)
        .div_ceil(current_local::chunk_bytes(w::Capacity::S28LocalV1));
    let maximum_names = 18 + preflight_entries(maximum_blobs)?.len();
    let mut names = std::collections::BTreeSet::new();
    for entry in std::fs::read_dir(dir).map_err(|_| Error::StorageUnavailable)? {
        let entry = entry.map_err(|_| Error::StorageUnavailable)?;
        l::need(
            names.len() < maximum_names
                && entry
                    .file_type()
                    .map_err(|_| Error::StorageUnavailable)?
                    .is_file(),
        )?;
        names.insert(entry.file_name().into_string().map_err(|_| Error::Denied)?);
    }
    if names.len() == 3
        && names
            .iter()
            .all(|name| bare_pending_entry_allowed(std::ffi::OsStr::new(name)))
    {
        return Ok(PreStatementStage::Bare);
    }
    // These are exact resumable boundaries in native_publish_selected, not an
    // allowlist whose arbitrary subsets could hide an interrupted owner job.
    let mut expected = ["native-binding", "descriptor", "archive"]
        .map(str::to_owned)
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();
    for domain in 0..2 {
        expected.insert(format!("writer-{domain}"));
        if names == expected {
            return Ok(PreStatementStage::Writers(domain + 1));
        }
    }
    for name in [
        "capsule",
        "stream",
        "owner-2.request",
        "owner-2.exit",
        "owner-2.stdout",
        "owner-2.stderr",
    ] {
        expected.insert(name.to_owned());
    }
    if names == expected {
        return Ok(PreStatementStage::Sealed);
    }
    for name in [
        "restored-archive",
        "restored-descriptor",
        "owner-3.request",
        "owner-3.exit",
        "owner-3.stdout",
        "owner-3.stderr",
    ] {
        expected.insert(name.to_owned());
    }
    if names == expected {
        return Ok(PreStatementStage::Opened);
    }
    expected.insert("parent-committed".to_owned());
    if names == expected {
        return Ok(PreStatementStage::ParentBound);
    }
    l::need(expected.is_subset(&names))?;
    let stream =
        std::fs::symlink_metadata(dir.join("stream")).map_err(|_| Error::StorageUnavailable)?;
    let length = usize::try_from(stream.len()).map_err(|_| Error::Invalid)?;
    l::need(
        stream.is_file()
            && length > 0
            && length <= current_local::sealed_limit(w::Capacity::S28LocalV1),
    )?;
    let blobs = 1 + length.div_ceil(current_local::chunk_bytes(w::Capacity::S28LocalV1));
    for (index, entry) in preflight_entries(blobs)?.into_iter().enumerate() {
        expected.insert(entry.name());
        if names == expected {
            return Ok(PreStatementStage::Preflight {
                blobs,
                entries: index + 1,
            });
        }
    }
    Err(Error::Invalid)
}

fn check_pre_statement_scope(work: &Path, serial: u64) -> Result<()> {
    l::need((current_nam_sender(work) || publication::gui_s25_q_sender(work)) && serial > 1)
}

fn check_staging_writer(
    raw: &[u8],
    enrollment: &j::Enrollment,
    parent: &w::Statement,
    metrics: &Metrics,
) -> Result<()> {
    let writer = j::Capability12::parse(raw, &enrollment.pin, metrics)?;
    let fields = writer.fields();
    l::need(
        matches!(parent.kind, w::PUBLISH | w::FENCE)
            && *fields
                == cap_fields(
                    enrollment,
                    j::WRITER,
                    if parent.kind == w::FENCE {
                        parent.generation.checked_add(1).ok_or(Error::Invalid)?
                    } else {
                        parent.generation
                    },
                    if parent.kind == w::FENCE {
                        parent.next_session
                    } else {
                        parent.session
                    },
                    fields.grant,
                ),
    )
}

fn staging_owner_request(
    capacity: w::Capacity,
    role: u8,
    factors: [&Path; 2],
    root: &Path,
    paths: &[&Path],
) -> Result<Vec<u8>> {
    let mut plan = if capacity == w::Capacity::DposI5LocalV1 {
        b"PNDRS17A\x07"
    } else {
        b"PNDRS17A\x06"
    }
    .to_vec();
    plan.push(role);
    for factor in factors {
        path_blob(&mut plan, factor)?;
    }
    for leaf in [
        "enrollment",
        "original-recovery-kit",
        "sa/config",
        "sb/config",
    ] {
        path_blob(&mut plan, &root.join(leaf))?;
    }
    for path in paths {
        path_blob(&mut plan, path)?;
    }
    Ok(plan)
}

fn s18_rebound_staging_request(
    work: &Path,
    capacity: w::Capacity,
    role: u8,
    current_factors: [&Path; 2],
    paths: &[&Path],
    retained: &[u8],
    mut read: impl FnMut(&Path, usize) -> Result<Zeroizing<Vec<u8>>>,
) -> Result<[PathBuf; 2]> {
    let run = l::current_local_root(work).ok_or(Error::Denied)?;
    l::need(
        l::is_swaps_s18_root(&run)
            && work.as_os_str() == run.join("q/send").as_os_str()
            && capacity == w::Capacity::DposI5LocalV1
            && (2..=5).contains(&role)
            && current_factors[0].as_os_str() == run.join("w/q/original").as_os_str()
            && current_factors[1].as_os_str() == run.join("w/q/recovery-backend").as_os_str(),
    )?;
    let captured = [
        run.join("q/restore-inputs/original"),
        run.join("q/restore-inputs/software-backend"),
    ];
    let request = staging_owner_request(
        capacity,
        role,
        [&captured[0], &captured[1]],
        &run.join("q"),
        paths,
    )?;
    // A retained post-rebind capture names the same original factors through
    // their provider-local tmpfs stage. Only these two path fields may differ;
    // all authority, operation and output bytes remain exactly retained.
    l::need(retained == request)?;
    for ((current, captured), length) in current_factors.into_iter().zip(&captured).zip([160, 234])
    {
        let current = read(current, length)?;
        let captured = read(captured, length)?;
        l::need(current.len() == length && current.as_slice() == captured.as_slice())?;
    }
    Ok(captured)
}

pub(super) fn check_s02_rebound_owner_request(
    driver: &Driver,
    role: u8,
    paths: &[&Path],
    retained: &[u8],
) -> Result<()> {
    l::need(driver.restored_s02)?;
    s02_rebound_owner_request(
        &driver.sender.work,
        driver.sender.pair.capacity,
        role,
        [&driver.sender.original, &driver.owner_backend],
        paths,
        retained,
    )
}

pub(super) fn check_gui_s25_rebound_owner_request(
    driver: &Driver,
    role: u8,
    paths: &[&Path],
    retained: &[u8],
) -> Result<()> {
    let run = l::current_local_root(&driver.sender.work).ok_or(Error::Denied)?;
    let q = run.join("q");
    l::need(
        l::is_wallet_gui_s25_root(&run)
            && driver.sender.work.as_os_str() == q.join("send").as_os_str()
            && driver.sender.pair.capacity == w::Capacity::DposI5LocalV1
            && (2..=5).contains(&role),
    )?;
    let restored = current_local::i5_recovery_inputs(driver)?.ok_or(Error::Denied)?;
    l::need(driver.sender.original == restored[0] && driver.owner_backend == restored[1])?;
    let old = run.join("w/q");
    l::need(
        retained
            == staging_owner_request(
                driver.sender.pair.capacity,
                role,
                [old.join("original"), old.join("recovery-backend")]
                    .each_ref()
                    .map(PathBuf::as_path),
                &q,
                paths,
            )?,
    )
}

fn s02_rebound_owner_request(
    work: &Path,
    capacity: w::Capacity,
    role: u8,
    restored: [&Path; 2],
    paths: &[&Path],
    retained: &[u8],
) -> Result<()> {
    let run = l::current_local_root(work).ok_or(Error::Denied)?;
    let owner = run.join("p");
    let imported = owner.join("restore-inputs");
    l::need(
        l::is_dpos_s02_root(&run)
            && work.as_os_str() == owner.join("send").as_os_str()
            && capacity == w::Capacity::DposI5LocalV1
            && restored[0].as_os_str() == imported.join("original").as_os_str()
            && restored[1].as_os_str() == imported.join("software-backend").as_os_str()
            && (2..=5).contains(&role),
    )?;
    let original = run.join("w/p");
    // The protected restart opens the exact FENCE control with the restored
    // factors before inventory recovery. Only the two original factor paths
    // may differ in its earlier captures. Compare every other byte as saved.
    l::need(
        retained
            == staging_owner_request(
                capacity,
                role,
                [original.join("original"), original.join("recovery-backend")]
                    .each_ref()
                    .map(PathBuf::as_path),
                &owner,
                paths,
            )?,
    )
}

#[test]
fn s02_restored_accepts_only_exact_original_owner_capture() -> Result<()> {
    let scratch = std::env::temp_dir().join(format!("cec-s02-{}", hex_id(&l::random()?)));
    let root = scratch.join(".local/dpos-s02/test");
    std::fs::create_dir_all(&root).map_err(|_| Error::StorageUnavailable)?;
    let owner = root.join("p");
    let work = owner.join("send");
    let input = work.join("fence/control");
    let output = work.join("fence/control-restored");
    let original = root.join("w/p");
    let captured = [original.join("original"), original.join("recovery-backend")];
    let imported = owner.join("restore-inputs");
    let restored = [imported.join("original"), imported.join("software-backend")];
    let files = [input.as_path(), output.as_path()];
    let capacity = w::Capacity::DposI5LocalV1;
    let plan = staging_owner_request(
        capacity,
        5,
        captured.each_ref().map(PathBuf::as_path),
        &owner,
        &files,
    )?;
    let restored = restored.each_ref().map(PathBuf::as_path);
    let check = |role, factors, paths: &[&Path], retained: &[u8]| {
        s02_rebound_owner_request(&work, capacity, role, factors, paths, retained)
    };
    check(5, restored, &files, &plan)?;
    // The adapter never opens either original file or rewrites the saved request.
    assert!(!original.exists());
    assert!(check(4, restored, &files, &plan).is_err());
    assert!(check(5, [restored[1], restored[0]], &files, &plan).is_err());
    assert!(check(5, restored, &[&output, &input], &plan).is_err());
    let mut changed = plan;
    changed.push(0);
    assert!(check(5, restored, &files, &changed).is_err());
    std::fs::remove_dir_all(&scratch).map_err(|_| Error::StorageUnavailable)
}

// invoke_owner may create a missing capture. Discovery only reads the exact
// completed original capture; a fresh owner-open below uses a validation copy.
fn check_staging_owner(driver: &Driver, dir: &Path, role: u8, paths: &[&Path]) -> Result<()> {
    let root = driver.sender.work.parent().ok_or(Error::Denied)?;
    let plan = staging_owner_request(
        driver.sender.pair.capacity,
        role,
        [&driver.sender.original, &driver.owner_backend],
        root,
        paths,
    )?;
    let name = format!("owner-{role}");
    let retained = l::read(&dir.join(format!("{name}.request")), 8192)?;
    if retained.as_slice() != plan && driver.restored_s02 {
        check_s02_rebound_owner_request(driver, role, paths, &retained)?;
    } else if retained.as_slice() != plan
        && l::current_local_root(&driver.sender.work)
            .is_some_and(|root| l::is_wallet_gui_s25_root(&root))
    {
        check_gui_s25_rebound_owner_request(driver, role, paths, &retained)?;
    } else if retained.as_slice() != plan {
        let captured = s18_rebound_staging_request(
            &driver.sender.work,
            driver.sender.pair.capacity,
            role,
            [&driver.sender.original, &driver.owner_backend],
            paths,
            &retained,
            l::read,
        )?;
        // The existing accessor owns the private tmpfs/offline and retained
        // original kit/enrollment checks. A pathname or old success alone is
        // never a replacement factor or a fresh writer authorization.
        let imported = current_local::i5_recovery_inputs(driver)?.ok_or(Error::Denied)?;
        l::need(imported[0] == captured[0] && imported[1] == captured[1])?;
    }
    child_exit_success(&l::read(&dir.join(format!("{name}.exit")), 64)?)?;
    l::need(
        l::read(&dir.join(format!("{name}.stderr")), 4096)?.is_empty()
            && l::read(&dir.join(format!("{name}.stdout")), 4096)?.as_slice()
                == format!("S17_ARCHIVE_OWNER_COMPLETE={role}\n").as_bytes(),
    )
}

fn sealed_data_identity(capsule: &[u8], stream: &[u8], metrics: &Metrics) -> [p::Id; 2] {
    [p::hash(capsule, metrics), p::hash(stream, metrics)]
}

fn retained_pre_statement_seal(
    driver: &Driver,
    serial: u64,
    dir: &Path,
    parent: &w::Statement,
    parent_bytes: &[u8],
    descriptor: &[u8],
    archive: &[u8],
) -> Result<PreStatementData> {
    let stage = startup_pending_stage("PRE_STATEMENT_LAYOUT", || pre_statement_stage(dir))?;
    if stage == PreStatementStage::Bare {
        return Ok(PreStatementData {
            stage,
            sealed: None,
            preflight: None,
        });
    }
    startup_pending_stage("PRE_STATEMENT_SCOPE", || {
        check_pre_statement_scope(&driver.sender.work, serial)
    })?;
    let preflight = match stage {
        PreStatementStage::Preflight { blobs, entries } => {
            Some(startup_pending_stage("PRE_RESERVE_VALUES", || {
                PreflightPrefix::read(dir, blobs, entries)
            })?)
        }
        _ => None,
    };
    let writers = match stage {
        PreStatementStage::Writers(count) => count,
        _ => 2,
    };
    for domain in 0..writers {
        let service = &driver.sender.services[domain];
        let raw = publication::retained_native_writer(&driver.sender, dir, domain)?;
        startup_pending_stage("PRE_STATEMENT_WRITER", || {
            check_staging_writer(&raw, &service.enrollment, parent, &driver.sender.m)
        })?;
        startup_pending_stage("PRE_STATEMENT_WRITER_RETAINED", || {
            l::need(
                (parent.kind == w::FENCE
                    || raw.as_slice()
                        == publication::retained_native_writer(
                            &driver.sender,
                            &driver.sender.work.join(format!("native-{}", serial - 1)),
                            domain,
                        )?
                        .as_slice())
                    && service
                        .writer
                        .as_ref()
                        .is_none_or(|writer| writer.bytes() == raw.as_slice()),
            )
        })?;
    }
    if matches!(stage, PreStatementStage::Writers(_)) {
        return Ok(PreStatementData {
            stage,
            sealed: None,
            preflight: None,
        });
    }
    let (capsule, stream) = startup_pending_stage("PRE_STATEMENT_SEALED_BYTES", || {
        let capsule = l::read(&dir.join("capsule"), 5623)?;
        let stream = l::read(
            &dir.join("stream"),
            current_local::sealed_limit(driver.sender.pair.capacity),
        )?;
        l::need(
            !capsule.is_empty()
                && !stream.is_empty()
                && stream.len() <= driver.native_stream_limit()? as usize,
        )?;
        Ok((capsule, stream))
    })?;
    if let PreStatementStage::Preflight { blobs, .. } = stage {
        startup_pending_stage("PRE_RESERVE_BLOB_COUNT", || {
            l::need(
                blobs
                    == 1 + stream
                        .len()
                        .div_ceil(current_local::chunk_bytes(driver.sender.pair.capacity)),
            )
        })?;
    }
    startup_pending_stage("PRE_STATEMENT_OWNER2", || {
        check_staging_owner(
            driver,
            dir,
            2,
            &[
                &dir.join("descriptor"),
                &dir.join("archive"),
                &dir.join("capsule"),
                &dir.join("stream"),
            ],
        )
    })?;
    if matches!(
        stage,
        PreStatementStage::Opened
            | PreStatementStage::ParentBound
            | PreStatementStage::Preflight { .. }
    ) {
        startup_pending_stage("PRE_STATEMENT_OWNER3", || {
            check_staging_owner(
                driver,
                dir,
                3,
                &[
                    &dir.join("capsule"),
                    &dir.join("stream"),
                    &dir.join("restored-archive"),
                    &dir.join("restored-descriptor"),
                ],
            )
        })?;
        startup_pending_stage("PRE_STATEMENT_OPENED_BYTES", || {
            l::need(
                l::read(
                    &dir.join("restored-archive"),
                    current_local::raw_limit(parent.capacity),
                )?
                .as_slice()
                    == archive
                    && l::read(&dir.join("restored-descriptor"), 24576)?.as_slice() == descriptor,
            )
        })?;
    }
    if matches!(
        stage,
        PreStatementStage::ParentBound | PreStatementStage::Preflight { .. }
    ) {
        startup_pending_stage("PRE_STATEMENT_PARENT_BYTES", || {
            l::need(
                l::read(&dir.join("parent-committed"), parent.capacity.max_body())?.as_slice()
                    == parent_bytes,
            )
        })?;
    }
    if let Some(prefix) = &preflight {
        startup_pending_stage("PRE_RESERVE_RECHECK", || prefix.check_staging())?;
    }
    Ok(PreStatementData {
        stage,
        sealed: Some(sealed_data_identity(&capsule, &stream, &driver.sender.m)),
        preflight,
    })
}
fn i5_unsealed_parent_matches(
    binding: &w::NativeBinding,
    parent: &w::Statement,
    pair: p::Id,
) -> bool {
    parent.capacity == w::Capacity::DposI5LocalV1
        && parent.kind == w::PUBLISH
        && parent.pair == pair
        && binding.command_kind == 2
        && binding.parent == parent.native.head
        && binding.head != binding.parent
        && binding.public_record != parent.native.public_record
        && binding.private_manifest != parent.native.private_manifest
}
fn load_startup_pending(driver: &Driver) -> Result<Option<StartupPendingNative>> {
    startup_pending_stage("LOAD_PENDING", || load_startup_pending_at(driver, false))
}
pub(super) fn require_no_pending_publication(driver: &Driver) -> Result<()> {
    l::need(load_startup_pending(driver)?.is_none())
}
// S08 retains each signed decision under its operation, including its
// authenticated predecessor. A singleton recovery directory cannot name it.
fn s08_retained_fences(
    sender: &Coordinator,
) -> Result<Vec<(PathBuf, v::Transaction, v::Transaction)>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use w::device_fence::DeviceFenceRequest;
    l::need(s08_sender(&sender.work))?;
    let root = l::current_local_root(&sender.work).ok_or(Error::Denied)?;
    let key = device_fence::key(&root)?;
    let mut history = Vec::new();
    let mut count = 0;
    for entry in std::fs::read_dir(&sender.work).map_err(|_| Error::StorageUnavailable)? {
        let directory = entry.map_err(|_| Error::StorageUnavailable)?.path();
        let Some(name) = directory.file_name().and_then(|name| name.to_str()) else {
            return Err(Error::Denied);
        };
        if !name.starts_with("device-fence-") {
            continue;
        }
        count += 1;
        l::need(count <= sender.pair.capacity.max_transactions())?;
        pndr_mailbox::private_root(&directory)?;
        if !directory
            .join("committed")
            .try_exists()
            .map_err(|_| Error::StorageUnavailable)?
        {
            continue;
        }
        let signed = l::read(&directory.join("request"), DeviceFenceRequest::SIGNED_BYTES)?;
        let request = checked(DeviceFenceRequest::authenticate(&signed, key))?;
        l::need(name == format!("device-fence-{}", hex_id(&request.operation)))?;
        let transaction = |name| -> Result<v::Transaction> {
            v::Transaction::parse(
                &l::read(&directory.join(name), sender.pair.capacity.max_body())?,
                &sender.pair,
            )
        };
        let before = transaction("predecessor")?;
        let fence = transaction("committed")?;
        checked(request.check_transition(
            &certificate(&sender.pair, &before)?,
            &certificate(&sender.pair, &fence)?,
        ))?;
        history.push((directory, before, fence));
    }
    Ok(history)
}

fn s08_saved_fence_writers(
    sender: &Coordinator,
    proof: &w::Committed,
) -> Result<[j::Capability12; 2]> {
    let mut selected = None;
    for (directory, _, fence) in s08_retained_fences(sender)? {
        if fence.statement != *proof.statement() {
            continue;
        }
        let mut writers = Vec::new();
        for domain in 0..2 {
            let raw = l::read(
                &directory.join(format!("recovered-writer-{domain}")),
                j::CAP_LEN12,
            )?;
            let service = &sender.services[domain];
            let writer = j::Capability12::parse(&raw, &service.enrollment.pin, &sender.m)?;
            l::need(
                *writer.fields()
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
            writers.push(writer);
        }
        let writers: [j::Capability12; 2] = writers.try_into().map_err(|_| Error::Invalid)?;
        l::need(selected.replace(writers).is_none())?;
    }
    selected.ok_or(Error::MissingObject)
}
fn pending_predecessor(
    driver: &Driver,
    binding: &w::NativeBinding,
    predecessor: &(w::Statement, Vec<u8>),
) -> Result<(w::Statement, Vec<u8>)> {
    if s08_sender(&driver.sender.work) && matches!(binding.command_kind, 1 | 2) {
        let mut history = s08_retained_fences(&driver.sender)?;
        history.sort_by_key(|(_, _, fence)| fence.statement.generation);
        let mut selected = predecessor.clone();
        for (_, before, fence) in history {
            if before.statement == selected.0
                && before.encode()? == selected.1
                && pre_statement_parent_matches(
                    &driver.sender.work,
                    binding,
                    &fence.statement,
                    checked(driver.sender.pair.identity())?,
                )
            {
                selected = (fence.statement.clone(), fence.encode()?);
            }
        }
        return Ok(selected);
    }
    if s12_same_pair_work(&driver.sender.work) && binding.command_kind == 2 {
        let path = driver.sender.work.join("fence/committed");
        if path.try_exists().map_err(|_| Error::StorageUnavailable)? {
            let raw = l::read(&path, driver.sender.pair.capacity.max_body())?;
            let fence = v::Transaction::parse(&raw, &driver.sender.pair)?;
            let proof = certificate(&driver.sender.pair, &fence)?;
            let parent = proof.statement();
            if w03_imported_sender(&driver.sender.work) && predecessor.0.kind == w::FENCE {
                l::need(
                    raw.as_slice() == predecessor.1.as_slice()
                        && s12_history_parent_matches(
                            &driver.sender.work,
                            binding,
                            parent,
                            checked(driver.sender.pair.identity())?,
                        ),
                )?;
                return Ok((parent.clone(), raw.to_vec()));
            }
            if parent.generation == predecessor.0.generation {
                l::need(
                    parent.kind == w::FENCE
                        && predecessor.0.kind == w::PUBLISH
                        && parent.pair == predecessor.0.pair
                        && parent.session == predecessor.0.session
                        && parent.native.head == predecessor.0.native.head
                        && parent.native.parent == parent.native.head
                        && parent.native.private_manifest == predecessor.0.native.private_manifest
                        && parent.native.public_record == predecessor.0.native.public_record
                        && s12_history_parent_matches(
                            &driver.sender.work,
                            binding,
                            parent,
                            checked(driver.sender.pair.identity())?,
                        ),
                )?;
                return Ok((parent.clone(), raw.to_vec()));
            }
        }
    }
    Ok(predecessor.clone())
}
// A missing original-device local journal prefix is never reconstructed.
// This only parses the exact retained post-FENCE kind2 suffix provisionally;
// fresh full discovery below must still establish every actual serial ordinal.
fn w03_sparse_first_matches(
    work: &Path,
    serial: u64,
    binding: &w::NativeBinding,
    parent: &w::Statement,
    pair: p::Id,
) -> bool {
    w03_imported_sender(work)
        && serial > 1
        && serial <= w::S28Local::MAX_PUBLICATIONS as u64
        && parent.kind == w::FENCE
        && s12_history_parent_matches(work, binding, parent, pair)
}
fn w03_sparse_local_parent(
    driver: &Driver,
    operations: &[(u64, PathBuf)],
) -> Result<Option<(u64, w::Statement, Vec<u8>)>> {
    let Some((serial, dir)) = operations.first() else {
        return Ok(None);
    };
    if !w03_imported_sender(&driver.sender.work) || *serial == 1 {
        return Ok(None);
    }
    let binding = checked(w::NativeBinding::parse(&l::read(
        &dir.join("native-binding"),
        201,
    )?))?;
    let raw = l::read(
        &dir.join("parent-committed"),
        driver.sender.pair.capacity.max_body(),
    )?;
    let parent = v::Transaction::parse(&raw, &driver.sender.pair)?;
    certificate(&driver.sender.pair, &parent)?;
    l::need(
        w03_sparse_first_matches(
            &driver.sender.work,
            *serial,
            &binding,
            &parent.statement,
            checked(driver.sender.pair.identity())?,
        ) && raw.as_slice()
            == l::read(
                &driver.sender.work.join("fence/committed"),
                driver.sender.pair.capacity.max_body(),
            )?
            .as_slice(),
    )?;
    if dir.join("committed").exists() {
        let child = v::Transaction::parse(
            &l::read(
                &dir.join("committed"),
                driver.sender.pair.capacity.max_body(),
            )?,
            &driver.sender.pair,
        )?;
        certificate(&driver.sender.pair, &child)?;
        l::need(
            child.statement.kind == w::PUBLISH
                && child.statement.native == binding
                && child.statement.generation
                    == parent
                        .statement
                        .generation
                        .checked_add(1)
                        .ok_or(Error::Invalid)?
                && child.statement.session == parent.statement.next_session,
        )?;
    } else {
        l::need(
            operations.len() == 1 && pre_statement_stage(dir)? == PreStatementStage::ParentBound,
        )?;
        let current = driver.sender.current()?;
        certificate(&driver.sender.pair, &current)?;
        l::need(current.encode()?.as_slice() == raw.as_slice())?;
    }
    Ok(Some((*serial - 1, parent.statement, raw.to_vec())))
}
// Called only after complete signature, object, ancestry and fresh audit checks
// in discover_at. A local numeric suffix cannot appoint its own serial floor.
fn w03_local_ordinals_match(
    local: &[(u64, w::NativeBinding, bool)],
    rows: &[(u64, w::Statement)],
) -> bool {
    if local.is_empty() {
        // No local journal claims a serial floor. The ordinary authenticated
        // discovery/currentness checks still own the provider result.
        return true;
    }
    let mut ordered = rows.iter().collect::<Vec<_>>();
    ordered.sort_by_key(|(revision, _)| *revision);
    let mut ordinals = std::collections::BTreeMap::new();
    for (_, statement) in ordered {
        if statement.kind == w::PUBLISH && !ordinals.contains_key(&statement.native.head) {
            let n = ordinals.len() as u64 + 1;
            ordinals.insert(statement.native.head, n);
        }
    }
    !ordinals.is_empty()
        && local
            .windows(2)
            .all(|w| w[0].0.checked_add(1) == Some(w[1].0) && w[0].2)
        && local
            .iter()
            .enumerate()
            .all(|(at, (serial, binding, committed))| {
                if *committed {
                    ordinals.get(&binding.head) == Some(serial)
                } else {
                    at + 1 == local.len()
                        && ordinals.len() as u64 + 1 == *serial
                        && !ordinals.contains_key(&binding.head)
                }
            })
}
fn check_w03_local_ordinals(driver: &Driver, rows: &[(u64, w::Statement)]) -> Result<()> {
    if !w03_imported_sender(&driver.sender.work) {
        return Ok(());
    }
    let mut local = Vec::new();
    for entry in std::fs::read_dir(&driver.sender.work).map_err(|_| Error::StorageUnavailable)? {
        let entry = entry.map_err(|_| Error::StorageUnavailable)?;
        let name = entry.file_name();
        let Some(suffix) = name.to_str().and_then(|s| s.strip_prefix("native-")) else {
            continue;
        };
        let serial = suffix.parse::<u64>().map_err(|_| Error::Invalid)?;
        l::need(
            suffix == serial.to_string()
                && serial > 0
                && serial <= w::S28Local::MAX_PUBLICATIONS as u64,
        )?;
        let binding = checked(w::NativeBinding::parse(&l::read(
            &entry.path().join("native-binding"),
            201,
        )?))?;
        local.push((serial, binding, entry.path().join("committed").exists()));
    }
    local.sort_by_key(|row| row.0);
    l::need(w03_local_ordinals_match(&local, rows))
}

fn load_startup_pending_at(
    driver: &Driver,
    original_s30_binding: bool,
) -> Result<Option<StartupPendingNative>> {
    l::need(
        !original_s30_binding
            || l::current_local_root(&driver.sender.work).is_some_and(|root| {
                s30::is_root(&root) && driver.sender.work == root.join("p/send")
            }),
    )?;
    l::need(
        driver.sender.pair.capacity == current_local::capacity(&driver.sender.work)
            && l::is_s28_capacity_path(&driver.sender.work),
    )?;
    let mut operations = Vec::new();
    for entry in std::fs::read_dir(&driver.sender.work).map_err(|_| Error::StorageUnavailable)? {
        let entry = entry.map_err(|_| Error::StorageUnavailable)?;
        let name = entry.file_name();
        let Some(suffix) = name.to_str().and_then(|name| name.strip_prefix("native-")) else {
            continue;
        };
        let serial = suffix.parse::<u64>().map_err(|_| Error::Denied)?;
        l::need(
            serial > 0
                && serial <= w::S28Local::MAX_PUBLICATIONS as u64
                && suffix == serial.to_string(),
        )?;
        operations.push((serial, entry.path()));
    }
    operations.sort_by_key(|(serial, _)| *serial);
    let imported = w03_sparse_local_parent(driver, &operations)?;
    let (mut prior, mut predecessor) = match imported {
        Some((prior, parent, raw)) => (prior, Some((parent, raw))),
        None => (0, None),
    };
    let mut pending = None;
    for (serial, dir) in operations {
        l::need(serial == prior + 1 && pending.is_none())?;
        prior = serial;
        pndr_mailbox::private_root(&dir)?;
        let binding = checked(w::NativeBinding::parse(&l::read(
            &dir.join("native-binding"),
            201,
        )?))?;
        if dir.join("committed").exists() {
            let transaction = v::Transaction::parse(
                &l::read(
                    &dir.join("committed"),
                    driver.sender.pair.capacity.max_body(),
                )?,
                &driver.sender.pair,
            )?;
            certificate(&driver.sender.pair, &transaction)?;
            l::need(
                transaction.statement.native == binding && transaction.statement.kind == w::PUBLISH,
            )?;
            predecessor = Some((transaction.statement.clone(), transaction.encode()?));
            continue;
        }
        if (original_s30_binding || pre_statement_sender(&driver.sender.work, &binding))
            && !dir
                .join("statement")
                .try_exists()
                .map_err(|_| Error::StorageUnavailable)?
        {
            let (parent, parent_bytes) = pending_predecessor(
                driver,
                &binding,
                predecessor.as_ref().ok_or(Error::MissingObject)?,
            )?;
            startup_pending_stage("PRE_STATEMENT_PARENT", || {
                l::need(pre_statement_parent_matches(
                    &driver.sender.work,
                    &binding,
                    &parent,
                    checked(driver.sender.pair.identity())?,
                ))
            })?;
            let (descriptor, archive) = startup_pending_stage("PRE_STATEMENT_ARCHIVE", || {
                let descriptor = l::read(&dir.join("descriptor"), 24576)?.to_vec();
                let archive = l::read(
                    &dir.join("archive"),
                    w::S28Local::RAW_ARCHIVE_BYTES as usize,
                )?;
                l::need(
                    archive.len() as u64 == binding.archive_length
                        && p::hash(&archive, &driver.sender.m) == binding.archive_digest,
                )?;
                Ok((descriptor, archive))
            })?;
            let pre_statement = retained_pre_statement_seal(
                driver,
                serial,
                &dir,
                &parent,
                &parent_bytes,
                &descriptor,
                &archive,
            )?;
            // This healthy-owner route admits only the exact DATA-only failed
            // history request. It grants no FENCE or staged-effect authority.
            l::need(
                !b04_healthy_recipient_work(&driver.sender.work)
                    || pre_statement.stage == PreStatementStage::Bare,
            )?;
            pending = Some(StartupPendingNative {
                serial,
                reconciled: false,
                unsealed: false,
                statement: None,
                binding,
                descriptor,
                pre_statement: Some(pre_statement),
                intent: Vec::new(),
                control: [0; 32],
            });
            continue;
        }
        if !original_s30_binding
            && driver.sender.pair.capacity == w::Capacity::DposI5LocalV1
            && driver.sender.work == Path::new(l::PRIVATE_DPOS_I5).join("r/send")
            && !dir
                .join("statement")
                .try_exists()
                .map_err(|_| Error::StorageUnavailable)?
        {
            let names = i5_pending_file_names(&dir)?;
            let unsealed = i5_unsealed_names(&names);
            l::need(unsealed || i5_bare_names(&names))?;
            let (parent, _) = predecessor.as_ref().ok_or(Error::MissingObject)?;
            if unsealed {
                l::need(i5_unsealed_parent_matches(
                    &binding,
                    parent,
                    checked(driver.sender.pair.identity())?,
                ))?;
            } else {
                l::need(
                    serial == 15
                        && parent.native.head == binding.parent
                        && parent.native.public_record != binding.public_record
                        && parent.native.private_manifest != binding.private_manifest,
                )?;
            }
            let descriptor = l::read(&dir.join("descriptor"), 24576)?.to_vec();
            let archive = l::read(
                &dir.join("archive"),
                current_local::raw_limit(driver.sender.pair.capacity),
            )?;
            l::need(
                archive.len() as u64 == binding.archive_length
                    && p::hash(&archive, &driver.sender.m) == binding.archive_digest,
            )?;
            let retained = StartupPendingNative {
                pre_statement: None,
                serial,
                reconciled: false,
                unsealed,
                statement: None,
                binding,
                descriptor,
                intent: Vec::new(),
                control: [0; 32],
            };
            l::need(if unsealed {
                retained.is_i5_unsealed_history(&driver.sender.work, driver.sender.pair.capacity)
            } else {
                retained.is_i5_bare_history(&driver.sender.work, driver.sender.pair.capacity)
            })?;
            pending = Some(retained);
            continue;
        }
        let statement = checked(w::Statement::parse_for_capacity(
            &l::read(
                &dir.join("statement"),
                driver.sender.pair.capacity.max_statement(),
            )?,
            driver.sender.pair.capacity,
        ))?;
        let (parent, parent_bytes) = pending_predecessor(
            driver,
            &binding,
            predecessor.as_ref().ok_or(Error::MissingObject)?,
        )?;
        l::need(
            (pending_parent_matches(
                &statement,
                &binding,
                &parent,
                checked(driver.sender.pair.identity())?,
            ) || s08_private_statement_parent_matches(
                &driver.sender.work,
                &statement,
                &binding,
                &parent,
                checked(driver.sender.pair.identity())?,
            ) || (!original_s30_binding
                && (i5_sealed_pending_parent_matches(
                    &driver.sender.work,
                    &statement,
                    &binding,
                    &parent,
                    checked(driver.sender.pair.identity())?,
                ) || nam_history_pending_parent_matches(
                    &driver.sender.work,
                    &statement,
                    &binding,
                    &parent,
                    checked(driver.sender.pair.identity())?,
                ))))
                && l::read(
                    &dir.join("parent-committed"),
                    driver.sender.pair.capacity.max_body(),
                )?
                .as_slice()
                    == parent_bytes.as_slice()
                && l::read(&dir.join("publication-request"), 32)?.as_slice() == statement.request,
        )
        .inspect_err(|error| {
            eprintln!(
                "S28_STARTUP_PENDING_FAIL stage=SEALED_PARENT serial={serial} class={}",
                *error as u8
            );
        })?;
        let descriptor = l::read(&dir.join("descriptor"), 24576)?.to_vec();
        let archive = l::read(
            &dir.join("archive"),
            w::S28Local::RAW_ARCHIVE_BYTES as usize,
        )?;
        l::need(
            archive.len() as u64 == binding.archive_length
                && p::hash(&archive, &driver.sender.m) == binding.archive_digest,
        )?;
        pending = Some(StartupPendingNative {
            serial,
            reconciled: false,
            unsealed: false,
            binding,
            statement: Some(statement),
            descriptor,
            pre_statement: None,
            intent: l::read(
                &dir.join("intent"),
                driver.sender.pair.capacity.max_statement(),
            )?
            .to_vec(),
            control: p::hash(
                &l::read(
                    &dir.join("control"),
                    control_bytes(driver.sender.pair.capacity) as usize,
                )?,
                &driver.sender.m,
            ),
        });
    }
    Ok(pending)
}
#[cfg(test)]
mod startup_pending_tests {
    use super::*;
    #[test]
    fn swaps_s18_pending_owner_capture_rebinds_only_identical_provider_factor_paths() -> Result<()>
    {
        for selected_root in l::PRIVATE_SWAPS_S18_ROOTS {
            check_swaps_s18_pending_owner_capture_rebinds_only_identical_provider_factor_paths(
                selected_root,
            )?;
        }
        Ok(())
    }

    fn check_swaps_s18_pending_owner_capture_rebinds_only_identical_provider_factor_paths(
        selected_root: &str,
    ) -> Result<()> {
        let run = Path::new(selected_root);
        let work = run.join("q/send");
        let current = [run.join("w/q/original"), run.join("w/q/recovery-backend")];
        let captured = [
            run.join("q/restore-inputs/original"),
            run.join("q/restore-inputs/software-backend"),
        ];
        // This test exercises only the request/factor byte boundary. The normal
        // signed-kit and fresh owner opener remain separate mandatory checks.
        let original = vec![21; 160];
        let backend = vec![22; 234];
        let retained = std::collections::BTreeMap::from([
            (current[0].clone(), original.clone()),
            (current[1].clone(), backend.clone()),
            (captured[0].clone(), original),
            (captured[1].clone(), backend),
        ]);
        let directory = work.join("native-24");
        for role in 2..=5 {
            let paths = if role <= 3 {
                ["descriptor", "archive", "capsule", "stream"]
                    .map(|leaf| directory.join(leaf))
                    .to_vec()
            } else {
                ["intent", "control"]
                    .map(|leaf| directory.join(leaf))
                    .to_vec()
            };
            let paths = paths.iter().map(PathBuf::as_path).collect::<Vec<_>>();
            let request = staging_owner_request(
                w::Capacity::DposI5LocalV1,
                role,
                [&captured[0], &captured[1]],
                &run.join("q"),
                &paths,
            )?;
            let read = |path: &Path, limit: usize| {
                let bytes = retained.get(path).ok_or(Error::MissingObject)?;
                l::need(bytes.len() <= limit)?;
                Ok(Zeroizing::new(bytes.clone()))
            };
            assert_eq!(
                s18_rebound_staging_request(
                    &work,
                    w::Capacity::DposI5LocalV1,
                    role,
                    [&current[0], &current[1]],
                    &paths,
                    &request,
                    read,
                )?,
                captured
            );
            for index in 0..2 {
                let changed = |path: &Path, limit| {
                    let mut bytes = read(path, limit)?;
                    if path == captured[index] {
                        bytes[0] ^= 1;
                    }
                    Ok(bytes)
                };
                assert!(
                    s18_rebound_staging_request(
                        &work,
                        w::Capacity::DposI5LocalV1,
                        role,
                        [&current[0], &current[1]],
                        &paths,
                        &request,
                        changed,
                    )
                    .is_err()
                );
            }
            let mut changed_request = request.clone();
            *changed_request.last_mut().unwrap() ^= 1;
            assert!(
                s18_rebound_staging_request(
                    &work,
                    w::Capacity::DposI5LocalV1,
                    role,
                    [&current[0], &current[1]],
                    &paths,
                    &changed_request,
                    |_, _| panic!("changed request must refuse before factor reads"),
                )
                .is_err()
            );
            for other in l::PRIVATE_SWAPS_S18_ROOTS
                .into_iter()
                .filter(|other| *other != selected_root)
            {
                assert!(
                    s18_rebound_staging_request(
                        &Path::new(other).join("q/send"),
                        w::Capacity::DposI5LocalV1,
                        role,
                        [&current[0], &current[1]],
                        &paths,
                        &request,
                        |_, _| panic!("crossed original root must refuse before factor reads")
                    )
                    .is_err()
                );
            }
            for bad_work in [
                run.join("p/send"),
                run.join("r/send"),
                run.join("validator3/send"),
                run.join("q/send/other"),
                run.join("restored/bob/send"),
                Path::new(l::PRIVATE_SWAPS_S09_ROOTS[0]).join("q/send"),
            ] {
                assert!(
                    s18_rebound_staging_request(
                        &bad_work,
                        w::Capacity::DposI5LocalV1,
                        role,
                        [&current[0], &current[1]],
                        &paths,
                        &request,
                        |_, _| panic!("foreign scope must refuse before factor reads"),
                    )
                    .is_err()
                );
            }
            assert!(
                s18_rebound_staging_request(
                    &work,
                    w::Capacity::S28LocalV1,
                    role,
                    [&current[0], &current[1]],
                    &paths,
                    &request,
                    |_, _| panic!("wrong capacity must refuse before factor reads"),
                )
                .is_err()
            );
            assert!(
                s18_rebound_staging_request(
                    &work,
                    w::Capacity::DposI5LocalV1,
                    role,
                    [
                        &run.join("restored/bob/original-inputs/original"),
                        &current[1]
                    ],
                    &paths,
                    &request,
                    |_, _| panic!("destination wallet alias must refuse before factor reads"),
                )
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn s09_signed_initial_recovery_and_two_device_transitions_keep_exact_predecessors() -> Result<()>
    {
        use ed25519_dalek::{Signer, SigningKey};
        use w::device_fence::DeviceFenceRequest;
        let (pair, initial_fence) =
            signed_terminal_for(0, false, w::Capacity::DposI5LocalV1, true)?;
        let recovered = certificate(&pair, &initial_fence)?;
        let mut native = initial_fence.statement.clone();
        native.kind = w::PUBLISH;
        native.generation = recovered.statement().generation + 1;
        native.session = recovered.statement().next_session;
        native.next_session = [0; 32];
        native.next_grants = [[0; 32]; 2];
        native.native.parent = recovered.statement().native.head;
        native.native.head = [0x81; 32];
        native.native.command_kind = 2;
        native.request = [0x82; 32];
        let initial_native = signed_statement(&pair, native, 10, false)?;
        check_i5_published_successor(
            &pair,
            &initial_native,
            &initial_native,
            &initial_native.statement.native,
            &initial_fence,
        )?;
        let dispatch = SigningKey::from_bytes(&[0x83; 32]);
        let mut previous = v::Transaction {
            statement: initial_native.statement.clone(),
            records: initial_native.records.clone(),
        };
        let mut operations = Vec::new();
        for ordinal in 0..2u8 {
            let predecessor = certificate(&pair, &previous)?;
            let before = predecessor.statement();
            let (generation, session) = if before.kind == w::FENCE {
                (before.generation + 1, before.next_session)
            } else {
                (before.generation, before.session)
            };
            let request = DeviceFenceRequest {
                pair: checked(pair.identity())?,
                operation: [0x84 + ordinal; 32],
                destination: [0x88 + ordinal; 32],
                predecessor: checked(before.identity())?,
                generation,
                session,
                head: before.native.head,
                next_session: [0x8c + ordinal; 32],
                next_grants: [[0x90 + 2 * ordinal; 32], [0x91 + 2 * ordinal; 32]],
            };
            let mut signed = checked(request.encode())?;
            signed.extend(dispatch.sign(&w::signature_message(&signed)).to_bytes());
            l::need(
                checked(DeviceFenceRequest::authenticate(
                    &signed,
                    dispatch.verifying_key().to_bytes(),
                ))? == request,
            )?;
            let mut fence = before.clone();
            fence.kind = w::FENCE;
            fence.generation = generation;
            fence.session = session;
            fence.request = checked(request.commitment())?;
            fence.native.parent = fence.native.head;
            fence.next_session = request.next_session;
            fence.next_grants = request.next_grants;
            fence.intents = [[0x94 + 2 * ordinal; 140], [0x95 + 2 * ordinal; 140]];
            for domain in 0..2 {
                fence.closure[domain].members.push(fence.intents[domain]);
                fence.closure[domain]
                    .sets
                    .push([0xa0 + domain as u8 + 2 * ordinal; 64]);
            }
            let committed = signed_statement(&pair, fence, 20 + u64::from(ordinal) * 10, false)?;
            let proof = certificate(&pair, &committed)?;
            checked(request.check_transition(&predecessor, &proof))?;
            assert!(request.check_transition(&recovered, &proof).is_err());
            let mut crossed = request;
            crossed.operation[0] ^= 1;
            assert!(crossed.check_transition(&predecessor, &proof).is_err());
            crossed = request;
            crossed.destination[0] ^= 1;
            assert!(crossed.check_transition(&predecessor, &proof).is_err());
            crossed = request;
            crossed.generation += 1;
            assert!(crossed.check_transition(&predecessor, &proof).is_err());
            operations.push(request.operation);
            previous = committed;
        }
        assert_ne!(operations[0], operations[1]);
        let mut wrong = initial_native.statement.clone();
        wrong.session[0] ^= 1;
        let wrong = signed_statement(&pair, wrong, 50, false)?;
        assert!(
            check_i5_published_successor(
                &pair,
                &wrong,
                &wrong,
                &wrong.statement.native,
                &initial_fence
            )
            .is_err()
        );
        for route in pndr_mailbox::pndr_s28_grant::WALLET_W06_W10_S09_ROUTES {
            let work = Path::new(route.root).join("p/send");
            assert!(s09_sender(&work));
            assert!(s08_sender(&work));
            assert!(published_successor_restart_work(&work));
            assert!(!s09_sender(&Path::new(route.root).join("q/send")));
        }
        Ok(())
    }
    #[test]
    fn b06_fenced_history_requires_exact_service_and_retained_request() -> Result<()> {
        for selected in [
            pndr_mailbox::pndr_s28_grant::DPOS_B06_ROOT,
            pndr_mailbox::pndr_s28_grant::DPOS_B04_ROOT,
        ] {
            let run = Path::new(selected);
            let work = run.join("p/send");
            let (pair, fence) = signed_terminal_for(0, false, w::Capacity::DposI5LocalV1, true)?;
            let mut binding = fence.statement.native.clone();
            binding.parent = binding.head;
            binding.head = [90; 32];
            binding.command_kind = 2;
            binding.private_manifest = [91; 32];
            binding.public_record = [92; 32];
            let pending = StartupPendingNative {
                serial: 47,
                reconciled: false,
                unsealed: false,
                statement: None,
                binding,
                descriptor: b"retained-descriptor".to_vec(),
                pre_statement: Some(PreStatementData {
                    stage: PreStatementStage::ParentBound,
                    sealed: Some([[93; 32], [94; 32]]),
                    preflight: None,
                }),
                intent: Vec::new(),
                control: [0; 32],
            };
            assert!(current_nam_sender(&work) && s12_same_pair_work(&work));
            pending.check_uncommitted_parent(&work, &pair, &fence)?;
            assert!(pending.permits_s12_pending_discovery(32, &[], &work, pair.capacity));
            assert!(!pending.permits_s12_pending_discovery(33, &[], &work, pair.capacity));
            assert!(!pending.permits_s12_pending_discovery(32, &[0], &work, pair.capacity));
            for role in ["q/send", "r/send", "p/recv", "recovery/p/send"] {
                let wrong = run.join(role);
                assert_eq!(
                    current_nam_sender(&wrong),
                    l::is_dpos_b04_root(run) && role == "q/send"
                );
                assert!(!s12_same_pair_work(&wrong));
                assert!(
                    pending
                        .check_uncommitted_parent(&wrong, &pair, &fence)
                        .is_err()
                );
            }
            let mut foreign = fence.statement.clone();
            foreign.native.head = [95; 32];
            foreign.native.parent = foreign.native.head;
            let foreign = signed_statement(&pair, foreign, 10, false)?;
            assert!(
                pending
                    .check_uncommitted_parent(&work, &pair, &foreign)
                    .is_err()
            );
            let mut changed = pending.clone();
            changed.binding.command_kind = 1;
            assert!(!changed.is_s12_fenced_pre_statement_history(&work, pair.capacity));
            changed = pending.clone();
            changed.reconciled = true;
            assert!(!changed.is_s12_fenced_pre_statement_history(&work, pair.capacity));
        }
        Ok(())
    }

    #[test]
    #[ignore = "stopped B06 original FENCE and staged history DATA; read-only, no services"]
    fn b06_retained_fence_restart_preserves_original_capture_and_request() -> Result<()> {
        let run =
            PathBuf::from(std::env::var_os("CEC_DPOS_B06_AUTHORITY_ROOT").ok_or(Error::Denied)?);
        l::need(l::is_dpos_b06_root(&run))?;
        let root = run.join("p");
        let work = root.join("send");
        let inputs = root.join("restore-inputs");
        // Normal B06 staged startup reopens this fixed original service source.
        // Its captured owner plans bind these exact paths, unlike the earlier
        // in-process rebind's separately retained factor paths.
        let staging = run.join("w/p");
        // Existing leaves are mandatory: load_original_bytes cannot create even
        // a public original identity or staging directory in this audit.
        l::need(root.join("original").is_file() && work.is_dir() && root.join("recv").is_dir())?;
        let mut paths = Vec::new();
        let mut latest = 0;
        for entry in std::fs::read_dir(&work).map_err(|_| Error::StorageUnavailable)? {
            let entry = entry.map_err(|_| Error::StorageUnavailable)?;
            let name = entry.file_name();
            let name = name.to_str().ok_or(Error::Denied)?;
            if let Some(serial) = name.strip_prefix("native-") {
                latest = latest.max(serial.parse::<u64>().map_err(|_| Error::Denied)?);
            }
        }
        l::need(latest > 1 && latest <= w::S28Local::MAX_PUBLICATIONS as u64)?;
        for dir in [
            work.join(format!("native-{}", latest - 1)),
            work.join(format!("native-{latest}")),
            work.join("fence"),
        ] {
            for entry in std::fs::read_dir(dir).map_err(|_| Error::StorageUnavailable)? {
                let path = entry.map_err(|_| Error::StorageUnavailable)?.path();
                l::need(
                    std::fs::symlink_metadata(&path)
                        .map_err(|_| Error::StorageUnavailable)?
                        .is_file(),
                )?;
                paths.push(path);
            }
        }
        for name in ["recovered-writer-0", "recovered-writer-1"] {
            paths.push(work.join(name));
        }
        paths.extend([
            root.join("original"),
            root.join("original-kit-binding"),
            root.join("original-recovery-kit"),
            root.join("archive-worker-pin"),
            inputs.join("original"),
            inputs.join("software-backend"),
            staging.join("original"),
            staging.join("recovery-backend"),
            run.join("recovered/account/same-pair-fence"),
            run.join("recovered/account/writer-context"),
            run.join("recovered/account/writer-context.authority-lock"),
        ]);
        let snapshot = |paths: &[PathBuf]| -> Result<Vec<p::Id>> {
            paths
                .iter()
                .map(|path| {
                    Ok(p::hash(
                        &l::read(path, w::S28Local::RAW_ARCHIVE_BYTES as usize)?,
                        &Metrics::default(),
                    ))
                })
                .collect()
        };
        let before = snapshot(&paths)?;
        l::need(
            l::read(&staging.join("original"), 160)?.as_slice()
                == l::read(&inputs.join("original"), 160)?.as_slice()
                && l::read(&staging.join("recovery-backend"), 234)?.as_slice()
                    == l::read(&inputs.join("software-backend"), 234)?.as_slice(),
        )?;
        let pin = l::read(&root.join("archive-worker-pin"), 2048)?;
        let mut pin = l::Cursor::new(&pin);
        let worker =
            PathBuf::from(std::str::from_utf8(pin.blob(1000)?).map_err(|_| Error::Invalid)?);
        let hash = pin.array()?;
        pin.end()?;
        let kit = l::read(&root.join("original-recovery-kit"), 16384)?;
        let mut driver = load_original_bytes(
            &kit,
            &root,
            staging.join("recovery-backend"),
            run.join("clock"),
            &worker,
            hash,
            true,
        )?;
        l::need(
            l::read(&staging.join("original"), 160)?.as_slice() == driver.sender.pair.original,
        )?;
        driver.sender.original = staging.join("original");
        let current = v::Transaction::parse(
            &l::read(
                &work.join("fence/committed"),
                driver.sender.pair.capacity.max_body(),
            )?,
            &driver.sender.pair,
        )?;
        let proof = certificate(&driver.sender.pair, &current)?;
        l::need(
            l::read(
                &run.join("recovered/account/same-pair-fence"),
                driver.sender.pair.capacity.max_body(),
            )?
            .as_slice()
                == current.encode()?,
        )?;
        let writers = saved_fence_writers(&driver.sender, &proof)?;
        let generation = proof
            .statement()
            .generation
            .checked_add(1)
            .ok_or(Error::Invalid)?;
        for name in ["recovered-writer-scope", "writer-scope"] {
            paths.push(work.join(format!("{name}-{generation}")));
        }
        let scopes_before = snapshot(&paths[before.len()..])?;
        for (service, writer) in driver.sender.services.iter_mut().zip(writers) {
            service.writer = Some(writer);
        }
        let pending = load_startup_pending(&driver)?.ok_or(Error::Denied)?;
        l::need(
            pending.serial == latest
                && pending.is_s12_fenced_pre_statement_history(&work, driver.sender.pair.capacity),
        )?;
        pending.check_uncommitted_parent(&work, &driver.sender.pair, &current)?;
        pending.check_uncommitted_serial(latest - 1)?;
        let dir = work.join(format!("native-{latest}"));
        for domain in 0..2 {
            let service = &driver.sender.services[domain];
            let captured = l::read(&dir.join(format!("writer-{domain}")), j::CAP_LEN12)?;
            let old = j::Capability12::parse(&captured, &service.enrollment.pin, &driver.sender.m)?;
            let effective = publication::retained_native_writer(&driver.sender, &dir, domain)?;
            l::need(
                old.fields().generation == proof.statement().generation
                    && old.fields().session == proof.statement().session
                    && captured.as_slice() != effective.as_slice()
                    && effective.as_slice()
                        == service.writer.as_ref().ok_or(Error::Denied)?.bytes(),
            )?;
        }
        let mut request = pending.binding.encode().to_vec();
        l::blob(&mut request, &pending.descriptor)?;
        request.extend(pending.binding.archive_length.to_be_bytes());
        request.extend(
            l::read(
                &dir.join("archive"),
                w::S28Local::RAW_ARCHIVE_BYTES as usize,
            )?
            .as_slice(),
        );
        pending.check_request(&request)?;
        l::need(
            snapshot(&paths[..before.len()])? == before
                && snapshot(&paths[before.len()..])? == scopes_before,
        )?;
        println!(
            "B06_STOPPED_FENCE_AUDIT signed_fence=true saved_fence_equal=true signed_writers=true original_staging_factors_equal=true exact_staged_owner_plans=true old_capture_retained=true successor_join=true exact_parent_archive_request=true unchanged=true live_current_checked=false financial_effect=false"
        );
        Ok(())
    }
    #[test]
    #[ignore = "stopped S25 original FENCE and ParentBound capture in a read-only mount namespace"]
    fn gui_s25_stopped_fence_reopens_exact_pending_history() -> Result<()> {
        let run = Path::new(pndr_mailbox::pndr_s28_grant::WALLET_GUI_S25_ROOT);
        let q = run.join("q");
        let work = q.join("send");
        let inputs = q.join("restore-inputs");
        let original = inputs.join("original");
        let backend = inputs.join("software-backend");
        // The normal existing-kit loader can fill an absent context leaf during
        // other workflows. This audit requires every such leaf already present.
        l::need(q.join("original").is_file() && work.is_dir() && q.join("recv").is_dir())?;
        let pin = l::read(&q.join("archive-worker-pin"), 2048)?;
        let mut pin = l::Cursor::new(&pin);
        let worker = Path::new(std::str::from_utf8(pin.blob(1000)?).map_err(|_| Error::Invalid)?);
        let worker_hash = pin.array()?;
        pin.end()?;
        let kit = l::read(&q.join("original-recovery-kit"), 16384)?;
        let mut driver =
            load_original_bytes(&kit, &q, backend, run.join("clock"), worker, worker_hash, true)?;
        l::need(
            driver.sender.pair.capacity == w::Capacity::DposI5LocalV1
                && l::read(&original, 160)?.as_slice() == driver.sender.pair.original
                && l::read(&inputs.join("service-recovery"), 16384)?.as_slice() == kit.as_slice(),
        )?;
        driver.sender.original = original;

        let capacity = driver.sender.pair.capacity;
        let fence = l::read(&work.join("fence/committed"), capacity.max_body())?;
        let destination = run.join("desktop/destination/recovered/same-pair-fence");
        l::need(l::read(&destination, capacity.max_body())?.as_slice() == fence.as_slice())?;
        let current = v::Transaction::parse(&fence, &driver.sender.pair)?;
        let proof = certificate(&driver.sender.pair, &current)?;
        let writers = saved_fence_writers(&driver.sender, &proof)?;
        for (service, writer) in driver.sender.services.iter_mut().zip(writers) {
            service.writer = Some(writer);
        }

        let pending = load_startup_pending(&driver)?.ok_or(Error::Denied)?;
        l::need(pending.permits_s12_pending_discovery(32, &[], &work, capacity))?;
        l::need(!pending.permits_s12_pending_discovery(33, &[], &work, capacity))?;
        l::need(!pending.permits_s12_pending_discovery(32, &[0], &work, capacity))?;
        for wrong in ["p/send", "r/send", "q/./send", "q/send/other"] {
            l::need(!pending.permits_s12_pending_discovery(32, &[], &run.join(wrong), capacity))?;
        }
        pending.check_uncommitted_parent(&work, &driver.sender.pair, &current)?;
        let dir = work.join(format!("native-{}", pending.serial));
        let prior = work.join(format!("native-{}", pending.serial - 1));
        l::need(
            l::read(&dir.join("parent-committed"), capacity.max_body())?.as_slice()
                == fence.as_slice(),
        )?;
        let previous = v::Transaction::parse(
            &l::read(&prior.join("committed"), capacity.max_body())?,
            &driver.sender.pair,
        )?;
        let previous = certificate(&driver.sender.pair, &previous)?;
        l::need(
            previous.statement().kind == w::PUBLISH
                && previous.statement().native.head == proof.statement().native.head,
        )?;
        for domain in 0..2 {
            let service = &driver.sender.services[domain];
            let captured = l::read(&dir.join(format!("writer-{domain}")), j::CAP_LEN12)?;
            l::need(captured.as_slice() == service.writer.as_ref().ok_or(Error::Denied)?.bytes())?;
        }
        let mut request = Zeroizing::new(pending.binding.encode().to_vec());
        l::blob(&mut request, &pending.descriptor)?;
        request.extend(pending.binding.archive_length.to_be_bytes());
        request.extend_from_slice(&l::read(
            &dir.join("archive"),
            current_local::raw_limit(capacity),
        )?);
        pending.check_request(&request)?;
        *request.last_mut().ok_or(Error::Denied)? ^= 1;
        l::need(pending.check_request(&request).is_err())?;
        println!(
            "S25_STOPPED_FENCE_AUDIT serial={} signed_fence=true exact_parent=true signed_writers=true exact_request=true changed_request_refused=true",
            pending.serial,
        );
        Ok(())
    }

    #[test]
    fn s08_fence_stage_layout_requires_the_complete_operation_record() -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        let fixture = PreflightFixture::new()?;
        let directory = fixture.0.join("device-fence");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .map_err(|_| Error::StorageUnavailable)?;
        for name in s08_fence_file_names() {
            fixture.write(&format!("device-fence/{name}"), b"synthetic layout only")?;
        }
        check_s08_fence_files(&directory)?;
        fixture.write("device-fence/unbound-success", b"synthetic layout only")?;
        assert!(check_s08_fence_files(&directory).is_err());
        std::fs::remove_file(directory.join("unbound-success"))
            .map_err(|_| Error::StorageUnavailable)?;
        std::fs::remove_file(directory.join("request")).map_err(|_| Error::StorageUnavailable)?;
        assert!(check_s08_fence_files(&directory).is_err());
        Ok(())
    }
    #[test]
    fn s08_retained_history_after_fence_keeps_exact_pre_statement_request() -> Result<()> {
        let work = Path::new(pndr_mailbox::pndr_s28_grant::WALLET_W04_W05_S08_ROOT).join("p/send");
        let (pair, fence) = signed_terminal_for(0, false, w::Capacity::DposI5LocalV1, true)?;
        assert!(current_nam_sender(&work));
        assert!(!s12_same_pair_work(&work));
        let mut binding = fence.statement.native.clone();
        binding.parent = binding.head;
        binding.head = [90; 32];
        binding.command_kind = 2;
        binding.private_manifest = [91; 32];
        binding.public_record = [92; 32];
        let pending = StartupPendingNative {
            serial: 47,
            reconciled: false,
            unsealed: false,
            statement: None,
            binding,
            descriptor: b"retained-descriptor".to_vec(),
            pre_statement: Some(PreStatementData {
                stage: PreStatementStage::ParentBound,
                sealed: Some([[93; 32], [94; 32]]),
                preflight: None,
            }),
            intent: Vec::new(),
            control: [0; 32],
        };
        pending.check_uncommitted_parent(&work, &pair, &fence)?;
        pending.check_uncommitted_serial(46)?;
        assert!(pending.permits_s12_pending_discovery(32, &[], &work, pair.capacity));
        assert!(!pending.permits_s12_pending_discovery(33, &[], &work, pair.capacity));
        let mut request = pending.binding.encode().to_vec();
        l::blob(&mut request, &pending.descriptor)?;
        request.extend(pending.binding.archive_length.to_be_bytes());
        request.extend(b"retained-archive");
        pending.check_request(&request)?;
        *request.last_mut().ok_or(Error::Invalid)? ^= 1;
        assert!(pending.check_request(&request).is_err());
        let mut foreign = fence.statement.clone();
        foreign.native.head = [95; 32];
        foreign.native.parent = foreign.native.head;
        let foreign = signed_statement(&pair, foreign, 10, false)?;
        assert!(
            pending
                .check_uncommitted_parent(&work, &pair, &foreign)
                .is_err()
        );
        assert!(!current_nam_sender(
            &Path::new(pndr_mailbox::pndr_s28_grant::WALLET_W04_W05_S08_ROOT).join("q/send")
        ));
        Ok(())
    }
    #[test]
    fn s08_private_after_fence_keeps_public_record_and_exact_successor_epoch() -> Result<()> {
        let work = Path::new(pndr_mailbox::pndr_s28_grant::WALLET_W04_W05_S08_ROOT).join("p/send");
        let (pair, fence) = signed_terminal_for(0, false, w::Capacity::DposI5LocalV1, true)?;
        let mut binding = fence.statement.native.clone();
        binding.parent = binding.head;
        binding.head = [90; 32];
        binding.command_kind = 1;
        binding.private_manifest = [91; 32];
        let mut pending = StartupPendingNative {
            serial: 47,
            reconciled: false,
            unsealed: false,
            statement: None,
            binding,
            descriptor: b"retained-descriptor".to_vec(),
            pre_statement: Some(PreStatementData {
                stage: PreStatementStage::ParentBound,
                sealed: Some([[93; 32], [94; 32]]),
                preflight: None,
            }),
            intent: Vec::new(),
            control: [0; 32],
        };
        pending.check_uncommitted_parent(&work, &pair, &fence)?;
        assert!(pending.permits_s12_pending_discovery(32, &[], &work, pair.capacity));
        let mut statement = fence.statement.clone();
        statement.kind = w::PUBLISH;
        statement.generation += 1;
        statement.session = fence.statement.next_session;
        statement.native = pending.binding.clone();
        statement.next_session = [0; 32];
        statement.next_grants = [[0; 32]; 2];
        pending.statement = Some(statement);
        pending.check_uncommitted_parent(&work, &pair, &fence)?;
        pending.statement.as_mut().ok_or(Error::Invalid)?.generation -= 1;
        assert!(
            pending
                .check_uncommitted_parent(&work, &pair, &fence)
                .is_err()
        );
        pending.statement = None;
        pending.binding.public_record[0] ^= 1;
        assert!(
            pending
                .check_uncommitted_parent(&work, &pair, &fence)
                .is_err()
        );
        pending.binding.public_record[0] ^= 1;
        pending.binding.private_manifest = fence.statement.native.private_manifest;
        assert!(
            pending
                .check_uncommitted_parent(&work, &pair, &fence)
                .is_err()
        );
        Ok(())
    }
    #[test]
    #[ignore = "stopped S12 pre-FENCE-successor retained DATA; read-only and no services"]
    fn s12_retained_fence_restart_preserves_candidate_and_old_writer_capture() -> Result<()> {
        let run =
            PathBuf::from(std::env::var_os("CEC_NAM_S12_AUTHORITY_ROOT").ok_or(Error::Denied)?);
        l::need(l::is_nam_s12_root(&run))?;
        let root = run.join("q");
        let work = root.join("send");
        let inputs = run.join("restored/bob/original-inputs");
        // Existing public identity is mandatory, so load_original_bytes cannot
        // create even that DATA leaf during this diagnostic.
        l::need(root.join("original").is_file() && root.join("recv").is_dir())?;
        let mut paths = Vec::new();
        for dir in [work.join("native-11"), work.join("fence")] {
            for entry in std::fs::read_dir(dir).map_err(|_| Error::StorageUnavailable)? {
                let path = entry.map_err(|_| Error::StorageUnavailable)?.path();
                l::need(path.is_file())?;
                paths.push(path);
            }
        }
        paths.extend([
            run.join("restored/bob/same-pair-fence"),
            run.join("restored/bob/writer-context"),
            root.join("original"),
        ]);
        let snapshot = || -> Result<Vec<p::Id>> {
            paths
                .iter()
                .map(|path| {
                    Ok(p::hash(
                        &l::read(path, w::S28Local::RAW_ARCHIVE_BYTES as usize)?,
                        &Metrics::default(),
                    ))
                })
                .collect()
        };
        let before = snapshot()?;
        let pin = l::read(&root.join("archive-worker-pin"), 2048)?;
        let mut pin = l::Cursor::new(&pin);
        let worker =
            PathBuf::from(std::str::from_utf8(pin.blob(1000)?).map_err(|_| Error::Invalid)?);
        let hash = pin.array()?;
        pin.end()?;
        let kit = l::read(&root.join("original-recovery-kit"), 16384)?;
        let mut driver = load_original_bytes(
            &kit,
            &root,
            inputs.join("software-backend"),
            run.join("clock"),
            &worker,
            hash,
            true,
        )?;
        driver.sender.original = inputs.join("original");
        let current = v::Transaction::parse(
            &l::read(
                &work.join("fence/committed"),
                driver.sender.pair.capacity.max_body(),
            )?,
            &driver.sender.pair,
        )?;
        let proof = certificate(&driver.sender.pair, &current)?;
        let writers = saved_fence_writers(&driver.sender, &proof)?;
        for (service, writer) in driver.sender.services.iter_mut().zip(writers) {
            service.writer = Some(writer);
        }
        let pending = load_startup_pending(&driver)?.ok_or(Error::Denied)?;
        l::need(
            pending.serial == 11
                && pending.statement.is_none()
                && pending.binding.command_kind == 2
                && pending
                    .pre_statement
                    .as_ref()
                    .is_some_and(|data| data.stage == PreStatementStage::ParentBound),
        )?;
        pending.check_uncommitted_parent(&work, &driver.sender.pair, &current)?;
        pending.check_uncommitted_serial(10)?;
        assert!(pending.is_s12_fenced_pre_statement_history(&work, driver.sender.pair.capacity));
        assert!(pending.permits_s12_pending_discovery(32, &[], &work, driver.sender.pair.capacity));
        assert!(!pending.permits_s12_pending_discovery(
            32,
            &[0],
            &work,
            driver.sender.pair.capacity
        ));
        for op in [3, 21, 33, 36, 44, 255] {
            assert!(!pending.permits_s12_pending_discovery(
                op,
                &[],
                &work,
                driver.sender.pair.capacity
            ));
        }
        assert!(
            !pending.is_s12_fenced_pre_statement_history(
                &run.join("p/send"),
                driver.sender.pair.capacity
            )
        );
        assert!(!pending.is_s12_fenced_pre_statement_history(&work, w::Capacity::S28LocalV1));
        let mut wrong_pending = pending.clone();
        wrong_pending.reconciled = true;
        assert!(
            !wrong_pending.is_s12_fenced_pre_statement_history(&work, driver.sender.pair.capacity)
        );
        wrong_pending = pending.clone();
        wrong_pending.binding.command_kind = 1;
        assert!(
            !wrong_pending.is_s12_fenced_pre_statement_history(&work, driver.sender.pair.capacity)
        );
        wrong_pending = pending.clone();
        wrong_pending
            .pre_statement
            .as_mut()
            .ok_or(Error::Denied)?
            .stage = PreStatementStage::Opened;
        assert!(
            !wrong_pending.is_s12_fenced_pre_statement_history(&work, driver.sender.pair.capacity)
        );
        let dir = work.join("native-11");
        for domain in 0..2 {
            let old = l::read(&dir.join(format!("writer-{domain}")), j::CAP_LEN12)?;
            let effective = publication::retained_native_writer(&driver.sender, &dir, domain)?;
            l::need(
                old.as_slice() != effective.as_slice()
                    && effective.as_slice()
                        == driver.sender.services[domain]
                            .writer
                            .as_ref()
                            .ok_or(Error::Denied)?
                            .bytes(),
            )?;
        }
        let mut request = pending.binding.encode().to_vec();
        l::blob(&mut request, &pending.descriptor)?;
        request.extend(pending.binding.archive_length.to_be_bytes());
        request.extend(
            l::read(
                &dir.join("archive"),
                w::S28Local::RAW_ARCHIVE_BYTES as usize,
            )?
            .as_slice(),
        );
        pending.check_request(&request)?;
        request[32] ^= 1;
        assert!(pending.check_request(&request).is_err());
        let mut wrong = pending.binding.clone();
        wrong.parent[0] ^= 1;
        assert!(!pre_statement_parent_matches(
            &work,
            &wrong,
            proof.statement(),
            checked(driver.sender.pair.identity())?
        ));
        assert!(!pre_statement_parent_matches(
            &run.join("p/send"),
            &pending.binding,
            proof.statement(),
            checked(driver.sender.pair.identity())?
        ));
        assert!(snapshot()? == before);
        Ok(())
    }
    fn statement() -> w::Statement {
        w::Statement {
            capacity: w::Capacity::S28LocalV1,
            pair: [7; 32],
            request: [8; 32],
            kind: w::PUBLISH,
            generation: 1,
            session: [9; 32],
            native: w::NativeBinding {
                parent: [1; 32],
                head: [2; 32],
                private_manifest: [3; 32],
                public_record: [4; 32],
                command: [5; 32],
                command_kind: 1,
                archive_digest: p::hash(b"retained-archive", &Metrics::default()),
                archive_length: 16,
            },
            intents: [[0; 140]; 2],
            closure: std::array::from_fn(|_| w::Closure {
                root: [0; 140],
                members: vec![],
                sets: vec![],
            }),
            expected: [[0; 112]; 2],
            next_session: [0; 32],
            next_grants: [[0; 32]; 2],
        }
    }
    fn signed_terminal(offset: u64, abort: bool) -> Result<(w::Pair, v::Transaction)> {
        signed_terminal_kind(offset, abort, 1)
    }
    fn signed_terminal_kind(
        offset: u64,
        abort: bool,
        command_kind: u8,
    ) -> Result<(w::Pair, v::Transaction)> {
        signed_terminal_with(offset, abort, command_kind, w::Capacity::S28LocalV1, false)
    }
    fn signed_terminal_for(
        offset: u64,
        abort: bool,
        capacity: w::Capacity,
        fence: bool,
    ) -> Result<(w::Pair, v::Transaction)> {
        signed_terminal_with(offset, abort, 1, capacity, fence)
    }
    fn signed_terminal_with(
        offset: u64,
        abort: bool,
        command_kind: u8,
        capacity: w::Capacity,
        fence: bool,
    ) -> Result<(w::Pair, v::Transaction)> {
        use ed25519_dalek::SigningKey;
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
        let mut statement = statement();
        statement.native.command_kind = command_kind;
        statement.capacity = capacity;
        if fence {
            statement.kind = w::FENCE;
            statement.native.parent = statement.native.head;
            statement.native.command_kind = 3;
            statement.next_session = [31; 32];
            statement.next_grants = [[32; 32], [33; 32]];
        }
        statement.pair = checked(pair.identity())?;
        statement.intents = [[11; 140], [12; 140]];
        statement.closure = std::array::from_fn(|domain| w::Closure {
            root: statement.intents[domain],
            members: vec![statement.intents[domain]],
            sets: vec![[domain as u8 + 20; 64]],
        });
        let transaction = signed_statement(&pair, statement, offset, abort)?;
        Ok((pair, transaction))
    }
    fn signed_statement(
        pair: &w::Pair,
        statement: w::Statement,
        offset: u64,
        abort: bool,
    ) -> Result<v::Transaction> {
        use ed25519_dalek::{Signer, SigningKey};
        let keys = [
            SigningKey::from_bytes(&[41; 32]),
            SigningKey::from_bytes(&[42; 32]),
        ];
        let phases = if abort {
            [
                w::PREPARED_A,
                w::PREPARED_B,
                w::ABORT,
                w::RESOLVED_ABORT,
                w::SETTLED_ABORT,
            ]
        } else {
            [
                w::PREPARED_A,
                w::PREPARED_B,
                w::COMMIT,
                w::RESOLVED_COMMIT,
                w::SETTLED_COMMIT,
            ]
        };
        let mut raw: [Vec<u8>; 5] = std::array::from_fn(|_| Vec::new());
        for index in 0..5 {
            let domain = [0, 1, 0, 1, 0][index];
            let fields = w::RecordFields {
                pair: statement.pair,
                request: statement.request,
                statement: checked(statement.identity())?,
                revision: offset + [1, 1, 2, 2, 3][index],
                previous: match index {
                    0 | 1 => statement.pair,
                    2 => w::digest(&raw[0]),
                    3 => w::digest(&raw[1]),
                    _ => w::digest(&raw[2]),
                },
                peer_record: if index == 0 {
                    [0; 32]
                } else {
                    w::digest(&raw[index - 1])
                },
                phase: phases[index],
                domain: domain as u8,
            };
            let mut body = checked(fields.body())?;
            body.extend(keys[domain].sign(&w::signature_message(&body)).to_bytes());
            raw[index] = body;
        }
        let records = raw
            .iter()
            .map(|raw| checked(w::Record::parse(raw, pair)))
            .collect::<Result<Vec<_>>>()?;
        Ok(v::Transaction { statement, records })
    }
    #[test]
    fn i5_terminal_metadata_requires_exact_signed_five_or_four_record_prefix() -> Result<()> {
        let copy = |transaction: &v::Transaction| v::Transaction {
            statement: transaction.statement.clone(),
            records: transaction.records.clone(),
        };
        for fence in [false, true] {
            let (pair, expected) =
                signed_terminal_for(10, false, w::Capacity::DposI5LocalV1, fence)?;
            let first = copy(&expected);
            let mut peer = copy(&expected);
            peer.records.truncate(4);
            assert!(i5_terminal_metadata_copy_needed(
                &pair, &expected, &first, &peer
            )?);
            // The existing RETAIN_TERMINAL API appends this exact signed fifth
            // record. Its complete result is an idempotent no-copy observation.
            peer.records.push(expected.records[4].clone());
            assert!(!i5_terminal_metadata_copy_needed(
                &pair, &expected, &first, &peer
            )?);
            assert!(!i5_terminal_metadata_copy_needed(
                &pair, &expected, &first, &peer
            )?);

            let mut incomplete = copy(&expected);
            incomplete.records.truncate(3);
            assert!(
                i5_terminal_metadata_copy_needed(&pair, &expected, &first, &incomplete).is_err()
            );
            incomplete = copy(&expected);
            incomplete.records.remove(3);
            assert!(
                i5_terminal_metadata_copy_needed(&pair, &expected, &first, &incomplete).is_err()
            );
            incomplete = copy(&expected);
            incomplete.records.truncate(4);
            assert!(
                i5_terminal_metadata_copy_needed(&pair, &expected, &incomplete, &peer).is_err()
            );
            assert!(i5_terminal_metadata_copy_needed(&pair, &incomplete, &first, &peer).is_err());

            let differently_signed =
                signed_statement(&pair, expected.statement.clone(), 11, false)?;
            assert!(
                i5_terminal_metadata_copy_needed(&pair, &expected, &differently_signed, &peer)
                    .is_err()
            );
            let mut changed = copy(&expected);
            changed.records.truncate(4);
            changed.records[3] = differently_signed.records[3].clone();
            assert!(i5_terminal_metadata_copy_needed(&pair, &expected, &first, &changed).is_err());
            changed = copy(&expected);
            changed.records.truncate(4);
            changed.records.swap(0, 1);
            assert!(i5_terminal_metadata_copy_needed(&pair, &expected, &first, &changed).is_err());
            changed = copy(&expected);
            changed.records.truncate(4);
            changed.records[3] = changed.records[2].clone();
            assert!(i5_terminal_metadata_copy_needed(&pair, &expected, &first, &changed).is_err());
            changed = copy(&peer);
            changed.statement.request[0] ^= 1;
            assert!(i5_terminal_metadata_copy_needed(&pair, &expected, &first, &changed).is_err());
            let abort = signed_statement(&pair, expected.statement.clone(), 10, true)?;
            assert!(i5_terminal_metadata_copy_needed(&pair, &expected, &first, &abort).is_err());
            assert!(i5_terminal_metadata_copy_needed(&pair, &abort, &abort, &abort).is_err());
            let mut foreign = pair;
            foreign.original[0] ^= 1;
            assert!(i5_terminal_metadata_copy_needed(&foreign, &expected, &first, &peer).is_err());
        }
        let (pair, terminal) = signed_terminal_for(0, false, w::Capacity::S28LocalV1, false)?;
        assert!(i5_terminal_metadata_copy_needed(&pair, &terminal, &terminal, &terminal).is_err());
        Ok(())
    }
    #[test]
    fn i5_unsealed_history_requires_signed_publish_parent_and_exact_request() -> Result<()> {
        let (pair, current) = signed_terminal_for(10, false, w::Capacity::DposI5LocalV1, false)?;
        let work = Path::new(l::PRIVATE_DPOS_I5).join("r/send");
        let mut binding = current.statement.native.clone();
        binding.parent = current.statement.native.head;
        binding.head = [61; 32];
        binding.public_record = [62; 32];
        binding.private_manifest = [63; 32];
        binding.command_kind = 2;
        let pending = StartupPendingNative {
            pre_statement: None,
            serial: 33,
            reconciled: false,
            unsealed: true,
            statement: None,
            binding,
            descriptor: b"retained-descriptor".to_vec(),
            intent: Vec::new(),
            control: [0; 32],
        };
        pending.check_i5_unsealed_parent(&work, &pair, &current)?;
        pending.check_uncommitted_serial(32)?;
        assert!(pending.check_uncommitted_serial(31).is_err());
        let mut request = pending.binding.encode().to_vec();
        l::blob(&mut request, &pending.descriptor)?;
        request.extend(16u64.to_be_bytes());
        request.extend(b"retained-archive");
        pending.check_request(&request)?;
        for at in [0, 201 + 4, request.len() - 1] {
            let mut wrong = request.clone();
            wrong[at] ^= 1;
            assert!(pending.check_request(&wrong).is_err());
        }
        for field in 0..6 {
            let mut wrong = pending.clone();
            match field {
                0 => wrong.binding.parent = [1; 32],
                1 => wrong.binding.public_record = current.statement.native.public_record,
                2 => wrong.binding.private_manifest = current.statement.native.private_manifest,
                3 => wrong.binding.command_kind = 1,
                4 => wrong.intent = vec![1],
                _ => wrong.control = [1; 32],
            }
            assert!(
                wrong
                    .check_i5_unsealed_parent(&work, &pair, &current)
                    .is_err()
            );
        }
        assert!(!pending.is_i5_unsealed_history(&work, w::Capacity::S28LocalV1));
        assert!(
            !pending.is_i5_unsealed_history(
                &Path::new(l::PRIVATE_DPOS_I5).join("p/send"),
                pair.capacity
            )
        );
        let (fence_pair, fence) = signed_terminal_for(10, false, w::Capacity::DposI5LocalV1, true)?;
        assert!(
            pending
                .check_i5_unsealed_parent(&work, &fence_pair, &fence)
                .is_err()
        );
        let names = ["archive", "descriptor", "native-binding"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert!(i5_unsealed_names(&names));
        for name in ["statement", "writer-0", "request-0-00", "committed"] {
            let mut wrong = names.clone();
            wrong.insert(name.to_owned());
            assert!(!i5_unsealed_names(&wrong));
        }
        Ok(())
    }
    #[test]
    fn w03_imported_pending_prefix_requires_signed_parent_and_authenticated_ordinals() -> Result<()>
    {
        assert!(w03_local_ordinals_match(&[], &[]));
        let (pair, template) = signed_terminal_for(0, false, w::Capacity::DposI5LocalV1, true)?;
        let mut initial = template.statement.clone();
        initial.kind = w::PUBLISH;
        initial.native.parent = [0; 32];
        initial.native.command_kind = 1;
        initial.next_session = [0; 32];
        initial.next_grants = [[0; 32]; 2];
        let initial = signed_statement(&pair, initial, 0, false)?;
        let fence = signed_statement(&pair, template.statement, 3, false)?;
        certificate(&pair, &initial)?;
        certificate(&pair, &fence)?;
        let mut binding = fence.statement.native.clone();
        binding.parent = fence.statement.native.head;
        binding.head = [61; 32];
        binding.public_record = [62; 32];
        binding.private_manifest = [63; 32];
        binding.command_kind = 2;
        let mut child = fence.statement.clone();
        child.kind = w::PUBLISH;
        child.generation += 1;
        child.session = fence.statement.next_session;
        child.next_session = [0; 32];
        child.next_grants = [[0; 32]; 2];
        child.native = binding.clone();
        let child = signed_statement(&pair, child, 6, false)?;
        certificate(&pair, &child)?;
        let mut later = child.statement.clone();
        later.native.parent = later.native.head;
        later.native.head = [64; 32];
        later.native.public_record = [65; 32];
        later.native.private_manifest = [66; 32];
        let later = signed_statement(&pair, later, 9, false)?;
        certificate(&pair, &later)?;
        let row = |transaction: &v::Transaction| -> Result<(u64, w::Statement)> {
            let proof = certificate(&pair, transaction)?;
            Ok((
                proof.records()[4].fields().revision,
                transaction.statement.clone(),
            ))
        };
        let prefix = vec![row(&initial)?, row(&fence)?];
        let completed = vec![row(&initial)?, row(&fence)?, row(&child)?, row(&later)?];
        for root in pndr_mailbox::pndr_s28_grant::WALLET_W03_S07_ROOTS {
            for role in ["p/send", "q/send"] {
                let work = Path::new(root).join(role);
                assert!(w03_sparse_first_matches(
                    &work,
                    2,
                    &binding,
                    &fence.statement,
                    checked(pair.identity())?
                ));
                assert!(w03_local_ordinals_match(
                    &[(2, binding.clone(), false)],
                    &prefix
                ));
                assert!(w03_local_ordinals_match(
                    &[
                        (2, binding.clone(), true),
                        (3, later.statement.native.clone(), true)
                    ],
                    &completed
                ));
                assert!(!w03_local_ordinals_match(
                    &[(26, binding.clone(), false)],
                    &prefix
                ));
                assert!(!w03_local_ordinals_match(
                    &[
                        (2, binding.clone(), false),
                        (3, later.statement.native.clone(), false)
                    ],
                    &prefix
                ));
                assert!(!w03_local_ordinals_match(
                    &[
                        (2, binding.clone(), true),
                        (4, later.statement.native.clone(), true)
                    ],
                    &completed
                ));
                assert!(!w03_local_ordinals_match(
                    &[(2, binding.clone(), true)],
                    &completed[1..]
                ));
                let mut wrong = fence.statement.clone();
                wrong.native.head = [71; 32];
                wrong.native.parent = [71; 32];
                let wrong = signed_statement(&pair, wrong, 3, false)?;
                certificate(&pair, &wrong)?;
                assert!(!w03_sparse_first_matches(
                    &work,
                    2,
                    &binding,
                    &wrong.statement,
                    checked(pair.identity())?
                ));
                let foreign = Path::new(root).parent().unwrap().join("r3").join(role);
                assert!(!w03_sparse_first_matches(
                    &foreign,
                    2,
                    &binding,
                    &fence.statement,
                    checked(pair.identity())?
                ));
            }
            assert!(!w03_imported_sender(&Path::new(root).join("r/send")));
        }
        let mut foreign = pair.clone();
        foreign.original[0] ^= 1;
        assert!(certificate(&foreign, &fence).is_err());
        Ok(())
    }

    #[test]
    fn i5_bare_history_requires_signed_current_fence_and_exact_unallocated_request() -> Result<()> {
        let (pair, current) = signed_terminal_for(0, false, w::Capacity::DposI5LocalV1, true)?;
        let work = Path::new(l::PRIVATE_DPOS_I5).join("r/send");
        let mut binding = current.statement.native.clone();
        binding.parent = current.statement.native.head;
        binding.head = [61; 32];
        binding.public_record = [62; 32];
        binding.private_manifest = [63; 32];
        binding.command_kind = 2;
        let pending = StartupPendingNative {
            pre_statement: None,
            serial: 15,
            reconciled: false,
            unsealed: false,
            statement: None,
            binding: binding.clone(),
            descriptor: b"retained-descriptor".to_vec(),
            intent: Vec::new(),
            control: [0; 32],
        };
        pending.check_i5_bare_parent(&work, &pair, &current)?;
        pending.check_uncommitted_serial(14)?;
        let mut request = binding.encode().to_vec();
        l::blob(&mut request, &pending.descriptor)?;
        request.extend(16u64.to_be_bytes());
        request.extend(b"retained-archive");
        pending.check_request(&request)?;
        for index in [0, 201 + 4, request.len() - 1] {
            let mut wrong = request.clone();
            wrong[index] ^= 1;
            assert!(pending.check_request(&wrong).is_err());
        }
        let tailed = [request.as_slice(), b"tail"].concat();
        for wrong in [&request[..request.len() - 1], tailed.as_slice()] {
            assert!(pending.check_request(wrong).is_err());
        }
        let mut wrong = v::Transaction {
            statement: current.statement.clone(),
            records: current.records.clone(),
        };
        wrong.statement.next_session[0] ^= 1;
        assert!(pending.check_i5_bare_parent(&work, &pair, &wrong).is_err());
        let mut wrong = v::Transaction {
            statement: current.statement.clone(),
            records: current.records.clone(),
        };
        wrong.records.pop();
        assert!(pending.check_i5_bare_parent(&work, &pair, &wrong).is_err());
        let mut wrong = v::Transaction {
            statement: current.statement.clone(),
            records: current.records.clone(),
        };
        wrong.records.push(wrong.records[0].clone());
        assert!(pending.check_i5_bare_parent(&work, &pair, &wrong).is_err());
        let mut wrong = pending.clone();
        wrong.binding.parent[0] ^= 1;
        assert!(wrong.check_i5_bare_parent(&work, &pair, &current).is_err());
        let mut wrong_pair = pair.clone();
        wrong_pair.original[0] ^= 1;
        assert!(
            pending
                .check_i5_bare_parent(&work, &wrong_pair, &current)
                .is_err()
        );
        let (publish_pair, publish) =
            signed_terminal_for(0, false, w::Capacity::DposI5LocalV1, false)?;
        assert!(
            pending
                .check_i5_bare_parent(&work, &publish_pair, &publish)
                .is_err()
        );
        for name in ["p/send", "q/send", "recovery/r/send"] {
            assert!(
                !pending
                    .is_i5_bare_history(&Path::new(l::PRIVATE_DPOS_I5).join(name), pair.capacity)
            );
        }
        assert!(!pending.is_i5_bare_history(&work, w::Capacity::S28LocalV1));
        for serial in [0, 14, 16] {
            let mut wrong = pending.clone();
            wrong.serial = serial;
            assert!(!wrong.is_i5_bare_history(&work, pair.capacity));
        }
        let mut names = [
            "archive",
            "capsule",
            "descriptor",
            "native-binding",
            "parent-committed",
            "restored-archive",
            "restored-descriptor",
            "stream",
            "writer-0",
            "writer-1",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<std::collections::BTreeSet<_>>();
        for role in [2, 3] {
            for suffix in ["exit", "request", "stderr", "stdout"] {
                names.insert(format!("owner-{role}.{suffix}"));
            }
        }
        assert!(i5_bare_names(&names));
        for name in [
            "statement",
            "intent",
            "request-0-00",
            "archive-slot-0",
            "committed",
        ] {
            let mut wrong = names.clone();
            wrong.insert(name.into());
            assert!(!i5_bare_names(&wrong));
        }
        names.remove("writer-1");
        assert!(!i5_bare_names(&names));
        Ok(())
    }

    fn bare_writer_enrollment(domain: usize) -> Result<j::Enrollment> {
        use ed25519_dalek::SigningKey;
        let key = SigningKey::from_bytes(&[41 + domain as u8; 32]);
        Ok(j::Enrollment {
            pin: p::Pin::new([9; 32], key.verifying_key().to_bytes(), &Metrics::default())?,
            namespace: [71 + domain as u8; 32],
            account: [73; 32],
            policy: [74; 32],
            lane: j::LaneFields {
                lane: [75; 32],
                config: [76; 32],
                writer_session: [77; 32],
                writer_grant: [78; 32],
                read_grant: [79; 32],
                recovery_grant: [80; 32],
                writer_generation: 1,
            },
            base_digest: [81; 32],
        })
    }
    fn signed_bare_writer(
        domain: usize,
        enrollment: &j::Enrollment,
        fields: &j::CapabilityFields,
    ) -> Result<Vec<u8>> {
        use ed25519_dalek::{Signer, SigningKey};
        let mut raw = b"PNDRJ12C\x01".to_vec();
        for id in [
            enrollment.pin.network(),
            enrollment.pin.service(),
            &fields.namespace,
            &fields.account,
            &fields.policy,
            &fields.lane,
            &fields.config,
            &fields.grant,
            &fields.session,
        ] {
            raw.extend(id);
        }
        raw.extend(fields.generation.to_be_bytes());
        raw.push(fields.right);
        l::need(raw.len() == j::CAP_BODY)?;
        let mut message = b"CEC-PNDR-S12E-AUTH\x01".to_vec();
        message.push(1);
        message.extend((raw.len() as u32).to_be_bytes());
        message.extend(&raw);
        raw.extend(
            SigningKey::from_bytes(&[41 + domain as u8; 32])
                .sign(&message)
                .to_bytes(),
        );
        Ok(raw)
    }
    #[test]
    fn i5_bare_retained_writers_require_signed_successor_and_exact_scope() -> Result<()> {
        let (pair, current) = signed_terminal_for(0, false, w::Capacity::DposI5LocalV1, true)?;
        let proof = certificate(&pair, &current)?;
        let scope = i5_bare_writer_scope(&pair, &proof)?;
        let mut reader = l::Cursor::new(&scope);
        reader.tag(b"PNDR-S12H-WRITER-SCOPE-v1\n")?;
        assert_eq!(reader.array::<32>()?, checked(pair.identity())?);
        assert_eq!(u64::from_be_bytes(reader.array()?), 2);
        assert_eq!(reader.array::<32>()?, current.statement.next_session);
        for index in [4, 3] {
            assert_eq!(
                u64::from_be_bytes(reader.array()?),
                current.records[index].fields().revision
            );
            assert_eq!(reader.array::<32>()?, current.records[index].identity());
        }
        reader.end()?;
        let mut foreign = pair.clone();
        foreign.original[0] ^= 1;
        assert!(i5_bare_writer_scope(&foreign, &proof).is_err());
        let work = Path::new(l::PRIVATE_DPOS_I5).join("r/send");
        let mut writers = [(0, [0; 32], [0; 32]); 2];
        for domain in 0..2 {
            let enrollment = bare_writer_enrollment(domain)?;
            let fields = cap_fields(
                &enrollment,
                j::WRITER,
                2,
                current.statement.next_session,
                current.statement.next_grants[domain],
            );
            let raw = signed_bare_writer(domain, &enrollment, &fields)?;
            let verified = i5_bare_writer(
                &enrollment,
                &proof,
                domain,
                &raw,
                &raw,
                None,
                &Metrics::default(),
            )?;
            let original_fields = cap_fields(
                &enrollment,
                j::WRITER,
                enrollment.lane.writer_generation,
                enrollment.lane.writer_session,
                enrollment.lane.writer_grant,
            );
            let original_raw = signed_bare_writer(domain, &enrollment, &original_fields)?;
            let original =
                j::Capability12::parse(&original_raw, &enrollment.pin, &Metrics::default())?;
            for existing in [&original, &verified] {
                i5_bare_writer(
                    &enrollment,
                    &proof,
                    domain,
                    &raw,
                    &raw,
                    Some(existing),
                    &Metrics::default(),
                )?;
            }
            for field in 0..9 {
                let mut wrong = original_fields.clone();
                match field {
                    0 => wrong.namespace[0] ^= 1,
                    1 => wrong.account[0] ^= 1,
                    2 => wrong.policy[0] ^= 1,
                    3 => wrong.lane[0] ^= 1,
                    4 => wrong.config[0] ^= 1,
                    5 => wrong.grant[0] ^= 1,
                    6 => wrong.session[0] ^= 1,
                    7 => wrong.generation += 10,
                    _ => {
                        wrong.right = j::READ;
                        wrong.generation = 0;
                        wrong.session = [0; 32];
                    }
                }
                let wrong_raw = signed_bare_writer(domain, &enrollment, &wrong)?;
                let wrong =
                    j::Capability12::parse(&wrong_raw, &enrollment.pin, &Metrics::default())?;
                assert!(
                    i5_bare_writer(
                        &enrollment,
                        &proof,
                        domain,
                        &raw,
                        &raw,
                        Some(&wrong),
                        &Metrics::default()
                    )
                    .is_err()
                );
            }
            writers[domain] = (
                verified.fields().generation,
                verified.fields().session,
                verified.fields().grant,
            );
            for field in 0..9 {
                let mut wrong = fields.clone();
                match field {
                    0 => wrong.namespace[0] ^= 1,
                    1 => wrong.account[0] ^= 1,
                    2 => wrong.policy[0] ^= 1,
                    3 => wrong.lane[0] ^= 1,
                    4 => wrong.config[0] ^= 1,
                    5 => wrong.grant[0] ^= 1,
                    6 => wrong.session[0] ^= 1,
                    7 => wrong.generation += 1,
                    _ => {
                        wrong.right = j::READ;
                        wrong.generation = 0;
                        wrong.session = [0; 32];
                    }
                }
                let wrong = signed_bare_writer(domain, &enrollment, &wrong)?;
                assert!(
                    i5_bare_writer(
                        &enrollment,
                        &proof,
                        domain,
                        &wrong,
                        &wrong,
                        None,
                        &Metrics::default()
                    )
                    .is_err()
                );
            }
            let mut tampered = raw.clone();
            *tampered.last_mut().ok_or(Error::Invalid)? ^= 1;
            assert!(
                i5_bare_writer(
                    &enrollment,
                    &proof,
                    domain,
                    &tampered,
                    &tampered,
                    None,
                    &Metrics::default()
                )
                .is_err()
            );
            for missing in [&[][..], &raw[..raw.len() - 1]] {
                assert!(
                    i5_bare_writer(
                        &enrollment,
                        &proof,
                        domain,
                        missing,
                        missing,
                        None,
                        &Metrics::default()
                    )
                    .is_err()
                );
                assert!(
                    i5_bare_writer(
                        &enrollment,
                        &proof,
                        domain,
                        &raw,
                        missing,
                        None,
                        &Metrics::default()
                    )
                    .is_err()
                );
            }
            let foreign = bare_writer_enrollment(1 - domain)?;
            assert!(
                i5_bare_writer(
                    &foreign,
                    &proof,
                    domain,
                    &raw,
                    &raw,
                    None,
                    &Metrics::default()
                )
                .is_err()
            );
            assert!(
                i5_bare_writer(
                    &enrollment,
                    &proof,
                    1 - domain,
                    &raw,
                    &raw,
                    None,
                    &Metrics::default()
                )
                .is_err()
            );
        }
        assert!(publication::s26_successor_fence_matches(
            &work,
            &proof,
            current.statement.native.head,
            writers
        ));
        Ok(())
    }

    #[test]
    fn i5_recovered_stage_files_authenticate_complete_set_and_refuse_damage() -> Result<()> {
        use ed25519_dalek::{Signer, SigningKey};
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let work = std::env::temp_dir().join(format!(
            "cec-i5-recovered-stages-{}-{}",
            std::process::id(),
            hex_id(&l::random()?)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&work)
            .map_err(|_| Error::StorageUnavailable)?;
        let _cleanup = Cleanup(work.clone());
        for path in [work.join("native-1"), work.join("fence")] {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(path)
                .map_err(|_| Error::StorageUnavailable)?;
        }
        let write = |path: &Path, bytes: &[u8]| -> Result<()> {
            std::fs::write(path, bytes).map_err(|_| Error::StorageUnavailable)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|_| Error::StorageUnavailable)
        };
        let reader = |path: &Path, maximum: usize| {
            let bytes = std::fs::read(path).map_err(|_| Error::StorageUnavailable)?;
            l::need(bytes.len() <= maximum)?;
            Ok(Zeroizing::new(bytes))
        };
        let metrics = Metrics::default();
        let enrollments = [bare_writer_enrollment(0)?, bare_writer_enrollment(1)?];
        let (mut pair, initial) = signed_terminal_for(0, false, w::Capacity::DposI5LocalV1, true)?;
        for domain in 0..2 {
            pair.domains[domain].service = *enrollments[domain].pin.service();
            pair.domains[domain].enrollment = enrollments[domain].identity(&metrics);
        }
        let sign = |domain: usize, tag: &[u8], kind: u8, mut body: Vec<u8>| {
            let mut message = tag.to_vec();
            message.push(kind);
            message.extend((body.len() as u32).to_be_bytes());
            message.extend(&body);
            body.extend(
                SigningKey::from_bytes(&[41 + domain as u8; 32])
                    .sign(&message)
                    .to_bytes(),
            );
            body
        };
        let control = b"PNDRS12V\x28synthetic retained control";
        let prior = b"synthetic retained ancestor";
        let mut receipts = [Vec::new(), Vec::new()];
        let mut protections = [Vec::new(), Vec::new()];
        let mut statement = initial.statement.clone();
        statement.pair = checked(pair.identity())?;
        for domain in 0..2 {
            let enrollment = &enrollments[domain];
            let mut members = Vec::new();
            let mut sets = Vec::new();
            for (ordinal, bytes) in [prior.as_slice(), control.as_slice()]
                .into_iter()
                .enumerate()
            {
                let object = [50 + ordinal as u8; 32];
                let grant = [60; 32];
                let request = [70 + ordinal as u8; 32];
                let mut raw = b"PNDRS09A\x01\x01".to_vec();
                for id in [
                    enrollment.pin.network(),
                    enrollment.pin.service(),
                    &enrollment.namespace,
                    &grant,
                    &request,
                    &object,
                ] {
                    raw.extend(id);
                }
                raw.extend((bytes.len() as u32).to_be_bytes());
                raw.extend(p::hash(bytes, &metrics));
                raw.extend((ordinal as u64 + 1).to_be_bytes());
                raw.extend(1u64.to_be_bytes());
                let raw = sign(domain, b"CEC-PNDR-S09-AUTH\x01", 2, raw);
                let receipt = p::Receipt::verify(
                    &raw,
                    &enrollment.pin,
                    &enrollment.namespace,
                    &object,
                    &metrics,
                )?;
                let member = a::Association::from_receipt(&receipt);
                let fields = a::ProtectedFields {
                    namespace: enrollment.namespace,
                    account: enrollment.account,
                    policy: enrollment.policy,
                    original_grant: [80; 32],
                    original_request: [90 + ordinal as u8; 32],
                    operation_grant: [80; 32],
                    operation_request: [90 + ordinal as u8; 32],
                    previous: [0; 32],
                    generation: 1,
                    admitted_at: 100,
                    recorded_at: 100,
                    until: 1000,
                    charge: 1,
                    units: a::set_units(std::slice::from_ref(&member))?,
                    step: 0,
                    members: vec![member.clone()],
                };
                let raw = sign(
                    domain,
                    b"CEC-PNDR-S10-AUTH\x01",
                    3,
                    fields.expected_body(&enrollment.pin)?,
                );
                let protected = a::Protected::verify(&raw, &enrollment.pin, &fields, &metrics)?;
                let mut reference = [0; 64];
                reference[..32].copy_from_slice(&fields.original_grant);
                reference[32..].copy_from_slice(&fields.original_request);
                sets.push(reference);
                members.push(encode_association(&member));
                receipts[domain].push(receipt);
                protections[domain].push(protected);
            }
            statement.intents[domain] = members[1];
            statement.closure[domain] = w::Closure {
                root: members[0],
                members,
                sets,
            };
        }
        let fence = signed_statement(&pair, statement.clone(), 0, false)?;
        let proof = certificate(&pair, &fence)?;
        let mut template = statement.clone();
        template.intents = [[0; 140]; 2];
        for closure in &mut template.closure {
            closure.members.pop();
        }
        let intent = checked(checked(w::Intent::new(template))?.encode())?;
        let mut current_statement = statement.clone();
        current_statement.request = [101; 32];
        current_statement.kind = w::PUBLISH;
        current_statement.generation = 2;
        current_statement.session = statement.next_session;
        current_statement.native.parent = statement.native.head;
        current_statement.native.head = [102; 32];
        current_statement.native.command_kind = 1;
        current_statement.expected = [[0; 112]; 2];
        current_statement.next_session = [0; 32];
        current_statement.next_grants = [[0; 32]; 2];
        let current = signed_statement(&pair, current_statement, 10, false)?;
        let latest = work.join("native-1");
        let dir = work.join("fence");
        for name in i5_fence_file_names() {
            write(&dir.join(name), &[])?;
        }
        write(&dir.join("committed"), &fence.encode()?)?;
        write(&dir.join("statement"), &checked(statement.encode())?)?;
        write(&dir.join("intent"), &intent)?;
        write(&dir.join("control-restored"), &intent)?;
        write(&dir.join("control"), control)?;
        write(&dir.join("publication-request"), &statement.request)?;
        write(&dir.join("next-session"), &statement.next_session)?;
        write(&latest.join("committed"), &current.encode()?)?;
        write(
            &latest.join("native-binding"),
            &current.statement.native.encode(),
        )?;
        let mut installed = Vec::new();
        let scope = i5_bare_writer_scope(&pair, &proof)?;
        for domain in 0..2 {
            let fields = cap_fields(
                &enrollments[domain],
                j::WRITER,
                2,
                statement.next_session,
                statement.next_grants[domain],
            );
            let raw = signed_bare_writer(domain, &enrollments[domain], &fields)?;
            installed.push(j::Capability12::parse(
                &raw,
                &enrollments[domain].pin,
                &metrics,
            )?);
            write(&work.join(format!("recovered-writer-{domain}")), &raw)?;
            write(&latest.join(format!("writer-{domain}")), &raw)?;
            write(
                &dir.join(format!("next-grant-{domain}")),
                &statement.next_grants[domain],
            )?;
            write(
                &dir.join(format!("receipt-{domain}-00")),
                receipts[domain][1].bytes(),
            )?;
            write(
                &dir.join(format!("request-{domain}-00")),
                &receipts[domain][1].fields().put_request,
            )?;
            write(
                &dir.join(format!("protected-{domain}-0")),
                protections[domain][1].bytes(),
            )?;
            write(
                &dir.join(format!("set-{domain}-0")),
                &protections[domain][1].fields().original_request,
            )?;
        }
        for name in ["recovered-writer-scope-2", "writer-scope-2"] {
            write(&work.join(name), &scope)?;
        }
        let check = |domain| {
            check_i5_recovered_entry_files(
                &work,
                &latest,
                &pair,
                &current,
                [
                    (&enrollments[0], &installed[0]),
                    (&enrollments[1], &installed[1]),
                ],
                (domain, 110),
                (&receipts[domain], &protections[domain]),
                &reader,
            )
        };
        for domain in 0..2 {
            assert_eq!(
                check(domain)?,
                [
                    "fence",
                    "recovered-writer-0",
                    "recovered-writer-1",
                    "recovered-writer-scope-2",
                    "writer-scope-2"
                ]
                .map(str::to_owned)
            );
        }
        // All disk mutations below are this disposable temp fixture only.
        std::fs::remove_file(work.join("writer-scope-2")).map_err(|_| Error::StorageUnavailable)?;
        assert!(check(0).is_err());
        write(&work.join("writer-scope-2"), &scope)?;
        let mut forged = installed[0].bytes().to_vec();
        *forged.last_mut().ok_or(Error::Invalid)? ^= 1;
        write(&work.join("recovered-writer-0"), &forged)?;
        assert!(check(0).is_err());
        write(&work.join("recovered-writer-0"), installed[0].bytes())?;
        std::fs::set_permissions(
            work.join("recovered-writer-0"),
            std::fs::Permissions::from_mode(0o604),
        )
        .map_err(|_| Error::StorageUnavailable)?;
        assert!(check(0).is_err());
        std::fs::set_permissions(
            work.join("recovered-writer-0"),
            std::fs::Permissions::from_mode(0o600),
        )
        .map_err(|_| Error::StorageUnavailable)?;
        write(&dir.join("unknown"), b"unrecognized metadata")?;
        assert!(check(0).is_err());
        std::fs::remove_file(dir.join("unknown")).map_err(|_| Error::StorageUnavailable)?;
        assert!(
            check_i5_recovered_entry_files(
                &work,
                &latest,
                &pair,
                &current,
                [
                    (&enrollments[1], &installed[1]),
                    (&enrollments[0], &installed[0])
                ],
                (0, 110),
                (&receipts[0], &protections[0]),
                &reader
            )
            .is_err()
        );
        assert!(
            check_i5_recovered_entry_files(
                &work,
                &latest,
                &pair,
                &current,
                [
                    (&enrollments[0], &installed[0]),
                    (&enrollments[1], &installed[1])
                ],
                (0, 110),
                (&receipts[0], &[]),
                &reader
            )
            .is_err()
        );
        // The installed successor remains in memory: losing the entire set
        // cannot turn this into an ordinary original-enrollment layout.
        std::fs::remove_dir_all(&dir).map_err(|_| Error::StorageUnavailable)?;
        for name in [
            "recovered-writer-0",
            "recovered-writer-1",
            "recovered-writer-scope-2",
            "writer-scope-2",
        ] {
            std::fs::remove_file(work.join(name)).map_err(|_| Error::StorageUnavailable)?;
        }
        assert!(check(0).is_err());
        Ok(())
    }

    #[test]
    fn p10_startup_rehydrates_only_authenticated_published_successor_without_minting() -> Result<()>
    {
        check_original_pair_published_restart(l::PRIVATE_DPOS_P10)
    }
    #[test]
    fn p11_startup_rehydrates_only_authenticated_published_successor_without_minting() -> Result<()>
    {
        check_original_pair_published_restart(l::PRIVATE_DPOS_P11)
    }
    #[test]
    fn dpos_s06_bob_restart_requires_complete_authenticated_successor() -> Result<()> {
        check_original_pair_published_restart(l::PRIVATE_DPOS_S06_PREFLIGHT)?;
        check_original_pair_published_restart(l::PRIVATE_DPOS_S06)
    }
    #[test]
    fn nam_s12_bob_restart_requires_complete_authenticated_successor() -> Result<()> {
        check_original_pair_published_restart(l::PRIVATE_NAM_S12_PREFLIGHT)?;
        check_original_pair_published_restart(l::PRIVATE_NAM_S12)
    }
    #[test]
    fn swaps_s04_bob_restart_requires_complete_authenticated_successor() -> Result<()> {
        for root in l::PRIVATE_SWAPS_S04_ROOTS {
            check_original_pair_published_restart(root)?;
        }
        Ok(())
    }
    fn check_original_pair_published_restart(selected_root: &str) -> Result<()> {
        let metrics = Metrics::default();
        let enrollments = [bare_writer_enrollment(0)?, bare_writer_enrollment(1)?];
        let (mut pair, initial) = signed_terminal_for(0, false, w::Capacity::DposI5LocalV1, true)?;
        for domain in 0..2 {
            let e = &enrollments[domain];
            pair.domains[domain] = w::Domain {
                service: *e.pin.service(),
                key: *e.pin.public_key(),
                enrollment: e.identity(&metrics),
            };
        }
        let mut fenced = initial.statement;
        fenced.pair = checked(pair.identity())?;
        let fence = signed_statement(&pair, fenced.clone(), 0, false)?;
        let mut published = fenced.clone();
        published.kind = w::PUBLISH;
        published.request = [50; 32];
        published.generation += 1;
        published.session = fenced.next_session;
        published.next_session = [0; 32];
        published.next_grants = [[0; 32]; 2];
        published.native.parent = fenced.native.head;
        published.native.head = [51; 32];
        published.native.command_kind = 2;
        let current = signed_statement(&pair, published.clone(), 10, false)?;
        let selected_role = if l::is_bob_same_pair_recovery_root(Path::new(selected_root)) {
            "q"
        } else {
            "p"
        };
        let work = Path::new(selected_root).join(selected_role).join("send");
        let frame = |entries: &[&v::Transaction]| -> Result<Vec<u8>> {
            let mut out =
                discovery_response_prefix(pair.capacity, &current.encode()?, entries.len())?;
            for entry in entries {
                l::blob(&mut out, &entry.encode()?)?;
            }
            Ok(out)
        };
        let history = frame(&[&fence, &current])?;
        let proof = check_i5_published_writer_context(
            &work,
            &pair,
            &current,
            &current,
            &published.native,
            &fence,
            &history,
        )?;
        let mut original = Vec::new();
        let mut saved = Vec::new();
        for domain in 0..2 {
            let e = &enrollments[domain];
            let old = cap_fields(
                e,
                j::WRITER,
                e.lane.writer_generation,
                e.lane.writer_session,
                e.lane.writer_grant,
            );
            original.push(j::Capability12::parse(
                &signed_bare_writer(domain, e, &old)?,
                &e.pin,
                &metrics,
            )?);
            saved.push(signed_bare_writer(
                domain,
                e,
                &cap_fields(
                    e,
                    j::WRITER,
                    2,
                    fenced.next_session,
                    fenced.next_grants[domain],
                ),
            )?);
        }
        let scope = i5_bare_writer_scope(&pair, &proof)?;
        let check = |work: &Path, values: &[Vec<u8>], retained: &[Vec<u8>], scope: &[u8]| {
            checked_published_restart_writers(
                work,
                &pair,
                &proof,
                std::array::from_fn(|domain| {
                    (
                        &enrollments[domain],
                        values[domain].as_slice(),
                        retained[domain].as_slice(),
                        Some(&original[domain]),
                    )
                }),
                [scope, scope],
                &metrics,
            )
        };
        // The exact authenticator called by startup replaces original generation1
        // only with both already-issued verified generation2 credentials. It
        // receives no issuer seed, provider mutator or key-generation capability.
        assert!(published_successor_restart_work(&work));
        let installed = check(&work, &saved, &saved, &scope)?;
        // Cold reopening must retain this writer for another publication, not
        // require a second FENCE or a fresh grant. Discovery authenticates the
        // complete prefix; this checks the exact startup gate at its newer tip.
        let mut later = published.clone();
        later.request = [52; 32];
        later.native.parent = published.native.head;
        later.native.head = [53; 32];
        let later = signed_statement(&pair, later, 20, false)?;
        let mut later_history = discovery_response_prefix(pair.capacity, &later.encode()?, 3)?;
        for entry in [&fence, &current, &later] {
            l::blob(&mut later_history, &entry.encode()?)?;
        }
        let later_proof = check_i5_published_writer_context(
            &work,
            &pair,
            &later,
            &later,
            &later.statement.native,
            &fence,
            &later_history,
        )?;
        assert!(later_proof.statement() == proof.statement());
        let later_scope = i5_bare_writer_scope(&pair, &later_proof)?;
        assert_eq!(scope, later_scope);
        let reopened = check(&work, &saved, &saved, &later_scope)?;
        for domain in 0..2 {
            assert_eq!(installed[domain].bytes(), reopened[domain].bytes());
        }
        // The same authenticated successor remains valid at the retained I5
        // service path, without opening any historical fixture or private key.
        let i5_work = Path::new(l::PRIVATE_DPOS_I5).join("r/send");
        let _ = check_i5_published_writer_context(
            &i5_work,
            &pair,
            &current,
            &current,
            &published.native,
            &fence,
            &history,
        )?;
        let i5_installed = check(&i5_work, &saved, &saved, &scope)?;
        for domain in 0..2 {
            assert_eq!(i5_installed[domain].bytes(), installed[domain].bytes());
            assert_eq!(original[domain].fields().generation, 1);
            assert_eq!(installed[domain].fields().generation, 2);
            assert!(installed[domain].bytes() == saved[domain]);
            assert_eq!(installed[domain].fields().session, fenced.next_session);
            assert_eq!(installed[domain].fields().grant, fenced.next_grants[domain]);
        }
        for incomplete in [frame(&[&current])?, frame(&[&fence, &fence, &current])?] {
            assert!(
                check_i5_published_writer_context(
                    &work,
                    &pair,
                    &current,
                    &current,
                    &published.native,
                    &fence,
                    &incomplete
                )
                .is_err()
            );
        }
        for field in [0, 1] {
            let mut wrong = published.clone();
            if field == 0 {
                wrong.session = fenced.session;
            } else {
                wrong.generation = 1;
            }
            let wrong = signed_statement(&pair, wrong, 10, false)?;
            assert!(
                check_i5_published_writer_context(
                    &work,
                    &pair,
                    &wrong,
                    &wrong,
                    &wrong.statement.native,
                    &fence,
                    &history
                )
                .is_err()
            );
        }
        for domain in 0..2 {
            for field in 0..3 {
                let mut values = saved.clone();
                let e = &enrollments[domain];
                let mut fields = cap_fields(
                    e,
                    j::WRITER,
                    2,
                    fenced.next_session,
                    fenced.next_grants[domain],
                );
                match field {
                    0 => fields.grant = fenced.next_grants[1 - domain],
                    1 => fields.session = fenced.session,
                    _ => fields.generation = 1,
                }
                values[domain] = signed_bare_writer(domain, e, &fields)?;
                assert!(check(&work, &values, &values, &scope).is_err());
            }
            let mut missing = saved.clone();
            missing[domain].clear();
            assert!(check(&work, &missing, &saved, &scope).is_err());
            let mut old_retained = saved.clone();
            old_retained[domain] = original[domain].bytes().to_vec();
            assert!(check(&work, &saved, &old_retained, &scope).is_err());
        }
        let mut swapped = saved.clone();
        swapped.swap(0, 1);
        assert!(check(&work, &swapped, &swapped, &scope).is_err());
        assert!(check(&work, &saved, &saved, b"missing authenticated scope").is_err());
        let run = Path::new(selected_root);
        let other_role = if selected_role == "q" { "p" } else { "q" };
        for wrong in [
            run.join(other_role).join("send"),
            run.join(selected_role).join("recv"),
            PathBuf::from(format!("{selected_root}/{selected_role}/./send")),
        ]
        .into_iter()
        .chain(
            ["run-00", "run-01", "run-02", "run-03", "run-04", "run-05"]
                .into_iter()
                .map(|name| run.parent().unwrap().join(name).join("p/send"))
                .filter(|path| path != &work),
        ) {
            assert!(!published_successor_restart_work(&wrong));
            assert!(check(&wrong, &saved, &saved, &scope).is_err());
            assert!(
                check_i5_published_writer_context(
                    &wrong,
                    &pair,
                    &current,
                    &current,
                    &published.native,
                    &fence,
                    &history
                )
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "authorized fresh I5 R1 published service certificates/capabilities read-only; no services"]
    fn i5_restored_published_writer_authenticates_existing_successor_without_minting() -> Result<()>
    {
        let root = Path::new(l::PRIVATE_DPOS_I5).join("r");
        let work = root.join("send");
        let dir = work.join("native-16");
        let enrollment = l::read(&root.join("enrollment"), 16384)?;
        let mut reader = l::Cursor::new(&enrollment);
        reader.tag(b"PNDRS17EN\x01")?;
        let pair = checked(w::Pair::parse_for_capacity(
            reader.blob(4096)?,
            w::Capacity::DposI5LocalV1,
        ))?;
        let paths = [
            root.join("enrollment"),
            root.join("sa/config"),
            root.join("sb/config"),
            work.join("fence/committed"),
            work.join("recovered-writer-0"),
            work.join("recovered-writer-1"),
            work.join("recovered-writer-scope-2"),
            work.join("writer-scope-2"),
            dir.join("committed"),
            dir.join("native-binding"),
            dir.join("writer-0"),
            dir.join("writer-1"),
        ];
        let snapshot = || -> Result<Vec<p::Id>> {
            paths
                .iter()
                .map(|path| {
                    Ok(p::hash(
                        &l::read(path, pair.capacity.max_body())?,
                        &Metrics::default(),
                    ))
                })
                .collect()
        };
        let before = snapshot()?;
        let current = v::Transaction::parse(
            &l::read(&dir.join("committed"), pair.capacity.max_body())?,
            &pair,
        )?;
        let fence = v::Transaction::parse(
            &l::read(&work.join("fence/committed"), pair.capacity.max_body())?,
            &pair,
        )?;
        let binding = checked(w::NativeBinding::parse(&l::read(
            &dir.join("native-binding"),
            201,
        )?))?;
        let frame = |transactions: &[&v::Transaction]| -> Result<Vec<u8>> {
            let mut raw =
                discovery_response_prefix(pair.capacity, &current.encode()?, transactions.len())?;
            for transaction in transactions {
                l::blob(&mut raw, &transaction.encode()?)?;
            }
            Ok(raw)
        };
        // Real retained full certificates exercise the narrow context gate.
        // This prefix is DATA only: no fresh provider inventory is claimed here.
        let discovery = frame(&[&fence, &current])?;
        let proof = check_i5_published_writer_context(
            &work, &pair, &current, &current, &binding, &fence, &discovery,
        )?;
        let mut writers = [(0, [0; 32], [0; 32]); 2];
        for domain in 0..2 {
            let config = l::read(
                &root.join(["sa/config", "sb/config"][domain]),
                j::MAX_CONFIG12,
            )?;
            let mut outer = l::Cursor::new(&config);
            outer.tag(b"PNDRJ12F\x01")?;
            outer.blob(j::MAX_CONFIG12)?;
            let journal = outer.blob(j::MAX_CONFIG12)?;
            outer.end()?;
            l::need(journal.len() == 444 + 3 * j::CAP_LEN12)?;
            let pin = p::Pin::new(
                pair.original[..32].try_into().map_err(|_| Error::Invalid)?,
                pair.domains[domain].key,
                &Metrics::default(),
            )?;
            let enrolled = j::Enrollment::parse(&journal[..444], &pin, &Metrics::default())?;
            l::need(enrolled.identity(&Metrics::default()) == pair.domains[domain].enrollment)?;
            let original = j::Capability12::parse(
                &journal[444..444 + j::CAP_LEN12],
                &pin,
                &Metrics::default(),
            )?;
            let saved = l::read(
                &work.join(format!("recovered-writer-{domain}")),
                j::CAP_LEN12,
            )?;
            let latest = l::read(&dir.join(format!("writer-{domain}")), j::CAP_LEN12)?;
            let writer = i5_bare_writer(
                &enrolled,
                &proof,
                domain,
                &saved,
                &latest,
                Some(&original),
                &Metrics::default(),
            )?;
            i5_bare_writer(
                &enrolled,
                &proof,
                domain,
                &saved,
                &latest,
                Some(&writer),
                &Metrics::default(),
            )?;
            let fields = writer.fields();
            writers[domain] = (fields.generation, fields.session, fields.grant);
            for missing in [&[][..], &saved[..saved.len() - 1]] {
                assert!(
                    i5_bare_writer(
                        &enrolled,
                        &proof,
                        domain,
                        missing,
                        missing,
                        Some(&original),
                        &Metrics::default()
                    )
                    .is_err()
                );
                assert!(
                    i5_bare_writer(
                        &enrolled,
                        &proof,
                        domain,
                        &saved,
                        missing,
                        Some(&original),
                        &Metrics::default()
                    )
                    .is_err()
                );
            }
            assert!(
                i5_bare_writer(
                    &enrolled,
                    &proof,
                    1 - domain,
                    &saved,
                    &latest,
                    Some(&original),
                    &Metrics::default()
                )
                .is_err()
            );
        }
        assert!(publication::s26_successor_fence_matches(
            &work,
            &proof,
            fence.statement.native.head,
            writers
        ));
        let scope = i5_bare_writer_scope(&pair, &proof)?;
        for name in ["recovered-writer-scope-2", "writer-scope-2"] {
            assert!(l::read(&work.join(name), 4096)?.as_slice() == scope);
        }
        let mut wrong = binding.clone();
        wrong.archive_digest[0] ^= 1;
        assert!(
            check_i5_published_writer_context(
                &work, &pair, &current, &current, &wrong, &fence, &discovery
            )
            .is_err()
        );
        let mut incomplete = v::Transaction {
            statement: current.statement.clone(),
            records: current.records.clone(),
        };
        incomplete.records.pop();
        assert!(
            check_i5_published_writer_context(
                &work,
                &pair,
                &incomplete,
                &current,
                &binding,
                &fence,
                &discovery
            )
            .is_err()
        );
        let mut wrong = v::Transaction {
            statement: current.statement.clone(),
            records: current.records.clone(),
        };
        wrong.statement.session[0] ^= 1;
        assert!(
            check_i5_published_writer_context(
                &work, &pair, &wrong, &current, &binding, &fence, &discovery
            )
            .is_err()
        );
        assert!(
            check_i5_published_writer_context(
                &work, &pair, &current, &wrong, &binding, &fence, &discovery
            )
            .is_err()
        );
        let mut foreign = pair.clone();
        foreign.original[0] ^= 1;
        assert!(
            check_i5_published_writer_context(
                &work, &foreign, &current, &current, &binding, &fence, &discovery
            )
            .is_err()
        );
        for transactions in [vec![&current], vec![&fence, &fence]] {
            assert!(
                check_i5_published_writer_context(
                    &work,
                    &pair,
                    &current,
                    &current,
                    &binding,
                    &fence,
                    &frame(&transactions)?
                )
                .is_err()
            );
        }
        for wrong in [
            root.join("other/send"),
            Path::new(l::PRIVATE_DPOS_I5).join("q/send"),
            PathBuf::from(format!("{}/./send", root.display())),
        ] {
            assert!(
                check_i5_published_writer_context(
                    &wrong, &pair, &current, &current, &binding, &fence, &discovery
                )
                .is_err()
            );
        }
        assert!(snapshot()? == before);
        Ok(())
    }

    #[test]
    fn i5_signed_inventory_keeps_bare_and_sealed_pending_fence_successor() -> Result<()> {
        check_signed_inventory_with_sealed_pending_successor(
            &Path::new(l::PRIVATE_DPOS_I5).join("r/send"),
        )
    }

    #[test]
    fn s06_sealed_private_pending_reuses_signed_inventory_and_original_successor() -> Result<()> {
        // These paths are scope DATA only. The shared fixture uses in-memory
        // signed records and objects; it never opens retained run directories.
        for root in [l::PRIVATE_DPOS_S06_PREFLIGHT, l::PRIVATE_DPOS_S06] {
            check_signed_inventory_with_sealed_pending_successor(&Path::new(root).join("q/send"))?;
        }
        Ok(())
    }

    fn check_signed_inventory_with_sealed_pending_successor(sealed_work: &Path) -> Result<()> {
        let (pair, template) = signed_terminal_for(0, false, w::Capacity::DposI5LocalV1, false)?;
        let work = Path::new(l::PRIVATE_DPOS_I5).join("r/send");
        let mut maps: [std::collections::BTreeMap<[u8; 140], Vec<u8>>; 2] = Default::default();
        let mut rows = Vec::new();
        let mut transactions = Vec::new();
        let mut previous: Option<w::Statement> = None;
        for serial in 1..=14u8 {
            let mut statement = template.statement.clone();
            statement.request = [serial; 32];
            statement.native.parent = previous.as_ref().map_or([0; 32], |s| s.native.head);
            statement.native.head = [serial; 32];
            statement.native.private_manifest = [serial + 20; 32];
            statement.native.public_record = [serial + 40; 32];
            statement.native.command_kind = if serial == 1 { 3 } else { 2 };
            let capsule = [b"PNDRS12R\x28".as_slice(), &[serial]].concat();
            let stream = vec![serial; 19];
            let control = [b"PNDRS12V\x28".as_slice(), &[serial]].concat();
            for domain in 0..2 {
                let mut members = previous
                    .as_ref()
                    .map_or(Vec::new(), |s| s.closure[domain].members.clone());
                let mut associations = Vec::new();
                for (ordinal, bytes) in [&capsule, &stream, &control].into_iter().enumerate() {
                    let association = encode_association(&a::Association {
                        object: [serial * 3 + ordinal as u8; 32],
                        length: bytes.len() as u32,
                        digest: p::hash(bytes, &Metrics::default()),
                        grant: [domain as u8 + 1; 32],
                        generation: 1,
                        request: [serial * 3 + ordinal as u8; 32],
                    });
                    maps[domain].insert(association, bytes.clone());
                    members.push(association);
                    associations.push(association);
                }
                statement.intents[domain] = associations[2];
                statement.closure[domain] = w::Closure {
                    root: associations[0],
                    members,
                    sets: vec![[serial; 64]],
                };
            }
            let transaction =
                signed_statement(&pair, statement.clone(), u64::from(serial) * 3, false)?;
            let proof = certificate(&pair, &transaction)?;
            rows.push((proof.records()[4].fields().revision, statement.clone()));
            transactions.push(transaction);
            previous = Some(statement);
        }
        let mut fence = previous.ok_or(Error::Invalid)?;
        fence.request = [91; 32];
        fence.kind = w::FENCE;
        fence.native.parent = fence.native.head;
        fence.next_session = [92; 32];
        fence.next_grants = [[93; 32], [94; 32]];
        let control = b"PNDRS12V\x28fence".to_vec();
        for domain in 0..2 {
            let association = encode_association(&a::Association {
                object: [95; 32],
                length: control.len() as u32,
                digest: p::hash(&control, &Metrics::default()),
                grant: [domain as u8 + 1; 32],
                generation: 1,
                request: [95; 32],
            });
            maps[domain].insert(association, control.clone());
            fence.intents[domain] = association;
            fence.closure[domain].members.push(association);
        }
        let current = signed_statement(&pair, fence.clone(), 60, false)?;
        certificate(&pair, &current)?;
        rows.push((current.records[4].fields().revision, fence.clone()));
        // The real discovery shortcut checks identical complete certificates
        // in both domains before rebuilding the full authenticated inventory.
        for transaction in transactions.iter().chain(std::iter::once(&current)) {
            let peer = v::Transaction::parse(&transaction.encode()?, &pair)?;
            assert!(complete_terminal_retry(
                &pair,
                &transaction.statement,
                transaction,
                &peer
            )?);
        }
        rows.reverse();
        let (copies, completed) = s26::native_inventory(&work, &pair, &fence, &rows, &maps)?;
        assert_eq!(completed, 14);
        assert_eq!(copies.len(), 14 * 3 + 1);
        assert_eq!(copies.iter().filter(|(kind, _)| *kind == 0).count(), 14);
        assert_eq!(copies.last(), Some(&(2, control)));
        let mut pending = StartupPendingNative {
            pre_statement: None,
            serial: 15,
            reconciled: false,
            unsealed: false,
            statement: None,
            binding: fence.native.clone(),
            descriptor: b"retained-descriptor".to_vec(),
            intent: Vec::new(),
            control: [0; 32],
        };
        pending.binding.parent = fence.native.head;
        pending.binding.head = [96; 32];
        pending.binding.public_record = [97; 32];
        pending.binding.private_manifest = [98; 32];
        pending.binding.command_kind = 2;
        pending.check_i5_bare_parent(&work, &pair, &current)?;
        pending.check_uncommitted_serial(completed)?;
        for serial in [completed - 1, completed + 1] {
            assert!(pending.check_uncommitted_serial(serial).is_err());
        }
        // The unallocated candidate supplies no statement/control and cannot
        // remove a physical member or hide an incomplete committed predecessor.
        assert!(StartupPendingNative::matching(Some(&pending), &fence, b"", b"").is_none());
        let mut missing = maps.clone();
        missing[1].remove(&transactions[0].statement.closure[1].root);
        assert!(s26::native_inventory(&work, &pair, &fence, &rows, &missing).is_err());
        let mut tampered = maps.clone();
        tampered[0]
            .get_mut(&transactions[0].statement.closure[0].root)
            .ok_or(Error::Invalid)?[0] ^= 1;
        assert!(s26::native_inventory(&work, &pair, &fence, &rows, &tampered).is_err());
        let mut incomplete = v::Transaction::parse(&current.encode()?, &pair)?;
        incomplete.records.pop();
        assert!(!complete_terminal_retry(
            &pair,
            &fence,
            &current,
            &incomplete
        )?);
        let mut foreign = pair.clone();
        foreign.original[0] ^= 1;
        assert!(s26::native_inventory(&work, &foreign, &fence, &rows, &maps).is_err());
        assert!(
            s26::native_inventory(&work, &pair, &fence, &rows[..rows.len() - 1], &maps).is_err()
        );

        // Reuse the signed complete history above. A later sealed kind1
        // candidate must restore this same FENCE successor before its retained
        // writer/material can be checked; it supplies no completed inventory.
        let work = sealed_work.to_path_buf();
        transactions.push(current);
        let mut published = fence.clone();
        published.kind = w::PUBLISH;
        published.request = [100; 32];
        published.generation += 1;
        published.session = fence.next_session;
        published.next_session = [0; 32];
        published.next_grants = [[0; 32]; 2];
        published.native.parent = fence.native.head;
        published.native.head = [101; 32];
        published.native.private_manifest = [102; 32];
        published.native.public_record = [103; 32];
        published.native.command_kind = 2;
        for domain in 0..2 {
            let mut associations = Vec::new();
            for (ordinal, bytes) in [
                b"PNDRS12R\x28post-fence".as_slice(),
                b"post-fence-stream",
                b"PNDRS12V\x28post-fence",
            ]
            .into_iter()
            .enumerate()
            {
                let association = encode_association(&a::Association {
                    object: [110 + ordinal as u8; 32],
                    length: bytes.len() as u32,
                    digest: p::hash(bytes, &Metrics::default()),
                    grant: [domain as u8 + 1; 32],
                    generation: 1,
                    request: [110 + ordinal as u8; 32],
                });
                maps[domain].insert(association, bytes.to_vec());
                published.closure[domain].members.push(association);
                associations.push(association);
            }
            published.intents[domain] = associations[2];
            published.closure[domain].root = associations[0];
            published.closure[domain].sets.push([113; 64]);
        }
        let parent = signed_statement(&pair, published.clone(), 80, false)?;
        transactions.push(v::Transaction::parse(&parent.encode()?, &pair)?);
        let mut sealed = published;
        sealed.request = [119; 32];
        sealed.native.parent = parent.statement.native.head;
        sealed.native.head = [120; 32];
        sealed.native.private_manifest = [121; 32];
        sealed.native.command_kind = 1;
        let pending = StartupPendingNative {
            pre_statement: None,
            serial: 16,
            reconciled: false,
            unsealed: false,
            binding: sealed.native.clone(),
            statement: Some(sealed.clone()),
            descriptor: b"retained-descriptor".to_vec(),
            intent: Vec::new(),
            control: [122; 32],
        };
        let prefix = |work: &Path,
                      pending: &StartupPendingNative,
                      selected: &v::Transaction,
                      history: &[v::Transaction]| {
            i5_sealed_pending_prefix(work, &pair, pending, &parent, selected, history, &maps)
        };
        assert!(pending.is_i5_sealed_private(&work, pair.capacity));
        pending.check_uncommitted_parent(&work, &pair, &parent)?;
        let response = prefix(&work, &pending, &parent, &transactions)?;
        let saved_fence = &transactions[14];
        let proof = check_i5_published_writer_context(
            &work,
            &pair,
            &parent,
            &parent,
            &parent.statement.native,
            saved_fence,
            &response,
        )?;
        // An already settled exact candidate is also legal CURRENT during
        // restoration. A different signed candidate is never a replacement.
        let selected = signed_statement(&pair, sealed.clone(), 100, false)?;
        prefix(&work, &pending, &selected, &transactions)?;
        sealed.request[0] ^= 1;
        let foreign_selected = signed_statement(&pair, sealed, 100, false)?;
        assert!(prefix(&work, &pending, &foreign_selected, &transactions).is_err());
        assert!(prefix(&work, &pending, &parent, &transactions[1..]).is_err());
        let mut foreign_work = vec![Path::new(l::PRIVATE_DPOS_I5).join("q/send")];
        for root in [l::PRIVATE_DPOS_S06_PREFLIGHT, l::PRIVATE_DPOS_S06] {
            foreign_work.extend([
                Path::new(root).join("p/send"),
                Path::new(root).join("r/send"),
                Path::new(root).join("q/recv"),
                Path::new(root).join("q/routes/foreign/send"),
                PathBuf::from(format!("{root}/q/./send")),
                Path::new(root)
                    .parent()
                    .unwrap()
                    .join("run-unadmitted/q/send"),
            ]);
        }
        for foreign in foreign_work {
            assert!(!sealed_private_restart_work(&foreign));
            assert!(!pending.is_i5_sealed_private(&foreign, pair.capacity));
            assert!(prefix(&foreign, &pending, &parent, &transactions).is_err());
        }
        for change in 0..9 {
            let mut wrong = pending.clone();
            match change {
                0 => {
                    wrong.statement.as_mut().ok_or(Error::Invalid)?.capacity =
                        w::Capacity::S28LocalV1
                }
                1 => wrong.binding.parent[0] ^= 1,
                2 => wrong.binding.archive_digest[0] ^= 1,
                3 => wrong.statement.as_mut().ok_or(Error::Invalid)?.session[0] ^= 1,
                4 => wrong.statement.as_mut().ok_or(Error::Invalid)?.generation += 1,
                _ => {
                    let statement = wrong.statement.as_mut().ok_or(Error::Invalid)?;
                    match change {
                        5 => statement.native.public_record[0] ^= 1,
                        6 => statement.native.head = statement.native.parent,
                        7 => statement.native.command_kind = 2,
                        _ => statement.native.parent[0] ^= 1,
                    }
                    wrong.binding = statement.native.clone();
                }
            }
            assert!(prefix(&work, &wrong, &parent, &transactions).is_err());
        }
        for domain in 0..2 {
            let enrollment = bare_writer_enrollment(domain)?;
            let fields = cap_fields(
                &enrollment,
                j::WRITER,
                parent.statement.generation,
                parent.statement.session,
                fence.next_grants[domain],
            );
            let raw = signed_bare_writer(domain, &enrollment, &fields)?;
            let original_raw = signed_bare_writer(
                domain,
                &enrollment,
                &cap_fields(
                    &enrollment,
                    j::WRITER,
                    enrollment.lane.writer_generation,
                    enrollment.lane.writer_session,
                    enrollment.lane.writer_grant,
                ),
            )?;
            let original =
                j::Capability12::parse(&original_raw, &enrollment.pin, &Metrics::default())?;
            let writer = i5_bare_writer(
                &enrollment,
                &proof,
                domain,
                &raw,
                &raw,
                Some(&original),
                &Metrics::default(),
            )?;
            i5_bare_writer(
                &enrollment,
                &proof,
                domain,
                &raw,
                &raw,
                Some(&writer),
                &Metrics::default(),
            )?;
            let mut wrong_fields = fields;
            wrong_fields.policy[0] ^= 1;
            let wrong = signed_bare_writer(domain, &enrollment, &wrong_fields)?;
            assert!(
                i5_bare_writer(
                    &enrollment,
                    &proof,
                    domain,
                    &raw,
                    &wrong,
                    None,
                    &Metrics::default()
                )
                .is_err()
            );
            assert!(
                i5_bare_writer(
                    &enrollment,
                    &proof,
                    domain,
                    &[],
                    &raw,
                    None,
                    &Metrics::default()
                )
                .is_err()
            );
        }
        // The same signed parent/FENCE admits only undecided private DATA.
        // One authentic physical control copy is enough to retain this exact
        // candidate; it never makes the missing peer copy available/protected.
        use ed25519_dalek::{Signer, SigningKey};
        let enrollment = bare_writer_enrollment(0)?;
        let control = b"PNDRS12V\x28partial private control";
        let mut raw = b"PNDRS09A\x01\x01".to_vec();
        for id in [
            enrollment.pin.network(),
            enrollment.pin.service(),
            &enrollment.namespace,
            &[123; 32],
            &[124; 32],
            &[124; 32],
        ] {
            raw.extend(id);
        }
        raw.extend((control.len() as u32).to_be_bytes());
        raw.extend(p::hash(control, &Metrics::default()));
        raw.extend(1u64.to_be_bytes());
        raw.extend(1u64.to_be_bytes());
        let mut message = b"CEC-PNDR-S09-AUTH\x01".to_vec();
        message.push(2);
        message.extend((raw.len() as u32).to_be_bytes());
        message.extend(&raw);
        raw.extend(SigningKey::from_bytes(&[41; 32]).sign(&message).to_bytes());
        let receipt = p::Receipt::verify(
            &raw,
            &enrollment.pin,
            &enrollment.namespace,
            &[124; 32],
            &Metrics::default(),
        )?;
        let first = a::Association::from_receipt(&receipt);
        let mut peer = first.clone();
        peer.object = [125; 32];
        peer.request = [125; 32];
        let mut partial = pending.clone();
        partial.control = p::hash(control, &Metrics::default());
        let statement = partial.statement.as_mut().ok_or(Error::Invalid)?;
        statement.intents = [encode_association(&first), encode_association(&peer)];
        for domain in 0..2 {
            statement.closure[domain]
                .members
                .push(statement.intents[domain]);
            statement.closure[domain]
                .sets
                .push([126 + domain as u8; 64]);
        }
        partial.intent = checked(checked(statement.intent())?.encode())?;
        partial.check_uncommitted_parent(&work, &pair, &parent)?;
        assert!(
            !partial
                .is_i5_sealed_private(&Path::new(l::PRIVATE_DPOS_I5).join("q/send"), pair.capacity)
        );
        assert!(!partial.is_i5_sealed_private(&work, w::Capacity::S28LocalV1));
        assert!(check_uncommitted_control(
            &first,
            control,
            std::slice::from_ref(&receipt),
            &[control.to_vec()],
            Some(receipt.bytes())
        )?);
        let peer_visible = check_uncommitted_control(&peer, control, &[], &[], None)?;
        assert!(!peer_visible);
        assert!(
            check_uncommitted_control(&peer, control, &[], &[], Some(receipt.bytes())).is_err()
        );
        assert!(
            check_uncommitted_control_protection(
                &peer,
                peer_visible,
                &[0; 64],
                b"retained-protection",
                &[]
            )
            .is_err()
        );
        let mut changed = control.to_vec();
        *changed.last_mut().ok_or(Error::Invalid)? ^= 1;
        assert!(
            check_uncommitted_control(
                &first,
                &changed,
                std::slice::from_ref(&receipt),
                &[control.to_vec()],
                None
            )
            .is_err()
        );
        let mut physical = maps.clone();
        physical[0].insert(encode_association(&first), control.to_vec());
        let counts = physical.each_ref().map(std::collections::BTreeMap::len);
        let response = i5_sealed_pending_prefix(
            &work,
            &pair,
            &partial,
            &parent,
            &parent,
            &transactions,
            &physical,
        )?;
        check_i5_published_writer_context(
            &work,
            &pair,
            &parent,
            &parent,
            &parent.statement.native,
            saved_fence,
            &response,
        )?;
        assert_eq!(
            physical.each_ref().map(std::collections::BTreeMap::len),
            counts
        );
        assert!(physical[0].contains_key(&encode_association(&first)));
        assert!(!physical[1].contains_key(&encode_association(&peer)));
        assert!(no_retained_transaction([
            Err(Error::MissingObject),
            Err(Error::MissingObject)
        ])?);
        assert!(!no_retained_transaction([
            Ok(selected),
            Err(Error::MissingObject)
        ])?);
        Ok(())
    }

    #[test]
    fn nam_pre_statement_staging_keeps_exact_resumable_prefixes_and_refuses_effects() -> Result<()>
    {
        use std::os::unix::fs::DirBuilderExt;
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        // Public synthetic file names only. Crypto authentication is performed
        // by the genuine owner opener after this structural classification.
        let dir = std::env::temp_dir().join(format!(
            "cec-nam-pre-statement-{}-{}",
            std::process::id(),
            hex_id(&l::random()?),
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|_| Error::StorageUnavailable)?;
        let fixture = Fixture(dir);
        let dir = &fixture.0;
        let add = |name: &str| {
            std::fs::write(dir.join(name), b"public component fixture")
                .map_err(|_| Error::StorageUnavailable)
        };
        for name in ["native-binding", "descriptor", "archive"] {
            add(name)?;
        }
        assert_eq!(pre_statement_stage(dir)?, PreStatementStage::Bare);
        add("writer-1")?;
        assert!(pre_statement_stage(dir).is_err());
        std::fs::remove_file(dir.join("writer-1")).map_err(|_| Error::StorageUnavailable)?;
        for domain in 0..2 {
            add(&format!("writer-{domain}"))?;
            assert_eq!(
                pre_statement_stage(dir)?,
                PreStatementStage::Writers(domain + 1)
            );
        }
        // An owner request without its completed seal cannot be retried by
        // invoke_owner. Preserve and refuse it rather than fabricate a result.
        add("owner-2.request")?;
        assert!(pre_statement_stage(dir).is_err());
        for name in [
            "capsule",
            "stream",
            "owner-2.exit",
            "owner-2.stdout",
            "owner-2.stderr",
        ] {
            add(name)?;
        }
        assert_eq!(pre_statement_stage(dir)?, PreStatementStage::Sealed);
        for effect in [
            "statement",
            "intent",
            "control",
            "publication-request",
            "archive-slot-0",
            "request-0-00",
            "set-0-0",
            "ticket-0-00",
            "receipt-0-00",
            "protected-0-0",
            "committed",
            "unknown",
        ] {
            add(effect)?;
            assert!(
                pre_statement_stage(dir).is_err(),
                "unexpected effect {effect}"
            );
            std::fs::remove_file(dir.join(effect)).map_err(|_| Error::StorageUnavailable)?;
        }
        std::fs::remove_file(dir.join("stream")).map_err(|_| Error::StorageUnavailable)?;
        assert!(pre_statement_stage(dir).is_err());
        add("stream")?;
        add("owner-3.request")?;
        assert!(pre_statement_stage(dir).is_err());
        for name in [
            "restored-archive",
            "restored-descriptor",
            "owner-3.exit",
            "owner-3.stdout",
            "owner-3.stderr",
        ] {
            add(name)?;
        }
        assert_eq!(pre_statement_stage(dir)?, PreStatementStage::Opened);
        add("parent-committed")?;
        assert_eq!(pre_statement_stage(dir)?, PreStatementStage::ParentBound);
        assert_eq!(
            std::fs::read_dir(dir)
                .map_err(|_| Error::StorageUnavailable)?
                .count(),
            18
        );
        Ok(())
    }

    struct PreflightFixture(PathBuf);
    impl Drop for PreflightFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    impl PreflightFixture {
        fn new() -> Result<Self> {
            use std::os::unix::fs::DirBuilderExt;
            let root = std::env::temp_dir().join(format!(
                "cec-nam-pre-reserve-{}-{}",
                std::process::id(),
                hex_id(&l::random()?)
            ));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&root)
                .map_err(|_| Error::StorageUnavailable)?;
            let fixture = Self(root);
            for name in [
                "native-binding",
                "descriptor",
                "archive",
                "writer-0",
                "writer-1",
                "capsule",
                "stream",
                "owner-2.request",
                "owner-2.exit",
                "owner-2.stdout",
                "owner-2.stderr",
                "restored-archive",
                "restored-descriptor",
                "owner-3.request",
                "owner-3.exit",
                "owner-3.stdout",
                "owner-3.stderr",
                "parent-committed",
            ] {
                fixture.write(name, b"public structural fixture")?;
            }
            // Exact observed size, synthetic sparse contents only. This test
            // establishes the layout/count contract, never cipher acceptance.
            std::fs::OpenOptions::new()
                .write(true)
                .open(fixture.0.join("stream"))
                .map_err(|_| Error::StorageUnavailable)?
                .set_len(9_139_410)
                .map_err(|_| Error::StorageUnavailable)?;
            Ok(fixture)
        }
        fn write(&self, name: &str, bytes: &[u8]) -> Result<()> {
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(self.0.join(name))
                .map_err(|_| Error::StorageUnavailable)?;
            file.write_all(bytes).map_err(|_| Error::StorageUnavailable)
        }
        fn add(&self, name: &str) -> Result<()> {
            let bytes = if name.starts_with("archive-slot-") {
                vec![1]
            } else if name.starts_with("set-") {
                vec![0; 32]
            } else {
                let ordinal = name
                    .rsplit('-')
                    .next()
                    .ok_or(Error::Invalid)?
                    .parse::<u8>()
                    .map_err(|_| Error::Invalid)?;
                vec![ordinal; 32]
            };
            self.write(name, &bytes)
        }
    }
    const PREFLIGHT_THREE_BLOBS: [&str; 14] = [
        "archive-slot-0",
        "set-0-0",
        "set-0-127",
        "request-0-00",
        "request-0-01",
        "request-0-02",
        "request-0-127",
        "archive-slot-1",
        "set-1-0",
        "set-1-127",
        "request-1-00",
        "request-1-01",
        "request-1-02",
        "request-1-127",
    ];

    #[test]
    fn nam_pre_reserve_actual_three_blob_prefix_and_every_interruption() -> Result<()> {
        let fixture = PreflightFixture::new()?;
        assert_eq!(
            pre_statement_stage(&fixture.0)?,
            PreStatementStage::ParentBound
        );
        for (index, name) in PREFLIGHT_THREE_BLOBS.into_iter().enumerate() {
            fixture.add(name)?;
            let stage = PreStatementStage::Preflight {
                blobs: 3,
                entries: index + 1,
            };
            assert_eq!(pre_statement_stage(&fixture.0)?, stage);
            let prefix = PreflightPrefix::read(&fixture.0, 3, index + 1)?;
            prefix.check_staging()?;
            if index == 6 {
                assert_eq!(
                    std::fs::read_dir(&fixture.0)
                        .map_err(|_| Error::StorageUnavailable)?
                        .count(),
                    25
                );
            }
        }
        // Zero IDs, equal set IDs under distinct sponsors, and equal IDs at
        // the other provider namespace remain admitted by the real protocol.
        let work = Path::new(l::PRIVATE_NAM_S08_SECOND).join("p/send");
        check_pre_statement_scope(&work, 127)?;
        assert!(check_pre_statement_scope(&work, 1).is_err());
        assert!(check_pre_statement_scope(&Path::new(l::PRIVATE_S30).join("p/send"), 127).is_err());
        Ok(())
    }

    #[test]
    fn nam_pre_reserve_refuses_gaps_effects_wrong_chunks_and_malformed_ids() -> Result<()> {
        let fixture = PreflightFixture::new()?;
        for name in &PREFLIGHT_THREE_BLOBS[..7] {
            fixture.add(name)?;
        }
        for effect in [
            "intent",
            "statement",
            "control",
            "publication-request",
            "ticket-0-00",
            "admission-0-00",
            "receipt-0-00",
            "protected-0-0",
            "expected-0-0",
            "set-time-0-0",
            "retention-until-0-0",
            "committed",
            "unknown",
        ] {
            fixture.write(effect, b"not admitted")?;
            assert!(
                pre_statement_stage(&fixture.0).is_err(),
                "unexpected effect {effect}"
            );
            std::fs::remove_file(fixture.0.join(effect)).map_err(|_| Error::StorageUnavailable)?;
        }
        std::fs::remove_file(fixture.0.join("request-0-01"))
            .map_err(|_| Error::StorageUnavailable)?;
        assert!(pre_statement_stage(&fixture.0).is_err());
        fixture.add("request-0-01")?;
        fixture.write("archive-slot-0", &[2])?;
        assert!(PreflightPrefix::read(&fixture.0, 3, 7).is_err());
        fixture.add("archive-slot-0")?;
        fixture.write("request-0-02", &[2; 31])?;
        assert!(PreflightPrefix::read(&fixture.0, 3, 7).is_err());
        fixture.write("request-0-02", &[1; 32])?;
        assert!(PreflightPrefix::read(&fixture.0, 3, 7).is_err());
        fixture.add("request-0-02")?;
        // A smaller ciphertext has only capsule+one chunk. An old extra ID
        // cannot be explained by pretending that its stream still has two.
        let stream = std::fs::OpenOptions::new()
            .write(true)
            .open(fixture.0.join("stream"))
            .map_err(|_| Error::StorageUnavailable)?;
        stream
            .set_len(current_local::chunk_bytes(w::Capacity::S28LocalV1) as u64)
            .map_err(|_| Error::StorageUnavailable)?;
        assert!(pre_statement_stage(&fixture.0).is_err());
        stream.set_len(0).map_err(|_| Error::StorageUnavailable)?;
        assert!(pre_statement_stage(&fixture.0).is_err());
        stream
            .set_len(current_local::sealed_limit(w::Capacity::S28LocalV1) as u64 + 1)
            .map_err(|_| Error::StorageUnavailable)?;
        assert!(pre_statement_stage(&fixture.0).is_err());
        assert!(preflight_entries(1).is_err());
        // Two archive sets under the same selected sponsor must not alias;
        // this restriction does not extend to the control sponsor or peers.
        let two_batches = PreflightFixture::new()?;
        std::fs::OpenOptions::new()
            .write(true)
            .open(two_batches.0.join("stream"))
            .map_err(|_| Error::StorageUnavailable)?
            .set_len((8 * current_local::chunk_bytes(w::Capacity::S28LocalV1)) as u64)
            .map_err(|_| Error::StorageUnavailable)?;
        for name in ["archive-slot-0", "set-0-0", "set-0-1"] {
            two_batches.add(name)?;
        }
        assert_eq!(
            pre_statement_stage(&two_batches.0)?,
            PreStatementStage::Preflight {
                blobs: 9,
                entries: 3
            }
        );
        assert!(PreflightPrefix::read(&two_batches.0, 9, 3).is_err());
        two_batches.write("set-0-1", &[1; 32])?;
        PreflightPrefix::read(&two_batches.0, 9, 3)?.check_staging()?;
        Ok(())
    }

    #[test]
    fn nam_pre_reserve_values_stay_bound_through_authentication_and_exact_request() -> Result<()> {
        let fixture = PreflightFixture::new()?;
        for name in &PREFLIGHT_THREE_BLOBS[..7] {
            fixture.add(name)?;
        }
        let prefix = PreflightPrefix::read(&fixture.0, 3, 7)?;
        let (pair, parent) = signed_terminal_kind(0, false, 2)?;
        certificate(&pair, &parent)?;
        let archive = b"public component archive";
        let descriptor = b"public component descriptor";
        let mut binding = parent.statement.native.clone();
        binding.parent = binding.head;
        binding.head = [81; 32];
        binding.private_manifest = [82; 32];
        binding.command_kind = 1;
        binding.archive_length = archive.len() as u64;
        binding.archive_digest = p::hash(archive, &Metrics::default());
        let pending = StartupPendingNative {
            unsealed: false,
            serial: 127,
            reconciled: false,
            statement: None,
            binding,
            descriptor: descriptor.to_vec(),
            pre_statement: Some(PreStatementData {
                stage: PreStatementStage::Preflight {
                    blobs: 3,
                    entries: 7,
                },
                sealed: None,
                preflight: Some(prefix.clone()),
            }),
            intent: Vec::new(),
            control: [0; 32],
        };
        pending.check_uncommitted_parent(
            &Path::new(l::PRIVATE_NAM_S08_SECOND).join("p/send"),
            &pair,
            &parent,
        )?;
        let mut request = pending.binding.encode().to_vec();
        l::blob(&mut request, descriptor)?;
        request.extend((archive.len() as u64).to_be_bytes());
        request.extend(archive);
        pending.check_request(&request)?;
        fixture.write("request-0-02", &[99; 32])?;
        assert!(prefix.check_staging().is_err());
        assert!(pending.check_request(&request).is_err());
        fixture.add("request-0-02")?;
        fixture.write("set-0-127", &[98; 32])?;
        assert!(prefix.check_staging().is_err());
        fixture.add("set-0-127")?;
        prefix.check_staging()?;
        // Values remain checked after legitimate forward work adds other
        // files; startup's stricter no-effects layout still rejects them.
        fixture.write("intent", b"public later-progress fixture")?;
        assert!(prefix.check_staging().is_err());
        prefix.check_values()?;
        Ok(())
    }

    #[test]
    fn nam_pre_statement_staging_binds_signed_parent_epoch_and_exact_data() -> Result<()> {
        use ed25519_dalek::{Signer, SigningKey};
        let (pair, parent) = signed_terminal_kind(0, false, 2)?;
        certificate(&pair, &parent)?;
        let metrics = Metrics::default();
        let key = SigningKey::from_bytes(&[41; 32]);
        let enrollment = j::Enrollment {
            pin: p::Pin::new([9; 32], key.verifying_key().to_bytes(), &metrics)?,
            namespace: [71; 32],
            account: [72; 32],
            policy: [73; 32],
            lane: j::LaneFields {
                lane: [74; 32],
                config: [75; 32],
                writer_generation: parent.statement.generation,
                writer_session: parent.statement.session,
                writer_grant: [76; 32],
                read_grant: [77; 32],
                recovery_grant: [78; 32],
            },
            base_digest: [79; 32],
        };
        // Real provider-domain capability signatures. The fixture signer stays
        // inside this test; no Store, provider service or wallet state is opened.
        let signed_writer = |generation: u64, session: p::Id| {
            let mut raw = b"PNDRJ12C\x01".to_vec();
            for id in [
                enrollment.pin.network(),
                enrollment.pin.service(),
                &enrollment.namespace,
                &enrollment.account,
                &enrollment.policy,
                &enrollment.lane.lane,
                &enrollment.lane.config,
                &enrollment.lane.writer_grant,
                &session,
            ] {
                raw.extend(id);
            }
            raw.extend(generation.to_be_bytes());
            raw.push(j::WRITER);
            let mut message = b"CEC-PNDR-S12E-AUTH\x01".to_vec();
            message.push(1);
            message.extend((raw.len() as u32).to_be_bytes());
            message.extend(&raw);
            raw.extend(key.sign(&message).to_bytes());
            raw
        };
        let raw = signed_writer(parent.statement.generation, parent.statement.session);
        check_staging_writer(&raw, &enrollment, &parent.statement, &metrics)?;
        for changed in [
            signed_writer(parent.statement.generation + 1, parent.statement.session),
            signed_writer(parent.statement.generation, [80; 32]),
        ] {
            j::Capability12::parse(&changed, &enrollment.pin, &metrics)?;
            assert!(
                check_staging_writer(&changed, &enrollment, &parent.statement, &metrics).is_err()
            );
        }
        let mut substituted = raw;
        *substituted.last_mut().ok_or(Error::Invalid)? ^= 1;
        assert!(
            check_staging_writer(&substituted, &enrollment, &parent.statement, &metrics).is_err()
        );
        let archive = b"retained-archive";
        let descriptor = b"retained-descriptor";
        let capsule = b"public synthetic capsule";
        let stream = b"public synthetic stream";
        let mut binding = parent.statement.native.clone();
        binding.parent = binding.head;
        binding.head = [81; 32];
        binding.private_manifest = [82; 32];
        binding.command_kind = 1;
        binding.archive_length = archive.len() as u64;
        binding.archive_digest = p::hash(archive, &metrics);
        let pending = StartupPendingNative {
            unsealed: false,
            serial: 55,
            reconciled: false,
            statement: None,
            binding,
            descriptor: descriptor.to_vec(),
            pre_statement: Some(PreStatementData {
                stage: PreStatementStage::ParentBound,
                sealed: Some(sealed_data_identity(capsule, stream, &metrics)),
                preflight: None,
            }),
            intent: Vec::new(),
            control: [0; 32],
        };
        let work = Path::new(l::PRIVATE_NAM_S08_SECOND).join("p/send");
        pending.check_uncommitted_parent(&work, &pair, &parent)?;
        let mut wrong_parent = pending.clone();
        wrong_parent.binding.parent = [83; 32];
        assert!(
            wrong_parent
                .check_uncommitted_parent(&work, &pair, &parent)
                .is_err()
        );
        let mut request = pending.binding.encode().to_vec();
        l::blob(&mut request, descriptor)?;
        request.extend((archive.len() as u64).to_be_bytes());
        request.extend(archive);
        pending.check_request(&request)?;
        *request.last_mut().ok_or(Error::Invalid)? ^= 1;
        assert!(pending.check_request(&request).is_err());
        let expected = pending.pre_statement.as_ref().ok_or(Error::Invalid)?.sealed;
        assert!(
            expected
                != Some(sealed_data_identity(
                    b"substituted capsule",
                    stream,
                    &metrics
                ))
        );
        assert!(
            expected
                != Some(sealed_data_identity(
                    capsule,
                    b"substituted stream",
                    &metrics
                ))
        );
        assert!(
            StartupPendingNative::matching(Some(&pending), &parent.statement, &[], &[]).is_none()
        );
        Ok(())
    }

    #[test]
    fn nam_bare_pending_requires_signed_history_parent_exact_request_and_no_effects() -> Result<()>
    {
        let (pair, parent) = signed_terminal_kind(0, false, 2)?;
        certificate(&pair, &parent)?;
        let archive = b"retained-archive";
        let mut binding = parent.statement.native.clone();
        binding.parent = binding.head;
        binding.head = [61; 32];
        binding.private_manifest = [62; 32];
        binding.command_kind = 1;
        binding.archive_length = archive.len() as u64;
        binding.archive_digest = p::hash(archive, &Metrics::default());
        let mut pending = StartupPendingNative {
            unsealed: false,
            serial: 55,
            reconciled: false,
            statement: None,
            binding,
            descriptor: b"retained-descriptor".to_vec(),
            pre_statement: None,
            intent: Vec::new(),
            control: [0; 32],
        };
        for owner in ["p", "q", "r"] {
            let work = Path::new(l::PRIVATE_NAM_S08_SECOND)
                .join(owner)
                .join("send");
            pending.check_uncommitted_parent(&work, &pair, &parent)?;
        }
        let work = Path::new(l::PRIVATE_NAM_S08_SECOND).join("p/send");
        for foreign in [
            Path::new(l::PRIVATE_S30).join("p/send"),
            Path::new(l::PRIVATE_S28).join("p/send"),
            Path::new(l::PRIVATE_NAM_S08_SECOND).join("p/recv"),
        ] {
            assert!(
                pending
                    .check_uncommitted_parent(&foreign, &pair, &parent)
                    .is_err()
            );
        }
        pending.check_uncommitted_serial(54)?;
        for serial in [0, 53, 55] {
            assert!(pending.check_uncommitted_serial(serial).is_err());
        }
        let mut incomplete = v::Transaction {
            statement: parent.statement.clone(),
            records: parent.records.clone(),
        };
        incomplete.records.pop();
        assert!(
            pending
                .check_uncommitted_parent(&work, &pair, &incomplete)
                .is_err()
        );
        pending.binding.command_kind = 2;
        assert!(
            pending
                .check_uncommitted_parent(&work, &pair, &parent)
                .is_err()
        );
        pending.binding.command_kind = 1;
        let mut request = pending.binding.encode().to_vec();
        l::blob(&mut request, &pending.descriptor)?;
        request.extend((archive.len() as u64).to_be_bytes());
        request.extend(archive);
        pending.check_request(&request)?;
        for offset in [0, 201 + 4, request.len() - 1] {
            let mut changed = request.clone();
            changed[offset] ^= 1;
            assert!(pending.check_request(&changed).is_err());
        }
        assert!(
            StartupPendingNative::matching(Some(&pending), &parent.statement, &[], &[]).is_none()
        );
        for name in ["native-binding", "descriptor", "archive"] {
            assert!(bare_pending_entry_allowed(std::ffi::OsStr::new(name)));
        }
        for name in [
            "statement",
            "writer-0",
            "committed",
            "capsule",
            "stream",
            "request-0-00",
        ] {
            assert!(!bare_pending_entry_allowed(std::ffi::OsStr::new(name)));
        }
        Ok(())
    }
    #[test]
    fn b04_healthy_recipient_bare_history_requires_exact_signed_parent_and_request() -> Result<()> {
        let (pair, parent) = signed_terminal_for(0, false, w::Capacity::DposI5LocalV1, false)?;
        let root = Path::new(pndr_mailbox::pndr_s28_grant::DPOS_B04_ROOT);
        let work = root.join("q/send");
        let archive = b"retained-archive";
        let mut binding = parent.statement.native.clone();
        binding.parent = binding.head;
        binding.head = [61; 32];
        binding.private_manifest = [62; 32];
        binding.public_record = [63; 32];
        binding.command_kind = 2;
        binding.archive_length = archive.len() as u64;
        binding.archive_digest = p::hash(archive, &Metrics::default());
        let pending = StartupPendingNative {
            unsealed: false,
            serial: 2,
            reconciled: false,
            statement: None,
            binding,
            descriptor: b"retained-descriptor".to_vec(),
            pre_statement: Some(PreStatementData {
                stage: PreStatementStage::Bare,
                sealed: None,
                preflight: None,
            }),
            intent: Vec::new(),
            control: [0; 32],
        };
        assert!(b04_healthy_recipient_work(&work));
        assert!(!s12_same_pair_work(&work));
        pending.check_uncommitted_parent(&work, &pair, &parent)?;
        pending.check_uncommitted_serial(1)?;
        for foreign in [
            root.join("p/send"),
            root.join("q/recv"),
            PathBuf::from(format!("{}/q/./send", root.display())),
            Path::new(l::PRIVATE_NAM_S09).join("q/send"),
        ] {
            assert!(!b04_healthy_recipient_work(&foreign));
            // The new healthy-q predicate never admits a foreign route. Alice
            // has a separate historical same-pair route, left unchanged.
            assert!(!b04_healthy_history_parent_matches(
                &foreign,
                &pending.binding,
                &parent.statement,
                checked(pair.identity())?,
            ));
        }
        for field in 0..6 {
            let mut wrong = pending.clone();
            match field {
                0 => wrong.binding.command_kind = 1,
                1 => wrong.binding.parent[0] ^= 1,
                2 => wrong.binding.head = wrong.binding.parent,
                3 => wrong.binding.public_record = parent.statement.native.public_record,
                4 => wrong.binding.private_manifest = parent.statement.native.private_manifest,
                _ => {
                    wrong.pre_statement.as_mut().ok_or(Error::Invalid)?.stage =
                        PreStatementStage::Writers(1)
                }
            }
            assert!(
                wrong
                    .check_uncommitted_parent(&work, &pair, &parent)
                    .is_err()
            );
        }
        for (capacity, fence) in [
            (w::Capacity::DposI5LocalV1, true),
            (w::Capacity::S28LocalV1, false),
        ] {
            let (other_pair, other_parent) = signed_terminal_for(0, false, capacity, fence)?;
            assert!(
                pending
                    .check_uncommitted_parent(&work, &other_pair, &other_parent)
                    .is_err()
            );
        }
        let mut incomplete = v::Transaction {
            statement: parent.statement.clone(),
            records: parent.records.clone(),
        };
        incomplete.records.pop();
        assert!(
            pending
                .check_uncommitted_parent(&work, &pair, &incomplete)
                .is_err()
        );
        for prior in [0, 2, 3] {
            assert!(pending.check_uncommitted_serial(prior).is_err());
        }
        let mut request = pending.binding.encode().to_vec();
        l::blob(&mut request, &pending.descriptor)?;
        request.extend((archive.len() as u64).to_be_bytes());
        request.extend(archive);
        pending.check_request(&request)?;
        for offset in [0, 201 + 4, request.len() - 1] {
            let mut changed = request.clone();
            changed[offset] ^= 1;
            assert!(pending.check_request(&changed).is_err());
        }
        assert!(
            StartupPendingNative::matching(Some(&pending), &parent.statement, &[], &[]).is_none()
        );
        Ok(())
    }
    #[test]
    fn complete_retry_requires_two_identical_full_signed_certificates() -> Result<()> {
        let (pair, first) = signed_terminal(0, false)?;
        let (_, peer) = signed_terminal(0, false)?;
        certificate(&pair, &first)?;
        certificate(&pair, &peer)?;
        assert!(complete_terminal_retry(
            &pair,
            &first.statement,
            &first,
            &peer
        )?);
        let mut incomplete = v::Transaction {
            statement: peer.statement.clone(),
            records: peer.records.clone(),
        };
        incomplete.records.pop();
        assert!(!complete_terminal_retry(
            &pair,
            &first.statement,
            &first,
            &incomplete
        )?);
        let (_, other_history) = signed_terminal(3, false)?;
        // Each full certificate verifies independently, but different signed
        // chains for the same statement cannot be treated as an exact retry.
        certificate(&pair, &other_history)?;
        assert!(complete_terminal_retry(&pair, &first.statement, &first, &other_history).is_err());
        let mut lost = v::Transaction {
            statement: peer.statement.clone(),
            records: peer.records.clone(),
        };
        lost.records.remove(0);
        assert!(complete_terminal_retry(&pair, &first.statement, &first, &lost).is_err());
        let (_, aborted) = signed_terminal(0, true)?;
        assert!(complete_terminal_retry(&pair, &first.statement, &first, &aborted).is_err());
        let mut wrong = first.statement.clone();
        wrong.session = [42; 32];
        assert!(complete_terminal_retry(&pair, &wrong, &first, &peer).is_err());
        let mut old_pair = pair;
        old_pair.capacity = match old_pair.capacity {
            w::Capacity::S28LocalV1 => w::Capacity::DposI5LocalV1,
            w::Capacity::DposI5LocalV1 => w::Capacity::S28LocalV1,
        };
        assert!(complete_terminal_retry(&old_pair, &first.statement, &first, &peer).is_err());

        let pair = w::Pair {
            capacity: w::Capacity::S28LocalV1,
            ..old_pair
        };
        let (_, second) = signed_terminal_kind(0, false, 2)?;
        let copy = |t: &v::Transaction| v::Transaction {
            statement: t.statement.clone(),
            records: t.records.clone(),
        };
        let (_, third) = signed_terminal_kind(0, false, 3)?;
        let mut pending = copy(&second);
        pending.records.pop();
        let make = |values: Vec<v::Transaction>| {
            values
                .into_iter()
                .map(|transaction| Ok((checked(transaction.statement.identity())?, transaction)))
                .collect::<Result<std::collections::BTreeMap<_, _>>>()
        };
        let mut inventory = immutable_terminal_inventory(
            &pair,
            make(vec![copy(&first), copy(&second), copy(&third)])?,
            make(vec![copy(&peer), pending, copy(&third)])?,
        )?;
        assert_eq!(inventory.len(), 2);
        // The actual discovery path gets immutable history on BOTH sides of
        // a pending ID. Only that ID takes fresh scalar reconciliation; its
        // mutable pre-reconciliation answer was never retained in inventory.
        assert!(take_immutable_terminal(&mut inventory, &first.statement)?.is_some());
        assert!(take_immutable_terminal(&mut inventory, &second.statement)?.is_none());
        assert!(take_immutable_terminal(&mut inventory, &third.statement)?.is_some());
        assert!(inventory.is_empty());
        let absent = immutable_terminal_inventory(
            &pair,
            make(vec![copy(&first), copy(&second)])?,
            make(vec![copy(&peer)])?,
        )?;
        assert_eq!(absent.len(), 1);
        assert!(
            immutable_terminal_inventory(
                &pair,
                make(vec![copy(&first)])?,
                make(vec![other_history])?
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn original_pending_successor_binds_later_serial_to_signed_current() -> Result<()> {
        let (pair, current) = signed_terminal(0, false)?;
        certificate(&pair, &current)?;
        let parent = &current.statement;
        let mut pending = parent.clone();
        pending.native.parent = parent.native.head;
        pending.native.head = [61; 32];
        pending.native.private_manifest = [62; 32];
        let pair_id = checked(pair.identity())?;
        let matches = |serial, completed, candidate: &w::Statement| {
            original_pending_successor_matches(
                serial,
                completed,
                candidate,
                &candidate.native,
                parent,
                pair_id,
            )
        };
        assert!(matches(45, 44, &pending));
        assert!(matches(2, 1, &pending));
        for (serial, completed) in [(44, 44), (46, 44), (1, 0), (0, u64::MAX)] {
            assert!(!matches(serial, completed, &pending));
        }
        for field in 0..6 {
            let mut wrong = pending.clone();
            match field {
                0 => wrong.generation += 1,
                1 => wrong.session = [63; 32],
                2 => wrong.native.parent = [64; 32],
                3 => wrong.native.public_record = [65; 32],
                4 => wrong.native.private_manifest = parent.native.private_manifest,
                _ => wrong.native.command_kind = 2,
            }
            assert!(!matches(45, 44, &wrong));
        }
        let mut wrong_binding = pending.native.clone();
        wrong_binding.head = [66; 32];
        assert!(!original_pending_successor_matches(
            45,
            44,
            &pending,
            &wrong_binding,
            parent,
            pair_id,
        ));
        Ok(())
    }

    #[test]
    fn nam_kind1_uncommitted_data_binds_original_signed_parent_and_sender() -> Result<()> {
        let (pair, current) = signed_terminal(0, false)?;
        let mut statement = current.statement.clone();
        statement.native.parent = current.statement.native.head;
        statement.native.head = [61; 32];
        statement.native.private_manifest = [62; 32];
        statement.native.command_kind = 1;
        let pending = StartupPendingNative {
            unsealed: false,
            serial: 55,
            reconciled: false,
            binding: statement.native.clone(),
            statement: Some(statement),
            descriptor: b"retained-descriptor".to_vec(),
            pre_statement: None,
            intent: Vec::new(),
            control: [64; 32],
        };
        let work = Path::new(l::PRIVATE_NAM_S08_SECOND).join("p/send");
        for root in [
            l::PRIVATE_NAM_S07,
            l::PRIVATE_NAM_S08,
            l::PRIVATE_NAM_S08_SECOND,
        ] {
            for owner in ["p", "q", "r"] {
                pending.check_uncommitted_parent(
                    &Path::new(root).join(owner).join("send"),
                    &pair,
                    &current,
                )?;
            }
        }
        pending.check_uncommitted_serial(54)?;
        assert!(!pending.reconciled);
        for completed in [0, 53, 55, u64::MAX] {
            assert!(pending.check_uncommitted_serial(completed).is_err());
        }
        for foreign in [
            Path::new(l::PRIVATE_S30).join("p/send"),
            Path::new(l::PRIVATE_S28).join("p/send"),
            Path::new(l::PRIVATE_NAM_S08_SECOND).join("p/recv"),
            Path::new(l::PRIVATE_NAM_S08_SECOND).join("p/routes/foreign/send"),
            Path::new(l::PRIVATE_NAM_S08_SECOND).join("p/send/nested"),
            Path::new(l::PRIVATE_NAM_S08_SECOND).join("p/../p/send"),
        ] {
            assert!(
                pending
                    .check_uncommitted_parent(&foreign, &pair, &current)
                    .is_err()
            );
        }
        for field in 0..10 {
            let mut changed = pending.clone();
            let candidate = changed.statement.as_mut().ok_or(Error::Invalid)?;
            match field {
                0 => candidate.native.parent = [65; 32],
                1 => candidate.native.public_record = [66; 32],
                2 => candidate.native.private_manifest = current.statement.native.private_manifest,
                3 => candidate.pair = [67; 32],
                4 => candidate.generation += 1,
                5 => candidate.session = [68; 32],
                6 => candidate.native.head = candidate.native.parent,
                7 => candidate.native.command_kind = 2,
                8 => candidate.kind = w::FENCE,
                _ => candidate.capacity = w::Capacity::DposI5LocalV1,
            }
            changed.binding = candidate.native.clone();
            assert!(
                changed
                    .check_uncommitted_parent(&work, &pair, &current)
                    .is_err()
            );
        }
        let mut changed = pending.clone();
        changed.binding.archive_digest = [69; 32];
        assert!(
            changed
                .check_uncommitted_parent(&work, &pair, &current)
                .is_err()
        );
        let (_, mut lost) = signed_terminal(0, false)?;
        lost.records.remove(0);
        assert!(
            pending
                .check_uncommitted_parent(&work, &pair, &lost)
                .is_err()
        );
        let mut request = pending.binding.encode().to_vec();
        l::blob(&mut request, &pending.descriptor)?;
        request.extend(16u64.to_be_bytes());
        request.extend(b"retained-archive");
        pending.check_request(&request)?;
        for offset in [0, 201 + 4, request.len() - 1] {
            let mut changed = request.clone();
            changed[offset] ^= 1;
            assert!(pending.check_request(&changed).is_err());
        }
        Ok(())
    }

    #[test]
    fn nam_history_pending_data_binds_signed_parent_and_keeps_s30_private_only() -> Result<()> {
        let (pair, current) = signed_terminal(0, false)?;
        certificate(&pair, &current)?;
        let parent = &current.statement;
        let mut pending = parent.clone();
        pending.native.parent = parent.native.head;
        pending.native.head = [61; 32];
        pending.native.private_manifest = [62; 32];
        pending.native.public_record = [63; 32];
        pending.native.command_kind = 2;
        let pair_id = checked(pair.identity())?;
        let work = Path::new(l::PRIVATE_NAM_S08_SECOND).join("p/send");
        let matches = |candidate: &w::Statement, parent: &w::Statement| {
            nam_history_pending_parent_matches(&work, candidate, &candidate.native, parent, pair_id)
        };
        assert!(matches(&pending, parent));
        assert!(!pending_parent_matches(
            &pending,
            &pending.native,
            parent,
            pair_id
        ));
        assert!(!original_pending_successor_matches(
            55,
            54,
            &pending,
            &pending.native,
            parent,
            pair_id,
        ));
        assert!(!bare_pending_parent_matches(
            &pending.native,
            parent,
            pair_id
        ));
        for owner in ["p", "q", "r"] {
            assert!(nam_history_pending_parent_matches(
                &Path::new(l::PRIVATE_NAM_S08_SECOND)
                    .join(owner)
                    .join("send"),
                &pending,
                &pending.native,
                parent,
                pair_id,
            ));
        }
        for foreign in [
            Path::new(l::PRIVATE_S30).join("p/send"),
            Path::new(l::PRIVATE_S28).join("p/send"),
            Path::new(l::PRIVATE_NAM_S08_SECOND).join("p/recv"),
            Path::new(l::PRIVATE_NAM_S08_SECOND).join("p/routes/foreign/send"),
        ] {
            assert!(!nam_history_pending_parent_matches(
                &foreign,
                &pending,
                &pending.native,
                parent,
                pair_id,
            ));
        }
        for field in 0..9 {
            let mut wrong = pending.clone();
            match field {
                0 => wrong.capacity = w::Capacity::DposI5LocalV1,
                1 => wrong.kind = w::FENCE,
                2 => wrong.native.command_kind = 1,
                3 => wrong.native.head = wrong.native.parent,
                4 => wrong.native.public_record = parent.native.public_record,
                5 => wrong.native.private_manifest = parent.native.private_manifest,
                6 => wrong.pair = [64; 32],
                7 => wrong.generation += 1,
                _ => wrong.session = [65; 32],
            }
            assert!(!matches(&wrong, parent));
        }
        for field in 0..4 {
            let mut wrong = parent.clone();
            match field {
                0 => wrong.capacity = w::Capacity::DposI5LocalV1,
                1 => wrong.kind = w::FENCE,
                2 => wrong.pair = [66; 32],
                _ => wrong.native.head = [67; 32],
            }
            assert!(!matches(&pending, &wrong));
        }
        let mut binding = pending.native.clone();
        binding.archive_digest = [68; 32];
        assert!(!nam_history_pending_parent_matches(
            &work, &pending, &binding, parent, pair_id,
        ));
        Ok(())
    }

    #[test]
    fn nam_uncommitted_data_requires_exact_signed_parent_and_no_retained_transaction() -> Result<()>
    {
        let (pair, current) = signed_terminal(0, false)?;
        let mut statement = current.statement.clone();
        statement.native.parent = current.statement.native.head;
        statement.native.head = [61; 32];
        statement.native.private_manifest = [62; 32];
        statement.native.public_record = [63; 32];
        statement.native.command_kind = 2;
        let pending = StartupPendingNative {
            serial: 55,
            reconciled: false,
            unsealed: false,
            binding: statement.native.clone(),
            statement: Some(statement),
            descriptor: b"retained-descriptor".to_vec(),
            pre_statement: None,
            intent: Vec::new(),
            control: [64; 32],
        };
        let work = Path::new(l::PRIVATE_NAM_S08_SECOND).join("p/send");
        pending.check_uncommitted_parent(&work, &pair, &current)?;
        pending.check_uncommitted_serial(54)?;
        assert!(!pending.reconciled);
        for serial in [0, 53, 55, u64::MAX] {
            assert!(pending.check_uncommitted_serial(serial).is_err());
        }
        assert!(
            pending
                .check_uncommitted_parent(
                    &Path::new(l::PRIVATE_S30).join("p/send"),
                    &pair,
                    &current,
                )
                .is_err()
        );
        let (_, mut changed) = signed_terminal(0, false)?;
        changed.statement.session = [65; 32];
        assert!(
            pending
                .check_uncommitted_parent(&work, &pair, &changed)
                .is_err()
        );
        let (_, mut lost) = signed_terminal(0, false)?;
        lost.records.remove(0);
        assert!(
            pending
                .check_uncommitted_parent(&work, &pair, &lost)
                .is_err()
        );
        // An unsigned absent reply passes only this negative-evidence check.
        // Any actually retained preparation or terminal decision closes the
        // DATA-only branch; it cannot recreate a missing control obligation.
        assert!(no_retained_transaction([
            Err(Error::MissingObject),
            Err(Error::MissingObject)
        ])?);
        for error in [
            Error::Busy,
            Error::Denied,
            Error::StorageUnavailable,
            Error::Invalid,
        ] {
            for domain in 0..2 {
                let mut transactions = [Err(Error::MissingObject), Err(Error::MissingObject)];
                transactions[domain] = Err(error);
                assert!(
                    matches!(no_retained_transaction(transactions), Err(actual) if actual == error)
                );
            }
        }
        for domain in 0..2 {
            let (_, mut prepared) = signed_terminal(0, false)?;
            prepared.records.truncate(1);
            let mut transactions = [Err(Error::MissingObject), Err(Error::MissingObject)];
            transactions[domain] = Ok(prepared);
            assert!(!no_retained_transaction(transactions)?);
        }
        for abort in [false, true] {
            let (_, transaction) = signed_terminal(0, abort)?;
            assert!(!no_retained_transaction([
                Ok(transaction),
                Err(Error::MissingObject)
            ])?);
        }
        let mut request = pending.binding.encode().to_vec();
        l::blob(&mut request, &pending.descriptor)?;
        request.extend(16u64.to_be_bytes());
        request.extend(b"retained-archive");
        pending.check_request(&request)?;
        *request.last_mut().ok_or(Error::Invalid)? ^= 1;
        assert!(pending.check_request(&request).is_err());
        Ok(())
    }

    #[test]
    fn exact_startup_pending_request_parent_and_cold_scope_refuse_changes() -> Result<()> {
        // Public synthetic DATA tests matching only; no certificate/availability
        // or financial authority is claimed by this source-level fixture.
        let statement = statement();
        let control = b"owner-authenticated-control";
        let intent = b"owner-opened-intent";
        let pending = StartupPendingNative {
            serial: 15,
            reconciled: false,
            unsealed: false,
            statement: Some(statement.clone()),
            binding: statement.native.clone(),
            descriptor: b"retained-descriptor".to_vec(),
            pre_statement: None,
            intent: intent.to_vec(),
            control: p::hash(control, &Metrics::default()),
        };
        assert!(
            StartupPendingNative::matching(Some(&pending), &statement, control, intent).is_some()
        );
        assert!(StartupPendingNative::matching(None, &statement, control, intent).is_none());
        assert!(
            StartupPendingNative::matching(Some(&pending), &statement, b"foreign-control", intent)
                .is_none()
        );
        assert!(
            StartupPendingNative::matching(Some(&pending), &statement, control, b"changed-intent")
                .is_none()
        );
        let mut request = statement.native.encode().to_vec();
        l::blob(&mut request, &pending.descriptor)?;
        request.extend(16u64.to_be_bytes());
        request.extend(b"retained-archive");
        pending.check_request(&request)?;
        let bare = StartupPendingNative {
            serial: pending.serial,
            reconciled: false,
            unsealed: false,
            statement: None,
            binding: statement.native.clone(),
            descriptor: pending.descriptor.clone(),
            pre_statement: None,
            intent: Vec::new(),
            control: [0; 32],
        };
        bare.check_request(&request)?;
        assert!(StartupPendingNative::matching(Some(&bare), &statement, control, intent).is_none());
        let mut changed = request.clone();
        *changed.last_mut().ok_or(Error::Invalid)? ^= 1;
        assert!(pending.check_request(&changed).is_err());
        assert!(bare.check_request(&changed).is_err());
        let mut changed = request.clone();
        changed[201 + 4] ^= 1;
        assert!(pending.check_request(&changed).is_err());
        let mut changed = request;
        changed.push(0);
        assert!(pending.check_request(&changed).is_err());
        let mut parent = statement.clone();
        parent.native.head = statement.native.parent;
        parent.native.private_manifest = [6; 32];
        assert!(bare_pending_parent_matches(
            &statement.native,
            &parent,
            statement.pair
        ));
        assert!(pending_parent_matches(
            &statement,
            &statement.native,
            &parent,
            statement.pair
        ));
        parent.session = [10; 32];
        assert!(!pending_parent_matches(
            &statement,
            &statement.native,
            &parent,
            statement.pair
        ));
        parent.session = statement.session;
        parent.kind = w::FENCE;
        assert!(!bare_pending_parent_matches(
            &statement.native,
            &parent,
            statement.pair
        ));
        assert!(!pending_parent_matches(
            &statement,
            &statement.native,
            &parent,
            statement.pair
        ));
        parent.kind = w::PUBLISH;
        parent.native.head = [11; 32];
        assert!(!bare_pending_parent_matches(
            &statement.native,
            &parent,
            statement.pair
        ));
        assert!(!pending_parent_matches(
            &statement,
            &statement.native,
            &parent,
            statement.pair
        ));
        Ok(())
    }
}

pub(super) fn require_no_startup_pending(driver: &Driver) -> Result<()> {
    l::need(load_startup_pending(driver)?.is_none())?;
    for entry in std::fs::read_dir(&driver.sender.work).map_err(|_| Error::StorageUnavailable)? {
        let entry = entry.map_err(|_| Error::StorageUnavailable)?;
        l::need(
            !entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("native-")),
        )?;
    }
    Ok(())
}
// One call-local authenticated observation. Only this module constructs it;
// it cannot persist or confer protection/currentness authority across calls.
pub(super) struct StartupSenderInventory {
    pair: p::Id,
    catalogs: [c::VerifiedCatalogPrefix; 2],
    fetched: [Vec<Vec<u8>>; 2],
    terminal: Option<std::collections::BTreeMap<p::Id, v::Transaction>>,
}
impl StartupSenderInventory {
    pub(super) fn read(driver: &Driver) -> Result<Self> {
        // Retained original kits can name ordinary authenticated endpoints.
        // Select the protocol before dispatch; a stream refusal never retries.
        if !driver
            .sender
            .services
            .iter()
            .all(|service| l::is_s28_path(&service.endpoint))
        {
            return Self::read_ordinary(driver);
        }
        let read = |domain: usize| {
            let service = &driver.sender.services[domain];
            let started = std::time::Instant::now();
            let inventory = l::exchange_startup_inventory(
                &service.endpoint,
                &service.catalog,
                &service.read,
                &driver.sender.pair,
                &driver.sender.m,
            )?;
            eprintln!(
                "S19_STARTUP_INVENTORY domain={domain} objects={} payload_bytes={} certificates={} audit_passes=1 elapsed_ms={}",
                inventory.fetched.len(),
                inventory.payload_bytes,
                inventory.transactions.len(),
                started.elapsed().as_millis(),
            );
            Ok::<_, Error>(inventory)
        };
        let [first, second] = [read(0)?, read(1)?];
        let terminal = immutable_terminal_inventory(
            &driver.sender.pair,
            first.transactions,
            second.transactions,
        )?;
        Ok(Self {
            pair: checked(driver.sender.pair.identity())?,
            catalogs: [first.catalog, second.catalog],
            fetched: [first.fetched, second.fetched],
            terminal: Some(terminal),
        })
    }
    pub(super) fn read_ordinary(driver: &Driver) -> Result<Self> {
        let catalogs = [driver.sender.catalog(0)?, driver.sender.catalog(1)?];
        let mut fetched = [Vec::new(), Vec::new()];
        for domain in 0..2 {
            let receipts = catalogs[domain].objects();
            l::need(receipts.len() <= driver.sender.pair.capacity.max_members())?;
            let members = receipts
                .iter()
                .map(a::Association::from_receipt)
                .collect::<Vec<_>>();
            let mut first = 0;
            while first < receipts.len() {
                let service = &driver.sender.services[domain];
                let end =
                    evidence_member_batch_end(&members, first, l::is_s28_path(&service.endpoint));
                if end == first + 1 {
                    fetched[domain].push(driver.sender.fetch(domain, &receipts[first])?);
                } else {
                    let selected = &receipts[first..end];
                    let queries = selected
                        .iter()
                        .map(|_| l::random())
                        .collect::<Result<Vec<_>>>()?;
                    let requests = selected
                        .iter()
                        .zip(&queries)
                        .map(|(receipt, query)| {
                            p::request(
                                2,
                                service.catalog.read(),
                                *query,
                                receipt.fields().object,
                                &[],
                            )
                        })
                        .collect::<Result<Vec<_>>>()?;
                    let response = l::exchange(
                        &service.endpoint,
                        &p::get_batch_request(&requests)?,
                        p::GET_BATCH_MAX_RESPONSE,
                    )?;
                    let verified = p::verify_get_batch(
                        &response,
                        &queries,
                        service.catalog.namespace(),
                        &selected
                            .iter()
                            .map(|receipt| receipt.fields().object)
                            .collect::<Vec<_>>(),
                        service.catalog.pin(),
                        &driver.sender.m,
                    )?;
                    l::need(verified.len() == selected.len())?;
                    for (expected, (actual, bytes)) in selected.iter().zip(verified) {
                        l::need(actual.bytes() == expected.bytes())?;
                        fetched[domain].push(bytes);
                    }
                }
                first = end;
            }
        }
        Ok(Self {
            pair: checked(driver.sender.pair.identity())?,
            catalogs,
            fetched,
            terminal: None,
        })
    }
    pub(super) fn catalog(&self, domain: usize) -> &c::VerifiedCatalogPrefix {
        &self.catalogs[domain]
    }
    pub(super) fn has_controls(&self, capacity: w::Capacity) -> bool {
        self.fetched
            .iter()
            .flatten()
            .any(|bytes| super::current_local::control_cipher(capacity, bytes))
    }
    fn check_pending_control(&self, driver: &Driver, pending: &StartupPendingNative) -> Result<()> {
        let statement = pending.statement.as_ref().ok_or(Error::Denied)?;
        l::need(self.pair == checked(driver.sender.pair.identity())?)?;
        let dir = driver
            .sender
            .work
            .join(format!("native-{}", pending.serial));
        let control = l::read(
            &dir.join("control"),
            control_bytes(statement.capacity) as usize,
        )?;
        l::need(p::hash(&control, &driver.sender.m) == pending.control)?;
        for domain in 0..2 {
            let expected = decode_association(&statement.intents[domain])?;
            let path = dir.join(format!("receipt-{domain}-127"));
            let retained = if path.try_exists().map_err(|_| Error::StorageUnavailable)? {
                Some(l::read(&path, p::RECEIPT_LEN)?)
            } else {
                None
            };
            let visible = check_uncommitted_control(
                &expected,
                &control,
                self.catalogs[domain].objects(),
                &self.fetched[domain],
                retained.as_deref().map(Vec::as_slice),
            )?;
            let path = dir.join(format!("protected-{domain}-127"));
            if path.try_exists().map_err(|_| Error::StorageUnavailable)? {
                let retained = l::read(&path, a::MAX_PROTECTED)?;
                let reference = statement.closure[domain].sets.last().ok_or(Error::Denied)?;
                check_uncommitted_control_protection(
                    &expected,
                    visible,
                    reference,
                    &retained,
                    self.catalogs[domain].retained_sets(),
                )?;
            }
        }
        Ok(())
    }
}

pub(super) fn discover_current_startup(
    driver: &mut Driver,
    inventory: StartupSenderInventory,
) -> Result<()> {
    discover_current_startup_at(driver, inventory, None)
}

pub(super) fn discover_s02_restored_startup(
    driver: &mut Driver,
    fence: &v::Transaction,
) -> Result<()> {
    let sender = &driver.sender;
    l::need(
        driver.restored_s02
            && s12_same_pair_work(&sender.work)
            && sender.s13.is_none()
            && sender.pair.capacity == w::Capacity::DposI5LocalV1,
    )?;
    let proof = certificate(&sender.pair, fence)?;
    let expected = proof.statement();
    let current = sender.current()?;
    let signed_current = certificate(&sender.pair, &current)?;
    let selected = signed_current.statement();
    let generation = expected.generation.checked_add(1).ok_or(Error::Invalid)?;
    l::need(
        expected.kind == w::FENCE
            && expected.native.parent == expected.native.head
            && (if selected.kind == w::FENCE {
                current.encode()? == fence.encode()?
            } else {
                selected.kind == w::PUBLISH
                    && selected.generation == generation
                    && selected.session == expected.next_session
            }),
    )?;
    let inventory = StartupSenderInventory::read(driver)?;
    l::need(inventory.has_controls(sender.pair.capacity))?;
    discover_current_startup_at(driver, inventory, Some(&current))?;
    let sender = &driver.sender;
    // Complete discovery checks the retained transition and its ancestry.
    // Readiness also requires both installed writers to be its saved successor.
    let installed = saved_fence_writers(sender, &proof)?;
    for (service, writer) in sender.services.iter().zip(installed) {
        l::need(
            service
                .writer
                .as_ref()
                .is_some_and(|actual| actual.bytes() == writer.bytes()),
        )?;
    }
    let after = sender.current()?;
    certificate(&sender.pair, &after)?;
    l::need(after.encode()? == current.encode()?)
}

fn discover_current_startup_at(
    driver: &mut Driver,
    inventory: StartupSenderInventory,
    selected_current: Option<&v::Transaction>,
) -> Result<()> {
    // A stopped coordinator can lose its in-memory successor while CURRENT
    // remains the authenticated FENCE. Reuse both already-issued credentials;
    // no WRITER issuance or new FENCE is available on this restart path.
    if s12_same_pair_work(&driver.sender.work) {
        let queried;
        let current = match selected_current {
            Some(current) => current,
            None => {
                queried = driver.sender.current()?;
                &queried
            }
        };
        let proof = certificate(&driver.sender.pair, current)?;
        if proof.statement().kind == w::FENCE {
            let retained = l::read(
                &driver.sender.work.join("fence/committed"),
                driver.sender.pair.capacity.max_body(),
            )?;
            l::need(retained.as_slice() == current.encode()?)?;
            let writers = saved_fence_writers(&driver.sender, &proof)?;
            let after = driver.sender.current()?;
            certificate(&driver.sender.pair, &after)?;
            l::need(after.encode()? == current.encode()?)?;
            for (service, writer) in driver.sender.services.iter_mut().zip(writers) {
                service.writer = Some(writer);
            }
        }
    }
    let pending = load_startup_pending(driver)?;
    if let Some(pending) = pending
        .as_ref()
        .filter(|p| p.is_i5_unsealed_history(&driver.sender.work, driver.sender.pair.capacity))
    {
        complete_i5_unsealed_terminal_metadata(driver, pending)?;
        discover_i5_unsealed_at(driver, pending, inventory)?;
        driver.startup_pending = Some(pending.clone());
        return Ok(());
    }
    if let Some(pending) = pending
        .as_ref()
        .filter(|p| p.is_i5_bare_history(&driver.sender.work, driver.sender.pair.capacity))
    {
        discover_i5_bare_at(driver, pending, inventory)?;
        driver.startup_pending = Some(pending.clone());
        return Ok(());
    }
    if pending
        .as_ref()
        .is_some_and(|pending| pending.statement.is_none())
    {
        let pending = pending.ok_or(Error::Denied)?;
        l::need(pre_statement_sender(&driver.sender.work, &pending.binding))?;
        let mut stage = 0;
        // Pre-statement DATA cannot explain a control or complete a publication.
        // Authenticate only the already completed prefix before quarantining it.
        discover_at(
            driver,
            &mut stage,
            None,
            true,
            false,
            Some(inventory),
            Some(&pending),
        )?;
        let current = driver.sender.current()?;
        pending.check_uncommitted_parent(&driver.sender.work, &driver.sender.pair, &current)?;
        pending.check_uncommitted_serial(driver.publication_serial)?;
        let retained_dir = driver
            .sender
            .work
            .join(format!("native-{}", driver.publication_serial));
        let retained = if w03_imported_sender(&driver.sender.work)
            && !retained_dir.join("committed").exists()
        {
            let dir = driver
                .sender
                .work
                .join(format!("native-{}", pending.serial));
            l::need(
                pending.statement.is_none()
                    && pre_statement_stage(&dir)? == PreStatementStage::ParentBound,
            )?;
            v::Transaction::parse(
                &l::read(
                    &dir.join("parent-committed"),
                    driver.sender.pair.capacity.max_body(),
                )?,
                &driver.sender.pair,
            )?
        } else {
            v::Transaction::parse(
                &l::read(
                    &retained_dir.join("committed"),
                    driver.sender.pair.capacity.max_body(),
                )?,
                &driver.sender.pair,
            )?
        };
        certificate(&driver.sender.pair, &retained)?;
        let selected_parent = pending_predecessor(
            driver,
            &pending.binding,
            &(retained.statement.clone(), retained.encode()?),
        )?;
        l::need(selected_parent.1 == current.encode()?)?;
        if current.statement.kind == w::PUBLISH {
            driver.retain_native_writer(&retained_dir)?;
            for service in &driver.sender.services {
                let writer = service.writer.as_ref().ok_or(Error::Denied)?.fields();
                l::need(
                    writer.generation == current.statement.generation
                        && writer.session == current.statement.session,
                )?;
            }
        } else {
            let proof = certificate(&driver.sender.pair, &current)?;
            let writers = saved_fence_writers(&driver.sender, &proof)?;
            for (service, writer) in driver.sender.services.iter_mut().zip(writers) {
                service.writer = Some(writer);
            }
        }
        let dir = driver
            .sender
            .work
            .join(format!("native-{}", pending.serial));
        let descriptor = l::read(&dir.join("descriptor"), 24576)?;
        let archive = l::read(
            &dir.join("archive"),
            current_local::raw_limit(driver.sender.pair.capacity),
        )?;
        l::need(
            l::read(&dir.join("native-binding"), 201)?.as_slice() == pending.binding.encode()
                && descriptor.as_slice() == pending.descriptor
                && archive.len() as u64 == pending.binding.archive_length
                && p::hash(&archive, &driver.sender.m) == pending.binding.archive_digest,
        )?;
        startup_pending_stage("PRE_STATEMENT_REVALIDATION", || {
            l::need(
                Some(retained_pre_statement_seal(
                    driver,
                    pending.serial,
                    &dir,
                    &current.statement,
                    &current.encode()?,
                    &descriptor,
                    &archive,
                )?) == pending.pre_statement,
            )
        })?;
        // Owner-open only a separate validation copy. Sealed staging must open
        // its exact retained ciphertext, rather than sealing a replacement.
        // The prospective directory keeps every original file and no effects.
        let validation = driver.publication_validation_dir()?;
        driver
            .sender
            .stable(&validation.join("descriptor"), &descriptor)?;
        driver
            .sender
            .stable(&validation.join("archive"), &archive)?;
        if let Some(expected) = pending.pre_statement.as_ref().and_then(|data| data.sealed) {
            let capsule = l::read(&dir.join("capsule"), 5623)?;
            let stream = l::read(
                &dir.join("stream"),
                current_local::sealed_limit(driver.sender.pair.capacity),
            )?;
            l::need(sealed_data_identity(&capsule, &stream, &driver.sender.m) == expected)?;
            driver
                .sender
                .stable(&validation.join("capsule"), &capsule)?;
            driver.sender.stable(&validation.join("stream"), &stream)?;
        }
        driver.prepare_native_archive(&validation, &descriptor, &archive)?;
        if let Some(prefix) = pending
            .pre_statement
            .as_ref()
            .and_then(|data| data.preflight.as_ref())
        {
            startup_pending_stage("PRE_RESERVE_AFTER_OWNER_OPEN", || prefix.check_staging())?;
        }
        let selected = driver.sender.current()?;
        pending.check_uncommitted_parent(&driver.sender.work, &driver.sender.pair, &selected)?;
        pending.check_uncommitted_serial(driver.publication_serial)?;
        l::need(selected.encode()? == current.encode()?)?;
        // Only the original owner's authenticated private WAL may now supply
        // the exact op3 request. Discovery never selects this candidate as CURRENT.
        driver.startup_pending = Some(pending);
        return Ok(());
    }
    let quarantined_parent = match pending.as_ref() {
        // Every positive GET stays on the existing strict materialized path.
        // Exact kind2 history, NAM kind1 DATA, and exact I5 sealed-private
        // DATA keep their distinct authenticated parent/root checks below.
        Some(pending)
            if pending.binding.command_kind == 2
                || (pending.binding.command_kind == 1
                    && current_nam_sender(&driver.sender.work))
                || pending
                    .is_i5_sealed_private(&driver.sender.work, driver.sender.pair.capacity) =>
        {
            let statement = pending.statement.as_ref().ok_or(Error::Denied)?;
            let id = checked(statement.identity())?;
            if no_retained_transaction([driver.sender.get(0, id), driver.sender.get(1, id)])? {
                let current = driver.sender.current()?;
                pending.check_uncommitted_parent(
                    &driver.sender.work,
                    &driver.sender.pair,
                    &current,
                )?;
                inventory.check_pending_control(driver, pending)?;
                if !pending.is_i5_sealed_private(&driver.sender.work, driver.sender.pair.capacity) {
                    pending.authenticate_uncommitted_data(driver, &current)?;
                }
                Some(current)
            } else {
                None
            }
        }
        _ => None,
    };
    let quarantined = pending.as_ref().filter(|_| quarantined_parent.is_some());
    let mut stage = 0;
    let discovery = discover_at(
        driver,
        &mut stage,
        pending.as_ref().filter(|_| quarantined.is_none()),
        true,
        false,
        Some(inventory),
        quarantined,
    )
    .inspect_err(|error| {
        eprintln!(
            "S28_STARTUP_DISCOVERY_FAIL stage={stage} class={}",
            *error as u8
        );
    })?;
    if pending.is_none()
        && driver.sender.pair.capacity == w::Capacity::DposI5LocalV1
        && published_successor_restart_work(&driver.sender.work)
        && (!s08_sender(&driver.sender.work)
            || (s09_sender(&driver.sender.work) && s08_retained_fences(&driver.sender)?.is_empty()))
    {
        let current = driver.sender.current()?;
        certificate(&driver.sender.pair, &current)?;
        let original = &driver.sender.services[0].enrollment.lane;
        if current.statement.kind == w::PUBLISH
            && (current.statement.generation != original.writer_generation
                || current.statement.session != original.writer_session)
        {
            restore_i5_published_writer(driver, &current, &discovery)?;
        }
    }
    if let Some(pending) = pending {
        let statement = pending.statement.as_ref().ok_or(Error::Denied)?;
        let current = driver.sender.current()?;
        if let Some(parent) = quarantined_parent {
            pending.check_uncommitted_parent(&driver.sender.work, &driver.sender.pair, &current)?;
            pending.check_uncommitted_serial(driver.publication_serial)?;
            // Discovery keeps every actual object/set in physical accounting,
            // and its completed serial and fresh CURRENT must retain the exact
            // parent selected before the candidate control was filtered.
            l::need(current.encode()? == parent.encode()?)?;
            if pending.is_i5_sealed_private(&driver.sender.work, driver.sender.pair.capacity) {
                // Full discovery authenticated the complete committed prefix,
                // including the retained FENCE. Install only its already saved
                // successor before equality-checking the pending writer/bytes.
                restore_i5_published_writer(driver, &current, &discovery).inspect_err(|error| {
                    eprintln!(
                        "S28_STARTUP_PENDING_FAIL stage=QUARANTINED_WRITER serial={} class={}",
                        pending.serial, *error as u8
                    );
                })?;
                pending
                    .authenticate_uncommitted_data(driver, &current)
                    .inspect_err(|error| {
                        eprintln!(
                        "S28_STARTUP_PENDING_FAIL stage=QUARANTINED_MATERIAL serial={} class={}",
                        pending.serial, *error as u8
                    );
                    })?;
                let after = driver.sender.current()?;
                certificate(&driver.sender.pair, &after)?;
                l::need(after.encode()? == parent.encode()?)?;
                // A preparation appearing during local authentication is still
                // retained decision state, never fresh DATA-only permission.
                let id = checked(statement.identity())?;
                l::need(no_retained_transaction([
                    driver.sender.get(0, id),
                    driver.sender.get(1, id),
                ])?)?;
            }
            eprintln!("S28_STARTUP_DISCOVERY=EXACT_UNCOMMITTED_DATA_QUARANTINED");
        } else {
            certificate(&driver.sender.pair, &current)?;
            l::need(
                current.statement.generation == statement.generation
                    && current.statement.session == statement.session
                    && (current.statement.native.head == statement.native.parent
                        || current.statement == *statement)
                    && (driver.publication_serial == pending.serial - 1
                        || driver.publication_serial == pending.serial),
            )?;
        }
        driver.startup_pending = Some(pending);
    }
    Ok(())
}

// The prefix must contain the complete authenticated committed ancestry. A
// sealed candidate remains outside it until its exact writer/material pass.
// Reuse only the already issued successor of the retained exact FENCE.
fn published_successor_restart_work(work: &Path) -> bool {
    publication::successor_fence_work(work, w::Capacity::DposI5LocalV1)
}

fn check_i5_published_writer_context(
    work: &Path,
    pair: &w::Pair,
    current: &v::Transaction,
    latest: &v::Transaction,
    binding: &w::NativeBinding,
    fence: &v::Transaction,
    discovery: &[u8],
) -> Result<w::Committed> {
    l::need(pair.capacity == w::Capacity::DposI5LocalV1 && published_successor_restart_work(work))?;
    let proof = check_i5_published_successor(pair, current, latest, binding, fence)?;
    // discover_at already authenticated every catalog/control/certificate and
    // reconstructed complete native ancestry. Require this exact FENCE in that
    // call's verified prefix, not merely a separately signed local certificate.
    let mut response = l::Cursor::new(discovery);
    response.tag(b"PNDRS19RD\x03")?;
    l::need(
        response.array::<32>()? == pair.capacity.identity()
            && response.blob(pair.capacity.max_body())? == current.encode()?,
    )?;
    let count = usize::from(u16::from_be_bytes(response.array()?));
    l::need(count > 0 && count <= pair.capacity.max_transactions())?;
    let retained = fence.encode()?;
    let mut found = 0;
    for _ in 0..count {
        if response.blob(pair.capacity.max_body())? == retained {
            found += 1;
        }
    }
    l::need(found == 1)?;
    Ok(proof)
}

fn check_i5_published_successor(
    pair: &w::Pair,
    current: &v::Transaction,
    latest: &v::Transaction,
    binding: &w::NativeBinding,
    fence: &v::Transaction,
) -> Result<w::Committed> {
    l::need(
        pair.capacity == w::Capacity::DposI5LocalV1
            && current.records.len() == 5
            && fence.records.len() == 5,
    )?;
    certificate(pair, current)?;
    let proof = certificate(pair, fence)?;
    let parent = proof.statement();
    l::need(
        parent.kind == w::FENCE
            && parent.native.parent == parent.native.head
            && current.statement.kind == w::PUBLISH
            && current.statement.native.head != parent.native.head
            && current.statement.generation
                == parent.generation.checked_add(1).ok_or(Error::Invalid)?
            && current.statement.session == parent.next_session
            && current.statement.native == *binding
            && latest.encode()? == current.encode()?,
    )?;
    Ok(proof)
}

fn i5_fence_file_names() -> std::collections::BTreeSet<String> {
    let mut names = [
        "committed",
        "statement",
        "intent",
        "control",
        "control-restored",
        "publication-request",
        "next-session",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<std::collections::BTreeSet<_>>();
    for role in [4, 5] {
        for kind in ["request", "stdout", "stderr", "exit"] {
            names.insert(format!("owner-{role}.{kind}"));
        }
    }
    for domain in 0..2 {
        names.insert(format!("next-grant-{domain}"));
        for kind in [
            "request",
            "receipt",
            "admission",
            "ticket",
            "ticket-response",
        ] {
            names.insert(format!("{kind}-{domain}-00"));
        }
        for kind in [
            "expected",
            "expected-actual",
            "protected",
            "protected-response",
            "retention-until",
            "set",
            "set-time",
        ] {
            names.insert(format!("{kind}-{domain}-0"));
        }
    }
    names
}

// The production reader is l::read. Keeping it as an internal argument lets
// the same validator exercise fresh temporary files without a retained-path
// exception or access to any original wallet/service data in component tests.
fn check_i5_recovered_entry_files(
    work: &Path,
    latest: &Path,
    pair: &w::Pair,
    current: &v::Transaction,
    writers: [(&j::Enrollment, &j::Capability12); 2],
    position: (usize, u64),
    catalog: (&[p::Receipt], &[a::Protected]),
    reader: impl Fn(&Path, usize) -> Result<zeroize::Zeroizing<Vec<u8>>>,
) -> Result<[String; 5]> {
    use std::os::unix::fs::MetadataExt;
    let (domain, now) = position;
    l::need(domain < 2 && now > 0)?;
    pndr_mailbox::private_root(work)?;
    pndr_mailbox::private_root(latest)?;
    let fence_dir = work.join("fence");
    pndr_mailbox::private_root(&fence_dir)?;
    let read = |path: &Path, maximum: usize| {
        let metadata = std::fs::symlink_metadata(path).map_err(|_| Error::StorageUnavailable)?;
        l::need(
            metadata.is_file()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o777 == 0o600
                && metadata.len() <= maximum as u64,
        )?;
        reader(path, maximum)
    };
    let expected_names = i5_fence_file_names();
    let mut names = std::collections::BTreeSet::new();
    for entry in std::fs::read_dir(&fence_dir).map_err(|_| Error::StorageUnavailable)? {
        let entry = entry.map_err(|_| Error::StorageUnavailable)?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| Error::Invalid)?;
        l::need(names.insert(name) && names.len() <= expected_names.len())?;
        let metadata =
            std::fs::symlink_metadata(entry.path()).map_err(|_| Error::StorageUnavailable)?;
        l::need(
            metadata.is_file()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o777 == 0o600,
        )?;
    }
    l::need(names == expected_names)?;
    let fence = v::Transaction::parse(
        &read(&fence_dir.join("committed"), pair.capacity.max_body())?,
        pair,
    )?;
    let latest_tx = v::Transaction::parse(
        &read(&latest.join("committed"), pair.capacity.max_body())?,
        pair,
    )?;
    let binding = checked(w::NativeBinding::parse(&read(
        &latest.join("native-binding"),
        201,
    )?))?;
    let proof = check_i5_published_successor(pair, current, &latest_tx, &binding, &fence)?;
    let statement = proof.statement();
    l::need(
        read(&fence_dir.join("statement"), pair.capacity.max_statement())?.as_slice()
            == checked(statement.encode())?,
    )?;
    let intent = read(&fence_dir.join("intent"), pair.capacity.max_statement())?;
    l::need(
        read(
            &fence_dir.join("control-restored"),
            pair.capacity.max_statement(),
        )?
        .as_slice()
            == intent.as_slice()
            && checked(
                checked(w::Intent::parse_for_capacity(&intent, pair.capacity))?
                    .finish(statement.intents),
            )? == *statement
            && read(&fence_dir.join("publication-request"), 32)?.as_slice() == statement.request
            && read(&fence_dir.join("next-session"), 32)?.as_slice() == statement.next_session,
    )?;
    let scope = i5_bare_writer_scope(pair, &proof)?;
    let generation = statement.generation.checked_add(1).ok_or(Error::Invalid)?;
    let accepted = [
        "fence".into(),
        "recovered-writer-0".into(),
        "recovered-writer-1".into(),
        format!("recovered-writer-scope-{generation}"),
        format!("writer-scope-{generation}"),
    ];
    for (index, (enrollment, installed)) in writers.iter().enumerate() {
        l::need(
            enrollment.pin.network().as_slice() == &pair.original[..32]
                && *enrollment.pin.public_key() == pair.domains[index].key
                && *enrollment.pin.service() == pair.domains[index].service
                && enrollment.identity(&Metrics::default()) == pair.domains[index].enrollment,
        )?;
        let saved = read(
            &work.join(format!("recovered-writer-{index}")),
            j::CAP_LEN12,
        )?;
        let retained = read(&latest.join(format!("writer-{index}")), j::CAP_LEN12)?;
        l::need(installed.bytes() == saved.as_slice())?;
        i5_bare_writer(
            enrollment,
            &proof,
            index,
            &saved,
            &retained,
            Some(installed),
            &Metrics::default(),
        )?;
        l::need(
            read(&fence_dir.join(format!("next-grant-{index}")), 32)?.as_slice()
                == statement.next_grants[index],
        )?;
    }
    for name in &accepted[3..] {
        l::need(read(&work.join(name), 4096)?.as_slice() == scope)?;
    }
    let control = read(
        &fence_dir.join("control"),
        control_bytes(pair.capacity) as usize,
    )?;
    let expected = decode_association(&statement.intents[domain])?;
    l::need(
        statement.closure[domain]
            .members
            .contains(&statement.intents[domain]),
    )?;
    let (enrollment, _) = writers[domain];
    let receipt = catalog
        .0
        .iter()
        .find(|receipt| a::Association::from_receipt(receipt) == expected)
        .ok_or(Error::MissingObject)?;
    let receipt = p::Receipt::verify(
        receipt.bytes(),
        &enrollment.pin,
        &enrollment.namespace,
        &expected.object,
        &Metrics::default(),
    )?;
    receipt.verify_bytes(&control, &Metrics::default())?;
    l::need(
        read(
            &fence_dir.join(format!("receipt-{domain}-00")),
            p::RECEIPT_LEN,
        )?
        .as_slice()
            == receipt.bytes()
            && read(&fence_dir.join(format!("request-{domain}-00")), 32)?.as_slice()
                == receipt.fields().put_request,
    )?;
    let protected = read(
        &fence_dir.join(format!("protected-{domain}-0")),
        a::MAX_PROTECTED,
    )?;
    let retained = catalog
        .1
        .iter()
        .find(|set| set.bytes() == protected.as_slice())
        .ok_or(Error::MissingObject)?;
    let protected = a::Protected::verify_saved_body(
        &protected,
        &enrollment.pin,
        &retained.fields().expected_body(&enrollment.pin)?,
        &Metrics::default(),
    )?;
    protected.current_at(now)?;
    let fields = protected.fields();
    let mut reference = [0; 64];
    reference[..32].copy_from_slice(&fields.original_grant);
    reference[32..].copy_from_slice(&fields.original_request);
    l::need(
        fields.namespace == enrollment.namespace
            && fields.account == enrollment.account
            && fields.policy == enrollment.policy
            && fields.members == [expected]
            && statement.closure[domain].sets.contains(&reference)
            && read(&fence_dir.join(format!("set-{domain}-0")), 32)?.as_slice()
                == fields.original_request,
    )?;
    Ok(accepted)
}

pub(super) fn checked_i5_recovered_entries(
    driver: &Driver,
    prefix: &c::VerifiedCatalogPrefix,
    domain: usize,
) -> Result<[String; 5]> {
    l::need(
        driver.sender.pair.capacity == w::Capacity::DposI5LocalV1
            && published_successor_restart_work(&driver.sender.work)
            && driver.sender.s13.is_none()
            && driver.startup_pending.is_none()
            && driver.publication_serial > 0
            && driver.publication_serial <= w::S28Local::MAX_PUBLICATIONS as u64,
    )?;
    let current = driver.sender.current()?;
    check_i5_recovered_entry_files(
        &driver.sender.work,
        &driver
            .sender
            .work
            .join(format!("native-{}", driver.publication_serial)),
        &driver.sender.pair,
        &current,
        [
            (
                &driver.sender.services[0].enrollment,
                driver.sender.services[0]
                    .writer
                    .as_ref()
                    .ok_or(Error::Denied)?,
            ),
            (
                &driver.sender.services[1].enrollment,
                driver.sender.services[1]
                    .writer
                    .as_ref()
                    .ok_or(Error::Denied)?,
            ),
        ],
        (domain, driver.sender.now()?),
        (prefix.objects(), prefix.retained_sets()),
        |path, maximum| {
            for domain in 0..2 {
                if path
                    == driver.sender.work.join(format!(
                        "native-{}/writer-{domain}",
                        driver.publication_serial
                    ))
                {
                    return publication::retained_native_writer(
                        &driver.sender,
                        path.parent().ok_or(Error::Denied)?,
                        domain,
                    );
                }
            }
            l::read(path, maximum)
        },
    )
}

fn s08_fence_file_names() -> std::collections::BTreeSet<String> {
    let mut names = i5_fence_file_names();
    for name in [
        "publication-request",
        "next-session",
        "next-grant-0",
        "next-grant-1",
    ] {
        names.remove(name);
    }
    names.extend(
        [
            "request",
            "predecessor",
            "recovered-writer-0",
            "recovered-writer-1",
        ]
        .map(str::to_owned),
    );
    names
}

fn check_s08_fence_files(directory: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    pndr_mailbox::private_root(directory)?;
    let expected = s08_fence_file_names();
    let mut actual = std::collections::BTreeSet::new();
    for entry in std::fs::read_dir(directory).map_err(|_| Error::StorageUnavailable)? {
        let entry = entry.map_err(|_| Error::StorageUnavailable)?;
        let name = entry.file_name().into_string().map_err(|_| Error::Denied)?;
        let metadata =
            std::fs::symlink_metadata(entry.path()).map_err(|_| Error::StorageUnavailable)?;
        l::need(
            expected.contains(&name)
                && actual.insert(name)
                && metadata.is_file()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o7777 == 0o600,
        )?;
    }
    l::need(actual == expected)
}

/// Verify every retained S08 FENCE against its signed operation, the current
/// installed writer and this call's authenticated physical catalog.
pub(super) fn checked_s08_recovered_entries(
    driver: &Driver,
    prefix: &c::VerifiedCatalogPrefix,
    domain: usize,
) -> Result<std::collections::BTreeSet<String>> {
    let sender = &driver.sender;
    l::need(
        s08_sender(&sender.work)
            && domain < 2
            && sender.s13.is_none()
            && driver.startup_pending.is_none(),
    )?;
    let current = sender.current()?;
    certificate(&sender.pair, &current)?;
    let (generation, session) = if current.statement.kind == w::FENCE {
        (
            current
                .statement
                .generation
                .checked_add(1)
                .ok_or(Error::Invalid)?,
            current.statement.next_session,
        )
    } else {
        (current.statement.generation, current.statement.session)
    };
    let now = sender.now()?;
    let mut selected = false;
    let mut accepted = std::collections::BTreeSet::new();
    for (directory, _, fence) in s08_retained_fences(sender)? {
        check_s08_fence_files(&directory)?;
        let proof = certificate(&sender.pair, &fence)?;
        let statement = proof.statement();
        let epoch = statement.generation.checked_add(1).ok_or(Error::Invalid)?;
        let installed = epoch == generation && statement.next_session == session;
        l::need(!installed || !selected)?;
        selected |= installed;
        for index in 0..2 {
            let raw = l::read(
                &directory.join(format!("recovered-writer-{index}")),
                j::CAP_LEN12,
            )?;
            let service = &sender.services[index];
            let writer = j::Capability12::parse(&raw, &service.enrollment.pin, &sender.m)?;
            l::need(
                *writer.fields()
                    == cap_fields(
                        &service.enrollment,
                        j::WRITER,
                        epoch,
                        statement.next_session,
                        statement.next_grants[index],
                    ),
            )?;
            if installed {
                l::need(
                    service
                        .writer
                        .as_ref()
                        .is_some_and(|actual| actual.bytes() == writer.bytes()),
                )?;
            }
        }
        let scope = i5_bare_writer_scope(&sender.pair, &proof)?;
        for name in [
            format!("recovered-writer-scope-{epoch}"),
            format!("writer-scope-{epoch}"),
        ] {
            l::need(l::read(&sender.work.join(&name), 4096)?.as_slice() == scope)?;
            accepted.insert(name);
        }
        l::need(
            l::read(
                &directory.join("statement"),
                sender.pair.capacity.max_statement(),
            )?
            .as_slice()
                == checked(statement.encode())?,
        )?;
        let intent = l::read(
            &directory.join("intent"),
            sender.pair.capacity.max_statement(),
        )?;
        l::need(
            checked(
                checked(w::Intent::parse_for_capacity(&intent, sender.pair.capacity))?
                    .finish(statement.intents),
            )? == *statement
                && l::read(
                    &directory.join("control-restored"),
                    sender.pair.capacity.max_statement(),
                )?
                .as_slice()
                    == intent.as_slice(),
        )?;
        check_staging_owner(
            driver,
            &directory,
            4,
            &[&directory.join("intent"), &directory.join("control")],
        )?;
        check_staging_owner(
            driver,
            &directory,
            5,
            &[
                &directory.join("control"),
                &directory.join("control-restored"),
            ],
        )?;
        let control = l::read(
            &directory.join("control"),
            control_bytes(sender.pair.capacity) as usize,
        )?;
        let member = decode_association(&statement.intents[domain])?;
        let receipt = prefix
            .objects()
            .iter()
            .find(|receipt| a::Association::from_receipt(receipt) == member)
            .ok_or(Error::MissingObject)?;
        receipt.verify_bytes(&control, &sender.m)?;
        l::need(
            l::read(
                &directory.join(format!("receipt-{domain}-00")),
                p::RECEIPT_LEN,
            )?
            .as_slice()
                == receipt.bytes()
                && l::read(&directory.join(format!("request-{domain}-00")), 32)?.as_slice()
                    == receipt.fields().put_request,
        )?;
        let raw = l::read(
            &directory.join(format!("protected-{domain}-0")),
            a::MAX_PROTECTED,
        )?;
        let protected = prefix
            .retained_sets()
            .iter()
            .find(|set| set.bytes() == raw.as_slice())
            .ok_or(Error::MissingObject)?;
        protected.current_at(now)?;
        let fields = protected.fields();
        let mut reference = [0; 64];
        reference[..32].copy_from_slice(&fields.original_grant);
        reference[32..].copy_from_slice(&fields.original_request);
        let service = &sender.services[domain];
        let expected = fields.expected_body(&service.enrollment.pin)?;
        let time = l::read(&directory.join(format!("set-time-{domain}-0")), 8)?;
        let mut planned = fields.clone();
        planned.admitted_at =
            u64::from_be_bytes(time.as_slice().try_into().map_err(|_| Error::Invalid)?);
        planned.recorded_at = planned.admitted_at;
        planned.charge = a::cost(planned.units, planned.admitted_at, planned.until)?;
        a::Protected::verify_request_timing(
            &raw,
            &service.enrollment.pin,
            &planned,
            now,
            &sender.m,
        )?;
        l::need(
            fields.namespace == service.enrollment.namespace
                && fields.account == service.enrollment.account
                && fields.policy == service.enrollment.policy
                && fields.members == [member]
                && statement.closure[domain].sets.contains(&reference)
                && l::read(&directory.join(format!("set-{domain}-0")), 32)?.as_slice()
                    == fields.original_request
                && l::read(
                    &directory.join(format!("expected-{domain}-0")),
                    a::MAX_PROTECTED,
                )?
                .as_slice()
                    == planned.expected_body(&service.enrollment.pin)?
                && l::read(
                    &directory.join(format!("expected-actual-{domain}-0")),
                    a::MAX_PROTECTED,
                )?
                .as_slice()
                    == expected
                && l::read(
                    &directory.join(format!("protected-response-{domain}-0")),
                    a::MAX_PROTECTED,
                )?
                .as_slice()
                    == raw.as_slice(),
        )?;
        accepted.insert(
            directory
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or(Error::Denied)?
                .to_owned(),
        );
    }
    l::need(selected)?;
    Ok(accepted)
}

/// S09 retains its original singleton RECOVER/FENCE as well as subsequent
/// device operations. Validate that original against the actual first shared
/// predecessor and its saved signed writer; current shared selection is checked
/// independently by checked_s08_recovered_entries below.
pub(super) fn checked_s09_recovered_entries(
    driver: &Driver,
    prefix: &c::VerifiedCatalogPrefix,
    domain: usize,
) -> Result<std::collections::BTreeSet<String>> {
    let sender = &driver.sender;
    l::need(s09_sender(&sender.work) && domain < 2)?;
    let mut history = s08_retained_fences(sender)?;
    if history.is_empty() {
        return checked_i5_recovered_entries(driver, prefix, domain)
            .map(|names| names.into_iter().collect());
    }
    history.sort_by_key(|(_, before, _)| before.statement.generation);
    let initial = &history[0].1;
    certificate(&sender.pair, initial)?;
    let mut latest = None;
    let mut count = 0usize;
    for entry in std::fs::read_dir(&sender.work).map_err(|_| Error::StorageUnavailable)? {
        let path = entry.map_err(|_| Error::StorageUnavailable)?.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            return Err(Error::Denied);
        };
        let Some(serial) = name
            .strip_prefix("native-")
            .and_then(|serial| serial.parse::<u64>().ok())
        else {
            continue;
        };
        count += 1;
        l::need(
            count <= w::S28Local::MAX_PUBLICATIONS
                && serial > 0
                && serial <= w::S28Local::MAX_PUBLICATIONS as u64,
        )?;
        if path
            .join("committed")
            .try_exists()
            .map_err(|_| Error::StorageUnavailable)?
            && l::read(&path.join("committed"), sender.pair.capacity.max_body())?.as_slice()
                == initial.encode()?
        {
            l::need(latest.replace(path).is_none())?;
        }
    }
    let latest = latest.ok_or(Error::MissingObject)?;
    let saved = [0, 1].map(|index| -> Result<_> {
        let service = &sender.services[index];
        j::Capability12::parse(
            &l::read(
                &sender.work.join(format!("recovered-writer-{index}")),
                j::CAP_LEN12,
            )?,
            &service.enrollment.pin,
            &sender.m,
        )
    });
    let [first, second] = saved;
    let saved = [first?, second?];
    let names = check_i5_recovered_entry_files(
        &sender.work,
        &latest,
        &sender.pair,
        initial,
        [
            (&sender.services[0].enrollment, &saved[0]),
            (&sender.services[1].enrollment, &saved[1]),
        ],
        (domain, sender.now()?),
        (prefix.objects(), prefix.retained_sets()),
        |path, maximum| {
            for index in 0..2 {
                if path == latest.join(format!("writer-{index}")) {
                    return publication::retained_native_writer(sender, &latest, index);
                }
            }
            l::read(path, maximum)
        },
    )?;
    let mut accepted = checked_s08_recovered_entries(driver, prefix, domain)?;
    accepted.extend(names);
    Ok(accepted)
}

fn checked_published_restart_writers(
    work: &Path,
    pair: &w::Pair,
    proof: &w::Committed,
    sources: [(&j::Enrollment, &[u8], &[u8], Option<&j::Capability12>); 2],
    scopes: [&[u8]; 2],
    metrics: &Metrics,
) -> Result<[j::Capability12; 2]> {
    l::need(pair.capacity == w::Capacity::DposI5LocalV1 && published_successor_restart_work(work))?;
    let expected_scope = i5_bare_writer_scope(pair, proof)?;
    l::need(
        scopes
            .iter()
            .all(|scope| *scope == expected_scope.as_slice()),
    )?;
    let mut fields = [(0, [0; 32], [0; 32]); 2];
    let mut writers = Vec::new();
    for (domain, (enrollment, saved, retained, existing)) in sources.into_iter().enumerate() {
        l::need(
            enrollment.pin.network().as_slice() == &pair.original[..32]
                && *enrollment.pin.public_key() == pair.domains[domain].key
                && *enrollment.pin.service() == pair.domains[domain].service
                && enrollment.identity(metrics) == pair.domains[domain].enrollment,
        )?;
        let writer = i5_bare_writer(
            enrollment, proof, domain, saved, retained, existing, metrics,
        )?;
        let f = writer.fields();
        fields[domain] = (f.generation, f.session, f.grant);
        writers.push(writer);
    }
    l::need(publication::s26_successor_fence_matches(
        work,
        proof,
        proof.statement().native.head,
        fields,
    ))?;
    writers.try_into().map_err(|_| Error::Invalid)
}

pub(super) fn saved_fence_writers(
    sender: &Coordinator,
    proof: &w::Committed,
) -> Result<[j::Capability12; 2]> {
    if s08_sender(&sender.work) {
        let retained = s08_retained_fences(sender)?;
        if retained
            .iter()
            .any(|(_, _, fence)| fence.statement == *proof.statement())
        {
            return s08_saved_fence_writers(sender, proof);
        }
        l::need(s09_sender(&sender.work))?;
    }
    l::need(
        (s12_same_pair_work(&sender.work) || s09_sender(&sender.work))
            && sender.s13.is_none()
            && proof.statement().kind == w::FENCE
            && proof.statement().pair == checked(sender.pair.identity())?
            && proof.statement().native.head == proof.statement().native.parent,
    )?;
    let saved = [0, 1].map(|domain| {
        l::read(
            &sender.work.join(format!("recovered-writer-{domain}")),
            j::CAP_LEN12,
        )
    });
    let [first, second] = saved;
    let saved = [first?, second?];
    let generation = proof
        .statement()
        .generation
        .checked_add(1)
        .ok_or(Error::Invalid)?;
    let scopes = ["recovered-writer-scope", "writer-scope"]
        .map(|name| l::read(&sender.work.join(format!("{name}-{generation}")), 4096));
    let [first, second] = scopes;
    let scopes = [first?, second?];
    checked_published_restart_writers(
        &sender.work,
        &sender.pair,
        proof,
        std::array::from_fn(|domain| {
            (
                &sender.services[domain].enrollment,
                saved[domain].as_slice(),
                saved[domain].as_slice(),
                sender.services[domain].writer.as_ref(),
            )
        }),
        [&scopes[0], &scopes[1]],
        &sender.m,
    )
}

fn restore_i5_published_writer(
    driver: &mut Driver,
    current: &v::Transaction,
    discovery: &[u8],
) -> Result<()> {
    restore_i5_published_writer_at(driver, current, discovery, None)
}

fn restore_i5_published_writer_at(
    driver: &mut Driver,
    current: &v::Transaction,
    discovery: &[u8],
    pending_parent: Option<(&StartupPendingNative, &v::Transaction)>,
) -> Result<()> {
    let (published, serial) = if let Some((pending, parent)) = pending_parent {
        let statement = pending.statement.as_ref().ok_or(Error::Denied)?;
        l::need(
            !pending.unsealed
                && !pending.reconciled
                && pending.serial > 1
                && i5_sealed_pending_parent_matches(
                    &driver.sender.work,
                    statement,
                    &pending.binding,
                    &parent.statement,
                    checked(driver.sender.pair.identity())?,
                ),
        )?;
        certificate(&driver.sender.pair, current)?;
        l::need(current.encode()? == parent.encode()? || current.statement == *statement)?;
        (parent, pending.serial - 1)
    } else {
        (current, driver.publication_serial)
    };
    l::need(
        driver.sender.s13.is_none()
            && driver.startup_pending.as_ref().is_none_or(|pending| {
                pending.is_i5_unsealed_history(&driver.sender.work, driver.sender.pair.capacity)
                    && pending.binding.parent == current.statement.native.head
            })
            && serial > 0
            && serial <= w::S28Local::MAX_PUBLICATIONS as u64,
    )?;
    let dir = driver.sender.work.join(format!("native-{serial}"));
    let latest = v::Transaction::parse(
        &l::read(
            &dir.join("committed"),
            driver.sender.pair.capacity.max_body(),
        )?,
        &driver.sender.pair,
    )?;
    let binding = checked(w::NativeBinding::parse(&l::read(
        &dir.join("native-binding"),
        201,
    )?))?;
    let fence = v::Transaction::parse(
        &l::read(
            &driver.sender.work.join("fence/committed"),
            driver.sender.pair.capacity.max_body(),
        )?,
        &driver.sender.pair,
    )?;
    let proof = check_i5_published_writer_context(
        &driver.sender.work,
        &driver.sender.pair,
        published,
        &latest,
        &binding,
        &fence,
        discovery,
    )?;
    let material = (0..2)
        .map(|domain| -> Result<_> {
            Ok((
                l::read(
                    &driver
                        .sender
                        .work
                        .join(format!("recovered-writer-{domain}")),
                    j::CAP_LEN12,
                )?,
                publication::retained_native_writer(&driver.sender, &dir, domain)?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let generation = proof
        .statement()
        .generation
        .checked_add(1)
        .ok_or(Error::Invalid)?;
    let scopes = ["recovered-writer-scope", "writer-scope"].map(|name| {
        l::read(
            &driver.sender.work.join(format!("{name}-{generation}")),
            4096,
        )
    });
    let [scope0, scope1] = scopes;
    let scope0 = scope0?;
    let scope1 = scope1?;
    let writers = checked_published_restart_writers(
        &driver.sender.work,
        &driver.sender.pair,
        &proof,
        std::array::from_fn(|domain| {
            let service = &driver.sender.services[domain];
            (
                &service.enrollment,
                material[domain].0.as_slice(),
                material[domain].1.as_slice(),
                service.writer.as_ref(),
            )
        }),
        [&scope0, &scope1],
        &driver.sender.m,
    )?;
    // All retained signatures, current-history/FENCE bindings, both domains and
    // original/successor identities passed before replacing in-memory writers.
    // This restart never mints credentials, publishes, or rewrites retained DATA.
    for (service, writer) in driver.sender.services.iter_mut().zip(writers) {
        service.writer = Some(writer);
    }
    let after = driver.sender.current()?;
    certificate(&driver.sender.pair, &after)?;
    l::need(after.encode()? == current.encode()?)
}

// Called with the candidate control last, after every other control has passed
// normal discovery. This validates the committed prefix without interpreting
// pending DATA as a completed publication or recreating any missing history.
fn i5_sealed_pending_prefix(
    work: &Path,
    pair: &w::Pair,
    pending: &StartupPendingNative,
    parent: &v::Transaction,
    current: &v::Transaction,
    transactions: &[v::Transaction],
    maps: &[std::collections::BTreeMap<[u8; 140], Vec<u8>>; 2],
) -> Result<Vec<u8>> {
    let statement = pending.statement.as_ref().ok_or(Error::Denied)?;
    l::need(
        !pending.unsealed
            && !pending.reconciled
            && pending.serial > 1
            && parent.records.len() == 5
            && current.records.len() == 5
            && i5_sealed_pending_parent_matches(
                work,
                statement,
                &pending.binding,
                &parent.statement,
                checked(pair.identity())?,
            ),
    )?;
    certificate(pair, parent)?;
    certificate(pair, current)?;
    let parent_bytes = parent.encode()?;
    l::need(current.encode()? == parent_bytes || current.statement == *statement)?;
    let mut parent_count = 0;
    let mut rows = Vec::new();
    let mut prefix = discovery_response_prefix(pair.capacity, &parent_bytes, transactions.len())?;
    for transaction in transactions {
        l::need(transaction.records.len() == 5)?;
        let proof = certificate(pair, transaction)?;
        let raw = transaction.encode()?;
        parent_count += usize::from(raw == parent_bytes);
        rows.push((
            proof.records()[4].fields().revision,
            transaction.statement.clone(),
        ));
        l::blob(&mut prefix, &raw)?;
    }
    l::need(parent_count == 1)?;
    let (_, completed) = s26::native_inventory(work, pair, &parent.statement, &rows, maps)?;
    pending.check_uncommitted_serial(completed)?;
    Ok(prefix)
}

fn restore_i5_sealed_pending_writer(
    driver: &mut Driver,
    pending: &StartupPendingNative,
    transactions: &[v::Transaction],
    maps: &[std::collections::BTreeMap<[u8; 140], Vec<u8>>; 2],
) -> Result<()> {
    let parent = v::Transaction::parse(
        &l::read(
            &driver
                .sender
                .work
                .join(format!("native-{}/parent-committed", pending.serial)),
            driver.sender.pair.capacity.max_body(),
        )?,
        &driver.sender.pair,
    )?;
    let current = driver.sender.current()?;
    let prefix = i5_sealed_pending_prefix(
        &driver.sender.work,
        &driver.sender.pair,
        pending,
        &parent,
        &current,
        transactions,
        maps,
    )
    .inspect_err(|error| {
        eprintln!(
            "S28_STARTUP_PENDING_FAIL stage=COMMITTED_PREFIX serial={} class={}",
            pending.serial, *error as u8
        );
    })?;
    restore_i5_published_writer_at(driver, &current, &prefix, Some((pending, &parent)))
}

fn i5_bare_names(names: &std::collections::BTreeSet<String>) -> bool {
    let mut expected = [
        "archive",
        "capsule",
        "descriptor",
        "native-binding",
        "parent-committed",
        "restored-archive",
        "restored-descriptor",
        "stream",
        "writer-0",
        "writer-1",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<std::collections::BTreeSet<_>>();
    for role in [2, 3] {
        for suffix in ["exit", "request", "stderr", "stdout"] {
            expected.insert(format!("owner-{role}.{suffix}"));
        }
    }
    *names == expected
}
fn i5_unsealed_names(names: &std::collections::BTreeSet<String>) -> bool {
    *names
        == ["archive", "descriptor", "native-binding"]
            .into_iter()
            .map(str::to_owned)
            .collect()
}
fn i5_pending_file_names(dir: &Path) -> Result<std::collections::BTreeSet<String>> {
    pndr_mailbox::private_root(dir)?;
    let mut names = std::collections::BTreeSet::new();
    for entry in std::fs::read_dir(dir).map_err(|_| Error::StorageUnavailable)? {
        let entry = entry.map_err(|_| Error::StorageUnavailable)?;
        l::need(
            entry
                .file_type()
                .map_err(|_| Error::StorageUnavailable)?
                .is_file(),
        )?;
        names.insert(entry.file_name().into_string().map_err(|_| Error::Denied)?);
        l::need(names.len() <= 18)?;
    }
    Ok(names)
}
fn check_i5_bare_files(dir: &Path) -> Result<()> {
    l::need(i5_bare_names(&i5_pending_file_names(dir)?))
}

fn i5_bare_writer_scope(pair: &w::Pair, proof: &w::Committed) -> Result<Vec<u8>> {
    let statement = proof.statement();
    l::need(
        statement.capacity == pair.capacity
            && statement.kind == w::FENCE
            && statement.pair == checked(pair.identity())?,
    )?;
    let mut floors = [(0, [0; 32]); 2];
    for record in proof.records() {
        let domain = record.fields().domain as usize;
        if record.fields().revision > floors[domain].0 {
            floors[domain] = (record.fields().revision, record.identity());
        }
    }
    let mut raw = b"PNDR-S12H-WRITER-SCOPE-v1\n".to_vec();
    raw.extend(checked(pair.identity())?);
    raw.extend(
        statement
            .generation
            .checked_add(1)
            .ok_or(Error::Invalid)?
            .to_be_bytes(),
    );
    raw.extend(statement.next_session);
    for (revision, cut) in floors {
        raw.extend(revision.to_be_bytes());
        raw.extend(cut);
    }
    Ok(raw)
}

fn i5_bare_writer(
    enrollment: &j::Enrollment,
    proof: &w::Committed,
    domain: usize,
    saved: &[u8],
    retained: &[u8],
    existing: Option<&j::Capability12>,
    metrics: &Metrics,
) -> Result<j::Capability12> {
    l::need(domain < 2 && saved == retained)?;
    let writer = j::Capability12::parse(saved, &enrollment.pin, metrics)?;
    l::need(
        *writer.fields()
            == cap_fields(
                enrollment,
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
    if let Some(existing) = existing {
        // Assembly starts with the authenticated original enrollment writer.
        // It may be replaced only by the separately verified exact successor.
        let existing = j::Capability12::parse(existing.bytes(), &enrollment.pin, metrics)?;
        l::need(
            existing.bytes() == saved
                || *existing.fields()
                    == cap_fields(
                        enrollment,
                        j::WRITER,
                        enrollment.lane.writer_generation,
                        enrollment.lane.writer_session,
                        enrollment.lane.writer_grant,
                    ),
        )?;
    }
    Ok(writer)
}

fn i5_terminal_metadata_copy_needed(
    pair: &w::Pair,
    expected: &v::Transaction,
    first: &v::Transaction,
    peer: &v::Transaction,
) -> Result<bool> {
    let phases = [
        w::PREPARED_A,
        w::PREPARED_B,
        w::COMMIT,
        w::RESOLVED_COMMIT,
        w::SETTLED_COMMIT,
    ];
    l::need(
        pair.capacity == w::Capacity::DposI5LocalV1
            && matches!(expected.statement.kind, w::PUBLISH | w::FENCE)
            && expected.records.len() == phases.len()
            && expected
                .records
                .iter()
                .zip(phases)
                .all(|(record, phase)| record.fields().phase == phase),
    )?;
    certificate(pair, expected)?;
    l::need(
        first.encode()? == expected.encode()?
            && peer.statement == expected.statement
            && matches!(peer.records.len(), 4 | 5)
            && peer
                .records
                .iter()
                .zip(&expected.records)
                .all(|(actual, retained)| actual.bytes() == retained.bytes()),
    )?;
    Ok(peer.records.len() == 4)
}

// Startup alone may copy an already signed A settlement to B. The candidate
// stays DATA; op32 never calls this prepass and retains strict read semantics.
fn complete_i5_unsealed_terminal_metadata(
    driver: &Driver,
    pending: &StartupPendingNative,
) -> Result<()> {
    l::need(
        driver.startup_pending.is_none()
            && driver.sender.s13.is_none()
            && !pending.reconciled
            && pending.is_i5_unsealed_history(&driver.sender.work, driver.sender.pair.capacity),
    )?;
    let dir = driver
        .sender
        .work
        .join(format!("native-{}", pending.serial));
    l::need(i5_unsealed_names(&i5_pending_file_names(&dir)?))?;
    let completed = pending.serial.checked_sub(1).ok_or(Error::Invalid)?;
    pending.check_uncommitted_serial(completed)?;
    let mut retained = Vec::new();
    for serial in 1..=completed {
        let dir = driver.sender.work.join(format!("native-{serial}"));
        pndr_mailbox::private_root(&dir)?;
        let transaction = v::Transaction::parse(
            &l::read(
                &dir.join("committed"),
                driver.sender.pair.capacity.max_body(),
            )?,
            &driver.sender.pair,
        )?;
        l::need(
            transaction.statement.kind == w::PUBLISH
                && transaction.statement.native
                    == checked(w::NativeBinding::parse(&l::read(
                        &dir.join("native-binding"),
                        201,
                    )?))?,
        )?;
        retained.push((serial, transaction));
    }
    let latest = &retained.last().ok_or(Error::MissingObject)?.1;
    let before = driver.sender.current()?;
    pending.check_i5_unsealed_parent(&driver.sender.work, &driver.sender.pair, &before)?;
    l::need(before.encode()? == latest.encode()?)?;
    let fence = v::Transaction::parse(
        &l::read(
            &driver.sender.work.join("fence/committed"),
            driver.sender.pair.capacity.max_body(),
        )?,
        &driver.sender.pair,
    )?;
    l::need(
        fence.statement.kind == w::FENCE
            && fence.statement.native.parent == fence.statement.native.head
            && before.statement.generation
                == fence
                    .statement
                    .generation
                    .checked_add(1)
                    .ok_or(Error::Invalid)?
            && before.statement.session == fence.statement.next_session,
    )?;
    retained.push((0, fence));

    // All certificates and both fresh service views are checked before the
    // first append. A missing or conflicting prefix cannot trigger repair.
    let mut seen = std::collections::BTreeSet::new();
    let mut plans = Vec::with_capacity(retained.len());
    for (serial, expected) in &retained {
        let id = checked(expected.statement.identity())?;
        l::need(seen.insert(id))?;
        let first = driver.sender.get(0, id)?;
        let peer = driver.sender.get(1, id)?;
        eprintln!(
            "I5_TERMINAL_METADATA phase=PREFLIGHT native_serial={serial} a_records={} b_records={}",
            first.records.len(),
            peer.records.len()
        );
        plans.push(i5_terminal_metadata_copy_needed(
            &driver.sender.pair,
            expected,
            &first,
            &peer,
        )?);
    }
    let peer_current = v::Transaction::parse(
        &driver.sender.call(
            1,
            v::CURRENT,
            &driver.sender.services[1].read,
            l::random()?,
            &[],
        )?,
        &driver.sender.pair,
    )?;
    i5_terminal_metadata_copy_needed(&driver.sender.pair, &before, &before, &peer_current)?;
    l::need(driver.sender.current()?.encode()? == before.encode()?)?;

    let mut copied = 0;
    for ((_, expected), needed) in retained.iter().zip(plans) {
        if needed {
            let id = checked(expected.statement.identity())?;
            let response = driver.sender.call(
                1,
                v::RETAIN_TERMINAL,
                &driver.sender.services[1].recovery,
                id,
                &expected.encode()?,
            )?;
            l::need(response.is_empty())?;
            copied += 1;
            eprintln!("I5_TERMINAL_METADATA phase=RETAINED copied={copied}");
        }
    }
    for (_, expected) in &retained {
        let id = checked(expected.statement.identity())?;
        let first = driver.sender.get(0, id)?;
        let peer = driver.sender.get(1, id)?;
        l::need(!i5_terminal_metadata_copy_needed(
            &driver.sender.pair,
            expected,
            &first,
            &peer,
        )?)?;
    }
    let after = driver.sender.current()?;
    let peer_after = v::Transaction::parse(
        &driver.sender.call(
            1,
            v::CURRENT,
            &driver.sender.services[1].read,
            l::random()?,
            &[],
        )?,
        &driver.sender.pair,
    )?;
    l::need(after.encode()? == before.encode()? && peer_after.encode()? == before.encode()?)?;
    pending.check_i5_unsealed_parent(&driver.sender.work, &driver.sender.pair, &after)?;
    eprintln!(
        "I5_TERMINAL_METADATA phase=COMPLETE copied={copied} checked={}",
        retained.len()
    );
    Ok(())
}

// Fresh complete inventory is shared by startup and the guarded restorer's
// read. A local prefix never supplies a statement or a completion certificate.
fn discover_i5_unsealed_at(
    driver: &mut Driver,
    pending: &StartupPendingNative,
    inventory: StartupSenderInventory,
) -> Result<Vec<u8>> {
    let dir = driver
        .sender
        .work
        .join(format!("native-{}", pending.serial));
    l::need(i5_unsealed_names(&i5_pending_file_names(&dir)?))?;
    let descriptor = l::read(&dir.join("descriptor"), 24576)?;
    let archive = l::read(
        &dir.join("archive"),
        current_local::raw_limit(driver.sender.pair.capacity),
    )?;
    l::need(
        checked(w::NativeBinding::parse(&l::read(
            &dir.join("native-binding"),
            201,
        )?))?
            == pending.binding
            && descriptor.as_slice() == pending.descriptor
            && archive.len() as u64 == pending.binding.archive_length
            && p::hash(&archive, &driver.sender.m) == pending.binding.archive_digest,
    )?;
    // There is no control, ciphertext, request or statement to reconcile. Fetch
    // and authenticate the complete committed inventory without retaining a
    // terminal or treating these three DATA files as a protected publication.
    let mut stage = 0;
    let response = discover_at(driver, &mut stage, None, true, true, Some(inventory), None)
        .inspect_err(|error| {
            eprintln!(
                "I5_UNSEALED_HISTORY_DISCOVERY stage={stage} class={}",
                *error as u8
            )
        })?;
    pending.check_uncommitted_serial(driver.publication_serial)?;
    let current = driver.sender.current()?;
    pending.check_i5_unsealed_parent(&driver.sender.work, &driver.sender.pair, &current)?;
    // Full ancestry and the existing saved FENCE successor, credentials and
    // scopes establish the writer. No credential or epoch is created here.
    restore_i5_published_writer(driver, &current, &response)?;
    let after = driver.sender.current()?;
    pending.check_i5_unsealed_parent(&driver.sender.work, &driver.sender.pair, &after)?;
    l::need(after.encode()? == current.encode()?)?;
    Ok(response)
}

pub(super) fn discover_i5_unsealed_current(driver: &mut Driver) -> Result<Vec<u8>> {
    let pending = driver.startup_pending.clone().ok_or(Error::Denied)?;
    l::need(
        pending.is_i5_unsealed_history(&driver.sender.work, driver.sender.pair.capacity)
            && !pending.reconciled,
    )?;
    let inventory = StartupSenderInventory::read(driver)?;
    discover_i5_unsealed_at(driver, &pending, inventory)
}

/// Expose only the complete signed committed prefix while the original owner's
/// exact history request remains quarantined. This never reconciles a pending
/// transaction, retains terminal DATA at a provider, or issues a credential.
pub(super) fn discover_s12_pending_current(driver: &mut Driver) -> Result<Vec<u8>> {
    let pending = driver.startup_pending.clone().ok_or(Error::Denied)?;
    l::need(
        pending
            .is_s12_fenced_pre_statement_history(&driver.sender.work, driver.sender.pair.capacity),
    )?;
    let current = driver.sender.current()?;
    let proof = certificate(&driver.sender.pair, &current)?;
    pending.check_uncommitted_parent(&driver.sender.work, &driver.sender.pair, &current)?;
    l::need(proof.statement().kind == w::FENCE)?;
    if !s08_sender(&driver.sender.work) {
        l::need(
            l::read(
                &driver.sender.work.join("fence/committed"),
                driver.sender.pair.capacity.max_body(),
            )?
            .as_slice()
                == current.encode()?,
        )?;
    }
    let expected = saved_fence_writers(&driver.sender, &proof)?;
    l::need(
        driver
            .sender
            .services
            .iter()
            .zip(expected)
            .all(|(service, writer)| {
                service
                    .writer
                    .as_ref()
                    .is_some_and(|actual| actual.bytes() == writer.bytes())
            }),
    )?;
    let check_pending = |driver: &Driver| -> Result<()> {
        let actual = load_startup_pending(driver)?.ok_or(Error::Denied)?;
        l::need(
            actual.is_s12_fenced_pre_statement_history(
                &driver.sender.work,
                driver.sender.pair.capacity,
            ) && actual.serial == pending.serial
                && actual.binding == pending.binding
                && actual.descriptor == pending.descriptor
                && actual.pre_statement == pending.pre_statement,
        )
    };
    check_pending(driver)?;
    let inventory = StartupSenderInventory::read(driver)?;
    let mut stage = 0;
    let response = discover_at(driver, &mut stage, None, true, true, Some(inventory), None)?;
    let after = driver.sender.current()?;
    certificate(&driver.sender.pair, &after)?;
    l::need(after.encode()? == current.encode()?)?;
    pending.check_uncommitted_serial(driver.publication_serial)?;
    check_pending(driver)?;
    // discover_at updates authenticated inventory only; quarantine is retained
    // and the caller still admits writes solely through check_request(op3).
    l::need(driver.startup_pending.as_ref().is_some_and(|actual| {
        actual.serial == pending.serial && actual.binding == pending.binding && !actual.reconciled
    }))?;
    Ok(response)
}

fn discover_i5_bare_at(
    driver: &mut Driver,
    pending: &StartupPendingNative,
    inventory: StartupSenderInventory,
) -> Result<Vec<u8>> {
    let dir = driver
        .sender
        .work
        .join(format!("native-{}", pending.serial));
    check_i5_bare_files(&dir)?;
    // install_writer's S13 branch uses other credential names. This exact
    // original-enrollment seam must never reach its credential-creation path.
    l::need(driver.sender.s13.is_none())?;
    let current = driver.sender.current()?;
    let proof = pending.check_i5_bare_parent(&driver.sender.work, &driver.sender.pair, &current)?;
    l::need(
        l::read(
            &dir.join("parent-committed"),
            driver.sender.pair.capacity.max_body(),
        )?
        .as_slice()
            == current.encode()?,
    )?;
    // No credential minting is permitted by this seam. Authenticate both
    // existing saved copies before the ordinary idempotent installation.
    let mut writers = [(0, [0; 32], [0; 32]); 2];
    for domain in 0..2 {
        let service = &driver.sender.services[domain];
        let saved = l::read(
            &driver
                .sender
                .work
                .join(format!("recovered-writer-{domain}")),
            j::CAP_LEN12,
        )?;
        let retained = l::read(&dir.join(format!("writer-{domain}")), j::CAP_LEN12)?;
        let writer = i5_bare_writer(
            &service.enrollment,
            &proof,
            domain,
            &saved,
            &retained,
            service.writer.as_ref(),
            &driver.sender.m,
        )?;
        let fields = writer.fields();
        writers[domain] = (fields.generation, fields.session, fields.grant);
    }
    l::need(publication::s26_successor_fence_matches(
        &driver.sender.work,
        &proof,
        pending.binding.parent,
        writers,
    ))?;
    let scope = i5_bare_writer_scope(&driver.sender.pair, &proof)?;
    for name in ["recovered-writer-scope", "writer-scope"] {
        l::need(
            l::read(
                &driver.sender.work.join(format!("{name}-{}", writers[0].0)),
                4096,
            )?
            .as_slice()
                == scope,
        )?;
    }
    driver.sender.install_writer(&proof)?;
    let descriptor = l::read(&dir.join("descriptor"), 24576)?;
    let archive = l::read(
        &dir.join("archive"),
        current_local::raw_limit(driver.sender.pair.capacity),
    )?;
    l::need(
        checked(w::NativeBinding::parse(&l::read(
            &dir.join("native-binding"),
            201,
        )?))?
            == pending.binding
            && descriptor.as_slice() == pending.descriptor
            && archive.len() as u64 == pending.binding.archive_length
            && p::hash(&archive, &driver.sender.m) == pending.binding.archive_digest
            && l::read(&dir.join("restored-descriptor"), 24576)?.as_slice()
                == descriptor.as_slice()
            && l::read(
                &dir.join("restored-archive"),
                current_local::raw_limit(driver.sender.pair.capacity),
            )?
            .as_slice()
                == archive.as_slice(),
    )?;
    let capsule = l::read(&dir.join("capsule"), 5623)?;
    let stream = l::read(
        &dir.join("stream"),
        current_local::sealed_limit(driver.sender.pair.capacity),
    )?;
    l::need(!capsule.is_empty() && !stream.is_empty())?;
    for bytes in std::iter::once(capsule.as_slice())
        .chain(stream.chunks(current_local::chunk_bytes(driver.sender.pair.capacity)))
    {
        // Both complete signed catalogs were fetched before this call. Any
        // prospective ciphertext already admitted takes the stricter path.
        l::need(
            !inventory
                .fetched
                .iter()
                .flatten()
                .any(|old| old.as_slice() == bytes),
        )?;
    }
    let validation = driver.publication_validation_dir()?;
    driver.invoke_owner(
        &validation,
        3,
        &[
            &dir.join("capsule"),
            &dir.join("stream"),
            &validation.join("archive"),
            &validation.join("descriptor"),
        ],
    )?;
    l::need(
        l::read(
            &validation.join("archive"),
            current_local::raw_limit(driver.sender.pair.capacity),
        )?
        .as_slice()
            == archive.as_slice()
            && l::read(&validation.join("descriptor"), 24576)?.as_slice() == descriptor.as_slice(),
    )?;
    let mut stage = 0;
    let response = discover_at(driver, &mut stage, None, true, true, Some(inventory), None)
        .inspect_err(|error| {
            eprintln!(
                "I5_BARE_HISTORY_DISCOVERY stage={stage} class={}",
                *error as u8
            )
        })?;
    pending.check_uncommitted_serial(driver.publication_serial)?;
    let after = driver.sender.current()?;
    pending.check_i5_bare_parent(&driver.sender.work, &driver.sender.pair, &after)?;
    l::need(after.encode()? == current.encode()?)?;
    Ok(response)
}

pub(super) fn discover_i5_bare_current(driver: &mut Driver) -> Result<Vec<u8>> {
    let pending = driver.startup_pending.clone().ok_or(Error::Denied)?;
    l::need(
        pending.is_i5_bare_history(&driver.sender.work, driver.sender.pair.capacity)
            && !pending.reconciled,
    )?;
    let inventory = StartupSenderInventory::read(driver)?;
    discover_i5_bare_at(driver, &pending, inventory)
}

// This is a no-op retry check, never currentness or missing-state repair.
// Both inputs come from fresh GETs or this call's completed locked inventory,
// authenticated through the original service pins. Terminal history is immutable.
fn complete_terminal_retry(
    pair: &w::Pair,
    expected: &w::Statement,
    first: &v::Transaction,
    peer: &v::Transaction,
) -> Result<bool> {
    l::need(first.statement == *expected && peer.statement == *expected)?;
    let phases = [
        w::PREPARED_A,
        w::PREPARED_B,
        w::COMMIT,
        w::RESOLVED_COMMIT,
        w::SETTLED_COMMIT,
    ];
    let mut complete = true;
    for transaction in [first, peer] {
        l::need(!transaction.records.iter().any(|record| {
            matches!(
                record.fields().phase,
                w::ABORT | w::RESOLVED_ABORT | w::SETTLED_ABORT
            )
        }))?;
        let full = phases.iter().all(|phase| {
            transaction
                .records
                .iter()
                .filter(|record| record.fields().phase == *phase)
                .count()
                == 1
        });
        if !full {
            // A settled marker with missing prerequisite records is evidence
            // loss, not an incomplete transaction eligible for reconstruction.
            l::need(
                !transaction
                    .records
                    .iter()
                    .any(|record| record.fields().phase == w::SETTLED_COMMIT),
            )?;
            complete = false;
        } else {
            l::need(transaction.records.len() == 5)?;
            certificate(pair, transaction)?;
        }
    }
    if !complete {
        return Ok(false);
    }
    l::need(first.encode()? == peer.encode()?)?;
    Ok(true)
}
// Preserve only fully signed, byte-identical terminal history from both
// freshly audited service streams. Pending/absence/current-writer observations
// are discarded here, before any caller can reconcile another transaction.
fn immutable_terminal_inventory(
    pair: &w::Pair,
    first: std::collections::BTreeMap<p::Id, v::Transaction>,
    mut peer: std::collections::BTreeMap<p::Id, v::Transaction>,
) -> Result<std::collections::BTreeMap<p::Id, v::Transaction>> {
    let mut out = std::collections::BTreeMap::new();
    for (id, first) in first {
        l::need(checked(first.statement.identity())? == id)?;
        let Some(peer) = peer.remove(&id) else {
            continue;
        };
        if complete_terminal_retry(pair, &first.statement, &first, &peer)? {
            out.insert(id, first);
        }
    }
    Ok(out)
}
fn take_immutable_terminal(
    inventory: &mut std::collections::BTreeMap<p::Id, v::Transaction>,
    expected: &w::Statement,
) -> Result<Option<v::Transaction>> {
    let transaction = inventory.remove(&checked(expected.identity())?);
    if let Some(transaction) = &transaction {
        l::need(transaction.statement == *expected)?;
    }
    Ok(transaction)
}
// A batch is usable only if EVERY item is a complete immutable retry. Dropping
// the whole group on an absent/incomplete item keeps all reconciliation on the
// original fresh scalar path; no prefetched answer can cross a mutation.
fn complete_terminal_batch(
    pair: &w::Pair,
    statements: &[&w::Statement],
    first: Vec<Option<v::Transaction>>,
    peer: Vec<Option<v::Transaction>>,
) -> Result<Option<std::collections::BTreeMap<p::Id, v::Transaction>>> {
    l::need(first.len() == statements.len() && peer.len() == statements.len())?;
    let mut out = std::collections::BTreeMap::new();
    for ((statement, first), peer) in statements.iter().zip(first).zip(peer) {
        let (Some(first), Some(peer)) = (first, peer) else {
            return Ok(None);
        };
        if !complete_terminal_retry(pair, statement, &first, &peer)? {
            return Ok(None);
        }
        l::need(out.insert(checked(statement.identity())?, first).is_none())?;
    }
    Ok(Some(out))
}
/// Same-owner post-reconciliation strict inventory: no pending exception.
/// Every original decode/closure/ancestry/fresh-CURRENT check still executes.
pub(super) fn discover_current_complete(
    driver: &mut Driver,
    inventory: Option<StartupSenderInventory>,
) -> Result<()> {
    let mut stage = 0;
    // The caller may have just collected the complete authenticated inventory
    // while deciding which discovery path applies. Consume that same-call
    // result; later requests still collect a new physical/catalog inventory.
    discover_at(driver, &mut stage, None, true, false, inventory, None)
        .inspect_err(|error| {
            eprintln!(
                "S28_STRICT_DISCOVERY_FAIL stage={stage} class={}",
                *error as u8
            );
        })
        .map(|_| ())
}

/// The S30 sender may restart with an exact private successor candidate sealed
/// locally but not yet completely materialized by providers. Authenticate the
/// complete provider prefix and owner-open that exact candidate separately;
/// this grants no claim that its prospective obligations are already protected.
pub(super) fn discover_s30_original_pending(driver: &mut Driver) -> Result<()> {
    let run = l::current_local_root(&driver.sender.work).ok_or(Error::Denied)?;
    l::need(s30::is_root(&run) && driver.sender.work == run.join("p/send"))?;
    discover_current_complete(driver, None)?;
    let current = driver.sender.current()?;
    certificate(&driver.sender.pair, &current)?;
    l::need(current.statement.kind == w::PUBLISH && driver.publication_serial > 0)?;
    let retained_dir = driver
        .sender
        .work
        .join(format!("native-{}", driver.publication_serial));
    let retained = v::Transaction::parse(
        &l::read(
            &retained_dir.join("committed"),
            driver.sender.pair.capacity.max_body(),
        )?,
        &driver.sender.pair,
    )?;
    certificate(&driver.sender.pair, &retained)?;
    l::need(retained.encode()? == current.encode()?)?;
    driver.retain_native_writer(&retained_dir)?;
    for service in &driver.sender.services {
        let lane = &service.enrollment.lane;
        let fields = service.writer.as_ref().ok_or(Error::Denied)?.fields();
        l::need(
            current.statement.generation == lane.writer_generation
                && current.statement.session == lane.writer_session
                && *fields
                    == cap_fields(
                        &service.enrollment,
                        j::WRITER,
                        lane.writer_generation,
                        lane.writer_session,
                        lane.writer_grant,
                    ),
        )?;
    }
    let pending = load_startup_pending_at(driver, true)?;
    if let Some(pending) = pending {
        l::need(
            pending.serial
                == driver
                    .publication_serial
                    .checked_add(1)
                    .ok_or(Error::Busy)?,
        )?;
        let dir = driver
            .sender
            .work
            .join(format!("native-{}", pending.serial));
        let descriptor = l::read(&dir.join("descriptor"), 24576)?;
        let archive = l::read(
            &dir.join("archive"),
            current_local::raw_limit(driver.sender.pair.capacity),
        )?;
        if let Some(statement) = &pending.statement {
            l::need(original_pending_successor_matches(
                pending.serial,
                driver.publication_serial,
                statement,
                &pending.binding,
                &current.statement,
                checked(driver.sender.pair.identity())?,
            ))?;
            driver.retain_native_writer(&dir)?;
            driver.native_parent(&dir, &statement.native)?;
            driver.prepare_native_archive(&dir, &descriptor, &archive)?;
            let intent = checked(w::Intent::parse_for_capacity(
                &pending.intent,
                driver.sender.pair.capacity,
            ))?;
            l::need(checked(intent.finish(statement.intents))? == *statement)?;
            driver.prepare_native_control(&dir, &pending.intent)?;
        } else {
            // Authenticate the original owner's exact local DATA without
            // filling any missing files in the retained prospective operation.
            let validation = driver.publication_validation_dir()?;
            driver
                .sender
                .stable(&validation.join("descriptor"), &descriptor)?;
            driver
                .sender
                .stable(&validation.join("archive"), &archive)?;
            driver.prepare_native_archive(&validation, &descriptor, &archive)?;
        }
        driver.startup_pending = Some(pending);
    }
    Ok(())
}

/// Normal authenticated enumeration discovers every ciphertext and intent.
/// No current command/head/object list is supplied by the launching controller.
pub(super) fn discover(d: &mut Driver) -> Result<Vec<u8>> {
    let mut stage = 0u8;
    discover_at(d, &mut stage, None, false, false, None, None).inspect_err(|error| {
        let class = match error {
            Error::Invalid => "INVALID",
            Error::Denied => "DENIED",
            Error::Busy => "BUSY",
            Error::MissingObject => "MISSING_OBJECT",
            Error::StorageUnavailable => "STORAGE_UNAVAILABLE",
            _ => "OTHER",
        };
        eprintln!("S19_DISCOVERY_FAILURE={stage}:{class}");
    })
}
// Reuse only a complete, exact immutable decrypt capture for this control
// inventory. Failed/partial captures remain in place and a fresh observation
// gets exclusive output. No archived wallet state or provider answer is inferred
// from these logs; the ordinary verified replay/currentness checks still run.
pub(super) fn existing_discovery(
    work: &Path,
    controls: &std::collections::BTreeMap<p::Id, Vec<u8>>,
    capacity: w::Capacity,
) -> Result<Option<PathBuf>> {
    existing_discovery_bound(work, controls, capacity, None)
}
fn existing_discovery_bound(
    work: &Path,
    controls: &std::collections::BTreeMap<p::Id, Vec<u8>>,
    capacity: w::Capacity,
    factor_binding: Option<&p::Id>,
) -> Result<Option<PathBuf>> {
    pndr_mailbox::private_root(work)?;
    let mut candidates = Vec::new();
    let mut count = 0;
    for entry in std::fs::read_dir(work).map_err(|_| Error::StorageUnavailable)? {
        count += 1;
        l::need(count <= capacity.max_members())?;
        let entry = entry.map_err(|_| Error::StorageUnavailable)?;
        let name = entry.file_name();
        if name
            .to_str()
            .and_then(|name| name.strip_prefix("discovery-"))
            .is_some_and(|suffix| {
                suffix.len() == 64
                    && suffix
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
        {
            candidates.push(entry.path());
        }
    }
    candidates.sort();
    for directory in candidates {
        pndr_mailbox::private_root(&directory)?;
        let mut entries = std::fs::read_dir(&directory).map_err(|_| Error::StorageUnavailable)?;
        let names = entries
            .by_ref()
            .take(controls.len() * 3 + 2)
            .map(|entry| {
                entry
                    .map(|entry| entry.file_name())
                    .map_err(|_| Error::StorageUnavailable)
            })
            .collect::<Result<Vec<_>>>()?;
        let mut expected = (0..controls.len())
            .flat_map(|ordinal| {
                [
                    format!("control-{ordinal}"),
                    format!("intent-{ordinal}"),
                    format!("owner-{ordinal}"),
                ]
            })
            .map(std::ffi::OsString::from)
            .collect::<std::collections::BTreeSet<_>>();
        if let Some(binding) = factor_binding {
            expected.insert(std::ffi::OsString::from("owner-factor-binding"));
            let path = directory.join("owner-factor-binding");
            if !path.try_exists().map_err(|_| Error::StorageUnavailable)?
                || l::read(&path, 32)?.as_slice() != binding
            {
                continue;
            }
        }
        if names.len() != expected.len() || names.iter().any(|name| !expected.contains(name)) {
            continue;
        }
        let mut complete = true;
        for (ordinal, cipher) in controls.values().enumerate() {
            if l::read(
                &directory.join(format!("control-{ordinal}")),
                control_bytes(capacity) as usize,
            )?
            .as_slice()
                != cipher
            {
                complete = false;
                break;
            }
            let owner = directory.join(format!("owner-{ordinal}"));
            pndr_mailbox::private_root(&owner)?;
            let owner_names = std::fs::read_dir(&owner)
                .map_err(|_| Error::StorageUnavailable)?
                .take(5)
                .map(|entry| {
                    entry
                        .map(|entry| entry.file_name())
                        .map_err(|_| Error::StorageUnavailable)
                })
                .collect::<Result<Vec<_>>>()?;
            if owner_names.len() != 4
                || owner_names.iter().any(|name| {
                    !["exit", "request", "stderr", "stdout"]
                        .iter()
                        .any(|suffix| {
                            *name == std::ffi::OsString::from(format!("owner-5.{suffix}"))
                        })
                })
            {
                complete = false;
                break;
            }
            if child_exit_success(&l::read(&owner.join("owner-5.exit"), 64)?).is_err()
                || !l::read(&owner.join("owner-5.stderr"), 4096)?.is_empty()
                || l::read(&owner.join("owner-5.stdout"), 128)?.as_slice()
                    != b"S17_ARCHIVE_OWNER_COMPLETE=5\n"
            {
                complete = false;
                break;
            }
        }
        if complete {
            return Ok(Some(directory));
        }
    }
    Ok(None)
}

fn discovery_controls_allowed(capacity: w::Capacity, count: usize) -> bool {
    count > 0 && count <= { capacity.max_transactions() }
}

pub(super) fn discovery_response_prefix(
    capacity: w::Capacity,
    current: &[u8],
    transactions: usize,
) -> Result<Vec<u8>> {
    l::need(transactions > 0 && transactions <= capacity.max_transactions())?;
    let mut out = {
        let mut out = b"PNDRS19RD\x03".to_vec();
        out.extend(capacity.identity());
        out
    };
    l::blob(&mut out, current)?;
    {
        out.extend(
            u16::try_from(transactions)
                .map_err(|_| Error::Invalid)?
                .to_be_bytes(),
        );
    }
    Ok(out)
}

fn discover_at(
    d: &mut Driver,
    stage: &mut u8,
    startup_pending: Option<&StartupPendingNative>,
    same_owner_complete_retry: bool,
    complete_read_only: bool,
    inventory: Option<StartupSenderInventory>,
    quarantined_data: Option<&StartupPendingNative>,
) -> Result<Vec<u8>> {
    *stage = 1;
    l::need(!same_owner_complete_retry || (l::is_s28_capacity_path(&d.sender.work)))?;
    l::need(current_local_path(&d.sender.work))?;
    l::need(inventory.is_none() || same_owner_complete_retry)?;
    l::need(
        !complete_read_only
            || (same_owner_complete_retry
                && startup_pending.is_none()
                && quarantined_data.is_none()
                && d.sender.pair.capacity == w::Capacity::DposI5LocalV1
                && (d.sender.work == Path::new(l::PRIVATE_DPOS_I5).join("r/send")
                    || d.startup_pending.as_ref().is_some_and(|pending| {
                        pending.is_s12_fenced_pre_statement_history(
                            &d.sender.work,
                            d.sender.pair.capacity,
                        )
                    }))),
    )?;
    l::need(
        quarantined_data.is_none() || (same_owner_complete_retry && startup_pending.is_none()),
    )?;
    let inventory = match inventory {
        Some(inventory) => inventory,
        None => StartupSenderInventory::read(d)?,
    };
    l::need(inventory.pair == checked(d.sender.pair.identity())?)?;
    let StartupSenderInventory {
        catalogs,
        fetched,
        mut terminal,
        ..
    } = inventory;
    *stage = 2;
    let mut maps = [
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
    ];
    for domain in 0..2 {
        l::need(catalogs[domain].objects().len() == fetched[domain].len())?;
        for (receipt, bytes) in catalogs[domain].objects().iter().zip(&fetched[domain]) {
            let association = encode_association(&a::Association::from_receipt(receipt));
            l::need(maps[domain].insert(association, bytes.clone()).is_none())?;
        }
    }
    let mut controls = std::collections::BTreeMap::new();
    *stage = 3;
    for bytes in fetched.iter().flatten() {
        if super::current_local::control_cipher(d.sender.pair.capacity, bytes) {
            let digest = p::hash(bytes, &d.sender.m);
            // The sole caller authenticated this exact undecided candidate's
            // parent, sealed DATA and partial catalog associations above. Skip
            // only its committed-history interpretation; catalogs, fetched
            // bytes, maps and upload accounting remain complete.
            if quarantined_data
                .is_some_and(|pending| pending.statement.is_some() && pending.control == digest)
            {
                continue;
            }
            controls.entry(digest).or_insert_with(|| bytes.clone());
        }
    }
    l::need(discovery_controls_allowed(
        d.sender.pair.capacity,
        controls.len(),
    ))?;
    // S26 explicitly rebinds imported recovery factors after simulated device
    // loss. Cached owner plaintext must never stand in for opening that factor.
    let factor_binding = if current_local_path(&d.sender.work) {
        let mut binding = Zeroizing::new(Vec::new());
        path_blob(&mut binding, &d.sender.original)?;
        path_blob(&mut binding, &d.owner_backend)?;
        l::blob(&mut binding, &l::read(&d.sender.original, 160)?)?;
        l::blob(&mut binding, &l::read(&d.owner_backend, 16384)?)?;
        Some(p::hash(&binding, &d.sender.m))
    } else {
        None
    };
    let dir = match existing_discovery_bound(
        &d.sender.work,
        &controls,
        d.sender.pair.capacity,
        factor_binding.as_ref(),
    )? {
        Some(directory) => directory,
        None => {
            let directory = d
                .sender
                .work
                .join(format!("discovery-{}", hex_id(&l::random()?)));
            d.sender.private_dir(&directory)?;
            directory
        }
    };
    if let Some(binding) = factor_binding {
        d.sender
            .stable(&dir.join("owner-factor-binding"), &binding)?;
    }
    let mut pending_seen = false;
    let mut transactions = Vec::new();
    let mut authenticated_statements = Vec::new();
    let mut native_objects = std::collections::BTreeMap::new();
    let mut archive_heads = std::collections::BTreeSet::new();
    let pending_control = startup_pending
        .filter(|pending| {
            pending.statement.as_ref().is_some_and(|statement| {
                statement.capacity == w::Capacity::DposI5LocalV1
                    && statement.native.command_kind == 1
                    && sealed_private_restart_work(&d.sender.work)
            })
        })
        .map(|pending| pending.control);
    // Keep capture ordinals in their original digest order, including when a
    // complete prior capture is reused. Only processing order changes.
    let ordered_controls = controls
        .iter()
        .enumerate()
        .filter(|(_, (digest, _))| Some(**digest) != pending_control)
        .chain(
            controls
                .iter()
                .enumerate()
                .filter(|(_, (digest, _))| Some(**digest) == pending_control),
        )
        .collect::<Vec<_>>();
    let batch_complete_only =
        same_owner_complete_retry && startup_pending.is_none() && quarantined_data.is_none();
    for controls_chunk in ordered_controls.chunks(if batch_complete_only {
        v::GET_BATCH_MAX_COUNT
    } else {
        1
    }) {
        let mut decoded = Vec::with_capacity(controls_chunk.len());
        for &(ordinal, (_, cipher)) in controls_chunk {
            *stage = 4;
            let input = dir.join(format!("control-{ordinal}"));
            let plain = dir.join(format!("intent-{ordinal}"));
            d.sender.stable(&input, cipher)?;
            let owner_dir = dir.join(format!("owner-{ordinal}"));
            d.sender.private_dir(&owner_dir)?;
            d.invoke_owner(&owner_dir, 5, &[&input, &plain])?;
            *stage = 5;
            let opened_intent = l::read(&plain, d.sender.pair.capacity.max_statement())
                .inspect_err(|error| {
                    eprintln!(
                        "S19_DISCOVERY_STAGE5_FAIL step=INTENT_READ ordinal={ordinal} class={}",
                        *error as u8
                    );
                })?;
            let intent = checked(w::Intent::parse_for_capacity(
            &opened_intent,
            d.sender.pair.capacity,
        ).inspect_err(|error| {
            eprintln!(
                "S19_DISCOVERY_STAGE5_FAIL step=INTENT_PARSE ordinal={ordinal} length={} class={} wire_class={error:?}",
                opened_intent.len(), Error::Invalid as u8
            );
        }))?;
            checked(d.sender.pair.identity())
                .and_then(|pair| l::need(intent.template().pair == pair))
                .inspect_err(|error| {
                    eprintln!(
                        "S19_DISCOVERY_STAGE5_FAIL step=PAIR ordinal={ordinal} class={}",
                        *error as u8
                    );
                })?;
            let mut self_associations = [[0; 140]; 2];
            for domain in 0..2 {
                let matching = maps[domain]
                    .iter()
                    .filter(|(_, b)| *b == cipher)
                    .collect::<Vec<_>>();
                l::need(matching.len() == 1).inspect_err(|error| {
                eprintln!(
                    "S19_DISCOVERY_STAGE5_FAIL step=SELF_ASSOCIATION ordinal={ordinal} domain={domain} count={} class={}",
                    matching.len(), *error as u8
                );
            })?;
                self_associations[domain] = *matching[0].0;
            }
            let statement = checked(intent.finish(self_associations).inspect_err(|error| {
            eprintln!(
                "S19_DISCOVERY_STAGE5_FAIL step=FINISH ordinal={ordinal} class={} wire_class={error:?}",
                Error::Invalid as u8
            );
        }))?;
            *stage = 6;
            for domain in 0..2 {
                for member in &statement.closure[domain].members {
                    maps[domain].get(member).ok_or_else(|| {
                        eprintln!("S19_DISCOVERY_STAGE6=CLOSURE_MEMBER_MISSING");
                        Error::MissingObject
                    })?;
                }
            }
            decoded.push((cipher, opened_intent, statement));
        }
        // Ordinary retained endpoints keep their original bounded request
        // path. Current-local streams never fall back to repeated group audits.
        let mut ordinary_batch = if batch_complete_only && terminal.is_none() {
            let statements = decoded
                .iter()
                .map(|(_, _, statement)| statement)
                .collect::<Vec<_>>();
            complete_terminal_batch(
                &d.sender.pair,
                &statements,
                d.sender.get_many(0, &statements)?,
                d.sender.get_many(1, &statements)?,
            )?
        } else {
            None
        };
        for (cipher, opened_intent, statement) in decoded {
            let id = checked(statement.identity())?;
            let exact_pending =
                StartupPendingNative::matching(startup_pending, &statement, cipher, &opened_intent);
            if let Some(pending) = exact_pending {
                l::need(!pending_seen)?;
                if pending_control == Some(pending.control) {
                    restore_i5_sealed_pending_writer(d, pending, &transactions, &maps)
                        .inspect_err(|error| {
                            eprintln!(
                                "S28_STARTUP_PENDING_FAIL stage=RESTORED_WRITER serial={} class={}",
                                pending.serial, *error as u8
                            );
                        })?;
                }
                pending
                    .authenticate_retained_material(d)
                    .inspect_err(|error| {
                        eprintln!(
                            "S28_STARTUP_PENDING_FAIL stage=MATERIAL serial={} class={}",
                            pending.serial, *error as u8
                        );
                    })?;
                pending_seen = true;
            }
            // Cold/original-only callers never receive this exception. Every
            // closure object above is mandatory even for a quarantined candidate.
            let historical = if batch_complete_only {
                match terminal.as_mut() {
                    Some(inventory) => take_immutable_terminal(inventory, &statement)?,
                    None => ordinary_batch
                        .as_mut()
                        .map(|batch| batch.remove(&id).ok_or(Error::Denied))
                        .transpose()?,
                }
            } else {
                None
            };
            let batched_complete = historical.is_some();
            let first = match historical {
                Some(transaction) => Ok(transaction),
                None => d.sender.get(0, id),
            };
            if exact_pending.is_some() {
                let peer = d.sender.get(1, id);
                for result in [&first, &peer] {
                    match result {
                        Ok(transaction) => {
                            l::need(transaction.statement == statement)?;
                            l::need(!transaction.records.iter().any(|record| {
                                matches!(
                                    record.fields().phase,
                                    w::ABORT | w::RESOLVED_ABORT | w::SETTLED_ABORT
                                )
                            }))?;
                        }
                        Err(Error::MissingObject) => (),
                        Err(error) => return Err(*error),
                    }
                }
                // B's signed preparation/resolution cannot be explained by an
                // absent A record. Such evidence loss is not a fresh pending job.
                l::need(!matches!(
                    (&first, &peer),
                    (Err(Error::MissingObject), Ok(_))
                ))?;
                let committed_a = first.as_ref().is_ok_and(|transaction| {
                    transaction
                        .records
                        .iter()
                        .any(|record| record.fields().phase == w::COMMIT)
                });
                let committed_b = peer.as_ref().is_ok_and(|transaction| {
                    transaction.records.iter().any(|record| {
                        matches!(
                            record.fields().phase,
                            w::RESOLVED_COMMIT | w::SETTLED_COMMIT
                        )
                    })
                });
                l::need(!committed_b || committed_a)?;
                if !committed_a {
                    eprintln!("S19_DISCOVERY_STAGE6=EXACT_PENDING_UNDECIDED_OR_GET_ABSENT");
                    continue;
                }
            }
            let retained = first.map_err(|error| {
                eprintln!("S19_DISCOVERY_STAGE6=PUBLICATION_GET_FAILED");
                error
            })?;
            *stage = 7;
            l::need(checked(retained.statement.encode())? == checked(statement.encode())?)?;
            if !retained
                .records
                .iter()
                .any(|r| matches!(r.fields().phase, w::COMMIT | w::ABORT))
            {
                return Err(Error::Busy);
            }
            if same_owner_complete_retry {
                l::need(!retained.records.iter().any(|record| {
                    matches!(
                        record.fields().phase,
                        w::ABORT | w::RESOLVED_ABORT | w::SETTLED_ABORT
                    )
                }))?;
            }
            let complete_retry = if batched_complete {
                // Both exact full terminal certificates were verified in this
                // call's immutable inventory. This historical fact survives
                // another ID's reconciliation, but grants no current authority.
                // This path cannot reconcile, restore a writer or retain DATA.
                true
            } else if same_owner_complete_retry
                && retained
                    .records
                    .iter()
                    .any(|record| record.fields().phase == w::SETTLED_COMMIT)
            {
                // A missing peer after A settled is evidence loss: GET errors
                // propagate rather than turning this shortcut into repair authority.
                let peer = d.sender.get(1, id)?;
                complete_terminal_retry(&d.sender.pair, &statement, &retained, &peer)?
            } else {
                false
            };
            // I5 read-only discovery still requires a complete terminal prefix.
            l::need(!complete_read_only || complete_retry)?;
            let bare_pending = quarantined_data.is_some_and(|pending| pending.statement.is_none());
            // Bare DATA cannot authorize reconciliation/signing. A's independently
            // completed certificate is mandatory below; the existing terminal-DATA
            // copy may retain its authentic settlement at B without a new decision.
            let transaction = if complete_retry || bare_pending {
                retained
            } else {
                d.sender.reconcile(&statement, true)?
            };
            *stage = 8;
            let committed = certificate(&d.sender.pair, &transaction)?;
            if current_local_path(&d.sender.work) {
                authenticated_statements.push((
                    committed.records()[4].fields().revision,
                    committed.statement().clone(),
                ));
            }
            // B has the signed resolution but ordinary reconciliation returns
            // A's later settlement only to the caller. Retain that exact verified
            // terminal certificate through the existing recovery API before
            // requiring either domain's CURRENT to supply all five records.
            if !complete_retry {
                d.sender.call(
                    1,
                    v::RETAIN_TERMINAL,
                    &d.sender.services[1].recovery,
                    id,
                    &transaction.encode()?,
                )?;
            }
            transactions.push(transaction);
            for domain in 0..2 {
                let closure = &statement.closure[domain];
                let root = maps[domain]
                    .get(&closure.root)
                    .ok_or(Error::MissingObject)?;
                if statement.kind == w::PUBLISH && root.starts_with(b"PNDRS12R\x28") {
                    let start = closure
                        .members
                        .iter()
                        .position(|a| *a == closure.root)
                        .ok_or(Error::Denied)?;
                    for (offset, member) in closure.members[start..closure.members.len() - 1]
                        .iter()
                        .enumerate()
                    {
                        let bytes = maps[domain].get(member).ok_or(Error::MissingObject)?;
                        native_objects.insert(
                            p::hash(bytes, &d.sender.m),
                            (u8::from(offset != 0), bytes.clone()),
                        );
                    }
                    archive_heads.insert(statement.native.head);
                }
            }
            native_objects.insert(p::hash(cipher, &d.sender.m), (2, cipher.clone()));
        }
    }
    if startup_pending.is_some() {
        l::need(pending_seen)?;
    }
    let current = d.sender.current()?;
    *stage = 9;
    certificate(&d.sender.pair, &current)?;
    for domain in 0..2 {
        let other = v::Transaction::parse(
            &d.sender.call(
                domain,
                v::CURRENT,
                &d.sender.services[domain].read,
                l::random()?,
                &[],
            )?,
            &d.sender.pair,
        )?;
        certificate(&d.sender.pair, &other)?;
        l::need(checked(other.statement.encode())? == checked(current.statement.encode())?)?;
    }
    let now = d.sender.now()?;
    *stage = 10;
    let mut uploads = std::array::from_fn(|_| empty_upload());
    for domain in 0..2 {
        uploads[domain * 2 + 1] = discovered_upload(
            &catalogs[domain],
            d.sender.services[domain].catalog.pin(),
            now,
        )?;
        let recipient = d.recipient.catalog(domain)?;
        uploads[domain * 2] =
            discovered_upload(&recipient, d.recipient.services[domain].catalog.pin(), now)?;
    }
    let (copies, serial) = if current_local_path(&d.sender.work) {
        s26::native_inventory(
            &d.sender.work,
            &d.sender.pair,
            &current.statement,
            &authenticated_statements,
            &maps,
        )?
    } else {
        (
            native_objects.into_values().collect(),
            archive_heads.len() as u64,
        )
    };
    check_w03_local_ordinals(d, &authenticated_statements)?;
    d.upload = Some(uploads);
    d.native_upload = std::array::from_fn(|_| empty_upload());
    d.native_copies = copies;
    d.publication_serial = serial;
    *stage = 11;
    let mut out = zeroize::Zeroizing::new(discovery_response_prefix(
        d.sender.pair.capacity,
        &current.encode()?,
        transactions.len(),
    )?);
    for transaction in transactions {
        l::blob(&mut out, &transaction.encode()?)?;
    }
    for domain in 0..2 {
        {
            out.extend((catalogs[domain].objects().len() as u16).to_be_bytes());
        }
        for (receipt, bytes) in catalogs[domain].objects().iter().zip(&fetched[domain]) {
            out.extend(encode_association(&a::Association::from_receipt(receipt)));
            l::blob(&mut out, bytes)?;
        }
    }
    l::need(coordinator_response_length_allowed(
        d.sender.pair.capacity,
        out.len(),
    ))?;
    Ok(out.to_vec())
}

pub(super) fn takeover(d: &mut Driver) -> Result<Vec<u8>> {
    l::need(current_local_path(&d.sender.work))?;
    let dir = d.sender.work.join("fence");
    l::need(
        d.upload.is_some()
            || dir
                .join("intent")
                .try_exists()
                .map_err(|_| Error::StorageUnavailable)?,
    )?;
    let raw = if dir
        .join("statement")
        .try_exists()
        .map_err(|_| Error::StorageUnavailable)?
    {
        // Finish this exact already durable FENCE after interruption. A reply
        // loss never constructs a replacement permission or another epoch.
        let statement = checked(d.sender.parse_statement(&l::read(
            &dir.join("statement"),
            d.sender.pair.capacity.max_statement(),
        )?))?;
        l::need(
            statement.kind == w::FENCE && statement.pair == checked(d.sender.pair.identity())?,
        )?;
        let transaction = d.sender.reconcile(&statement, false)?;
        certificate(&d.sender.pair, &transaction)?;
        let current = d.sender.current()?;
        certificate(&d.sender.pair, &current)?;
        l::need(checked(current.statement.encode())? == checked(statement.encode())?)?;
        let raw = transaction.encode()?;
        d.sender.stable(&dir.join("committed"), &raw)?;
        raw
    } else {
        l::need(d.sender.services.iter().all(|s| s.writer.is_none()))?;
        d.fence_current()?
    };
    let transaction = v::Transaction::parse(&raw, &d.sender.pair)?;
    let proof = certificate(&d.sender.pair, &transaction)?;
    d.sender.install_writer(&proof)?;
    // Reconstruct protection only from fresh signed catalogs and exact GETs,
    // including a resumed FENCE's newly committed control. No local upload
    // inventory survives as an undocumented recovery input.
    discover(d)?;
    Ok(raw)
}

pub(super) fn serve_driver(root: &Path, mut driver: Driver) -> Result<()> {
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    let socket = root.join("c.sock");
    l::need(socket.as_os_str().len() <= 100)?;
    let listener = UnixListener::bind(&socket).map_err(|_| Error::StorageUnavailable)?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| Error::StorageUnavailable)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| Error::StorageUnavailable)?;
    while !STOP.load(Ordering::SeqCst) {
        s18::serve_request(&listener, &mut driver, true, false)?;
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(listener);
    std::fs::remove_file(socket).map_err(|_| Error::StorageUnavailable)?;
    Ok(())
}
