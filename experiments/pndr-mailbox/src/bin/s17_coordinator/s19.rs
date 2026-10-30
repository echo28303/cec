//! S19 original-enrollment recovery. The kit contains scoped signed service
//! permissions, never provider signing seeds or ordinary writer credentials.
fn current_local_path(path: &std::path::Path) -> bool {
    super::l::is_s26_path(path) || super::l::is_s28_path(path)
}
use super::*;

pub(super) const TAG: &[u8] = b"PNDRS19D\x01";
const KIT: &[u8] = b"PNDRS19SK\x01";

/// Original owner records may be frozen0400. This narrow reader does not
/// change the maintained mutable provider-store0600 policy.
fn original_kit(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    use std::os::unix::fs::MetadataExt;
    l::need(l::is_s19_path(path))?;
    pndr_mailbox::private_root(path.parent().ok_or(Error::Denied)?)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| Error::Denied)?;
    let meta = file.metadata().map_err(|_| Error::StorageUnavailable)?;
    l::need(
        meta.is_file()
            && meta.uid() == unsafe { libc::geteuid() }
            && matches!(meta.mode() & 0o7777, 0o400 | 0o600)
            && meta.len() > 0
            && meta.len() <= 16 * 1024,
    )?;
    let mut raw = Zeroizing::new(Vec::new());
    (&mut file)
        .take(16 * 1024 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Error::StorageUnavailable)?;
    l::need(raw.len() as u64 == meta.len())?;
    Ok(raw)
}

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

fn load_catalog(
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

/// Save once during original enrollment, before a financial candidate exists.
pub(super) fn save_original(path: &Path, d: &Driver) -> Result<()> {
    l::need(l::is_s19_path(path) && d.publication_serial == 0 && d.upload.is_none())?;
    let raw = encode_original(d)?;
    l::write(path, &raw)?;
    // Normal same-workdir restart uses exactly the enrollment saved before any
    // publication, rather than creating a new recovery session/FENCE.
    d.sender.stable(
        &path
            .parent()
            .ok_or(Error::Denied)?
            .join("original-kit-binding"),
        &p::hash(&raw, &d.sender.m),
    )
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

/// Construct an independent session from owner-retained originals. The caller
/// supplies only original factors, approved executable pins and an empty root.
pub(super) fn load_original(
    kit: &Path,
    root: &Path,
    backend: PathBuf,
    clock: PathBuf,
    worker: &Path,
    worker_hash: p::Id,
    existing: bool,
) -> Result<Driver> {
    l::need(l::is_s19_path(root) && l::is_s19_path(kit) && l::is_s19_path(&backend))?;
    let raw = original_kit(kit)?;
    load_original_bytes(&raw, root, backend, clock, worker, worker_hash, existing)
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
    l::need(
        (l::is_s19_path(root) && l::is_s19_path(&backend))
            || (l::is_s23_path(root) && l::is_s23_path(&backend))
            || (current_local_path(root) && current_local_path(&backend)),
    )?;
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
        if l::is_s28_capacity_path(root) {
            w::Capacity::S28LocalV1
        } else {
            w::Capacity::S18LabV1
        },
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
        publication_serial: 0,
        native_upload: std::array::from_fn(|_| empty_upload()),
        native_copies: vec![],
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
    // None is an original S30 or current NAM owner's exact local binding before
    // any provider statement exists. It carries no protected/committed claim.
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
        driver.retain_native_writer(&dir)?;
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
                current_nam_sender(work)
                    && bare_pending_parent_matches(&self.binding, &current.statement, pair_id),
            );
        };
        let matches = if self.binding.command_kind == 1 {
            current_nam_sender(work)
                && pending_parent_matches(statement, &self.binding, &current.statement, pair_id)
                && statement.native.head != statement.native.parent
        } else {
            nam_history_pending_parent_matches(
                work,
                statement,
                &self.binding,
                &current.statement,
                pair_id,
            )
        };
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
fn pending_parent_matches(
    statement: &w::Statement,
    binding: &w::NativeBinding,
    parent: &w::Statement,
    pair: p::Id,
) -> bool {
    statement.capacity == w::Capacity::S28LocalV1
        && parent.capacity == statement.capacity
        && statement.kind == w::PUBLISH
        && parent.kind == w::PUBLISH
        && statement.native.command_kind == 1
        && statement.native == *binding
        && statement.pair == pair
        && parent.pair == pair
        && statement.native.parent == parent.native.head
        && statement.generation == parent.generation
        && statement.session == parent.session
        && statement.native.public_record == parent.native.public_record
        && statement.native.private_manifest != parent.native.private_manifest
}
fn current_nam_sender(work: &Path) -> bool {
    l::current_local_root(work).is_some_and(|root| {
        l::is_current_nam_root(&root)
            && ["p", "q", "r"]
                .iter()
                .any(|owner| work == root.join(owner).join("send"))
    })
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
    current_nam_sender(work)
        && statement.capacity == w::Capacity::S28LocalV1
        && parent.capacity == statement.capacity
        && statement.kind == w::PUBLISH
        && parent.kind == w::PUBLISH
        && statement.native.command_kind == 2
        && statement.native == *binding
        && statement.pair == pair
        && parent.pair == pair
        && statement.native.parent == parent.native.head
        && statement.native.head != statement.native.parent
        && statement.generation == parent.generation
        && statement.session == parent.session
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
    l::need(current_nam_sender(work) && serial > 1)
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
        parent.capacity == w::Capacity::S28LocalV1
            && parent.kind == w::PUBLISH
            && *fields
                == cap_fields(
                    enrollment,
                    j::WRITER,
                    parent.generation,
                    parent.session,
                    fields.grant,
                ),
    )
}

// invoke_owner may create a missing capture. Discovery only reads the exact
// completed original capture; a fresh owner-open below uses a validation copy.
fn check_staging_owner(driver: &Driver, dir: &Path, role: u8, paths: &[&Path]) -> Result<()> {
    let mut plan = b"PNDRS17A\x06".to_vec();
    plan.push(role);
    path_blob(&mut plan, &driver.sender.original)?;
    path_blob(&mut plan, &driver.owner_backend)?;
    let root = driver.sender.work.parent().ok_or(Error::Denied)?;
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
    let name = format!("owner-{role}");
    l::need(l::read(&dir.join(format!("{name}.request")), 8192)?.as_slice() == plan)?;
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
        let raw = l::read(&dir.join(format!("writer-{domain}")), j::CAP_LEN12)?;
        startup_pending_stage("PRE_STATEMENT_WRITER", || {
            check_staging_writer(&raw, &service.enrollment, parent, &driver.sender.m)
        })?;
        startup_pending_stage("PRE_STATEMENT_WRITER_RETAINED", || {
            l::need(
                raw.as_slice()
                    == l::read(
                        &driver
                            .sender
                            .work
                            .join(format!("native-{}/writer-{domain}", serial - 1)),
                        j::CAP_LEN12,
                    )?
                    .as_slice()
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
fn load_startup_pending(driver: &Driver) -> Result<Option<StartupPendingNative>> {
    startup_pending_stage("LOAD_PENDING", || load_startup_pending_at(driver, false))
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
        driver.sender.pair.capacity == w::Capacity::S28LocalV1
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
    let mut prior = 0;
    let mut predecessor = None;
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
        if (original_s30_binding || current_nam_sender(&driver.sender.work))
            && !dir
                .join("statement")
                .try_exists()
                .map_err(|_| Error::StorageUnavailable)?
        {
            let (parent, parent_bytes) = predecessor.as_ref().ok_or(Error::MissingObject)?;
            startup_pending_stage("PRE_STATEMENT_PARENT", || {
                l::need(bare_pending_parent_matches(
                    &binding,
                    parent,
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
                parent,
                parent_bytes,
                &descriptor,
                &archive,
            )?;
            pending = Some(StartupPendingNative {
                serial,
                reconciled: false,
                statement: None,
                binding,
                descriptor,
                pre_statement: Some(pre_statement),
                intent: Vec::new(),
                control: [0; 32],
            });
            continue;
        }
        let statement = checked(w::Statement::parse_for_capacity(
            &l::read(
                &dir.join("statement"),
                driver.sender.pair.capacity.max_statement(),
            )?,
            driver.sender.pair.capacity,
        ))?;
        let (parent, parent_bytes) = predecessor.as_ref().ok_or(Error::MissingObject)?;
        l::need(
            (pending_parent_matches(
                &statement,
                &binding,
                parent,
                checked(driver.sender.pair.identity())?,
            ) || (!original_s30_binding
                && nam_history_pending_parent_matches(
                    &driver.sender.work,
                    &statement,
                    &binding,
                    parent,
                    checked(driver.sender.pair.identity())?,
                )))
                && l::read(
                    &dir.join("parent-committed"),
                    driver.sender.pair.capacity.max_body(),
                )?
                .as_slice()
                    == parent_bytes.as_slice()
                && l::read(&dir.join("publication-request"), 32)?.as_slice() == statement.request,
        )?;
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
        use ed25519_dalek::{Signer, SigningKey};
        let keys = [
            SigningKey::from_bytes(&[41; 32]),
            SigningKey::from_bytes(&[42; 32]),
        ];
        let pair = w::Pair {
            capacity: w::Capacity::S28LocalV1,
            original: [9; 160],
            domains: std::array::from_fn(|domain| w::Domain {
                service: [domain as u8 + 1; 32],
                key: keys[domain].verifying_key().to_bytes(),
                enrollment: [domain as u8 + 3; 32],
            }),
        };
        let mut statement = statement();
        statement.native.command_kind = command_kind;
        statement.pair = checked(pair.identity())?;
        statement.intents = [[11; 140], [12; 140]];
        statement.closure = std::array::from_fn(|domain| w::Closure {
            root: statement.intents[domain],
            members: vec![statement.intents[domain]],
            sets: vec![[domain as u8 + 20; 64]],
        });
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
            .map(|raw| checked(w::Record::parse(raw, &pair)))
            .collect::<Result<Vec<_>>>()?;
        Ok((pair, v::Transaction { statement, records }))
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
        old_pair.capacity = w::Capacity::S18LabV1;
        assert!(complete_terminal_retry(&old_pair, &first.statement, &first, &peer).is_err());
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
                _ => candidate.capacity = w::Capacity::S18LabV1,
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
                0 => wrong.capacity = w::Capacity::S18LabV1,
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
                0 => wrong.capacity = w::Capacity::S18LabV1,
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
}
impl StartupSenderInventory {
    pub(super) fn read(driver: &Driver) -> Result<Self> {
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
                let end = evidence_member_batch_end(
                    &members,
                    first,
                    driver.sender.pair.capacity == w::Capacity::S28LocalV1
                        && l::is_s28_path(&service.endpoint),
                );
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
                l::need(
                    visible
                        && self.catalogs[domain].retained_sets().iter().any(|set| {
                            set.fields().original_grant.as_slice() == &reference[..32]
                                && set.fields().original_request.as_slice() == &reference[32..]
                                && set.fields().members == [expected.clone()]
                                && set.bytes() == retained.as_slice()
                        }),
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
    let pending = load_startup_pending(driver)?;
    if pending
        .as_ref()
        .is_some_and(|pending| pending.statement.is_none())
    {
        let pending = pending.ok_or(Error::Denied)?;
        l::need(current_nam_sender(&driver.sender.work))?;
        let mut stage = 0;
        // Pre-statement DATA cannot explain a control or complete a publication.
        // Authenticate only the already completed prefix before quarantining it.
        discover_at(
            driver,
            &mut stage,
            None,
            true,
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
        let retained = v::Transaction::parse(
            &l::read(
                &retained_dir.join("committed"),
                driver.sender.pair.capacity.max_body(),
            )?,
            &driver.sender.pair,
        )?;
        certificate(&driver.sender.pair, &retained)?;
        l::need(retained.encode()? == current.encode()?)?;
        for domain in 0..2 {
            l::read(&retained_dir.join(format!("writer-{domain}")), j::CAP_LEN12)?;
        }
        driver.retain_native_writer(&retained_dir)?;
        for service in &driver.sender.services {
            let writer = service.writer.as_ref().ok_or(Error::Denied)?.fields();
            l::need(
                writer.generation == current.statement.generation
                    && writer.session == current.statement.session,
            )?;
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
        // An undecided original NAM publication remains DATA until its exact
        // retained request resumes through the ordinary owner opener.
        Some(pending) if matches!(pending.binding.command_kind, 1 | 2) => {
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
                pending.authenticate_uncommitted_data(driver, &current)?;
                Some(current)
            } else {
                None
            }
        }
        _ => None,
    };
    let quarantined = pending.as_ref().filter(|_| quarantined_parent.is_some());
    let mut stage = 0;
    discover_at(
        driver,
        &mut stage,
        pending.as_ref().filter(|_| quarantined.is_none()),
        true,
        Some(inventory),
        quarantined,
    )
    .inspect_err(|error| {
        eprintln!(
            "S28_STARTUP_DISCOVERY_FAIL stage={stage} class={}",
            *error as u8
        );
    })?;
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

// This is a no-op retry check, never currentness or missing-state repair.
// Both inputs must be freshly GET-read through their original service pins.
fn complete_terminal_retry(
    pair: &w::Pair,
    expected: &w::Statement,
    first: &v::Transaction,
    peer: &v::Transaction,
) -> Result<bool> {
    l::need(
        pair.capacity == w::Capacity::S28LocalV1
            && first.statement == *expected
            && peer.statement == *expected,
    )?;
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
    discover_at(driver, &mut stage, None, true, inventory, None)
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
    discover_at(d, &mut stage, None, false, None, None).inspect_err(|error| {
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
    count > 0
        && count
            <= if capacity == w::Capacity::S28LocalV1 {
                capacity.max_transactions()
            } else {
                64
            }
}

pub(super) fn discovery_response_prefix(
    capacity: w::Capacity,
    current: &[u8],
    transactions: usize,
) -> Result<Vec<u8>> {
    l::need(transactions > 0 && transactions <= capacity.max_transactions())?;
    let expanded = capacity == w::Capacity::S28LocalV1;
    let mut out = if expanded {
        let mut out = b"PNDRS19RD\x03".to_vec();
        out.extend(capacity.identity());
        out
    } else {
        b"PNDRS19RD\x01".to_vec()
    };
    l::blob(&mut out, current)?;
    if expanded {
        out.extend(
            u16::try_from(transactions)
                .map_err(|_| Error::Invalid)?
                .to_be_bytes(),
        );
    } else {
        out.push(u8::try_from(transactions).map_err(|_| Error::Invalid)?);
    }
    Ok(out)
}

fn discover_at(
    d: &mut Driver,
    stage: &mut u8,
    startup_pending: Option<&StartupPendingNative>,
    same_owner_complete_retry: bool,
    inventory: Option<StartupSenderInventory>,
    quarantined_data: Option<&StartupPendingNative>,
) -> Result<Vec<u8>> {
    *stage = 1;
    l::need(
        !same_owner_complete_retry
            || (d.sender.pair.capacity == w::Capacity::S28LocalV1
                && l::is_s28_capacity_path(&d.sender.work)),
    )?;
    l::need(
        l::is_s19_path(&d.sender.work)
            || l::is_s23_path(&d.sender.work)
            || current_local_path(&d.sender.work),
    )?;
    l::need(inventory.is_none() || same_owner_complete_retry)?;
    l::need(
        quarantined_data.is_none() || (same_owner_complete_retry && startup_pending.is_none()),
    )?;
    let inventory = match inventory {
        Some(inventory) => inventory,
        None => StartupSenderInventory::read(d)?,
    };
    l::need(inventory.pair == checked(d.sender.pair.identity())?)?;
    let StartupSenderInventory {
        catalogs, fetched, ..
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
    for (ordinal, cipher) in controls.values().enumerate() {
        *stage = 4;
        let input = dir.join(format!("control-{ordinal}"));
        let plain = dir.join(format!("intent-{ordinal}"));
        d.sender.stable(&input, cipher)?;
        let owner_dir = dir.join(format!("owner-{ordinal}"));
        d.sender.private_dir(&owner_dir)?;
        d.invoke_owner(&owner_dir, 5, &[&input, &plain])?;
        *stage = 5;
        let opened_intent = l::read(&plain, d.sender.pair.capacity.max_statement())?;
        let intent = checked(w::Intent::parse_for_capacity(
            &opened_intent,
            d.sender.pair.capacity,
        ))?;
        l::need(intent.template().pair == checked(d.sender.pair.identity())?)?;
        let mut self_associations = [[0; 140]; 2];
        for domain in 0..2 {
            let matching = maps[domain]
                .iter()
                .filter(|(_, b)| *b == cipher)
                .collect::<Vec<_>>();
            l::need(matching.len() == 1)?;
            self_associations[domain] = *matching[0].0;
        }
        let statement = checked(intent.finish(self_associations))?;
        *stage = 6;
        for domain in 0..2 {
            for member in &statement.closure[domain].members {
                maps[domain].get(member).ok_or_else(|| {
                    eprintln!("S19_DISCOVERY_STAGE6=CLOSURE_MEMBER_MISSING");
                    Error::MissingObject
                })?;
            }
        }
        let id = checked(statement.identity())?;
        let exact_pending =
            StartupPendingNative::matching(startup_pending, &statement, cipher, &opened_intent);
        if let Some(pending) = exact_pending {
            l::need(!pending_seen)?;
            pending.authenticate_retained_material(d)?;
            pending_seen = true;
        }
        // Cold/original-only callers never receive this exception. Every
        // closure object above is mandatory even for a quarantined candidate.
        let first = d.sender.get(0, id);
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
        let complete_retry = if same_owner_complete_retry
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
            if statement.kind == w::PUBLISH && root.starts_with(b"PNDRS12R\x03") {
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
    d.upload = Some(uploads);
    d.native_upload = std::array::from_fn(|_| empty_upload());
    d.native_copies = copies;
    d.publication_serial = serial;
    let expanded = d.sender.pair.capacity == w::Capacity::S28LocalV1;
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
        if expanded {
            out.extend((catalogs[domain].objects().len() as u16).to_be_bytes());
        } else {
            out.push(catalogs[domain].objects().len() as u8);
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
    l::need(
        l::is_s19_path(&d.sender.work)
            || l::is_s23_path(&d.sender.work)
            || current_local_path(&d.sender.work),
    )?;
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

pub(super) fn run(raw: &[u8]) -> Result<()> {
    let mut r = l::Cursor::new(raw);
    r.tag(TAG)?;
    let role = r.byte()?;
    let root = r.path()?;
    l::need(l::is_s19_path(&root))?;
    let driver = match role {
        1 => {
            let alice = r.path()?;
            let bob = r.path()?;
            let clock = r.path()?;
            let backend = r.path()?;
            let worker =
                PathBuf::from(std::str::from_utf8(r.blob(1000)?).map_err(|_| Error::Invalid)?);
            let hash = r.array()?;
            r.end()?;
            provision(
                &root,
                alice,
                bob,
                clock,
                &std::env::current_exe().map_err(|_| Error::StorageUnavailable)?,
                backend,
                worker,
                hash,
            )?
        }
        3 | 4 => {
            let kit = r.path()?;
            let backend = r.path()?;
            let clock = r.path()?;
            let worker =
                PathBuf::from(std::str::from_utf8(r.blob(1000)?).map_err(|_| Error::Invalid)?);
            let hash = r.array()?;
            r.end()?;
            load_original(&kit, &root, backend, clock, &worker, hash, role == 4)?
        }
        _ => return Err(Error::Denied),
    };
    serve_driver(&root, driver)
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
