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

fn save_catalog(out: &mut Vec<u8>, e: &c::Enrollment) {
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

fn save_sender(out: &mut Vec<u8>, s: &Service) -> Result<()> {
    path_blob(out, &s.endpoint)?;
    save_catalog(out, &s.catalog);
    out.extend(s.enrollment.encode());
    out.extend(s.read.bytes());
    out.extend(s.recovery.bytes());
    l::need(s.puts.len() == 3 && s.funded.len() <= 16)?;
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
                    j::RECOVERY,
                    0,
                    [0; 32],
                    enrollment.lane.recovery_grant,
                )
            && enrollment.lane.config
                == w::s18_config_binding(
                    enrollment.namespace,
                    enrollment.account,
                    enrollment.policy,
                    enrollment.lane.lane,
                ),
    )?;
    l::need(r.byte()? == 3)?;
    let mut puts = Vec::new();
    let mut grants = std::collections::BTreeSet::new();
    for _ in 0..3 {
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
    l::need(
        put.grant().namespace == *catalog.namespace()
            && put.grant().right == 1
            && put.grant().max_objects == 3
            && put.grant().max_bytes == 3 * 65536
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
        w::Capacity::S18LabV1,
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
        sender,
        recipient,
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

/// Normal authenticated enumeration discovers every ciphertext and intent.
/// No current command/head/object list is supplied by the launching controller.
pub(super) fn discover(d: &mut Driver) -> Result<Vec<u8>> {
    let mut stage = 0u8;
    discover_at(d, &mut stage).inspect_err(|error| {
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
            if l::read(&directory.join(format!("control-{ordinal}")), 65536)?.as_slice() != cipher {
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

fn discover_at(d: &mut Driver, stage: &mut u8) -> Result<Vec<u8>> {
    *stage = 1;
    l::need(
        l::is_s19_path(&d.sender.work)
            || l::is_s23_path(&d.sender.work)
            || current_local_path(&d.sender.work),
    )?;
    let catalogs = [d.sender.catalog(0)?, d.sender.catalog(1)?];
    *stage = 2;
    let mut fetched: [Vec<Vec<u8>>; 2] = [vec![], vec![]];
    let mut maps = [
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
    ];
    for domain in 0..2 {
        l::need(catalogs[domain].objects().len() <= d.sender.pair.capacity.max_members())?;
        for receipt in catalogs[domain].objects() {
            let bytes = d.sender.fetch(domain, receipt)?;
            let association = encode_association(&a::Association::from_receipt(receipt));
            l::need(maps[domain].insert(association, bytes.clone()).is_none())?;
            fetched[domain].push(bytes);
        }
    }
    let mut controls = std::collections::BTreeMap::new();
    *stage = 3;
    for bytes in fetched.iter().flatten() {
        if bytes.starts_with(b"PNDRS12V\x03") {
            controls
                .entry(p::hash(bytes, &d.sender.m))
                .or_insert_with(|| bytes.clone());
        }
    }
    l::need(!controls.is_empty() && controls.len() <= 64)?;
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
        let intent = checked(w::Intent::parse_for_capacity(
            &l::read(&plain, d.sender.pair.capacity.max_statement())?,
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
                maps[domain].get(member).ok_or(Error::MissingObject)?;
            }
        }
        let id = checked(statement.identity())?;
        // Missing/undecided obligations remain guarded. Only an authentic
        // retained decision may be completed; no old writer is reconstructed.
        let retained = d.sender.get(0, id)?;
        *stage = 7;
        l::need(checked(retained.statement.encode())? == checked(statement.encode())?)?;
        if !retained
            .records
            .iter()
            .any(|r| matches!(r.fields().phase, w::COMMIT | w::ABORT))
        {
            return Err(Error::Busy);
        }
        let transaction = d.sender.reconcile(&statement, true)?;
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
        d.sender.call(
            1,
            v::RETAIN_TERMINAL,
            &d.sender.services[1].recovery,
            id,
            &transaction.encode()?,
        )?;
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
    let mut out = zeroize::Zeroizing::new(b"PNDRS19RD\x01".to_vec());
    *stage = 11;
    l::blob(&mut out, &current.encode()?)?;
    out.push(transactions.len() as u8);
    for transaction in transactions {
        l::blob(&mut out, &transaction.encode()?)?;
    }
    for domain in 0..2 {
        out.push(catalogs[domain].objects().len() as u8);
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
