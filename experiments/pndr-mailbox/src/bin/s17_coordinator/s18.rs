//! Bounded S18 provider join, using unchanged S17 RPC and admission machinery.
//! Plan PNDRS18D\x01 role1: root, Alice/Bob/Carol native160 paths, clock,
//! Alice/Bob backend paths, immutable owner-worker path, worker SHA256.
//! Two hop sockets are exposed only after every original enrollment is saved.
//! Bob has one native identity and wallet; its receiving mailbox namespace and
//! sender publication namespace carry independent original capabilities.
//! Resume plan: PNDRS18D\x01 role4, original role1 plan path only. No identity,
//! clock, worker, or enrollment replacement fields are accepted on resume.
use super::*;

pub(super) const TAG: &[u8] = b"PNDRS18D\x01";
pub(super) const CAPACITY_TAG: &[u8] = b"PNDRS18D\x02";

fn plan_capacity(raw: &[u8]) -> Result<w::Capacity> {
    if raw.starts_with(TAG) {
        Ok(w::Capacity::Legacy)
    } else if raw.starts_with(CAPACITY_TAG) {
        Ok(w::Capacity::S18LabV1)
    } else {
        Err(Error::Denied)
    }
}
fn plan_tag(capacity: w::Capacity) -> &'static [u8] {
    if capacity == w::Capacity::S18LabV1 {
        CAPACITY_TAG
    } else {
        TAG
    }
}

fn capacity_fixture_root(root: &Path) -> bool {
    ["offline-05", "offline-06", "offline-07"]
        .iter()
        .any(|name| root == Path::new(l::PRIVATE_S18_NEXT).join(name))
}
fn plan_root_matches(root: &Path, capacity: w::Capacity) -> bool {
    coordinator_root(root)
        && if capacity == w::Capacity::S18LabV1 {
            root == Path::new(l::PRIVATE_S18_NEXT) || capacity_fixture_root(root)
        } else {
            root != Path::new(l::PRIVATE_S18_NEXT) && !capacity_fixture_root(root)
        }
}
fn coordinator_root(root: &Path) -> bool {
    root == Path::new(l::PRIVATE_S18_NEXT)
        || capacity_fixture_root(root)
        || root == Path::new(l::PRIVATE_S18)
        || ["x3", "x4"]
            .iter()
            .any(|attempt| root == Path::new(l::PRIVATE_S18).join(attempt))
}

fn provision_domain_for_capacity(
    root: &Path,
    network: p::Id,
    session: p::Id,
    clock: &Path,
    seed: &[u8; 32],
    delivery_only: bool,
    capacity: w::Capacity,
) -> Result<l::Original> {
    if capacity == w::Capacity::S18LabV1 {
        l::provision_s18_capacity_domain(
            root,
            network,
            session,
            clock,
            seed,
            delivery_only,
            capacity,
        )
    } else {
        l::provision_s18_domain(root, network, session, clock, seed, delivery_only)
    }
}

fn original_network(originals: &[Vec<u8>; 3]) -> Result<p::Id> {
    l::need(
        originals.iter().all(|o| o.len() == 160)
            && originals[0] != originals[1]
            && originals[1] != originals[2]
            && originals[0] != originals[2],
    )?;
    let network: p::Id = originals[0][..32].try_into().map_err(|_| Error::Invalid)?;
    l::need(originals.iter().all(|o| o[..32] == network))?;
    Ok(network)
}

fn private_dir(path: &Path) -> Result<()> {
    l::need(l::is_s18_path(path))?;
    std::fs::create_dir(path).map_err(|_| Error::StorageUnavailable)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| Error::StorageUnavailable)?;
    pndr_mailbox::private_root(path)?;
    Ok(())
}

// Each retained restart gets a fresh, exclusive capture directory. Existing
// captures and child exits are evidence and are never reused or removed.
fn resume_receipt_root(root: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    l::need(l::is_s18_path(root))?;
    let parent = pndr_mailbox::private_root(root)?;
    let captures = root.join("coordinator-resume");
    match std::fs::DirBuilder::new().mode(0o700).create(&captures) {
        Ok(()) => parent.sync_all().map_err(|_| Error::PersistenceUncertain)?,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err(Error::StorageUnavailable),
    }
    let captures_dir = pndr_mailbox::private_root(&captures)?;
    for slot in 1..=32 {
        let attempt = captures.join(format!("attempt-{slot:02}"));
        match std::fs::DirBuilder::new().mode(0o700).create(&attempt) {
            Ok(()) => {
                pndr_mailbox::private_root(&attempt)?;
                captures_dir
                    .sync_all()
                    .map_err(|_| Error::PersistenceUncertain)?;
                return Ok(attempt);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                // Refuse conflicting files, symlinks, owners or permissions.
                pndr_mailbox::private_root(&attempt)?;
            }
            Err(_) => return Err(Error::StorageUnavailable),
        }
    }
    Err(Error::Busy)
}

fn consistent(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::IntegrityFailure)
    }
}

fn retained(path: &Path, max: usize) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::MissingObject);
        }
        Err(_) => return Err(Error::StorageUnavailable),
        Ok(_) => (),
    }
    l::read(path, max)
}

fn verify_kit(path: &Path, scopes: [(&Path, &c::Enrollment); 2]) -> Result<()> {
    let mut expected = zeroize::Zeroizing::new(b"PNDRS17RK\x01".to_vec());
    for (endpoint, e) in scopes {
        path_blob(&mut expected, endpoint)?;
        for id in [
            e.pin().network(),
            e.pin().public_key(),
            e.namespace(),
            e.catalog(),
            e.config_digest(),
            e.account(),
            e.policy(),
        ] {
            expected.extend(id);
        }
        expected.extend(e.max_events().to_be_bytes());
        expected.extend(e.generation().to_be_bytes());
        expected.extend(e.discover().bytes());
        expected.extend(e.read().bytes());
    }
    consistent(retained(path, 4096)?.as_slice() == expected.as_slice())
}

fn reopen_drivers(
    root: &Path,
    owners: &[PathBuf; 3],
    clock: &Path,
    backends: &[PathBuf; 2],
    worker: &Path,
    worker_hash: p::Id,
    originals: &[Vec<u8>; 3],
    capacity: w::Capacity,
) -> Result<([Vec<PathBuf>; 2], Vec<Driver>, bool)> {
    let mut groups: [Vec<PathBuf>; 2] = std::array::from_fn(|_| Vec::new());
    for (i, group) in groups.iter_mut().enumerate() {
        let raw = retained(&root.join(format!("provider-{i}.plan")), 8192)?;
        let mut r = l::Cursor::new(&raw);
        r.tag(plan_tag(capacity))?;
        consistent(r.byte()? == 2)?;
        for _ in 0..4 {
            group.push(r.path()?);
        }
        consistent(r.path()? == clock)?;
        r.end()?;
    }
    let mut unique = std::collections::BTreeSet::new();
    consistent(
        groups
            .iter()
            .flatten()
            .all(|p| p.starts_with(root) && unique.insert(p.clone())),
    )?;
    let mut drivers = Vec::new();
    let mut original_enrollment = b"PNDRS18EN\x01".to_vec();
    for hop in 0..2 {
        let hop_root = root.join(format!("hop-{hop}"));
        pndr_mailbox::private_root(&hop_root)?;
        let enrolled = retained(&hop_root.join("enrollment"), 8192)?;
        l::blob(&mut original_enrollment, &enrolled)?;
        let mut r = l::Cursor::new(&enrolled);
        r.tag(b"PNDRS17EN\x01")?;
        let sender_pair = checked(w::Pair::parse_for_capacity(r.blob(4096)?, capacity))?;
        let recipient_pair = checked(w::Pair::parse_for_capacity(r.blob(4096)?, capacity))?;
        consistent(
            sender_pair.original.as_slice() == originals[hop]
                && recipient_pair.original.as_slice() == originals[hop + 1],
        )?;
        let mut domains = [[0; 32]; 2];
        for domain in &mut domains {
            r.take(96)?;
            *domain = r.array()?;
            r.take(32 * 5 + 8)?;
            r.take(96)?;
            consistent(r.array::<32>()? == *domain)?;
            r.take(32 * 5 + 8)?;
        }
        r.end()?;
        consistent(domains[0] != domains[1])?;
        let a = l::reopen_s18_domain(&groups[0][hop * 2], clock)?;
        let ar = l::reopen_s18_domain(&groups[0][hop * 2 + 1], clock)?;
        let b = l::reopen_s18_domain(&groups[1][hop * 2], clock)?;
        let br = l::reopen_s18_domain(&groups[1][hop * 2 + 1], clock)?;
        let m = Metrics::default();
        consistent(
            checked(pair(sender_pair.original, &a, &b, &m).encode())?
                == checked(sender_pair.encode())?
                && checked(pair(recipient_pair.original, &ar, &br, &m).encode())?
                    == checked(recipient_pair.encode())?,
        )?;
        pndr_mailbox::private_root(&hop_root.join("send"))?;
        let sender = coordinator(
            sender_pair,
            [service(a), service(b)],
            hop_root.join("send"),
            owners[hop].clone(),
            clock.to_owned(),
        );
        let recipient = RecipientDelivery::reopen(
            recipient_pair,
            [ar, br],
            hop_root.join("recv"),
            clock.to_owned(),
        )?;
        consistent(immutable_executable_hash(worker)? == worker_hash)?;
        let owner_worker = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(worker)
            .map_err(|_| Error::StorageUnavailable)?;
        let driver = Driver {
            sender,
            recipient,
            domains,
            children: vec![],
            child_receipt_root: root.to_owned(),
            upload: None,
            draft: None,
            owner_backend: backends[hop].clone(),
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
        };
        consistent(driver.original_enrollment()?.as_slice() == enrolled.as_slice())?;
        verify_kit(
            &hop_root.join("sender-original"),
            [
                (
                    &driver.sender.services[0].endpoint,
                    &driver.sender.services[0].catalog,
                ),
                (
                    &driver.sender.services[1].endpoint,
                    &driver.sender.services[1].catalog,
                ),
            ],
        )?;
        verify_kit(
            &hop_root.join("recipient-original"),
            [
                (
                    &driver.recipient.services[0].endpoint,
                    &driver.recipient.services[0].catalog,
                ),
                (
                    &driver.recipient.services[1].endpoint,
                    &driver.recipient.services[1].catalog,
                ),
            ],
        )?;
        let writer = driver.sender.services[0]
            .writer
            .as_ref()
            .ok_or(Error::IntegrityFailure)?
            .fields();
        let mut context = writer.generation.to_be_bytes().to_vec();
        context.extend(writer.session);
        consistent(retained(&hop_root.join("writer-context"), 40)?.as_slice() == context)?;
        drivers.push(driver);
    }
    consistent(retained(&root.join("enrollment"), 16384)?.as_slice() == original_enrollment)?;
    let retirement = root.join("hop-0/retired");
    let retired = if retirement.exists() {
        consistent(
            retained(&retirement, 128)?.as_slice() == b"S18_ALICE_OWNER_AUTHORITY_RETIRED\n",
        )?;
        true
    } else {
        false
    };
    Ok((groups, drivers, retired))
}

fn empty_upload() -> Upload {
    Upload {
        members: vec![],
        sets: vec![],
        receipts: vec![],
    }
}

fn native_serial_count(serials: &[usize]) -> Result<u64> {
    if serials.iter().any(|n| *n == 0) {
        return Err(Error::IntegrityFailure);
    }
    if serials != (1..=serials.len()).collect::<Vec<_>>() {
        return Err(Error::MissingObject);
    }
    Ok(serials.len() as u64)
}

// Offline projection only. It never opens a Store or invokes transport/owners.
fn diagnostic_counts(original: &[u8]) -> Result<()> {
    let capacity = plan_capacity(original)?;
    let mut r = l::Cursor::new(original);
    r.tag(plan_tag(capacity))?;
    consistent(r.byte()? == 1)?;
    let root = r.path()?;
    consistent(plan_root_matches(&root, capacity))?;
    let alice = r.path()?;
    for _ in 0..5 {
        r.path()?;
    } // Bob, Carol, clock, Alice/Bob backends.
    r.blob(1000)?;
    r.array::<32>()?;
    r.end()?;
    let hop = root.join("hop-0");
    let enrolled = retained(&hop.join("enrollment"), 8192)?;
    let mut r = l::Cursor::new(&enrolled);
    r.tag(b"PNDRS17EN\x01")?;
    let pair = checked(w::Pair::parse_for_capacity(r.blob(4096)?, capacity))?;
    checked(w::Pair::parse_for_capacity(r.blob(4096)?, capacity))?;
    r.take(4 * (32 * 9 + 8))?;
    r.end()?;
    consistent(retained(&alice, 160)?.as_slice() == pair.original.as_slice())?;
    let send = hop.join("send");
    let serials = indices(&send, "native-", false)?;
    let count = native_serial_count(&serials)?;
    consistent(count >= 2)?;
    for serial in 1..count {
        retained(
            &send.join(format!("native-{serial}/committed")),
            capacity.max_body(),
        )?;
    }
    let failed = send.join(format!("native-{count}"));
    consistent(!failed.join("committed").exists())?;
    let latest = retained(
        &send.join(format!("native-{}/committed", count - 1)),
        capacity.max_body(),
    )?;
    let tx = v::Transaction::parse(&latest, &pair)?;
    certificate(&pair, &tx)?;
    let capsule = retained(&failed.join("capsule"), 65536)?;
    let stream = retained(&failed.join("stream"), 4 * 1024 * 1024)?;
    consistent(!capsule.is_empty() && !stream.is_empty())?;
    let chunks = stream.len().div_ceil(65536);
    let new_members = chunks + 2; // Capsule, stream chunks, control.
    let new_sets = (chunks + 1).div_ceil(8) + 1;
    let members = [
        tx.statement.closure[0].members.len(),
        tx.statement.closure[1].members.len(),
    ];
    let sets = [
        tx.statement.closure[0].sets.len(),
        tx.statement.closure[1].sets.len(),
    ];
    let mut deposits = [0; 2];
    let mut protections = [0; 2];
    for domain in 0..2 {
        deposits[domain] = indices(&failed, &format!("receipt-{domain}-"), true)?.len();
        protections[domain] = indices(&failed, &format!("protected-{domain}-"), false)?.len();
    }
    let before_intent = ["intent", "control", "control-restored", "statement"]
        .iter()
        .all(|name| !failed.join(name).exists());
    println!(
        concat!(
            "{{\"schema\":\"cec-pndr-s18-readonly-counts-v1\",",
            "\"complete_native\":{},\"incomplete_native\":1,",
            "\"closure_members\":[{},{}],\"closure_sets\":[{},{}],",
            "\"failed_stream_bytes\":{},\"failed_capsule_bytes\":{},\"failed_stream_chunks\":{},",
            "\"new_members\":{},\"new_sets\":{},\"members_fit\":{},\"sets_fit\":{},",
            "\"failed_deposits\":[{},{}],\"failed_protections\":[{},{}],\"before_intent\":{}}}"
        ),
        count - 1,
        members[0],
        members[1],
        sets[0],
        sets[1],
        stream.len(),
        capsule.len(),
        chunks,
        new_members,
        new_sets,
        members
            .iter()
            .all(|n| n + new_members <= capacity.max_members()),
        sets.iter().all(|n| n + new_sets <= capacity.max_sets()),
        deposits[0],
        deposits[1],
        protections[0],
        protections[1],
        before_intent
    );
    Ok(())
}

fn indices(dir: &Path, prefix: &str, padded: bool) -> Result<Vec<usize>> {
    pndr_mailbox::private_root(dir)?;
    let mut values = std::collections::BTreeSet::new();
    let mut count = 0;
    for entry in std::fs::read_dir(dir).map_err(|_| Error::StorageUnavailable)? {
        count += 1;
        consistent(count <= 4096)?;
        let entry = entry.map_err(|_| Error::StorageUnavailable)?;
        let name = entry.file_name();
        let name = name.to_str().ok_or(Error::IntegrityFailure)?;
        if let Some(suffix) = name.strip_prefix(prefix) {
            let n: usize = suffix.parse().map_err(|_| Error::IntegrityFailure)?;
            let canonical = if padded {
                format!("{n:02}")
            } else {
                n.to_string()
            };
            consistent(n <= 127 && suffix == canonical && values.insert(n))?;
        }
    }
    Ok(values.into_iter().collect())
}

// Diagnostics carry fixed source stages only. Actual failures and all original
// authentication, equality, completeness and byte bounds propagate unchanged.
fn hydration_stage<T>(stage: &'static str, result: Result<T>) -> Result<T> {
    result.inspect_err(|_| eprintln!("S18_HYDRATION_STAGE={stage}"))
}

struct HydratedUpload {
    upload: Upload,
    bytes: std::collections::BTreeMap<usize, Vec<u8>>,
}

fn hydrate_upload(
    dir: &Path,
    domain: usize,
    endpoint: &Path,
    e: &c::Enrollment,
    prefix: &c::VerifiedCatalogPrefix,
    m: &Metrics,
) -> Result<HydratedUpload> {
    let mut upload = empty_upload();
    let mut bytes = std::collections::BTreeMap::new();
    let ordinals = hydration_stage(
        "UPLOAD_RECEIPT_INDEX",
        indices(dir, &format!("receipt-{domain}-"), true),
    )?;
    if ordinals
        != hydration_stage(
            "UPLOAD_REQUEST_INDEX",
            indices(dir, &format!("request-{domain}-"), true),
        )?
    {
        return hydration_stage(
            "UPLOAD_REQUEST_RECEIPT_COMPLETENESS",
            Err(Error::MissingObject),
        );
    }
    for ordinal in ordinals {
        let q: p::Id = hydration_stage(
            "UPLOAD_REQUEST_READ",
            retained(&dir.join(format!("request-{domain}-{ordinal:02}")), 32),
        )?
        .as_slice()
        .try_into()
        .map_err(|_| Error::IntegrityFailure)?;
        let raw = hydration_stage(
            "UPLOAD_RECEIPT_READ",
            retained(
                &dir.join(format!("receipt-{domain}-{ordinal:02}")),
                p::RECEIPT_LEN,
            ),
        )?;
        let receipt = hydration_stage(
            "UPLOAD_RECEIPT_AUTH",
            p::Receipt::verify(&raw, e.pin(), e.namespace(), &q, m),
        )?;
        hydration_stage(
            "UPLOAD_RECEIPT_CATALOG",
            consistent(
                receipt.fields().put_request == q
                    && prefix.objects().iter().any(|r| r.bytes() == raw.as_slice()),
            ),
        )?;
        let query = l::random()?;
        let request =
            hydration_stage("UPLOAD_GET_REQUEST", p::request(2, e.read(), query, q, &[]))?;
        let response = hydration_stage(
            "UPLOAD_GET_EXCHANGE",
            l::exchange(endpoint, &request, p::MAX_RESPONSE + 4),
        )?;
        let (actual, object) = hydration_stage(
            "UPLOAD_GET_AUTH",
            p::verify_get(&response, &query, e.namespace(), &q, e.pin(), m),
        )?;
        hydration_stage(
            "UPLOAD_GET_RECEIPT_MATCH",
            consistent(actual.bytes() == receipt.bytes()),
        )?;
        upload.members.push(a::Association::from_receipt(&receipt));
        bytes.insert(ordinal, object.to_vec());
    }
    let batches = hydration_stage(
        "UPLOAD_PROTECTED_INDEX",
        indices(dir, &format!("protected-{domain}-"), false),
    )?;
    if batches
        != hydration_stage(
            "UPLOAD_EXPECTED_INDEX",
            indices(dir, &format!("expected-{domain}-"), false),
        )?
    {
        return hydration_stage("UPLOAD_PROTECTION_COMPLETENESS", Err(Error::MissingObject));
    }
    let mut covered = std::collections::BTreeMap::new();
    for batch in batches {
        let expected = hydration_stage(
            "UPLOAD_EXPECTED_READ",
            retained(
                &dir.join(format!("expected-{domain}-{batch}")),
                a::MAX_PROTECTED,
            ),
        )?;
        let raw = hydration_stage(
            "UPLOAD_PROTECTED_READ",
            retained(
                &dir.join(format!("protected-{domain}-{batch}")),
                a::MAX_PROTECTED,
            ),
        )?;
        let protected = hydration_stage(
            "UPLOAD_PROTECTION_AUTH",
            a::Protected::verify_saved_body(&raw, e.pin(), &expected, m),
        )?;
        let fields = protected.fields();
        hydration_stage(
            "UPLOAD_PROTECTION_CONTEXT_CATALOG",
            consistent(
                fields.namespace == *e.namespace()
                    && fields.account == *e.account()
                    && fields.policy == *e.policy()
                    && fields.step == 0
                    && prefix
                        .retained_sets()
                        .iter()
                        .any(|p| p.bytes() == raw.as_slice()),
            ),
        )?;
        for member in &fields.members {
            hydration_stage(
                "UPLOAD_PROTECTED_MEMBER",
                consistent(
                    upload.members.contains(member)
                        && covered.insert(member.object, member.clone()).is_none(),
                ),
            )?;
        }
        let mut reference = [0; 64];
        reference[..32].copy_from_slice(&fields.original_grant);
        reference[32..].copy_from_slice(&fields.original_request);
        upload.sets.push(reference);
        upload.receipts.push((expected.to_vec(), raw.to_vec()));
    }
    hydration_stage(
        "UPLOAD_ALL_MEMBERS_COVERED",
        consistent(covered.len() == upload.members.len()),
    )?;
    Ok(HydratedUpload { upload, bytes })
}

fn merge_upload(target: &mut Upload, source: &Upload) -> Result<()> {
    for member in &source.members {
        consistent(!target.members.iter().any(|m| m.object == member.object))?;
        target.members.push(member.clone());
    }
    for reference in &source.sets {
        consistent(!target.sets.contains(reference))?;
        target.sets.push(*reference);
    }
    target.receipts.extend(source.receipts.clone());
    Ok(())
}

// A retains the complete settled certificate. B normally retains Aprepare,
// Bprepare, Acommit and Bresolve; an authentically replicated Asettled is optional.
// The retained full certificate remains mandatory authority for BOTH readbacks.
fn current_matches_retained(
    current: &v::Transaction,
    committed: &w::Committed,
    snapshot: &w::SnapshotFields,
    domain: usize,
) -> Result<()> {
    consistent(domain < 2 && current.statement == *committed.statement())?;
    let minimum = if domain == 0 { 5 } else { 4 };
    consistent(current.records.len() >= minimum && current.records.len() <= 5)?;
    for (actual, retained) in current.records.iter().zip(committed.records()) {
        consistent(actual.bytes() == retained.bytes())?;
    }
    let terminal = &committed.records()[if domain == 0 { 4 } else { 3 }];
    consistent(
        snapshot.publication == checked(committed.statement().identity())?
            && snapshot.head == committed.statement().native.head
            && snapshot.revision == terminal.fields().revision
            && snapshot.cut == terminal.identity(),
    )
}

// OBSERVE was requested from the original genesis cursor. Authenticate its
// complete bounded local chain against the challenge-verified snapshot.
fn observed_history_matches_snapshot(
    pair: &w::Pair,
    records: &[w::Record],
    snapshot: &w::SnapshotFields,
    domain: usize,
) -> Result<()> {
    consistent(domain < 2 && records.len() <= w::MAX_TRANSACTIONS * 5)?;
    let mut revision = 0u64;
    let mut cut = checked(pair.identity())?;
    for record in records {
        let fields = record.fields();
        consistent(
            fields.domain as usize == domain
                && fields.previous == cut
                && revision.checked_add(1) == Some(fields.revision),
        )?;
        revision = fields.revision;
        cut = record.identity();
    }
    consistent(snapshot.revision == revision && snapshot.cut == cut)
}

fn hydrate(driver: &mut Driver, require_native: bool) -> Result<()> {
    let m = &driver.sender.m;
    let send_prefix = [
        hydration_stage("SENDER_CATALOG_A", driver.sender.catalog(0))?,
        hydration_stage("SENDER_CATALOG_B", driver.sender.catalog(1))?,
    ];
    let recv_prefix = [
        hydration_stage("RECIPIENT_CATALOG_A", driver.recipient.catalog(0))?,
        hydration_stage("RECIPIENT_CATALOG_B", driver.recipient.catalog(1))?,
    ];
    let capacity = driver.sender.pair.capacity;
    let mut accounted: [Upload; 4] = std::array::from_fn(|_| empty_upload());
    let serials = hydration_stage(
        "NATIVE_SERIAL_INDEX",
        indices(&driver.sender.work, "native-", false),
    )?;
    let publication_serial =
        hydration_stage("NATIVE_SERIAL_CONTIGUITY", native_serial_count(&serials))?;
    if require_native {
        consistent(!serials.is_empty())?;
    } else {
        consistent(serials.is_empty())?;
    }
    let mut last_native = None;
    let mut latest_certificate = None;
    for serial in &serials {
        let result = (|| -> Result<()> {
            let dir = driver.sender.work.join(format!("native-{serial}"));
            let committed = hydration_stage(
                "NATIVE_COMMITTED_READ",
                retained(&dir.join("committed"), capacity.max_body()),
            )?;
            let transaction = hydration_stage(
                "NATIVE_TRANSACTION_PARSE",
                v::Transaction::parse(&committed, &driver.sender.pair),
            )?;
            let committed = hydration_stage(
                "NATIVE_CERTIFICATE",
                certificate(&driver.sender.pair, &transaction),
            )?;
            hydration_stage(
                "NATIVE_PARENT_LINK",
                consistent(transaction.statement.native.parent == last_native.unwrap_or([0; 32])),
            )?;
            let statement = hydration_stage(
                "NATIVE_STATEMENT_READ",
                retained(&dir.join("statement"), capacity.max_body()),
            )?;
            hydration_stage(
                "NATIVE_STATEMENT_MATCH",
                consistent(checked(transaction.statement.encode())? == statement.as_slice()),
            )?;
            let archive = hydration_stage(
                "NATIVE_ARCHIVE_READ",
                retained(&dir.join("archive"), 4 * 1024 * 1024),
            )?;
            let descriptor = hydration_stage(
                "NATIVE_DESCRIPTOR_READ",
                retained(&dir.join("descriptor"), 24576),
            )?;
            consistent(
                transaction.statement.native.archive_length == archive.len() as u64
                    && transaction.statement.native.archive_digest == p::hash(&archive, m)
                    && hydration_stage(
                        "NATIVE_RESTORED_ARCHIVE_READ",
                        retained(&dir.join("restored-archive"), 4 * 1024 * 1024),
                    )?
                    .as_slice()
                        == archive.as_slice()
                    && hydration_stage(
                        "NATIVE_RESTORED_DESCRIPTOR_READ",
                        retained(&dir.join("restored-descriptor"), 24576),
                    )?
                    .as_slice()
                        == descriptor.as_slice(),
            )?;
            let capsule =
                hydration_stage("NATIVE_CAPSULE_READ", retained(&dir.join("capsule"), 65536))?;
            let stream = hydration_stage(
                "NATIVE_STREAM_READ",
                retained(&dir.join("stream"), 4 * 1024 * 1024),
            )?;
            let control =
                hydration_stage("NATIVE_CONTROL_READ", retained(&dir.join("control"), 65536))?;
            let intent = hydration_stage(
                "NATIVE_INTENT_READ",
                retained(&dir.join("intent"), control_plain_bytes(capacity)),
            )?;
            consistent(
                hydration_stage(
                    "NATIVE_RESTORED_CONTROL_READ",
                    retained(&dir.join("control-restored"), control_plain_bytes(capacity)),
                )?
                .as_slice()
                    == intent.as_slice(),
            )?;
            let template = hydration_stage(
                "NATIVE_INTENT_PARSE",
                checked(w::Intent::parse_for_capacity(&intent, capacity)),
            )?;
            consistent(
                checked(checked(template.finish(transaction.statement.intents))?.encode())?
                    == statement.as_slice(),
            )?;
            for role in [2, 3, 4, 5] {
                let owner = (|| -> Result<()> {
                    let exit = hydration_stage(
                        "NATIVE_OWNER_EXIT_READ",
                        retained(&dir.join(format!("owner-{role}.exit")), 64),
                    )?;
                    hydration_stage("NATIVE_OWNER_EXIT", child_exit_success(&exit))?;
                    let stderr = hydration_stage(
                        "NATIVE_OWNER_STDERR_READ",
                        retained(&dir.join(format!("owner-{role}.stderr")), 4096),
                    )?;
                    hydration_stage(
                        "NATIVE_OWNER_COMPLETION",
                        consistent(
                            stderr.is_empty()
                                && hydration_stage(
                                    "NATIVE_OWNER_STDOUT_READ",
                                    retained(&dir.join(format!("owner-{role}.stdout")), 4096),
                                )?
                                .as_slice()
                                    == format!("S17_ARCHIVE_OWNER_COMPLETE={role}\n").as_bytes(),
                        ),
                    )
                })();
                owner.inspect_err(|_| eprintln!("S18_HYDRATION_NATIVE_OWNER_ROLE={role}"))?;
            }
            let mut blobs = vec![capsule.to_vec()];
            blobs.extend(stream.chunks(65536).map(<[u8]>::to_vec));
            consistent(blobs.len() < capacity.max_members() && !stream.is_empty())?;
            for domain in 0..2 {
                let service = &driver.sender.services[domain];
                let restored = hydrate_upload(
                    &dir,
                    domain,
                    &service.endpoint,
                    &service.catalog,
                    &send_prefix[domain],
                    m,
                )
                .inspect_err(|_| eprintln!("S18_HYDRATION_NATIVE_UPLOAD_DOMAIN={domain}"))?;
                hydration_stage(
                    "NATIVE_UPLOAD_BYTE_COUNT",
                    consistent(restored.bytes.len() == blobs.len() + 1),
                )?;
                for (ordinal, blob) in blobs.iter().enumerate() {
                    consistent(restored.bytes.get(&ordinal) == Some(blob))?;
                }
                consistent(
                    restored.bytes.get(&127).map(Vec::as_slice) == Some(control.as_slice())
                        && restored.upload.members.iter().all(|member| {
                            transaction.statement.closure[domain]
                                .members
                                .contains(&encode_association(member))
                        }),
                )?;
                merge_upload(&mut driver.native_upload[domain], &restored.upload)?;
                merge_upload(&mut accounted[domain * 2 + 1], &restored.upload)?;
            }
            driver.native_copies.push((0, capsule.to_vec()));
            driver
                .native_copies
                .extend(stream.chunks(65536).map(|bytes| (1, bytes.to_vec())));
            driver.native_copies.push((2, control.to_vec()));
            last_native = Some(transaction.statement.native.head);
            latest_certificate = Some(committed);
            Ok(())
        })();
        result.inspect_err(|_| eprintln!("S18_HYDRATION_NATIVE_SERIAL={serial}"))?;
    }
    driver.publication_serial = publication_serial;
    consistent(driver.native_copies.len() <= capacity.max_members())?;
    let mut uploads = std::array::from_fn(|_| empty_upload());
    let mut any_delivery = false;
    for domain in 0..2 {
        for scope in 0..2 {
            let (work, endpoint, e, prefix) = if scope == 0 {
                let s = &driver.recipient.services[domain];
                (
                    &driver.recipient.work,
                    &s.endpoint,
                    &s.catalog,
                    &recv_prefix[domain],
                )
            } else {
                let s = &driver.sender.services[domain];
                (
                    &driver.sender.work,
                    &s.endpoint,
                    &s.catalog,
                    &send_prefix[domain],
                )
            };
            let dir = work.join("admitted-delivery");
            if dir.exists() {
                any_delivery = true;
                let restored =
                    hydrate_upload(&dir, domain, endpoint, e, prefix, m).inspect_err(|_| {
                        eprintln!("S18_HYDRATION_DELIVERY_DOMAIN={domain} SCOPE={scope}")
                    })?;
                consistent(!restored.upload.members.is_empty())?;
                merge_upload(&mut accounted[domain * 2 + scope], &restored.upload)?;
                uploads[domain * 2 + scope] = restored.upload;
            }
        }
    }
    if any_delivery {
        consistent(uploads.iter().all(|u| !u.members.is_empty()))?;
        driver.upload = Some(uploads);
    }
    let publication = driver.sender.work.join("publication");
    if publication.exists() {
        let raw = hydration_stage(
            "PUBLICATION_COMMITTED_READ",
            retained(&publication.join("committed"), capacity.max_body()),
        )?;
        let tx = hydration_stage(
            "PUBLICATION_TRANSACTION_PARSE",
            v::Transaction::parse(&raw, &driver.sender.pair),
        )?;
        hydration_stage(
            "PUBLICATION_CERTIFICATE",
            certificate(&driver.sender.pair, &tx),
        )?;
        consistent(
            checked(tx.statement.encode())?
                == hydration_stage(
                    "PUBLICATION_STATEMENT_READ",
                    retained(&publication.join("statement"), capacity.max_body()),
                )?
                .as_slice(),
        )?;
        for domain in 0..2 {
            let s = &driver.sender.services[domain];
            let restored = hydrate_upload(
                &publication,
                domain,
                &s.endpoint,
                &s.catalog,
                &send_prefix[domain],
                m,
            )
            .inspect_err(|_| eprintln!("S18_HYDRATION_PUBLICATION_UPLOAD_DOMAIN={domain}"))?;
            consistent(
                restored.upload.members.len() == 1
                    && encode_association(&restored.upload.members[0])
                        == tx.statement.intents[domain],
            )?;
            merge_upload(&mut accounted[domain * 2 + 1], &restored.upload)?;
        }
    }
    consistent(!driver.sender.work.join("fence").exists())?;
    for domain in 0..2 {
        let s = &driver.sender.services[domain];
        let query = l::random()?;
        let raw = hydration_stage(
            "CURRENT_OBSERVE_RPC",
            driver.sender.call(
                domain,
                v::OBSERVE,
                &s.read,
                query,
                &v::observe_body(0, checked(driver.sender.pair.identity())?),
            ),
        )
        .inspect_err(|_| eprintln!("S18_HYDRATION_CURRENT_DOMAIN={domain}"))?;
        let observation = hydration_stage(
            "CURRENT_OBSERVATION_PARSE",
            v::Observation::parse(&raw, &driver.sender.pair),
        )?;
        let snapshot = checked(w::Snapshot::verify(
            &observation.snapshot,
            &driver.sender.pair,
            query,
            domain as u8,
        ))?;
        let fields = snapshot.fields();
        hydration_stage(
            "CURRENT_OBSERVED_HISTORY",
            observed_history_matches_snapshot(
                &driver.sender.pair,
                &observation.records,
                fields,
                domain,
            ),
        )?;
        let writer = s.writer.as_ref().ok_or(Error::IntegrityFailure)?.fields();
        consistent(
            fields.pending == [0; 32]
                && fields.generation == writer.generation
                && fields.session == writer.session,
        )?;
        if let Some(head) = last_native {
            let current = v::Transaction::parse(
                &driver
                    .sender
                    .call(domain, v::CURRENT, &s.read, l::random()?, &[])
                    .inspect_err(|_| {
                        eprintln!("S18_HYDRATION_STAGE=CURRENT_RPC DOMAIN={domain}")
                    })?,
                &driver.sender.pair,
            )?;
            hydration_stage(
                "CURRENT_RETAINED_CERTIFICATE",
                current_matches_retained(
                    &current,
                    latest_certificate.as_ref().ok_or(Error::IntegrityFailure)?,
                    fields,
                    domain,
                ),
            )
            .inspect_err(|_| eprintln!("S18_HYDRATION_CURRENT_DOMAIN={domain}"))?;
            consistent(current.statement.native.head == head && fields.head == head)?;
            consistent(
                accounted[domain * 2 + 1].members.iter().all(|member| {
                    current.statement.closure[domain]
                        .members
                        .contains(&encode_association(member))
                }) && accounted[domain * 2 + 1]
                    .sets
                    .iter()
                    .all(|reference| current.statement.closure[domain].sets.contains(reference)),
            )?;
        } else {
            consistent(
                fields.head == [0; 32]
                    && fields.publication == [0; 32]
                    && fields.revision == 0
                    && observation.records.is_empty(),
            )?;
        }
        for scope in 0..2 {
            let prefix = if scope == 0 {
                &recv_prefix[domain]
            } else {
                &send_prefix[domain]
            };
            let known = &accounted[domain * 2 + scope];
            consistent(
                prefix.renewal_count() == 0
                    && prefix.objects().len() == known.members.len()
                    && prefix
                        .objects()
                        .iter()
                        .all(|r| known.members.contains(&a::Association::from_receipt(r)))
                    && prefix.retained_sets().len() == known.receipts.len()
                    && prefix
                        .retained_sets()
                        .iter()
                        .all(|p| known.receipts.iter().any(|(_, raw)| p.bytes() == raw)),
            )?;
        }
    }
    Ok(())
}

fn provider18(r: &mut l::Cursor<'_>, capacity: w::Capacity) -> Result<()> {
    let roots = [r.path()?, r.path()?, r.path()?, r.path()?];
    let clock = r.path()?;
    r.end()?;
    l::need(
        l::is_s18_path(&clock)
            && roots.iter().all(|p| l::is_s18_path(p))
            && (capacity != w::Capacity::S18LabV1
                || (clock.starts_with(l::PRIVATE_S18_NEXT)
                    && roots.iter().all(|p| p.starts_with(l::PRIVATE_S18_NEXT)))),
    )?;
    let mut unique = std::collections::BTreeSet::new();
    l::need(roots.iter().all(|p| unique.insert(p.clone())))?;
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    // Open all stores before starting threads: a partial startup cannot leave
    // detached serving threads alive after an open failure.
    let mut nodes = Vec::new();
    let mut service = None;
    for root in roots {
        // Each child is one actual provider identity across all owner scopes.
        let store = Store::open_with_clock(
            &root,
            Arc::new(Metrics::default()),
            Arc::new(l::LogicalClock(clock.clone())),
        )?;
        l::need(store.publication_capacity()? == capacity)?;
        let id = *store.pin().service();
        l::need(service.is_none_or(|original| original == id))?;
        service = Some(id);
        drop(store);
        let node = Node::open_with_clock(
            &root,
            Arc::new(Metrics::default()),
            Arc::new(l::LogicalClock(clock.clone())),
        )?;
        nodes.push(node);
    }
    let flag = Arc::new(AtomicBool::new(false));
    let threads: Vec<_> = nodes
        .into_iter()
        .map(|node| {
            let flag = flag.clone();
            std::thread::spawn(move || node.serve(flag))
        })
        .collect();
    while !STOP.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(25));
    }
    flag.store(true, Ordering::SeqCst);
    for thread in threads {
        thread.join().map_err(|_| Error::StorageUnavailable)??;
    }
    Ok(())
}

// The handler has already run exactly once. A dead requester loses only its
// response connection; it neither proves non-exposure nor asks us to repeat
// work. Keep the ordinary listener available for explicit exact reconciliation.
pub(super) fn write_response(stream: &mut impl Write, response: &[u8]) -> Result<()> {
    match stream.write_all(response) {
        Ok(()) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
            ) =>
        {
            Ok(())
        }
        Err(_) => Err(Error::PersistenceUncertain),
    }
}

// A retirement request returns its stream without replying. The caller first
// drops the owner authority and listener, then acknowledges completion.
pub(super) fn serve_request(
    listener: &UnixListener,
    driver: &mut Driver,
    enabled: bool,
    can_retire: bool,
) -> Result<Option<UnixStream>> {
    let (mut stream, _) = match listener.accept() {
        Ok(stream) => stream,
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Ok(None),
        _ => return Err(Error::StorageUnavailable),
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(120)))
        .map_err(|_| Error::StorageUnavailable)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(120)))
        .map_err(|_| Error::StorageUnavailable)?;
    let mut magic = [0; QUERY.len()];
    let mut op = [0];
    let mut length = [0; 8];
    stream
        .read_exact(&mut magic)
        .and_then(|_| stream.read_exact(&mut op))
        .and_then(|_| stream.read_exact(&mut length))
        .map_err(|_| Error::StorageUnavailable)?;
    l::need(magic.as_slice() == QUERY)?;
    let n = usize::try_from(u64::from_be_bytes(length)).map_err(|_| Error::Invalid)?;
    l::need(coordinator_request_length_allowed(
        driver.sender.pair.capacity,
        n,
    ))?;
    let mut body = zeroize::Zeroizing::new(vec![0; n]);
    stream
        .read_exact(&mut body)
        .map_err(|_| Error::StorageUnavailable)?;
    if enabled && can_retire && op == [29] && body.is_empty() {
        let current = driver.sender.current()?;
        certificate(&driver.sender.pair, &current)?;
        return Ok(Some(stream));
    }
    // Bob's sender authority remains unavailable until Alice's is dropped.
    // S17-only mutation/fault controls are not an S18 interface.
    let result = if !enabled || matches!(op[0], 25..=29) {
        Err(Error::Denied)
    } else {
        driver.handle(op[0], &body)
    };
    write_response(
        &mut stream,
        &bounded_native_response(driver.sender.pair.capacity, result),
    )?;
    Ok(None)
}

pub(super) fn run(raw: &[u8]) -> Result<()> {
    let capacity = plan_capacity(raw)?;
    let mut r = l::Cursor::new(raw);
    r.tag(plan_tag(capacity))?;
    let role = r.byte()?;
    if matches!(role, 4 | 5) {
        let original_plan = r.path()?;
        r.end()?;
        let original = retained(&original_plan, 8192)?;
        consistent(plan_capacity(&original)? == capacity)?;
        if role == 5 {
            diagnostic_counts(&original)?;
            std::io::stdout()
                .flush()
                .map_err(|_| Error::StorageUnavailable)?;
            // A single JSON projection is the complete diagnostic output. No
            // owner/provider resources were opened and no state was written.
            std::process::exit(0);
        }
        return run_plan(&original, true);
    }
    run_plan(raw, false)
}

fn run_plan(raw: &[u8], resume: bool) -> Result<()> {
    let capacity = plan_capacity(raw)?;
    let mut r = l::Cursor::new(raw);
    r.tag(plan_tag(capacity))?;
    let role = r.byte()?;
    if resume {
        consistent(role == 1)?;
    }
    match role {
        2 => return provider18(&mut r, capacity),
        3 => return delivery::retrieve_original(&mut r),
        1 => (),
        _ => return Err(Error::Denied),
    }
    let root = r.path()?;
    let owners = [r.path()?, r.path()?, r.path()?];
    let clock = r.path()?;
    let backends = [r.path()?, r.path()?];
    let worker = PathBuf::from(std::str::from_utf8(r.blob(1000)?).map_err(|_| Error::Invalid)?);
    let worker_hash = r.array()?;
    r.end()?;
    l::need(
        plan_root_matches(&root, capacity)
            && l::is_s18_path(&clock)
            && (capacity != w::Capacity::S18LabV1 || clock.starts_with(&root))
            && owners.iter().chain(backends.iter()).all(|p| {
                l::is_s18_path(p) && (capacity != w::Capacity::S18LabV1 || p.starts_with(&root))
            })
            && owners[0] != owners[1]
            && owners[1] != owners[2]
            && owners[0] != owners[2]
            && backends[0] != backends[1],
    )?;
    pndr_mailbox::private_root(&root)?;
    l::need(immutable_executable_hash(&worker)? == worker_hash)?;
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    let originals = [
        l::read(&owners[0], 160)?.to_vec(),
        l::read(&owners[1], 160)?.to_vec(),
        l::read(&owners[2], 160)?.to_vec(),
    ];
    let network = original_network(&originals)?;
    let (groups, mut drivers, retired) = if resume {
        reopen_drivers(
            &root,
            &owners,
            &clock,
            &backends,
            &worker,
            worker_hash,
            &originals,
            capacity,
        )
        .inspect_err(|_| eprintln!("S18_RESUME_STAGE=ORIGINAL_SCOPES"))?
    } else {
        let seeds = [
            zeroize::Zeroizing::new(l::random()?),
            zeroize::Zeroizing::new(l::random()?),
        ];
        let domains = [l::random()?, l::random()?];
        l::need(domains[0] != domains[1])?;
        let mut groups: [Vec<PathBuf>; 2] = std::array::from_fn(|_| Vec::new());
        let mut drivers = Vec::new();
        for hop in 0..2 {
            let hop_root = root.join(format!("hop-{hop}"));
            private_dir(&hop_root)?;
            let sessions = [l::random()?, l::random()?];
            let mut a = provision_domain_for_capacity(
                &hop_root.join("sa"),
                network,
                sessions[0],
                &clock,
                &seeds[0],
                false,
                capacity,
            )?;
            let mut ar = provision_domain_for_capacity(
                &hop_root.join("ra"),
                network,
                sessions[1],
                &clock,
                &seeds[0],
                true,
                capacity,
            )?;
            let mut b = provision_domain_for_capacity(
                &hop_root.join("sb"),
                network,
                sessions[0],
                &clock,
                &seeds[1],
                false,
                capacity,
            )?;
            let mut br = provision_domain_for_capacity(
                &hop_root.join("rb"),
                network,
                sessions[1],
                &clock,
                &seeds[1],
                true,
                capacity,
            )?;
            l::need(a.enrollment.pin.public_key() != b.enrollment.pin.public_key())?;
            if a.enrollment.pin.public_key() > b.enrollment.pin.public_key() {
                std::mem::swap(&mut a, &mut b);
                std::mem::swap(&mut ar, &mut br);
            }
            groups[0].extend([a.root.clone(), ar.root.clone()]);
            groups[1].extend([b.root.clone(), br.root.clone()]);
            drivers.push(assemble_driver(
                &hop_root,
                owners[hop].clone(),
                clock.clone(),
                backends[hop].clone(),
                worker.clone(),
                worker_hash,
                [originals[hop].clone(), originals[hop + 1].clone()],
                a,
                ar,
                b,
                br,
                domains,
            )?);
        }
        drop(seeds);
        // All recipient material is frozen before provider/listener exposure. This
        // file contains original enrollment only, never post-payment locator hints.
        let mut enrolled = b"PNDRS18EN\x01".to_vec();
        for hop in 0..2 {
            l::blob(
                &mut enrolled,
                &l::read(&root.join(format!("hop-{hop}/enrollment")), 8192)?,
            )?;
        }
        l::write(&root.join("enrollment"), &enrolled)?;
        (groups, drivers, false)
    };
    let receipt_root = if resume {
        resume_receipt_root(&root)
            .inspect_err(|_| eprintln!("S18_RESUME_STAGE=CAPTURE_ALLOCATION"))?
    } else {
        root.clone()
    };
    for driver in &mut drivers {
        driver.child_receipt_root = receipt_root.clone();
    }
    let exe = std::env::current_exe().map_err(|_| Error::StorageUnavailable)?;
    for (i, group) in groups.iter().enumerate() {
        let plan = root.join(format!("provider-{i}.plan"));
        let mut bytes = plan_tag(capacity).to_vec();
        bytes.push(2);
        for path in group.iter().chain(std::iter::once(&clock)) {
            path_blob(&mut bytes, path)?;
        }
        if resume {
            consistent(retained(&plan, 8192)?.as_slice() == bytes.as_slice())?;
        } else {
            l::write(&plan, &bytes)?;
        }
        let log = |suffix: &str| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(receipt_root.join(if resume {
                    format!("provider-{i}.resume.{suffix}")
                } else {
                    format!("provider-{i}.{suffix}")
                }))
                .map_err(|_| Error::StorageUnavailable)
        };
        let child = Command::new(&exe)
            .arg(&plan)
            .stdin(Stdio::null())
            .stdout(log("stdout")?)
            .stderr(log("stderr")?)
            .spawn()
            .map_err(|_| Error::StorageUnavailable)?;
        // Driver drop reaps both children on every error path.
        drivers[usize::from(retired)].children.push(child);
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    while !drivers.iter().all(|d| {
        d.sender.services.iter().all(|s| s.endpoint.exists())
            && d.recipient.services.iter().all(|s| s.endpoint.exists())
    }) {
        l::need(
            drivers[usize::from(retired)]
                .children
                .iter_mut()
                .all(|child| matches!(child.try_wait(), Ok(None))),
        )?;
        if Instant::now() >= deadline {
            return Err(Error::StorageUnavailable);
        }
        if STOP.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if resume {
        for (hop, driver) in drivers.iter_mut().enumerate() {
            hydrate(driver, hop == 0)
                .inspect_err(|_| eprintln!("S18_RESUME_STAGE=HYDRATION_HOP_{hop}"))?;
        }
    }
    let mut listeners = Vec::new();
    for hop in 0..2 {
        if retired && hop == 0 {
            listeners.push(None);
            continue;
        }
        let socket = root.join(format!("hop-{hop}/c.sock"));
        l::need(socket.as_os_str().len() <= 100)?;
        let listener = UnixListener::bind(&socket).map_err(|_| Error::StorageUnavailable)?;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| Error::StorageUnavailable)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| Error::StorageUnavailable)?;
        listeners.push(Some(listener));
    }
    let mut drivers: Vec<Option<Driver>> = drivers.into_iter().map(Some).collect();
    if retired {
        drop(drivers[0].take());
    }
    while !STOP.load(Ordering::SeqCst) {
        for hop in 0..2 {
            let enabled = hop == 0 || drivers[0].is_none();
            let (Some(listener), Some(driver)) = (&listeners[hop], &mut drivers[hop]) else {
                continue;
            };
            if let Some(mut stream) = serve_request(listener, driver, enabled, hop == 0)? {
                let mut alice = drivers[0].take().ok_or(Error::Denied)?;
                let bob = drivers[1].as_mut().ok_or(Error::Denied)?;
                bob.children = std::mem::take(&mut alice.children);
                drop(alice);
                drop(listeners[0].take());
                std::fs::remove_file(root.join("hop-0/c.sock"))
                    .map_err(|_| Error::StorageUnavailable)?;
                l::write(
                    &root.join("hop-0/retired"),
                    b"S18_ALICE_OWNER_AUTHORITY_RETIRED\n",
                )?;
                stream
                    .write_all(&native_response(Ok(Vec::new())))
                    .map_err(|_| Error::PersistenceUncertain)?;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    for (hop, listener) in listeners.into_iter().enumerate() {
        if listener.is_some() {
            drop(listener);
            std::fs::remove_file(root.join(format!("hop-{hop}/c.sock")))
                .map_err(|_| Error::StorageUnavailable)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn dropped_response_peer_keeps_next_connection_usable() -> Result<()> {
        let (mut server, client) = UnixStream::pair().map_err(|_| Error::StorageUnavailable)?;
        drop(client);
        write_response(&mut server, b"completed-handler-response")?;
        drop(server);
        let (mut server, mut client) = UnixStream::pair().map_err(|_| Error::StorageUnavailable)?;
        let response = b"next-explicit-request-response";
        write_response(&mut server, response)?;
        let mut received = vec![0; response.len()];
        client
            .read_exact(&mut received)
            .map_err(|_| Error::StorageUnavailable)?;
        l::need(received == response)
    }

    #[test]
    fn response_connection_reset_is_local_but_other_errors_remain_uncertain() {
        struct FailedWrite(std::io::ErrorKind);
        impl Write for FailedWrite {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from(self.0))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        for kind in [
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::ConnectionReset,
        ] {
            assert_eq!(write_response(&mut FailedWrite(kind), b"response"), Ok(()));
        }
        for kind in [
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::WouldBlock,
            std::io::ErrorKind::WriteZero,
        ] {
            assert_eq!(
                write_response(&mut FailedWrite(kind), b"response"),
                Err(Error::PersistenceUncertain)
            );
        }
    }

    use super::*;

    #[test]
    fn resume_serials_require_complete_original_sequence() {
        assert_eq!(native_serial_count(&[]), Ok(0));
        assert_eq!(native_serial_count(&[1, 2, 3]), Ok(3));
        assert_eq!(native_serial_count(&[1, 3]), Err(Error::MissingObject));
        assert_eq!(native_serial_count(&[0, 1]), Err(Error::IntegrityFailure));
    }

    #[test]
    fn resume_cannot_reinterpret_provider_or_discovery_plans() {
        for role in [2, 3, 4] {
            let mut raw = TAG.to_vec();
            raw.push(role);
            assert_eq!(run_plan(&raw, true), Err(Error::IntegrityFailure));
        }
        let mut raw = TAG.to_vec();
        raw.push(4);
        assert_eq!(run(&raw), Err(Error::Invalid));
    }

    #[test]
    fn only_the_original_and_two_authorized_fresh_roots_are_coordinators() {
        let original = Path::new(l::PRIVATE_S18);
        assert!(coordinator_root(original));
        for attempt in ["x3", "x4"] {
            let root = original.join(attempt);
            assert!(coordinator_root(&root));
            for hop in 0..2 {
                assert!(root.join(format!("hop-{hop}/c.sock")).as_os_str().len() <= 100);
                for scope in ["sa", "ra", "sb", "rb"] {
                    assert!(
                        root.join(format!("hop-{hop}/{scope}/m.sock"))
                            .as_os_str()
                            .len()
                            <= 100
                    );
                }
            }
        }
        for refused in ["x2", "x5", "x30", "x3/nested", "arbitrary"] {
            assert!(!coordinator_root(&original.join(refused)));
        }
        assert!(!coordinator_root(Path::new(l::PRIVATE_S17)));
    }

    #[test]
    fn capacity_plan_is_prospective_and_cannot_downgrade() -> Result<()> {
        let legacy = Path::new(l::PRIVATE_S18);
        let fresh = Path::new(l::PRIVATE_S18_NEXT);
        l::need(
            plan_capacity(TAG)? == w::Capacity::Legacy
                && plan_capacity(CAPACITY_TAG)? == w::Capacity::S18LabV1
                && plan_root_matches(legacy, w::Capacity::Legacy)
                && !plan_root_matches(legacy, w::Capacity::S18LabV1)
                && plan_root_matches(fresh, w::Capacity::S18LabV1)
                && !plan_root_matches(fresh, w::Capacity::Legacy)
                && !plan_root_matches(&fresh.join("x3"), w::Capacity::S18LabV1),
        )
    }

    #[test]
    #[ignore = "explicit fresh S18 private test directory required"]
    fn resume_capture_retries_preserve_evidence_and_refuse_conflicting_paths() -> Result<()> {
        let parent =
            PathBuf::from(std::env::var_os("CEC_PNDR_S18_PRIVATE_DIR").ok_or(Error::Invalid)?);
        l::need(l::is_s18_path(&parent))?;
        pndr_mailbox::private_root(&parent)?;
        let token = l::random()?;
        let suffix = token[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let root = parent.join(format!("resume-capture-{suffix}"));
        private_dir(&root)?;
        let first = resume_receipt_root(&root)?;
        l::write(
            &first.join("provider-0.resume.stdout"),
            b"retained-first-failure\n",
        )?;
        let second = resume_receipt_root(&root)?;
        consistent(
            first != second && first.ends_with("attempt-01") && second.ends_with("attempt-02"),
        )?;
        for _ in 3..=32 {
            resume_receipt_root(&root)?;
        }
        consistent(matches!(resume_receipt_root(&root), Err(Error::Busy)))?;
        consistent(
            l::read(&first.join("provider-0.resume.stdout"), 128)?.as_slice()
                == b"retained-first-failure\n",
        )?;
        let conflicting = root.join("conflicting");
        private_dir(&conflicting)?;
        l::write(
            &conflicting.join("coordinator-resume"),
            b"retained-conflict\n",
        )?;
        consistent(matches!(
            resume_receipt_root(&conflicting),
            Err(Error::Denied)
        ))?;
        consistent(
            l::read(&conflicting.join("coordinator-resume"), 128)?.as_slice()
                == b"retained-conflict\n",
        )?;
        let linked = root.join("linked");
        private_dir(&linked)?;
        std::os::unix::fs::symlink(&first, linked.join("coordinator-resume"))
            .map_err(|_| Error::StorageUnavailable)?;
        consistent(matches!(resume_receipt_root(&linked), Err(Error::Denied)))
    }

    #[test]
    fn current_readback_requires_full_retained_proof_and_exact_domain_coverage() -> Result<()> {
        use ed25519_dalek::{Signer, SigningKey};
        let keys = [
            SigningKey::from_bytes(&[11; 32]),
            SigningKey::from_bytes(&[12; 32]),
        ];
        let pair = w::Pair {
            capacity: w::Capacity::S18LabV1,
            original: [19; 160],
            domains: std::array::from_fn(|i| w::Domain {
                service: [21 + i as u8; 32],
                key: keys[i].verifying_key().to_bytes(),
                enrollment: [31 + i as u8; 32],
            }),
        };
        let intents = [[41; 140], [42; 140]];
        let statement = w::Statement {
            capacity: pair.capacity,
            pair: checked(pair.identity())?,
            request: [2; 32],
            kind: w::PUBLISH,
            generation: 1,
            session: [3; 32],
            native: w::NativeBinding {
                parent: [0; 32],
                head: [4; 32],
                private_manifest: [5; 32],
                public_record: [6; 32],
                command: [7; 32],
                command_kind: 3,
                archive_digest: [8; 32],
                archive_length: 1,
            },
            intents,
            closure: std::array::from_fn(|i| w::Closure {
                root: [51 + i as u8; 140],
                members: vec![[51 + i as u8; 140], intents[i]],
                sets: vec![[61 + i as u8; 64]],
            }),
            expected: [[0; 112]; 2],
            next_session: [0; 32],
            next_grants: [[0; 32]; 2],
        };
        let phases = [
            w::PREPARED_A,
            w::PREPARED_B,
            w::COMMIT,
            w::RESOLVED_COMMIT,
            w::SETTLED_COMMIT,
        ];
        let mut records: Vec<w::Record> = Vec::new();
        let mut local = [(0u64, checked(pair.identity())?); 2];
        for (i, phase) in phases.into_iter().enumerate() {
            let domain = usize::from(matches!(phase, w::PREPARED_B | w::RESOLVED_COMMIT));
            let fields = w::RecordFields {
                pair: checked(pair.identity())?,
                request: statement.request,
                statement: checked(statement.identity())?,
                revision: local[domain].0 + 1,
                previous: local[domain].1,
                peer_record: records.last().map_or([0; 32], w::Record::identity),
                phase,
                domain: domain as u8,
            };
            let mut raw = checked(fields.body())?;
            raw.extend(keys[domain].sign(&w::signature_message(&raw)).to_bytes());
            let record = checked(w::Record::parse(&raw, &pair))?;
            local[domain] = (record.fields().revision, record.identity());
            records.push(record);
            consistent(records.len() == i + 1)?;
        }
        let committed = checked(w::Committed::verify(
            &pair,
            statement.clone(),
            records
                .iter()
                .map(w::Record::bytes)
                .collect::<Vec<_>>()
                .try_into()
                .map_err(|_| Error::Invalid)?,
        ))?;
        for domain in 0..2 {
            // Snapshot fields are supplied only after signature/challenge verification
            // in hydrate; this unit exercises the subsequent exact anchoring checks.
            let snapshot = w::SnapshotFields {
                pair: checked(pair.identity())?,
                challenge: [71; 32],
                generation: 1,
                session: statement.session,
                head: statement.native.head,
                publication: checked(statement.identity())?,
                revision: local[domain].0,
                cut: local[domain].1,
                pending: [0; 32],
                ready: true,
                domain: domain as u8,
            };
            let local_records = records
                .iter()
                .filter(|r| r.fields().domain as usize == domain)
                .cloned()
                .collect::<Vec<_>>();
            observed_history_matches_snapshot(&pair, &local_records, &snapshot, domain)?;
            consistent(
                observed_history_matches_snapshot(&pair, &local_records[1..], &snapshot, domain)
                    .is_err(),
            )?;
            let mut current = v::Transaction {
                statement: statement.clone(),
                records: records.clone(),
            };
            current_matches_retained(&current, &committed, &snapshot, domain)?;
            current.records.pop();
            consistent(
                current_matches_retained(&current, &committed, &snapshot, domain).is_ok()
                    == (domain == 1),
            )?;
            current.records.remove(0);
            consistent(current_matches_retained(&current, &committed, &snapshot, domain).is_err())?;
            current.records = records.clone();
            current.records[2] = records[1].clone();
            consistent(current_matches_retained(&current, &committed, &snapshot, domain).is_err())?;
            current.records = records.clone();
            current.statement.native.head[0] ^= 1;
            consistent(current_matches_retained(&current, &committed, &snapshot, domain).is_err())?;
            current.statement = statement.clone();
            let mut wrong_cut = snapshot.clone();
            wrong_cut.cut[0] ^= 1;
            consistent(
                current_matches_retained(&current, &committed, &wrong_cut, domain).is_err(),
            )?;
        }
        Ok(())
    }

    #[test]
    fn three_distinct_complete_native_owners_share_one_network() -> Result<()> {
        let mut originals: [Vec<u8>; 3] = std::array::from_fn(|i| {
            let mut value = vec![1; 160];
            value[32] = i as u8;
            value
        });
        l::need(original_network(&originals)? == [1; 32])?;
        originals[2] = originals[1].clone();
        l::need(original_network(&originals).is_err())?;
        originals[2][32] = 2;
        originals[2][0] = 9;
        l::need(original_network(&originals).is_err())?;
        originals[2].clear();
        l::need(original_network(&originals).is_err())
    }
}
