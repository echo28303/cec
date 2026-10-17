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

fn coordinator_root(root: &Path) -> bool {
    root == Path::new(l::PRIVATE_S18)
        || ["x3", "x4"]
            .iter()
            .any(|attempt| root == Path::new(l::PRIVATE_S18).join(attempt))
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
) -> Result<([Vec<PathBuf>; 2], Vec<Driver>, bool)> {
    let mut groups: [Vec<PathBuf>; 2] = std::array::from_fn(|_| Vec::new());
    for (i, group) in groups.iter_mut().enumerate() {
        let raw = retained(&root.join(format!("provider-{i}.plan")), 8192)?;
        let mut r = l::Cursor::new(&raw);
        r.tag(TAG)?;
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
        let sender_pair = checked(w::Pair::parse(r.blob(4096)?))?;
        let recipient_pair = checked(w::Pair::parse(r.blob(4096)?))?;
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
    let mut r = l::Cursor::new(original);
    r.tag(TAG)?;
    consistent(r.byte()? == 1)?;
    let root = r.path()?;
    consistent(coordinator_root(&root))?;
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
    let pair = checked(w::Pair::parse(r.blob(4096)?))?;
    checked(w::Pair::parse(r.blob(4096)?))?;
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
            v::MAX_BODY,
        )?;
    }
    let failed = send.join(format!("native-{count}"));
    consistent(!failed.join("committed").exists())?;
    let latest = retained(
        &send.join(format!("native-{}/committed", count - 1)),
        v::MAX_BODY,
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
        members.iter().all(|n| n + new_members <= w::MAX_MEMBERS),
        sets.iter().all(|n| n + new_sets <= w::MAX_SETS),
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
    let ordinals = indices(dir, &format!("receipt-{domain}-"), true)?;
    if ordinals != indices(dir, &format!("request-{domain}-"), true)? {
        return Err(Error::MissingObject);
    }
    for ordinal in ordinals {
        let q: p::Id = retained(&dir.join(format!("request-{domain}-{ordinal:02}")), 32)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::IntegrityFailure)?;
        let raw = retained(
            &dir.join(format!("receipt-{domain}-{ordinal:02}")),
            p::RECEIPT_LEN,
        )?;
        let receipt = p::Receipt::verify(&raw, e.pin(), e.namespace(), &q, m)?;
        consistent(
            receipt.fields().put_request == q
                && prefix.objects().iter().any(|r| r.bytes() == raw.as_slice()),
        )?;
        let query = l::random()?;
        let response = l::exchange(
            endpoint,
            &p::request(2, e.read(), query, q, &[])?,
            p::MAX_RESPONSE + 4,
        )?;
        let (actual, object) = p::verify_get(&response, &query, e.namespace(), &q, e.pin(), m)?;
        consistent(actual.bytes() == receipt.bytes())?;
        upload.members.push(a::Association::from_receipt(&receipt));
        bytes.insert(ordinal, object.to_vec());
    }
    let batches = indices(dir, &format!("protected-{domain}-"), false)?;
    if batches != indices(dir, &format!("expected-{domain}-"), false)? {
        return Err(Error::MissingObject);
    }
    let mut covered = std::collections::BTreeMap::new();
    for batch in batches {
        let expected = retained(
            &dir.join(format!("expected-{domain}-{batch}")),
            a::MAX_PROTECTED,
        )?;
        let raw = retained(
            &dir.join(format!("protected-{domain}-{batch}")),
            a::MAX_PROTECTED,
        )?;
        let protected = a::Protected::verify_saved_body(&raw, e.pin(), &expected, m)?;
        let fields = protected.fields();
        consistent(
            fields.namespace == *e.namespace()
                && fields.account == *e.account()
                && fields.policy == *e.policy()
                && fields.step == 0
                && prefix
                    .retained_sets()
                    .iter()
                    .any(|p| p.bytes() == raw.as_slice()),
        )?;
        for member in &fields.members {
            consistent(
                upload.members.contains(member)
                    && covered.insert(member.object, member.clone()).is_none(),
            )?;
        }
        let mut reference = [0; 64];
        reference[..32].copy_from_slice(&fields.original_grant);
        reference[32..].copy_from_slice(&fields.original_request);
        upload.sets.push(reference);
        upload.receipts.push((expected.to_vec(), raw.to_vec()));
    }
    consistent(covered.len() == upload.members.len())?;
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

fn hydrate(driver: &mut Driver, require_native: bool) -> Result<()> {
    let m = &driver.sender.m;
    let send_prefix = [driver.sender.catalog(0)?, driver.sender.catalog(1)?];
    let recv_prefix = [driver.recipient.catalog(0)?, driver.recipient.catalog(1)?];
    let mut accounted: [Upload; 4] = std::array::from_fn(|_| empty_upload());
    let serials = indices(&driver.sender.work, "native-", false)?;
    let publication_serial = native_serial_count(&serials)?;
    if require_native {
        consistent(!serials.is_empty())?;
    } else {
        consistent(serials.is_empty())?;
    }
    let mut last_native = None;
    for serial in &serials {
        let dir = driver.sender.work.join(format!("native-{serial}"));
        let committed = retained(&dir.join("committed"), v::MAX_BODY)?;
        let transaction = v::Transaction::parse(&committed, &driver.sender.pair)?;
        certificate(&driver.sender.pair, &transaction)?;
        consistent(transaction.statement.native.parent == last_native.unwrap_or([0; 32]))?;
        let statement = retained(&dir.join("statement"), v::MAX_BODY)?;
        consistent(checked(transaction.statement.encode())? == statement.as_slice())?;
        let archive = retained(&dir.join("archive"), 4 * 1024 * 1024)?;
        let descriptor = retained(&dir.join("descriptor"), 24576)?;
        consistent(
            transaction.statement.native.archive_length == archive.len() as u64
                && transaction.statement.native.archive_digest == p::hash(&archive, m)
                && retained(&dir.join("restored-archive"), 4 * 1024 * 1024)?.as_slice()
                    == archive.as_slice()
                && retained(&dir.join("restored-descriptor"), 24576)?.as_slice()
                    == descriptor.as_slice(),
        )?;
        let capsule = retained(&dir.join("capsule"), 65536)?;
        let stream = retained(&dir.join("stream"), 4 * 1024 * 1024)?;
        let control = retained(&dir.join("control"), 65536)?;
        let intent = retained(&dir.join("intent"), 32768)?;
        consistent(
            retained(&dir.join("control-restored"), 32768)?.as_slice() == intent.as_slice(),
        )?;
        let template = checked(w::Intent::parse(&intent))?;
        consistent(
            checked(checked(template.finish(transaction.statement.intents))?.encode())?
                == statement.as_slice(),
        )?;
        for role in [2, 3, 4, 5] {
            child_exit_success(&retained(&dir.join(format!("owner-{role}.exit")), 64)?)?;
            consistent(
                retained(&dir.join(format!("owner-{role}.stderr")), 4096)?.is_empty()
                    && retained(&dir.join(format!("owner-{role}.stdout")), 4096)?.as_slice()
                        == format!("S17_ARCHIVE_OWNER_COMPLETE={role}\n").as_bytes(),
            )?;
        }
        let mut blobs = vec![capsule.to_vec()];
        blobs.extend(stream.chunks(65536).map(<[u8]>::to_vec));
        consistent(blobs.len() < 54 && !stream.is_empty())?;
        for domain in 0..2 {
            let service = &driver.sender.services[domain];
            let restored = hydrate_upload(
                &dir,
                domain,
                &service.endpoint,
                &service.catalog,
                &send_prefix[domain],
                m,
            )?;
            consistent(restored.bytes.len() == blobs.len() + 1)?;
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
    }
    driver.publication_serial = publication_serial;
    consistent(driver.native_copies.len() <= 54)?;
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
                let restored = hydrate_upload(&dir, domain, endpoint, e, prefix, m)?;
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
        let raw = retained(&publication.join("committed"), v::MAX_BODY)?;
        let tx = v::Transaction::parse(&raw, &driver.sender.pair)?;
        certificate(&driver.sender.pair, &tx)?;
        consistent(
            checked(tx.statement.encode())?
                == retained(&publication.join("statement"), v::MAX_BODY)?.as_slice(),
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
            )?;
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
        let raw = driver.sender.call(
            domain,
            v::OBSERVE,
            &s.read,
            query,
            &v::observe_body(0, checked(driver.sender.pair.identity())?),
        )?;
        let observation = v::Observation::parse(&raw, &driver.sender.pair)?;
        let snapshot = checked(w::Snapshot::verify(
            &observation.snapshot,
            &driver.sender.pair,
            query,
            domain as u8,
        ))?;
        let fields = snapshot.fields();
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
                    .call(domain, v::CURRENT, &s.read, l::random()?, &[])?,
                &driver.sender.pair,
            )?;
            certificate(&driver.sender.pair, &current)?;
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
            let latest = retained(
                &driver
                    .sender
                    .work
                    .join(format!("native-{}/committed", serials.len())),
                v::MAX_BODY,
            )?;
            consistent(current.encode()?.as_slice() == latest.as_slice())?;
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

fn provider18(r: &mut l::Cursor<'_>) -> Result<()> {
    let roots = [r.path()?, r.path()?, r.path()?, r.path()?];
    let clock = r.path()?;
    r.end()?;
    l::need(l::is_s18_path(&clock) && roots.iter().all(|p| l::is_s18_path(p)))?;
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

// A retirement request returns its stream without replying. The caller first
// drops the owner authority and listener, then acknowledges completion.
fn serve_request(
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
    l::need(n <= 8 * 1024 * 1024)?;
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
    stream
        .write_all(&native_response(
            result.map_err(l::ObservationExchangeError::Fault),
        ))
        .map_err(|_| Error::PersistenceUncertain)?;
    Ok(None)
}

pub(super) fn run(raw: &[u8]) -> Result<()> {
    let mut r = l::Cursor::new(raw);
    r.tag(TAG)?;
    let role = r.byte()?;
    if matches!(role, 4 | 5) {
        let original_plan = r.path()?;
        r.end()?;
        let original = retained(&original_plan, 8192)?;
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
    let mut r = l::Cursor::new(raw);
    r.tag(TAG)?;
    let role = r.byte()?;
    if resume {
        consistent(role == 1)?;
    }
    match role {
        2 => return provider18(&mut r),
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
        coordinator_root(&root)
            && l::is_s18_path(&clock)
            && owners
                .iter()
                .chain(backends.iter())
                .all(|p| l::is_s18_path(p))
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
            let mut a = l::provision_s18_domain(
                &hop_root.join("sa"),
                network,
                sessions[0],
                &clock,
                &seeds[0],
                false,
            )?;
            let mut ar = l::provision_s18_domain(
                &hop_root.join("ra"),
                network,
                sessions[1],
                &clock,
                &seeds[0],
                true,
            )?;
            let mut b = l::provision_s18_domain(
                &hop_root.join("sb"),
                network,
                sessions[0],
                &clock,
                &seeds[1],
                false,
            )?;
            let mut br = l::provision_s18_domain(
                &hop_root.join("rb"),
                network,
                sessions[1],
                &clock,
                &seeds[1],
                true,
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
        let path = root.join("coordinator-resume");
        private_dir(&path)?;
        path
    } else {
        root.clone()
    };
    for driver in &mut drivers {
        driver.child_receipt_root = receipt_root.clone();
    }
    let exe = std::env::current_exe().map_err(|_| Error::StorageUnavailable)?;
    for (i, group) in groups.iter().enumerate() {
        let plan = root.join(format!("provider-{i}.plan"));
        let mut bytes = TAG.to_vec();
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
                .open(root.join(if resume {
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
