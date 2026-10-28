//! Disposable, explicitly NONFINANCIAL service qualification through the real
//! gateway/provider graph. Payloads are synthetic opaque transport bytes, not
//! valid owner capsules, CEC archives, operations or payment evidence.
use super::*;

// Source bindings: S18 bootstrap reads at most 1_300_000 archive bytes;
// Driver::native_publish admits at most 1_500_000 sealed stream bytes and a
// 5623-byte capsule. It splits the stream into 65536-byte objects, protects
// batches of eight, and reserves the S18 61129-byte control separately.
const SOURCE_ARCHIVE_BOUND: usize = 1_300_000;
const STREAM_BYTES: usize = 1_500_000;
const CAPSULE_BYTES: usize = 5623;
const OBJECT_BYTES: usize = 65536;
const FULL_OBSERVATION_SECONDS: u64 = 510;
const OBSERVATION_SCHEMA: &str = "cec-pndr-s23-tor-object-get-observation-v1";
const TOTAL_SECONDS: u64 = 3000;
const RESULT_SCHEMA: &str = "cec-pndr-s23-service-workload-v1";
const REPRO_SCHEMA: &str = "cec-pndr-s23-tor-object-get-reproduction-v1";
const REPRO_INTERVAL_SECONDS: u64 = 30;
const REPRO_DURATION_SECONDS: u64 = 510;

// Independent files retain both boundaries if an operation fails. Only closed
// stage labels and monotonic elapsed time leave the synthetic private fixture.
fn phase_marker(root: &Path, stage: &str, boundary: &str, started: Instant) -> Result<()> {
    l::write(
        &root.join(format!("{stage}.{boundary}.phase")),
        format!(
            "S23_PHASE stage={stage} boundary={boundary} elapsed_ms={}\n",
            started.elapsed().as_millis()
        )
        .as_bytes(),
    )
}

fn phase<T>(
    root: &Path,
    stage: &str,
    started: Instant,
    action: impl FnOnce() -> Result<T>,
) -> Result<T> {
    phase_marker(root, stage, "begin", started)?;
    let result = recorded_outcome(root, stage, action)?;
    phase_marker(
        root,
        stage,
        if result.is_ok() { "pass" } else { "fail" },
        started,
    )?;
    result
}

fn phase_deadline(total: Instant, seconds: u64) -> Instant {
    total.min(Instant::now() + Duration::from_secs(seconds))
}

fn wait_marker(root: &Path, name: &str, expected: &[u8], deadline: Instant) -> Result<()> {
    loop {
        l::need(!STOP.load(Ordering::SeqCst) && Instant::now() < deadline)?;
        match std::fs::symlink_metadata(root.join(name)) {
            Ok(_) => return l::need(l::read(&root.join(name), 128)?.as_slice() == expected),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err(Error::StorageUnavailable),
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn record<T>(root: &Path, stage: &str, action: impl FnOnce() -> Result<T>) -> Result<T> {
    recorded_outcome(root, stage, action)?
}

fn recorded_outcome<T>(
    root: &Path,
    stage: &str,
    action: impl FnOnce() -> Result<T>,
) -> Result<Result<T>> {
    let started = Instant::now();
    let result = action();
    let elapsed_ms = started.elapsed().as_millis();
    let raw = match &result {
        Ok(_) => format!("PASS elapsed_ms={elapsed_ms}\n").into_bytes(),
        Err(error) => format!(
            "FAIL fixed_class={} elapsed_ms={elapsed_ms}\n",
            *error as u8
        )
        .into_bytes(),
    };
    // Capture the actual operation's return class and elapsed time before any
    // caller assertion. Capture-file fsync time is outside operation timing.
    l::write(&root.join(format!("{stage}.result")), &raw)?;
    Ok(result)
}

fn check_fixture_funding(root: &Path, driver: &Driver) -> Result<()> {
    let clock = root.join("clock");
    let now = u64::from_be_bytes(
        l::read(&clock, 8)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)?,
    );
    l::need(now == 100)?;
    for domain in 0..2 {
        for (catalog, endpoint, name, slot) in [
            (
                &driver.sender.services[domain].catalog,
                &driver.sender.services[domain].endpoint,
                ["sa", "sb"][domain],
                domain * 2,
            ),
            (
                &driver.recipient.services[domain].catalog,
                &driver.recipient.services[domain].endpoint,
                ["ra", "rb"][domain],
                domain * 2 + 1,
            ),
        ] {
            l::need(*endpoint == root.join(format!("g{slot}/m.sock")))?;
            let policy = record(root, &format!("funding-{name}"), || {
                l::original_funding_policy(&root.join(name), catalog)
            })?;
            // Authenticate the original full configuration at all four real
            // namespace roots. These are finite logical funding ticks; the
            // independent signed route windows use real wall time.
            l::need(
                policy.capacity == w::Capacity::S18LabV1
                    && policy.new_admission_until == 200
                    && policy.max_funded_until == 1000
                    && policy.drain == 20
                    && policy.stage_lifetime == 40
                    && now < policy.new_admission_until
                    && now
                        .checked_add(policy.stage_lifetime)
                        .is_some_and(|until| until <= policy.new_admission_until)
                    && now
                        .checked_add(80)
                        .is_some_and(|until| until <= policy.max_funded_until)
                    && 80 >= policy.drain
                    && now
                        .checked_add(policy.drain)
                        .is_some_and(|until| until <= policy.max_funded_until),
            )?;
        }
    }
    // Exercise the same full-file reader with an incorrect retained digest.
    // Only this disposable in-memory enrollment projection changes: the real
    // config, signed capabilities and original Driver enrollment stay intact.
    let original = &driver.sender.services[0].catalog;
    let mut digest = *original.config_digest();
    digest[0] ^= 1;
    let wrong = c::Enrollment::new(
        original.pin().clone(),
        *original.namespace(),
        *original.catalog(),
        digest,
        original.max_events(),
        *original.account(),
        *original.policy(),
        original.generation(),
        original.discover().clone(),
        original.read().clone(),
        &Metrics::default(),
    )?;
    let rejected = recorded_outcome(root, "funding-wrong-digest", || {
        l::original_funding_policy(&root.join("sa"), &wrong)
    })?;
    // The full-file binding validator reports a digest mismatch as Invalid.
    l::need(matches!(rejected, Err(Error::Invalid)))?;
    record(root, "funding-original-after-control", || {
        l::original_funding_policy(&root.join("sa"), original)
    })?;
    l::need(l::read(&clock, 8)?.as_slice() == now.to_be_bytes())?;
    l::write(
        &root.join("original-funding"),
        concat!(
            "{\"original_configs\":4,\"digest_mismatch_refused\":true,\"logical_now\":100,",
            "\"minimum_new_admission_until\":200,\"minimum_funded_until\":1000,\"drain_ticks\":20,",
            "\"active_ledger_drain\":\"NOT_CHECKED\",\"receipt_currentness\":\"NOT_CHECKED\"}\n"
        )
        .as_bytes(),
    )
}

fn synthetic(bytes: usize, tag: u8) -> Vec<u8> {
    (0..bytes)
        .map(|index| (index.wrapping_mul(31).wrapping_add(index / 251) as u8) ^ tag)
        .collect()
}

fn synthetic_workload() -> ([[Vec<u8>; 3]; 2], Vec<Vec<u8>>) {
    let delivery = std::array::from_fn(|scope| {
        std::array::from_fn(|slot| synthetic(OBJECT_BYTES, 10 + (scope * 3 + slot) as u8))
    });
    let stream = synthetic(STREAM_BYTES, 41);
    let mut archive = vec![synthetic(CAPSULE_BYTES, 40)];
    archive.extend(stream.chunks(OBJECT_BYTES).map(<[u8]>::to_vec));
    archive.push(synthetic(control_bytes(w::Capacity::S18LabV1) as usize, 42));
    (delivery, archive)
}

fn challenges(root: &Path, name: &str, previous: Option<&[p::Id; 4]>) -> Result<[p::Id; 4]> {
    let fresh = [l::random()?, l::random()?, l::random()?, l::random()?];
    for (index, value) in fresh.iter().enumerate() {
        l::need(
            !fresh[..index].contains(value) && previous.is_none_or(|old| !old.contains(value)),
        )?;
    }
    let raw = fresh.iter().flatten().copied().collect::<Vec<_>>();
    l::write(&root.join(name), &raw)?;
    Ok(fresh)
}

fn ensure_live_authority(configs: &[g::Config], total: Instant) -> Result<()> {
    let wall_now = time()?;
    let remaining = total
        .checked_duration_since(Instant::now())
        .ok_or(Error::Denied)?;
    for config in configs {
        let mut trust = g::routes::Trust::new(config.binding.clone()).map_err(|_| Error::Denied)?;
        let verified = trust
            .verify(&config.manifest, wall_now)
            .map_err(|_| Error::Denied)?;
        let manifest = g::routes::Manifest::parse(
            &verified.accepted_bytes()[..verified.accepted_bytes().len() - 64],
        )
        .map_err(|_| Error::Denied)?;
        l::need(manifest.expires_at.saturating_sub(wall_now) >= remaining.as_secs() + 240)?;
    }
    Ok(())
}

fn fixture(root: &Path, socks: PathBuf, onion: String) -> Result<(Driver, Vec<g::Config>)> {
    let clock = root.join("clock");
    l::write(&clock, &100u64.to_be_bytes())?;
    for name in ["send", "recv", "archive", "g0", "g1", "g2", "g3"] {
        private_dir(&root.join(name))?;
    }
    let network = l::random()?;
    let session = l::random()?;
    let seeds = [Zeroizing::new(l::random()?), Zeroizing::new(l::random()?)];
    let mut originals = Vec::new();
    for (slot, name) in ["sa", "ra", "sb", "rb"].iter().enumerate() {
        originals.push(l::provision_s18_capacity_domain(
            &root.join(name),
            network,
            session,
            &clock,
            &seeds[slot / 2],
            slot % 2 == 1,
            w::Capacity::S18LabV1,
        )?);
    }
    drop(seeds);
    let [sa, ra, sb, rb]: [l::Original; 4] = originals.try_into().map_err(|_| Error::Invalid)?;
    let mut sender_context = [0; 160];
    for part in sender_context.chunks_exact_mut(32) {
        part.copy_from_slice(&l::random()?);
    }
    sender_context[..32].copy_from_slice(&network);
    let mut recipient_context = sender_context;
    recipient_context[128..].copy_from_slice(&l::random()?);
    let metrics = Metrics::default();
    let sender_pair = pair(sender_context, &sa, &sb, &metrics);
    let recipient_pair = pair(recipient_context, &ra, &rb, &metrics);
    let mut sender = coordinator(
        sender_pair,
        [service(sa), service(sb)],
        root.join("send"),
        root.join("unused-owner-original"),
        clock.clone(),
    );
    let mut recipient = RecipientDelivery::from_recovery(
        recipient_pair,
        [
            delivery::DeliveryService::from_original(ra)?,
            delivery::DeliveryService::from_original(rb)?,
        ],
        root.join("recv"),
        clock.clone(),
        true,
    )?;
    for domain in 0..2 {
        sender.services[domain].endpoint = root.join(format!("g{}/m.sock", domain * 2));
        recipient.services[domain].endpoint = root.join(format!("g{}/m.sock", domain * 2 + 1));
    }
    // This descriptor is structurally required by Driver. The only methods
    // selected below are upload_objects, deposit/protect, catalog and evidence;
    // none reads or invokes an owner worker or performs publication.
    let driver = Driver {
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
        domains: [l::random()?, l::random()?],
        children: vec![],
        child_receipt_root: root.to_owned(),
        upload: None,
        draft: None,
        owner_backend: root.join("unused-owner-backend"),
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
    let seed = Zeroizing::new(l::random()?);
    let authority = SigningKey::from_bytes(&seed);
    let mut identity = checked(driver.sender.pair.encode())?;
    identity.extend(checked(driver.recipient.pair.encode())?);
    let binding = g::routes::Binding::new(
        network,
        p::hash(b"CEC-PNDR-S23-NONFINANCIAL-SERVICE-v1\0", &metrics),
        p::hash(&identity, &metrics),
        authority.verifying_key().to_bytes(),
    )
    .map_err(|_| Error::Denied)?;
    let keys = [
        driver.sender.services[0].catalog.pin().public_key(),
        driver.recipient.services[0].catalog.pin().public_key(),
        driver.sender.services[1].catalog.pin().public_key(),
        driver.recipient.services[1].catalog.pin().public_key(),
    ];
    let operations = [
        (g::FAMILY_OBJECT, 2),
        (g::FAMILY_ADMISSION, 1),
        (g::FAMILY_ADMISSION, 2),
        (g::FAMILY_ADMISSION, 3),
        (g::FAMILY_CATALOG, 1),
        (g::FAMILY_CATALOG, 2),
    ]
    .into_iter()
    .map(|(family, op)| g::operation_id(family, op).ok_or(Error::Invalid))
    .collect::<Result<Vec<_>>>()?;
    let routes = (0..4)
        .map(|slot| {
            g::routes::Route::new(
                g::routes::RouteRole::Provider,
                *keys[slot],
                b::PROVIDER_ALIASES[slot].to_owned(),
                onion.clone(),
                81 + slot as u16,
                operations.clone(),
            )
            .map_err(|_| Error::Denied)
        })
        .collect::<Result<Vec<_>>>()?;
    let (start, end) = authority_window(time()?, true)?;
    let manifest = g::routes::Manifest::new(binding.clone(), 1, [0; 32], start, end, routes)
        .map_err(|_| Error::Denied)?;
    let mut signed = manifest.encode().map_err(|_| Error::Invalid)?;
    signed.extend(
        authority
            .sign(&g::routes::signature_message(&signed).map_err(|_| Error::Invalid)?)
            .to_bytes(),
    );
    drop(authority);
    let digest = g::routes::signed_digest(&signed).map_err(|_| Error::Invalid)?;
    let mut configs = Vec::new();
    for slot in 0..4 {
        let config = g::Config {
            policy: g::routes::Policy::PrivateTorV1,
            binding: binding.clone(),
            expected_manifest_digest: digest,
            manifest: signed.clone(),
            service_key: *keys[slot],
            alias: b::PROVIDER_ALIASES[slot].to_owned(),
            socks_socket: socks.clone(),
            listen_socket: root.join(format!("g{slot}/m.sock")),
            capacity: w::Capacity::S18LabV1,
            handshake_timeout: Duration::from_secs(90),
            request_timeout: Duration::from_secs(90),
            service_timeout: Duration::from_secs(TOTAL_SECONDS + 300),
            max_connections: 10000,
        };
        l::write(
            &root.join(format!("gateway-{slot}.config")),
            &config.encode().map_err(|_| Error::Denied)?,
        )?;
        configs.push(config);
    }
    for (domain, names) in [["sa", "ra"], ["sb", "rb"]].iter().enumerate() {
        let mut plan = super::super::TAG.to_vec();
        plan.push(2);
        for path in [root.join(names[0]), root.join(names[1]), clock.clone()] {
            path_blob(&mut plan, &path)?;
        }
        l::write(&root.join(format!("provider-{domain}.plan")), &plan)?;
    }
    Ok((driver, configs))
}

fn archive_upload(driver: &mut Driver, root: &Path, archive: &[Vec<u8>]) -> Result<()> {
    let dir = root.join("archive");
    l::need(
        archive.len() == 25
            && archive[0].len() == CAPSULE_BYTES
            && archive
                .last()
                .is_some_and(|bytes| bytes.len() == control_bytes(w::Capacity::S18LabV1) as usize),
    )?;
    for domain in 0..2 {
        // Same staged-byte limit and ordering as native_publish; the separate
        // control object uses grant2. No native_publish/owner/reconcile call.
        for (batch, chunk) in archive[..archive.len() - 1].chunks(8).enumerate() {
            l::need(chunk.iter().map(Vec::len).sum::<usize>() <= 524288)?;
            let mut members = Vec::new();
            let first = driver.native_upload[domain].members.len();
            for (offset, bytes) in chunk.iter().enumerate() {
                members.push(
                    driver
                        .sender
                        .deposit(&dir, domain, first + offset, 1, bytes)?,
                );
            }
            let reference = driver.sender.protect(&dir, domain, batch, 1, &members)?;
            save_protection(driver, &dir, domain, batch, reference, members)?;
        }
        let control = archive.last().ok_or(Error::Invalid)?;
        let member = driver
            .sender
            .deposit(&dir, domain, archive.len() - 1, 2, control)?;
        let reference =
            driver
                .sender
                .protect(&dir, domain, 127, 2, std::slice::from_ref(&member))?;
        save_protection(driver, &dir, domain, 127, reference, vec![member])?;
    }
    Ok(())
}

fn save_protection(
    driver: &mut Driver,
    dir: &Path,
    domain: usize,
    batch: usize,
    reference: [u8; 64],
    members: Vec<a::Association>,
) -> Result<()> {
    let expected = l::read(
        &dir.join(format!("expected-{domain}-{batch}")),
        a::MAX_PROTECTED,
    )?
    .to_vec();
    let protected = l::read(
        &dir.join(format!("protected-{domain}-{batch}")),
        a::MAX_PROTECTED,
    )?
    .to_vec();
    let upload = &mut driver.native_upload[domain];
    upload.members.extend(members);
    upload.sets.push(reference);
    upload.receipts.push((expected, protected));
    Ok(())
}

fn verify_evidence(
    driver: &Driver,
    raw: &[u8],
    challenge: &[p::Id; 4],
    delivery_objects: &[[Vec<u8>; 3]; 2],
    archive: &[Vec<u8>],
) -> Result<(usize, usize)> {
    verify_read_evidence(
        &driver.sender.pair,
        &driver.evidence_scopes()?,
        driver.sender.now()?,
        raw,
        challenge,
        delivery_objects,
        archive,
        None,
    )
}

fn verify_read_evidence(
    pair: &w::Pair,
    scopes: &[ReadEvidenceScope<'_>; 4],
    logical_now: u64,
    raw: &[u8],
    challenge: &[p::Id; 4],
    delivery_objects: &[[Vec<u8>; 3]; 2],
    archive: &[Vec<u8>],
    expected_heads: Option<&[(u64, p::Id); 4]>,
) -> Result<(usize, usize)> {
    let mut r = l::Cursor::new(raw);
    r.tag(b"PNDRS17CV\x01")?;
    l::need(r.blob(4096)? == checked(pair.encode())?.as_slice())?;
    let mut objects = 0;
    let mut bytes = 0;
    for domain in 0..2 {
        for scope in 0..2usize {
            l::need(r.byte()? as usize == scope)?;
            let index = domain * 2 + scope;
            let read = &scopes[index];
            let catalog = read.catalog;
            let mut expected = Vec::new();
            enrollment(&mut expected, catalog, read.domain)?;
            l::need(r.take(expected.len())? == expected.as_slice())?;
            let query = r.array()?;
            l::need(query == challenge[domain * 2 + scope])?;
            let head = c::Head::verify(r.blob(c::HEAD_LEN)?, catalog, &query, read.metrics)?;
            let events = u16::from_be_bytes(r.array()?) as u64;
            l::need(events == head.count() && events > 0)?;
            let mut retained_events = Vec::new();
            for _ in 0..events {
                retained_events.push(r.blob(c::MAX_EVENT)?.to_vec());
            }
            let prefix = c::Verifier::from_retained_events(
                catalog.clone(),
                head.bytes(),
                query,
                &retained_events,
                read.metrics,
            )
            .map_err(|_| Error::Denied)?;
            if let Some(heads) = expected_heads {
                l::need((head.count(), head.tail()) == heads[index])?;
            }
            let receipts = read.upload.receipts.iter().collect::<Vec<_>>();
            let members = read.upload.members.iter().collect::<Vec<_>>();
            l::need(
                prefix.objects().len() == members.len()
                    && prefix.retained_sets().len() == receipts.len(),
            )?;
            for member in &members {
                l::need(
                    prefix
                        .objects()
                        .iter()
                        .any(|receipt| a::Association::from_receipt(receipt) == **member),
                )?;
            }
            for (_, receipt) in &receipts {
                l::need(
                    prefix
                        .retained_sets()
                        .iter()
                        .any(|saved| saved.bytes() == receipt.as_slice()),
                )?;
            }
            let mut payloads = delivery_objects[scope].iter().collect::<Vec<_>>();
            if scope == 1 {
                payloads.extend(archive.iter());
            }
            l::need(r.byte()? as usize == receipts.len())?;
            for (expected, saved) in receipts {
                l::need(r.blob(a::MAX_PROTECTED)? == expected.as_slice())?;
                let protected = r.blob(a::MAX_PROTECTED)?;
                l::need(protected == saved.as_slice())?;
                a::Protected::verify_saved_body(protected, catalog.pin(), expected, read.metrics)?
                    .current_at(logical_now)?;
            }
            l::need(r.byte()? as usize == members.len() && members.len() == payloads.len())?;
            for (member, expected) in members.into_iter().zip(payloads) {
                l::need(r.take(140)? == encode_association(member).as_slice())?;
                let received = r.blob(OBJECT_BYTES)?;
                l::need(
                    received == expected.as_slice()
                        && member.length as usize == received.len()
                        && member.digest == p::hash(received, read.metrics),
                )?;
                objects += 1;
                bytes += received.len();
            }
        }
    }
    r.end()?;
    Ok((objects, bytes))
}

fn execute(root: &Path, socks: PathBuf, onion: String, total: Instant) -> Result<()> {
    let started = Instant::now();
    let (mut driver, configs) = record(root, "provision", || fixture(root, socks, onion))?;
    record(root, "original-funding", || {
        check_fixture_funding(root, &driver)
    })?;
    l::write(
        &root.join("fixture-ready"),
        b"S23_NONFINANCIAL_SERVICE_READY\n",
    )?;
    phase(root, "before-start", started, || {
        wait_marker(root, "01-start", b"S23_SERVICE_BEGIN\n", total)
    })?;
    ensure_live_authority(&configs, total)?;
    let (delivery_objects, archive) = synthetic_workload();
    let mut upload = vec![6];
    for (scope, objects) in delivery_objects.iter().enumerate() {
        for (slot, bytes) in objects.iter().enumerate() {
            upload.extend([scope as u8, slot as u8]);
            l::blob(&mut upload, bytes)?;
        }
    }
    let mut object_observation = None;
    {
        let _scope = l::s23_request_scope(phase_deadline(total, 900));
        phase(root, "delivery-upload", started, || {
            driver.upload_objects(&upload)
        })?;
        // Authenticate the existing object once before archive traffic. The
        // archive remains inside its unchanged upload900 scope; its elapsed
        // time contributes to the later rollover observation interval.
        if root.as_os_str() == Path::new(l::PRIVATE_S23).join("c23t02/q").as_os_str() {
            let members = &driver.upload.as_ref().ok_or(Error::Invalid)?[3].members;
            l::need(members.len() == 3)?;
            let member = members.first().ok_or(Error::Invalid)?.clone();
            phase(root, "object-get-observation-route", started, || {
                verify_object_get_route_binding(root, &driver, &configs)
            })?;
            {
                let _request_scope = l::s23_request_scope(phase_deadline(total, 600));
                phase(root, "observation-object-get-00", started, || {
                    authenticated_object_get(&driver, &member, &delivery_objects[1][0])
                })?;
            }
            // The baseline is only established after successful authenticated
            // response verification, never from an attempted/failed read.
            object_observation = Some((Instant::now(), member));
        }
        phase(root, "archive-upload", started, || {
            archive_upload(&mut driver, root, &archive)
        })?;
    }
    if let Some((observed, member)) = object_observation {
        l::need(
            driver.upload.as_ref().ok_or(Error::Invalid)?[3]
                .members
                .first()
                == Some(&member),
        )?;
        // The same Association survives the archive mutation. Follow-up reads
        // use their existing600 scopes under the unchanged overall deadline.
        full_object_get_observation(
            root,
            &driver,
            &member,
            &delivery_objects[1][0],
            total,
            started,
            observed,
        )?;
    }
    let before_challenges = challenges(root, "challenges-before", None)?;
    let before = {
        let _scope = l::s23_request_scope(phase_deadline(total, 600));
        phase(root, "evidence-before", started, || {
            driver.evidence(Some(&before_challenges))
        })?
    };
    l::write(&root.join("evidence-before"), &before)?;
    let (objects, bytes) = record(root, "verify-before", || {
        verify_evidence(
            &driver,
            &before,
            &before_challenges,
            &delivery_objects,
            &archive,
        )
    })?;
    l::need(objects == 62 && bytes == 3_919_936)?;
    l::write(
        &root.join("02-upload-complete"),
        b"S23_SERVICE_UPLOAD_AND_CHALLENGE_PASS\n",
    )?;
    wait_marker(root, "03-tor-down", b"S23_SERVICE_TOR_DOWN\n", total)?;
    {
        let _scope = l::s23_request_scope(phase_deadline(total, 900));
        for domain in 0..2 {
            for scope in 0..2 {
                let outcome = recorded_outcome(root, &format!("outage-{domain}-{scope}"), || {
                    if scope == 0 {
                        driver.recipient.catalog(domain)
                    } else {
                        driver.sender.catalog(domain)
                    }
                })?;
                l::need(outcome.is_err())?;
            }
        }
    }
    l::write(
        &root.join("04-outage-observed"),
        b"S23_SERVICE_FOUR_NAMESPACES_REFUSED\n",
    )?;
    wait_marker(root, "05-tor-up", b"S23_SERVICE_TOR_UP\n", total)?;
    ensure_live_authority(&configs, total)?;
    let after_challenges = challenges(root, "challenges-after", Some(&before_challenges))?;
    let after = {
        let _scope = l::s23_request_scope(phase_deadline(total, 600));
        record(root, "evidence-after", || {
            driver.evidence(Some(&after_challenges))
        })?
    };
    l::write(&root.join("evidence-after"), &after)?;
    let after_counts = record(root, "verify-after", || {
        verify_evidence(
            &driver,
            &after,
            &after_challenges,
            &delivery_objects,
            &archive,
        )
    })?;
    l::need(
        after_counts == (objects, bytes)
            && driver.publication_serial == 0
            && driver.children.is_empty()
            && driver.draft.is_none()
            && driver.native_copies.is_empty(),
    )?;
    let result = format!(
        concat!(
            "{{\"schema\":\"{}\",\"status\":\"PASS\",",
            "\"provider_domains\":2,\"namespaces\":4,\"source_archive_bound_bytes\":{},",
            "\"synthetic_stream_bytes\":{},\"stream_chunks\":23,\"capsule_bytes\":{},",
            "\"control_bytes\":61129,\"archive_objects_per_domain\":25,",
            "\"objects_per_evidence\":{},\"bytes_per_evidence\":{},",
            "\"ordered_readback_before\":true,\"ordered_readback_after\":true,",
            "\"fresh_challenges_before\":4,\"fresh_challenges_after\":4,",
            "\"original_funding_configs_checked\":4,\"original_funding_wrong_digest_refused\":true,",
            "\"outage_refused_namespaces\":4,\"financial_initializations\":0,",
            "\"native_publications\":0,\"owner_worker_invocations\":0,",
            "\"synthetic_transport_payloads\":true,\"archive_codec_qualification\":false}}\n"
        ),
        RESULT_SCHEMA, SOURCE_ARCHIVE_BOUND, STREAM_BYTES, CAPSULE_BYTES, objects, bytes
    );
    l::write(&root.join("result.json"), result.as_bytes())?;
    l::write(
        &root.join("06-complete"),
        b"S23_NONFINANCIAL_SERVICE_PASS\n",
    )?;
    println!("S23_SERVICE_WORKLOAD PASS");
    Ok(())
}

// Root selection is lexical and exact: no aliases, descendants, dot segments,
// sibling SOCKS sockets or retained-context paths select the fresh fixture.
fn fresh_transport_scope(root: &Path, socks: &Path, name: &str) -> bool {
    let base = Path::new(l::PRIVATE_S23).join(name);
    root.as_os_str() == base.join("q").as_os_str()
        && socks.as_os_str() == base.join("t/client/socks").as_os_str()
}

fn object_get_reproduction_scope(root: &Path, socks: &Path) -> bool {
    fresh_transport_scope(root, socks, "c23t01")
}

fn closure_service_scope(root: &Path, socks: &Path) -> bool {
    root == Path::new(l::PRIVATE_S23).join("rescue-01/q")
        || (["c23l01/q", "c23l01/q2", "c23l01/q3", "c23l01/q4"]
            .iter()
            .any(|name| root == Path::new(l::PRIVATE_S23).join(name))
            && socks == Path::new(l::PRIVATE_S23).join("c23l01/t/client/socks"))
        || fresh_transport_scope(root, socks, "c23t02")
        || object_get_reproduction_scope(root, socks)
}

fn authenticated_object_get(
    driver: &Driver,
    member: &a::Association,
    expected: &[u8],
) -> Result<()> {
    // Launch06's fixed failing role: second-provider sender, gateway slot2,
    // onion virtual port83. Each exchange invokes the unchanged connector,
    // which chooses fresh SOCKS-auth isolation for every application request.
    let service = &driver.sender.services[1];
    let query = l::random()?;
    let raw = l::exchange(
        &service.endpoint,
        &p::request(2, service.catalog.read(), query, member.object, &[])?,
        p::MAX_RESPONSE + 4,
    )?;
    let (receipt, bytes) = p::verify_get(
        &raw,
        &query,
        service.catalog.namespace(),
        &member.object,
        service.catalog.pin(),
        &driver.sender.m,
    )?;
    receipt.verify_bytes(&bytes, &driver.sender.m)?;
    l::need(
        a::Association::from_receipt(&receipt) == *member
            && bytes == expected
            && member.length as usize == bytes.len()
            && member.digest == p::hash(&bytes, &driver.sender.m),
    )
}

fn verify_object_get_route_binding(
    root: &Path,
    driver: &Driver,
    configs: &[g::Config],
) -> Result<()> {
    let retained_config = l::read(&root.join("gateway-2.config"), 65536)?;
    l::need(
        retained_config.as_slice() == configs[2].encode().map_err(|_| Error::Denied)?.as_slice(),
    )?;
    let selected = g::Config::decode(&retained_config).map_err(|_| Error::Denied)?;
    let trust = g::routes::Trust::from_retained(selected.binding.clone(), &selected.manifest)
        .map_err(|_| Error::Denied)?;
    let signed = trust.retained_bytes().ok_or(Error::Denied)?;
    let manifest =
        g::routes::Manifest::parse(&signed[..signed.len() - 64]).map_err(|_| Error::Denied)?;
    let route = manifest
        .routes
        .iter()
        .find(|route| {
            route.role == g::routes::RouteRole::Provider
                && route.service_key == selected.service_key
                && route.alias == selected.alias
        })
        .ok_or(Error::Denied)?;
    l::need(
        route.port == 83
            && route
                .operations
                .contains(&g::operation_id(g::FAMILY_OBJECT, 2).ok_or(Error::Invalid)?),
    )?;
    l::need(
        driver.sender.services[1].endpoint == configs[2].listen_socket
            && configs[2].service_key == *driver.sender.services[1].catalog.pin().public_key()
            && configs[2].alias == b::PROVIDER_ALIASES[2],
    )
}

fn full_object_get_observation(
    root: &Path,
    driver: &Driver,
    member: &a::Association,
    expected: &[u8],
    total: Instant,
    started: Instant,
    observed: Instant,
) -> Result<()> {
    let deadline = l::s23_scoped_deadline(total);
    // One verified read preceded the archive. Count it once, then retain the
    // same object through every fresh isolated follow-up request.
    let mut reads = 1u64;
    let outcome = phase(root, "object-get-observation", started, || {
        loop {
            let stage = format!("observation-object-get-{reads:02}");
            {
                // The upload900 scope has ended. Each read retains its
                // existing600 scope, trimmed by the unchanged total deadline.
                let _scope = l::s23_request_scope(phase_deadline(deadline, 600));
                phase(root, &stage, started, || {
                    authenticated_object_get(driver, member, expected)
                })?;
            }
            reads += 1;
            if observed.elapsed() >= Duration::from_secs(FULL_OBSERVATION_SECONDS) {
                return Ok(());
            }
            let next = Instant::now() + Duration::from_secs(REPRO_INTERVAL_SECONDS);
            while Instant::now() < next {
                l::need(!STOP.load(Ordering::SeqCst) && Instant::now() < deadline)?;
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    });
    // Preserve the actual failed operation before controller cleanup. A FAIL
    // file never awards the full launcher gate or starts challenged evidence.
    let (status, fixed_class) = match &outcome {
        Ok(()) => ("PASS", "null".to_owned()),
        Err(error) => ("FAIL", (*error as u8).to_string()),
    };
    let result = format!(
        concat!(
            "{{\"schema\":\"{}\",\"status\":\"{}\",\"fixed_class\":{},",
            "\"provider_domain\":1,\"gateway_slot\":2,\"virtual_port\":83,",
            "\"fixed_route_binding_verified\":{},\"source\":\"existing-delivery-object\",",
            "\"synthetic_object_bytes\":{},\"additional_uploads\":0,\"upload_replays\":0,\"failed_read_retries\":0,",
            "\"authenticated_reads\":{},\"read_observation_ms\":{},\"elapsed_ms\":{},",
            "\"read_interval_seconds\":{},\"minimum_observation_seconds\":{},",
            "\"initial_authenticated_reads\":1,\"archive_workload_in_interval\":true,",
            "\"read_interval_applies_to\":\"post-archive-followup-reads\",",
            "\"response_equality\":{},\"receipt_signature_verified\":{},\"digest_verified\":{}}}\n"
        ),
        OBSERVATION_SCHEMA,
        status,
        fixed_class,
        true,
        expected.len(),
        reads,
        observed.elapsed().as_millis(),
        started.elapsed().as_millis(),
        REPRO_INTERVAL_SECONDS,
        FULL_OBSERVATION_SECONDS,
        outcome.is_ok(),
        outcome.is_ok(),
        outcome.is_ok()
    );
    l::write(&root.join("object-get-observation.json"), result.as_bytes())?;
    outcome
}

fn execute_object_get_reproduction(
    root: &Path,
    socks: PathBuf,
    onion: String,
    total: Instant,
) -> Result<()> {
    let started = Instant::now();
    let (driver, configs) = record(root, "provision", || fixture(root, socks, onion))?;
    verify_object_get_route_binding(root, &driver, &configs)?;
    l::write(
        &root.join("fixture-ready"),
        b"S23_NONFINANCIAL_SERVICE_READY\n",
    )?;
    phase(root, "before-start", started, || {
        wait_marker(root, "01-start", b"S23_SERVICE_BEGIN\n", total)
    })?;
    ensure_live_authority(&configs, total)?;
    let payload = synthetic(OBJECT_BYTES, 73);
    let dir = root.join("archive");
    // Exactly one reserve/materialize/protect sequence. Later iterations only
    // read this same object; errors stop immediately and never replay writes.
    let member = {
        let _scope = l::s23_request_scope(phase_deadline(total, 900));
        let member = phase(root, "object-deposit", started, || {
            driver.sender.deposit(&dir, 1, 0, 1, &payload)
        })?;
        phase(root, "object-protect", started, || {
            driver
                .sender
                .protect(&dir, 1, 0, 1, std::slice::from_ref(&member))
        })?;
        member
    };
    l::write(
        &root.join("object-ready"),
        b"S23_NONFINANCIAL_OBJECT_READY\n",
    )?;
    let read_started = Instant::now();
    let mut reads = 0u64;
    loop {
        let stage = format!("object-get-{reads:02}");
        {
            let _scope = l::s23_request_scope(phase_deadline(total, 600));
            phase(root, &stage, started, || {
                authenticated_object_get(&driver, &member, &payload)
            })?;
        }
        reads += 1;
        if read_started.elapsed() >= Duration::from_secs(REPRO_DURATION_SECONDS) {
            break;
        }
        // Fixed observation pacing, bounded by the original controller deadline.
        // There is no outer retry of a failed operation, upload or protection.
        let next = Instant::now() + Duration::from_secs(REPRO_INTERVAL_SECONDS);
        while Instant::now() < next {
            l::need(!STOP.load(Ordering::SeqCst) && Instant::now() < total)?;
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    l::need(
        driver.publication_serial == 0
            && driver.children.is_empty()
            && driver.draft.is_none()
            && driver.native_copies.is_empty(),
    )?;
    let result = format!(
        concat!(
            "{{\"schema\":\"{}\",\"status\":\"PASS\",",
            "\"provider_domain\":1,\"gateway_slot\":2,\"virtual_port\":83,",
            "\"fixed_route_binding_verified\":true,",
            "\"synthetic_objects_uploaded\":1,\"synthetic_object_bytes\":{},",
            "\"authenticated_reads\":{},\"read_observation_ms\":{},\"elapsed_ms\":{},",
            "\"read_interval_seconds\":{},\"minimum_observation_seconds\":{},",
            "\"response_equality\":true,\"receipt_signature_verified\":true,\"digest_verified\":true,",
            "\"failed_read_retries\":0,\"upload_replays\":0,",
            "\"financial_initializations\":0,\"native_publications\":0,\"owner_worker_invocations\":0}}\n"
        ),
        REPRO_SCHEMA,
        OBJECT_BYTES,
        reads,
        read_started.elapsed().as_millis(),
        started.elapsed().as_millis(),
        REPRO_INTERVAL_SECONDS,
        REPRO_DURATION_SECONDS,
    );
    l::write(&root.join("result.json"), result.as_bytes())?;
    l::write(
        &root.join("06-complete"),
        b"S23_NONFINANCIAL_OBJECT_GET_PASS\n",
    )?;
    println!("S23_OBJECT_GET_REPRODUCTION PASS");
    Ok(())
}

#[cfg(test)]
mod closure_scope_tests {
    use super::*;
    #[test]
    fn fresh_service_scope_requires_exact_root_and_socket() {
        let base = Path::new(l::PRIVATE_S23).join("c23l01");
        let root = base.join("q");
        let socks = base.join("t/client/socks");
        assert!(closure_service_scope(&root, &socks));
        assert!(closure_service_scope(&base.join("q2"), &socks));
        assert!(closure_service_scope(&base.join("q3"), &socks));
        assert!(closure_service_scope(&base.join("q4"), &socks));
        for bad in [base.join("q5"), root.join("nested"), root.join("../q")] {
            assert!(!closure_service_scope(&bad, &socks));
        }
        assert!(!closure_service_scope(
            &root,
            &base.join("other/client/socks")
        ));
        assert!(!closure_service_scope(&root, &socks.join("../socks")));
    }
    #[test]
    fn transport_reproduction_and_full_scope_are_exact_and_distinct() {
        for name in ["c23t01", "c23t02"] {
            let base = Path::new(l::PRIVATE_S23).join(name);
            let root = base.join("q");
            let socks = base.join("t/client/socks");
            assert!(closure_service_scope(&root, &socks));
            assert_eq!(
                object_get_reproduction_scope(&root, &socks),
                name == "c23t01"
            );
            for bad in [
                base.join("q2"),
                root.join("nested"),
                root.join("../q"),
                root.join("."),
                base.join("other/q"),
            ] {
                assert!(!closure_service_scope(&bad, &socks));
            }
            for bad in [
                base.join("other/client/socks"),
                socks.join("../socks"),
                socks.join("."),
                Path::new(l::PRIVATE_S23).join(if name == "c23t01" {
                    "c23t02/t/client/socks"
                } else {
                    "c23t01/t/client/socks"
                }),
            ] {
                assert!(!closure_service_scope(&root, &bad));
            }
        }
        let unknown = Path::new(l::PRIVATE_S23).join("c23t03");
        assert!(!closure_service_scope(
            &unknown.join("q"),
            &unknown.join("t/client/socks")
        ));
    }
}

/// Wire input following PNDRS23D1 role15: exact q root, SOCKS socket, onion,
/// then the controller's remaining total milliseconds (u32BE, at most3000000).
/// Existing q content is never reopened, overwritten or treated as a fresh run.
pub(super) fn run(r: &mut l::Cursor<'_>) -> Result<()> {
    let root = r.path()?;
    let socks = r.path()?;
    let onion = std::str::from_utf8(r.blob(62)?)
        .map_err(|_| Error::Invalid)?
        .to_owned();
    let remaining_millis = u32::from_be_bytes(r.array()?);
    r.end()?;
    l::need(
        closure_service_scope(&root, &socks)
            && (1..=TOTAL_SECONDS * 1000).contains(&u64::from(remaining_millis)),
    )?;
    pndr_mailbox::private_root(&root)?;
    l::need(
        std::fs::read_dir(&root)
            .map_err(|_| Error::StorageUnavailable)?
            .next()
            .is_none()
            && socks.file_name().is_some_and(|name| name == "socks")
            && socks
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|name| name == "client"),
    )?;
    g::routes::validate_onion(&onion).map_err(|_| Error::Denied)?;
    let execute_selected = if object_get_reproduction_scope(&root, &socks) {
        execute_object_get_reproduction
    } else {
        execute
    };
    let result = execute_selected(
        &root,
        socks,
        onion,
        Instant::now() + Duration::from_millis(u64::from(remaining_millis)),
    );
    if let Err(error) = &result {
        l::write(
            &root.join("failure-class"),
            format!("S23_SERVICE_FAILURE fixed_class={}\n", *error as u8).as_bytes(),
        )?;
    }
    result
}

/// The retained read proof deliberately has no recipient Pair, writer, signer,
/// owner backend or Store. The original fixture did not persist recipient's
/// random original context; read-only completion must not invent a replacement.
struct RetainedRead {
    pair: w::Pair,
    catalogs: [c::Enrollment; 4],
    domains: [p::Id; 4],
    uploads: [Upload; 4],
    configs: [g::Config; 4],
    heads: [(u64, p::Id); 4],
    floors: [c::Floor; 4],
    metrics: Metrics,
    config_hashes: [p::Id; 4],
    gateway_hashes: [p::Id; 4],
}
impl RetainedRead {
    fn scopes(&self) -> [ReadEvidenceScope<'_>; 4] {
        std::array::from_fn(|index| ReadEvidenceScope {
            index,
            endpoint: &self.configs[index].listen_socket,
            catalog: &self.catalogs[index],
            metrics: &self.metrics,
            domain: self.domains[index],
            upload: self.uploads[index].clone(),
        })
    }
}

fn retained_read(
    root: &Path,
    raw: &[u8],
    prior_challenges: &[p::Id; 4],
    socks: &Path,
    onion: &str,
) -> Result<RetainedRead> {
    let metrics = Metrics::default();
    let mut reader = l::Cursor::new(raw);
    reader.tag(b"PNDRS17CV\x01")?;
    let pair = checked(w::Pair::parse_for_capacity(
        reader.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    let mut catalogs = Vec::new();
    let mut domains = Vec::new();
    let mut uploads = Vec::new();
    let mut configs = Vec::new();
    let mut heads = Vec::new();
    let mut floors = Vec::new();
    let mut config_hashes = Vec::new();
    let mut gateway_hashes = Vec::new();
    for index in 0..4 {
        l::need(reader.byte()? as usize == index % 2)?;
        let projection = reader.take(32 * 9 + 8)?;
        let catalog =
            l::retained_s23_catalog(&root.join(["ra", "sa", "rb", "sb"][index]), projection)?;
        l::need(
            catalog.pin().network().as_slice() == &pair.original[..32]
                && catalog.pin().public_key() == &pair.domains[index / 2].key
                && catalog.pin().service() == &pair.domains[index / 2].service,
        )?;
        let domain: p::Id = projection[96..128].try_into().map_err(|_| Error::Invalid)?;
        let query = reader.array()?;
        l::need(query == prior_challenges[index] && !prior_challenges[..index].contains(&query))?;
        let head_raw = reader.blob(c::HEAD_LEN)?;
        let head = c::Head::verify(head_raw, &catalog, &query, &metrics)?;
        let count = u16::from_be_bytes(reader.array()?) as usize;
        l::need(count as u64 == head.count() && count <= 256)?;
        let mut events = Vec::new();
        for _ in 0..count {
            events.push(reader.blob(c::MAX_EVENT)?.to_vec());
        }
        let prefix =
            c::Verifier::from_retained_events(catalog.clone(), head_raw, query, &events, &metrics)
                .map_err(|_| Error::Denied)?;
        let mut upload = Upload {
            members: vec![],
            sets: vec![],
            receipts: vec![],
        };
        let receipt_count = reader.byte()? as usize;
        l::need(receipt_count == if index % 2 == 0 { 1 } else { 5 })?;
        for _ in 0..receipt_count {
            let expected = reader.blob(a::MAX_PROTECTED)?.to_vec();
            let raw = reader.blob(a::MAX_PROTECTED)?.to_vec();
            let protected =
                a::Protected::verify_saved_body(&raw, catalog.pin(), &expected, &metrics)?;
            protected.current_at(100)?;
            l::need(
                prefix
                    .retained_sets()
                    .iter()
                    .any(|saved| saved.bytes() == raw.as_slice()),
            )?;
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&protected.fields().original_grant);
            reference[32..].copy_from_slice(&protected.fields().original_request);
            l::need(!upload.sets.contains(&reference))?;
            upload.sets.push(reference);
            upload.receipts.push((expected, raw));
        }
        let members = reader.byte()? as usize;
        l::need(
            members == if index % 2 == 0 { 3 } else { 28 }
                && prefix.objects().len() == members
                && prefix.retained_sets().len() == receipt_count,
        )?;
        for _ in 0..members {
            let member = decode_association(&reader.array::<140>()?)?;
            let bytes = reader.blob(OBJECT_BYTES)?;
            l::need(
                !upload.members.iter().any(|old| old.object == member.object)
                    && member.length as usize == bytes.len()
                    && member.digest == p::hash(bytes, &metrics)
                    && prefix
                        .objects()
                        .iter()
                        .any(|receipt| a::Association::from_receipt(receipt) == member),
            )?;
            upload.members.push(member);
        }
        let gateway_slot = [1, 0, 3, 2][index];
        let config_raw = retained_evidence_file(
            &root.join(format!("gateway-{gateway_slot}.config")),
            b::MAX_CONFIG,
            None,
        )?;
        let config = g::Config::decode(&config_raw).map_err(|_| Error::Denied)?;
        l::need(
            config.listen_socket == root.join(format!("g{gateway_slot}/m.sock"))
                && config.socks_socket == socks
                && config.alias == b::PROVIDER_ALIASES[gateway_slot]
                && config.service_key == *catalog.pin().public_key()
                && config.binding.network == *catalog.pin().network()
                && config.capacity == w::Capacity::S18LabV1,
        )?;
        let manifest = g::routes::Manifest::parse(&config.manifest[..config.manifest.len() - 64])
            .map_err(|_| Error::Denied)?;
        l::need(manifest.routes.iter().any(|route| {
            route.alias == config.alias
                && route.service_key == config.service_key
                && route.onion == onion
                && route.port == 81 + gateway_slot as u16
        }))?;
        if let Some(first) = configs.first() {
            let first: &g::Config = first;
            l::need(
                config.binding == first.binding
                    && config.manifest == first.manifest
                    && config.expected_manifest_digest == first.expected_manifest_digest,
            )?;
        }
        config_hashes.push(*catalog.config_digest());
        gateway_hashes.push(p::hash(&config_raw, &metrics));
        heads.push((head.count(), head.tail()));
        floors.push(c::Floor::independently_retained(head.count(), head.tail()));
        catalogs.push(catalog);
        domains.push(domain);
        uploads.push(upload);
        configs.push(config);
    }
    reader.end()?;
    l::need(domains[0] == domains[1] && domains[2] == domains[3] && domains[0] != domains[2])?;
    Ok(RetainedRead {
        pair,
        catalogs: catalogs.try_into().map_err(|_| Error::Invalid)?,
        domains: domains.try_into().map_err(|_| Error::Invalid)?,
        uploads: uploads.try_into().map_err(|_| Error::Invalid)?,
        configs: configs.try_into().map_err(|_| Error::Invalid)?,
        heads: heads.try_into().map_err(|_| Error::Invalid)?,
        floors: floors.try_into().map_err(|_| Error::Invalid)?,
        metrics,
        config_hashes: config_hashes.try_into().map_err(|_| Error::Invalid)?,
        gateway_hashes: gateway_hashes.try_into().map_err(|_| Error::Invalid)?,
    })
}

fn retained_outage(raw: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(raw).map_err(|_| Error::Invalid)?;
    let fields = text
        .strip_suffix('\n')
        .ok_or(Error::Invalid)?
        .split(' ')
        .collect::<Vec<_>>();
    l::need(fields.len() == 3 && fields[0] == "FAIL")?;
    let class = fields[1]
        .strip_prefix("fixed_class=")
        .ok_or(Error::Invalid)?
        .parse::<u8>()
        .map_err(|_| Error::Invalid)?;
    fields[2]
        .strip_prefix("elapsed_ms=")
        .ok_or(Error::Invalid)?
        .parse::<u64>()
        .map_err(|_| Error::Invalid)?;
    l::need(Error::from_byte(class).is_some())
}

/// Additive role16: retained q, fresh fixed output, original SOCKS/onion and a
/// remaining request budget. This graph contains only catalog/page/object reads.
pub(super) fn readback(r: &mut l::Cursor<'_>) -> Result<()> {
    let root = r.path()?;
    let output = r.path()?;
    let socks = r.path()?;
    let onion = std::str::from_utf8(r.blob(62)?)
        .map_err(|_| Error::Invalid)?
        .to_owned();
    let remaining_ms = u32::from_be_bytes(r.array()?);
    r.end()?;
    l::need(
        root == Path::new(l::PRIVATE_S23).join("rescue-01/q")
            && output == Path::new(l::PRIVATE_S23).join("rescue-01/q-readback-01")
            && (1..=600000).contains(&remaining_ms),
    )?;
    pndr_mailbox::private_root(&root)?;
    pndr_mailbox::private_root(&output)?;
    l::need(
        std::fs::read_dir(&output)
            .map_err(|_| Error::StorageUnavailable)?
            .next()
            .is_none(),
    )?;
    g::routes::validate_onion(&onion).map_err(|_| Error::Denied)?;
    let deadline = Instant::now() + Duration::from_millis(u64::from(remaining_ms));
    let logical_raw = retained_evidence_file(&root.join("clock"), 8, None)?;
    l::need(logical_raw.as_slice() == 100u64.to_be_bytes())?;
    l::need(
        retained_evidence_file(&root.join("02-upload-complete"), 128, None)?.as_slice()
            == b"S23_SERVICE_UPLOAD_AND_CHALLENGE_PASS\n"
            && retained_evidence_file(&root.join("04-outage-observed"), 128, None)?.as_slice()
                == b"S23_SERVICE_FOUR_NAMESPACES_REFUSED\n",
    )?;
    for domain in 0..2 {
        for scope in 0..2 {
            retained_outage(&retained_evidence_file(
                &root.join(format!("outage-{domain}-{scope}.result")),
                128,
                None,
            )?)?;
        }
    }
    let before = retained_evidence_file(&root.join("evidence-before"), 16 * 1024 * 1024, None)?;
    let before_challenge_raw = retained_evidence_file(&root.join("challenges-before"), 128, None)?;
    let mut challenge_reader = l::Cursor::new(&before_challenge_raw);
    let before_challenges = [
        challenge_reader.array()?,
        challenge_reader.array()?,
        challenge_reader.array()?,
        challenge_reader.array()?,
    ];
    challenge_reader.end()?;
    let retained = record(&output, "retained-inspection", || {
        retained_read(&root, &before, &before_challenges, &socks, &onion)
    })?;
    let (delivery, archive) = synthetic_workload();
    let prior_counts = record(&output, "verify-before", || {
        verify_read_evidence(
            &retained.pair,
            &retained.scopes(),
            100,
            &before,
            &before_challenges,
            &delivery,
            &archive,
            Some(&retained.heads),
        )
    })?;
    l::need(prior_counts == (62, 3_919_936))?;
    ensure_live_authority(&retained.configs, deadline)?;
    let fresh = challenges(&output, "challenges-recovered", Some(&before_challenges))?;
    l::need(!STOP.load(Ordering::SeqCst) && Instant::now() < deadline)?;
    let recovered = {
        let _scope = l::s23_request_scope(deadline);
        record(&output, "evidence-recovered", || {
            read_evidence(
                &retained.pair,
                &retained.scopes(),
                Some(&fresh),
                Some(&retained.floors),
                || Ok(100),
            )
        })?
    };
    l::write(&output.join("evidence-recovered"), &recovered)?;
    let counts = record(&output, "verify-recovered", || {
        verify_read_evidence(
            &retained.pair,
            &retained.scopes(),
            100,
            &recovered,
            &fresh,
            &delivery,
            &archive,
            Some(&retained.heads),
        )
    })?;
    l::need(
        counts == prior_counts
            && retained_evidence_file(&root.join("clock"), 8, None)?.as_slice()
                == logical_raw.as_slice()
            && retained_evidence_file(&root.join("evidence-before"), 16 * 1024 * 1024, None)?
                .as_slice()
                == before.as_slice()
            && retained_evidence_file(&root.join("challenges-before"), 128, None)?.as_slice()
                == before_challenge_raw.as_slice(),
    )?;
    for (index, name) in ["ra", "sa", "rb", "sb"].iter().enumerate() {
        l::need(
            p::hash(
                &retained_evidence_file(&root.join(name).join("config"), 16384, None)?,
                &retained.metrics,
            ) == retained.config_hashes[index]
                && p::hash(
                    &retained_evidence_file(
                        &root.join(format!("gateway-{}.config", [1, 0, 3, 2][index])),
                        8192,
                        None,
                    )?,
                    &retained.metrics,
                ) == retained.gateway_hashes[index],
        )?;
    }
    l::need(!STOP.load(Ordering::SeqCst) && Instant::now() < deadline)?;
    let hashes = |ids: &[p::Id; 4]| {
        [1, 0, 3, 2]
            .iter()
            .map(|index| format!("\"{}\"", hex_id(&ids[*index])))
            .collect::<Vec<_>>()
            .join(",")
    };
    let result = format!(
        concat!(
            "{{\"schema\":\"cec-pndr-s23-retained-service-readback-v1\",\"status\":\"PASS\",",
            "\"provider_domains\":2,\"namespaces\":4,\"objects_read\":62,\"bytes_read\":3919936,\"fresh_challenges\":4,",
            "\"retained_before_verified\":true,\"catalog_floor_preserved\":true,\"original_order_preserved\":true,",
            "\"application_mutations\":0,\"financial_initializations\":0,\"native_publications\":0,\"owner_worker_invocations\":0,",
            "\"retained_before_evidence_sha256\":\"{}\",\"retained_before_challenges_sha256\":\"{}\",",
            "\"gateway_config_sha256\":[{}],\"namespace_config_sha256\":[{}]}}\n"
        ),
        hex_id(&p::hash(&before, &retained.metrics)),
        hex_id(&p::hash(&before_challenge_raw, &retained.metrics)),
        hashes(&retained.gateway_hashes),
        hashes(&retained.config_hashes)
    );
    l::write(&output.join("result.json"), result.as_bytes())?;
    l::need(!STOP.load(Ordering::SeqCst) && Instant::now() < deadline)?;
    l::write(
        &output.join("complete"),
        b"S23_RETAINED_SERVICE_READBACK_PASS\n",
    )?;
    println!("S23_RETAINED_SERVICE_READBACK PASS");
    Ok(())
}
