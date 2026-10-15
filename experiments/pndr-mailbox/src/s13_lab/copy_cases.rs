//! Actual encrypted-closure movement and independently reopened crash cuts.
use super::*;
use pndr_mailbox::{
    admission as a,
    migration::wire as w,
    migration_client::{self as mc, Client},
    protocol as p,
};
use std::os::unix::{fs::DirBuilderExt, net::UnixListener};
fn checked<T>(value: w::Result<T>) -> Result<T> {
    value.map_err(|_| Error::Denied)
}
fn maximum() -> w::Counts {
    m::finite_import_maximum()
}
fn record(work: &Path, intent: &w::MigrationIntent, reservation: &w::Record) -> Result<()> {
    let mut bytes = b"PNDRS13-EXACT-COPY-INTENT\x01".to_vec();
    let raw = checked(intent.encode())?;
    bytes.extend((raw.len() as u32).to_be_bytes());
    bytes.extend(raw);
    bytes.extend(reservation.bytes());
    write(&work.join("copy-intent"), &bytes)
}
fn audit(client: &Client) -> Result<m::Audit13> {
    m::Audit13::parse(&client.call(m::AUDIT, &[])?)
}
fn reserve(runtime: &mut Runtime) -> Result<(w::AnchorProof, w::MigrationIntent, w::Record)> {
    let proof = runtime.current_proof()?;
    let arrangement = proof
        .epochs
        .iter()
        .rev()
        .find_map(|epoch| epoch.transition.as_ref())
        .map(|t| t.intent.new.clone())
        .unwrap_or(checked(w::Arrangement::genesis(
            &runtime.fixture.enrollment,
        ))?);
    need(arrangement.slots == [0, 1])?;
    let intent = w::MigrationIntent {
        enrollment: checked(runtime.fixture.enrollment.identity())?,
        request: l::random()?,
        old: arrangement.clone(),
        new: checked(arrangement.successor(&runtime.fixture.enrollment, [1, 2]))?,
        survivor: 1,
        target: 2,
        retention_until: runtime.fixture.enrollment.retention_until,
    };
    let reservation = runtime.maintenance_clients()[2].reserve(&intent, maximum(), &proof)?;
    record(&runtime.work, &intent, &reservation)?;
    Ok((proof, intent, reservation))
}
fn complete(
    runtime: &Runtime,
    proof: &w::AnchorProof,
    intent: &w::MigrationIntent,
    reservation: &w::Record,
) -> Result<mc::Transition> {
    mc::complete(
        &runtime.fixture.enrollment,
        proof,
        &runtime.maintenance_clients(),
        intent,
        reservation,
        &mut |_, _, _| Ok(()),
    )
}
pub(super) fn readback(runtime: &Runtime, transition: &mc::Transition) -> Result<u64> {
    let last = transition
        .proof
        .epochs
        .iter()
        .find_map(|epoch| epoch.transition.as_ref())
        .ok_or(Error::Invalid)?;
    let target = transition.selected_slot as usize;
    let domain = &runtime.fixture.domains[target];
    let client = &runtime.discovery_clients()[target];
    let mut read = 0;
    for mapping in &last.translation.entries {
        need(mapping.target_slot as usize == target && mapping.source != mapping.destination)?;
        let destination_object: p::Id = mapping.destination[170..202]
            .try_into()
            .map_err(|_| Error::Invalid)?;
        let query = l::random()?;
        let request = p::request(2, domain.catalog.read(), query, destination_object, &[])?;
        let raw = client.exchange(&request)?;
        let (destination, ciphertext) = p::verify_get(
            &raw,
            &query,
            domain.catalog.namespace(),
            &destination_object,
            domain.catalog.pin(),
            &Metrics::default(),
        )?;
        need(destination.bytes() == mapping.destination.as_slice())?;
        let source = &runtime.fixture.domains[mapping.source_slot as usize];
        let source_object = mapping.source[170..202]
            .try_into()
            .map_err(|_| Error::Invalid)?;
        let receipt = p::Receipt::verify(
            &mapping.source,
            source.catalog.pin(),
            source.catalog.namespace(),
            &source_object,
            &Metrics::default(),
        )?;
        receipt.verify_bytes(&ciphertext, &Metrics::default())?;
        read += 1;
    }
    need(read > 0)?;
    Ok(read)
}
fn report(
    layer: &'static str,
    before: u64,
    controls: u64,
    refusals: u64,
    interruptions: u64,
) -> Observation {
    Observation {
        scope: "I",
        status: "PASS",
        refusal_layer: layer,
        positive_controls: Some(controls),
        intended_refusals: Some(refusals),
        service_calls: mc::exchange_count().checked_sub(before),
        child_interruptions: Some(interruptions),
        native_mutations: Some(0),
        native_reopens: Some(0),
    }
}
fn all_kinds(transition: &mc::Transition) -> Result<()> {
    let inventory = &transition.package.inventory;
    for kind in [
        w::OBJECT,
        w::CATALOG,
        w::PROTECTION,
        w::MANIFEST,
        w::PUBLICATION,
        w::CONTROL,
    ] {
        need(inventory.items.iter().any(|entry| entry.kind == kind))?;
    }
    let e = &transition.proof.enrollment;
    checked(inventory.verify(e))?;
    // Original-signed aliases remain original bytes even when both original
    // services used distinct object IDs for the exact same ciphertext.
    let translation = &transition.proof.epochs[0]
        .transition
        .as_ref()
        .ok_or(Error::Invalid)?
        .translation;
    checked(translation.verify(e, &transition.package.intent, &transition.package.inventory))?;
    Ok(())
}
fn packed_data(actor: &actor::Actor) -> Result<(Vec<u8>, Vec<u8>)> {
    let raw = actor.call(13, &[])?;
    let mut cursor = Cursor { raw: &raw, at: 0 };
    cursor.tag(b"PNDRS13D\x01")?;
    cursor.blob(w::MAX_PROOF_BYTES)?;
    let archive = cursor.path()?;
    let descriptor = cursor.path()?;
    cursor.path()?;
    cursor.end()?;
    Ok((read(&archive, 2 * 1024 * 1024)?, read(&descriptor, 4096)?))
}
fn fresh_restorer(runtime: &Runtime) -> Result<actor::Actor> {
    let config = &runtime.config;
    actor::Actor::spawn(actor::Inputs {
        executable: config.coordinator.clone(),
        enrollment_helper: Executable {
            path: config.bootstrap.helper.clone(),
            sha256: config.bootstrap.helper_hash,
        },
        owner_transport: config.owner_transport.clone(),
        work: runtime.work.join("r"),
        original: config.bootstrap.original.clone(),
        backend: config.bootstrap.backend.clone(),
        kit: runtime.fixture.envelope.clone(),
        baseline: None,
        clock: runtime.fixture.clock.clone(),
        roster: runtime.work.join("roster"),
        pause: None,
        pause_mask: 0,
    })
}
fn full_copy(runtime: &mut Runtime) -> Result<Observation> {
    let before = mc::exchange_count();
    let original = stage("COPY_SOURCE_DATA", packed_data(&runtime.coordinator))?;
    let (proof, intent, reservation) = stage("COPY_RESERVE", reserve(runtime))?;
    let transition = stage(
        "COPY_TRANSFER",
        complete(runtime, &proof, &intent, &reservation),
    )?;
    stage("COPY_REQUIRED_KINDS", all_kinds(&transition))?;
    let mapped = stage("COPY_TARGET_READBACK", readback(runtime, &transition))?;
    // Retire original A while keeping the selected B/C pair available. This
    // fresh owner knows only the original four-route protected enrollment.
    // Losing both original endpoints is exercised after two migrations.
    stage("COPY_SOURCE_OWNER_STOP", runtime.coordinator.stop(false))?;
    stage(
        "COPY_RETIRED_PROVIDER_STOP",
        runtime.services.stop(0, false),
    )?;
    let restorer = stage("COPY_RESTORER_SPAWN", fresh_restorer(runtime))?;
    let restored = stage("COPY_RECOVERED_DATA", packed_data(&restorer))?;
    stage("COPY_BYTE_EQUALITY", need(restored == original))?;
    stage(
        "COPY_MAPPING_COVERAGE",
        need(
            mapped
                >= transition
                    .package
                    .inventory
                    .items
                    .iter()
                    .filter(|entry| entry.kind == w::OBJECT)
                    .count() as u64,
        ),
    )?;
    Ok(report(
        "recovery.ciphertext_closure_translation",
        before,
        1,
        0,
        0,
    ))
}
fn crash_copy(schedule: &str, runtime: &mut Runtime) -> Result<Observation> {
    let before = mc::exchange_count();
    let (proof, intent, reservation) = reserve(runtime)?;
    let stage = if schedule.ends_with("object_before_catalog") {
        1
    } else {
        2
    };
    let endpoint = runtime.work.join("p.sock");
    need(endpoint.as_os_str().len() <= 100)?;
    let listener = UnixListener::bind(&endpoint).map_err(|_| Error::StorageUnavailable)?;
    std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| Error::StorageUnavailable)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| Error::StorageUnavailable)?;
    runtime.services.stop(2, false)?;
    runtime.services.restart_paused(
        2,
        &runtime.fixture.clock,
        &endpoint,
        stage,
        checked(intent.identity())?,
    )?;
    let initial = audit(&runtime.discovery_clients()[2])?;
    let clients = runtime.maintenance_clients();
    let enrollment = runtime.fixture.enrollment.clone();
    let clock = runtime.fixture.clock.clone();
    let failure = std::thread::scope(|scope| -> Result<Result<mc::Transition>> {
        let worker = scope.spawn(|| {
            mc::complete(
                &enrollment,
                &proof,
                &clients,
                &intent,
                &reservation,
                &mut |_, _, _| Ok(()),
            )
        });
        let deadline = Instant::now() + Duration::from_secs(90);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(Error::Busy);
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return Err(Error::StorageUnavailable),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|_| Error::StorageUnavailable)?;
        let mut event = vec![0; b"PNDRS13PAUSE\x01".len() + 33];
        stream
            .read_exact(&mut event)
            .map_err(|_| Error::StorageUnavailable)?;
        need(
            event.starts_with(b"PNDRS13PAUSE\x01")
                && event[b"PNDRS13PAUSE\x01".len()] == stage
                && event[event.len() - 32..] == checked(intent.identity())?,
        )?;
        let raw = runtime.services.stop(2, true)?;
        need(raw & 0x7f == libc::SIGKILL)?;
        drop(stream);
        worker.join().map_err(|_| Error::StorageUnavailable)
    })?;
    need(matches!(
        failure,
        Err(Error::PersistenceUncertain | Error::StorageUnavailable)
    ))?;
    drop(listener);
    std::fs::remove_file(&endpoint).map_err(|_| Error::StorageUnavailable)?;
    runtime.services.restart(2, &clock)?;
    let partial = audit(&runtime.discovery_clients()[2])?;
    need(partial.arrangement == initial.arrangement)?;
    // The same retained intent/reservation resumes against the exact destination
    // DB. An independent second replay must preserve all durable funding counters.
    let transition = complete(runtime, &proof, &intent, &reservation)?;
    all_kinds(&transition)?;
    readback(runtime, &transition)?;
    let selected = audit(&runtime.discovery_clients()[2])?;
    let repeated = complete(runtime, &proof, &intent, &reservation)?;
    need(checked(repeated.proof.encode())? == checked(transition.proof.encode())?)?;
    let retried = audit(&runtime.discovery_clients()[2])?;
    need(
        selected.migration_spent == retried.migration_spent
            && selected.funded == retried.funded
            && selected.hold_objects == retried.hold_objects
            && selected.hold_bytes == retried.hold_bytes,
    )?;
    Ok(report("node.destination_reopen_integrity", before, 1, 1, 1))
}
fn acknowledged_crash(runtime: &mut Runtime) -> Result<Observation> {
    let before = mc::exchange_count();
    let (proof, intent, reservation) = reserve(runtime)?;
    let initial = audit(&runtime.discovery_clients()[2])?;
    let clients = runtime.maintenance_clients();
    let enrollment = runtime.fixture.enrollment.clone();
    let mut interrupted = false;
    let result = mc::complete(
        &enrollment,
        &proof,
        &clients,
        &intent,
        &reservation,
        &mut |progress, _, _| {
            if progress == mc::Progress::Ready {
                // complete() reaches this callback only after the actual READY RPC
                // reply, strict signature, full translation and inventory checks.
                // The real destination is killed after that protected ACK and before
                // any SELECT request, matching this distinct prescribed cut.
                let raw = runtime.services.stop(2, true)?;
                need(raw & 0x7f == libc::SIGKILL)?;
                interrupted = true;
                return Err(Error::Busy);
            }
            Ok(())
        },
    );
    need(interrupted && matches!(result, Err(Error::Busy)))?;
    runtime.services.restart(2, &runtime.fixture.clock)?;
    let reopened = audit(&runtime.discovery_clients()[2])?;
    need(reopened.arrangement == initial.arrangement)?;
    let transition = complete(runtime, &proof, &intent, &reservation)?;
    all_kinds(&transition)?;
    readback(runtime, &transition)?;
    let selected = audit(&runtime.discovery_clients()[2])?;
    let repeated = complete(runtime, &proof, &intent, &reservation)?;
    need(checked(repeated.proof.encode())? == checked(transition.proof.encode())?)?;
    let retried = audit(&runtime.discovery_clients()[2])?;
    need(
        selected.migration_spent == retried.migration_spent
            && selected.funded == retried.funded
            && selected.hold_objects == retried.hold_objects
            && selected.hold_bytes == retried.hold_bytes,
    )?;
    Ok(report("node.destination_reopen_integrity", before, 1, 0, 1))
}
fn admission(
    client: &Client,
    arrangement: p::Id,
    operation: u8,
    permission: &a::Permission,
    request: p::Id,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let frame = a::request(operation, permission, request, payload)?;
    let mut body = arrangement.to_vec();
    body.extend((frame.len() as u32).to_be_bytes());
    body.extend(frame.as_slice());
    client.call(m::ADMISSION, &body)
}
fn concurrent_admission(runtime: &mut Runtime) -> Result<Observation> {
    let before = mc::exchange_count();
    let (proof, intent, reservation) = reserve(runtime)?;
    let arrangement = checked(intent.old.identity())?;
    let source = &runtime.fixture.domains[1];
    let stage = &source.puts[0];
    let permission = source
        .permissions
        .iter()
        .find(|p| p.fields().right == 1 && p.fields().stage == stage.grant().id)
        .ok_or(Error::Invalid)?;
    let ciphertext = read(&runtime.fixture.envelope, 262144)?;
    let ciphertext = &ciphertext[..ciphertext.len().min(65536)];
    let object = l::random()?;
    let request = l::random()?;
    let discovery = runtime.discovery_clients();
    let maintenance = runtime.maintenance_clients();
    let ticket = admission(
        &discovery[1],
        arrangement,
        1,
        permission,
        request,
        &a::reserve_body(
            object,
            ciphertext.len() as u32,
            p::hash(ciphertext, &Metrics::default()),
            131,
        ),
    )?;
    need(ticket.len() == a::TICKET_LEN)?;
    // The genuine admitted ticket precedes the durable DRAIN. First FREEZE must
    // refuse while retaining its exact immutable winner and outstanding work.
    need(matches!(
        maintenance[1].freeze(&intent, &reservation, &proof),
        Err(Error::Busy)
    ))?;
    need(matches!(
        admission(
            &discovery[1],
            arrangement,
            1,
            permission,
            l::random()?,
            &a::reserve_body(l::random()?, 16, [3; 32], 131)
        ),
        Err(Error::Stale)
    ))?;
    let mut materialize = ticket;
    materialize.extend(ciphertext);
    let receipt = admission(
        &discovery[1],
        arrangement,
        2,
        permission,
        request,
        &materialize,
    )?;
    let authenticated = p::Receipt::verify(
        &receipt,
        source.catalog.pin(),
        source.catalog.namespace(),
        &object,
        &Metrics::default(),
    )?;
    authenticated.verify_bytes(ciphertext, &Metrics::default())?;
    let transition = complete(runtime, &proof, &intent, &reservation)?;
    need(transition.package.inventory.items.iter().any(|entry| {
        entry.kind == w::OBJECT && entry.key == object && entry.association == receipt
    }))?;
    readback(runtime, &transition)?;
    Ok(report("node.admission_freeze_barrier", before, 1, 1, 0))
}
fn copy_tree(source: &Path, destination: &Path, remaining: &mut usize) -> Result<()> {
    inside(source)?;
    inside(destination)?;
    need(!destination.exists())?;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(destination)
        .map_err(|_| Error::StorageUnavailable)?;
    let mut entries = std::fs::read_dir(source)
        .map_err(|_| Error::StorageUnavailable)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| Error::StorageUnavailable)?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        need(*remaining > 0)?;
        *remaining -= 1;
        let metadata =
            std::fs::symlink_metadata(entry.path()).map_err(|_| Error::StorageUnavailable)?;
        need(metadata.uid() == unsafe { libc::geteuid() } && !metadata.file_type().is_symlink())?;
        let target = destination.join(entry.file_name());
        if metadata.is_dir() {
            copy_tree(&entry.path(), &target, remaining)?;
        } else {
            need(metadata.is_file() && metadata.mode() & 0o777 == 0o600)?;
            let mut input = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(entry.path())
                .map_err(|_| Error::StorageUnavailable)?;
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(target)
                .map_err(|_| Error::StorageUnavailable)?;
            std::io::copy(&mut input, &mut output).map_err(|_| Error::StorageUnavailable)?;
            output.sync_all().map_err(|_| Error::PersistenceUncertain)?;
        }
    }
    pndr_mailbox::private_root(destination)?
        .sync_all()
        .map_err(|_| Error::PersistenceUncertain)
}
fn stopped_corruption(root: &Path, namespace: p::Id, object: p::Id, missing: bool) -> Result<()> {
    // These two explicitly named stopped negative fixtures are new private copies
    // of the just-qualified destination. No service can sign or mutate in either.
    let mut options = rocksdb::Options::default();
    options.create_if_missing(false);
    let db = rocksdb::DB::open(&options, root.join("db")).map_err(|_| Error::StorageUnavailable)?;
    let mut key = vec![if missing { b'I' } else { b'O' }, 1];
    key.extend(namespace);
    key.extend(object);
    let mut batch = rocksdb::WriteBatch::default();
    if missing {
        need(
            db.get(&key)
                .map_err(|_| Error::StorageUnavailable)?
                .is_some(),
        )?;
        batch.delete(&key);
    } else {
        let mut bytes = db
            .get(&key)
            .map_err(|_| Error::StorageUnavailable)?
            .ok_or(Error::MissingObject)?;
        need(!bytes.is_empty())?;
        bytes[0] ^= 1;
        batch.put(&key, bytes);
    }
    let mut durability = rocksdb::WriteOptions::default();
    durability.disable_wal(false);
    durability.set_sync(true);
    db.write_opt(batch, &durability)
        .map_err(|_| Error::PersistenceUncertain)?;
    db.flush_wal(true)
        .map_err(|_| Error::PersistenceUncertain)?;
    drop(db);
    Ok(())
}
fn negative_node(work: &Path, root: &Path, clock: &Path, label: &str) -> Result<()> {
    use std::os::unix::process::ExitStatusExt;
    let stdout = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(work.join(format!("{label}-stdout")))
        .map_err(|_| Error::StorageUnavailable)?;
    let stderr_path = work.join(format!("{label}-stderr"));
    let stderr = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&stderr_path)
        .map_err(|_| Error::StorageUnavailable)?;
    let mut child =
        std::process::Command::new(std::env::current_exe().map_err(|_| Error::StorageUnavailable)?)
            .arg("--serve")
            .arg(root)
            .arg(clock)
            .stdin(std::process::Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
            .map_err(|_| Error::StorageUnavailable)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|_| Error::StorageUnavailable)? {
            break status;
        }
        if Instant::now() >= deadline {
            child.kill().map_err(|_| Error::StorageUnavailable)?;
            let actual = child.wait().map_err(|_| Error::StorageUnavailable)?;
            let mut raw = b"PNDRS13-NEGATIVE-EXIT\x01".to_vec();
            raw.extend(actual.into_raw().to_be_bytes());
            write(&work.join(format!("{label}-exit")), &raw)?;
            return Err(Error::Busy);
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let actual = status.into_raw();
    let mut raw = b"PNDRS13-NEGATIVE-EXIT\x01".to_vec();
    raw.extend(actual.to_be_bytes());
    write(&work.join(format!("{label}-exit")), &raw)?;
    need(actual == 10 << 8 && !root.join("m.sock").exists())?;
    let stderr = read(&stderr_path, 8192)?;
    need(stderr == b"S13_LAB_REFUSED_STAGE=service_open\nS13_LAB_REFUSED_CLASS=6\n")
}
fn missing_corrupt(runtime: &mut Runtime) -> Result<Observation> {
    let before = mc::exchange_count();
    let (proof, intent, reservation) = reserve(runtime)?;
    let transition = complete(runtime, &proof, &intent, &reservation)?;
    readback(runtime, &transition)?;
    let target = 2;
    let object = transition
        .package
        .inventory
        .items
        .iter()
        .find(|entry| entry.kind == w::OBJECT)
        .ok_or(Error::Invalid)?
        .key;
    let namespace = runtime.fixture.enrollment.namespaces[target];
    runtime.services.stop(target, false)?;
    for (label, missing) in [("negative-index", true), ("negative-ciphertext", false)] {
        let root = runtime.work.join(label);
        copy_tree(&runtime.fixture.roots[target], &root, &mut 1024)?;
        stopped_corruption(&root, namespace, object, missing)?;
        negative_node(&runtime.work, &root, &runtime.fixture.clock, label)?;
    }
    runtime.services.restart(target, &runtime.fixture.clock)?;
    readback(runtime, &transition)?;
    Ok(report(
        "node.service_open_closure_integrity",
        before,
        1,
        2,
        0,
    ))
}
pub fn run(schedule: &str, runtime: &mut Runtime) -> Result<Observation> {
    match schedule {
        "T05.complete_ciphertext_copy/main" => full_copy(runtime),
        "T05.copy_crash_integrity/object_before_catalog" => crash_copy(schedule, runtime),
        "T05.copy_crash_integrity/protected_ack_before_stop" => acknowledged_crash(runtime),
        "T05.concurrent_admission_barrier/main" => concurrent_admission(runtime),
        "T05.missing_or_corrupt_dependency/main" => missing_corrupt(runtime),
        _ => Err(Error::Invalid),
    }
}
