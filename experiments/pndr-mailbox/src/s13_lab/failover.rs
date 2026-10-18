//! Actual S13 failover and retention schedules. Every service action crosses
//! the registered Node transport. No service signer or peer database is opened.
use super::*;
use pndr_mailbox::{
    admission as a,
    migration::wire as w,
    migration_client::{self as mc, Client},
    protocol as p,
    publication::{self as v, wire as pw},
};
use std::os::unix::net::{UnixListener, UnixStream};

fn checked<T>(value: w::Result<T>) -> Result<T> {
    value.map_err(|_| Error::Denied)
}
fn blob(out: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    l::blob(out, value)
}
fn observation(layer: &'static str, positive: u64, refused: u64, interrupted: u64) -> Observation {
    Observation {
        scope: "I",
        status: "PASS",
        refusal_layer: layer,
        positive_controls: Some(positive),
        intended_refusals: Some(refused),
        service_calls: None,
        child_interruptions: Some(interrupted),
        native_mutations: Some(0),
        native_reopens: Some(0),
    }
}
fn now(rt: &Runtime) -> Result<u64> {
    Ok(u64::from_be_bytes(
        read(&rt.fixture.clock, 8)?
            .try_into()
            .map_err(|_| Error::Invalid)?,
    ))
}
// Only the lab clock is mutable. Evidence and service-state writes retain
// their existing create-new semantics.
fn advance_clock(path: &Path, expected: u64, next: u64) -> Result<()> {
    inside(path)?;
    need(path.file_name().is_some_and(|name| name == "t"))?;
    let parent = pndr_mailbox::private_root(path.parent().ok_or(Error::Denied)?)?;
    advance_clock_at(&parent, expected, next)
}
fn advance_clock_at(parent: &std::fs::File, expected: u64, next: u64) -> Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd};

    let owner = unsafe { libc::geteuid() };
    let directory = parent.metadata().map_err(|_| Error::StorageUnavailable)?;
    need(directory.is_dir() && directory.uid() == owner && directory.mode() & 0o7777 == 0o700)?;
    need(next > expected)?;
    let open_clock = || -> Result<std::fs::File> {
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                c"t".as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(Error::StorageUnavailable);
        }
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        let metadata = file.metadata().map_err(|_| Error::StorageUnavailable)?;
        need(
            metadata.is_file()
                && metadata.uid() == owner
                && metadata.mode() & 0o7777 == 0o600
                && metadata.nlink() == 1
                && metadata.len() == 8,
        )?;
        Ok(file)
    };
    let mut current = open_clock()?;
    let original = current.metadata().map_err(|_| Error::StorageUnavailable)?;
    let mut bytes = [0; 8];
    current
        .read_exact(&mut bytes)
        .map_err(|_| Error::StorageUnavailable)?;
    need(u64::from_be_bytes(bytes) == expected)?;
    // A fixed, exclusive temporary name also makes a retained interrupted
    // update a refusal instead of silently replacing its evidence.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c"t.next".as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(Error::StorageUnavailable);
    }
    let mut temporary = unsafe { std::fs::File::from_raw_fd(fd) };
    temporary
        .set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|_| Error::StorageUnavailable)?;
    temporary
        .write_all(&next.to_be_bytes())
        .map_err(|_| Error::PersistenceUncertain)?;
    temporary
        .sync_all()
        .map_err(|_| Error::PersistenceUncertain)?;
    let replacement = temporary
        .metadata()
        .map_err(|_| Error::StorageUnavailable)?;
    need(
        replacement.is_file()
            && replacement.uid() == owner
            && replacement.mode() & 0o7777 == 0o600
            && replacement.nlink() == 1
            && replacement.len() == 8,
    )?;
    let target = open_clock()?
        .metadata()
        .map_err(|_| Error::StorageUnavailable)?;
    need(target.dev() == original.dev() && target.ino() == original.ino())?;
    let mut named: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            c"t.next".as_ptr(),
            &mut named,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(Error::StorageUnavailable);
    }
    need(
        named.st_dev == replacement.dev()
            && named.st_ino == replacement.ino()
            && named.st_nlink == 1
            && named.st_mode & libc::S_IFMT == libc::S_IFREG
            && named.st_uid == owner
            && named.st_mode & 0o7777 == 0o600
            && named.st_size == 8,
    )?;
    if unsafe {
        libc::renameat(
            parent.as_raw_fd(),
            c"t.next".as_ptr(),
            parent.as_raw_fd(),
            c"t".as_ptr(),
        )
    } != 0
    {
        return Err(Error::StorageUnavailable);
    }
    parent.sync_all().map_err(|_| Error::PersistenceUncertain)
}
fn maximum() -> w::Counts {
    m::finite_import_maximum()
}
fn requirements_for(counts: w::Counts, at: u64, until: u64) -> Result<d::Requirements> {
    Ok(d::Requirements {
        objects: counts
            .objects
            .checked_add(counts.completion_objects)
            .ok_or(Error::Invalid)?,
        bytes: counts
            .bytes
            .checked_add(counts.completion_bytes)
            .ok_or(Error::Invalid)?,
        object_bytes: 65536,
        catalog_records: counts.records,
        control_records: counts.records,
        migration_records: counts.records,
        completion_objects: counts.completion_objects,
        completion_bytes: counts.completion_bytes,
        retention_seconds: until.checked_sub(at).ok_or(Error::Busy)?,
    })
}
fn intent(proof: &w::AnchorProof, survivor: u8, target: u8) -> Result<w::MigrationIntent> {
    let old = match proof
        .epochs
        .iter()
        .rev()
        .find_map(|e| e.transition.as_ref())
    {
        Some(previous) => previous.intent.new.clone(),
        None => checked(w::Arrangement::genesis(&proof.enrollment))?,
    };
    Ok(w::MigrationIntent {
        enrollment: checked(proof.enrollment.identity())?,
        request: l::random()?,
        new: checked(old.successor(&proof.enrollment, [survivor, target]))?,
        old,
        survivor,
        target,
        retention_until: proof.enrollment.retention_until,
    })
}
fn replace(rt: &Runtime, proof: &w::AnchorProof, survivor: u8) -> Result<mc::Transition> {
    let clients = rt.maintenance_clients();
    let at = now(rt)?;
    let mut trust = directory(d::DirectoryTrust::new(
        rt.fixture.enrollment.network,
        rt.fixture.enrollment.directory_key,
    ))?;
    let verified = directory(trust.verify(&proof.directory, at))?;
    mc::replace(
        &rt.fixture.enrollment,
        verified,
        proof,
        survivor,
        &clients,
        maximum(),
        &requirements_for(maximum(), at, rt.fixture.enrollment.retention_until)?,
        at,
        l::random()?,
        |_, _, _| Ok(()),
    )
}
fn export(source: &Client, package: &m::FrozenPackage, index: usize) -> Result<Vec<u8>> {
    let entry = package.inventory.items.get(index).ok_or(Error::Invalid)?;
    let mut body = checked(package.intent.identity())?.to_vec();
    body.extend((index as u64).to_be_bytes());
    let raw = source.call(m::EXPORT_PAGE, &body)?;
    let mut cursor = Cursor { raw: &raw, at: 0 };
    need(cursor.take(1)? == [entry.kind] && cursor.take(32)? == entry.key)?;
    let bytes = cursor.blob(m::MAX_METADATA)?.to_vec();
    cursor.end()?;
    need(
        bytes.len() as u64 == entry.length && p::hash(&bytes, &Metrics::default()) == entry.digest,
    )?;
    Ok(bytes)
}
fn fetch(rt: &Runtime, slot: usize, object: p::Id) -> Result<(Vec<u8>, Vec<u8>)> {
    let client = &rt.discovery_clients()[slot];
    let domain = &rt.fixture.domains[slot];
    let query = l::random()?;
    let frame = p::request(2, domain.catalog.read(), query, object, &[])?;
    let raw = client.exchange(&frame)?;
    let (receipt, bytes) = p::verify_get(
        &raw,
        &query,
        domain.catalog.namespace(),
        &object,
        domain.catalog.pin(),
        &Metrics::default(),
    )?;
    Ok((receipt.bytes().to_vec(), bytes))
}
fn readback(rt: &Runtime, clients: &[Client; 4], package: &m::FrozenPackage) -> Result<u64> {
    let mut checked_objects = 0;
    for (index, entry) in package.inventory.items.iter().enumerate() {
        if entry.kind == w::OBJECT {
            let bytes = export(&clients[package.intent.survivor as usize], package, index)?;
            let (_, copied) = fetch(rt, package.intent.target as usize, entry.key)?;
            need(copied == bytes)?;
            checked_objects += 1;
        }
    }
    need(checked_objects > 0)?;
    Ok(checked_objects)
}
fn first_object(proof: &w::AnchorProof, slot: u8) -> Result<p::Id> {
    let arrangement = match proof
        .epochs
        .iter()
        .rev()
        .find_map(|e| e.transition.as_ref())
    {
        Some(t) => t.intent.new.clone(),
        None => checked(w::Arrangement::genesis(&proof.enrollment))?,
    };
    let domain = arrangement
        .slots
        .iter()
        .position(|s| *s == slot)
        .ok_or(Error::Invalid)?;
    for history in proof
        .epochs
        .last()
        .ok_or(Error::Invalid)?
        .history
        .iter()
        .rev()
    {
        let statement =
            pw::Statement::parse_for_capacity(&history.statement, proof.enrollment.capacity)
                .map_err(|_| Error::Denied)?;
        if let Some(member) = statement.closure[domain].members.first() {
            return member[..32].try_into().map_err(|_| Error::Invalid);
        }
    }
    Err(Error::MissingObject)
}
fn snapshot(rt: &Runtime, slot: usize, pair: &pw::Pair) -> Result<pw::SnapshotFields> {
    let domain = pair
        .domains
        .iter()
        .position(|d| d.service == rt.fixture.enrollment.domains[slot].service)
        .ok_or(Error::Invalid)?;
    let query = l::random()?;
    let request = v::request(
        v::OBSERVE,
        &rt.fixture.domains[slot].credentials.recovery,
        query,
        &v::observe_body(0, pair.identity().map_err(|_| Error::Denied)?),
    )?;
    let response = rt.discovery_clients()[slot].exchange(&request)?;
    let out = v::Observation::parse(v::response_body(&response, v::OBSERVE, &query)?, pair)?;
    Ok(
        pw::Snapshot::verify(&out.snapshot, pair, query, domain as u8)
            .map_err(|_| Error::Denied)?
            .fields()
            .clone(),
    )
}
fn funded(
    rt: &Runtime,
    slot: usize,
    arrangement: Option<p::Id>,
    op: u8,
    cap: &a::Permission,
    request: p::Id,
    body: &[u8],
) -> Result<Vec<u8>> {
    let frame = a::request(op, cap, request, body)?;
    let client = &rt.discovery_clients()[slot];
    if let Some(arrangement) = arrangement {
        let mut outer = arrangement.to_vec();
        blob(&mut outer, &frame)?;
        client.call(m::ADMISSION, &outer)
    } else {
        let raw = client.exchange(&frame)?;
        Ok(a::response_body(&raw, op, &request)?.to_vec())
    }
}
fn admission_permissions(rt: &Runtime, slot: usize) -> Result<(&a::Permission, &a::Permission)> {
    let domain = &rt.fixture.domains[slot];
    let stage = domain.puts.first().ok_or(Error::Invalid)?.grant().id;
    let reserve = domain
        .permissions
        .iter()
        .find(|c| c.fields().right == 1 && c.fields().stage == stage)
        .ok_or(Error::Invalid)?;
    let protect = domain
        .permissions
        .iter()
        .find(|c| c.fields().right == 2 && c.fields().stage == stage)
        .ok_or(Error::Invalid)?;
    Ok((reserve, protect))
}
fn admit_protect(rt: &Runtime, slot: usize, arrangement: Option<p::Id>) -> Result<p::Id> {
    let encrypted = read(&rt.fixture.envelope, 262144)?;
    let encrypted = &encrypted[..encrypted.len().min(65536)];
    admit_exact_protect(rt, slot, arrangement, encrypted)
}
fn admit_exact_protect(
    rt: &Runtime,
    slot: usize,
    arrangement: Option<p::Id>,
    encrypted: &[u8],
) -> Result<p::Id> {
    need(!encrypted.is_empty() && encrypted.len() <= 65536)?;
    let object = l::random()?;
    let request = l::random()?;
    let domain = &rt.fixture.domains[slot];
    let body = a::reserve_body(
        object,
        encrypted.len() as u32,
        p::hash(encrypted, &Metrics::default()),
        now(rt)? + 30,
    );
    // Imported ciphertext can fill the first PUT grant while another signed
    // grant still has room. Only a pre-admission Busy may select another grant;
    // keep the exact object, request, body and selected provider throughout.
    let mut admitted = None;
    for put in &domain.puts {
        let grant = put.grant();
        let reserve = domain
            .permissions
            .iter()
            .find(|cap| {
                let fields = cap.fields();
                fields.right == 1
                    && fields.stage == grant.id
                    && fields.generation == grant.generation
                    && fields.namespace == grant.namespace
            })
            .ok_or(Error::Invalid)?;
        let protect = domain
            .permissions
            .iter()
            .find(|cap| {
                let fields = cap.fields();
                fields.right == 2
                    && fields.stage == grant.id
                    && fields.generation == grant.generation
                    && fields.namespace == grant.namespace
            })
            .ok_or(Error::Invalid)?;
        match super::stage(
            "ADMIT_PROTECT_RESERVE",
            funded(rt, slot, arrangement, 1, reserve, request, &body),
        ) {
            Ok(ticket) => {
                admitted = Some((ticket, reserve, protect));
                break;
            }
            Err(Error::Busy) => continue,
            Err(error) => return Err(error),
        }
    }
    let (ticket, reserve, protect) = admitted.ok_or(Error::Busy)?;
    need(ticket.len() == a::TICKET_LEN)?;
    let mut materialize = ticket;
    materialize.extend(encrypted);
    let raw = super::stage(
        "ADMIT_PROTECT_MATERIALIZE",
        funded(rt, slot, arrangement, 2, reserve, request, &materialize),
    )?;
    let receipt = p::Receipt::verify(
        &raw,
        domain.catalog.pin(),
        domain.catalog.namespace(),
        &object,
        &Metrics::default(),
    )?;
    receipt.verify_bytes(encrypted, &Metrics::default())?;
    let body = a::protect_body(
        rt.fixture.enrollment.retention_until,
        &[a::Association::from_receipt(&receipt)],
    )?;
    need(
        !super::stage(
            "ADMIT_PROTECT_PROTECT",
            funded(rt, slot, arrangement, 3, protect, l::random()?, &body),
        )?
        .is_empty(),
    )?;
    need(fetch(rt, slot, object)?.1 == encrypted)?;
    Ok(object)
}
fn retain_intent(
    work: &Path,
    name: &str,
    intent: &w::MigrationIntent,
    reservation: &w::Record,
) -> Result<()> {
    let mut raw = b"PNDRS13-EXACT-TRANSITION\x01".to_vec();
    blob(&mut raw, &checked(intent.encode())?)?;
    blob(&mut raw, reservation.bytes())?;
    write(&work.join(name), &raw)
}
fn resumed(
    rt: &Runtime,
    proof: &w::AnchorProof,
    intent: &w::MigrationIntent,
    reservation: &w::Record,
) -> Result<mc::Transition> {
    mc::complete(
        &rt.fixture.enrollment,
        proof,
        &rt.maintenance_clients(),
        intent,
        reservation,
        &mut |_, _, _| Ok(()),
    )
}
fn distinct_domains(rt: &mut Runtime) -> Result<Observation> {
    let old = rt.current_proof()?;
    let clients = rt.maintenance_clients();
    // Signed but duplicate metadata is sent to the actual reserve endpoint.
    // Encoding that duplicate locally is deliberately bypassed only in this
    // negative fixture, then its real directory authority signs the bytes.
    for (which, layer) in [(0, "endpoint"), (1, "key")] {
        let mut roster = rt.fixture.roster.clone();
        roster.generation += 1;
        let mut body = directory(roster.encode())?;
        if which == 0 {
            let from = roster.services[2].endpoint.as_bytes();
            let to = roster.services[1].endpoint.as_bytes();
            need(from.len() == to.len())?;
            let at = body
                .windows(from.len())
                .position(|w| w == from)
                .ok_or(Error::Invalid)?;
            body[at..at + from.len()].copy_from_slice(to);
        } else {
            let from = roster.services[2].public_key;
            let at = body
                .windows(32)
                .position(|w| w == from)
                .ok_or(Error::Invalid)?;
            body[at..at + 32].copy_from_slice(&roster.services[1].public_key);
            need(at >= 32)?;
            body[at - 32..at].copy_from_slice(&roster.services[1].service);
        }
        let signature = rt
            .fixture
            .authority
            .sign(&directory(d::signature_message(&body))?);
        body.extend(signature.to_bytes());
        let mut trust = directory(d::DirectoryTrust::new(roster.network, roster.directory_key))?;
        need(matches!(
            trust.verify(&body, now(rt)?),
            Err(d::Error::Duplicate)
        ))?;
        let mut invalid = old.clone();
        invalid.directory = body;
        let proposal = intent(&invalid, 1, 2)?;
        need(matches!(
            clients[2].reserve(&proposal, maximum(), &invalid),
            Err(Error::Denied)
        ))?;
        let _ = layer;
    }
    let mut shared = rt.fixture.roster.clone();
    shared.generation += 1;
    shared.services[2].failure_domain = shared.services[1].failure_domain.clone();
    let mut invalid = old.clone();
    invalid.directory = sign(&shared, &rt.fixture.authority)?;
    let mut trust = directory(d::DirectoryTrust::new(shared.network, shared.directory_key))?;
    let verified = directory(trust.verify(&invalid.directory, now(rt)?))?;
    need(matches!(
        verified.qualifying_pair(
            &shared.services[1].service,
            &shared.services[2].service,
            now(rt)?,
            &requirements_for(maximum(), now(rt)?, rt.fixture.enrollment.retention_until)?
        ),
        Err(d::Error::Domains)
    ))?;
    need(matches!(
        clients[2].reserve(&intent(&invalid, 1, 2)?, maximum(), &invalid),
        Err(Error::Denied)
    ))?;
    // The authenticated shared-domain roster advances C's durable directory
    // floor even though pair qualification refuses it. Continue with a later
    // signed valid roster; replaying the original generation would roll back.
    let mut valid_roster = rt.fixture.roster.clone();
    valid_roster.generation = shared.generation.checked_add(1).ok_or(Error::Invalid)?;
    let mut valid = old.clone();
    valid.directory = sign(&valid_roster, &rt.fixture.authority)?;
    let good = intent(&valid, 1, 2)?;
    let reservation = clients[2].reserve(&good, maximum(), &valid)?;
    need(reservation.fields().actor == 2 && reservation.fields().kind == w::RESERVED)?;
    let result = resumed(rt, &valid, &good, &reservation)?;
    need(result.selected_slot == 2)?;
    Ok(observation("directory.qualifying_pair", 1, 3, 0))
}
fn admission_failover(rt: &mut Runtime) -> Result<Observation> {
    let old = rt.current_proof()?;
    rt.services.stop(0, true)?;
    let (unavailable, _) = admission_permissions(rt, 0)?;
    let reserve = a::reserve_body(
        l::random()?,
        1,
        p::hash(&[1], &Metrics::default()),
        now(rt)? + 30,
    );
    need(matches!(
        funded(
            rt,
            0,
            Some(
                checked(w::Arrangement::genesis(&rt.fixture.enrollment))?
                    .identity()
                    .map_err(|_| Error::Denied)?
            ),
            1,
            unavailable,
            l::random()?,
            &reserve
        ),
        Err(Error::StorageUnavailable)
    ))?;
    let result = super::stage("ADMISSION_FAILOVER_REPLACE", replace(rt, &old, 1))?;
    need(result.selected_slot == 2)?;
    let arrangement = checked(result.package.intent.new.identity())?;
    super::stage(
        "ADMISSION_FAILOVER_SURVIVOR_ADMIT",
        admit_protect(rt, 1, Some(arrangement)),
    )?;
    super::stage(
        "ADMISSION_FAILOVER_TARGET_ADMIT",
        admit_protect(rt, 2, Some(arrangement)),
    )?;
    Ok(observation("coordinator.reserve_eligible_standby", 2, 1, 1))
}
fn capacity_and_terms(rt: &mut Runtime) -> Result<Observation> {
    let mut old = rt.current_proof()?;
    let held_proof = old.clone();
    let clients = rt.maintenance_clients();
    // A real, receipted and protected encrypted object gives the otherwise
    // empty standby measurable occupancy. This lets each probe remain inside
    // the wire Counts ceiling and reach the service's allocation arithmetic.
    let occupied_object = admit_protect(rt, 2, None)?;
    let occupied = fetch(rt, 2, occupied_object)?;
    let before = audit(rt, 2)?;
    let used_objects = before
        .objects
        .checked_add(before.hold_objects)
        .ok_or(Error::Invalid)?;
    let used_bytes = before
        .bytes
        .checked_add(before.hold_bytes)
        .ok_or(Error::Invalid)?;
    need(used_objects > 0 && used_bytes > 1 && used_objects + 2 < w::MAX_OBJECTS)?;
    let available_objects = w::MAX_OBJECTS
        .checked_sub(used_objects)
        .ok_or(Error::Invalid)?;
    let available_bytes = w::MAX_DATA_BYTES
        .checked_sub(used_bytes)
        .ok_or(Error::Invalid)?;
    let object_probe = w::Counts {
        objects: available_objects,
        bytes: 1,
        records: maximum().records,
        metadata_bytes: maximum().metadata_bytes,
        completion_objects: 1,
        completion_bytes: 1,
    };
    checked(object_probe.validate())?;
    need(
        used_objects + object_probe.objects + object_probe.completion_objects == w::MAX_OBJECTS + 1
            && used_bytes + object_probe.bytes + object_probe.completion_bytes < w::MAX_DATA_BYTES,
    )?;
    let object_intent = intent(&old, 1, 2)?;
    // First observation may admit the authenticated directory floor. It still
    // refuses before any reservation/debit/hold. Capture that bounded setup
    // separately, then compare the complete stable audit on the exact repeat.
    need(matches!(
        clients[2].reserve(&object_intent, object_probe, &old),
        Err(Error::Busy)
    ))?;
    let floored = audit(rt, 2)?;
    need(
        floored.arrangement == before.arrangement
            && floored.migration_spent == before.migration_spent
            && floored.hold_objects == before.hold_objects
            && floored.hold_bytes == before.hold_bytes
            && floored.objects == before.objects
            && floored.bytes == before.bytes
            && floored.funded == before.funded,
    )?;
    let rows = floored
        .metadata_records
        .checked_sub(before.metadata_records)
        .ok_or(Error::Invalid)?;
    let bytes = floored
        .metadata_bytes
        .checked_sub(before.metadata_bytes)
        .ok_or(Error::Invalid)?;
    need((rows == 0 && bytes == 0) || (rows == 1 && bytes == (35 + old.directory.len()) as u64))?;
    need(matches!(
        clients[2].reserve(&object_intent, object_probe, &old),
        Err(Error::Busy)
    ))?;
    audit_equal(&floored, &audit(rt, 2)?)?;

    let byte_probe = w::Counts {
        objects: 1,
        bytes: available_bytes,
        records: maximum().records,
        metadata_bytes: maximum().metadata_bytes,
        completion_objects: 1,
        completion_bytes: 1,
    };
    checked(byte_probe.validate())?;
    need(
        used_bytes + byte_probe.bytes + byte_probe.completion_bytes == w::MAX_DATA_BYTES + 1
            && used_objects + byte_probe.objects + byte_probe.completion_objects < w::MAX_OBJECTS,
    )?;
    need(matches!(
        clients[2].reserve(&intent(&old, 1, 2)?, byte_probe, &old),
        Err(Error::Busy)
    ))?;
    audit_equal(&floored, &audit(rt, 2)?)?;

    // Both independent raw allocation boundaries refused. The positive hold
    // uses the finite S10-compatible profile, reduced by the real existing
    // member so every qualified PUT grant retains enough object slots.
    let mut full = maximum();
    full.objects = full
        .objects
        .checked_sub(used_objects)
        .ok_or(Error::Invalid)?;
    checked(full.validate())?;
    need(
        used_objects + full.objects + full.completion_objects
            == maximum().objects + maximum().completion_objects
            && used_bytes + full.bytes + full.completion_bytes < w::MAX_DATA_BYTES,
    )?;
    let held = intent(&old, 1, 2)?;
    let reserved = clients[2].reserve(&held, full, &old)?;
    need(reserved.fields().counts == full)?;
    let held_audit = audit(rt, 2)?;
    need(
        held_audit.hold_objects == full.objects + full.completion_objects
            && held_audit.hold_bytes == full.bytes + full.completion_bytes
            && held_audit.objects + held_audit.hold_objects < w::MAX_OBJECTS
            && held_audit.bytes + held_audit.hold_bytes < w::MAX_DATA_BYTES,
    )?;
    need(clients[2].reserve(&held, full, &held_proof)?.bytes() == reserved.bytes())?;
    audit_equal(&held_audit, &audit(rt, 2)?)?;

    // The ordinary coordinator skips the authenticated incompatible descriptor
    // before proposing a second C envelope, then obtains actual funded D copies.
    let mut roster = rt.fixture.roster.clone();
    roster.generation += 1;
    roster.services[2].limits.retention_seconds = 1;
    old.directory = sign(&roster, &rt.fixture.authority)?;
    let mut trust = directory(d::DirectoryTrust::new(roster.network, roster.directory_key))?;
    let verified = directory(trust.verify(&old.directory, now(rt)?))?;
    need(matches!(
        verified.qualifying_pair(
            &roster.services[1].service,
            &roster.services[2].service,
            now(rt)?,
            &requirements_for(maximum(), now(rt)?, rt.fixture.enrollment.retention_until)?
        ),
        Err(d::Error::Terms)
    ))?;
    let outcome = replace(rt, &old, 1)?;
    need(outcome.selected_slot == 3)?;
    need(matches!(
        clients[2].reserve(&held, full, &old),
        Err(Error::ImmutableConflict)
    ))?;
    audit_equal(&held_audit, &audit(rt, 2)?)?;
    need(clients[2].reserve(&held, full, &held_proof)?.bytes() == reserved.bytes())?;
    audit_equal(&held_audit, &audit(rt, 2)?)?;
    need(fetch(rt, 2, occupied_object)? == occupied)?;
    readback(rt, &clients, &outcome.package)?;
    // Five explicit refusals: directory-floor setup/object, stable object,
    // independent byte, incompatible terms, and changed immutable proof.
    // Insufficient funding remains a separately counted real Store component.
    Ok(observation("node.reservation_capacity_terms", 3, 5, 0))
}

fn threshold_unavailable(rt: &mut Runtime) -> Result<Observation> {
    let old = rt.current_proof()?;
    let object = first_object(&old, 1)?;
    let before = fetch(rt, 1, object)?;
    let arrangement = checked(w::Arrangement::genesis(&rt.fixture.enrollment))?;
    let pair = checked(arrangement.pair(&rt.fixture.enrollment))?;
    let arrangement = Some(checked(arrangement.identity())?);
    let state = snapshot(rt, 1, &pair)?;
    let pending_object = l::random()?;
    let pending_request = l::random()?;
    let ciphertext = read(&rt.fixture.envelope, 262144)?;
    let ciphertext = &ciphertext[..32];
    let (reserve, _) = admission_permissions(rt, 1)?;
    let reserve = reserve.clone();
    let body = a::reserve_body(
        pending_object,
        ciphertext.len() as u32,
        p::hash(ciphertext, &Metrics::default()),
        now(rt)? + 30,
    );
    let baseline = audit(rt, 1)?;
    let ticket = funded(rt, 1, arrangement, 1, &reserve, pending_request, &body)?;
    let locked = audit(rt, 1)?;
    need(locked.funded != baseline.funded)?;
    for slot in [0, 2, 3] {
        rt.services.stop(slot, true)?;
    }
    need(matches!(replace(rt, &old, 1), Err(Error::Busy)))?;
    let after = snapshot(rt, 1, &pair)?;
    need(
        fetch(rt, 1, object)? == before
            && after.head == state.head
            && after.pending == state.pending
            && after.generation == state.generation
            && after.session == state.session
            && after.cut == state.cut
            && after.revision == state.revision,
    )?;
    audit_equal(&locked, &audit(rt, 1)?)?;
    need(funded(rt, 1, arrangement, 1, &reserve, pending_request, &body)? == ticket)?;
    // The existing admitted obligation completes with the original exact ticket;
    // restoring a second real service then gives an independent positive control.
    let mut materialize = ticket;
    materialize.extend(ciphertext);
    let raw = funded(
        rt,
        1,
        arrangement,
        2,
        &reserve,
        pending_request,
        &materialize,
    )?;
    let domain = &rt.fixture.domains[1];
    let receipt = p::Receipt::verify(
        &raw,
        domain.catalog.pin(),
        domain.catalog.namespace(),
        &pending_object,
        &Metrics::default(),
    )?;
    receipt.verify_bytes(ciphertext, &Metrics::default())?;
    let clock = rt.fixture.clock.clone();
    rt.services.restart(2, &clock)?;
    let positive = replace(rt, &old, 1)?;
    need(positive.selected_slot == 2)?;
    Ok(observation("coordinator.two_domain_threshold", 1, 1, 3))
}

fn survivor_winner(rt: &mut Runtime) -> Result<Observation> {
    let old = rt.current_proof()?;
    let clients = rt.maintenance_clients();
    let left = intent(&old, 1, 2)?;
    let right = intent(&old, 1, 3)?;
    let lr = clients[2].reserve(&left, maximum(), &old)?;
    let rr = clients[3].reserve(&right, maximum(), &old)?;
    let barrier = std::sync::Barrier::new(2);
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| {
            barrier.wait();
            clients[1].freeze(&left, &lr, &old)
        });
        let b = scope.spawn(|| {
            barrier.wait();
            clients[1].freeze(&right, &rr, &old)
        });
        (a.join(), b.join())
    });
    let a = a.map_err(|_| Error::StorageUnavailable)?;
    let b = b.map_err(|_| Error::StorageUnavailable)?;
    let (winner, reservation, loser) = match (a, b) {
        (Ok(_), Err(Error::ImmutableConflict)) => (&left, &lr, &right),
        (Err(Error::ImmutableConflict), Ok(_)) => (&right, &rr, &left),
        _ => return Err(Error::Invalid),
    };
    let outcome = resumed(rt, &old, winner, reservation)?;
    let mut competing = outcome.proof.clone();
    let transition = competing
        .epochs
        .first_mut()
        .and_then(|e| e.transition.as_mut())
        .ok_or(Error::Invalid)?;
    transition.intent = loser.clone();
    need(matches!(
        clients[loser.target as usize].activate(&competing),
        Err(Error::Denied)
    ))?;
    need(outcome.package.intent == *winner)?;
    Ok(observation("node.freeze_compare_and_set", 1, 2, 0))
}
fn permanent_absence(rt: &mut Runtime) -> Result<Observation> {
    // The original owner retained A's fifth receipt. Close it before loss so
    // that no pre-outage cache supplies a hidden terminal record to migration.
    need(rt.coordinator.stop(false)? == 0)?;
    need(rt.services.stop(0, false)? == 0)?;
    let reader = actor::Actor::spawn(actor::Inputs {
        executable: rt.config.coordinator.clone(),
        enrollment_helper: Executable {
            path: rt.config.bootstrap.helper.clone(),
            sha256: rt.config.bootstrap.helper_hash,
        },
        owner_transport: rt.config.owner_transport.clone(),
        work: rt.work.join("f"),
        original: rt.config.bootstrap.original.clone(),
        backend: rt.config.bootstrap.backend.clone(),
        kit: rt.fixture.envelope.clone(),
        baseline: None,
        clock: rt.fixture.clock.clone(),
        roster: rt.work.join("roster"),
        pause: None,
        pause_mask: 0,
    })?;
    rt.coordinator = reader;
    let old = rt.current_proof()?;
    let latest = old
        .epochs
        .last()
        .and_then(|epoch| epoch.history.last())
        .ok_or(Error::Invalid)?;
    need(latest.records.len() == 4)?;
    let pair = checked(
        checked(w::Arrangement::genesis(&rt.fixture.enrollment))?.pair(&rt.fixture.enrollment),
    )?;
    need(
        pw::Record::parse(&latest.records[3], &pair)
            .map_err(|_| Error::Denied)?
            .fields()
            .phase
            == pw::RESOLVED_COMMIT,
    )?;
    let outcome = replace(rt, &old, 1)?;
    let captured = outcome
        .package
        .anchor_proof
        .epochs
        .last()
        .and_then(|epoch| epoch.history.last())
        .ok_or(Error::Invalid)?;
    need(captured.records == latest.records)?;
    let mut result = rt.native_handoff(&outcome.proof)?;
    need(
        result.status == "PASS"
            && result.native_mutations.is_some_and(|n| n > 0)
            && result.native_reopens.is_some_and(|n| n > 0),
    )?;
    result.refusal_layer = "native.successor_current_writer";
    result.child_interruptions = Some(result.child_interruptions.unwrap_or(0) + 2);
    Ok(result)
}

fn audit(rt: &Runtime, slot: usize) -> Result<m::Audit13> {
    m::Audit13::parse(&rt.discovery_clients()[slot].call(15, &[])?)
}
fn audit_equal(a: &m::Audit13, b: &m::Audit13) -> Result<()> {
    need(
        a.arrangement == b.arrangement
            && a.migration_spent == b.migration_spent
            && a.hold_objects == b.hold_objects
            && a.hold_bytes == b.hold_bytes
            && a.objects == b.objects
            && a.bytes == b.bytes
            && a.metadata_records == b.metadata_records
            && a.metadata_bytes == b.metadata_bytes
            && a.funded == b.funded,
    )
}
fn copy_ready(
    rt: &Runtime,
    proof: &w::AnchorProof,
    intent: &w::MigrationIntent,
    reserved: &w::Record,
) -> Result<(m::FrozenPackage, w::Record, w::Translation)> {
    let clients = rt.maintenance_clients();
    let source = &clients[intent.survivor as usize];
    let target = &clients[intent.target as usize];
    let package = source.freeze(intent, reserved, proof)?;
    target.install(&package)?;
    for index in 0..package.inventory.items.len() {
        source.copy_entry(target, &package, index)?;
    }
    readback(rt, &clients, &package)?;
    let (ready, mapping) = target.ready(checked(intent.identity())?, &rt.fixture.enrollment)?;
    checked(mapping.verify(&rt.fixture.enrollment, intent, &package.inventory))?;
    need(ready.fields().kind == w::READY && ready.fields().actor == intent.target)?;
    Ok((package, ready, mapping))
}
struct Pause {
    path: PathBuf,
    listener: UnixListener,
}
impl Pause {
    fn create(work: &Path, label: &str) -> Result<Self> {
        let path = work.join(label);
        inside(&path)?;
        need(path.as_os_str().len() <= 100 && !path.exists())?;
        let listener = UnixListener::bind(&path).map_err(|_| Error::StorageUnavailable)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| Error::StorageUnavailable)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| Error::StorageUnavailable)?;
        Ok(Self { path, listener })
    }
    fn reached(&self, work: &Path, label: &str, stage: u8, intent: p::Id) -> Result<UnixStream> {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .map_err(|_| Error::StorageUnavailable)?;
                    let mut event = vec![0; b"PNDRS13PAUSE\x01".len() + 33];
                    stream
                        .read_exact(&mut event)
                        .map_err(|_| Error::PersistenceUncertain)?;
                    write(&work.join(label), &event)?;
                    need(
                        event[..b"PNDRS13PAUSE\x01".len()] == *b"PNDRS13PAUSE\x01"
                            && event[b"PNDRS13PAUSE\x01".len()] == stage
                            && event[b"PNDRS13PAUSE\x01".len() + 1..] == intent,
                    )?;
                    return Ok(stream);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(Error::Busy);
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return Err(Error::StorageUnavailable),
            }
        }
    }
}
impl Drop for Pause {
    fn drop(&mut self) {
        use std::os::unix::fs::FileTypeExt;
        if std::fs::symlink_metadata(&self.path)
            .is_ok_and(|m| m.file_type().is_socket() && m.uid() == unsafe { libc::geteuid() })
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
fn cutover_interruption(rt: &mut Runtime, after_select: bool) -> Result<Observation> {
    let old = rt.current_proof()?;
    let clients = rt.maintenance_clients();
    let proposal = intent(&old, 1, 2)?;
    let reservation = clients[2].reserve(&proposal, maximum(), &old)?;
    retain_intent(&rt.work, "cutover-exact", &proposal, &reservation)?;
    let (package, ready, translation) = copy_ready(rt, &old, &proposal, &reservation)?;
    let source_before = audit(rt, 1)?;
    let target_before = audit(rt, 2)?;
    let clock = rt.fixture.clock.clone();
    if after_select {
        // The real survivor pauses after its durable SELECT batch and before
        // the RPC reply. Its child exit is captured by Services before asserts.
        let pause = Pause::create(&rt.work, "hs")?;
        rt.services.stop(1, false)?;
        rt.services
            .restart_paused(1, &clock, &pause.path, 3, checked(proposal.identity())?)?;
        let selected_enrollment = rt.fixture.enrollment.clone();
        let proposal_id = checked(proposal.identity())?;
        let result = std::thread::scope(|scope| -> Result<Result<w::Record>> {
            let child = scope.spawn(|| {
                clients[1].select(proposal_id, &ready, &translation, &selected_enrollment)
            });
            let held = pause.reached(
                &rt.work,
                "select-durable-event",
                3,
                checked(proposal.identity())?,
            )?;
            let exit = rt.services.stop(1, true)?;
            let result = child.join().map_err(|_| Error::StorageUnavailable)?;
            drop(held);
            need(exit == libc::SIGKILL)?;
            Ok(result)
        })?;
        need(matches!(result, Err(Error::PersistenceUncertain)))?;
        rt.services.restart(1, &clock)?;
        let selected = clients[1].select(
            checked(proposal.identity())?,
            &ready,
            &translation,
            &rt.fixture.enrollment,
        )?;
        need(selected.fields().kind == w::SELECTED)?;
        let after = audit(rt, 1)?;
        need(
            after.migration_spent == source_before.migration_spent
                && after.funded == source_before.funded
                && after.objects == source_before.objects
                && after.bytes == source_before.bytes,
        )?;
        let stable = audit(rt, 1)?;
        need(
            clients[1]
                .select(
                    checked(proposal.identity())?,
                    &ready,
                    &translation,
                    &rt.fixture.enrollment,
                )?
                .bytes()
                == selected.bytes(),
        )?;
        audit_equal(&stable, &audit(rt, 1)?)?;
    } else {
        // READY is genuine and independently read back; no SELECT request has
        // occurred when the destination child is killed and reopened.
        let source_object = first_object(&old, 1)?;
        let before = fetch(rt, 1, source_object)?;
        let frozen_state = audit(rt, 1)?;
        let exit = rt.services.stop(2, true)?;
        need(exit == libc::SIGKILL)?;
        rt.services.restart(2, &clock)?;
        audit_equal(&target_before, &audit(rt, 2)?)?;
        need(fetch(rt, 1, source_object)? == before)?;
        audit_equal(&frozen_state, &audit(rt, 1)?)?;
        need(matches!(
            snapshot(rt, 1, &checked(proposal.old.pair(&rt.fixture.enrollment))?),
            Err(Error::Stale)
        ))?;
        let (retry, mapping) =
            clients[2].ready(checked(proposal.identity())?, &rt.fixture.enrollment)?;
        need(
            retry.bytes() == ready.bytes()
                && checked(mapping.encode())? == checked(translation.encode())?,
        )?;
    }
    let outcome = resumed(rt, &old, &proposal, &reservation)?;
    need(
        checked(outcome.package.inventory.commitment())?
            == checked(package.inventory.commitment())?
            && outcome.package.freeze.bytes() == package.freeze.bytes(),
    )?;
    let selected = outcome.proof.epochs[0]
        .transition
        .as_ref()
        .ok_or(Error::Invalid)?;
    need(selected.records[0] == reservation.bytes())?;
    let final_source = audit(rt, 1)?;
    let final_target = audit(rt, 2)?;
    let retry = resumed(rt, &old, &proposal, &reservation)?;
    need(checked(retry.proof.encode())? == checked(outcome.proof.encode())?)?;
    audit_equal(&final_source, &audit(rt, 1)?)?;
    audit_equal(&final_target, &audit(rt, 2)?)?;
    Ok(observation(
        "node.durable_selection_retry",
        1,
        if after_select { 0 } else { 1 },
        1,
    ))
}
fn unknown_decision(rt: &mut Runtime) -> Result<Observation> {
    let known = rt.current_proof()?;
    let mut trust = directory(d::DirectoryTrust::new(
        rt.fixture.enrollment.network,
        rt.fixture.enrollment.directory_key,
    ))?;
    checked(
        checked(known.verify(&rt.fixture.enrollment, &mut trust, now(rt)?))?.activation_state(),
    )?;
    let unknown = rt.coordinator.prepare_unknown()?;
    let mut trust = directory(d::DirectoryTrust::new(
        rt.fixture.enrollment.network,
        rt.fixture.enrollment.directory_key,
    ))?;
    let anchor = checked(unknown.verify(&rt.fixture.enrollment, &mut trust, now(rt)?))?;
    need(matches!(
        anchor.activation_state(),
        Err(w::Error::UnknownDecision)
    ))?;
    let last = unknown
        .epochs
        .last()
        .and_then(|e| e.history.last())
        .ok_or(Error::Invalid)?;
    need(last.records.len() == 2)?;
    let pair = anchor.pair().clone();
    for (raw, phase) in last.records.iter().zip([pw::PREPARED_A, pw::PREPARED_B]) {
        need(
            pw::Record::parse(raw, &pair)
                .map_err(|_| Error::Denied)?
                .fields()
                .phase
                == phase,
        )?;
    }
    let prepared = snapshot(rt, 1, &pair)?;
    need(prepared.pending != [0; 32] && !prepared.ready)?;
    let object = first_object(&known, 1)?;
    let retained = fetch(rt, 1, object)?;
    rt.services.stop(0, true)?;
    let clients = rt.maintenance_clients();
    let proposal = intent(&unknown, 1, 2)?;
    let reservation = clients[2].reserve(&proposal, maximum(), &unknown)?;
    let (package, ready, mapping) = copy_ready(rt, &unknown, &proposal, &reservation)?;
    need(
        package
            .inventory
            .items
            .iter()
            .any(|entry| entry.kind != w::OBJECT),
    )?;
    need(matches!(
        clients[1].select(
            checked(proposal.identity())?,
            &ready,
            &mapping,
            &rt.fixture.enrollment
        ),
        Err(Error::Denied)
    ))?;
    need(matches!(clients[2].activate(&unknown), Err(Error::Denied)))?;
    need(matches!(snapshot(rt, 1, &pair), Err(Error::Stale)))?;
    need(fetch(rt, 1, object)? == retained)?;
    super::native_cases::unknown_decision_current_refusal(rt)?;
    Ok(observation("native.unknown_old_decision", 1, 5, 1))
}
fn copies_before_switch(rt: &mut Runtime) -> Result<Observation> {
    let old = rt.current_proof()?;
    let clients = rt.maintenance_clients();
    let proposal = intent(&old, 1, 2)?;
    let reservation = clients[2].reserve(&proposal, maximum(), &old)?;
    let package = clients[1].freeze(&proposal, &reservation, &old)?;
    clients[2].install(&package)?;
    need(matches!(
        clients[2].ready(checked(proposal.identity())?, &rt.fixture.enrollment),
        Err(Error::Busy)
    ))?;
    let empty = w::Translation {
        entries: Vec::new(),
    };
    need(matches!(
        clients[1].select(
            checked(proposal.identity())?,
            &reservation,
            &empty,
            &rt.fixture.enrollment
        ),
        Err(Error::Denied)
    ))?;
    for index in 0..package.inventory.items.len() {
        clients[1].copy_entry(&clients[2], &package, index)?;
    }
    readback(rt, &clients, &package)?;
    let (ready, mapping) =
        clients[2].ready(checked(proposal.identity())?, &rt.fixture.enrollment)?;
    // A genuine survivor signature is not the replacement's READY promise.
    need(matches!(
        clients[1].select(
            checked(proposal.identity())?,
            &package.freeze,
            &mapping,
            &rt.fixture.enrollment
        ),
        Err(Error::Denied)
    ))?;
    let selected = clients[1].select(
        checked(proposal.identity())?,
        &ready,
        &mapping,
        &rt.fixture.enrollment,
    )?;
    let ack = clients[2].acknowledge(
        checked(proposal.identity())?,
        &selected,
        &rt.fixture.enrollment,
    )?;
    need(
        selected.fields().actor == 1 && ack.fields().actor == 2 && selected.bytes() != ack.bytes(),
    )?;
    let outcome = resumed(rt, &old, &proposal, &reservation)?;
    need(
        outcome.proof.epochs[0]
            .transition
            .as_ref()
            .ok_or(Error::Invalid)?
            .records[3]
            == selected.bytes(),
    )?;
    // Old source ciphertext still exists after selection, independently read.
    readback(rt, &clients, &package)?;
    Ok(observation("node.distinct_ready_promises", 1, 3, 0))
}
fn retention_accounting(rt: &mut Runtime) -> Result<Observation> {
    let old = rt.current_proof()?;
    let clients = rt.maintenance_clients();
    let object = first_object(&old, 1)?;
    let original = fetch(rt, 1, object)?;
    let proposal = intent(&old, 1, 2)?;
    let before = audit(rt, 2)?;
    let full = maximum();
    // Capture the exact request and its whole proof before launching the
    // actual target. Stage six is after debit/hold WAL, before any signature.
    let mut exact = checked(proposal.encode())?;
    blob(&mut exact, &checked(old.encode())?)?;
    write(&rt.work.join("reserve-presign-request"), &exact)?;
    let pause = Pause::create(&rt.work, "hr")?;
    let clock = rt.fixture.clock.clone();
    need(rt.services.stop(2, false)? == 0)?;
    rt.services
        .restart_paused(2, &clock, &pause.path, 6, checked(proposal.identity())?)?;
    let result = std::thread::scope(|scope| -> Result<Result<w::Record>> {
        let worker = scope.spawn(|| clients[2].reserve(&proposal, full, &old));
        let held = pause.reached(
            &rt.work,
            "reserve-presign-durable-event",
            6,
            checked(proposal.identity())?,
        )?;
        let exit = rt.services.stop(2, true)?;
        let result = worker.join().map_err(|_| Error::StorageUnavailable)?;
        drop(held);
        need(exit == libc::SIGKILL)?;
        Ok(result)
    })?;
    need(matches!(result, Err(Error::PersistenceUncertain)))?;
    rt.services.restart(2, &clock)?;
    let pending = audit(rt, 2)?;
    need(
        pending.migration_spent > before.migration_spent
            && pending.hold_objects == full.objects + full.completion_objects
            && pending.hold_bytes > before.hold_bytes,
    )?;
    let reservation = clients[2].reserve(&proposal, full, &old)?;
    let charged = audit(rt, 2)?;
    need(
        charged.migration_spent == pending.migration_spent
            && charged.hold_objects == pending.hold_objects
            && charged.hold_bytes == pending.hold_bytes
            && charged.funded == pending.funded
            && charged.objects == pending.objects
            && charged.bytes == pending.bytes,
    )?;
    need(clients[2].reserve(&proposal, full, &old)?.bytes() == reservation.bytes())?;
    audit_equal(&charged, &audit(rt, 2)?)?;
    need(matches!(
        clients[2].reserve(&intent(&old, 1, 2)?, maximum(), &old),
        Err(Error::Busy)
    ))?;
    audit_equal(&charged, &audit(rt, 2)?)?;
    advance_clock(&clock, 101, 1001)?;
    need(matches!(
        clients[3].reserve(&intent(&old, 1, 3)?, maximum(), &old),
        Err(Error::Denied)
    ))?;
    need(clients[2].reserve(&proposal, full, &old)?.bytes() == reservation.bytes())?;
    audit_equal(&charged, &audit(rt, 2)?)?;
    need(fetch(rt, 1, object)? == original)?;
    Ok(observation("node.durable_retention_accounting", 1, 2, 1))
}

fn drain_body(proposal: &w::MigrationIntent, proof: &w::AnchorProof) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    blob(&mut body, &checked(proposal.encode())?)?;
    blob(&mut body, &checked(proof.encode())?)?;
    Ok(body)
}
fn drain(
    rt: &Runtime,
    slot: usize,
    proposal: &w::MigrationIntent,
    proof: &w::AnchorProof,
) -> Result<m::RetirementView> {
    m::RetirementView::parse(
        &rt.maintenance_clients()[slot].call(14, &drain_body(proposal, proof)?)?,
        &rt.fixture.enrollment,
    )
}
fn export_retirement(source: &Client, view: &m::RetirementView, index: usize) -> Result<Vec<u8>> {
    let item = view.inventory.items.get(index).ok_or(Error::Invalid)?;
    let mut request = checked(view.intent.identity())?.to_vec();
    request.extend((index as u64).to_be_bytes());
    let raw = source.call(m::EXPORT_PAGE, &request)?;
    let mut cursor = Cursor { raw: &raw, at: 0 };
    need(cursor.take(1)? == [item.kind] && cursor.take(32)? == item.key)?;
    let payload = cursor.blob(m::MAX_METADATA)?.to_vec();
    cursor.end()?;
    need(
        payload.len() as u64 == item.length
            && p::hash(&payload, &Metrics::default()) == item.digest,
    )?;
    Ok(payload)
}
fn retained_retirement_object(
    source: &Client,
    view: &m::RetirementView,
    object: p::Id,
) -> Result<Vec<u8>> {
    let index = view
        .inventory
        .items
        .iter()
        .position(|item| item.kind == w::OBJECT && item.key == object)
        .ok_or(Error::MissingObject)?;
    export_retirement(source, view, index)
}
fn retirement_begin(
    client: &Client,
    view: &m::RetirementView,
    proof: &w::AnchorProof,
) -> Result<()> {
    let mut body = vec![0];
    blob(&mut body, &view.encode()?)?;
    blob(&mut body, &checked(proof.encode())?)?;
    let output = client.call(16, &body)?;
    need(output == view.identity())
}
fn retirement_item(
    source: &Client,
    target: &Client,
    view: &m::RetirementView,
    index: usize,
) -> Result<()> {
    let bytes = export_retirement(source, view, index)?;
    let mut body = vec![1];
    body.extend(view.identity());
    body.extend((index as u64).to_be_bytes());
    blob(&mut body, &bytes)?;
    need(target.call(16, &body)?.is_empty())
}
fn retirement_ready(
    client: &Client,
    view: &m::RetirementView,
    enrollment: &w::Enrollment,
) -> Result<(w::Record, w::Translation)> {
    let mut body = vec![2];
    body.extend(view.identity());
    let raw = client.call(16, &body)?;
    let mut cursor = Cursor { raw: &raw, at: 0 };
    let promise = checked(w::Record::parse(cursor.blob(451)?, enrollment))?;
    let translation = checked(w::Translation::parse(cursor.blob(w::MAX_WIRE_BYTES)?))?;
    cursor.end()?;
    Ok((promise, translation))
}
fn retirement_check(
    source: &Client,
    view: &m::RetirementView,
    proof: &w::AnchorProof,
    coverage: &[(w::Record, w::Translation); 2],
) -> Result<Vec<u8>> {
    let mut body = checked(view.intent.identity())?.to_vec();
    blob(&mut body, &checked(proof.encode())?)?;
    for (record, mapping) in coverage {
        blob(&mut body, record.bytes())?;
        blob(&mut body, &checked(mapping.encode())?)?;
    }
    source.call(m::RETIREMENT_CHECK, &body)
}
fn full_retirement_coverage(
    rt: &Runtime,
    view: &m::RetirementView,
    proof: &w::AnchorProof,
) -> Result<[(w::Record, w::Translation); 2]> {
    let clients = rt.maintenance_clients();
    let source = &clients[view.inventory.source as usize];
    let mut coverage = Vec::new();
    for slot in view.intent.new.slots {
        let target = &clients[slot as usize];
        retirement_begin(target, view, proof)?;
        for index in 0..view.inventory.items.len() {
            retirement_item(source, target, view, index)?;
        }
        let promise = retirement_ready(target, view, &rt.fixture.enrollment)?;
        need(
            promise.0.fields().actor == slot
                && promise.0.fields().inventory == checked(view.inventory.commitment())?,
        )?;
        // Independently read the signed destination associations and payloads;
        // the retiring actor itself consumes only the two signed messages.
        for mapping in &promise.1.entries {
            let object: p::Id = mapping.destination[170..202]
                .try_into()
                .map_err(|_| Error::Invalid)?;
            let (receipt, bytes) = fetch(rt, slot as usize, object)?;
            need(receipt == mapping.destination)?;
            let source_digest: p::Id = mapping.source[206..238]
                .try_into()
                .map_err(|_| Error::Invalid)?;
            need(p::hash(&bytes, &Metrics::default()) == source_digest)?;
        }
        coverage.push(promise);
    }
    coverage.try_into().map_err(|_| Error::Invalid)
}
fn graceful_drain(rt: &mut Runtime) -> Result<Observation> {
    let old = rt.current_proof()?;
    let proposal = intent(&old, 1, 2)?;
    let clients = rt.maintenance_clients();
    let initial_arrangement = Some(checked(proposal.old.identity())?);
    let oldobject = first_object(&old, 0)?;
    let oldbytes = fetch(rt, 0, oldobject)?;
    let encrypted = read(&rt.fixture.envelope, 262144)?;
    let encrypted = &encrypted[..encrypted.len().min(65536)];
    let object = l::random()?;
    let request = l::random()?;
    let (reserve, _) = admission_permissions(rt, 0)?;
    let body = a::reserve_body(
        object,
        encrypted.len() as u32,
        p::hash(encrypted, &Metrics::default()),
        now(rt)? + 30,
    );
    let ticket = funded(rt, 0, initial_arrangement, 1, reserve, request, &body)?;
    need(ticket.len() == a::TICKET_LEN)?;
    need(matches!(
        clients[0].call(14, &drain_body(&proposal, &old)?),
        Err(Error::Busy)
    ))?;
    let blocked = a::reserve_body(
        l::random()?,
        1,
        p::hash(&[0], &Metrics::default()),
        now(rt)? + 30,
    );
    need(matches!(
        funded(
            rt,
            0,
            initial_arrangement,
            1,
            reserve,
            l::random()?,
            &blocked
        ),
        Err(Error::Stale)
    ))?;
    need(
        funded(rt, 0, initial_arrangement, 1, reserve, request, &body)? == ticket
            && fetch(rt, 0, oldobject)? == oldbytes,
    )?;
    let mut materialize = ticket.clone();
    materialize.extend(encrypted);
    let completed = funded(
        rt,
        0,
        initial_arrangement,
        2,
        reserve,
        request,
        &materialize,
    )?;
    let domain = &rt.fixture.domains[0];
    let receipt = p::Receipt::verify(
        &completed,
        domain.catalog.pin(),
        domain.catalog.namespace(),
        &object,
        &Metrics::default(),
    )?;
    receipt.verify_bytes(encrypted, &Metrics::default())?;
    need(
        funded(
            rt,
            0,
            initial_arrangement,
            2,
            reserve,
            request,
            &materialize,
        )? == completed,
    )?;
    let view = drain(rt, 0, &proposal, &old)?;
    need(
        view.inventory.source == 0
            && view
                .inventory
                .items
                .iter()
                .any(|item| item.kind == w::OBJECT && item.key == object),
    )?;
    let reservation = clients[2].reserve(&proposal, maximum(), &old)?;
    let outcome = resumed(rt, &old, &proposal, &reservation)?;
    let coverage = full_retirement_coverage(rt, &view, &outcome.proof)?;
    need(
        retirement_check(&clients[0], &view, &outcome.proof, &coverage)?
            .starts_with(b"PNDRM13-RETIREMENT-ELIGIBLE\x01"),
    )?;
    need(
        matches!(fetch(rt, 0, object), Err(Error::Stale))
            && matches!(fetch(rt, 0, oldobject), Err(Error::Stale)),
    )?;
    need(
        retained_retirement_object(&clients[0], &view, object)? == encrypted
            && retained_retirement_object(&clients[0], &view, oldobject)? == oldbytes.1,
    )?;
    Ok(observation("node.drain_admission_only", 2, 2, 0))
}
fn retirement_message_only(rt: &mut Runtime) -> Result<Observation> {
    let old = rt.current_proof()?;
    let proposal = intent(&old, 1, 2)?;
    let clients = rt.maintenance_clients();
    let view = drain(rt, 0, &proposal, &old)?;
    need(view.inventory.source == 0 && view.frozen.fields().actor == 0)?;
    let sourceobject = first_object(&old, 0)?;
    let sourcebytes = fetch(rt, 0, sourceobject)?;
    let source_accounting = audit(rt, 0)?;
    let reservation = clients[2].reserve(&proposal, maximum(), &old)?;
    let outcome = resumed(rt, &old, &proposal, &reservation)?;
    // Missing retirement coverage is a real target refusal, not a missing
    // controller expectation. The same target succeeds after exact copying.
    retirement_begin(&clients[2], &view, &outcome.proof)?;
    need(matches!(
        retirement_ready(&clients[2], &view, &rt.fixture.enrollment),
        Err(Error::Busy)
    ))?;
    let coverage = full_retirement_coverage(rt, &view, &outcome.proof)?;
    need(
        coverage[0].0.fields().actor == 1
            && coverage[1].0.fields().actor == 2
            && coverage[0].0.bytes() != coverage[1].0.bytes(),
    )?;
    let wrong = [
        (coverage[0].0.clone(), coverage[0].1.clone()),
        (coverage[0].0.clone(), coverage[0].1.clone()),
    ];
    need(matches!(
        retirement_check(&clients[0], &view, &outcome.proof, &wrong),
        Err(Error::Denied)
    ))?;
    // A different canonical intent cannot borrow the existing successor proof.
    let mut foreign = view.clone();
    foreign.intent.request = l::random()?;
    need(matches!(
        retirement_check(&clients[0], &foreign, &outcome.proof, &coverage),
        Err(Error::Denied)
    ))?;
    let receipt = retirement_check(&clients[0], &view, &outcome.proof, &coverage)?;
    need(receipt.starts_with(b"PNDRM13-RETIREMENT-ELIGIBLE\x01"))?;
    need(
        retirement_check(&clients[0], &view, &outcome.proof, &coverage)? == receipt
            && matches!(fetch(rt, 0, sourceobject), Err(Error::Stale)),
    )?;
    let retained = audit(rt, 0)?;
    need(
        retained.objects == source_accounting.objects
            && retained.bytes == source_accounting.bytes
            && retained.funded == source_accounting.funded
            && retained.migration_spent == source_accounting.migration_spent,
    )?;
    need(retained_retirement_object(&clients[0], &view, sourceobject)? == sourcebytes.1)?;
    Ok(observation("node.retirement_message_coverage", 1, 3, 0))
}

fn recovered_native_data(actor: &actor::Actor) -> Result<(Vec<u8>, Vec<u8>)> {
    let raw = actor.call(13, &[])?;
    let mut cursor = Cursor { raw: &raw, at: 0 };
    cursor.tag(b"PNDRS13D\x01")?;
    cursor.blob(w::MAX_PROOF_BYTES)?;
    let archive = cursor.path()?;
    let descriptor = cursor.path()?;
    cursor.path()?;
    cursor.end()?;
    Ok((read(&archive, 1_300_000)?, read(&descriptor, 4096)?))
}

// The horizon schedule uses authenticated normal catalog/GET transports only.
// No service database or another actor's live Store supplies its closure.
fn retention_catalog(
    rt: &Runtime,
    slot: usize,
) -> Result<pndr_mailbox::catalog::VerifiedCatalogPrefix> {
    use pndr_mailbox::catalog as c;
    let enrollment = &rt.fixture.domains[slot].catalog;
    let client = &rt.discovery_clients()[slot];
    let metrics = Metrics::default();
    let challenge = l::random()?;
    let response = client.exchange(&c::request(1, enrollment.discover(), challenge, &[])?)?;
    let raw = c::response_body(&response, 1, &challenge)?;
    let head = c::Head::verify(raw, enrollment, &challenge, &metrics)?;
    let mut verifier = c::Verifier::begin(enrollment.clone(), raw, challenge, None, &metrics)
        .map_err(|_| Error::Denied)?;
    let mut offset = 0;
    while offset < head.count() {
        let query = l::random()?;
        let limit = enrollment.discover().max_page();
        let response = client.exchange(&c::request(
            2,
            enrollment.discover(),
            query,
            &c::page_body(&head, offset, limit),
        )?)?;
        verifier
            .accept(
                c::response_body(&response, 2, &query)?,
                query,
                limit,
                &metrics,
            )
            .map_err(|_| Error::Denied)?;
        offset = (offset + u64::from(limit)).min(head.count());
    }
    verifier.finish().map_err(|_| Error::Denied)
}

struct RetentionObject {
    object: p::Id,
    receipt: Vec<u8>,
    bytes: Vec<u8>,
    relay_expiry: u64,
}
fn retention_objects(rt: &Runtime, slot: usize, relay_expiry: u64) -> Result<Vec<RetentionObject>> {
    let catalog = retention_catalog(rt, slot)?;
    let mut objects = Vec::new();
    for receipt in catalog.objects() {
        let object = receipt.fields().object;
        let (actual, bytes) = fetch(rt, slot, object)?;
        need(actual == receipt.bytes())?;
        objects.push(RetentionObject {
            object,
            receipt: actual,
            bytes,
            relay_expiry,
        });
    }
    need(!objects.is_empty())?;
    Ok(objects)
}
fn retention_check(
    rt: &Runtime,
    slot: usize,
    objects: &[RetentionObject],
    current: bool,
) -> Result<()> {
    let catalog = retention_catalog(rt, slot)?;
    let at = now(rt)?;
    for object in objects {
        let receipt = catalog
            .objects()
            .iter()
            .find(|receipt| receipt.fields().object == object.object)
            .ok_or(Error::MissingObject)?;
        need(receipt.bytes() == object.receipt)?;
        need(fetch(rt, slot, object.object)? == (object.receipt.clone(), object.bytes.clone()))?;
        let association = a::Association::from_receipt(receipt);
        let sets: Vec<_> = catalog
            .retained_sets()
            .iter()
            .filter(|set| set.fields().members.contains(&association))
            .collect();
        need(!sets.is_empty())?;
        if current {
            need(sets.iter().any(|set| set.current_at(at).is_ok()))?;
        } else {
            for set in sets {
                need(matches!(set.current_at(at), Err(Error::Denied)))?;
            }
        }
    }
    Ok(())
}

fn expire_retained_objects(
    rt: &Runtime,
    slot: usize,
    arrangement: p::Id,
    objects: &[RetentionObject],
) -> Result<()> {
    let domain = &rt.fixture.domains[slot];
    for object in objects {
        let receipt = p::Receipt::verify(
            &object.receipt,
            domain.catalog.pin(),
            domain.catalog.namespace(),
            &object.object,
            &Metrics::default(),
        )?;
        let fields = receipt.fields();
        let reserve = domain
            .permissions
            .iter()
            .find(|permission| {
                permission.fields().right == 1 && permission.fields().stage == fields.put_grant
            })
            .ok_or(Error::Denied)?;
        let permission = reserve.fields();
        // Both known admissions originate in this fresh schedule at101:
        // maintained coordinator deposits expire at141; pending chunks at131.
        // Exact signed ticket verification establishes this, not the clock alone.
        let expected = a::TicketFields {
            namespace: fields.namespace,
            account: permission.account,
            policy: permission.policy,
            stage: fields.put_grant,
            request: fields.put_request,
            object: fields.object,
            digest: fields.digest,
            generation: fields.generation,
            length: fields.length,
            admitted_at: 101,
            expires: object.relay_expiry,
        };
        let ticket = funded(
            rt,
            slot,
            Some(arrangement),
            1,
            reserve,
            fields.put_request,
            &a::reserve_body(
                fields.object,
                fields.length,
                fields.digest,
                object.relay_expiry,
            ),
        )?;
        a::Ticket::verify(
            &ticket,
            domain.catalog.pin(),
            &expected,
            &Metrics::default(),
        )?;
        need(
            funded(
                rt,
                slot,
                Some(arrangement),
                6,
                reserve,
                fields.put_request,
                &ticket,
            )? == ticket,
        )?;
    }
    Ok(())
}

fn s20_retention_horizon(rt: &mut Runtime) -> Result<Observation> {
    need(rt.config.native.nd1_worker.is_some() && now(rt)? == 101)?;
    let original = stage(
        "S20_HORIZON_ORIGINAL_NATIVE",
        recovered_native_data(&rt.coordinator),
    )?;
    let proof = rt.current_proof()?;
    let arrangement =
        checked(checked(w::Arrangement::genesis(&rt.fixture.enrollment))?.identity())?;
    // The initialized native consumer already authenticated this exact
    // finalized-unimported note/reference/key closure without installing it.
    let mut retained = [
        retention_objects(rt, 0, 141)?,
        retention_objects(rt, 1, 141)?,
    ];
    let pending_path = rt
        .config
        .native
        .pending_archive
        .as_ref()
        .ok_or(Error::Invalid)?;
    let pending = read(pending_path, 1_300_000)?;
    need(!pending.is_empty())?;
    let binding = pw::NativeBinding::parse(&read(
        &pending_path
            .parent()
            .ok_or(Error::Invalid)?
            .join("native-binding.bin"),
        201,
    )?)
    .map_err(|_| Error::Denied)?;
    need(
        binding.archive_length == pending.len() as u64
            && binding.archive_digest == p::hash(&pending, &Metrics::default()),
    )?;
    // Only age-encrypted financial archive bytes enter provider storage. The
    // native descriptor, wrapping identity and seed stay in the private source.
    for slot in 0..2 {
        let mut readback = Vec::with_capacity(pending.len());
        for chunk in pending.chunks(p::MAX_OBJECT) {
            let object = stage(
                "S20_HORIZON_PENDING_ADMISSION",
                admit_exact_protect(rt, slot, Some(arrangement), chunk),
            )?;
            let (receipt, bytes) = fetch(rt, slot, object)?;
            need(bytes == chunk)?;
            readback.extend_from_slice(&bytes);
            retained[slot].push(RetentionObject {
                object,
                receipt,
                bytes,
                relay_expiry: 131,
            });
        }
        need(readback == pending)?;
        retention_check(rt, slot, &retained[slot], true)?;
    }
    let before = [audit(rt, 0)?, audit(rt, 1)?];
    advance_clock(&rt.fixture.clock, 101, 142)?;
    for slot in 0..2 {
        stage(
            "S20_HORIZON_ACTUAL_RELAY_EXPIRY",
            expire_retained_objects(rt, slot, arrangement, &retained[slot]),
        )?;
        let mut expected = m::Audit13::parse(&before[slot].encode())?;
        // Expiry records a clock floor only; no materialized financial hold,
        // lifetime identity, protection membership, charge or byte is released.
        expected.funded[13] = expected.funded[13].max(142);
        audit_equal(&expected, &audit(rt, slot)?)?;
        need(rt.services.stop(slot, false)? == 0)?;
        rt.services.restart(slot, &rt.fixture.clock)?;
        audit_equal(&expected, &audit(rt, slot)?)?;
        retention_check(rt, slot, &retained[slot], true)?;
        audit_equal(&expected, &audit(rt, slot)?)?;
    }
    // Cold original-only recovery follows the normal coordinator and native
    // note importer after TTL. No latest locator/object list is a client input.
    need(rt.coordinator.stop(false)? == 0)?;
    rt.coordinator = actor::Actor::spawn(actor::Inputs {
        executable: rt.config.coordinator.clone(),
        enrollment_helper: Executable {
            path: rt.config.bootstrap.helper.clone(),
            sha256: rt.config.bootstrap.helper_hash,
        },
        owner_transport: rt.config.owner_transport.clone(),
        work: rt.work.join("h"),
        original: rt.config.bootstrap.original.clone(),
        backend: rt.config.bootstrap.backend.clone(),
        kit: rt.fixture.envelope.clone(),
        baseline: None,
        clock: rt.fixture.clock.clone(),
        roster: rt.work.join("roster"),
        pause: None,
        pause_mask: 0,
    })?;
    need(
        stage(
            "S20_HORIZON_ORIGINAL_ONLY_RESTORE",
            recovered_native_data(&rt.coordinator),
        )? == original,
    )?;
    let mut observed = stage(
        "S20_HORIZON_NORMAL_NATIVE_IMPORT",
        native_cases::s20_note_import(rt, rt.coordinator.endpoint()),
    )?;
    for slot in 0..2 {
        retention_check(rt, slot, &retained[slot], true)?;
        let after = audit(rt, slot)?;
        need(
            after.objects >= before[slot].objects
                && after.bytes >= before[slot].bytes
                && after.funded[0] >= before[slot].funded[0]
                && after.funded[5] >= before[slot].funded[5]
                && after.funded[8] >= before[slot].funded[8],
        )?;
    }
    let promised = [audit(rt, 0)?, audit(rt, 1)?];
    advance_clock(&rt.fixture.clock, 142, 1001)?;
    need(matches!(rt.coordinator.discover(), Err(Error::Denied)))?;
    for slot in 0..2 {
        retention_check(rt, slot, &retained[slot], false)?;
        // A fresh unsupported promise refuses before charge/refund/counter
        // mutation. This does not reinterpret expired bytes as current service.
        let receipt = p::Receipt::verify(
            &retained[slot][0].receipt,
            rt.fixture.domains[slot].catalog.pin(),
            rt.fixture.domains[slot].catalog.namespace(),
            &retained[slot][0].object,
            &Metrics::default(),
        )?;
        let sponsor = rt.fixture.domains[slot]
            .permissions
            .iter()
            .find(|permission| {
                permission.fields().right == 2
                    && permission.fields().stage == receipt.fields().put_grant
            })
            .ok_or(Error::Denied)?;
        need(matches!(
            funded(
                rt,
                slot,
                Some(arrangement),
                3,
                sponsor,
                l::random()?,
                &a::protect_body(1000, &[a::Association::from_receipt(&receipt)])?
            ),
            Err(Error::Busy)
        ))?;
        audit_equal(&promised[slot], &audit(rt, slot)?)?;
        need(rt.services.stop(slot, false)? == 0)?;
        rt.services.restart(slot, &rt.fixture.clock)?;
        retention_check(rt, slot, &retained[slot], false)?;
        audit_equal(&promised[slot], &audit(rt, slot)?)?;
    }
    // No migration/retirement happened in this schedule. At the expired service
    // horizon the original complete objects still serve normal authenticated GET.
    need(proof.epochs.len() == 1)?;
    observed.refusal_layer = "node.relay_expiry_financial_horizon_native_import";
    observed.positive_controls = Some(4);
    observed.intended_refusals = Some(3);
    observed.child_interruptions = Some(0);
    Ok(observed)
}

fn replacement_retirement(rt: &mut Runtime, rotation: bool) -> Result<Observation> {
    need(rt.config.native.nd1_worker.is_some())?;
    if rotation {
        need(rt.config.native.rotation.is_some() && now(rt)? == 101)?;
        // Bootstrap has already admitted/protected the genuine generation-one
        // pending native archive. The new key is generated only in this child.
        advance_clock(&rt.fixture.clock, 101, 201)?;
        stage(
            "S21_AUTHENTICATED_ROTATION",
            native_cases::s21_rotate_delivery(rt),
        )?;
    }
    let original = stage(
        "S20_ORIGINAL_NATIVE",
        recovered_native_data(&rt.coordinator),
    )?;
    let old = rt.current_proof()?;
    let proposal = intent(&old, 1, 2)?;
    let clients = rt.maintenance_clients();
    // Exercise an actual A-only financial delivery obligation that the normal
    // B→C migration cannot cover by duplicating B's preexisting baseline.
    // These are the genuine encrypted note/reference frames read back by the
    // native initializer; no new opaque scratch payload is invented here.
    let readback = read(&rt.work.join("s20-original-note-readback"), 16384)?;
    let mut parsed = Cursor {
        raw: &readback,
        at: 0,
    };
    parsed.tag(b"PNDRS20-ND1-READBACK\x01")?;
    for _ in 0..4 {
        parsed.blob(4096)?;
    }
    let note_frame = parsed.blob(4096)?.to_vec();
    let reference_frame = parsed.blob(4096)?.to_vec();
    parsed.end()?;
    let arrangement = Some(checked(proposal.old.identity())?);
    let mut additional = Vec::new();
    for frame in [note_frame, reference_frame] {
        let object = admit_exact_protect(rt, 0, arrangement, &frame)?;
        need(matches!(fetch(rt, 1, object), Err(Error::MissingObject)))?;
        additional.push((object, frame));
    }
    let sourceobject = first_object(&old, 0)?;
    let sourcebytes = fetch(rt, 0, sourceobject)?;
    // A's own immutable cut, including prepared obligations, is obtained over
    // its authenticated maintenance transport before any replacement begins.
    let view = stage("S20_DRAIN", drain(rt, 0, &proposal, &old))?;
    need(view.inventory.source == 0 && view.frozen.fields().actor == 0)?;
    for (object, _) in &additional {
        need(
            view.inventory
                .items
                .iter()
                .any(|item| item.kind == w::OBJECT && item.key == *object),
        )?;
    }
    let source_before = audit(rt, 0)?;
    let reservation = clients[2].reserve(&proposal, maximum(), &old)?;
    retain_intent(&rt.work, "s20-exact-handoff", &proposal, &reservation)?;
    let (package, ready, translation) = stage(
        "S20_COPY_READY",
        copy_ready(rt, &old, &proposal, &reservation),
    )?;
    // One deliberate interruption: READY is durable but SELECT has not run.
    // A remains readable and indispensable through this process interruption.
    need(fetch(rt, 0, sourceobject)? == sourcebytes)?;
    let target_before = audit(rt, 2)?;
    need(rt.services.stop(2, true)? == libc::SIGKILL)?;
    rt.services.restart(2, &rt.fixture.clock)?;
    stage(
        "S20_TARGET_REOPEN_ACCOUNTING",
        audit_equal(&target_before, &audit(rt, 2)?),
    )?;
    need(fetch(rt, 0, sourceobject)? == sourcebytes)?;
    let (again, again_mapping) =
        clients[2].ready(checked(proposal.identity())?, &rt.fixture.enrollment)?;
    stage(
        "S20_EXACT_READY_RETRY",
        need(
            again.bytes() == ready.bytes()
                && checked(again_mapping.encode())? == checked(translation.encode())?,
        ),
    )?;
    let outcome = stage(
        "S20_SELECT_RESUME",
        resumed(rt, &old, &proposal, &reservation),
    )?;
    need(
        outcome.package.freeze.bytes() == package.freeze.bytes()
            && checked(outcome.package.inventory.commitment())?
                == checked(package.inventory.commitment())?,
    )?;
    // A's entire frozen view must be covered, even where B's migration source
    // had different original object names for the same ciphertext.
    retirement_begin(&clients[2], &view, &outcome.proof)?;
    stage(
        "S20_INCOMPLETE_COVERAGE_REFUSAL",
        need(matches!(
            retirement_ready(&clients[2], &view, &rt.fixture.enrollment),
            Err(Error::Busy)
        )),
    )?;
    need(fetch(rt, 0, sourceobject)? == sourcebytes)?;
    let coverage = stage(
        "S20_RETIREMENT_COVERAGE",
        full_retirement_coverage(rt, &view, &outcome.proof),
    )?;
    for (object, frame) in &additional {
        for (record, mapping) in &coverage {
            let entry = mapping
                .entries
                .iter()
                .find(|entry| entry.source[170..202] == *object)
                .ok_or(Error::Invalid)?;
            let destination = entry.destination[170..202]
                .try_into()
                .map_err(|_| Error::Invalid)?;
            need(fetch(rt, record.fields().actor as usize, destination)?.1 == *frame)?;
        }
    }
    let duplicate = [
        (coverage[0].0.clone(), coverage[0].1.clone()),
        (coverage[0].0.clone(), coverage[0].1.clone()),
    ];
    stage(
        "S20_DUPLICATE_DOMAIN_REFUSAL",
        need(matches!(
            retirement_check(&clients[0], &view, &outcome.proof, &duplicate),
            Err(Error::Denied)
        )),
    )?;
    let mut foreign = view.clone();
    foreign.intent.request = l::random()?;
    stage(
        "S20_WRONG_REQUEST_REFUSAL",
        need(matches!(
            retirement_check(&clients[0], &foreign, &outcome.proof, &coverage),
            Err(Error::Denied)
        )),
    )?;
    stage(
        "S20_STALE_COVERAGE_REFUSAL",
        need(matches!(
            retirement_check(&clients[0], &view, &old, &coverage),
            Err(Error::Denied)
        )),
    )?;
    let receipt = stage(
        "S20_RETIREMENT_COMMIT",
        retirement_check(&clients[0], &view, &outcome.proof, &coverage),
    )?;
    need(receipt.starts_with(b"PNDRM13-RETIREMENT-ELIGIBLE\x01"))?;
    need(matches!(fetch(rt, 0, sourceobject), Err(Error::Stale)))?;
    for (object, _) in &additional {
        need(matches!(fetch(rt, 0, *object), Err(Error::Stale)))?;
    }
    let retired = audit(rt, 0)?;
    need(
        retired.objects == source_before.objects
            && retired.bytes == source_before.bytes
            && retired.funded == source_before.funded
            && retired.migration_spent == source_before.migration_spent,
    )?;
    rt.services.stop(0, false)?;
    rt.services.restart(0, &rt.fixture.clock)?;
    audit_equal(&retired, &audit(rt, 0)?)?;
    need(matches!(fetch(rt, 0, sourceobject), Err(Error::Stale)))?;
    need(retirement_check(&clients[0], &view, &outcome.proof, &coverage)? == receipt)?;
    audit_equal(&retired, &audit(rt, 0)?)?;
    // Only now withdraw A's actual route and the original coordinator. The
    // restoring coordinator receives no baseline, transfer proof or object list.
    rt.coordinator.stop(false)?;
    rt.services.stop(0, false)?;
    if rotation {
        // Logical seconds only: return after the old creation cutoff900, inside
        // the explicit funded endpoint1000. No host clock change or long sleep.
        advance_clock(&rt.fixture.clock, 201, 950)?;
    }
    let inputs = actor::Inputs {
        executable: rt.config.coordinator.clone(),
        enrollment_helper: Executable {
            path: rt.config.bootstrap.helper.clone(),
            sha256: rt.config.bootstrap.helper_hash,
        },
        owner_transport: rt.config.owner_transport.clone(),
        work: rt.work.join("u"),
        original: rt.config.bootstrap.original.clone(),
        backend: rt.config.bootstrap.backend.clone(),
        kit: rt.fixture.envelope.clone(),
        baseline: None,
        clock: rt.fixture.clock.clone(),
        roster: rt.work.join("roster"),
        pause: None,
        pause_mask: 0,
    };
    let mut restorer = if rotation {
        let spec = isolation::cold_actor_spec(
            rt,
            &inputs.work,
            vec![
                rt.fixture.roots[1].join("m.sock"),
                rt.fixture.roots[2].join("m.sock"),
            ],
        )?;
        actor::Actor::spawn_isolated(inputs, spec)?
    } else {
        actor::Actor::spawn(inputs)?
    };
    let restored = stage(
        "S20_ORIGINAL_ONLY_RESTORE",
        recovered_native_data(&restorer),
    )?;
    need(restored == original)?;
    let mut observation = stage(
        "S20_ND1_IMPORT",
        if rotation {
            native_cases::s21_note_import(rt, restorer.endpoint())
        } else {
            native_cases::s20_note_import(rt, restorer.endpoint())
        },
    )?;
    if rotation {
        // End-of-service refuses a new discovery assurance; immutable financial
        // bytes and funding/retirement accounting are retained across reopen.
        let before = [audit(rt, 1)?, audit(rt, 2)?];
        advance_clock(&rt.fixture.clock, 950, 1001)?;
        need(matches!(restorer.discover(), Err(Error::Denied)))?;
        for (index, expected) in before.iter().enumerate() {
            let slot = index + 1;
            audit_equal(expected, &audit(rt, slot)?)?;
            need(rt.services.stop(slot, false)? == 0)?;
            rt.services.restart(slot, &rt.fixture.clock)?;
            audit_equal(expected, &audit(rt, slot)?)?;
        }
    }
    restorer.stop(false)?;
    observation.refusal_layer = if rotation {
        S21_ROTATION_LAYER
    } else {
        S20_RETIREMENT_LAYER
    };
    // Nested native assertions and horizon checks have their own typed evidence.
    // Do not reuse the predecessor control denominator for this joined route.
    observation.positive_controls = if rotation { None } else { Some(4) };
    observation.intended_refusals = if rotation { None } else { Some(4) };
    observation.child_interruptions = Some(1);
    if rotation {
        observation.native_mutations = Some(2);
        observation.native_reopens = Some(2);
    }
    Ok(observation)
}

pub(super) const S21_ROTATION_LAYER: &str = "node.rotation_initial_enrollment_native_restore";

fn prior_exit(raw: &[u8], tag: &[u8], status: i32, timed: bool, elapsed: bool) -> Result<()> {
    let mut reader = Cursor { raw, at: 0 };
    reader.tag(tag)?;
    need(i32::from_be_bytes(reader.take(4)?.try_into().map_err(|_| Error::Invalid)?) == status)?;
    if elapsed {
        reader.take(8)?;
    }
    need(reader.take(1)? == [u8::from(timed)])?;
    reader.end()
}
fn retained_line(path: &Path, expected: &[u8]) -> Result<()> {
    need(
        read(path, 65536)?
            .split(|v| *v == b'\n')
            .any(|line| line == expected),
    )
}
fn cold_entry(
    clock: &[u8],
    actor_exists: bool,
    native_exists: bool,
    captures_exist: bool,
) -> Result<()> {
    need(clock == 950u64.to_be_bytes() && !actor_exists && !native_exists && !captures_exist)
}
/// This exact continuation is admissible only after the preserved f02 prefix.
/// A clock value by itself is not evidence of rotation, migration or retirement.
fn cold_prefix(ctx: &ColdContext) -> Result<()> {
    need(
        ctx.work.file_name().is_some_and(|v| v == "f02m")
            && ctx.config.work == ctx.work
            && l::is_s21_path(&ctx.work)
            && ctx.config.native.rotation.is_some()
            && ctx.clock == ctx.work.join("clock/t")
            && ctx.envelope == ctx.work.join("original-kit")
            && ctx.actor_work == ctx.work.join("u2")
            && ctx.native_work == ctx.work.join("cold-native2")
            && ctx.roots
                == std::array::from_fn(|slot| {
                    ctx.work.join(format!("{}", (b'a' + slot as u8) as char))
                }),
    )?;
    cold_entry(
        &read(&ctx.clock, 8)?,
        ctx.actor_work.exists(),
        ctx.native_work.exists(),
        ctx.work.join("k").exists(),
    )?;
    for (index, label) in [
        (0, b"S13_NATIVE_INITIALIZED=true".as_slice()),
        (1, b"S21_NATIVE_ROTATION_REOPEN=true".as_slice()),
    ] {
        let work = ctx.work.join(format!("n{index}"));
        prior_exit(
            &read(&work.join("exit"), 128)?,
            b"PNDRS13-NATIVE-CHILD-EXIT\x01",
            0,
            false,
            true,
        )?;
        retained_line(&work.join("stdout"), label)?;
    }
    for label in [
        b"S21_NATIVE_AUTHENTICATED_ROTATION_AND_CREATION=true".as_slice(),
        b"S21_NATIVE_CONTACT_FLOOR_AND_CONFLICT_REOPEN_REFUSED=true".as_slice(),
        b"S21_NATIVE_FIRST_SEAL_EXPIRED_TIME_REFUSED=true".as_slice(),
        b"S21_NATIVE_GENERATION_TWO_FRESH_ENCRYPTION=true".as_slice(),
        b"S21_NATIVE_STALE_GENERATION_ONE_CREATION_REFUSED=true".as_slice(),
        b"S21_NATIVE_STALE_RESERVED_INTENT_SIGNING_REFUSED=true".as_slice(),
    ] {
        retained_line(&ctx.work.join("n1/stdout"), label)?;
    }
    for (slot, generation, status, crash) in [
        (0, 0, 0, false),
        (0, 1, 0, false),
        (1, 0, 0, false),
        (2, 0, libc::SIGKILL, true),
        (2, 1, 0, false),
        (3, 0, 0, false),
    ] {
        prior_exit(
            &read(
                &ctx.work.join(format!("service-{slot}-{generation}-exit")),
                128,
            )?,
            b"PNDRS13-SERVICE-EXIT\x01",
            status,
            crash,
            false,
        )?;
    }
    prior_exit(
        &read(&ctx.work.join("o/actor-0-exit"), 128)?,
        b"PNDRS13-COORDINATOR-EXIT\x01",
        0,
        false,
        true,
    )?;
    prior_exit(
        &read(&ctx.work.join("u/actor-0-exit"), 128)?,
        b"PNDRS13-COORDINATOR-EXIT\x01",
        1 << 8,
        false,
        true,
    )?;
    retained_line(
        &ctx.work.join("u/actor-0-stderr"),
        b"S13_COORDINATOR_INITIAL_DISCOVERY_CLASS=1",
    )?;
    // The original cold start failed before a native import was allocated.
    need(
        std::fs::read_dir(ctx.work.join("cold-native"))
            .map_err(|_| Error::StorageUnavailable)?
            .next()
            .is_none(),
    )?;
    // This retained request is DATA used only to bind the completed prefix;
    // continuation never resubmits it or executes another migration.
    need(!read(&ctx.work.join("s20-exact-handoff"), 65536)?.is_empty())?;
    Ok(())
}

/// Complete the cold tail against the exact retained B/C stores. The preserved
/// original command remains FAIL; this emits a separate continuation result.
pub fn cold_continuation(ctx: &ColdContext) -> Result<Observation> {
    stage("S21_RETAINED_PREFIX", cold_prefix(ctx))?;
    let captures = ctx.work.join("k");
    std::fs::create_dir(&captures).map_err(|_| Error::StorageUnavailable)?;
    std::fs::set_permissions(&captures, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| Error::StorageUnavailable)?;
    let original = stage(
        "S21_ORIGINAL_KIT",
        bootstrap::open_original_recovery(ctx, &captures),
    )?;
    let retained = read(&ctx.work.join("s20-exact-handoff"), 65536)?;
    let mut transition = Cursor {
        raw: &retained,
        at: 0,
    };
    transition.tag(b"PNDRS13-EXACT-TRANSITION\x01")?;
    let intent = checked(w::MigrationIntent::parse(transition.blob(4096)?))?;
    checked(intent.verify(&original.enrollment))?;
    let reservation = checked(w::Record::parse(
        transition.blob(451)?,
        &original.enrollment,
    ))?;
    transition.end()?;
    need(
        intent.survivor == 1
            && intent.target == 2
            && reservation.fields().kind == w::RESERVED
            && reservation.fields().actor == 2
            && reservation.fields().intent == checked(intent.identity())?
            && reservation.fields().old == checked(intent.old.identity())?
            && reservation.fields().new == checked(intent.new.identity())?,
    )?;
    // Fixed original-coordinator proof sequence, authenticated against the
    // independently opened kit. Neither its paths nor its binding enter a child.
    let mut expected = None;
    for serial in 0..8 {
        let proof = checked(w::AnchorProof::parse(&read(
            &ctx.work.join(format!("o/discovered-proof-{serial:04}")),
            w::MAX_PROOF_BYTES,
        )?))?;
        let mut trust = directory(d::DirectoryTrust::new(
            original.enrollment.network,
            original.enrollment.directory_key,
        ))?;
        let anchor = checked(proof.verify(&original.enrollment, &mut trust, 950))?;
        expected = Some((
            anchor.native_binding().encode(),
            anchor.arrangement_identity(),
            proof,
        ));
    }
    need(!ctx.work.join("o/discovered-proof-0008").exists())?;
    let expected = expected.ok_or(Error::Invalid)?;
    need(
        expected.1 == checked(intent.old.identity())?
            && expected.0 != original.enrollment.initial_native.encode()
            && expected.2.epochs.len() == 1
            && expected.2.epochs[0].transition.is_none(),
    )?;
    let mut services = stage(
        "S21_EXISTING_BC",
        Services::start_existing_bc(ctx, &captures),
    )?;
    let inputs = actor::Inputs {
        executable: ctx.config.coordinator.clone(),
        enrollment_helper: Executable {
            path: ctx.config.bootstrap.helper.clone(),
            sha256: ctx.config.bootstrap.helper_hash,
        },
        owner_transport: ctx.config.owner_transport.clone(),
        work: ctx.actor_work.clone(),
        original: ctx.config.bootstrap.original.clone(),
        backend: ctx.config.bootstrap.backend.clone(),
        kit: ctx.envelope.clone(),
        baseline: None,
        clock: ctx.clock.clone(),
        roster: ctx.work.join("roster"),
        pause: None,
        pause_mask: 0,
    };
    let sockets = vec![ctx.roots[1].join("m.sock"), ctx.roots[2].join("m.sock")];
    let spec = isolation::cold_actor_context(ctx, &ctx.actor_work, sockets)?;
    let mut restorer = stage("S21_COLD_START", actor::Actor::spawn_isolated(inputs, spec))?;
    // Independently restored DATA and authenticated proof must select the same
    // previously published binding. No invented historical byte tuple is used.
    let raw = restorer.call(13, &[])?;
    let mut response = Cursor { raw: &raw, at: 0 };
    response.tag(b"PNDRS13D\x01")?;
    let proof = checked(w::AnchorProof::parse(response.blob(w::MAX_PROOF_BYTES)?))?;
    let archive = response.path()?;
    let descriptor = response.path()?;
    response.path()?;
    response.end()?;
    let mut trust = directory(d::DirectoryTrust::new(
        original.enrollment.network,
        original.enrollment.directory_key,
    ))?;
    let anchor = checked(proof.verify(&original.enrollment, &mut trust, 950))?;
    // The old coordinator last discovered before the manual B-to-C migration.
    // The independently discovered successor must preserve that authenticated
    // history prefix and carry the exact retained signed reservation/intent.
    // Full proof verification above derives and advances the floors itself.
    need(proof.epochs.len() == 2)?;
    let previous = &proof.epochs[0];
    let transition = previous.transition.as_ref().ok_or(Error::Denied)?;
    need(
        anchor.native_binding().encode() == expected.0
            && anchor.arrangement_identity() == checked(intent.new.identity())?
            && anchor.contains_arrangement(expected.1, intent.old.generation)
            && previous.history.starts_with(&expected.2.epochs[0].history)
            && transition.intent == intent
            && transition.records[0] == reservation.bytes()
            && proof.epochs[1].transition.is_none(),
    )?;
    let archive = read(&archive, 1_300_000)?;
    need(
        archive.len() as u64 == anchor.native_binding().archive_length
            && p::hash(&archive, &Metrics::default()) == anchor.native_binding().archive_digest
            && !read(&descriptor, 4096)?.is_empty(),
    )?;
    let mut observation = stage(
        "S21_COLD_NATIVE_IMPORT",
        native_cases::s21_note_import_context(ctx, restorer.endpoint()),
    )?;
    let audit = |slot: usize| m::Audit13::parse(&original.discovery[slot].call(15, &[])?);
    let before = [audit(1)?, audit(2)?];
    advance_clock(&ctx.clock, 950, 1001)?;
    need(matches!(restorer.discover(), Err(Error::Denied)))?;
    for (index, expected) in before.iter().enumerate() {
        let slot = index + 1;
        audit_equal(expected, &audit(slot)?)?;
        need(services.stop(slot, false)? == 0)?;
        services.restart(slot, &ctx.clock)?;
        audit_equal(expected, &audit(slot)?)?;
    }
    restorer.stop(false)?;
    observation.refusal_layer = "node.initial_enrollment_cold_continuation";
    observation.positive_controls = None;
    observation.intended_refusals = None;
    observation.child_interruptions = Some(0);
    // This command performs only the independent native import/reopen; the
    // preserved rotation and READY interruption belong to the earlier command.
    observation.native_mutations = Some(1);
    observation.native_reopens = Some(1);
    Ok(observation)
}

pub(super) const S20_RETIREMENT_LAYER: &str = "node.durable_retirement_original_native_restore";

pub fn run(schedule: &str, rt: &mut Runtime) -> Result<Observation> {
    match schedule {
        "S20.retention_horizon/main" => s20_retention_horizon(rt),
        "S20.replacement_retirement/main" => replacement_retirement(rt, false),
        "S21.rotation_migration/main" => replacement_retirement(rt, true),
        "T03.distinct_domains/main" => distinct_domains(rt),
        "T03.admission_failover/main" => admission_failover(rt),
        "T03.capacity_and_terms/main" => capacity_and_terms(rt),
        "T03.threshold_unavailable/main" => threshold_unavailable(rt),
        "T04.common_survivor_winner/main" => survivor_winner(rt),
        "T04.permanent_absence_progress/main" => permanent_absence(rt),
        "T04.cutover_interruptions/ready_before_selection" => cutover_interruption(rt, false),
        "T04.cutover_interruptions/selection_before_reply" => cutover_interruption(rt, true),
        "T04.unknown_old_decision/main" => unknown_decision(rt),
        "T07.copies_before_switch/main" => copies_before_switch(rt),
        "T07.graceful_drain/main" => graceful_drain(rt),
        "T07.retention_accounting/main" => retention_accounting(rt),
        "T07.retirement_message_only/main" => retirement_message_only(rt),
        _ => Err(Error::Denied),
    }
}

#[cfg(test)]
mod clock_tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, symlink};

    #[test]
    fn cold_continuation_requires_exact_terminal_receipts() {
        let tag = b"PNDRS13-NATIVE-CHILD-EXIT\x01";
        let mut raw = tag.to_vec();
        raw.extend(0i32.to_be_bytes());
        raw.extend(12u64.to_be_bytes());
        raw.push(0);
        assert!(prior_exit(&raw, tag, 0, false, true).is_ok());
        for expected in [libc::SIGKILL, 1 << 8] {
            assert!(prior_exit(&raw, tag, expected, false, true).is_err());
        }
        assert!(prior_exit(&raw, tag, 0, true, true).is_err());
        assert!(prior_exit(&raw[..raw.len() - 1], tag, 0, false, true).is_err());
        raw.push(0);
        assert!(prior_exit(&raw, tag, 0, false, true).is_err());
        raw[0] ^= 1;
        assert!(prior_exit(&raw, tag, 0, false, true).is_err());
        let mut service = b"PNDRS13-SERVICE-EXIT\x01".to_vec();
        service.extend(libc::SIGKILL.to_be_bytes());
        service.push(1);
        assert!(
            prior_exit(
                &service,
                b"PNDRS13-SERVICE-EXIT\x01",
                libc::SIGKILL,
                true,
                false
            )
            .is_ok()
        );
        assert!(prior_exit(&service, b"PNDRS13-SERVICE-EXIT\x01", 0, false, false).is_err());
    }

    #[test]
    fn cold_continuation_refuses_wrong_clock_and_existing_outputs() {
        assert!(cold_entry(&950u64.to_be_bytes(), false, false, false).is_ok());
        for clock in [201u64, 949, 951, 1001] {
            assert!(cold_entry(&clock.to_be_bytes(), false, false, false).is_err());
        }
        assert!(cold_entry(&[0; 7], false, false, false).is_err());
        for flags in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            assert!(cold_entry(&950u64.to_be_bytes(), flags.0, flags.1, flags.2).is_err());
        }
    }

    struct ClockFixture(PathBuf);
    impl ClockFixture {
        fn new() -> Self {
            static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let path = PathBuf::from("/tmp").join(format!(
                "cec-s13-clock-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::SeqCst),
            ));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .unwrap();
            let fixture = Self(path);
            fixture.clock(&101u64.to_be_bytes());
            fixture
        }
        fn clock(&self, bytes: &[u8]) {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(self.0.join("t"))
                .unwrap();
            file.write_all(bytes).unwrap();
        }
        fn parent(&self) -> std::fs::File {
            pndr_mailbox::private_root(&self.0).unwrap()
        }
        fn assert_original(&self, bytes: &[u8]) {
            assert_eq!(std::fs::read(self.0.join("t")).unwrap(), bytes);
            assert!(!self.0.join("t.next").exists());
        }
    }
    impl Drop for ClockFixture {
        fn drop(&mut self) {
            // Only entries created by these tests, in an exclusively created
            // synthetic directory; never a genuine S13 fixture.
            for name in ["t", "t.next", "alias"] {
                let _ = std::fs::remove_file(self.0.join(name));
            }
            let _ = std::fs::remove_dir(&self.0);
        }
    }

    #[test]
    fn clock_advance_atomicity_mode_and_old_descriptor() {
        let fixture = ClockFixture::new();
        let parent = fixture.parent();
        let mut old = std::fs::File::open(fixture.0.join("t")).unwrap();
        let old_metadata = old.metadata().unwrap();
        let finished = AtomicBool::new(false);
        let ready = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let observer = scope.spawn(|| {
                assert_eq!(
                    std::fs::read(fixture.0.join("t")).unwrap(),
                    101u64.to_be_bytes()
                );
                ready.wait();
                while !finished.load(Ordering::SeqCst) {
                    let bytes = std::fs::read(fixture.0.join("t")).unwrap();
                    assert!(bytes == 101u64.to_be_bytes() || bytes == 1001u64.to_be_bytes());
                }
            });
            ready.wait();
            let result = advance_clock_at(&parent, 101, 1001);
            finished.store(true, Ordering::SeqCst);
            observer.join().unwrap();
            result.unwrap();
        });
        let current = std::fs::metadata(fixture.0.join("t")).unwrap();
        assert_ne!(current.ino(), old_metadata.ino());
        assert_eq!(current.mode() & 0o7777, 0o600);
        assert_eq!(current.uid(), unsafe { libc::geteuid() });
        assert_eq!(current.nlink(), 1);
        assert_eq!(
            std::fs::read(fixture.0.join("t")).unwrap(),
            1001u64.to_be_bytes()
        );
        let mut bytes = Vec::new();
        old.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, 101u64.to_be_bytes());
        assert!(!fixture.0.join("t.next").exists());
    }

    #[test]
    fn clock_advance_refuses_malformed_nonmonotonic_and_aliases() {
        let fixture = ClockFixture::new();
        let parent = fixture.parent();
        for (expected, next) in [(101, 101), (101, 100), (100, 1001)] {
            assert!(advance_clock_at(&parent, expected, next).is_err());
            fixture.assert_original(&101u64.to_be_bytes());
        }
        for length in [7, 9] {
            std::fs::remove_file(fixture.0.join("t")).unwrap();
            fixture.clock(&vec![0; length]);
            assert!(advance_clock_at(&parent, 101, 1001).is_err());
            fixture.assert_original(&vec![0; length]);
        }
        std::fs::remove_file(fixture.0.join("t")).unwrap();
        fixture.clock(&101u64.to_be_bytes());
        std::fs::set_permissions(fixture.0.join("t"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        assert!(advance_clock_at(&parent, 101, 1001).is_err());
        fixture.assert_original(&101u64.to_be_bytes());
        std::fs::set_permissions(fixture.0.join("t"), std::fs::Permissions::from_mode(0o600))
            .unwrap();
        std::fs::hard_link(fixture.0.join("t"), fixture.0.join("alias")).unwrap();
        assert!(advance_clock_at(&parent, 101, 1001).is_err());
        fixture.assert_original(&101u64.to_be_bytes());
        std::fs::remove_file(fixture.0.join("t")).unwrap();
        symlink("alias", fixture.0.join("t")).unwrap();
        assert!(advance_clock_at(&parent, 101, 1001).is_err());
        fixture.assert_original(&101u64.to_be_bytes());
        assert!(
            std::fs::symlink_metadata(fixture.0.join("t"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read(fixture.0.join("alias")).unwrap(),
            101u64.to_be_bytes()
        );
    }

    #[test]
    fn clock_advance_preserves_temporary_collisions() {
        let fixture = ClockFixture::new();
        let parent = fixture.parent();
        std::fs::write(fixture.0.join("t.next"), b"retained collision").unwrap();
        assert!(advance_clock_at(&parent, 101, 1001).is_err());
        assert_eq!(
            std::fs::read(fixture.0.join("t.next")).unwrap(),
            b"retained collision"
        );
        assert_eq!(
            std::fs::read(fixture.0.join("t")).unwrap(),
            101u64.to_be_bytes()
        );
        std::fs::remove_file(fixture.0.join("t.next")).unwrap();
        std::fs::write(fixture.0.join("alias"), b"retained alias").unwrap();
        symlink("alias", fixture.0.join("t.next")).unwrap();
        assert!(advance_clock_at(&parent, 101, 1001).is_err());
        assert!(
            std::fs::symlink_metadata(fixture.0.join("t.next"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read(fixture.0.join("alias")).unwrap(),
            b"retained alias"
        );
        assert_eq!(
            std::fs::read(fixture.0.join("t")).unwrap(),
            101u64.to_be_bytes()
        );
    }
}
