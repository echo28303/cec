//! S17's finite owner-local join. Provider children host both independently
//! granted owner namespaces; all writes still cross the actual mailbox API.
use super::*;
use pndr_mailbox::{Node, store::Store};
use std::{
    fs::{File, OpenOptions},
    os::unix::{fs::OpenOptionsExt, process::ExitStatusExt},
    process::{Child, Command, Stdio},
    sync::Arc,
};
mod controls;
pub(super) mod current_local;
pub(super) mod delivery;
mod device_fence;
pub(crate) mod in_process;
mod multi_routes;
pub(super) mod preflight;
mod publication;
mod protection_repair;
mod s18;
mod s19;
mod s26;
mod s30;
mod wallet_s01b;
use delivery::RecipientDelivery;

// Closed failure-only diagnostics. The fixture keeps its existing route gate;
// release callers need the same suboperation precision without a test build.
pub(super) fn deposit_stage<T>(
    _domain: usize,
    _ordinal: usize,
    stage: &'static str,
    action: impl FnOnce() -> Result<T>,
) -> Result<T> {
    action().inspect_err(|error| {
        eprintln!("PNDR_DEPOSIT_FAILURE stage={stage} class={error:?}");
    })
}

#[derive(Clone)]
struct Upload {
    members: Vec<a::Association>,
    sets: Vec<[u8; 64]>,
    receipts: Vec<(Vec<u8>, Vec<u8>)>,
}
struct Driver {
    replacement: Option<s30::Context>,
    sender: Coordinator,
    recipient: RecipientDelivery,
    // Scoped receiving credentials prepared before provider DB ownership begins.
    own_receive: Option<RecipientDelivery>,
    routes: std::collections::BTreeMap<p::Id, multi_routes::RecipientRoute>,
    route_sender_uploads: std::collections::BTreeMap<p::Id, [Upload; 2]>,
    route_sender_key: Option<p::Id>,
    aggregate_routes: std::collections::BTreeMap<p::Id, multi_routes::AggregateRegistration>,
    active_route: Option<p::Id>,
    delivery_command: Option<p::Id>,
    domains: [p::Id; 2],
    children: Vec<Child>,
    child_receipt_root: PathBuf,
    upload: Option<[Upload; 4]>,
    draft: Option<w::Statement>,
    owner_backend: PathBuf,
    owner_worker: File,
    restored_s02: bool,
    publication_serial: u64,
    native_upload: [Upload; 2],
    native_copies: Vec<(u8, Vec<u8>)>,
    coverage_cache: CoverageCache,
    // Same-owner startup quarantine; never installed by original-only discovery.
    startup_pending: Option<s19::StartupPendingNative>,
    evidence_fault: controls::EvidenceFault,
    same_failure_domain: bool,
    lose_escape_ack: bool,
    omit_reply: bool,
    upload_domains: u8,
    skip_upload: Option<(u8, p::Id)>,
}

fn merge_native_uploads(target: &mut [Upload; 2], added: &[Upload; 2]) -> Result<()> {
    for domain in 0..2 {
        for member in &added[domain].members {
            if let Some(existing) = target[domain]
                .members
                .iter()
                .find(|old| old.object == member.object)
            {
                l::need(existing == member)?;
            } else {
                target[domain].members.push(member.clone());
            }
        }
        for (index, reference) in added[domain].sets.iter().enumerate() {
            let receipt = added[domain].receipts.get(index).ok_or(Error::Denied)?;
            if let Some(index) = target[domain].sets.iter().position(|old| old == reference) {
                l::need(target[domain].receipts.get(index) == Some(receipt))?;
            } else {
                target[domain].sets.push(*reference);
                target[domain].receipts.push(receipt.clone());
            }
        }
    }
    Ok(())
}

fn native_publication_serial_allowed(capacity: w::Capacity, serial: u64, work: &Path) -> bool {
    (current_local::j5(work) || current_local::j6(work))
        && capacity == current_local::capacity(work)
        && serial <= current_local::publication_limit(work)
}

fn s25_upload_only_allowed(
    sender_capacity: w::Capacity,
    recipient_capacity: w::Capacity,
    sender_work: &Path,
    recipient_work: &Path,
) -> bool {
    current_local::upload_only(sender_work, recipient_work)
        && sender_capacity == current_local::capacity(sender_work)
        && recipient_capacity == sender_capacity
}

// Catalog receipts are lifetime consumption, including expired protection.
// This is admission planning only: outstanding unreceipted reservations remain
// the provider ledger's authority and a failed deposit is never rerouted.
fn slot_eligibility(
    largest: u64,
    requested: (u64, u64),
    used: (u64, u64),
    control: (u64, u64),
    limits: (u64, u64, u64),
) -> (bool, bool, bool) {
    (
        largest <= limits.0,
        used.0
            .checked_add(requested.0)
            .and_then(|v| v.checked_add(control.0))
            .is_some_and(|v| v <= limits.1),
        used.1
            .checked_add(requested.1)
            .and_then(|v| v.checked_add(control.1))
            .is_some_and(|v| v <= limits.2),
    )
}
fn native_archive_slot(
    capacity: w::Capacity,
    puts: &[p::Capability],
    receipts: &[p::Receipt],
    blobs: &[Vec<u8>],
) -> Result<usize> {
    let control_bytes = control_bytes(capacity);
    l::need(puts.len() == 3 && !blobs.is_empty())?;
    let mut used = [(0u64, 0u64); 3];
    for receipt in receipts {
        let fields = receipt.fields();
        for (slot, put) in puts.iter().enumerate() {
            if fields.put_grant == put.grant().id {
                used[slot].0 = used[slot].0.checked_add(1).ok_or_else(|| {
                    preflight::failure(
                        preflight::Stage::SlotSelect,
                        preflight::Reason::ReceiptCountOverflow,
                        Error::Busy,
                    )
                })?;
                used[slot].1 = used[slot]
                    .1
                    .checked_add(u64::from(fields.length))
                    .ok_or_else(|| {
                        preflight::failure(
                            preflight::Stage::SlotSelect,
                            preflight::Reason::ReceiptBytesOverflow,
                            Error::Busy,
                        )
                    })?;
            }
        }
    }
    let control = puts[2].grant();
    l::need(
        u64::from(control.max_object) >= control_bytes
            && used[2]
                .0
                .checked_add(1)
                .is_some_and(|n| n <= u64::from(control.max_objects))
            && used[2]
                .1
                .checked_add(control_bytes)
                .is_some_and(|n| n <= control.max_bytes),
    )?;
    let bytes = blobs.iter().try_fold(0u64, |total, blob| {
        total.checked_add(blob.len() as u64).ok_or_else(|| {
            preflight::failure(
                preflight::Stage::SlotSelect,
                preflight::Reason::ArchiveBytesOverflow,
                Error::Busy,
            )
        })
    })?;
    let slots: &[usize] = &[1, 0];
    for &slot in slots {
        let grant = puts[slot].grant();
        let reserved_objects = u64::from(slot == 2);
        let reserved_bytes = if slot == 2 { control_bytes } else { 0 };
        let (object_fit, count_fit, bytes_fit) = slot_eligibility(
            blobs.iter().map(|b| b.len()).max().unwrap_or(0) as u64,
            (blobs.len() as u64, bytes),
            used[slot],
            (reserved_objects, reserved_bytes),
            (
                u64::from(grant.max_object),
                u64::from(grant.max_objects),
                grant.max_bytes,
            ),
        );
        preflight::slot(
            slot,
            (blobs.len() as u64, bytes),
            used[slot],
            (reserved_objects, reserved_bytes),
            (
                u64::from(grant.max_objects),
                grant.max_bytes,
                grant.max_object,
            ),
            (object_fit, count_fit, bytes_fit),
        );
        if object_fit && count_fit && bytes_fit {
            return Ok(slot);
        }
    }
    Err(preflight::failure(
        preflight::Stage::SlotSelect,
        preflight::Reason::NoEligibleWholeArchive,
        Error::Busy,
    ))
}
// All framing bounds come from the independently retained original Pair.
// A request cannot negotiate capacity through its body or declared length.
fn upload_object_limit(capacity: w::Capacity) -> usize {
    match capacity {
        w::Capacity::S28LocalV1 | w::Capacity::DposI5LocalV1 => 3 + capacity.max_members(),
    }
}
fn upload_object_count_allowed(capacity: w::Capacity, count: usize) -> bool {
    count > 0 && count <= upload_object_limit(capacity)
}
fn parse_upload_objects(
    body: &[u8],
    capacity: w::Capacity,
) -> Result<[std::collections::BTreeMap<usize, Vec<u8>>; 2]> {
    l::need(coordinator_request_length_allowed(capacity, body.len()))?;
    let mut r = l::Cursor::new(body);
    let count = {
        r.tag(b"PNDRS28UP\x01")?;
        l::need(r.array::<32>()? == capacity.identity())?;
        u32::from_be_bytes(r.array()?) as usize
    };
    l::need(upload_object_count_allowed(capacity, count))?;
    let mut objects: [std::collections::BTreeMap<usize, Vec<u8>>; 2] =
        std::array::from_fn(|_| std::collections::BTreeMap::new());
    let mut aggregate = 0usize;
    for _ in 0..count {
        let scope = r.byte()? as usize;
        let slot = { u32::from_be_bytes(r.array()?) as usize };
        l::need(
            scope < 2
                && slot
                    < if scope == 0 && false {
                        3
                    } else {
                        capacity.max_members()
                    },
        )?;
        let maximum = if scope == 1 {
            capacity.max_object()
        } else {
            65536
        };
        let bytes = r.blob(maximum)?;
        aggregate = aggregate.checked_add(bytes.len()).ok_or(Error::Invalid)?;
        l::need(
            aggregate <= coordinator_request_limit(capacity)
                && !bytes.is_empty()
                && !objects[scope].contains_key(&slot),
        )?;
        objects[scope].insert(slot, bytes.to_vec());
    }
    r.end()?;
    Ok(objects)
}

#[cfg(test)]
mod s28_upload_wire_tests {
    use super::*;
    fn header(count: u32) -> Vec<u8> {
        let mut raw = b"PNDRS28UP\x01".to_vec();
        raw.extend(w::Capacity::S28LocalV1.identity());
        raw.extend(count.to_be_bytes());
        raw
    }
    fn object(raw: &mut Vec<u8>, scope: u8, slot: u32, bytes: &[u8]) {
        raw.push(scope);
        raw.extend(slot.to_be_bytes());
        raw.extend((bytes.len() as u32).to_be_bytes());
        raw.extend(bytes);
    }
}

fn coordinator_request_limit(_capacity: w::Capacity) -> usize {
    w::S28Local::MAX_INVENTORY_BYTES
}
fn coordinator_request_length_allowed(capacity: w::Capacity, length: usize) -> bool {
    length <= coordinator_request_limit(capacity)
}
fn coordinator_response_limit(_capacity: w::Capacity) -> usize {
    w::S28Local::MAX_INVENTORY_BYTES
}

fn coordinator_response_length_allowed(capacity: w::Capacity, length: usize) -> bool {
    length <= coordinator_response_limit(capacity)
}
fn bounded_native_response(capacity: w::Capacity, result: Result<Vec<u8>>) -> Vec<u8> {
    native_response(
        result
            .and_then(|body| {
                l::need(coordinator_response_length_allowed(capacity, body.len()))?;
                Ok(body)
            })
            .map_err(l::ObservationExchangeError::Fault),
    )
}

fn control_bytes(capacity: w::Capacity) -> u64 {
    match capacity {
        w::Capacity::S28LocalV1 | w::Capacity::DposI5LocalV1 => {
            w::S28Local::CONTROL_SEALED_BYTES as u64
        }
    }
}

fn control_plain_bytes(capacity: w::Capacity) -> usize {
    match capacity {
        w::Capacity::S28LocalV1 | w::Capacity::DposI5LocalV1 => {
            w::S28Local::CONTROL_PLAINTEXT_BYTES
        }
    }
}

fn service(o: l::Original) -> Service {
    Service {
        endpoint: o.root.join("m.sock"),
        enrollment: o.enrollment,
        catalog: o.catalog,
        read: o.credentials.read,
        recovery: o.credentials.recovery,
        writer: Some(o.credentials.writer),
        puts: o.puts,
        funded: o.permissions,
    }
}
fn coordinator(
    pair: w::Pair,
    services: [Service; 2],
    work: PathBuf,
    original: PathBuf,
    clock: PathBuf,
) -> Coordinator {
    Coordinator {
        s13: None,
        pair,
        services,
        work,
        original,

        clock,
        m: Metrics::default(),
    }
}
fn pair(original: [u8; 160], a: &l::Original, b: &l::Original, m: &Metrics) -> w::Pair {
    w::Pair {
        capacity: l::original_capacity(a),
        original,
        domains: [a, b].map(|o| w::Domain {
            service: *o.enrollment.pin.service(),
            key: *o.enrollment.pin.public_key(),
            enrollment: o.enrollment.identity(m),
        }),
    }
}
fn enrollment(out: &mut Vec<u8>, e: &c::Enrollment, domain: p::Id) -> Result<()> {
    for id in [
        e.pin().network(),
        e.pin().service(),
        e.pin().public_key(),
        &domain,
        e.namespace(),
        e.account(),
        e.policy(),
        e.catalog(),
        e.config_digest(),
    ] {
        out.extend(id);
    }
    out.extend(e.max_events().to_be_bytes());
    Ok(())
}
fn assemble_driver(
    root: &Path,
    alice: PathBuf,
    clock: PathBuf,
    owner_backend: PathBuf,
    owner_worker_path: PathBuf,
    owner_worker_hash: p::Id,
    originals: [Vec<u8>; 2],
    a: l::Original,
    ar: l::Original,
    b: l::Original,
    br: l::Original,
    domains: [p::Id; 2],
) -> Result<Driver> {
    assemble_driver_with_endpoints(
        root,
        alice,
        clock,
        owner_backend,
        owner_worker_path,
        owner_worker_hash,
        originals,
        a,
        ar,
        b,
        br,
        domains,
        None,
    )
}
fn assemble_driver_with_endpoints(
    root: &Path,
    alice: PathBuf,
    clock: PathBuf,
    owner_backend: PathBuf,
    owner_worker_path: PathBuf,
    owner_worker_hash: p::Id,
    originals: [Vec<u8>; 2],
    a: l::Original,
    ar: l::Original,
    b: l::Original,
    br: l::Original,
    domains: [p::Id; 2],
    endpoints: Option<[PathBuf; 4]>,
) -> Result<Driver> {
    let m = Arc::new(Metrics::default());
    let sender_pair = pair(
        originals[0]
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)?,
        &a,
        &b,
        &m,
    );
    let recipient_pair = pair(
        originals[1]
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)?,
        &ar,
        &br,
        &m,
    );
    for (i, o) in [&a, &b].iter().enumerate() {
        Store::open_with_clock(&o.root, m.clone(), Arc::new(l::LogicalClock(clock.clone())))?
            .enroll_publication(&sender_pair, i as u8, [0; 32])?;
    }
    let sender = coordinator(
        sender_pair,
        [service(a), service(b)],
        root.join("send"),
        alice,
        clock.clone(),
    );
    let recipient =
        RecipientDelivery::new(recipient_pair, [ar, br], root.join("recv"), clock.clone())?;
    l::need(endpoints.is_none())?;
    sender.private_dir(&sender.work)?;
    delivery::save_original(
        &root.join("sender-original"),
        [
            (&sender.services[0].endpoint, &sender.services[0].catalog),
            (&sender.services[1].endpoint, &sender.services[1].catalog),
        ],
    )?;
    delivery::save_original(
        &root.join("recipient-original"),
        [
            (
                &recipient.services[0].endpoint,
                &recipient.services[0].catalog,
            ),
            (
                &recipient.services[1].endpoint,
                &recipient.services[1].catalog,
            ),
        ],
    )?;
    l::need(immutable_executable_hash(&owner_worker_path)? == owner_worker_hash)?;
    let owner_worker = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&owner_worker_path)
        .map_err(|_| Error::Denied)?;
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
        domains,
        children: vec![],
        child_receipt_root: root.to_path_buf(),
        upload: None,
        draft: None,
        owner_backend,
        owner_worker,
        restored_s02: false,
        publication_serial: 0,
        native_upload: std::array::from_fn(|_| Upload {
            members: vec![],
            sets: vec![],
            receipts: vec![],
        }),
        native_copies: vec![],
        coverage_cache: CoverageCache::default(),
        startup_pending: None,
        evidence_fault: controls::EvidenceFault::None,
        same_failure_domain: false,
        lose_escape_ack: false,
        omit_reply: false,
        upload_domains: 3,
        skip_upload: None,
    };
    let mut enrolled = b"PNDRS17EN\x01".to_vec();
    l::blob(&mut enrolled, &checked(driver.sender.pair.encode())?)?;
    l::blob(&mut enrolled, &checked(driver.recipient.pair.encode())?)?;
    for i in 0..2 {
        enrollment(
            &mut enrolled,
            &driver.recipient.services[i].catalog,
            driver.domains[i],
        )?;
        enrollment(
            &mut enrolled,
            &driver.sender.services[i].catalog,
            driver.domains[i],
        )?;
    }
    if l::is_s28_path(root) {
        driver.sender.stable(&root.join("enrollment"), &enrolled)?;
    } else {
        l::write(&root.join("enrollment"), &enrolled)?;
    }
    let writer = driver.sender.services[0]
        .writer
        .as_ref()
        .ok_or(Error::Denied)?
        .fields();
    let mut writer_context = writer.generation.to_be_bytes().to_vec();
    writer_context.extend(writer.session);
    if l::is_s28_path(root) {
        driver
            .sender
            .stable(&root.join("writer-context"), &writer_context)?;
    } else {
        l::write(&root.join("writer-context"), &writer_context)?;
    }
    Ok(driver)
}

/// Read-only view used by both the live Driver and retained service proof.
struct ReadEvidenceScope<'a> {
    index: usize,
    endpoint: &'a Path,
    catalog: &'a c::Enrollment,
    metrics: &'a Metrics,
    domain: p::Id,
    upload: Upload,
}

// Immutable coverage only, owned by one live Driver. No payload, current
// authorization, writer state, clock, or decision is retained here.
#[derive(Default)]
struct CoverageCache {
    entries: Vec<CoverageEvidence>,
}
#[derive(Clone)]
struct CoverageEvidence {
    key: p::Id,
    heads: Vec<[u8; 243]>,
    digest: p::Id,
    checked_at: Instant,
}
const COVERAGE_CACHE_ENTRIES: usize = 8;
const COVERAGE_CACHE_LIFETIME: Duration = Duration::from_secs(300);

fn coverage_cache_allowed(
    work: &Path,
    replacement: bool,
    sender_migration: bool,
    recipient_migration: bool,
) -> bool {
    // S08's provider startup separately requires an absent migration config.
    // There is no wire/Control enrollment, so it cannot appear while that Node
    // owns its DB. HEAD does NOT prove delivery eligibility on migrated stores:
    // a retirement can leave their physical bytes and catalog head unchanged.
    !replacement
        && !sender_migration
        && !recipient_migration
        && l::current_local_root(work).is_some_and(|root| l::is_swaps_s08_root(&root))
}

fn coverage_head_body(head: &[u8]) -> Result<[u8; 243]> {
    l::need(head.len() == 307)?;
    let mut body: [u8; 243] = head[..243].try_into().map_err(|_| Error::Invalid)?;
    body[169..201].fill(0); // Only the fresh challenge is excluded.
    Ok(body)
}

fn coverage_key(
    pair: &w::Pair,
    scopes: &[ReadEvidenceScope<'_>],
    obligation: p::Id,
    command: p::Id,
    route: Option<p::Id>,
    until: u64,
) -> Result<p::Id> {
    l::need(evidence_indices_allowed(
        pair.capacity,
        &scopes.iter().map(|scope| scope.index).collect::<Vec<_>>(),
    ))?;
    let mut key = b"PNDR-S08-IMMUTABLE-COVERAGE\x01".to_vec();
    l::blob(&mut key, &checked(pair.encode())?)?;
    key.extend(obligation);
    key.extend(command);
    key.extend(until.to_be_bytes());
    key.push(u8::from(route.is_some()));
    key.extend(route.unwrap_or([0; 32]));
    for scope in scopes {
        let e = scope.catalog;
        let u = &scope.upload;
        l::need(
            e.read().grant().capacity == pair.capacity
                && evidence_scope_members_allowed(
                    pair.capacity,
                    scope.index % 2 == 0,
                    u.members.len(),
                )
                && u.receipts.len() <= pair.capacity.max_sets()
                && u.sets.len() == u.receipts.len(),
        )?;
        key.push(scope.index as u8);
        path_blob(&mut key, scope.endpoint)?;
        enrollment(&mut key, e, scope.domain)?;
        key.extend(e.generation().to_be_bytes());
        l::blob(&mut key, e.discover().bytes())?;
        l::blob(&mut key, e.read().bytes())?;
        key.extend((u.members.len() as u64).to_be_bytes());
        for member in &u.members {
            key.extend(encode_association(member));
        }
        key.extend((u.sets.len() as u64).to_be_bytes());
        for (set, (expected, receipt)) in u.sets.iter().zip(&u.receipts) {
            key.extend(set);
            l::need(expected.len() <= a::MAX_PROTECTED && receipt.len() <= a::MAX_PROTECTED)?;
            key.extend(p::hash(expected, scope.metrics));
            key.extend(p::hash(receipt, scope.metrics));
        }
    }
    Ok(p::hash(&key, scopes[0].metrics))
}

fn check_coverage_current(scopes: &[ReadEvidenceScope<'_>], until: u64, now: u64) -> Result<()> {
    l::need(now != 0 && now < until)?;
    for scope in scopes {
        let e = scope.catalog;
        // The exact grants/config are also in the key and freshly signed HEAD.
        // HEAD's full audit compares the persisted config with its registry.
        p::Capability::parse(e.read().bytes(), e.pin(), scope.metrics)?;
        c::Discover::parse(e.discover().bytes(), e.pin(), scope.metrics)?;
        for (expected, receipt) in &scope.upload.receipts {
            let protected =
                a::Protected::verify_saved_body(receipt, e.pin(), expected, scope.metrics)?;
            protected.current_at(now)?;
            l::need(protected.fields().until >= until)?;
        }
    }
    Ok(())
}

fn coverage_heads(
    scopes: &[ReadEvidenceScope<'_>],
    diagnostic: &mut EvidenceDiagnostic,
) -> Result<Vec<[u8; 243]>> {
    scopes
        .iter()
        .map(|scope| {
            let q = l::random()?;
            let response = diagnostic.exchange(
                EvidenceStage::HeadRead,
                scope.endpoint,
                &c::request(1, scope.catalog.discover(), q, &[])?,
                c::MAX_RESPONSE11,
            )?;
            let raw = c::response_body(&response, 1, &q)?;
            c::Head::verify(raw, scope.catalog, &q, scope.metrics)?;
            coverage_head_body(raw)
        })
        .collect()
}

fn coverage_from_evidence(
    raw: &[u8],
    pair: &w::Pair,
    scopes: &[ReadEvidenceScope<'_>],
    obligation: p::Id,
    until: u64,
) -> Result<(Vec<[u8; 243]>, p::Id)> {
    let mut r = l::Cursor::new(raw);
    r.tag(b"PNDRS17CV\x02")?;
    l::need(r.array::<32>()? == pair.capacity.identity())?;
    l::need(r.blob(4096)? == checked(pair.encode())?)?;
    let mut coverage = b"PNDRS17-COVERAGE\x01".to_vec();
    coverage.extend(obligation);
    let mut heads = Vec::with_capacity(scopes.len());
    for scope in scopes {
        l::need(r.byte()? == (scope.index % 2) as u8)?;
        let mut enrolled = Vec::new();
        enrollment(&mut enrolled, scope.catalog, scope.domain)?;
        l::need(r.take(enrolled.len())? == enrolled)?;
        r.take(32)?;
        let head = coverage_head_body(r.blob(307)?)?;
        coverage.extend(p::hash(&head, scope.metrics));
        heads.push(head);
        let count = u16::from_be_bytes(r.array()?) as usize;
        for _ in 0..count {
            r.blob(c::MAX_EVENT)?;
        }
        let count = u16::from_be_bytes(r.array()?) as usize;
        for _ in 0..count {
            r.blob(a::MAX_PROTECTED)?;
            let receipt = r.blob(a::MAX_PROTECTED)?;
            // Signatures, exact expected bodies and byte associations were
            // verified by the full evidence pass, before retaining this digest.
            l::need(
                receipt.len() >= 379
                    && u64::from_be_bytes(
                        receipt[355..363].try_into().map_err(|_| Error::Invalid)?,
                    ) >= until
                    && receipt[43..75] == *scope.catalog.pin().service(),
            )?;
            coverage.extend(p::hash(receipt, scope.metrics));
        }
        let count = u16::from_be_bytes(r.array()?) as usize;
        for _ in 0..count {
            r.take(140)?;
            r.blob(pair.capacity.max_object())?;
        }
    }
    r.end()?;
    Ok((heads, p::hash(&coverage, scopes[0].metrics)))
}

fn read_cached_coverage(
    cache: &mut CoverageCache,
    pair: &w::Pair,
    scopes: &[ReadEvidenceScope<'_>],
    obligation: p::Id,
    command: p::Id,
    route: Option<p::Id>,
    until: u64,
    now: impl Fn() -> Result<u64>,
    diagnostic: &mut EvidenceDiagnostic,
) -> Result<p::Id> {
    let key = coverage_key(pair, scopes, obligation, command, route, until)?;
    cache
        .entries
        .retain(|entry| entry.checked_at.elapsed() < COVERAGE_CACHE_LIFETIME);
    // Take the entry out before any fallible work: a refusal cannot leave it
    // selected for the next call. It returns only after both fresh boundaries.
    let saved = cache
        .entries
        .iter()
        .position(|entry| entry.key == key)
        .map(|index| cache.entries.remove(index));
    check_coverage_current(scopes, until, now()?)?;
    let reusable = if let Some(saved) = saved {
        if coverage_heads(scopes, diagnostic)? == saved.heads {
            Some(saved)
        } else {
            None
        }
    } else {
        None
    };
    let evidence = if let Some(saved) = reusable {
        saved
    } else {
        let raw = read_evidence_at(pair, scopes, None, None, &now, diagnostic)?;
        let (heads, digest) = coverage_from_evidence(&raw, pair, scopes, obligation, until)?;
        CoverageEvidence {
            key,
            heads,
            digest,
            checked_at: Instant::now(),
        }
    };
    // HEAD owns a complete fresh locked physical byte/index/receipt/catalog/
    // publication audit and barrier, including objects not used by this request.
    // The immutable comparison includes exact count, tail, config and scope.
    l::need(coverage_heads(scopes, diagnostic)? == evidence.heads)?;
    check_coverage_current(scopes, until, now()?)?;
    let digest = evidence.digest;
    if cache.entries.len() == COVERAGE_CACHE_ENTRIES {
        cache.entries.remove(0);
    }
    cache.entries.push(evidence);
    Ok(digest)
}

// Closed op21 diagnostics. Scope4 denotes aggregate framing; scopes0..3 are
// the fixed domain/scope order. No authority, object or private error is logged.
#[derive(Clone, Copy)]
#[repr(u8)]
enum EvidenceStage {
    Bounds = 1,
    GatewayAdmission = 2,
    HeadRead = 3,
    HeadVerify = 4,
    PageRead = 5,
    PageVerify = 6,
    CatalogFinish = 7,
    ProtectionParse = 8,
    ProtectionCurrent = 9,
    ObjectRead = 10,
    ObjectVerify = 11,
    ResponseEncode = 12,
    ResponseBound = 13,
}
struct EvidenceDiagnostic {
    enabled: bool,
    scope: u8,
    stage: EvidenceStage,
    started: Instant,
    deadline: Instant,
    #[cfg(test)]
    exchange_test: Option<fn(&Path, &[u8], usize) -> Result<Zeroizing<Vec<u8>>>>,
}
impl EvidenceDiagnostic {
    fn new(enabled: bool) -> Self {
        let started = Instant::now();
        Self {
            enabled,
            scope: 4,
            stage: EvidenceStage::Bounds,
            started,
            // The active local_request scope always wins; this fallback is
            // merely the same op21 handler allowance, never an extension.
            deadline: l::s23_scoped_deadline(started + Duration::from_secs(1680)),
            #[cfg(test)]
            exchange_test: None,
        }
    }
    fn exchange(
        &mut self,
        stage: EvidenceStage,
        endpoint: &Path,
        request: &[u8],
        maximum: usize,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.stage = stage;
        #[cfg(test)]
        if let Some(exchange) = self.exchange_test {
            return exchange(endpoint, request, maximum);
        }
        // Observe the existing admission boundary, then ALWAYS execute the
        // existing exchange. Its guards, result and dispatch stay intact.
        // A refused observation proves that exchange's first admission cannot
        // pass as time advances. A later internal refusal remains a read-stage
        // PersistenceUncertain; it is never relabelled from elapsed time alone.
        l::exchange(endpoint, request, maximum)
    }
    fn line(&self, error: Error, at: Instant) -> String {
        let class = match error {
            Error::Denied => "DENIED",
            Error::Invalid => "INVALID",
            Error::ImmutableConflict => "IMMUTABLE_CONFLICT",
            Error::Busy => "BUSY",
            Error::MissingObject => "MISSING_OBJECT",
            Error::IntegrityFailure => "INTEGRITY_FAILURE",
            Error::StorageUnavailable => "STORAGE_UNAVAILABLE",
            Error::PersistenceUncertain => "PERSISTENCE_UNCERTAIN",
            Error::Stale => "STALE",
        };
        format!(
            "S23_OP21_EVIDENCE_FAILURE scope={} stage={} class={} elapsed_ms={} remaining_ms={}",
            self.scope,
            self.stage as u8,
            class,
            at.saturating_duration_since(self.started).as_millis(),
            self.deadline.saturating_duration_since(at).as_millis(),
        )
    }
}

fn read_evidence(
    pair: &w::Pair,
    scopes: &[ReadEvidenceScope<'_>],
    challenges: Option<&[p::Id; 4]>,
    floors: Option<&[c::Floor; 4]>,
    now: impl Fn() -> Result<u64>,
) -> Result<Vec<u8>> {
    read_evidence_at(
        pair,
        scopes,
        challenges,
        floors,
        now,
        &mut EvidenceDiagnostic::new(false),
    )
}

fn evidence_scope_members_allowed(capacity: w::Capacity, _recipient: bool, count: usize) -> bool {
    count <= capacity.max_members()
}

fn evidence_response_growth(
    capacity: w::Capacity,
    current: usize,
    additional: usize,
) -> Result<()> {
    l::need(
        current
            .checked_add(additional)
            .is_some_and(|length| coordinator_response_length_allowed(capacity, length)),
    )
}

fn evidence_blob(capacity: w::Capacity, out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    evidence_response_growth(
        capacity,
        out.len(),
        bytes.len().checked_add(4).ok_or(Error::Invalid)?,
    )?;
    l::blob(out, bytes)
}

fn evidence_member_response_bound(
    capacity: w::Capacity,
    current: usize,
    members: &[a::Association],
) -> Result<()> {
    let mut size = current;
    for member in members {
        l::need(member.length as usize <= capacity.max_object())?;
        let additional = (member.length as usize)
            .checked_add(140 + 4)
            .ok_or(Error::Invalid)?;
        evidence_response_growth(capacity, size, additional)?;
        size = size.checked_add(additional).ok_or(Error::Invalid)?;
    }
    Ok(())
}

fn evidence_member_batch_end(members: &[a::Association], first: usize, enabled: bool) -> usize {
    let mut end = first + 1;
    if enabled {
        while end < members.len() && end - first < p::GET_BATCH_MAX_COUNT {
            let batch = &members[first..=end];
            if batch[..batch.len() - 1]
                .iter()
                .any(|member| member.object == batch[batch.len() - 1].object)
                || p::get_batch_response_length(
                    &batch.iter().map(|member| member.length).collect::<Vec<_>>(),
                )
                .is_err()
            {
                break;
            }
            end += 1;
        }
    }
    end
}

#[test]
fn s28_evidence_batch_selection_keeps_exact_order_and_bounded_objects() {
    let make = |index: u8, length: u32| a::Association {
        object: [index; 32],
        length,
        digest: [9; 32],
        grant: [10; 32],
        generation: 1,
        request: [index; 32],
    };
    let members = (0..65).map(|index| make(index, 65536)).collect::<Vec<_>>();
    assert_eq!(evidence_member_batch_end(&members, 0, true), 64);
    assert_eq!(evidence_member_batch_end(&members, 64, true), 65);
    assert_eq!(evidence_member_batch_end(&members, 0, false), 1);
    assert_eq!(
        evidence_member_batch_end(&[make(1, 1), make(1, 1)], 0, true),
        1
    );
    assert_eq!(
        evidence_member_batch_end(&[make(1, p::MAX_OBJECT as u32), make(2, 1)], 0, true),
        2
    );
    assert_eq!(
        evidence_member_batch_end(&[make(1, 1), make(2, p::MAX_OBJECT as u32)], 0, true),
        2
    );
    let full = (0..9)
        .map(|index| make(index, p::MAX_OBJECT as u32))
        .collect::<Vec<_>>();
    assert_eq!(evidence_member_batch_end(&full, 0, true), 8);
    assert_eq!(evidence_member_batch_end(&full, 8, true), 9);
    assert_eq!(
        evidence_member_batch_end(&[make(1, 1), make(2, p::MAX_OBJECT as u32 + 1)], 0, true),
        1
    );
}

fn evidence_indices_allowed(_capacity: w::Capacity, indices: &[usize]) -> bool {
    indices == [0, 1, 2, 3] || (indices == [1, 3])
}

fn append_evidence_page(
    capacity: w::Capacity,
    out: &mut Vec<u8>,
    verifier: &mut c::Verifier,
    raw: &[u8],
    query: p::Id,
    limit: u8,
    metrics: &Metrics,
    diagnostic: &mut EvidenceDiagnostic,
) -> Result<u64> {
    diagnostic.stage = EvidenceStage::PageVerify;
    verifier
        .accept(raw, query, limit, metrics)
        .map_err(|_| Error::Denied)?;
    let mut page = l::Cursor::new(raw);
    page.take(9 + 32 + 32 + 8 + 1)?;
    let count = page.byte()?;
    page.take(8 + 1)?;
    for _ in 0..count {
        diagnostic.stage = EvidenceStage::PageVerify;
        let event = page.blob(c::MAX_EVENT)?;
        diagnostic.stage = EvidenceStage::ResponseEncode;
        evidence_blob(capacity, out, event)?;
    }
    Ok(u64::from(count))
}

#[cfg(test)]
mod evidence_page_tests {
    use super::*;
    use pndr_mailbox::store::Limits;
    use std::os::unix::fs::DirBuilderExt;

    struct Clock;
    impl a::Clock for Clock {
        fn seconds(&self) -> Result<u64> {
            Ok(100)
        }
    }
    struct Fixture {
        root: PathBuf,
        enrollment: c::Enrollment,
        head: c::Head,
        pages: Vec<(p::Id, Vec<u8>)>,
        metrics: Arc<Metrics>,
        reserve: a::Permission,
        sponsor: a::Permission,
        protected_until: u64,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
    impl Fixture {
        fn new() -> Result<Self> {
            let root = std::env::temp_dir().join(format!(
                "cec-evidence-page-{}-{}",
                std::process::id(),
                hex_id(&l::random()?)
            ));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&root)
                .map_err(|_| Error::StorageUnavailable)?;
            let metrics = Arc::new(Metrics::default());
            let policy = a::Policy::s28_local([3; 32], [4; 32], 100)?;
            let namespace = [2; 32];
            let stage = [5; 32];
            let grants = [(1, stage), (2, [7; 32])]
                .into_iter()
                .map(|(right, id)| p::Grant {
                    capacity: w::Capacity::S28LocalV1,
                    namespace,
                    id,
                    right,
                    max_object: p::MAX_OBJECT as u32,
                    max_bytes: 64 * 1024 * 1024,
                    max_objects: 16,
                    generation: 1,
                })
                .collect();
            let permissions = [
                (1, stage, [0; 32]),
                (2, [6; 32], [0; 32]),
                (3, [8; 32], [9; 32]),
            ]
            .into_iter()
            .map(|(right, grant, set_request)| a::PermissionFields {
                namespace,
                grant,
                account: policy.account,
                policy: policy.id,
                stage,
                set_request,
                generation: 1,
                right,
            })
            .collect();
            let path = root.join("provider");
            let lane = [10; 32];
            let (funded, _, _) = Store::provision_journal_service(
                &path,
                [1; 32],
                namespace,
                Limits {
                    objects: w::S28Local::NAMESPACE_OBJECTS,
                    bytes: w::S28Local::NAMESPACE_BYTES,
                },
                grants,
                policy.clone(),
                permissions,
                c::DiscoverFields::new(namespace, [15; 32], [16; 32], 1, 2)?,
                c::reserved_metadata(&policy)?,
                j::LaneFields {
                    lane,
                    config: w::Capacity::S28LocalV1.config_binding(
                        namespace,
                        policy.account,
                        policy.id,
                        lane,
                    ),
                    writer_generation: 1,
                    writer_session: [11; 32],
                    writer_grant: [12; 32],
                    read_grant: [13; 32],
                    recovery_grant: [14; 32],
                },
                None,
                metrics.clone(),
            )?;
            let store = Store::open_with_clock(&path, metrics.clone(), Arc::new(Clock))?;
            // Decode only this newly provisioned test configuration, using
            // the same bounded current-format sections as the real loader.
            let config =
                std::fs::read(path.join("config")).map_err(|_| Error::StorageUnavailable)?;
            let pin = store.pin();
            let mut outer = l::Cursor::new(&config);
            outer.tag(b"PNDRJ12F\x01")?;
            let mut base = l::Cursor::new(outer.blob(j::MAX_CONFIG12)?);
            base.tag(b"PNDRS11N\x01")?;
            base.blob(j::MAX_CONFIG12)?;
            base.blob(j::MAX_CONFIG12)?;
            let mut catalog = l::Cursor::new(base.blob(j::MAX_CONFIG12)?);
            catalog.tag(b"PNDRS11F\x01")?;
            let identity = catalog.array()?;
            let max_events = u64::from_be_bytes(catalog.array()?);
            catalog.array::<8>()?;
            let discover = c::Discover::parse(catalog.take(c::CAP_LEN11)?, &pin, &metrics)?;
            catalog.end()?;
            let enrollment = c::Enrollment::new(
                pin,
                namespace,
                identity,
                p::hash(&config, &metrics),
                max_events,
                policy.account,
                policy.id,
                policy.generation,
                discover,
                funded.legacy.capabilities[1].clone(),
                &metrics,
            )?;
            let reserve = funded
                .permissions
                .iter()
                .find(|permission| permission.fields().right == 1)
                .ok_or(Error::Invalid)?;
            let sponsor = funded
                .permissions
                .iter()
                .find(|permission| permission.fields().right == 2)
                .ok_or(Error::Invalid)?
                .clone();
            for index in 0..3u8 {
                let bytes = [index + 21; 8];
                let query = [index + 41; 32];
                let body = a::reserve_body(
                    [index + 31; 32],
                    bytes.len() as u32,
                    p::hash(&bytes, &metrics),
                    140,
                );
                let mut ticket = store.handle10(
                    &a::Header10 {
                        op: 1,
                        permission: reserve.clone(),
                        request: query,
                        length: body.len(),
                    },
                    &body,
                )?;
                ticket.extend(bytes);
                store.handle10(
                    &a::Header10 {
                        op: 2,
                        permission: reserve.clone(),
                        request: query,
                        length: ticket.len(),
                    },
                    &ticket,
                )?;
            }
            let challenge = [200; 32];
            let raw = store.handle11(
                &c::Header11 {
                    op: 1,
                    capability: enrollment.discover().clone(),
                    query: challenge,
                    length: 0,
                },
                &[],
            )?;
            let head = c::Head::verify(&raw, &enrollment, &challenge, &metrics)?;
            let mut pages = Vec::new();
            for (index, at) in [0, 2].into_iter().enumerate() {
                let query = [100 + index as u8; 32];
                let body = c::page_body(&head, at, 2);
                let raw = store.handle11(
                    &c::Header11 {
                        op: 2,
                        capability: enrollment.discover().clone(),
                        query,
                        length: body.len(),
                    },
                    &body,
                )?;
                pages.push((query, raw));
            }
            drop(store);
            Ok(Self {
                root,
                enrollment,
                head,
                pages,
                metrics,
                reserve: reserve.clone(),
                sponsor,
                protected_until: policy.max_funded_until,
            })
        }
        fn protected_upload(&self) -> Result<Upload> {
            let store = Store::open_with_clock(
                &self.root.join("provider"),
                self.metrics.clone(),
                Arc::new(Clock),
            )?;
            let members = (0..3u8)
                .map(|index| {
                    store
                        .get(self.enrollment.read(), [index + 31; 32])
                        .map(|(receipt, _)| a::Association::from_receipt(&receipt))
                })
                .collect::<Result<Vec<_>>>()?;
            // Use the actual enrolled policy's horizon; its minimum drain is
            // longer than the short coverage request exercised below.
            let body = a::protect_body(self.protected_until, &members)?;
            let receipt = store.handle10(
                &a::Header10 {
                    op: 3,
                    permission: self.sponsor.clone(),
                    request: [220; 32],
                    length: body.len(),
                },
                &body,
            )?;
            let expected = receipt[..receipt.len() - 64].to_vec();
            a::Protected::verify_saved_body(
                &receipt,
                self.enrollment.pin(),
                &expected,
                &self.metrics,
            )?;
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(self.enrollment.pin().service());
            reference[32..].copy_from_slice(&p::hash(&receipt, &self.metrics));
            Ok(Upload {
                members,
                sets: vec![reference],
                receipts: vec![(expected, receipt)],
            })
        }
        fn append_object(&self) -> Result<()> {
            let store = Store::open_with_clock(
                &self.root.join("provider"),
                self.metrics.clone(),
                Arc::new(Clock),
            )?;
            let bytes = b"new-catalog-object";
            let body = a::reserve_body(
                [230; 32],
                bytes.len() as u32,
                p::hash(bytes, &self.metrics),
                140,
            );
            let call = |op, body: &[u8]| {
                store.handle10(
                    &a::Header10 {
                        op,
                        permission: self.reserve.clone(),
                        request: [231; 32],
                        length: body.len(),
                    },
                    body,
                )
            };
            let mut ticket = call(1, &body)?;
            ticket.extend(bytes);
            call(2, &ticket).map(|_| ())
        }
        fn verifier(&self) -> Result<c::Verifier> {
            c::Verifier::begin(
                self.enrollment.clone(),
                self.head.bytes(),
                [200; 32],
                Some(c::Floor::independently_retained(
                    self.head.count(),
                    self.head.tail(),
                )),
                &self.metrics,
            )
            .map_err(|_| Error::Denied)
        }
    }

    struct Serving {
        stop: Arc<AtomicBool>,
        child: Option<std::thread::JoinHandle<Result<()>>>,
    }
    impl Serving {
        fn new(fixture: &Fixture) -> Result<Self> {
            let node = Node::open_with_clock(
                &fixture.root.join("provider"),
                fixture.metrics.clone(),
                Arc::new(Clock),
            )?;
            node.control().require_original_catalog_delivery()?;
            let stop = Arc::new(AtomicBool::new(false));
            let child_stop = stop.clone();
            Ok(Self {
                stop,
                child: Some(std::thread::spawn(move || {
                    node.serve_current_s28_batches(child_stop)
                })),
            })
        }
        fn finish(mut self) -> Result<()> {
            self.stop.store(true, Ordering::SeqCst);
            self.child
                .take()
                .ok_or(Error::Invalid)?
                .join()
                .map_err(|_| Error::Invalid)?
        }
    }
    impl Drop for Serving {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(child) = self.child.take() {
                let _ = child.join();
            }
        }
    }

    // Only the path admission differs for these disposable /tmp sockets. The
    // unchanged Node parses every real request and signs each real response.
    fn test_exchange(
        endpoint: &Path,
        request: &[u8],
        maximum: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let pinned = pndr_mailbox::local_socket::PinnedSocketPath::new(endpoint)
            .map_err(|_| Error::StorageUnavailable)?;
        let mut stream =
            UnixStream::connect(pinned.kernel_path()).map_err(|_| Error::StorageUnavailable)?;
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|_| Error::StorageUnavailable)?;
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .map_err(|_| Error::StorageUnavailable)?;
        stream
            .write_all(request)
            .map_err(|_| Error::StorageUnavailable)?;
        let mut length = [0; 4];
        stream
            .read_exact(&mut length)
            .map_err(|_| Error::StorageUnavailable)?;
        let length = u32::from_be_bytes(length) as usize;
        l::need(length.checked_add(4).is_some_and(|size| size <= maximum))?;
        let mut out = Zeroizing::new(vec![0; length + 4]);
        out[..4].copy_from_slice(&(length as u32).to_be_bytes());
        stream
            .read_exact(&mut out[4..])
            .map_err(|_| Error::StorageUnavailable)?;
        Ok(out)
    }

    #[test]
    fn coverage_cache_reuses_verified_evidence_with_two_fresh_audits_and_exact_keys() -> Result<()>
    {
        let fixtures = [Fixture::new()?, Fixture::new()?];
        let uploads = [
            fixtures[0].protected_upload()?,
            fixtures[1].protected_upload()?,
        ];
        let endpoints = fixtures.each_ref().map(|f| f.root.join("provider/m.sock"));
        let mut servers = fixtures
            .each_ref()
            .map(Serving::new)
            .into_iter()
            .collect::<Result<Vec<_>>>()?;
        let pair = w::Pair {
            capacity: w::Capacity::S28LocalV1,
            original: [1; 160],
            domains: fixtures.each_ref().map(|f| w::Domain {
                service: *f.enrollment.pin().service(),
                key: *f.enrollment.pin().public_key(),
                enrollment: *f.enrollment.config_digest(),
            }),
        };
        let scopes = || {
            [0, 1].map(|i| ReadEvidenceScope {
                index: i * 2 + 1,
                endpoint: &endpoints[i],
                catalog: &fixtures[i].enrollment,
                metrics: &fixtures[i].metrics,
                domain: [10 + i as u8; 32],
                upload: uploads[i].clone(),
            })
        };
        let mut diagnostic = EvidenceDiagnostic::new(false);
        diagnostic.exchange_test = Some(test_exchange);
        let mut cache = CoverageCache::default();
        let scope = scopes();
        let full = read_evidence_at(&pair, &scope, None, None, || Ok(100), &mut diagnostic)?;
        let expected = coverage_from_evidence(&full, &pair, &scope, [40; 32], 150)?.1;
        let first = read_cached_coverage(
            &mut cache,
            &pair,
            &scope,
            [40; 32],
            [41; 32],
            Some([0; 32]),
            150,
            || Ok(100),
            &mut diagnostic,
        )?;
        assert_eq!(first, expected);
        let before = fixtures.each_ref().map(|f| f.metrics.snapshot_s11());
        assert_eq!(
            read_cached_coverage(
                &mut cache,
                &pair,
                &scope,
                [40; 32],
                [41; 32],
                Some([0; 32]),
                150,
                || Ok(100),
                &mut diagnostic
            )?,
            expected
        );
        for (f, before) in fixtures.iter().zip(before) {
            let after = f.metrics.snapshot_s11();
            assert_eq!(
                after[pndr_mailbox::metric::GET],
                before[pndr_mailbox::metric::GET]
            );
            assert_eq!(
                after[pndr_mailbox::metric::CAT_PAGE],
                before[pndr_mailbox::metric::CAT_PAGE]
            );
            assert_eq!(
                after[pndr_mailbox::metric::CAT_OPEN] - before[pndr_mailbox::metric::CAT_OPEN],
                2
            );
            assert_eq!(
                after[pndr_mailbox::metric::CAT_AUDIT] - before[pndr_mailbox::metric::CAT_AUDIT],
                2
            );
            assert_eq!(
                after[pndr_mailbox::metric::READBACK] - before[pndr_mailbox::metric::READBACK],
                6
            );
            assert_eq!(
                after[pndr_mailbox::metric::WAL_BARRIER]
                    - before[pndr_mailbox::metric::WAL_BARRIER],
                2
            );
        }
        // The process cache's lifetime is not renewed by a hit. Its expiry
        // forces the original full read, independently of receipt validity.
        cache.entries[0].checked_at = Instant::now() - COVERAGE_CACHE_LIFETIME;
        let before = fixtures[0].metrics.snapshot_s11();
        assert_eq!(
            read_cached_coverage(
                &mut cache,
                &pair,
                &scope,
                [40; 32],
                [41; 32],
                Some([0; 32]),
                150,
                || Ok(100),
                &mut diagnostic,
            )?,
            expected
        );
        assert_eq!(
            fixtures[0].metrics.snapshot_s11()[pndr_mailbox::metric::GET]
                - before[pndr_mailbox::metric::GET],
            3
        );
        let original_key = coverage_key(&pair, &scope, [40; 32], [41; 32], Some([0; 32]), 150)?;
        for (obligation, command, route, until) in [
            ([42; 32], [41; 32], Some([0; 32]), 150),
            ([40; 32], [42; 32], Some([0; 32]), 150),
            ([40; 32], [41; 32], Some([42; 32]), 150),
            ([40; 32], [41; 32], Some([0; 32]), 151),
        ] {
            assert_ne!(
                coverage_key(&pair, &scope, obligation, command, route, until)?,
                original_key
            );
        }
        let mut wrong_capacity = pair.clone();
        wrong_capacity.capacity = w::Capacity::DposI5LocalV1;
        assert!(
            read_cached_coverage(
                &mut cache,
                &wrong_capacity,
                &scope,
                [40; 32],
                [41; 32],
                Some([0; 32]),
                150,
                || Ok(100),
                &mut diagnostic
            )
            .is_err()
        );
        let mut changed = scopes();
        changed[0].upload.receipts[0].1[20] ^= 1;
        assert!(
            read_cached_coverage(
                &mut cache,
                &pair,
                &changed,
                [40; 32],
                [41; 32],
                Some([0; 32]),
                150,
                || Ok(100),
                &mut diagnostic
            )
            .is_err()
        );
        let mut crossed = scopes();
        crossed[0].catalog = &fixtures[1].enrollment;
        assert!(
            read_cached_coverage(
                &mut cache,
                &pair,
                &crossed,
                [40; 32],
                [41; 32],
                Some([0; 32]),
                150,
                || Ok(100),
                &mut diagnostic
            )
            .is_err()
        );
        // A valid changed HEAD cannot return the previous digest. It takes the
        // full original PAGE/GET path and verifies the new signed prefix.
        servers.remove(0).finish()?;
        fixtures[0].append_object()?;
        servers.insert(0, Serving::new(&fixtures[0])?);
        let before = fixtures[0].metrics.snapshot_s11();
        let changed_digest = read_cached_coverage(
            &mut cache,
            &pair,
            &scope,
            [40; 32],
            [41; 32],
            Some([0; 32]),
            150,
            || Ok(100),
            &mut diagnostic,
        )?;
        assert_ne!(changed_digest, expected);
        assert_eq!(
            fixtures[0].metrics.snapshot_s11()[pndr_mailbox::metric::GET]
                - before[pndr_mailbox::metric::GET],
            3
        );
        // Expiry crossing during the two fresh HEAD boundaries refuses, even
        // when the starting check and cached immutable evidence were valid.
        let calls = std::cell::Cell::new(0);
        assert!(
            read_cached_coverage(
                &mut cache,
                &pair,
                &scope,
                [40; 32],
                [41; 32],
                Some([0; 32]),
                150,
                || {
                    let call = calls.get();
                    calls.set(call + 1);
                    Ok(if call == 0 { 100 } else { 150 })
                },
                &mut diagnostic
            )
            .is_err()
        );
        assert!(cache.entries.is_empty());
        for now in [0, 99, 200] {
            assert!(
                read_cached_coverage(
                    &mut cache,
                    &pair,
                    &scope,
                    [40; 32],
                    [41; 32],
                    Some([0; 32]),
                    150,
                    || Ok(now),
                    &mut diagnostic
                )
                .is_err()
            );
        }
        for server in servers {
            server.finish()?;
        }
        Ok(())
    }

    #[test]
    fn coverage_cache_excludes_migration_and_replacement_compositions() {
        let work = Path::new(l::PRIVATE_SWAPS_S08_ROOTS[0]).join("p/send");
        assert!(coverage_cache_allowed(&work, false, false, false));
        for (replacement, sender, recipient) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            assert!(!coverage_cache_allowed(
                &work,
                replacement,
                sender,
                recipient
            ));
        }
        for root in [l::PRIVATE_S30, l::PRIVATE_NAM_S09, l::PRIVATE_SWAPS_S04] {
            assert!(!coverage_cache_allowed(
                &Path::new(root).join("p/send"),
                false,
                false,
                false
            ));
        }
    }

    #[test]
    fn evidence_pages_emit_exact_authenticated_raw_prefix_and_partial_last_page() -> Result<()> {
        let fixture = Fixture::new()?;
        assert_eq!(fixture.head.count(), 3);
        let mut verifier = fixture.verifier()?;
        let mut diagnostic = EvidenceDiagnostic::new(false);
        let mut out = Vec::new();
        let mut count = 0;
        for (query, raw) in &fixture.pages {
            count += append_evidence_page(
                w::Capacity::S28LocalV1,
                &mut out,
                &mut verifier,
                raw,
                *query,
                2,
                &fixture.metrics,
                &mut diagnostic,
            )?;
        }
        assert_eq!(count, 3);
        let verified = verifier.finish().map_err(|_| Error::Denied)?;
        let mut cursor = l::Cursor::new(&out);
        let events = (0..count)
            .map(|_| cursor.blob(c::MAX_EVENT).map(<[u8]>::to_vec))
            .collect::<Result<Vec<_>>>()?;
        cursor.end()?;
        // This is the owner's independent raw-event consumer, not PAGE parser
        // reuse. The exact signed head binds every emitted byte and its order.
        let replayed = c::Verifier::from_retained_events(
            fixture.enrollment.clone(),
            fixture.head.bytes(),
            [200; 32],
            &events,
            &fixture.metrics,
        )
        .map_err(|_| Error::Denied)?;
        assert_eq!(replayed.count(), verified.count());
        assert_eq!(replayed.tail(), verified.tail());
        let encoded: usize = events.iter().map(|event| 4 + event.len()).sum();
        assert_eq!(out.len(), encoded);
        let maximum = coordinator_response_limit(w::Capacity::S28LocalV1);
        evidence_response_growth(w::Capacity::S28LocalV1, maximum - encoded, encoded)?;
        assert!(
            evidence_response_growth(w::Capacity::S28LocalV1, maximum - encoded + 1, encoded)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn evidence_pages_refuse_forgery_truncation_query_and_order_before_append() -> Result<()> {
        let fixture = Fixture::new()?;
        for change in 0..4 {
            let mut verifier = fixture.verifier()?;
            let mut diagnostic = EvidenceDiagnostic::new(false);
            let (mut query, mut raw) = fixture.pages[0].clone();
            match change {
                0 => {
                    *raw.last_mut().unwrap() ^= 1;
                }
                1 => {
                    raw.pop();
                }
                2 => query = [199; 32],
                _ => {
                    (query, raw) = fixture.pages[1].clone();
                }
            }
            let mut out = vec![17; 3];
            let before = out.clone();
            assert!(
                append_evidence_page(
                    w::Capacity::S28LocalV1,
                    &mut out,
                    &mut verifier,
                    &raw,
                    query,
                    2,
                    &fixture.metrics,
                    &mut diagnostic
                )
                .is_err()
            );
            assert_eq!(out, before);
            assert_eq!(diagnostic.stage as u8, EvidenceStage::PageVerify as u8);
        }
        Ok(())
    }
}

fn read_evidence_at(
    pair: &w::Pair,
    scopes: &[ReadEvidenceScope<'_>],
    challenges: Option<&[p::Id; 4]>,
    floors: Option<&[c::Floor; 4]>,
    now: impl Fn() -> Result<u64>,
    diagnostic: &mut EvidenceDiagnostic,
) -> Result<Vec<u8>> {
    read_evidence_at_scoped(pair, scopes, challenges, floors, now, diagnostic, None)
}

fn read_evidence_at_scoped(
    pair: &w::Pair,
    scopes: &[ReadEvidenceScope<'_>],
    challenges: Option<&[p::Id; 4]>,
    floors: Option<&[c::Floor; 4]>,
    now: impl Fn() -> Result<u64>,
    diagnostic: &mut EvidenceDiagnostic,
    missing_recipient: Option<usize>,
) -> Result<Vec<u8>> {
    let indices = scopes.iter().map(|scope| scope.index).collect::<Vec<_>>();
    l::need(match missing_recipient {
        Some(0) => pair.capacity == w::Capacity::S28LocalV1 && indices == [1, 2, 3],
        Some(2) => pair.capacity == w::Capacity::S28LocalV1 && indices == [0, 1, 3],
        Some(_) => false,
        None => evidence_indices_allowed(pair.capacity, &indices),
    })?;
    diagnostic.stage = EvidenceStage::ResponseEncode;
    let mut out = {
        let mut b = b"PNDRS17CV\x02".to_vec();
        b.extend(pair.capacity.identity());
        b
    };
    evidence_blob(pair.capacity, &mut out, &checked(pair.encode())?)?;
    for read in scopes {
        let index = read.index;
        l::need(index < 4)?;
        diagnostic.scope = index as u8;
        diagnostic.stage = EvidenceStage::ResponseEncode;
        let scope = (index % 2) as u8;
        let (endpoint, e, m) = (read.endpoint, read.catalog, read.metrics);
        l::need(e.read().grant().capacity == pair.capacity)?;
        evidence_response_growth(pair.capacity, out.len(), 1 + 32 * 9 + 8)?;
        out.push(scope);
        enrollment(&mut out, e, read.domain)?;
        let u = &read.upload;
        diagnostic.stage = EvidenceStage::Bounds;
        l::need(
            // Recovered S28 uploads include the complete retained catalog and
            // sets, including distinct associations for identical ciphertext.
            // The owner's exact obligation still selects the permitted content.
            evidence_scope_members_allowed(pair.capacity, scope == 0, u.members.len())
                && u.receipts.len() <= pair.capacity.max_sets(),
        )?;
        diagnostic.stage = EvidenceStage::HeadRead;
        let q = if let Some(challenges) = challenges {
            challenges[index]
        } else {
            l::random()?
        };
        let response = diagnostic.exchange(
            EvidenceStage::HeadRead,
            endpoint,
            &c::request(1, e.discover(), q, &[])?,
            c::MAX_RESPONSE11,
        )?;
        diagnostic.stage = EvidenceStage::HeadVerify;
        let head_bytes = c::response_body(&response, 1, &q)?;
        let head = c::Head::verify(head_bytes, e, &q, m)?;
        diagnostic.stage = EvidenceStage::ResponseEncode;
        evidence_response_growth(pair.capacity, out.len(), 32)?;
        out.extend(q);
        evidence_blob(pair.capacity, &mut out, head_bytes)?;
        evidence_response_growth(pair.capacity, out.len(), 2)?;
        out.extend((head.count() as u16).to_be_bytes());
        let mut at = 0;
        diagnostic.stage = EvidenceStage::HeadVerify;
        let mut verifier =
            c::Verifier::begin(e.clone(), head_bytes, q, floors.map(|all| all[index]), m)
                .map_err(|_| Error::Denied)?;
        while at < head.count() {
            diagnostic.stage = EvidenceStage::PageRead;
            let limit = e.discover().max_page();
            if matches!(
                pair.capacity,
                w::Capacity::S28LocalV1 | w::Capacity::DposI5LocalV1
            ) && l::is_s28_path(endpoint)
            {
                // This owner-evidence boundary still reads its own fresh head
                // and authenticates every original signed PAGE and raw event.
                // Only its bounded transport groups change; no cache/fallback.
                let mut next = at;
                let mut queries = Vec::new();
                let mut requests = Vec::new();
                while next < head.count() && requests.len() < c::PAGE_BATCH_MAX_COUNT {
                    let query = l::random()?;
                    requests.push(c::request(
                        2,
                        e.discover(),
                        query,
                        &c::page_body(&head, next, limit),
                    )?);
                    queries.push(query);
                    next = (next + u64::from(limit)).min(head.count());
                }
                let response = diagnostic.exchange(
                    EvidenceStage::PageRead,
                    endpoint,
                    &c::page_batch_request(pair.capacity, &requests)?,
                    c::PAGE_BATCH_MAX_RESPONSE,
                )?;
                diagnostic.stage = EvidenceStage::PageVerify;
                for (raw, query) in c::page_batch_bodies(&response, &queries)?
                    .into_iter()
                    .zip(queries)
                {
                    at += append_evidence_page(
                        pair.capacity,
                        &mut out,
                        &mut verifier,
                        raw,
                        query,
                        limit,
                        m,
                        diagnostic,
                    )?;
                }
                diagnostic.stage = EvidenceStage::PageVerify;
                l::need(at == next)?;
            } else {
                let query = l::random()?;
                let response = diagnostic.exchange(
                    EvidenceStage::PageRead,
                    endpoint,
                    &c::request(2, e.discover(), query, &c::page_body(&head, at, limit))?,
                    c::MAX_RESPONSE11,
                )?;
                diagnostic.stage = EvidenceStage::PageVerify;
                let raw = c::response_body(&response, 2, &query)?;
                at += append_evidence_page(
                    pair.capacity,
                    &mut out,
                    &mut verifier,
                    raw,
                    query,
                    limit,
                    m,
                    diagnostic,
                )?;
            }
        }
        diagnostic.stage = EvidenceStage::CatalogFinish;
        verifier.finish().map_err(|_| Error::Denied)?;
        evidence_response_growth(pair.capacity, out.len(), { 2 })?;
        {
            out.extend((u.receipts.len() as u16).to_be_bytes());
        }
        for (expected, receipt) in &u.receipts {
            diagnostic.stage = EvidenceStage::ProtectionParse;
            let protected = a::Protected::verify_saved_body(receipt, e.pin(), expected, m)?;
            diagnostic.stage = EvidenceStage::ProtectionCurrent;
            protected.current_at(now()?).inspect_err(|_| {
                eprintln!("S17_EXPIRED_ASSURANCE_REFUSED");
            })?;
            diagnostic.stage = EvidenceStage::ResponseEncode;
            evidence_blob(pair.capacity, &mut out, expected)?;
            evidence_blob(pair.capacity, &mut out, receipt)?;
        }
        evidence_response_growth(pair.capacity, out.len(), { 2 })?;
        {
            out.extend((u.members.len() as u16).to_be_bytes());
        }
        let mut member_index = 0;
        while member_index < u.members.len() {
            // Select BEFORE dispatch; failed batches never fall back to a
            // second request. Large singles retain the original GET path.
            let end = evidence_member_batch_end(&u.members, member_index, l::is_s28_path(endpoint));
            let members = &u.members[member_index..end];
            // Refuse the declared response before fetching this bounded batch,
            // then check actual encoded bytes again before growing the output.
            evidence_member_response_bound(pair.capacity, out.len(), members)?;
            diagnostic.stage = EvidenceStage::ObjectRead;
            let verified = if members.len() > 1 {
                let queries = (0..members.len())
                    .map(|_| l::random())
                    .collect::<Result<Vec<_>>>()?;
                let requests = members
                    .iter()
                    .zip(&queries)
                    .map(|(member, query)| p::request(2, e.read(), *query, member.object, &[]))
                    .collect::<Result<Vec<_>>>()?;
                let raw = diagnostic.exchange(
                    EvidenceStage::ObjectRead,
                    endpoint,
                    &p::get_batch_request(&requests)?,
                    p::GET_BATCH_MAX_RESPONSE,
                )?;
                diagnostic.stage = EvidenceStage::ObjectVerify;
                p::verify_get_batch(
                    &raw,
                    &queries,
                    e.namespace(),
                    &members
                        .iter()
                        .map(|member| member.object)
                        .collect::<Vec<_>>(),
                    e.pin(),
                    m,
                )?
            } else {
                let member = &members[0];
                let query = l::random()?;
                let raw = diagnostic.exchange(
                    EvidenceStage::ObjectRead,
                    endpoint,
                    &p::request(2, e.read(), query, member.object, &[])?,
                    p::MAX_RESPONSE + 4,
                )?;
                vec![p::verify_get(
                    &raw,
                    &query,
                    e.namespace(),
                    &member.object,
                    e.pin(),
                    m,
                )?]
            };
            diagnostic.stage = EvidenceStage::ObjectVerify;
            l::need(verified.len() == members.len())?;
            for (member, (receipt, bytes)) in members.iter().zip(verified) {
                l::need(a::Association::from_receipt(&receipt) == *member)?;
                diagnostic.stage = EvidenceStage::ResponseEncode;
                evidence_response_growth(pair.capacity, out.len(), 140)?;
                out.extend(encode_association(member));
                evidence_blob(pair.capacity, &mut out, &bytes)?;
            }
            member_index = end;
        }
    }
    diagnostic.scope = 4;
    diagnostic.stage = EvidenceStage::ResponseBound;
    l::need(coordinator_response_length_allowed(
        pair.capacity,
        out.len(),
    ))?;
    Ok(out)
}

impl Driver {
    fn declared_catalog_domain(&self, domain: usize, catalog: &c::Enrollment) -> p::Id {
        if self.same_failure_domain {
            self.domains[0]
        } else {
            s30::catalog_domain(self, catalog).unwrap_or(self.domains[domain])
        }
    }
    fn original_enrollment(&self) -> Result<Vec<u8>> {
        let mut out = b"PNDRS17EN\x01".to_vec();
        l::blob(&mut out, &checked(self.sender.pair.encode())?)?;
        l::blob(&mut out, &checked(self.recipient.pair.encode())?)?;
        for domain in 0..2 {
            enrollment(
                &mut out,
                &self.recipient.services[domain].catalog,
                self.declared_catalog_domain(domain, &self.recipient.services[domain].catalog),
            )?;
            enrollment(
                &mut out,
                &self.sender.services[domain].catalog,
                self.declared_catalog_domain(domain, &self.sender.services[domain].catalog),
            )?;
        }
        Ok(out)
    }
    fn fence_current(&mut self) -> Result<Vec<u8>> {
        let current = self.sender.current()?;
        certificate(&self.sender.pair, &current)?;
        let intent = self.draft(&current.statement.native.encode(), true)?;
        let dir = self.sender.work.join("fence");
        if false {
            for (role, input, output) in [
                (4, dir.join("intent"), dir.join("control")),
                (5, dir.join("control"), dir.join("control-restored")),
            ] {
                if !output.try_exists().map_err(|_| Error::StorageUnavailable)? {
                    // Fresh process/capture material may change; the durable
                    // intent, cipher if present, and admission IDs never do.
                    let capture = dir.join(format!("owner-{role}-{}", hex_id(&l::random()?)));
                    self.sender.private_dir(&capture)?;
                    self.invoke_owner(&capture, role, &[&input, &output])?;
                }
            }
        } else {
            self.invoke_owner(&dir, 4, &[&dir.join("intent"), &dir.join("control")])?;
            self.invoke_owner(
                &dir,
                5,
                &[&dir.join("control"), &dir.join("control-restored")],
            )?;
        }
        l::need(
            l::read(
                &dir.join("control-restored"),
                control_plain_bytes(self.sender.pair.capacity),
            )?
            .as_slice()
                == intent,
        )?;
        let control = l::read(
            &dir.join("control"),
            control_bytes(self.sender.pair.capacity) as usize,
        )?;
        // Deliberately retain the old writer credential. A genuine committed
        // fence must make it stale, not silently grant this actor a successor.
        self.commit(&control)
    }
    fn invoke_owner(&self, dir: &Path, role: u8, paths: &[&Path]) -> Result<()> {
        use std::os::{fd::AsRawFd, unix::process::CommandExt};
        let mut plan = if let Some((root, session)) = pndr_mailbox::in_process::component_binding()
        {
            l::need(
                self.sender.pair.capacity == w::Capacity::DposI5LocalV1 && (2..=5).contains(&role),
            )?;
            let mut plan = b"PNDRS17A\x08".to_vec();
            path_blob(&mut plan, &root)?;
            plan.extend(session);
            plan
        } else {
            match self.sender.pair.capacity {
                w::Capacity::DposI5LocalV1 => b"PNDRS17A\x07".to_vec(),
                w::Capacity::S28LocalV1 => b"PNDRS17A\x06".to_vec(),
            }
        };
        plan.push(role);
        path_blob(&mut plan, &self.sender.original)?;
        path_blob(&mut plan, &self.owner_backend)?;
        {
            let root = self.sender.work.parent().ok_or(Error::Invalid)?;
            for leaf in [
                "enrollment",
                "original-recovery-kit",
                "sa/config",
                "sb/config",
            ] {
                path_blob(&mut plan, &root.join(leaf))?;
            }
        }
        for path in paths {
            path_blob(&mut plan, path)?;
        }
        let name = format!("owner-{role}");
        let input = dir.join(format!("{name}.request"));
        if input.try_exists().map_err(|_| Error::StorageUnavailable)? {
            let retained = l::read(&input, 8192)?;
            if retained.as_slice() != plan {
                if l::current_local_root(&self.sender.work)
                    .is_some_and(|root| l::is_wallet_gui_s25_root(&root))
                {
                    s19::check_gui_s25_rebound_owner_request(self, role, paths, &retained)?;
                } else {
                    s19::check_s02_rebound_owner_request(self, role, paths, &retained)?;
                }
            }
            child_exit_success(&l::read(&dir.join(format!("{name}.exit")), 64)?)?;
            l::need(
                l::read(&dir.join(format!("{name}.stderr")), 4096)?.is_empty()
                    && l::read(&dir.join(format!("{name}.stdout")), 4096)?.as_slice()
                        == format!("S17_ARCHIVE_OWNER_COMPLETE={role}\n").as_bytes(),
            )?;
            return Ok(());
        }
        l::write(&input, &plan)?;
        let log = |suffix: &str| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(dir.join(format!("{name}.{suffix}")))
                .map_err(|_| Error::StorageUnavailable)
        };
        if l::current_local_root(&self.sender.work).is_some_and(|root| {
            l::is_wallet_s01b_root(&root)
                || l::is_dpos_s02_root(&root)
                || l::is_wallet_s08_root(&root)
                || l::is_dpos_b04_root(&root)
                || l::is_dpos_b06_root(&root)
                || l::is_wallet_s09_root(&root)
                || l::is_wallet_s05b_root(&root)
                || l::is_wallet_gui_s11_root(&root)
                || l::is_wallet_s07r1_root(&root)
                || l::is_wallet_w06_s06_root(&root)
                || l::is_wallet_w06_s09_root(&root)
                || l::is_wallet_w06_s10_root(&root)
                || l::is_wallet_s10_root(&root)
        }) {
            let mut call = wallet_s01b::worker(self, role, paths)?;
            call.command
                .stdin(Stdio::null())
                .stdout(log("stdout")?)
                .stderr(log("stderr")?);
            bounded_child(&mut call.command, 120, &dir.join(format!("{name}.exit")))?;
            l::need(
                l::read(&dir.join(format!("{name}.stderr")), 4096)?.is_empty()
                    && l::read(&dir.join(format!("{name}.stdout")), 4096)?.as_slice()
                        == format!("S17_ARCHIVE_OWNER_COMPLETE={role}\n").as_bytes(),
            )?;
            return call.finish();
        }
        let fd = self.owner_worker.as_raw_fd();
        let mut command = Command::new(format!("/proc/self/fd/{fd}"));
        if let Some((root, session)) = pndr_mailbox::in_process::component_binding() {
            command.arg("--in-process").arg(root).arg(hex_id(&session));
        }
        command
            .arg(input)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(log("stdout")?)
            .stderr(log("stderr")?);
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                libc::umask(0o077);
                let limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        bounded_child(&mut command, 120, &dir.join(format!("{name}.exit")))?;
        l::need(
            l::read(&dir.join(format!("{name}.stderr")), 4096)?.is_empty()
                && l::read(&dir.join(format!("{name}.stdout")), 4096)?.as_slice()
                    == format!("S17_ARCHIVE_OWNER_COMPLETE={role}\n").as_bytes(),
        )
    }
    fn record_native_uploads(&mut self, added: &[Upload; 2]) -> Result<()> {
        let mut missing = added.clone();
        for domain in 0..2 {
            if let Some(ordinary) = &self.upload {
                let ordinary = &ordinary[domain * 2 + 1];
                missing[domain]
                    .members
                    .retain(|member| !ordinary.members.iter().any(|known| known == member));
                let mut sets = Vec::new();
                let mut receipts = Vec::new();
                for (index, reference) in added[domain].sets.iter().enumerate() {
                    let receipt = added[domain].receipts.get(index).ok_or(Error::Denied)?;
                    if let Some(index) = ordinary.sets.iter().position(|known| known == reference) {
                        l::need(ordinary.receipts.get(index) == Some(receipt))?;
                    } else {
                        sets.push(*reference);
                        receipts.push(receipt.clone());
                    }
                }
                missing[domain].sets = sets;
                missing[domain].receipts = receipts;
            }
        }
        merge_native_uploads(&mut self.native_upload, &missing)
    }
    fn native_publish(&mut self, body: &[u8]) -> Result<Vec<u8>> {
        self.native_publish_selected(body)
    }
    fn native_publish_selected(&mut self, body: &[u8]) -> Result<Vec<u8>> {
        let mut stage = "PARSE";
        let result = (|| {
            let mut r = l::Cursor::new(body);
            let binding = checked(w::NativeBinding::parse(r.take(201)?))?;
            let descriptor = r.blob(24576)?;
            let n = u64::from_be_bytes(r.array()?) as usize;
            l::need(n > 0 && n <= current_local::raw_limit(self.sender.pair.capacity))?;
            let archive = r.take(n)?;
            r.end()?;
            stage = "SERIAL";
            let serial = self.native_operation_serial(&binding, descriptor, archive)?;
            l::need(native_publication_serial_allowed(
                self.sender.pair.capacity,
                serial,
                &self.sender.work,
            ))?;
            let dir = self.sender.work.join(format!("native-{serial}"));
            stage = "COMMITTED_REENTRY";
            self.sender.private_dir(&dir)?;
            if let Some(committed) =
                self.resume_committed_native(&dir, &binding, descriptor, archive)?
            {
                self.publication_serial = self.publication_serial.max(serial);
                return Ok(committed);
            }
            // Bind before owner work or provider traffic. Re-entry reuses exactly
            // these bytes and durable request/slot IDs; it never picks another archive.
            // New ordinary publications retain exact material and identities. Old
            // failed directories without this prospective binding are never adopted.
            stage = "EXACT_BINDING";
            self.sender
                .stable(&dir.join("native-binding"), &binding.encode())?;
            self.sender.stable(&dir.join("descriptor"), descriptor)?;
            stage = "EXACT_ARCHIVE";
            current_local::stable_native_archive(
                &dir.join("archive"),
                archive,
                self.sender.pair.capacity,
            )?;
            stage = "EXACT_BINDING";
            self.retain_native_writer(&dir)?;
            let mut added_upload: [Upload; 2] = std::array::from_fn(|_| Upload {
                members: vec![],
                sets: vec![],
                receipts: vec![],
            });
            let mut added_copies = Vec::new();
            stage = "OWNER_ARCHIVE";
            self.prepare_native_archive(&dir, descriptor, archive)?;
            let mut blobs = vec![l::read(&dir.join("capsule"), 65536)?.to_vec()];
            let stream = l::read(
                &dir.join("stream"),
                current_local::sealed_limit(self.sender.pair.capacity),
            )?;
            l::need(
                stream.len() <= self.native_stream_limit()? as usize && blobs[0].len() <= 5623,
            )?;
            for chunk in stream.chunks(current_local::chunk_bytes(self.sender.pair.capacity)) {
                blobs.push(chunk.to_vec());
            }
            // Preflight both complete authenticated catalogs and retained closure
            // bounds before admitting any part of this whole archive in either
            // domain. Grant limits and the proposed control allocation stay fixed.
            stage = "PARENT_PREFLIGHT";
            let preflight_scope = preflight::Scope::enter();
            let current = self.native_parent(&dir, &binding)?;
            // Re-entry must compare an existing signed set with the exact retained
            // ciphertext length, not the prospective maximum used before sealing.
            // The original owner opens this control against the reconstructed
            // intent below, before any reserve/protect/publication operation.
            let control_path = dir.join("control");
            let control_length = preflight::at(preflight::Stage::ControlLength, || {
                Ok(
                    if control_path
                        .try_exists()
                        .map_err(|_| Error::StorageUnavailable)?
                    {
                        let control = l::read(
                            &control_path,
                            control_bytes(self.sender.pair.capacity) as usize,
                        )?;
                        l::need(!control.is_empty())?;
                        u32::try_from(control.len()).map_err(|_| Error::Invalid)?
                    } else {
                        control_bytes(self.sender.pair.capacity) as u32
                    },
                )
            })?;
            let mut plans = Vec::with_capacity(2);
            for domain in 0..2 {
                let (members, sets) = current.as_ref().map_or_else(
                    || (Vec::new(), Vec::new()),
                    |current| {
                        (
                            current.statement.closure[domain].members.clone(),
                            current.statement.closure[domain].sets.clone(),
                        )
                    },
                );
                preflight::at(preflight::Stage::ClosureBound, || {
                    l::need(
                        members.len() + blobs.len() + 1 <= self.sender.pair.capacity.max_members()
                            && sets.len() + blobs.len().div_ceil(8) + 1
                                <= self.sender.pair.capacity.max_sets(),
                    )
                })?;
                let catalog = self.sender.catalog(domain)?;
                let slot_path = dir.join(format!("archive-slot-{domain}"));
                let slot_stage = if slot_path.exists() {
                    preflight::Stage::SlotReuseRead
                } else {
                    preflight::Stage::SlotSelect
                };
                let slot = preflight::at(slot_stage, || {
                    Ok(
                        if slot_path
                            .try_exists()
                            .map_err(|_| Error::StorageUnavailable)?
                        {
                            let raw = l::read(&slot_path, 1)?;
                            let slot = usize::from(*raw.first().ok_or(Error::Denied)?);
                            l::need(slot < 2)?;
                            slot
                        } else {
                            // A pre-repair partial request without a durable slot has an
                            // uncertain grant debit; do not guess another funding source.
                            for ordinal in (0..blobs.len()).chain(std::iter::once(127)) {
                                l::need(
                                    !dir.join(format!("request-{domain}-{ordinal:02}"))
                                        .try_exists()
                                        .map_err(|_| Error::StorageUnavailable)?,
                                )?;
                            }
                            let slot = native_archive_slot(
                                self.sender.pair.capacity,
                                &self.sender.services[domain].puts,
                                catalog.objects(),
                                &blobs,
                            )?;
                            self.sender.stable(&slot_path, &[slot as u8])?;
                            slot
                        },
                    )
                })?;
                let planned = preflight::at(preflight::Stage::ProposeSets, || {
                    let mut planned = Vec::new();
                    for (batch, chunk) in blobs.chunks(8).enumerate() {
                        planned.push(self.sender.proposed_set(
                            &dir,
                            domain,
                            batch,
                            slot,
                            chunk.iter().map(|b| b.len() as u32).collect(),
                        )?);
                    }
                    planned.push(self.sender.proposed_set(
                        &dir,
                        domain,
                        127,
                        2,
                        vec![control_length],
                    )?);
                    Ok(planned)
                })?;
                let missing = preflight::at(preflight::Stage::MissingCount, || {
                    let mut missing = 0u64;
                    for ordinal in (0..blobs.len()).chain(std::iter::once(127)) {
                        let request = self
                            .sender
                            .id(&dir.join(format!("request-{domain}-{ordinal:02}")))?;
                        if !catalog
                            .objects()
                            .iter()
                            .any(|receipt| receipt.fields().put_request == request)
                        {
                            missing = missing.checked_add(1).ok_or_else(|| {
                                preflight::failure(
                                    preflight::Stage::MissingCount,
                                    preflight::Reason::MissingCountOverflow,
                                    Error::Busy,
                                )
                            })?;
                        }
                    }
                    Ok(missing)
                })?;
                preflight::at(preflight::Stage::SchedulePreflight, || {
                    l::schedule_preflight_for_capacity(
                        &catalog,
                        &planned,
                        missing,
                        self.sender.pair.capacity,
                    )
                })?;
                plans.push((members, sets, slot, catalog, planned));
            }
            drop(preflight_scope);
            stage = "PLAN_CLOSURE";
            let mut closures = Vec::new();
            for (domain, (members, sets, slot, _, planned)) in plans.iter().enumerate() {
                let (mut members, mut sets, slot) = (members.clone(), sets.clone(), *slot);
                let mut new = Vec::new();
                for (batch, chunk) in blobs.chunks(8).enumerate() {
                    l::need(
                        chunk.iter().map(Vec::len).sum::<usize>()
                            <= 8 * current_local::chunk_bytes(self.sender.pair.capacity),
                    )?;
                    let first = new.len();
                    for (offset, bytes) in chunk.iter().enumerate() {
                        new.push(self.planned_native_member(
                            &dir,
                            domain,
                            first + offset,
                            slot,
                            bytes,
                        )?);
                    }
                    let proposal = &planned[batch];
                    let mut reference = [0; 64];
                    reference[..32].copy_from_slice(&proposal.0);
                    reference[32..].copy_from_slice(&proposal.1);
                    sets.push(reference);
                }
                added_upload[domain].members.extend(new.iter().cloned());
                let root = encode_association(&new[0]);
                members.extend(new.iter().map(encode_association));
                let proposal = planned.last().ok_or(Error::Denied)?;
                let mut reference = [0; 64];
                reference[..32].copy_from_slice(&proposal.0);
                reference[32..].copy_from_slice(&proposal.1);
                sets.push(reference);
                closures.push(w::Closure {
                    root,
                    members,
                    sets,
                });
            }
            let writer = self.sender.services[0]
                .writer
                .as_ref()
                .ok_or(Error::Denied)?
                .fields();
            let mut statement = w::Statement {
                capacity: self.sender.pair.capacity,
                pair: checked(self.sender.pair.identity())?,
                request: self.sender.id(&dir.join("publication-request"))?,
                kind: w::PUBLISH,
                generation: writer.generation,
                session: writer.session,
                native: binding,
                intents: [[0; 140]; 2],
                closure: closures.try_into().map_err(|_| Error::Invalid)?,
                expected: [[0; 112]; 2],
                next_session: [0; 32],
                next_grants: [[0; 32]; 2],
            };
            stage = "EXACT_INTENT";
            let intent = checked(checked(w::Intent::new(statement.clone()))?.encode())?;
            self.sender.stable(&dir.join("intent"), &intent)?;
            added_copies.extend(
                blobs
                    .iter()
                    .enumerate()
                    .map(|(index, bytes)| (if index == 0 { 0 } else { 1 }, bytes.clone())),
            );
            stage = "OWNER_CONTROL";
            self.prepare_native_control(&dir, &intent)?;
            let control = l::read(
                &dir.join("control"),
                control_bytes(self.sender.pair.capacity) as usize,
            )?;
            for domain in 0..2 {
                let member = self.planned_native_member(&dir, domain, 127, 2, &control)?;
                statement.intents[domain] = encode_association(&member);
                statement.closure[domain]
                    .members
                    .push(statement.intents[domain]);
            }
            added_copies.push((2, control.to_vec()));
            stage = "EXACT_STATEMENT";
            self.sender
                .stable(&dir.join("statement"), &checked(statement.encode())?)?;
            // Every sealed byte, object/set/publication ID, admission time, grant
            // selection and the complete statement is durable before first reserve.
            stage = "REQUEST_TIMES";
            self.prepare_native_request_times(&dir, &blobs)?;
            // Bind the actual sealed members to both already checked complete
            // domain plans before any upload. Only fresh control length may be
            // below its prospective allocation; all original IDs/terms persist.
            let mut protection_plans = Vec::with_capacity(2);
            for (domain, (_, _, slot, catalog, planned)) in plans.into_iter().enumerate() {
                let mut checked = Vec::with_capacity(planned.len());
                for (batch, members) in added_upload[domain].members.chunks(8).enumerate() {
                    checked.push(self.sender.native_protection_plan(
                        &dir,
                        domain,
                        batch,
                        slot,
                        &catalog,
                        &planned[batch],
                        members,
                    )?);
                }
                let control_member = self.planned_native_member(&dir, domain, 127, 2, &control)?;
                checked.push(self.sender.native_protection_plan(
                    &dir,
                    domain,
                    127,
                    2,
                    &catalog,
                    planned.last().ok_or(Error::Denied)?,
                    std::slice::from_ref(&control_member),
                )?);
                protection_plans.push((slot, checked));
            }
            stage = "PROTECT";
            for (domain, (slot, plans)) in protection_plans.into_iter().enumerate() {
                added_upload[domain].members.clear();
                for (batch, chunk) in blobs.chunks(8).enumerate() {
                    let first = batch * 8;
                    let mut members = Vec::new();
                    for (offset, bytes) in chunk.iter().enumerate() {
                        let ordinal = first + offset;
                        let member = self
                            .sender
                            .deposit(&dir, domain, ordinal, slot, bytes)
                            .inspect_err(|error| {
                                let _ = writeln!(
                                    std::io::stderr().lock(),
                                    "S23_NATIVE_PROTECT_FAILURE stage=DATA_DEPOSIT class={error:?}"
                                );
                            })?;
                        l::need(
                            member
                                == self
                                    .planned_native_member(&dir, domain, ordinal, slot, bytes)?,
                        )?;
                        members.push(member);
                        #[cfg(test)]
                        if statement.native.command_kind == 1
                            && serial >= 2
                            && domain == 0
                            && ordinal == 0
                        {
                            publication::test_barrier(&dir, "upload")?;
                        }
                    }
                    let reference = self
                        .sender
                        .protect_preflighted(&dir, domain, batch, slot, &members, &plans[batch])
                        .inspect_err(|error| {
                            let _ = writeln!(
                                std::io::stderr().lock(),
                                "S23_NATIVE_PROTECT_FAILURE stage=DATA_PROTECT class={error:?}"
                            );
                        })?;
                    added_upload[domain].members.extend(members);
                    self.retain_native_protection(
                        &dir,
                        domain,
                        batch,
                        reference,
                        &mut added_upload[domain],
                    ).inspect_err(|error| {
                        let _ = writeln!(std::io::stderr().lock(), "S23_NATIVE_PROTECT_FAILURE stage=DATA_PROTECTION_RETENTION class={error:?}");
                    })?;
                }
                let member = self
                    .sender
                    .deposit(&dir, domain, 127, 2, &control)
                    .inspect_err(|error| {
                        let _ = writeln!(
                            std::io::stderr().lock(),
                            "S23_NATIVE_PROTECT_FAILURE stage=CONTROL_DEPOSIT class={error:?}"
                        );
                    })?;
                l::need(encode_association(&member) == statement.intents[domain])?;
                #[cfg(test)]
                if statement.native.command_kind == 2 && domain == 1 {
                    publication::test_barrier(&dir, "kind2-control")?;
                }
                let reference = self
                    .sender
                    .protect_preflighted(
                        &dir,
                        domain,
                        127,
                        2,
                        std::slice::from_ref(&member),
                        plans.last().ok_or(Error::Denied)?,
                    )
                    .inspect_err(|error| {
                        let _ = writeln!(
                            std::io::stderr().lock(),
                            "S23_NATIVE_PROTECT_FAILURE stage=CONTROL_PROTECT class={error:?}"
                        );
                    })?;
                l::need(statement.closure[domain].sets.last() == Some(&reference))?;
                added_upload[domain].members.push(member);
                self.retain_native_protection(
                    &dir,
                    domain,
                    127,
                    reference,
                    &mut added_upload[domain],
                ).inspect_err(|error| {
                    let _ = writeln!(std::io::stderr().lock(), "S23_NATIVE_PROTECT_FAILURE stage=CONTROL_PROTECTION_RETENTION class={error:?}");
                })?;
            }
            stage = "PUBLICATION_DECISION";
            let tx = self.sender.reconcile(&statement, false)?;
            certificate(&self.sender.pair, &tx)?;
            #[cfg(test)]
            if statement.native.command_kind == 1 && serial >= 2 {
                publication::test_barrier(&dir, "commit")?;
            }
            stage = "RETAIN_DECISION";
            self.sender.stable(&dir.join("committed"), &tx.encode()?)?;
            self.record_native_uploads(&added_upload)?;
            for copy in added_copies {
                if !self.native_copies.contains(&copy) {
                    self.native_copies.push(copy);
                }
            }
            self.publication_serial = serial;
            tx.encode()
        })();
        // Fixed stage and unit error only. The selected S23 role is a release
        // non-test executable, so test-only diagnostics lose the primary cause.
        if let Err(error) = &result {
            let _ = writeln!(
                std::io::stderr().lock(),
                "S23_NATIVE_PUBLICATION stage={stage} class={error:?}"
            );
        }
        let _ = stage;
        result
    }
    fn objects(&mut self, body: &[u8]) -> Result<Vec<u8>> {
        self.upload_objects(body)?;
        self.evidence(None)
    }
    // Upload/admission only. The historical op18 wrapper still returns its
    // complete evidence response. Explicitly scoped S23/S25 op34 dispatch
    // acknowledges this phase and leaves fresh challenged evidence to op21.
    fn upload_objects(&mut self, body: &[u8]) -> Result<()> {
        let objects = parse_upload_objects(body, self.sender.pair.capacity)?;
        self.upload_objects_inner(objects, None)
    }
    fn skip_upload_object(&self, scope: usize, bytes: &[u8], upload: &Upload) -> bool {
        let digest = p::hash(bytes, &self.sender.m);
        (self.delivery_command.is_some()
            && upload
                .members
                .iter()
                .any(|member| member.digest == digest && member.length as usize == bytes.len()))
            || self.skip_upload.is_some_and(|(selected_scope, selected)| {
                selected_scope as usize == scope && selected == digest
            })
            || scope == 1
                && self
                    .native_copies
                    .iter()
                    .any(|(_, existing)| existing == bytes)
    }
    fn upload_sender_objects(
        &mut self,
        body: &[u8],
        catalogs: Option<[c::VerifiedCatalogPrefix; 2]>,
    ) -> Result<()> {
        let objects = parse_upload_objects(body, self.sender.pair.capacity)?;
        let command = self.delivery_command.ok_or(Error::Denied)?;
        l::need(self.active_route == Some([0; 32]) && command != [0; 32] && objects[0].is_empty())?;
        let uploads = self.upload.as_ref().ok_or(Error::MissingObject)?;
        let pending = (0..2).any(|domain| {
            objects[1]
                .values()
                .any(|bytes| !self.skip_upload_object(1, bytes, &uploads[domain * 2 + 1]))
        });
        if !pending {
            // The upload-only ACK grants no protection authority. Existing
            // exact in-memory associations need no mutation or new plan.
            return Ok(());
        }
        let catalogs = match catalogs {
            Some(catalogs) => catalogs,
            // A partial retry may already have a command snapshot. Fresh work
            // still requires both current prefixes; no observation is cached.
            None => [self.sender.catalog(0)?, self.sender.catalog(1)?],
        };
        let parent = self.sender.work.join("admitted-delivery");
        self.sender.private_dir(&parent)?;
        let dir = parent.join(hex_id(&command));
        self.sender.private_dir(&dir)?;
        let mut plans: [Vec<CheckedProtectionPlan>; 2] = std::array::from_fn(|_| Vec::new());
        for domain in 0..2 {
            let service = &self.sender.services[domain];
            let prefix = &catalogs[domain];
            let upload = &uploads[domain * 2 + 1];
            l::need(
                !prefix.objects().is_empty()
                    && prefix
                        .objects()
                        .iter()
                        .all(|receipt| receipt.fields().namespace == service.enrollment.namespace)
                    && upload.members.iter().all(|member| {
                        prefix
                            .objects()
                            .iter()
                            .any(|receipt| a::Association::from_receipt(receipt) == *member)
                    }),
            )?;
            let mut members = Vec::new();
            let mut missing = 0;
            for (ordinal, bytes) in &objects[1] {
                if self.skip_upload_object(1, bytes, upload) {
                    continue;
                }
                let request = self
                    .sender
                    .id(&dir.join(format!("request-{domain}-{ordinal:02}")))?;
                let member = a::Association {
                    object: request,
                    request,
                    length: u32::try_from(bytes.len()).map_err(|_| Error::Invalid)?,
                    digest: p::hash(bytes, &self.sender.m),
                    grant: service.puts[0].grant().id,
                    generation: 1,
                };
                if let Some(receipt) = prefix
                    .objects()
                    .iter()
                    .find(|receipt| receipt.fields().put_request == request)
                {
                    l::need(a::Association::from_receipt(receipt) == member)?;
                } else {
                    missing += 1;
                }
                if let Some(old) = upload.members.iter().find(|old| old.object == request) {
                    l::need(old == &member)?;
                } else {
                    members.push(member);
                }
            }
            let mut proposed = Vec::new();
            for (offset, chunk) in members.chunks(8).enumerate() {
                proposed.push(self.sender.proposed_set(
                    &dir,
                    domain,
                    upload.receipts.len() + offset,
                    0,
                    chunk.iter().map(|member| member.length).collect(),
                )?);
            }
            l::schedule_preflight_for_capacity(
                prefix,
                &proposed,
                missing,
                self.sender.pair.capacity,
            )?;
            for (offset, chunk) in members.chunks(8).enumerate() {
                let batch = upload.receipts.len() + offset;
                let plan = self
                    .sender
                    .checked_protection_plan(&dir, domain, batch, 0, prefix, chunk)?;
                l::need(
                    (plan.fields.original_grant, plan.fields.original_request)
                        == (proposed[offset].0, proposed[offset].1),
                )?;
                self.sender.stable(
                    &dir.join(format!("expected-{domain}-{batch}")),
                    &plan.fields.expected_body(&service.enrollment.pin)?,
                )?;
                let receipt = dir.join(format!("protected-{domain}-{batch}"));
                if receipt.exists() {
                    self.sender.verify_protection_fields(
                        domain,
                        &plan.fields,
                        &l::read(&receipt, a::MAX_PROTECTED)?,
                    )?;
                } else if let Some(latest) = &plan.latest {
                    self.sender
                        .verify_protection_fields(domain, &plan.fields, latest.bytes())?;
                }
                plans[domain].push(plan);
            }
        }
        // Both complete projections and exact term/member checks finish before
        // the first new reserve. Provider admission and post-write audit stay fresh.
        self.upload_objects_inner(objects, Some(plans))
    }
    fn upload_objects_inner(
        &mut self,
        objects: [std::collections::BTreeMap<usize, Vec<u8>>; 2],
        plans: Option<[Vec<CheckedProtectionPlan>; 2]>,
    ) -> Result<()> {
        let sender_only = self.active_route == Some([0; 32]);
        l::need(!sender_only || objects[0].is_empty())?;
        if self.upload.is_none() {
            self.upload = Some(std::array::from_fn(|_| Upload {
                members: vec![],
                sets: vec![],
                receipts: vec![],
            }));
        }
        for domain in 0..2 {
            if self.upload_domains & (1 << domain) == 0 {
                continue;
            }
            for scope in 0..2 {
                if sender_only && scope == 0 {
                    continue;
                }
                let work = if scope == 0 {
                    &self.recipient.work
                } else {
                    &self.sender.work
                };
                // Admission IDs are stable across partial repair and exact retry.
                // Missing objects never shift the slots of existing objects.
                let parent = work.join("admitted-delivery");
                self.sender.private_dir(&parent)?;
                let dir = if let Some(command) = self.delivery_command {
                    let selected = parent.join(hex_id(&command));
                    self.sender.private_dir(&selected)?;
                    selected
                } else {
                    parent
                };
                let index = domain * 2 + scope;
                let mut upload = self.upload.as_ref().ok_or(Error::MissingObject)?[index].clone();
                let mut new = Vec::new();
                for (slot, bytes) in &objects[scope] {
                    // A command snapshot may reuse its exact pre-enrolled key or
                    // already retained frame. Physical aliases outside this
                    // authenticated snapshot remain separately checked.
                    if self.skip_upload_object(scope, bytes, &upload) {
                        continue;
                    }
                    let member = if scope == 0 {
                        self.recipient.deposit(&dir, domain, *slot, bytes)?
                    } else {
                        self.sender.deposit(&dir, domain, *slot, 0, bytes)?
                    };
                    if let Some(existing) =
                        upload.members.iter().find(|m| m.object == member.object)
                    {
                        l::need(existing == &member)?;
                    } else {
                        new.push(member);
                    }
                }
                for chunk in new.chunks(8) {
                    let batch = upload.receipts.len();
                    let reference = if scope == 0 {
                        self.recipient.protect(&dir, domain, batch, chunk)?
                    } else if let Some(plans) = &plans {
                        let plan = plans[domain]
                            .iter()
                            .find(|plan| plan.batch == batch)
                            .ok_or(Error::Denied)?;
                        self.sender
                            .protect_preflighted(&dir, domain, batch, 0, chunk, plan)?
                    } else {
                        self.sender.protect(&dir, domain, batch, 0, chunk)?
                    };
                    let expected = l::read(
                        &current_local::expected_path(&self.sender.work, &dir, domain, batch),
                        a::MAX_PROTECTED,
                    )?
                    .to_vec();
                    let receipt = l::read(
                        &dir.join(format!("protected-{domain}-{batch}")),
                        a::MAX_PROTECTED,
                    )?
                    .to_vec();
                    upload.members.extend(chunk.iter().cloned());
                    upload.sets.push(reference);
                    upload.receipts.push((expected, receipt));
                    self.upload.as_mut().ok_or(Error::MissingObject)?[index] = upload.clone();
                }
            }
        }
        Ok(())
    }
    fn evidence_scopes(&self) -> Result<[ReadEvidenceScope<'_>; 4]> {
        let uploads = self.upload.as_ref().ok_or(Error::MissingObject)?;
        let mut senders = [uploads[1].clone(), uploads[3].clone()];
        // Native protection can retain the same enrolled sender key as the
        // command. Merge exact physical associations and whole signed sets.
        merge_native_uploads(&mut senders, &self.native_upload)?;
        Ok(std::array::from_fn(|index| {
            let domain = index / 2;
            let upload = if index % 2 == 0 {
                uploads[index].clone()
            } else {
                senders[domain].clone()
            };
            let (endpoint, catalog, metrics) = if index % 2 == 0 {
                let service = &self.recipient.services[domain];
                (
                    service.endpoint.as_path(),
                    &service.catalog,
                    &self.recipient.m,
                )
            } else {
                let service = &self.sender.services[domain];
                (service.endpoint.as_path(), &service.catalog, &self.sender.m)
            };
            ReadEvidenceScope {
                index,
                endpoint,
                catalog,
                metrics,
                domain: self.declared_catalog_domain(domain, catalog),
                upload,
            }
        }))
    }
    fn evidence(&self, challenges: Option<&[p::Id; 4]>) -> Result<Vec<u8>> {
        if self.active_route == Some([0; 32]) {
            if let Some(challenges) = challenges {
                l::need(challenges[0] == [0; 32] && challenges[2] == [0; 32])?;
            }
            let scopes = self
                .evidence_scopes()?
                .into_iter()
                .filter(|scope| scope.index % 2 == 1)
                .collect::<Vec<_>>();
            return read_evidence(&self.sender.pair, &scopes, challenges, None, || {
                self.sender.now()
            });
        }
        if false {
            let mut diagnostic = EvidenceDiagnostic::new(true);
            let result = (|| {
                let scopes = self.evidence_scopes()?;
                read_evidence_at(
                    &self.sender.pair,
                    &scopes,
                    challenges,
                    None,
                    || self.sender.now(),
                    &mut diagnostic,
                )
            })();
            if let Err(error) = &result {
                eprintln!("{}", diagnostic.line(*error, Instant::now()));
            }
            return result;
        }
        read_evidence(
            &self.sender.pair,
            &self.evidence_scopes()?,
            challenges,
            None,
            || self.sender.now(),
        )
    }
    fn coverage_digest(&mut self, obligation: p::Id, command: p::Id, until: u64) -> Result<p::Id> {
        if !coverage_cache_allowed(
            &self.sender.work,
            self.replacement.is_some(),
            self.sender.s13.is_some(),
            self.recipient.admission.is_some(),
        ) {
            let raw = self.evidence(None)?;
            let scopes = self
                .evidence_scopes()?
                .into_iter()
                .filter(|scope| self.active_route != Some([0; 32]) || scope.index % 2 == 1)
                .collect::<Vec<_>>();
            return coverage_from_evidence(&raw, &self.sender.pair, &scopes, obligation, until)
                .map(|(_, digest)| digest);
        }
        let mut cache = std::mem::take(&mut self.coverage_cache);
        let result = (|| {
            let scopes = self
                .evidence_scopes()?
                .into_iter()
                .filter(|scope| self.active_route != Some([0; 32]) || scope.index % 2 == 1)
                .collect::<Vec<_>>();
            read_cached_coverage(
                &mut cache,
                &self.sender.pair,
                &scopes,
                obligation,
                command,
                self.active_route,
                until,
                || self.sender.now(),
                &mut EvidenceDiagnostic::new(false),
            )
        })();
        self.coverage_cache = cache;
        result
    }
    fn draft(&mut self, body: &[u8], fence: bool) -> Result<Vec<u8>> {
        if false {
            let saved = self.sender.work.join("fence/intent");
            if saved.try_exists().map_err(|_| Error::StorageUnavailable)? {
                let raw = l::read(&saved, self.sender.pair.capacity.max_statement())?;
                let intent = checked(self.sender.parse_intent(&raw))?;
                l::need(
                    intent.template().kind == w::FENCE
                        && intent.template().pair == checked(self.sender.pair.identity())?,
                )?;
                self.draft = Some(intent.template().clone());
                return Ok(raw.to_vec());
            }
        }
        let uploads = self.upload.as_ref().ok_or(Error::MissingObject)?;
        let mut native = checked(w::NativeBinding::parse(body))?;
        let c = &self.sender;
        let (generation, session) = if fence {
            let current = c.current()?;
            native = current.statement.native.clone();
            native.parent = native.head;
            if current.statement.kind == w::FENCE {
                (
                    current
                        .statement
                        .generation
                        .checked_add(1)
                        .ok_or(Error::Busy)?,
                    current.statement.next_session,
                )
            } else {
                (current.statement.generation, current.statement.session)
            }
        } else {
            let f = c.services[0].writer.as_ref().ok_or(Error::Denied)?.fields();
            (f.generation, f.session)
        };
        let dir = c.work.join(if fence { "fence" } else { "publication" });
        c.private_dir(&dir)?;
        let mut closure = Vec::new();
        for i in 0..2 {
            let u = &uploads[i * 2 + 1];
            l::need(!u.members.is_empty())?;
            let (mut sets, mut members) = if fence {
                let current = c.current()?;
                certificate(&c.pair, &current)?;
                (
                    current.statement.closure[i].sets.clone(),
                    current.statement.closure[i].members.clone(),
                )
            } else {
                (Vec::new(), Vec::new())
            };
            for reference in &u.sets {
                if !sets.contains(reference) {
                    sets.push(*reference);
                }
            }
            for member in u.members.iter().map(encode_association) {
                if !members.contains(&member) {
                    members.push(member);
                }
            }
            l::need(
                members.len() < c.pair.capacity.max_members()
                    && sets.len() < c.pair.capacity.max_sets(),
            )?;
            let proposal =
                c.proposed_set(&dir, i, 0, 2, vec![control_bytes(c.pair.capacity) as u32])?;
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&proposal.0);
            reference[32..].copy_from_slice(&proposal.1);
            sets.push(reference);
            closure.push(w::Closure {
                root: members[0],
                members,
                sets,
            });
        }
        let mut expected = [[0; 112]; 2];
        if fence {
            for (i, s) in c.services.iter().enumerate() {
                let mut b = Vec::new();
                let query = l::random()?;
                let response = l::exchange(
                    &s.endpoint,
                    &j::request(j::OBSERVE, &s.read, query, &[])?,
                    j::MAX_WIRE,
                )?;
                let raw = j::response_body(&response, j::OBSERVE, &query)?;
                let observation = j::Observation::verify(raw, &s.enrollment, &query, None, &c.m)?;
                let actual = observation.expected();
                b.extend(actual.revision.to_be_bytes());
                b.extend(actual.cut);
                b.extend(actual.selected);
                b.extend(actual.generation.to_be_bytes());
                b.extend(actual.session);
                expected[i] = b.try_into().map_err(|_| Error::Invalid)?;
            }
        }
        let statement = w::Statement {
            capacity: c.pair.capacity,
            pair: checked(c.pair.identity())?,
            request: c.id(&dir.join("publication-request"))?,
            kind: if fence { w::FENCE } else { w::PUBLISH },
            generation,
            session,
            native,
            intents: [[0; 140]; 2],
            closure: closure.try_into().map_err(|_| Error::Invalid)?,
            expected,
            next_session: if fence {
                c.id(&dir.join("next-session"))?
            } else {
                [0; 32]
            },
            next_grants: if fence {
                [
                    c.id(&dir.join("next-grant-0"))?,
                    c.id(&dir.join("next-grant-1"))?,
                ]
            } else {
                [[0; 32]; 2]
            },
        };
        let intent = checked(checked(w::Intent::new(statement.clone()))?.encode())?;
        c.stable(&dir.join("intent"), &intent)?;
        self.draft = Some(statement);
        Ok(intent)
    }
    fn commit(&mut self, cipher: &[u8]) -> Result<Vec<u8>> {
        l::need(
            !cipher.is_empty() && cipher.len() <= control_bytes(self.sender.pair.capacity) as usize,
        )?;
        let mut statement = self.draft.take().ok_or(Error::MissingObject)?;
        let c = &self.sender;
        let dir = c.work.join(if statement.kind == w::FENCE {
            "fence"
        } else {
            "publication"
        });
        for i in 0..2 {
            let a = c.deposit(&dir, i, 0, 2, cipher)?;
            let reference = c.protect(&dir, i, 0, 2, std::slice::from_ref(&a))?;
            l::need(statement.closure[i].sets.last() == Some(&reference))?;
            statement.intents[i] = encode_association(&a);
            statement.closure[i].members.push(statement.intents[i]);
            if statement.kind == w::FENCE {
                let uploaded = &mut self.native_upload[i];
                if !uploaded.members.contains(&a) {
                    uploaded.members.push(a);
                }
                if !uploaded.sets.contains(&reference) {
                    uploaded.sets.push(reference);
                    uploaded.receipts.push((
                        l::read(
                            &current_local::expected_path(&self.sender.work, &dir, i, 0),
                            a::MAX_PROTECTED,
                        )?
                        .to_vec(),
                        l::read(&dir.join(format!("protected-{i}-0")), a::MAX_PROTECTED)?.to_vec(),
                    ));
                }
            }
        }
        if statement.kind == w::FENCE {
            if !self.native_copies.iter().any(|(_, old)| old == cipher) {
                self.native_copies.push((2, cipher.to_vec()));
            }
        }
        c.stable(&dir.join("statement"), &checked(statement.encode())?)?;
        let tx = c.reconcile(&statement, false)?;
        certificate(&c.pair, &tx)?;
        c.stable(&dir.join("committed"), &tx.encode()?)?;
        tx.encode()
    }
    fn handle(&mut self, op: u8, body: &[u8]) -> Result<Vec<u8>> {
        let capacity_diagnostic = (self.sender.pair.capacity == w::Capacity::DposI5LocalV1
            || s30::is_nam_replacement(self)
            || (self.sender.pair.capacity == w::Capacity::S28LocalV1
                && l::current_local_root(&self.sender.work).is_some_and(|root| {
                    pndr_mailbox::pndr_s28_grant::W16_W20_FINANCIAL_ROOTS
                        .into_iter()
                        .any(|selected| root == Path::new(selected))
                })))
            && (op == 35 || (op == 45 && body.get(32) == Some(&35)));
        let _capacity_scope = capacity_diagnostic.then(preflight::Scope::enter);
        let timed = self.replacement.is_none()
            && l::current_local_root(&self.sender.work).is_some_and(|root| s30::is_root(&root));
        let started = Instant::now();
        let read_only_pending_discovery = op == 32
            && body.is_empty()
            && self.startup_pending.as_ref().is_some_and(|pending| {
                pending.is_i5_bare_history(&self.sender.work, self.sender.pair.capacity)
                    || pending.is_i5_unsealed_history(&self.sender.work, self.sender.pair.capacity)
                    || pending.is_s12_fenced_pre_statement_history(
                        &self.sender.work,
                        self.sender.pair.capacity,
                    )
            });
        let result = if capacity_diagnostic {
            preflight::at(preflight::Stage::RoutedCapacity, || {
                self.handle_inner(op, body)
            })
        } else {
            self.handle_inner(op, body)
        };
        let core_ms = started.elapsed().as_millis();
        let started = Instant::now();
        // Observations keep their fresh authentication/readback. Exact object
        // and publication mutations still retain obligations before ACK: op3
        // precedes local selection and op34 precedes initial protection. Op4
        // keeps its barrier core without repeating op3's retention. Op17 keeps
        // fresh coverage and the durable, writer-fenced ESCAPE decision; it adds
        // no object/receipt/publication obligation for this hook to retain.
        // Unknown operations retain by default.
        let retention = if result.is_ok()
            && !read_only_pending_discovery
            && !matches!(op, 1 | 2 | 4 | 17 | 21 | 23 | 24 | 35 | 37 | 45 | 46)
        {
            s30::retain_live_associations(self)
        } else {
            Ok(())
        };
        let hook_ms = started.elapsed().as_millis();
        let started = Instant::now();
        let inventory: Result<()> = (|| {
            if result.is_ok() && retention.is_ok() && op == 3 {
                if let Some(pending) = self.startup_pending.as_ref().filter(|p| p.reconciled) {
                    let serial = pending.serial;
                    // Finish quarantine before this ACK. Otherwise the fresh
                    // observation following op3 waits behind this full scan.
                    // Keep the exact pending request on every failure.
                    s26::restore_current_complete_inventory(self)?;
                    l::need(self.publication_serial == serial)?;
                    self.startup_pending = None;
                }
            }
            Ok(())
        })();
        if timed {
            let outcome = if result.is_err() {
                "CORE_FAIL"
            } else if retention.is_err() {
                "RETENTION_FAIL"
            } else if inventory.is_err() {
                "INVENTORY_FAIL"
            } else {
                "OK"
            };
            eprintln!(
                "S30_HANDLE op={op} core_ms={core_ms} hook_ms={hook_ms} inventory_ms={} outcome={outcome}",
                started.elapsed().as_millis(),
            );
        }
        retention?;
        inventory?;
        result
    }
    fn handle_inner(&mut self, op: u8, body: &[u8]) -> Result<Vec<u8>> {
        if let Some(root) = device_fence::root(self) {
            if matches!(
                op,
                w::device_fence::OPERATION | w::device_fence::RECONCILE_OPERATION
            ) {
                let _deadline = l::s23_request_scope(Instant::now() + Duration::from_secs(600));
                return device_fence::handle(
                    self,
                    &root,
                    body,
                    op == w::device_fence::RECONCILE_OPERATION,
                );
            }
            device_fence::check_admission(self, op)?;
        }
        if self.replacement.is_some()
            && (matches!(op, 32 | 33 | 36 | 40..=43)
                || (op == 44 && body.is_empty() && s30::is_nam_replacement(self)))
        {
            return s30::handle(self, op, body);
        }
        if let Some(pending) = self.startup_pending.as_ref() {
            match op {
                1 | 2 => (), // Only authenticated observation/current reads.
                32 if pending.permits_s12_pending_discovery(
                    op,
                    body,
                    &self.sender.work,
                    self.sender.pair.capacity,
                ) =>
                {
                    return s19::discover_s12_pending_current(self);
                }
                32 if body.is_empty()
                    && pending
                        .is_i5_unsealed_history(&self.sender.work, self.sender.pair.capacity) =>
                {
                    return s19::discover_i5_unsealed_current(self);
                }
                32 if body.is_empty()
                    && pending.is_i5_bare_history(&self.sender.work, self.sender.pair.capacity) =>
                {
                    return s19::discover_i5_bare_current(self);
                }
                3 => {
                    pending.check_request(body)?;
                    let serial = pending.serial;
                    let result = self.native_publish(body)?;
                    l::need(self.publication_serial == serial)?;
                    // handle completes retention and strict inventory before
                    // returning this op3 reply and clearing quarantine.
                    self.startup_pending
                        .as_mut()
                        .ok_or(Error::Denied)?
                        .reconciled = true;
                    return Ok(result);
                }
                _ => return Err(Error::Busy),
            }
        }
        // P6 is ordinary original-owner operation, never a takeover, FENCE,
        // renewal/replacement, or restored-device continuation.
        let original_operation = current_local::original_operation_allowed(&self.sender.work, op);
        // `with_route` chooses both the recipient and the exact command before
        // calling this handler. Bare uploads remain outside the installed ABI.
        let routed_installed_upload = op == 34
            && current_local::installed_recipient_upload_allowed(
                &self.sender.work,
                &self.recipient.work,
                self.active_route.zip(self.delivery_command),
            );
        if !original_operation && !routed_installed_upload {
            return Err(Error::Denied);
        }
        if matches!(op, 33 | 36) && self.sender.pair.capacity == w::Capacity::DposI5LocalV1 {
            if op == 36 {
                return s26::rebind(self, body);
            }
            l::need(body.is_empty())?;
            return s26::takeover(self);
        }
        if l::is_s28_path(&self.sender.work) && matches!(op, 33 | 36) {
            return Err(Error::Denied);
        }
        match op {
            protection_repair::INSPECT | protection_repair::RESTORE => {
                protection_repair::handle(self, op, body)
            }
            #[cfg(feature = "s04-disposable-fixture")]
            protection_repair::FIXTURE_LOSS => protection_repair::handle(self, op, body),
            45 => multi_routes::handle(self, body),
            46 => multi_routes::register(self, body),
            // The existing upload-only ACK is not protection evidence. S25
            // still independently challenges all scopes before release; other
            // callers retain their original dispatch and authorization gates.
            34 if s25_upload_only_allowed(
                self.sender.pair.capacity,
                self.recipient.pair.capacity,
                &self.sender.work,
                &self.recipient.work,
            ) =>
            {
                self.upload_objects(body)
                    .map(|()| b"PNDRS23UPLOAD\x01".to_vec())
            }
            // Read-only, fixed full-workflow admission for fresh S25 services.
            // This operation cannot reserve, upload, publish, fence or escape.
            37 if current_local::upload_only(&self.sender.work, &self.recipient.work) => {
                l::need(body.is_empty())?;
                current_local::prefix_capacity(self)
            }
            35 if l::is_s28_path(&self.sender.work) => current_local::workflow(self, body),
            32 if l::is_s28_path(&self.sender.work) => {
                l::need(body.is_empty())?;
                s19::discover(self)
            }
            1 => {
                let diagnostic = self.sender.pair.capacity == w::Capacity::S28LocalV1;
                let started = Instant::now();
                if diagnostic {
                    eprintln!("S28_NATIVE_OBSERVE phase=BEGIN pid={}", std::process::id());
                }
                let result = handle(&mut self.sender, op, body);
                if diagnostic {
                    eprintln!(
                        "S28_NATIVE_OBSERVE phase=END pid={} elapsed_ms={} handler_ok={}",
                        std::process::id(),
                        started.elapsed().as_millis(),
                        result.is_ok()
                    );
                }
                result
            }
            3 => self.native_publish(body),
            4 => {
                let binding = checked(w::NativeBinding::parse(body))?;
                self.sender.barrier(&binding)?;
                Ok(Vec::new())
            }
            2 => self.sender.public_current(body).map_err(|e| match e {
                l::ObservationExchangeError::Fault(error) => error,
                l::ObservationExchangeError::Unavailable => Error::StorageUnavailable,
            }),
            17 => {
                let intent = v::send_wire::EscapeIntent::parse(body).map_err(|_| {
                    eprintln!("S17_ESCAPE_STAGE=1");
                    Error::Invalid
                })?;
                let started = Instant::now();
                let coverage =
                    multi_routes::coverage(self, intent.obligation, intent.command, intent.until)
                        .inspect_err(|_| eprintln!("S17_ESCAPE_STAGE=2"))?;
                if pndr_mailbox::in_process::component_binding().is_some() {
                    eprintln!(
                        "S07_QN01_STAGE fresh_coverage_ms={}",
                        started.elapsed().as_millis()
                    );
                }
                if coverage != intent.coverage {
                    eprintln!("S17_ESCAPE_STAGE=3");
                    return Err(Error::ImmutableConflict);
                }
                let writer = self.sender.services[0]
                    .writer
                    .as_ref()
                    .ok_or(Error::Denied)?;
                let started = Instant::now();
                let response = self
                    .sender
                    .call(
                        0,
                        v::ESCAPE,
                        writer,
                        intent.identity().map_err(|_| Error::Invalid)?,
                        body,
                    )
                    .inspect_err(|_| eprintln!("S17_ESCAPE_STAGE=4"))?;
                if pndr_mailbox::in_process::component_binding().is_some() {
                    eprintln!(
                        "S07_QN01_STAGE durable_escape_ms={}",
                        started.elapsed().as_millis()
                    );
                }
                if self.lose_escape_ack {
                    self.lose_escape_ack = false;
                    self.omit_reply = true;
                    l::write(
                        &self.sender.work.join("escape-ack-lost"),
                        b"S17_ESCAPE_DURABLE_REPLY_OMITTED\n",
                    )?;
                }
                Ok(response)
            }
            24 => {
                l::need(body.is_empty())?;
                l::need(self.native_copies.len() <= self.sender.pair.capacity.max_members())?;
                let mut out = {
                    let mut b = b"PNDRS28IN\x01".to_vec();
                    b.extend((self.native_copies.len() as u32).to_be_bytes());
                    b
                };
                for (kind, bytes) in &self.native_copies {
                    out.push(*kind);
                    l::blob(&mut out, bytes)?;
                }
                Ok(out)
            }
            23 => {
                l::need(body.len() == 64)?;
                self.sender.call(
                    0,
                    v::GET_ESCAPE_FOR,
                    &self.sender.services[0].recovery,
                    l::random()?,
                    body,
                )
            }
            18 => self.objects(body),
            19 => self.draft(body, false),
            20 => self.commit(body),
            44 if l::current_local_root(&self.sender.work)
                .is_some_and(|root| l::is_current_local_owner_root(&root)) =>
            {
                current_local::own_receive_evidence(self, body)
            }
            21 => {
                let mut r = l::Cursor::new(body);
                let challenges = [r.array()?, r.array()?, r.array()?, r.array()?];
                r.end()?;
                self.evidence_fault.apply(self.evidence(Some(&challenges))?)
            }
            22 => self.draft(body, true),
            25 => {
                match body {
                    [15, domains @ 1..=3] => self.upload_domains = *domains,
                    [16, scope @ 0..=1, digest @ ..] if digest.len() == 32 => {
                        self.skip_upload =
                            Some((*scope, digest.try_into().map_err(|_| Error::Invalid)?));
                    }
                    _ => {
                        controls::configure(
                            &mut self.evidence_fault,
                            &mut self.lose_escape_ack,
                            &mut self.omit_reply,
                            body,
                        )?;
                        if body == [0] {
                            self.upload_domains = 3;
                            self.skip_upload = None;
                            self.same_failure_domain = false;
                        }
                    }
                }
                Ok(Vec::new())
            }
            26 => {
                l::need(matches!(body, [0] | [1]))?;
                self.same_failure_domain = body[0] == 1;
                self.original_enrollment()
            }
            27 => {
                l::need(body.is_empty())?;
                self.fence_current()
            }
            _ => Err(Error::Denied),
        }
    }
}
impl Drop for Driver {
    fn drop(&mut self) {
        for (i, child) in self.children.iter_mut().enumerate() {
            unsafe {
                libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(10);
            let status = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break Some(status),
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20))
                    }
                    _ => {
                        let _ = child.kill();
                        break child.wait().ok();
                    }
                }
            };
            if let Some(status) = status {
                let _ = l::write(
                    &self.child_receipt_root.join(format!("provider-{i}.exit")),
                    &status.into_raw().to_be_bytes(),
                );
            }
        }
    }
}

fn installed_reader(args: &[std::ffi::OsString]) -> Result<()> {
    use std::io::{Read, Write};

    if args.len() == 3 && args[1] == "--project-installed-receiver" {
        return delivery::project_installed_receiver(Path::new(&args[2]), std::io::stdout().lock());
    }
    l::need(args.len() == 2 && args[1] == "--read-installed-receiver")?;
    l::need(std::fs::read_link("/proc/self/fd/0").is_ok_and(|path| {
        path.as_os_str().as_encoded_bytes().starts_with(b"pipe:[")
    }))?;
    const REQUEST_MAX: usize = 192 * 1024;
    let mut request = Zeroizing::new(Vec::new());
    std::io::stdin()
        .lock()
        .take((REQUEST_MAX + 1) as u64)
        .read_to_end(&mut request)
        .map_err(|_| Error::StorageUnavailable)?;
    l::need(request.len() <= REQUEST_MAX)?;
    let objects = delivery::retrieve_installed_receiver(&request)?;
    let mut output = std::io::stdout().lock();
    output.write_all(&objects).map_err(|_| Error::StorageUnavailable)?;
    output.flush().map_err(|_| Error::StorageUnavailable)
}

fn run(args: &[std::ffi::OsString]) -> Result<()> {
    if cfg!(feature = "gui-s25-receiver-reader") {
        let run = Path::new(pndr_mailbox::pndr_s28_grant::WALLET_GUI_S25_ROOT);
        if args.len() == 3 && args[1] == "--project-gui-s25-receiver" {
            return delivery::project_gui_receiver(run, Path::new(&args[2]));
        }
        l::need(args.len() == 2)?;
        let request = Path::new(&args[1]);
        l::need(
            l::current_local_root(request).as_deref() == Some(run)
                && request.file_name().is_some_and(|name| name == "request"),
        )?;
        return delivery::retrieve_gui_receiver(run, request, &l::read(request, 192 * 1024)?);
    }
    if args.len() == 3
        && matches!(
            args[1].to_str(),
            Some(
                "--s30-enroll"
                    | "--s30-recover"
                    | "--s30-provider"
                    | "--s30-discover"
                    | "--s30-advance"
            )
        )
    {
        return s30::run(&l::read(Path::new(&args[2]), 32768)?);
    }
    if args.len() == 3 && args[1] == "--local-renewal-audit" {
        return current_local::renewal_audit(Path::new(&args[2]));
    }
    if args.len() == 3 && args[1] == "--swaps-s18-current" {
        return current_local::run_swaps_s18(&l::read(Path::new(&args[2]), 16384)?);
    }
    if args.len() == 3 && args[1] == "--local-current" {
        return current_local::run(&l::read(Path::new(&args[2]), 16384)?);
    }
    if args.len() == 3 && args[1] == "--local-exact-completion" {
        return current_local::complete_late_reservation(Path::new(&args[2]));
    }
    if args.len() == 3 && args[1] == "--project-gui-s18-receiver" {
        return delivery::project_gui_receiver(
            Path::new(pndr_mailbox::pndr_s28_grant::WALLET_GUI_S18_R1_ROOT),
            Path::new(&args[2]),
        );
    }
    l::need(args.len() == 2)?;
    let raw = l::read(Path::new(&args[1]), 192 * 1024)?;
    if raw.starts_with(b"PNDRS30PLAN\x01") {
        return s30::run(&raw);
    }
    if raw.starts_with(b"PNDRS17D\x01") {
        return delivery::retrieve_current_original(&raw);
    }
    Err(Error::Denied)
}
pub(super) fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    let installed = cfg!(feature = "installed-receiver-reader");
    let result = if installed { installed_reader(&args) } else { run(&args) };
    match result {
        Ok(()) if !installed => println!("S17_MAILBOX_DRIVER PASS"),
        Ok(()) => (),
        Err(e) => {
            eprintln!("S17_MAILBOX_DRIVER FAIL {}", e as u8);
            std::process::exit(1)
        }
    }
}
