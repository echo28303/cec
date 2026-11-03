//! Delivery-scoped capabilities. This type cannot hold journal writer, read,
//! or recovery credentials. Each recipient namespace is dedicated to the three
//! admitted objects: the enrolled key record, note, and final reference.
fn current_local_path(path: &std::path::Path) -> bool {
    super::l::is_s26_path(path) || super::l::is_s28_path(path)
}
use super::*;

#[derive(Clone)]
pub(super) struct DeliveryService {
    pub endpoint: PathBuf,
    pub catalog: c::Enrollment,
    pub(super) put: p::Capability,
    pub(super) stage: a::Permission,
    pub(super) sponsor: a::Permission,
}
pub(super) struct RecipientDelivery {
    pub(super) admission: Option<(p::Id, [pndr_mailbox::migration_client::Client; 2])>,
    pub pair: w::Pair,
    pub services: [DeliveryService; 2],
    pub work: PathBuf,
    clock: PathBuf,
    protection_seconds: u64,
    pub m: Metrics,
}
impl DeliveryService {
    pub fn from_original(o: l::Original) -> Result<Self> {
        let put = o.puts.first().ok_or(Error::Denied)?.clone();
        let maximum = l::delivery_object_allowance(&o.root);
        l::need(
            put.grant().max_objects == maximum
                && put.grant().max_bytes == u64::from(maximum) * 65536,
        )?;
        let stage = o
            .permissions
            .iter()
            .find(|p| p.fields().right == 1 && p.fields().grant == put.grant().id)
            .ok_or(Error::Denied)?
            .clone();
        let sponsor = o
            .permissions
            .iter()
            .find(|p| p.fields().right == 2 && p.fields().stage == put.grant().id)
            .ok_or(Error::Denied)?
            .clone();
        // All journal credentials and unrelated stage capabilities are dropped
        // with o. They are not fields of the sender's delivery runtime.
        Ok(Self {
            endpoint: o.root.join("m.sock"),
            catalog: o.catalog,
            put,
            stage,
            sponsor,
        })
    }
}
impl RecipientDelivery {
    pub(super) fn from_recovery(
        pair: w::Pair,
        services: [DeliveryService; 2],
        work: PathBuf,
        clock: PathBuf,
        existing: bool,
    ) -> Result<Self> {
        if !existing {
            std::fs::create_dir(&work).map_err(|_| Error::StorageUnavailable)?;
            std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::StorageUnavailable)?;
        }
        pndr_mailbox::private_root(&work)?;
        Ok(Self {
            admission: None,
            pair,
            services,
            work,
            clock,
            protection_seconds: 80,
            m: Metrics::default(),
        })
    }
    pub fn catalog(&self, domain: usize) -> Result<c::VerifiedCatalogPrefix> {
        let service = self.services.get(domain).ok_or(Error::Invalid)?;
        catalog(&service.endpoint, &service.catalog, &self.m)
    }

    pub fn reopen(
        pair: w::Pair,
        originals: [l::Original; 2],
        work: PathBuf,
        clock: PathBuf,
    ) -> Result<Self> {
        let [a, b] = originals;
        pndr_mailbox::private_root(&work)?;
        Ok(Self {
            admission: None,
            pair,
            services: [
                DeliveryService::from_original(a)?,
                DeliveryService::from_original(b)?,
            ],
            work,
            clock,
            protection_seconds: 80,
            m: Metrics::default(),
        })
    }

    pub fn new(
        pair: w::Pair,
        originals: [l::Original; 2],
        work: PathBuf,
        clock: PathBuf,
    ) -> Result<Self> {
        let [a, b] = originals;
        if !(current_local_path(&work)
            && work.try_exists().map_err(|_| Error::StorageUnavailable)?)
        {
            std::fs::create_dir(&work).map_err(|_| Error::StorageUnavailable)?;
            std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::StorageUnavailable)?;
        }
        pndr_mailbox::private_root(&work)?;
        Ok(Self {
            admission: None,
            pair,
            services: [
                DeliveryService::from_original(a)?,
                DeliveryService::from_original(b)?,
            ],
            work,
            clock,
            protection_seconds: 80,
            m: Metrics::default(),
        })
    }
    // Only the dedicated case16 op28 caller selects this before any delivery
    // admission. It requests a real shorter funded term; no check is bypassed.
    pub fn configure_capacity_expiry(&mut self) -> Result<()> {
        l::need(
            self.protection_seconds == 80
                && self.now()? == 100
                && !self.work.join("admitted-delivery").exists(),
        )?;
        self.protection_seconds = 40;
        Ok(())
    }
    fn now(&self) -> Result<u64> {
        Ok(u64::from_be_bytes(
            l::read(&self.clock, 8)?
                .as_slice()
                .try_into()
                .map_err(|_| Error::Invalid)?,
        ))
    }
    fn stable(path: &Path, bytes: &[u8]) -> Result<()> {
        if !path.exists() {
            l::write(path, bytes)?;
        }
        l::need(l::read(path, 65536)?.as_slice() == bytes)
    }
    fn id(path: &Path) -> Result<p::Id> {
        if !path.exists() {
            l::write(path, &l::random()?)?;
        }
        l::read(path, 32)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)
    }
    fn ten(
        &self,
        i: usize,
        op: u8,
        permission: &a::Permission,
        q: p::Id,
        body: &[u8],
    ) -> Result<Vec<u8>> {
        let frame = a::request(op, permission, q, body)?;
        if let Some((arrangement, clients)) = &self.admission {
            let mut request = arrangement.to_vec();
            l::blob(&mut request, &frame)?;
            return clients[i].call(pndr_mailbox::migration::ADMISSION, &request);
        }
        let response = l::exchange(&self.services[i].endpoint, &frame, 65536)?;
        Ok(a::response_body(&response, op, &q)?.to_vec())
    }
    pub fn deposit(
        &self,
        dir: &Path,
        i: usize,
        ordinal: usize,
        bytes: &[u8],
    ) -> Result<a::Association> {
        l::need(
            ordinal < self.services[i].put.grant().max_objects as usize
                && !bytes.is_empty()
                && bytes.len() <= 65536,
        )?;
        let s = &self.services[i];
        let q = Self::id(&dir.join(format!("request-{i}-{ordinal:02}")))?;
        let receipt_path = dir.join(format!("receipt-{i}-{ordinal:02}"));
        let receipt = if receipt_path.exists() {
            l::read(&receipt_path, p::RECEIPT_LEN)?.to_vec()
        } else {
            let time_path = dir.join(format!("admission-{i}-{ordinal:02}"));
            if !time_path.exists() {
                l::write(&time_path, &self.now()?.to_be_bytes())?;
            }
            let now = u64::from_be_bytes(
                l::read(&time_path, 8)?
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Invalid)?,
            );
            let expiry = now.checked_add(40).ok_or(Error::Invalid)?;
            let digest = p::hash(bytes, &self.m);
            let mut fields = a::TicketFields {
                namespace: *s.catalog.namespace(),
                account: *s.catalog.account(),
                policy: *s.catalog.policy(),
                stage: s.stage.fields().grant,
                request: q,
                object: q,
                digest,
                generation: 1,
                length: u32::try_from(bytes.len()).map_err(|_| Error::Invalid)?,
                admitted_at: now,
                expires: expiry,
            };
            let ticket_path = dir.join(format!("ticket-{i}-{ordinal:02}"));
            let response_path = dir.join(format!("ticket-response-{i}-{ordinal:02}"));
            let admitted = if ticket_path.exists() || response_path.exists() {
                current_local::retained_admission_time(&self.work, dir, i, ordinal, now)?
            } else {
                current_local::checked_reservation_admission_time(
                    &self.work,
                    dir,
                    i,
                    ordinal,
                    &s.stage,
                    &fields,
                    &s.endpoint,
                    s.catalog.pin(),
                    self.now()?,
                    self.admission.is_some(),
                    &self.m,
                )?
            };
            fields.admitted_at = admitted;
            fields.expires = admitted.checked_add(40).ok_or(Error::Invalid)?;
            let ticket_raw =
                if l::is_s28_path(&self.work) && (ticket_path.exists() || response_path.exists()) {
                    l::read(
                        if ticket_path.exists() {
                            &ticket_path
                        } else {
                            &response_path
                        },
                        a::TICKET_LEN,
                    )?
                    .to_vec()
                } else {
                    self.ten(
                        i,
                        1,
                        &s.stage,
                        q,
                        &a::reserve_body(q, fields.length, digest, fields.expires),
                    )?
                };
            let ticket = if l::is_s28_path(&self.work) {
                Self::stable(
                    &dir.join(format!("ticket-response-{i}-{ordinal:02}")),
                    &ticket_raw,
                )?;
                let checked = a::Ticket::verify_request_timing(
                    &ticket_raw,
                    s.catalog.pin(),
                    &fields,
                    self.now()?,
                    &self.m,
                )?;
                Self::stable(&ticket_path, &ticket_raw)?;
                checked
            } else {
                a::Ticket::verify(&ticket_raw, s.catalog.pin(), &fields, &self.m)?
            };
            let mut body = ticket.bytes().to_vec();
            body.extend(bytes);
            let raw = self.ten(i, 2, &s.stage, q, &body)?;
            let checked =
                p::Receipt::verify(&raw, s.catalog.pin(), s.catalog.namespace(), &q, &self.m)?;
            checked.verify_bytes(bytes, &self.m)?;
            l::write(&receipt_path, &raw)?;
            raw
        };
        let checked = p::Receipt::verify(
            &receipt,
            s.catalog.pin(),
            s.catalog.namespace(),
            &q,
            &self.m,
        )?;
        checked.verify_bytes(bytes, &self.m)?;
        l::need(checked.fields().put_grant == s.put.grant().id)?;
        Ok(a::Association::from_receipt(&checked))
    }
    pub fn protect(
        &self,
        dir: &Path,
        i: usize,
        batch: usize,
        members: &[a::Association],
    ) -> Result<[u8; 64]> {
        l::need(
            batch < self.services[i].put.grant().max_objects as usize
                && !members.is_empty()
                && members.len() <= 8,
        )?;
        let s = &self.services[i];
        l::need(members.iter().all(|m| m.grant == s.put.grant().id))?;
        let q = Self::id(&dir.join(format!("set-{i}-{batch}")))?;
        let time = dir.join(format!("set-time-{i}-{batch}"));
        if !time.exists() {
            l::write(&time, &self.now()?.to_be_bytes())?;
        }
        let now = u64::from_be_bytes(
            l::read(&time, 8)?
                .as_slice()
                .try_into()
                .map_err(|_| Error::Invalid)?,
        );
        let until = now
            .checked_add(self.protection_seconds)
            .filter(|n| l::is_s28_capacity_path(&self.work) || *n <= 1000)
            .ok_or(Error::Invalid)?;
        let until = current_local::retention_until(&self.work, dir, i, batch, until)?;
        let mut members = members.to_vec();
        members.sort_by_key(|m| m.object);
        let units = a::set_units(&members)?;
        let fields = a::ProtectedFields {
            namespace: *s.catalog.namespace(),
            account: *s.catalog.account(),
            policy: *s.catalog.policy(),
            original_grant: s.sponsor.fields().grant,
            original_request: q,
            operation_grant: s.sponsor.fields().grant,
            operation_request: q,
            previous: [0; 32],
            generation: 1,
            admitted_at: now,
            recorded_at: now,
            until,
            charge: a::cost(units, now, until)?,
            units,
            step: 0,
            members,
        };
        let prefix = catalog(&s.endpoint, &s.catalog, &self.m)?;
        l::schedule_preflight_for_capacity(
            &prefix,
            &[(
                s.sponsor.fields().grant,
                q,
                fields.members.iter().map(|m| m.length).collect(),
            )],
            0,
            self.pair.capacity,
        )?;
        Self::stable(
            &dir.join(format!("expected-{i}-{batch}")),
            &fields.expected_body(s.catalog.pin())?,
        )?;
        let raw = self.ten(
            i,
            3,
            &s.sponsor,
            q,
            &a::protect_body(until, &fields.members)?,
        )?;
        if l::is_s28_path(&self.work) {
            Self::stable(&dir.join(format!("protected-response-{i}-{batch}")), &raw)?;
            let checked = a::Protected::verify_request_timing(
                &raw,
                s.catalog.pin(),
                &fields,
                self.now()?,
                &self.m,
            )?;
            Self::stable(
                &current_local::expected_path(&self.work, dir, i, batch),
                &checked.fields().expected_body(s.catalog.pin())?,
            )?;
        } else {
            a::Protected::verify(&raw, s.catalog.pin(), &fields, &self.m)?;
        }
        Self::stable(&dir.join(format!("protected-{i}-{batch}")), &raw)?;
        let mut reference = [0; 64];
        reference[..32].copy_from_slice(&s.sponsor.fields().grant);
        reference[32..].copy_from_slice(&q);
        Ok(reference)
    }
}

pub(in super::super) fn catalog(
    endpoint: &Path,
    e: &c::Enrollment,
    m: &Metrics,
) -> Result<c::VerifiedCatalogPrefix> {
    catalog_until(endpoint, e, m, None)
}
fn catalog_until(
    endpoint: &Path,
    e: &c::Enrollment,
    m: &Metrics,
    deadline: Option<Instant>,
) -> Result<c::VerifiedCatalogPrefix> {
    l::need(deadline.is_none_or(|deadline| Instant::now() < deadline))?;
    let (head, mut verifier) = preflight::at(preflight::Stage::CatalogHead, || {
        let challenge = l::random()?;
        let response = l::exchange(
            endpoint,
            &c::request(1, e.discover(), challenge, &[])?,
            c::MAX_RESPONSE11,
        )?;
        let head = current_local::checked_catalog_head(&response, e, &challenge, m)?;
        let verifier = c::Verifier::begin(
            e.clone(),
            c::response_body(&response, 1, &challenge)?,
            challenge,
            None,
            m,
        )
        .map_err(|_| Error::Denied)?;
        Ok((head, verifier))
    })?;
    let current = e.read().grant().capacity == w::Capacity::S28LocalV1 && l::is_s28_path(endpoint);
    let mut offset = 0;
    while offset < head.count() {
        l::need(deadline.is_none_or(|deadline| Instant::now() < deadline))?;
        preflight::at(preflight::Stage::CatalogPage, || {
            let limit = e.discover().max_page();
            if current {
                // A coordinated current-provider cutover, never a negotiated
                // fallback. Original S11 pages keep their signed per-page cap.
                let mut queries = Vec::new();
                let mut requests = Vec::new();
                let mut next = offset;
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
                let response = l::exchange(
                    endpoint,
                    &c::page_batch_request(&requests)?,
                    c::PAGE_BATCH_MAX_RESPONSE,
                )?;
                for (body, query) in c::page_batch_bodies(&response, &queries)?
                    .into_iter()
                    .zip(queries)
                {
                    l::need(deadline.is_none_or(|deadline| Instant::now() < deadline))?;
                    verifier
                        .accept(body, query, limit, m)
                        .map_err(|_| Error::Denied)?;
                }
                offset = next;
            } else {
                let query = l::random()?;
                let response = l::exchange(
                    endpoint,
                    &c::request(2, e.discover(), query, &c::page_body(&head, offset, limit))?,
                    c::MAX_RESPONSE11,
                )?;
                verifier
                    .accept(c::response_body(&response, 2, &query)?, query, limit, m)
                    .map_err(|_| Error::Denied)?;
                offset = (offset + u64::from(limit)).min(head.count());
            }
            Ok(())
        })?;
    }
    l::need(deadline.is_none_or(|deadline| Instant::now() < deadline))?;
    verifier.finish().map_err(|_| Error::Denied)
}

/// Saved before the send. Contains only original scoped catalog/read authority,
/// never a current object locator or the sender's later upload inventory.
pub(super) fn save_original(path: &Path, scopes: [(&Path, &c::Enrollment); 2]) -> Result<()> {
    let mut out = zeroize::Zeroizing::new(b"PNDRS17RK\x01".to_vec());
    for (endpoint, e) in scopes {
        path_blob(&mut out, endpoint)?;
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
    if current_local_path(path) && path.try_exists().map_err(|_| Error::StorageUnavailable)? {
        l::need(l::read(path, 16384)?.as_slice() == out.as_slice())
    } else {
        l::write(path, &out)
    }
}

#[derive(Clone)]
struct OriginalReadScope {
    endpoint: PathBuf,
    enrollment: c::Enrollment,
}

fn s25_parallel_original(kit: &Path, endpoints: [&Path; 2]) -> bool {
    let root = Path::new(l::PRIVATE_S25).join("p");
    (kit == root.join("sender-original")
        && endpoints
            == [
                root.join("g0/m.sock").as_path(),
                root.join("g2/m.sock").as_path(),
            ])
        || (kit == root.join("recipient-original")
            && endpoints
                == [
                    root.join("g1/m.sock").as_path(),
                    root.join("g3/m.sock").as_path(),
                ])
}
fn original_retrieval_deadline(
    kit: &Path,
    endpoints: [&Path; 2],
    started: Instant,
) -> Option<Instant> {
    s25_parallel_original(kit, endpoints)
        .then(|| l::s23_scoped_deadline(started + Duration::from_secs(120)))
}
fn original_domains<T: Send>(
    deadline: Option<Instant>,
    read: impl Fn(usize) -> Result<T> + Sync,
) -> Result<[T; 2]> {
    match deadline {
        Some(deadline) => parallel_original_domains(deadline, read),
        // Legacy role3 remains serial with its caller's existing TLS/budget;
        // selecting a different original kit installs no new deadline scope.
        None => Ok([read(0)?, read(1)?]),
    }
}

// Exactly two independent domains. A thread-local parent deadline is installed
// explicitly in each child; neither a child nor joining can widen the shared
// bound. Join both before propagating any failure or publishing their bytes.
fn parallel_original_domains<T: Send>(
    deadline: Instant,
    read: impl Fn(usize) -> Result<T> + Sync,
) -> Result<[T; 2]> {
    let deadline = l::s23_scoped_deadline(deadline);
    let run = |domain| {
        let _deadline = l::s23_request_scope(deadline);
        l::need(Instant::now() < deadline)?;
        read(domain)
    };
    std::thread::scope(|threads| {
        let first = threads.spawn(|| run(0));
        let second = threads.spawn(|| run(1));
        let first = first.join().map_err(|_| Error::StorageUnavailable);
        let second = second.join().map_err(|_| Error::StorageUnavailable);
        // Both joins have completed even if the first domain failed/panicked.
        let values = [first??, second??];
        l::need(Instant::now() < deadline)?;
        Ok(values)
    })
}
fn original_reference(r: &mut l::Cursor<'_>) -> Result<([[u8; 32]; 9], u64)> {
    let mut fields = [[0; 32]; 9];
    for field in &mut fields {
        *field = r.array()?;
    }
    Ok((fields, u64::from_be_bytes(r.array()?)))
}
fn original_reference_matches(fields: &[[u8; 32]; 9], maximum: u64, e: &c::Enrollment) -> bool {
    fields[0] == *e.pin().network()
        && fields[1] == *e.pin().service()
        && fields[2] == *e.pin().public_key()
        && fields[4] == *e.namespace()
        && fields[5] == *e.account()
        && fields[6] == *e.policy()
        && fields[7] == *e.catalog()
        && fields[8] == *e.config_digest()
        && maximum == e.max_events()
}

fn authenticate_own_receive_original(
    root: &Path,
    scopes: &[OriginalReadScope],
    own_enrollment: &[u8],
) -> Result<()> {
    let run = l::current_local_root(root).ok_or(Error::Denied)?;
    let capacity = current_local::capacity(&run);
    l::need(
        l::is_current_local_owner_root(&run)
            && ["p", "q", "r"]
                .iter()
                .any(|role| root.as_os_str() == run.join(role).as_os_str())
            && scopes.len() == 2,
    )?;
    // Independent original archive authority anchors this owner's sender Pair,
    // both provider identities, original context and failure-domain references.
    pndr_mailbox::pndr_s28_grant::verify_local_endpoint_files(
        &root.join("c.sock"),
        capacity.identity(),
    )
    .map_err(|_| Error::Denied)?;
    let anchored = l::read(&root.join("enrollment"), 16384)?;
    let mut original = l::Cursor::new(&anchored);
    original.tag(b"PNDRS17EN\x01")?;
    let sender_bytes = original.blob(4096)?;
    let sender = checked(w::Pair::parse_for_capacity(sender_bytes, capacity))?;
    checked(w::Pair::parse_for_capacity(original.blob(4096)?, capacity))?;
    let mut sender_references = Vec::new();
    for _ in 0..2 {
        original_reference(&mut original)?;
        sender_references.push(original_reference(&mut original)?);
    }
    original.end()?;

    let mut own = l::Cursor::new(own_enrollment);
    own.tag(b"PNDRS17EN\x01")?;
    l::need(own.blob(4096)? == sender_bytes)?;
    let receiving = checked(w::Pair::parse_for_capacity(own.blob(4096)?, capacity))?;
    l::need(receiving.original == sender.original)?;
    let metrics = Metrics::default();
    let mut namespaces = std::collections::BTreeSet::new();
    for reference in &sender_references {
        l::need(namespaces.insert(reference.0[4]))?;
    }
    for domain in 0..2 {
        let receive_reference = original_reference(&mut own)?;
        let sender_reference = original_reference(&mut own)?;
        l::need(sender_reference == sender_references[domain])?;
        let e = &scopes[domain].enrollment;
        let provider = &sender.domains[domain];
        let namespace_root = root.join(["ra", "rb"][domain]);
        l::need(
            scopes[domain].endpoint.as_os_str() == namespace_root.join("m.sock").as_os_str()
                && receiving.domains[domain].service == provider.service
                && receiving.domains[domain].key == provider.key
                && *e.pin().network() == sender.original[..32]
                && *e.pin().service() == provider.service
                && *e.pin().public_key() == provider.key
                && e.read().grant().capacity == capacity
                && e.generation() == 1
                && receive_reference.0[3] == sender_reference.0[3]
                && namespaces.insert(*e.namespace())
                && original_reference_matches(&receive_reference.0, receive_reference.1, e),
        )?;
        // Bind the receiving Pair to its exact original journal enrollment and
        // authenticated READ capability without opening a DB or reading a seed.
        let config = l::read(&namespace_root.join("config"), j::MAX_CONFIG12)?;
        let mut outer = l::Cursor::new(&config);
        outer.tag(b"PNDRJ12F\x01")?;
        outer.blob(j::MAX_CONFIG12)?;
        let journal = outer.blob(j::MAX_CONFIG12)?;
        outer.end()?;
        l::need(journal.len() == 444 + 3 * j::CAP_LEN12)?;
        let enrolled = j::Enrollment::parse(&journal[..444], e.pin(), &metrics)?;
        let read = j::Capability12::parse(
            &journal[444 + j::CAP_LEN12..444 + 2 * j::CAP_LEN12],
            e.pin(),
            &metrics,
        )?;
        l::need(enrolled.identity(&metrics) == receiving.domains[domain].enrollment)?;
        // This existing verifier supports delivery's one-PUT public funding
        // base, checks the exact config digest and signed scoped journal READ.
        l::s30_public_funding_base(&config, e, &enrolled, &read)?;
    }
    own.end()
}

// The kit's new-profile read capabilities select finite response framing only
// after the maintained endpoint's complete original grant/configuration proof.
fn i5_restored_original_role(kit: &Path) -> Option<bool> {
    let inputs = Path::new(l::PRIVATE_DPOS_I5).join("recovery/r/original-inputs");
    if kit.as_os_str() == inputs.join("receive-discovery").as_os_str() {
        Some(true)
    } else if kit.as_os_str() == inputs.join("change-discovery").as_os_str() {
        Some(false)
    } else {
        None
    }
}

fn check_i5_restored_original_inputs(
    kit: &Path,
    scopes: &[OriginalReadScope],
    original: &[u8],
    retained_original: &[u8],
    imported_enrollment: &[u8],
    own_enrollment: &[u8],
    anchored_enrollment: &[u8],
) -> Result<bool> {
    let receive = i5_restored_original_role(kit).ok_or(Error::Denied)?;
    l::need(
        original.len() == 160
            && original == retained_original
            && imported_enrollment == own_enrollment
            && scopes.len() == 2,
    )?;
    let capacity = w::Capacity::DposI5LocalV1;
    let mut imported = l::Cursor::new(imported_enrollment);
    imported.tag(b"PNDRS17EN\x01")?;
    let sender_raw = imported.blob(4096)?;
    let sender = checked(w::Pair::parse_for_capacity(sender_raw, capacity))?;
    let receiving = checked(w::Pair::parse_for_capacity(imported.blob(4096)?, capacity))?;
    let mut anchored = l::Cursor::new(anchored_enrollment);
    anchored.tag(b"PNDRS17EN\x01")?;
    l::need(
        sender_raw == anchored.blob(4096)?
            && sender.original.as_slice() == original
            && receiving.original.as_slice() == original,
    )?;
    checked(w::Pair::parse_for_capacity(anchored.blob(4096)?, capacity))?;
    let root = Path::new(l::PRIVATE_DPOS_I5).join("r");
    for domain in 0..2 {
        let receiving = original_reference(&mut imported)?;
        let sending = original_reference(&mut imported)?;
        original_reference(&mut anchored)?;
        let anchored_sender = original_reference(&mut anchored)?;
        let expected = if receive { receiving } else { sending };
        let e = &scopes[domain].enrollment;
        let service = if receive { ["ra", "rb"] } else { ["sa", "sb"] };
        l::need(
            scopes[domain].endpoint.as_os_str()
                == root.join(service[domain]).join("m.sock").as_os_str()
                && e.read().grant().capacity == capacity
                && sending == anchored_sender
                && receiving.0[3] == sending.0[3]
                && original_reference_matches(&expected.0, expected.1, e),
        )?;
    }
    imported.end()?;
    anchored.end()?;
    Ok(receive)
}

fn authenticate_current_original(kit: &Path, scopes: &[OriginalReadScope]) -> Result<()> {
    if i5_restored_original_role(kit).is_some() {
        let inputs = kit.parent().ok_or(Error::Denied)?;
        let root = Path::new(l::PRIVATE_DPOS_I5).join("r");
        let original = l::read(&inputs.join("original"), 160)?;
        let retained_original = l::read(&root.join("original"), 160)?;
        let imported = l::read(&inputs.join("enrollment"), 16384)?;
        let own = l::read(&root.join("own-receive-enrollment"), 16384)?;
        let anchored = l::read(&root.join("enrollment"), 16384)?;
        let receive = check_i5_restored_original_inputs(
            kit,
            scopes,
            &original,
            &retained_original,
            &imported,
            &own,
            &anchored,
        )?;
        // The scopes still contain the imported kit's actual signed READs.
        // Reuse only the original service's authentication, never its kit bytes.
        return if receive {
            authenticate_own_receive_original(&root, scopes, &imported)
        } else {
            authenticate_current_original(&root.join("sender-original"), scopes)
        };
    }
    let root = kit.parent().ok_or(Error::Denied)?;
    let capacity = current_local::capacity(root);
    if kit.file_name().is_some_and(|n| n == "own-receive-original") {
        let own = l::read(&root.join("own-receive-enrollment"), 16384)?;
        return authenticate_own_receive_original(root, scopes, &own);
    }
    let selected = if kit.file_name().is_some_and(|n| n == "recipient-original") {
        0
    } else if kit.file_name().is_some_and(|n| n == "sender-original") {
        1
    } else {
        return Err(Error::Denied);
    };
    pndr_mailbox::pndr_s28_grant::verify_local_endpoint_files(
        &root.join("c.sock"),
        capacity.identity(),
    )
    .map_err(|_| Error::Denied)?;
    let raw = l::read(&root.join("enrollment"), 16384)?;
    let mut r = l::Cursor::new(&raw);
    r.tag(b"PNDRS17EN\x01")?;
    for _ in 0..2 {
        checked(w::Pair::parse_for_capacity(r.blob(4096)?, capacity))?;
    }
    l::need(scopes.len() == 2)?;
    for domain in 0..2 {
        for role in 0..2 {
            let (fields, maximum) = original_reference(&mut r)?;
            if role == selected {
                let e = &scopes[domain].enrollment;
                let namespace_root = if selected == 0 && root.file_name().is_some_and(|n| n == "r")
                {
                    root.parent().ok_or(Error::Denied)?.join("q")
                } else {
                    root.to_path_buf()
                };
                let service = if selected == 1 {
                    ["sa", "sb"][domain]
                } else {
                    ["ra", "rb"][domain]
                };
                l::need(scopes[domain].endpoint == namespace_root.join(service).join("m.sock"))?;
                l::need(original_reference_matches(&fields, maximum, e))?;
            }
        }
    }
    r.end()
}
fn original_domain_count(capacity: w::Capacity, count: usize) -> Result<Vec<u8>> {
    l::need(count <= capacity.max_members())?;
    if capacity.is_extended_local() {
        Ok(u16::try_from(count)
            .map_err(|_| Error::Invalid)?
            .to_be_bytes()
            .to_vec())
    } else {
        Ok(vec![count as u8])
    }
}
fn original_response_tag(capacity: w::Capacity) -> &'static [u8] {
    if capacity.is_extended_local() {
        b"PNDRS17RD\x02"
    } else {
        b"PNDRS17RD\x01"
    }
}
fn retrieve_original_domain(
    scope: &OriginalReadScope,
    deadline: Option<Instant>,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let m = Metrics::default();
    let e = &scope.enrollment;
    let selected = e.read().grant().capacity;
    let prefix = match deadline {
        Some(deadline) => catalog_until(&scope.endpoint, e, &m, Some(deadline))?,
        None => catalog(&scope.endpoint, e, &m)?,
    };
    l::need(prefix.objects().len() <= selected.max_members())?;
    let expanded = selected.is_extended_local();
    if expanded {
        let grant = e.read().grant();
        let bytes = prefix.objects().iter().try_fold(0u64, |sum, r| {
            sum.checked_add(u64::from(r.fields().length))
                .ok_or(Error::Invalid)
        })?;
        l::need(
            prefix.objects().len() as u64 <= u64::from(grant.max_objects)
                && bytes <= grant.max_bytes
                && prefix
                    .objects()
                    .iter()
                    .all(|r| r.fields().length <= grant.max_object),
        )?;
    }
    let mut out = zeroize::Zeroizing::new(original_domain_count(selected, prefix.objects().len())?);
    for receipt in prefix.objects() {
        l::need(deadline.is_none_or(|deadline| Instant::now() < deadline))?;
        let q = l::random()?;
        let response = l::exchange(
            &scope.endpoint,
            &p::request(2, e.read(), q, receipt.fields().object, &[])?,
            if expanded {
                p::RESPONSE_FIXED + p::RECEIPT_LEN + e.read().grant().max_object as usize + 4
            } else {
                p::MAX_RESPONSE + 4
            },
        )?;
        let (actual, bytes) = p::verify_get(
            &response,
            &q,
            e.namespace(),
            &receipt.fields().object,
            e.pin(),
            &m,
        )?;
        l::need(actual.bytes() == receipt.bytes())?;
        if expanded {
            l::need(
                out.len()
                    .checked_add(144 + bytes.len())
                    .is_some_and(|n| n <= w::S28Local::MAX_INVENTORY_BYTES),
            )?;
        }
        out.extend(encode_association(&a::Association::from_receipt(&actual)));
        l::blob(&mut out, &bytes)?;
    }
    Ok(out)
}

pub(super) fn retrieve_original(r: &mut l::Cursor<'_>) -> Result<()> {
    // Only the exact S25 kit/pair selects the amended parallel120s path.
    // The entry instant keeps its proven bound inclusive of kit parsing.
    let started = Instant::now();
    let kit = r.path()?;
    let output = r.path()?;
    r.end()?;
    let raw = l::read(&kit, 4096)?;
    let (capacity, scopes) = parse_original_scopes(&raw)?;
    if capacity.is_extended_local() {
        authenticate_current_original(&kit, &scopes)?;
    }
    let deadline =
        original_retrieval_deadline(&kit, [&scopes[0].endpoint, &scopes[1].endpoint], started);
    let domains = original_domains(deadline, |domain| {
        retrieve_original_domain(&scopes[domain], deadline)
    })?;
    let limit = if capacity.is_extended_local() {
        w::S28Local::MAX_INVENTORY_BYTES
    } else {
        10 + 2 * (1 + capacity.max_members() * (140 + 4 + 65536))
    };
    let mut out = zeroize::Zeroizing::new(original_response_tag(capacity).to_vec());
    for domain in domains {
        l::need(
            out.len()
                .checked_add(domain.len())
                .is_some_and(|n| n <= limit),
        )?;
        out.extend_from_slice(&domain);
    }
    l::need(out.len() <= limit && deadline.is_none_or(|deadline| Instant::now() < deadline))?;
    // No output exists until both full verified copies have succeeded.
    l::write(&output, &out)
}

fn parse_original_scopes(raw: &[u8]) -> Result<(w::Capacity, Vec<OriginalReadScope>)> {
    let mut r = l::Cursor::new(raw);
    r.tag(b"PNDRS17RK\x01")?;
    let m = Metrics::default();
    let mut scopes = Vec::with_capacity(2);
    let mut capacity = None;
    for _ in 0..2 {
        let endpoint = r.path()?;
        let pin = p::Pin::new(r.array()?, r.array()?, &m)?;
        let namespace = r.array()?;
        let cat = r.array()?;
        let config = r.array()?;
        let account = r.array()?;
        let policy = r.array()?;
        let max = u64::from_be_bytes(r.array()?);
        let generation = u64::from_be_bytes(r.array()?);
        let discover = c::Discover::parse(r.take(c::CAP_LEN11)?, &pin, &m)?;
        let read = p::Capability::parse(r.take(p::CAP_LEN)?, &pin, &m)?;
        let enrollment = c::Enrollment::new(
            pin, namespace, cat, config, max, account, policy, generation, discover, read, &m,
        )?;
        let selected = enrollment.read().grant().capacity;
        l::need(capacity.is_none_or(|prior| prior == selected))?;
        capacity = Some(selected);
        scopes.push(OriginalReadScope {
            endpoint,
            enrollment,
        });
    }
    // Validate the entire original kit before contacting either domain.
    r.end()?;
    Ok((capacity.ok_or(Error::Denied)?, scopes))
}

#[cfg(test)]
mod parallel_original_tests {
    use super::*;
    #[test]
    fn i5_restored_original_paths_admit_only_exact_original_inputs() {
        let run = Path::new(l::PRIVATE_DPOS_I5);
        let inputs = run.join("recovery/r/original-inputs");
        assert_eq!(
            i5_restored_original_role(&inputs.join("receive-discovery")),
            Some(true)
        );
        assert_eq!(
            i5_restored_original_role(&inputs.join("change-discovery")),
            Some(false)
        );
        for path in [
            inputs.join("receive-discovery-other"),
            inputs.join("sender-original"),
            run.join("recovery/q/original-inputs/receive-discovery"),
            run.join("r/receive-discovery"),
            run.join("other/receive-discovery"),
            PathBuf::from(format!(
                "{}/recovery/r/original-inputs/./receive-discovery",
                run.display()
            )),
            PathBuf::from(format!(
                "{}/recovery/r//original-inputs/receive-discovery",
                run.display()
            )),
            PathBuf::from(format!(
                "{}/recovery/r/original-inputs/../original-inputs/receive-discovery",
                run.display()
            )),
            PathBuf::from(format!(
                "{}-other/recovery/r/original-inputs/receive-discovery",
                run.display()
            )),
        ] {
            assert!(i5_restored_original_role(&path).is_none());
        }
    }
    #[test]
    #[ignore = "authorized fresh I5 R1 original-inputs/public service authority read-only; no services"]
    fn i5_restored_original_authenticates_imported_scopes_without_retrieval() -> Result<()> {
        let run = Path::new(l::PRIVATE_DPOS_I5);
        let root = run.join("r");
        let inputs = run.join("recovery/r/original-inputs");
        let paths = [
            inputs.join("original"),
            inputs.join("enrollment"),
            inputs.join("receive-discovery"),
            inputs.join("change-discovery"),
            root.join("original"),
            root.join("enrollment"),
            root.join("own-receive-enrollment"),
            root.join("original-recovery-kit"),
            root.join("sa/config"),
            root.join("sb/config"),
            root.join("ra/config"),
            root.join("rb/config"),
        ];
        let snapshot = || -> Result<Vec<p::Id>> {
            paths
                .iter()
                .map(|path| {
                    Ok(p::hash(
                        &l::read(path, j::MAX_CONFIG12)?,
                        &Metrics::default(),
                    ))
                })
                .collect()
        };
        let before = snapshot()?;
        let original = l::read(&inputs.join("original"), 160)?;
        let retained = l::read(&root.join("original"), 160)?;
        let imported = l::read(&inputs.join("enrollment"), 16384)?;
        let own = l::read(&root.join("own-receive-enrollment"), 16384)?;
        let anchored = l::read(&root.join("enrollment"), 16384)?;
        for (name, receive) in [("receive-discovery", true), ("change-discovery", false)] {
            let kit = inputs.join(name);
            let raw = l::read(&kit, 4096)?;
            let (capacity, scopes) = parse_original_scopes(&raw)?;
            assert_eq!(capacity, w::Capacity::DposI5LocalV1);
            // This is the only full retained-file authentication per role. No
            // retrieval worker, socket, database or object output is invoked.
            authenticate_current_original(&kit, &scopes)?;
            let check = |path: &Path,
                         scopes: &[OriginalReadScope],
                         original: &[u8],
                         retained: &[u8],
                         imported: &[u8],
                         own: &[u8],
                         anchored: &[u8]| {
                check_i5_restored_original_inputs(
                    path, scopes, original, retained, imported, own, anchored,
                )
            };
            assert_eq!(
                check(
                    &kit, &scopes, &original, &retained, &imported, &own, &anchored
                )?,
                receive
            );
            let mut wrong_scopes = scopes.clone();
            wrong_scopes.swap(0, 1);
            assert!(
                check(
                    &kit,
                    &wrong_scopes,
                    &original,
                    &retained,
                    &imported,
                    &own,
                    &anchored
                )
                .is_err()
            );
            let mut wrong_scopes = scopes.clone();
            wrong_scopes[0].enrollment = scopes[1].enrollment.clone();
            assert!(
                check(
                    &kit,
                    &wrong_scopes,
                    &original,
                    &retained,
                    &imported,
                    &own,
                    &anchored
                )
                .is_err()
            );
            let mut wrong_scopes = scopes.clone();
            wrong_scopes[0].endpoint = root.join("wrong/m.sock");
            assert!(
                check(
                    &kit,
                    &wrong_scopes,
                    &original,
                    &retained,
                    &imported,
                    &own,
                    &anchored
                )
                .is_err()
            );
            for offset in [0, 32, 64, 96, 128] {
                let mut wrong = original.to_vec();
                wrong[offset] ^= 1;
                assert!(
                    check(&kit, &scopes, &wrong, &retained, &imported, &own, &anchored).is_err()
                );
                assert!(check(&kit, &scopes, &wrong, &wrong, &imported, &own, &anchored).is_err());
            }
            assert!(
                check(
                    &kit,
                    &scopes,
                    &original[..159],
                    &retained,
                    &imported,
                    &own,
                    &anchored
                )
                .is_err()
            );
            assert!(
                check(
                    &kit,
                    &scopes,
                    &original,
                    &retained,
                    &imported[..imported.len() - 1],
                    &own,
                    &anchored
                )
                .is_err()
            );
            let references = imported.len().checked_sub(4 * 296).ok_or(Error::Invalid)?;
            for field in [0, 32, 64, 96, 128, 160, 192, 224, 256, 288] {
                let mut wrong = imported.to_vec();
                wrong[references + if receive { 0 } else { 296 } + field] ^= 1;
                assert!(
                    check(
                        &kit, &scopes, &original, &retained, &wrong, &wrong, &anchored
                    )
                    .is_err()
                );
            }
            let mut wrong = anchored.to_vec();
            wrong[0] ^= 1;
            assert!(check(&kit, &scopes, &original, &retained, &imported, &own, &wrong).is_err());
            let mut wrong = raw.to_vec();
            *wrong.last_mut().ok_or(Error::Invalid)? ^= 1;
            assert!(parse_original_scopes(&wrong).is_err());
            assert!(parse_original_scopes(&raw[..raw.len() - 1]).is_err());
            assert!(
                check(
                    &inputs.join("other-discovery"),
                    &scopes,
                    &original,
                    &retained,
                    &imported,
                    &own,
                    &anchored
                )
                .is_err()
            );
        }
        // Boolean comparison avoids formatting any retained credential bytes.
        assert!(snapshot()? == before);
        Ok(())
    }
    #[test]
    #[ignore = "read-only retained current NAM own-receive authority; no services"]
    fn nam_own_receive_original_authenticates_actual_scopes_and_refuses_substitution() -> Result<()>
    {
        let run = Path::new(l::PRIVATE_NAM_S07);
        let load = |role| -> Result<_> {
            let root = run.join(role);
            let raw = l::read(&root.join("own-receive-original"), 4096)?;
            let (_, scopes) = parse_original_scopes(&raw)?;
            let enrollment = l::read(&root.join("own-receive-enrollment"), 16384)?;
            Ok((root, scopes, enrollment))
        };
        let bob = load("q")?;
        let carol = load("r")?;
        for (owner, peer) in [(&bob, &carol), (&carol, &bob)] {
            authenticate_current_original(&owner.0.join("own-receive-original"), &owner.1)?;
            let mut foreign = owner.1.clone();
            foreign[0].enrollment = peer.1[0].enrollment.clone();
            assert!(authenticate_own_receive_original(&owner.0, &foreign, &owner.2).is_err());
            let mut swapped = owner.1.clone();
            swapped.swap(0, 1);
            assert!(authenticate_own_receive_original(&owner.0, &swapped, &owner.2).is_err());
            let parse_pairs = |raw: &[u8]| -> Result<_> {
                let mut r = l::Cursor::new(raw);
                r.tag(b"PNDRS17EN\x01")?;
                let sender = checked(w::Pair::parse_for_capacity(
                    r.blob(4096)?,
                    w::Capacity::S28LocalV1,
                ))?;
                let recipient = checked(w::Pair::parse_for_capacity(
                    r.blob(4096)?,
                    w::Capacity::S28LocalV1,
                ))?;
                Ok((sender, recipient))
            };
            let (sender, recipient) = parse_pairs(&owner.2)?;
            let (foreign_sender, _) = parse_pairs(&peer.2)?;
            let replace = |sender: &w::Pair, recipient: &w::Pair| -> Result<Vec<u8>> {
                let mut raw = b"PNDRS17EN\x01".to_vec();
                l::blob(&mut raw, &checked(sender.encode())?)?;
                l::blob(&mut raw, &checked(recipient.encode())?)?;
                raw.extend_from_slice(&owner.2[owner.2.len() - 4 * 296..]);
                Ok(raw)
            };
            assert!(
                authenticate_own_receive_original(
                    &owner.0,
                    &owner.1,
                    &replace(&foreign_sender, &recipient)?
                )
                .is_err()
            );
            let mut foreign_context = recipient.clone();
            foreign_context.original[96] ^= 1;
            assert!(
                authenticate_own_receive_original(
                    &owner.0,
                    &owner.1,
                    &replace(&sender, &foreign_context)?
                )
                .is_err()
            );
            assert!(
                authenticate_current_original(
                    &owner.0.join("own-receive-original-other"),
                    &owner.1
                )
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn current_original_serialization_keeps_wide_counts_and_old_framing() -> Result<()> {
        let cap = w::Capacity::S28LocalV1;
        let mut response = original_response_tag(cap).to_vec();
        response.extend(original_domain_count(cap, 256)?);
        response.extend(original_domain_count(cap, 2500)?);
        assert_eq!(response, b"PNDRS17RD\x02\x01\x00\x09\xc4");
        assert!(original_domain_count(cap, 2501).is_err());
        assert_eq!(
            original_response_tag(w::Capacity::S18LabV1),
            b"PNDRS17RD\x01"
        );
        assert_eq!(
            original_domain_count(w::Capacity::S18LabV1, 160)?,
            vec![160]
        );
        assert!(original_domain_count(w::Capacity::S18LabV1, 161).is_err());
        Ok(())
    }
    #[test]
    fn parallel120_requires_the_exact_s25_original_kit_and_ordered_pair() {
        let root = Path::new(l::PRIVATE_S25).join("p");
        let pairs = [
            [root.join("g0/m.sock"), root.join("g2/m.sock")],
            [root.join("g1/m.sock"), root.join("g3/m.sock")],
        ];
        for (index, name) in ["sender-original", "recipient-original"]
            .into_iter()
            .enumerate()
        {
            let pair = [pairs[index][0].as_path(), pairs[index][1].as_path()];
            assert!(s25_parallel_original(&root.join(name), [pair[0], pair[1]]));
            assert!(!s25_parallel_original(&root.join(name), [pair[1], pair[0]]));
            let wrong = &pairs[1 - index];
            assert!(!s25_parallel_original(
                &root.join(name),
                [&wrong[0], &wrong[1]]
            ));
            for kit in [
                Path::new(l::PRIVATE_S23).join("p").join(name),
                root.join("other").join(name),
                root.join(format!("{name}-other")),
            ] {
                assert!(!s25_parallel_original(&kit, [pair[0], pair[1]]));
            }
        }
        assert!(!s25_parallel_original(
            &root.join("sender-original"),
            [&root.join("sa/m.sock"), &root.join("sb/m.sock")]
        ));
    }
    #[test]
    fn legacy_serial_retains_its_original1800s_deadline() -> Result<()> {
        let started = Instant::now();
        let parent = started + Duration::from_secs(1800);
        let _scope = l::s23_request_scope(parent);
        let root = Path::new(l::PRIVATE_S23).join("rescue-01/p");
        let deadline = original_retrieval_deadline(
            &root.join("recipient-original"),
            [&root.join("g1/m.sock"), &root.join("g3/m.sock")],
            started,
        );
        assert!(deadline.is_none());
        let visited = std::sync::Mutex::new(Vec::new());
        assert_eq!(
            original_domains(deadline, |domain| {
                assert_eq!(
                    l::s23_scoped_deadline(started + Duration::from_secs(3600)),
                    parent
                );
                visited.lock().unwrap().push(domain);
                Ok(domain)
            })?,
            [0, 1]
        );
        assert_eq!(*visited.lock().unwrap(), vec![0, 1]);
        let s25 = Path::new(l::PRIVATE_S25).join("p");
        assert_eq!(
            original_retrieval_deadline(
                &s25.join("sender-original"),
                [&s25.join("g0/m.sock"), &s25.join("g2/m.sock")],
                started
            ),
            Some(started + Duration::from_secs(120))
        );
        assert_eq!(
            l::s23_scoped_deadline(started + Duration::from_secs(3600)),
            parent
        );
        Ok(())
    }
    #[test]
    fn two_domains_overlap_propagate_parent_deadline_and_preserve_order() -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(2);
        let _parent = l::s23_request_scope(deadline);
        let entered = std::sync::atomic::AtomicUsize::new(0);
        let copies = parallel_original_domains(deadline + Duration::from_secs(30), |domain| {
            l::need(l::s23_scoped_deadline(Instant::now() + Duration::from_secs(60)) == deadline)?;
            entered.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            while entered.load(std::sync::atomic::Ordering::SeqCst) != 2
                && Instant::now() < deadline
            {
                std::thread::yield_now();
            }
            l::need(entered.load(std::sync::atomic::Ordering::SeqCst) == 2)?;
            Ok(vec![domain as u8])
        })?;
        assert_eq!(copies, [vec![0], vec![1]]);
        Ok(())
    }
    #[test]
    fn failed_domain_still_joins_the_other_and_returns_no_partial_result() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let failed = AtomicBool::new(false);
        let finished = AtomicBool::new(false);
        let deadline = Instant::now() + Duration::from_secs(2);
        let result = parallel_original_domains(deadline, |domain| {
            if domain == 0 {
                failed.store(true, Ordering::SeqCst);
                Err(Error::Denied)
            } else {
                while !failed.load(Ordering::SeqCst) && Instant::now() < deadline {
                    std::thread::yield_now();
                }
                l::need(failed.load(Ordering::SeqCst))?;
                finished.store(true, Ordering::SeqCst);
                Ok(vec![1])
            }
        });
        assert_eq!(result, Err(Error::Denied));
        assert!(finished.load(Ordering::SeqCst));
        let expired = parallel_original_domains(Instant::now(), |_| Ok(vec![0]));
        assert_eq!(expired, Err(Error::Invalid));
    }
}
