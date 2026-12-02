//! Delivery-scoped capabilities. This type cannot hold journal writer, read,
//! or recovery credentials. Each recipient namespace is dedicated to the three
//! admitted objects: the enrolled key record, note, and final reference.
fn current_local_path(path: &std::path::Path) -> bool {
    super::l::is_s28_path(path)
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
    let capacity = e.read().grant().capacity;
    let current = matches!(
        capacity,
        w::Capacity::S28LocalV1 | w::Capacity::DposI5LocalV1
    ) && l::is_s28_path(endpoint);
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
                    &c::page_batch_request(capacity, &requests)?,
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

fn own_receive_original_owner(root: &Path) -> Result<PathBuf> {
    let run = l::current_local_root(root).ok_or(Error::Denied)?;
    l::need(
        l::is_current_local_owner_root(&run)
            && (["p", "q", "r"]
                .iter()
                .any(|role| root.as_os_str() == run.join(role).as_os_str())
                || (l::is_swaps_s18_root(&run)
                    && root.as_os_str() == run.join("validator3").as_os_str())),
    )?;
    Ok(run)
}

fn authenticate_own_receive_original(
    root: &Path,
    scopes: &[OriginalReadScope],
    own_enrollment: &[u8],
) -> Result<()> {
    let run = own_receive_original_owner(root)?;
    let capacity = current_local::capacity(&run);
    l::need(scopes.len() == 2)?;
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

#[cfg(test)]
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

#[cfg(test)]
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

#[cfg(test)]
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
    {
        Ok(u16::try_from(count)
            .map_err(|_| Error::Invalid)?
            .to_be_bytes()
            .to_vec())
    }
}
fn original_response_tag(_capacity: w::Capacity) -> &'static [u8] {
    { b"PNDRS17RD\x02" }
}

fn parse_original_scopes(raw: &[u8]) -> Result<(w::Capacity, Vec<OriginalReadScope>)> {
    let (capacity, scopes) = pndr_mailbox::account_view::decode_original(raw)?;
    let scopes = scopes
        .into_iter()
        .map(|scope| {
            let endpoint = std::str::from_utf8(&scope.endpoint).map_err(|_| Error::Invalid)?;
            // Keep the existing maintained-reader root guard after pure decode.
            l::inside(Path::new(endpoint))?;
            Ok(OriginalReadScope {
                endpoint: PathBuf::from(endpoint),
                enrollment: scope.enrollment,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((capacity, scopes))
}

fn s12_imported_discovery(kit: &Path) -> Option<(PathBuf, bool)> {
    [
        l::PRIVATE_NAM_S12_PREFLIGHT,
        l::PRIVATE_NAM_S12,
        l::PRIVATE_DPOS_S06_PREFLIGHT,
        l::PRIVATE_DPOS_S06,
    ]
    .into_iter()
    .chain(l::PRIVATE_SWAPS_S04_ROOTS)
    .chain(l::PRIVATE_SWAPS_S05_ROOTS)
    .chain(l::PRIVATE_SWAPS_S06_ROOTS)
    .chain(l::PRIVATE_SWAPS_S08_ROOTS)
    .chain(l::PRIVATE_SWAPS_S07_ROOTS)
    .find_map(|selected| {
        let run = Path::new(selected);
        let inputs = run.join("restored/bob/original-inputs");
        [("receive-discovery", true), ("change-discovery", false)]
            .into_iter()
            .find(|(name, _)| kit.as_os_str() == inputs.join(name).as_os_str())
            .map(|(_, receive)| (run.join("q"), receive))
    })
}

fn w03_imported_root(root: &Path) -> bool {
    pndr_mailbox::pndr_s28_grant::WALLET_W03_S07_ROOTS
        .iter()
        .any(|expected| root == Path::new(expected))
}
fn w03_imported_discovery(kit: &Path) -> Option<(PathBuf, bool)> {
    pndr_mailbox::pndr_s28_grant::WALLET_W03_S07_ROOTS
        .into_iter()
        .find_map(|selected| {
            let run = Path::new(selected);
            ["p", "q"].into_iter().find_map(|owner| {
                let inputs = run.join("restored").join(owner).join("original-inputs");
                [("receive-discovery", true), ("change-discovery", false)]
                    .into_iter()
                    .find(|(name, _)| kit.as_os_str() == inputs.join(name).as_os_str())
                    .map(|(_, receive)| (run.join(owner), receive))
            })
        })
}

fn authenticate_sender_original(root: &Path, scopes: &[OriginalReadScope]) -> Result<()> {
    let capacity = current_local::capacity(root);
    pndr_mailbox::pndr_s28_grant::verify_local_endpoint_files(
        &root.join("c.sock"),
        capacity.identity(),
    )
    .map_err(|_| Error::Denied)?;
    let raw = l::read(&root.join("enrollment"), 16384)?;
    let mut original = l::Cursor::new(&raw);
    original.tag(b"PNDRS17EN\x01")?;
    for _ in 0..2 {
        checked(w::Pair::parse_for_capacity(original.blob(4096)?, capacity))?;
    }
    l::need(scopes.len() == 2)?;
    for domain in 0..2 {
        original_reference(&mut original)?;
        let (fields, maximum) = original_reference(&mut original)?;
        l::need(
            scopes[domain].endpoint.as_os_str()
                == root.join(["sa", "sb"][domain]).join("m.sock").as_os_str()
                && scopes[domain].enrollment.read().grant().capacity == capacity
                && original_reference_matches(&fields, maximum, &scopes[domain].enrollment),
        )?;
    }
    original.end()
}

// The original factors come from the sealed kit. Their identity and own-receive
// enrollment must agree with the independently authenticated service context;
// no original wallet directory or private service database is consulted.
fn imported_original_context(
    original: &[u8],
    own_enrollment: &[u8],
    anchored: &[u8],
    capacity: w::Capacity,
) -> Result<()> {
    let mut anchor = l::Cursor::new(anchored);
    anchor.tag(b"PNDRS17EN\x01")?;
    let sender_bytes = anchor.blob(4096)?;
    let sender = checked(w::Pair::parse_for_capacity(sender_bytes, capacity))?;
    let mut own = l::Cursor::new(own_enrollment);
    own.tag(b"PNDRS17EN\x01")?;
    l::need(own.blob(4096)? == sender_bytes && original == sender.original)?;
    let receiving = checked(w::Pair::parse_for_capacity(own.blob(4096)?, capacity))?;
    l::need(receiving.original == sender.original)
}

fn authenticate_s12_imported_scopes(
    root: &Path,
    receive: bool,
    scopes: &[OriginalReadScope],
    original: &[u8],
    own: &[u8],
    anchored: &[u8],
    receiving: Option<&[OriginalReadScope]>,
) -> Result<()> {
    let run = l::current_local_root(root).ok_or(Error::Denied)?;
    l::need(
        (l::is_bob_same_pair_recovery_root(&run) && root.as_os_str() == run.join("q").as_os_str())
            || (w03_imported_root(&run)
                && ["p", "q"]
                    .into_iter()
                    .any(|owner| root.as_os_str() == run.join(owner).as_os_str())),
    )?;
    imported_original_context(original, own, anchored, w::Capacity::DposI5LocalV1)?;
    if receive {
        authenticate_own_receive_original(root, scopes, own)
    } else {
        authenticate_own_receive_original(root, receiving.ok_or(Error::Denied)?, own)?;
        authenticate_sender_original(root, scopes)
    }
}

fn authenticate_current_delivery_original(kit: &Path, scopes: &[OriginalReadScope]) -> Result<()> {
    if let Some((root, receive)) =
        s12_imported_discovery(kit).or_else(|| w03_imported_discovery(kit))
    {
        let inputs = kit.parent().ok_or(Error::Denied)?;
        let original = l::read(&inputs.join("original"), 160)?;
        let own = l::read(&inputs.join("enrollment"), 16384)?;
        let anchored = l::read(&root.join("enrollment"), 16384)?;
        if receive {
            return authenticate_s12_imported_scopes(
                &root, true, scopes, &original, &own, &anchored, None,
            );
        }
        // A change lookup retains the same complete original receive context.
        let raw = l::read(&inputs.join("receive-discovery"), 4096)?;
        let (_, receiving) = parse_original_scopes(&raw)?;
        return authenticate_s12_imported_scopes(
            &root,
            false,
            scopes,
            &original,
            &own,
            &anchored,
            Some(&receiving),
        );
    }
    let root = kit.parent().ok_or(Error::Denied)?;
    let run = l::current_local_root(root).ok_or(Error::Denied)?;
    l::need(
        l::is_current_local_owner_root(&run)
            && ["p", "q", "r"]
                .into_iter()
                .any(|role| root.as_os_str() == run.join(role).as_os_str()),
    )?;
    if kit.as_os_str() == root.join("own-receive-original").as_os_str() {
        let own = l::read(&root.join("own-receive-enrollment"), 16384)?;
        authenticate_own_receive_original(root, scopes, &own)
    } else if kit.as_os_str() == root.join("sender-original").as_os_str() {
        authenticate_sender_original(root, scopes)
    } else {
        Err(Error::Denied)
    }
}

// The extension is confined to the explicitly selected receiver routes.
// The path selects a destination only; its encrypted record is authenticated by
// the native owner, and the worker receives bounded scoped bytes explicitly.
fn receiver_discovery_route(kit: &Path) -> Option<(PathBuf, bool)> {
    use std::path::Component;
    if !kit.is_absolute()
        || kit.components().collect::<PathBuf>().as_os_str() != kit.as_os_str()
        || kit
            .components()
            .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
    {
        return None;
    }
    use pndr_mailbox::pndr_s28_grant as grant;
    for run in [
        grant::WALLET_GUI_S18_R1_ROOT,
        grant::WALLET_GUI_S25_ROOT,
    ] {
        let q = Path::new(run).join("q");
        if kit.as_os_str() == q.join("own-receive-original").as_os_str() {
            return Some((q, true));
        }
    }
    let receive = match kit.file_name()?.to_str()? {
        "receive-discovery" => true,
        "change-discovery" => false,
        _ => return None,
    };
    let inputs = kit.parent()?;
    let s11 = Path::new(pndr_mailbox::pndr_s28_grant::WALLET_GUI_S11_ROOT);
    if inputs.as_os_str() == s11.join("c/recovered/owner").as_os_str() {
        return Some((s11.join("p"), receive));
    }
    let s25 = Path::new(grant::WALLET_GUI_S25_ROOT);
    if inputs.as_os_str() == s25.join("desktop/destination/recovered/owner").as_os_str() {
        return Some((s25.join("q"), receive));
    }
    if inputs.file_name()? != "owner" {
        return None;
    }
    let owner = inputs.parent()?;
    pndr_mailbox::pndr_s28_grant::WALLET_W06_W10_S09_R2_ROUTES
        .into_iter()
        .find_map(|route| {
            let selected = Path::new(route.root);
            let shared = [route.import_root, route.return_root]
                .into_iter()
                .any(|base| owner.parent() == Path::new(base).parent())
                && owner
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        name.strip_prefix("shared-").is_some_and(|operation| {
                            operation.len() == 64
                                && operation.bytes().all(|byte| {
                                    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
                                })
                                && operation.bytes().any(|byte| byte != b'0')
                        })
                    });
            (owner == Path::new(route.restored) || shared).then(|| (selected.join("p"), receive))
        })
}

struct ReceiverDiscoveryEvidence<'a> {
    expected: pndr_mailbox::pndr_s28_grant::ReceiverEndpointExpectations,
    evidence: &'a [u8],
    own_enrollment: &'a [u8],
    discovery: &'a [u8],
}

const INSTALLED_PROVIDER_ORIGINAL: &str = "w/q/original";

/// Acquire the same q's read-only endpoint evidence inside the provider
/// namespace. The native installation independently pins the projected bytes.
pub(super) fn project_gui_receiver(run: &Path, output: &Path) -> Result<()> {
    use pndr_mailbox::pndr_s28_grant as grant;
    let root = run.join("q");
    l::need(
        run.as_os_str() == Path::new(grant::WALLET_GUI_S18_R1_ROOT).as_os_str()
            || l::is_wallet_gui_s25_root(run)
            || l::is_wallet_installed_root(run),
    )?;
    l::need(output.as_os_str() == root.join("receiver-endpoint-evidence-v1").as_os_str())?;
    let read = |leaf| l::read(&root.join(leaf), 16384);
    let original = if l::is_wallet_installed_root(run) {
        l::require_wallet_installed_provider_namespace(run)?;
        l::read(&run.join(INSTALLED_PROVIDER_ORIGINAL), 160)?
    } else {
        read("original")?
    };
    let original: &[u8; 160] = original.as_slice().try_into().map_err(|_| Error::Denied)?;
    let enrollment = read("enrollment")?;
    let kit = read("original-recovery-kit")?;
    let a = read("sa/config")?;
    let b = read("sb/config")?;
    let own = read("own-receive-enrollment")?;
    let ra = read("ra/config")?;
    let rb = read("rb/config")?;
    let evidence = Zeroizing::new(grant::project_dpos_receiver_endpoint_evidence(
        original,
        &enrollment,
        &kit,
        [&a, &b],
        &own,
        [&ra, &rb],
    )
    .map_err(|_| Error::Denied)?);
    if output.try_exists().map_err(|_| Error::StorageUnavailable)? {
        l::need(l::read(output, 128 * 1024)?.as_slice() == evidence.as_slice())
    } else {
        l::write(output, &evidence)
    }
}

/// Only the independently authenticated numeric funding facts and digests
/// leave the provider. The private projection remains in provider custody.
pub(super) fn project_installed_receiver(output: &Path, mut result: impl std::io::Write) -> Result<()> {
    use pndr_mailbox::pndr_s28_grant as grant;
    let run = Path::new(grant::WALLET_INSTALLED_ROOT);
    project_gui_receiver(run, output)?;
    let original = l::read(&run.join(INSTALLED_PROVIDER_ORIGINAL), 160)?;
    let evidence = l::read(output, 128 * 1024)?;
    let projection = grant::parse_dpos_receiver_endpoint_evidence(&evidence)
        .map_err(|_| Error::Denied)?;
    let metrics = Metrics::default();
    let expected = grant::ReceiverEndpointExpectations {
        original: original.as_slice().try_into().map_err(|_| Error::Denied)?,
        original_kit_digest: p::hash(projection.original_kit, &metrics),
        enrollment_digest: p::hash(projection.enrollment, &metrics),
        evidence_digest: p::hash(&evidence, &metrics),
    };
    let funding = grant::verify_dpos_receiver_endpoint_evidence(&evidence, &expected)
        .map_err(|_| Error::Denied)?;
    let [first, second] = funding.prepaid;
    // This only interpolates fixed-length lowercase hex and unsigned integers.
    writeln!(
        result,
        concat!(
            "{{\"schema\":\"cec-wallet-installed-provider-funding-v1\",",
            "\"original_sha256\":\"{}\",\"enrollment_sha256\":\"{}\",",
            "\"service_kit_sha256\":\"{}\",\"receiver_evidence_sha256\":\"{}\",",
            "\"origin\":{},\"funded_until\":{},\"prepaid\":[{},{}]}}"
        ),
        hex_id(&p::hash(&original, &metrics)),
        hex_id(&expected.enrollment_digest),
        hex_id(&expected.original_kit_digest),
        hex_id(&expected.evidence_digest),
        funding.origin,
        funding.max_funded_until,
        first,
        second,
    )
    .map_err(|_| Error::StorageUnavailable)
}

fn current_original_request(
    raw: &[u8],
) -> Result<(PathBuf, PathBuf, Option<ReceiverDiscoveryEvidence<'_>>)> {
    let mut request = l::Cursor::new(raw);
    request.tag(b"PNDRS17D\x01")?;
    l::need(request.byte()? == 3)?;
    // The new shared owner record is outside the historical reader's path
    // grammar. Decode bounded DATA first, then select only its exact R2 route;
    // every historical request keeps the original laboratory guard.
    let kit = PathBuf::from(std::str::from_utf8(request.blob(1000)?).map_err(|_| Error::Invalid)?);
    let selected_receiver = receiver_discovery_route(&kit);
    let run = if let Some((endpoint_root, _)) = &selected_receiver {
        endpoint_root.parent().ok_or(Error::Denied)?.to_path_buf()
    } else {
        l::inside(&kit)?;
        l::current_local_root(&kit).ok_or(Error::Denied)?
    };
    let output = request.path()?;
    l::need(
        l::is_current_local_owner_root(&run)
            && l::current_local_root(&output).as_ref() == Some(&run),
    )?;
    let receiver = if selected_receiver.is_some() {
        request.tag(b"PNDRW09DR1")?;
        let expected = request.blob(256)?;
        l::need(expected.len() == 256)?;
        let expected = pndr_mailbox::pndr_s28_grant::ReceiverEndpointExpectations {
            original: expected[..160].try_into().map_err(|_| Error::Invalid)?,
            original_kit_digest: expected[160..192].try_into().map_err(|_| Error::Invalid)?,
            enrollment_digest: expected[192..224].try_into().map_err(|_| Error::Invalid)?,
            evidence_digest: expected[224..256].try_into().map_err(|_| Error::Invalid)?,
        };
        Some(ReceiverDiscoveryEvidence {
            expected,
            evidence: request.blob(128 * 1024)?,
            own_enrollment: request.blob(16384)?,
            discovery: request.blob(4096)?,
        })
    } else {
        None
    };
    // Historical request grammar remains exact EOF. A receiver cannot fall
    // back to source paths when any adjunct field is missing or malformed.
    request.end()?;
    Ok((kit, output, receiver))
}

fn authenticate_receiver_original(
    kit: Option<&Path>,
    scopes: &[OriginalReadScope],
    receiver: &ReceiverDiscoveryEvidence<'_>,
) -> Result<()> {
    use pndr_mailbox::pndr_s28_grant as grant;
    let (root, receive) = match kit {
        Some(kit) => receiver_discovery_route(kit).ok_or(Error::Denied)?,
        None => (Path::new(grant::WALLET_INSTALLED_ROOT).join("q"), true),
    };
    grant::verify_dpos_receiver_endpoint_evidence(receiver.evidence, &receiver.expected)
        .map_err(|_| Error::Denied)?;
    let evidence = grant::parse_dpos_receiver_endpoint_evidence(receiver.evidence)
        .map_err(|_| Error::Denied)?;
    l::need(receiver.own_enrollment == evidence.own_receive_enrollment && scopes.len() == 2)?;
    if kit.is_some_and(|kit| kit.as_os_str() == root.join("own-receive-original").as_os_str()) {
        for (name, expected) in [
            ("enrollment", evidence.enrollment),
            ("original-recovery-kit", evidence.original_kit),
            ("own-receive-enrollment", receiver.own_enrollment),
            ("own-receive-original", receiver.discovery),
        ] {
            l::need(l::read(&root.join(name), 16384)?.as_slice() == expected)?;
        }
    }
    let capacity = w::Capacity::DposI5LocalV1;
    imported_original_context(
        &receiver.expected.original,
        receiver.own_enrollment,
        evidence.enrollment,
        capacity,
    )?;
    let mut main = l::Cursor::new(evidence.enrollment);
    main.tag(b"PNDRS17EN\x01")?;
    let sender_bytes = main.blob(4096)?;
    let sender = checked(w::Pair::parse_for_capacity(sender_bytes, capacity))?;
    checked(w::Pair::parse_for_capacity(main.blob(4096)?, capacity))?;
    let mut sending = Vec::new();
    for _ in 0..2 {
        original_reference(&mut main)?;
        sending.push(original_reference(&mut main)?);
    }
    main.end()?;
    let mut own = l::Cursor::new(receiver.own_enrollment);
    own.tag(b"PNDRS17EN\x01")?;
    l::need(own.blob(4096)? == sender_bytes)?;
    let receiving = checked(w::Pair::parse_for_capacity(own.blob(4096)?, capacity))?;
    l::need(receiving.original == sender.original)?;
    let mut namespaces = std::collections::BTreeSet::new();
    for reference in &sending {
        l::need(namespaces.insert(reference.0[4]))?;
    }
    let metrics = Metrics::default();
    for domain in 0..2 {
        let receive_reference = original_reference(&mut own)?;
        let sender_reference = original_reference(&mut own)?;
        let e = &scopes[domain].enrollment;
        let provider = &sender.domains[domain];
        l::need(
            sender_reference == sending[domain]
                && receive_reference.0[3] == sender_reference.0[3]
                && namespaces.insert(receive_reference.0[4])
                && receiving.domains[domain].service == provider.service
                && receiving.domains[domain].key == provider.key
                && *e.pin().network() == sender.original[..32]
                && *e.pin().service() == provider.service
                && *e.pin().public_key() == provider.key
                && e.read().grant().capacity == capacity
                && e.generation() == 1,
        )?;
        let (reference, service) = if receive {
            (receive_reference, ["ra", "rb"][domain])
        } else {
            (sender_reference, ["sa", "sb"][domain])
        };
        l::need(
            scopes[domain].endpoint.as_os_str() == root.join(service).join("m.sock").as_os_str()
                && original_reference_matches(&reference.0, reference.1, e),
        )?;
        if receive {
            let config =
                grant::parse_dpos_receiver_receive_config(evidence.own_receive_configs[domain])
                    .map_err(|_| Error::Denied)?;
            let enrolled = j::Enrollment::parse(config.enrollment, e.pin(), &metrics)?;
            let read = j::Capability12::parse(config.read, e.pin(), &metrics)?;
            l::need(enrolled.identity(&metrics) == receiving.domains[domain].enrollment)?;
            l::s30_original_funding_policy(config.base, e, &enrolled, &read)?;
        }
    }
    own.end()
}

fn retrieve_current_original_domain(scope: &OriginalReadScope) -> Result<Zeroizing<Vec<u8>>> {
    let metrics = Metrics::default();
    let enrollment = &scope.enrollment;
    let capacity = enrollment.read().grant().capacity;
    let prefix = catalog(&scope.endpoint, enrollment, &metrics)?;
    let grant = enrollment.read().grant();
    let bytes = prefix.objects().iter().try_fold(0u64, |sum, receipt| {
        sum.checked_add(u64::from(receipt.fields().length))
            .ok_or(Error::Invalid)
    })?;
    l::need(
        prefix.objects().len() <= capacity.max_members()
            && prefix.objects().len() as u64 <= u64::from(grant.max_objects)
            && bytes <= grant.max_bytes
            && prefix
                .objects()
                .iter()
                .all(|r| r.fields().length <= grant.max_object),
    )?;
    let mut out = Zeroizing::new(original_domain_count(capacity, prefix.objects().len())?);
    for receipt in prefix.objects() {
        let query = l::random()?;
        let response = l::exchange(
            &scope.endpoint,
            &p::request(2, enrollment.read(), query, receipt.fields().object, &[])?,
            p::RESPONSE_FIXED + p::RECEIPT_LEN + grant.max_object as usize + 4,
        )?;
        let (actual, bytes) = p::verify_get(
            &response,
            &query,
            enrollment.namespace(),
            &receipt.fields().object,
            enrollment.pin(),
            &metrics,
        )?;
        l::need(
            actual.bytes() == receipt.bytes()
                && out
                    .len()
                    .checked_add(144 + bytes.len())
                    .is_some_and(|length| length <= w::S28Local::MAX_INVENTORY_BYTES),
        )?;
        out.extend(encode_association(&a::Association::from_receipt(&actual)));
        l::blob(&mut out, &bytes)?;
    }
    Ok(out)
}

/// Current original READ authority only. Authentication of both complete scopes
/// precedes network access, and no result exists until both verified copies do.
pub(super) fn retrieve_current_original(raw: &[u8]) -> Result<()> {
    retrieve_original(current_original_request(raw)?)
}

pub(super) fn retrieve_gui_receiver(run: &Path, request: &Path, raw: &[u8]) -> Result<()> {
    let selected = current_original_request(raw)?;
    let (kit, output, receiver) = &selected;
    let scope = receiver_discovery_route(kit).ok_or(Error::Denied)?.0;
    l::need(
        receiver.is_some()
            && scope.as_os_str() == run.join("q").as_os_str()
            && request.parent().is_some_and(|parent| {
                output.as_os_str() == parent.join("objects").as_os_str()
            }),
    )?;
    retrieve_original(selected)
}

/// This dedicated process accepts capabilities only over its inherited input
/// pipe. The installation derives one q read scope and has no path arguments.
pub(super) fn retrieve_installed_receiver(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    use pndr_mailbox::pndr_s28_grant as grant;
    let mut request = l::Cursor::new(raw);
    request.tag(b"PNDRWIDR\x01")?;
    let expected = grant::ReceiverEndpointExpectations {
        original: request.array()?,
        original_kit_digest: request.array()?,
        enrollment_digest: request.array()?,
        evidence_digest: request.array()?,
    };
    let evidence = request.blob(128 * 1024)?;
    let discovery = request.blob(4096)?;
    request.end()?;
    let projected = grant::parse_dpos_receiver_endpoint_evidence(evidence)
        .map_err(|_| Error::Denied)?;
    let receiver = ReceiverDiscoveryEvidence {
        expected,
        evidence,
        own_enrollment: projected.own_receive_enrollment,
        discovery,
    };
    let (capacity, scopes) = parse_original_scopes(discovery)?;
    l::need(capacity == w::Capacity::DposI5LocalV1)?;
    authenticate_receiver_original(None, &scopes, &receiver)?;
    let out = read_original_objects(capacity, &scopes)?;
    authenticate_receiver_original(None, &scopes, &receiver)?;
    Ok(out)
}

fn retrieve_original(
    (kit, output, receiver): (PathBuf, PathBuf, Option<ReceiverDiscoveryEvidence<'_>>),
) -> Result<()> {
    let file;
    let discovery = if let Some(receiver) = &receiver {
        receiver.discovery
    } else {
        file = l::read(&kit, 4096)?;
        &file
    };
    let (capacity, scopes) = parse_original_scopes(discovery)?;
    if let Some(receiver) = &receiver {
        l::need(capacity == w::Capacity::DposI5LocalV1)?;
        authenticate_receiver_original(Some(&kit), &scopes, receiver)?;
    } else {
        authenticate_current_delivery_original(&kit, &scopes)?;
    }
    let out = read_original_objects(capacity, &scopes)?;
    if let Some(receiver) = &receiver {
        authenticate_receiver_original(Some(&kit), &scopes, receiver)?;
    }
    l::write(&output, &out)
}

fn read_original_objects(capacity: w::Capacity, scopes: &[OriginalReadScope]) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(original_response_tag(capacity).to_vec());
    for scope in scopes {
        let domain = retrieve_current_original_domain(scope)?;
        l::need(
            out.len()
                .checked_add(domain.len())
                .is_some_and(|length| length <= w::S28Local::MAX_INVENTORY_BYTES),
        )?;
        out.extend_from_slice(&domain);
    }
    Ok(out)
}

#[cfg(test)]
mod original_scope_tests {
    use super::*;

    #[test]
    fn installed_reader_accepts_only_its_bounded_anonymous_request_format() -> Result<()> {
        let root = Path::new(pndr_mailbox::pndr_s28_grant::WALLET_INSTALLED_ROOT);
        assert!(receiver_discovery_route(&root.join("q/own-receive-original")).is_none());
        let mut request = b"PNDRWIDR\x01".to_vec();
        request.extend([0; 256]);
        l::blob(&mut request, &[0; 8])?;
        l::blob(&mut request, &[0; 8])?;
        assert!(retrieve_installed_receiver(&request).is_err());
        request.push(0);
        assert!(retrieve_installed_receiver(&request).is_err());
        assert!(retrieve_installed_receiver(b"PNDRS17D\x01\x03").is_err());
        Ok(())
    }

    #[test]
    fn gui_s18_receiver_requires_evidence_for_exact_q_receive_scope() -> Result<()> {
        let run = Path::new(pndr_mailbox::pndr_s28_grant::WALLET_GUI_S18_R1_ROOT);
        let root = run.join("q");
        let kit = root.join("own-receive-original");
        assert_eq!(receiver_discovery_route(&kit), Some((root.clone(), true)));
        assert!(receiver_discovery_route(&root.join("sender-original")).is_none());
        assert!(receiver_discovery_route(&run.join("p/own-receive-original")).is_none());
        let mut request = b"PNDRS17D\x01\x03".to_vec();
        path_blob(&mut request, &kit)?;
        path_blob(&mut request, &root.join("catalog-ciphertext-test/objects"))?;
        assert!(current_original_request(&request).is_err());
        request.extend(b"PNDRW09DR1");
        for bytes in [&[0; 256][..], b"evidence", b"own", b"discovery"] {
            l::blob(&mut request, bytes)?;
        }
        assert!(current_original_request(&request)?.2.is_some());
        assert!(retrieve_current_original(&request).is_err());
        assert!(project_gui_receiver(run, &run.join("p/receiver-endpoint-evidence-v1")).is_err());
        Ok(())
    }

    #[test]
    fn swaps_s18_own_receive_owner_scope_keeps_four_exact_original_roles() {
        for selected in pndr_mailbox::pndr_s28_grant::SWAPS_S18_ROOTS {
            let run = Path::new(selected);
            for role in ["p", "q", "r", "validator3"] {
                assert_eq!(own_receive_original_owner(&run.join(role)).unwrap(), run);
            }
            for role in [
                "validator3/.",
                "validator3/../validator3",
                "validator3/child",
                "validator2",
                "w/validator3/account",
                "restored/validator3",
                "recovery/validator3",
            ] {
                assert!(
                    own_receive_original_owner(&run.join(role)).is_err(),
                    "{role}"
                );
            }
            assert!(
                own_receive_original_owner(&run.with_file_name("r1").join("validator3")).is_err()
            );
        }
        for selected in pndr_mailbox::pndr_s28_grant::SWAPS_S09_ROOTS {
            assert!(own_receive_original_owner(&Path::new(selected).join("validator3")).is_err());
        }
    }

    #[test]
    fn r2_receiver_discovery_extension_is_exact_bounded_and_has_no_legacy_fallback() -> Result<()> {
        for route in pndr_mailbox::pndr_s28_grant::WALLET_W06_W10_S09_R2_ROUTES {
            let root = Path::new(route.root);
            let restored = Path::new(route.restored);
            let shared_b = root.join(format!("b/shared-{}", "01".repeat(32)));
            let shared_c = root.join(format!("c/shared-{}", "02".repeat(32)));
            for owner in [restored, shared_b.as_path(), shared_c.as_path()] {
                for (name, receive) in [("receive-discovery", true), ("change-discovery", false)] {
                    let kit = owner.join("owner").join(name);
                    assert_eq!(
                        receiver_discovery_route(&kit),
                        Some((root.join("p"), receive))
                    );
                    let mut legacy = b"PNDRS17D\x01\x03".to_vec();
                    path_blob(&mut legacy, &kit)?;
                    path_blob(
                        &mut legacy,
                        &root.join("protected-worker/component/objects"),
                    )?;
                    assert!(current_original_request(&legacy).is_err());
                    let mut request = legacy.clone();
                    request.extend(b"PNDRW09DR1");
                    for bytes in [&[0; 256][..], b"evidence", b"own", b"discovery"] {
                        l::blob(&mut request, bytes)?;
                    }
                    assert!(current_original_request(&request)?.2.is_some());
                    // Parsing DATA alone never authenticates even a canonical
                    // selected path; the exact evidence check precedes all I/O.
                    assert!(retrieve_current_original(&request).is_err());
                    for length in [legacy.len(), request.len() - 1] {
                        assert!(current_original_request(&request[..length]).is_err());
                    }
                    request.push(0);
                    assert!(current_original_request(&request).is_err());
                }
            }
            let own = root.join("c/owner/owner/receive-discovery");
            for invalid in [
                root.join("p/own-receive-original"),
                root.join("c/owner/original-inputs/receive-discovery"),
                root.join(format!(
                    "c/shared-{}/other/receive-discovery",
                    "01".repeat(32)
                )),
                root.join("b/shared-0101/owner/receive-discovery"),
                root.join(format!(
                    "c/shared-{}/owner/receive-discovery",
                    "00".repeat(32)
                )),
                root.join("c/shared-01/owner/receive-discovery"),
                PathBuf::from(format!(
                    "{}/./receive-discovery",
                    own.parent().unwrap().display()
                )),
                PathBuf::from(format!(
                    "{}/../owner/receive-discovery",
                    own.parent().unwrap().display()
                )),
            ] {
                assert!(receiver_discovery_route(&invalid).is_none());
            }
            let mut oversized = b"PNDRS17D\x01\x03".to_vec();
            path_blob(&mut oversized, &own)?;
            path_blob(
                &mut oversized,
                &root.join("protected-worker/component/objects"),
            )?;
            oversized.extend(b"PNDRW09DR1");
            l::blob(&mut oversized, &[0; 256])?;
            oversized.extend((128u32 * 1024 + 1).to_be_bytes());
            assert!(current_original_request(&oversized).is_err());
        }
        let old = Path::new(pndr_mailbox::pndr_s28_grant::WALLET_W06_W10_S09_ROUTES[0].root);
        assert!(receiver_discovery_route(&old.join("c/owner/owner/receive-discovery")).is_none());
        let mut legacy = b"PNDRS17D\x01\x03".to_vec();
        path_blob(&mut legacy, &old.join("p/own-receive-original"))?;
        path_blob(&mut legacy, &old.join("protected-worker/component/objects"))?;
        assert!(current_original_request(&legacy)?.2.is_none());
        legacy.extend(b"PNDRW09DR1");
        assert!(current_original_request(&legacy).is_err());
        Ok(())
    }
    #[test]
    fn w03_imported_discovery_requires_exact_attempt_owner_and_original_input_leaf() {
        for selected in pndr_mailbox::pndr_s28_grant::WALLET_W03_S07_ROOTS {
            let run = Path::new(selected);
            for owner in ["p", "q"] {
                let inputs = run.join("restored").join(owner).join("original-inputs");
                for (name, receive) in [("receive-discovery", true), ("change-discovery", false)] {
                    assert_eq!(
                        w03_imported_discovery(&inputs.join(name)),
                        Some((run.join(owner), receive))
                    );
                    for path in [
                        run.parent()
                            .unwrap()
                            .join("r3/restored")
                            .join(owner)
                            .join("original-inputs")
                            .join(name),
                        run.join("restored/r/original-inputs").join(name),
                        run.join("restored/bob/original-inputs").join(name),
                        run.join("imports").join(owner).join("originals").join(name),
                        run.join("w").join(owner).join(name),
                        PathBuf::from(format!("{}/./{name}", inputs.display())),
                        PathBuf::from(format!("{}/../original-inputs/{name}", inputs.display())),
                        inputs.join(format!("{name}-other")),
                    ] {
                        assert!(w03_imported_discovery(&path).is_none());
                    }
                    let mut request = b"PNDRS17D\x01\x03".to_vec();
                    path_blob(&mut request, &inputs.join(name)).unwrap();
                    path_blob(&mut request, &run.join("recovery-checks/delivery-objects")).unwrap();
                    assert!(current_original_request(&request).is_ok());
                }
            }
        }
    }

    #[test]
    #[ignore = "read-only genuine selected W03 restored/service authority; no network or original device"]
    fn w03_imported_discovery_authenticates_signed_scopes_and_refuses_substitution() -> Result<()> {
        let run =
            PathBuf::from(std::env::var_os("CEC_W03_S07_AUTHORITY_ROOT").ok_or(Error::Denied)?);
        let owner = std::env::var("CEC_W03_S07_AUTHORITY_OWNER").map_err(|_| Error::Denied)?;
        l::need(w03_imported_root(&run) && matches!(owner.as_str(), "p" | "q"))?;
        let inputs = run.join("restored").join(&owner).join("original-inputs");
        check_imported_discovery_authenticated_inputs(&run, &owner, &inputs)
    }

    #[test]
    #[ignore = "read-only genuine selected S04 restored/service authority; no network or original device"]
    fn swaps_s04_imported_discovery_authenticates_signed_scopes() -> Result<()> {
        let run =
            PathBuf::from(std::env::var_os("CEC_SWAPS_S04_AUTHORITY_ROOT").ok_or(Error::Denied)?);
        l::need(l::is_swaps_s04_root(&run))?;
        check_imported_discovery_authenticated_inputs(
            &run,
            "q",
            &run.join("restored/bob/original-inputs"),
        )
    }

    fn check_imported_discovery_authenticated_inputs(
        run: &Path,
        owner: &str,
        inputs: &Path,
    ) -> Result<()> {
        let root = run.join(owner);
        let mut paths = vec![
            inputs.join("original"),
            inputs.join("enrollment"),
            inputs.join("receive-discovery"),
            inputs.join("change-discovery"),
            root.join("enrollment"),
            root.join("original-recovery-kit"),
            root.join("original-kit-binding"),
        ];
        paths.extend(["sa", "sb", "ra", "rb"].map(|name| root.join(name).join("config")));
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
        let own = l::read(&inputs.join("enrollment"), 16384)?;
        let anchored = l::read(&root.join("enrollment"), 16384)?;
        let receive_raw = l::read(&inputs.join("receive-discovery"), 4096)?;
        let (_, receiving) = parse_original_scopes(&receive_raw)?;
        for (name, receive) in [("receive-discovery", true), ("change-discovery", false)] {
            let kit = inputs.join(name);
            let raw = l::read(&kit, 4096)?;
            let (capacity, scopes) = parse_original_scopes(&raw)?;
            assert_eq!(capacity, w::Capacity::DposI5LocalV1);
            authenticate_current_delivery_original(&kit, &scopes)?;
            for wrong_path in [
                run.join("restored/alice/original-inputs").join(name),
                inputs.join(format!("{name}-other")),
                PathBuf::from(format!("{}/./{name}", inputs.display())),
                PathBuf::from(format!("{}//{name}", inputs.display())),
                PathBuf::from(format!("{}/../original-inputs/{name}", inputs.display())),
            ] {
                assert!(authenticate_current_delivery_original(&wrong_path, &scopes).is_err());
            }
            let check = |endpoint: &Path,
                         scopes: &[OriginalReadScope],
                         original: &[u8],
                         own: &[u8],
                         anchored: &[u8],
                         receiving: Option<&[OriginalReadScope]>| {
                authenticate_s12_imported_scopes(
                    endpoint, receive, scopes, original, own, anchored, receiving,
                )
            };
            check(&root, &scopes, &original, &own, &anchored, Some(&receiving))?;
            let mut wrong_original = original.to_vec();
            wrong_original[0] ^= 1;
            assert!(
                check(
                    &root,
                    &scopes,
                    &wrong_original,
                    &own,
                    &anchored,
                    Some(&receiving)
                )
                .is_err()
            );
            let mut wrong_own = own.to_vec();
            wrong_own[0] ^= 1;
            assert!(
                check(
                    &root,
                    &scopes,
                    &original,
                    &wrong_own,
                    &anchored,
                    Some(&receiving)
                )
                .is_err()
            );
            let mut wrong_anchor = anchored.to_vec();
            wrong_anchor[0] ^= 1;
            assert!(
                check(
                    &root,
                    &scopes,
                    &original,
                    &own,
                    &wrong_anchor,
                    Some(&receiving)
                )
                .is_err()
            );
            let mut swapped = scopes.clone();
            swapped.swap(0, 1);
            assert!(
                check(
                    &root,
                    &swapped,
                    &original,
                    &own,
                    &anchored,
                    Some(&receiving)
                )
                .is_err()
            );
            let mut crossed = scopes.clone();
            crossed[0].endpoint = run
                .join(if owner == "p" { "q" } else { "p" })
                .join("ra/m.sock");
            assert!(
                check(
                    &root,
                    &crossed,
                    &original,
                    &own,
                    &anchored,
                    Some(&receiving)
                )
                .is_err()
            );
            assert!(
                check(
                    &run.join("r"),
                    &scopes,
                    &original,
                    &own,
                    &anchored,
                    Some(&receiving)
                )
                .is_err()
            );
            if !receive {
                assert!(check(&root, &scopes, &original, &own, &anchored, None).is_err());
            }
            let mut wrong_raw = raw.to_vec();
            *wrong_raw.last_mut().ok_or(Error::Invalid)? ^= 1;
            assert!(parse_original_scopes(&wrong_raw).is_err());
        }
        assert!(snapshot()? == before);
        Ok(())
    }

    #[test]
    fn s12_current_role3_rejects_other_roles_formats_and_crossed_roots_before_io() -> Result<()> {
        let run = Path::new(l::PRIVATE_NAM_S12_PREFLIGHT);
        let request = |tag: &[u8], role: u8| -> Result<Vec<u8>> {
            let mut raw = tag.to_vec();
            raw.push(role);
            path_blob(&mut raw, &run.join("p/own-receive-original"))?;
            path_blob(&mut raw, &run.join("owner-probe/objects"))?;
            Ok(raw)
        };
        let valid = request(b"PNDRS17D\x01", 3)?;
        assert!(current_original_request(&valid).is_ok());
        for role in [0, 1, 2, 4, 255] {
            assert!(retrieve_current_original(&request(b"PNDRS17D\x01", role)?).is_err());
        }
        for tag in [b"PNDRS17D\x00", b"PNDRS17D\x02"] {
            assert!(retrieve_current_original(&request(tag, 3)?).is_err());
        }
        assert!(current_original_request(&valid[..valid.len() - 1]).is_err());
        let mut extra = valid.clone();
        extra.push(0);
        assert!(current_original_request(&extra).is_err());
        let mut crossed = b"PNDRS17D\x01\x03".to_vec();
        path_blob(&mut crossed, &run.join("p/own-receive-original"))?;
        path_blob(
            &mut crossed,
            &Path::new(l::PRIVATE_NAM_S12).join("owner-probe/objects"),
        )?;
        assert!(current_original_request(&crossed).is_err());
        let restored = run.join("restored/bob/original-inputs");
        assert_eq!(
            s12_imported_discovery(&restored.join("receive-discovery")),
            Some((run.join("q"), true))
        );
        assert_eq!(
            s12_imported_discovery(&restored.join("change-discovery")),
            Some((run.join("q"), false))
        );
        for path in [
            restored.join("other"),
            run.join("restored/alice/original-inputs/receive-discovery"),
            PathBuf::from(format!(
                "{}/restored/bob/original-inputs/./receive-discovery",
                run.display()
            )),
        ] {
            assert!(s12_imported_discovery(&path).is_none());
        }
        Ok(())
    }

    #[test]
    #[ignore = "actual signed S12 original service files; read-only, no services or imports"]
    fn s12_role3_authenticates_original_and_imported_scopes_without_original_device() -> Result<()>
    {
        let run =
            PathBuf::from(std::env::var_os("CEC_NAM_S12_AUTHORITY_ROOT").ok_or(Error::Denied)?);
        l::need(l::is_nam_s12_root(&run))?;
        let load = |role| -> Result<_> {
            let root = run.join(role);
            let own = l::read(&root.join("own-receive-enrollment"), 16384)?;
            let anchored = l::read(&root.join("enrollment"), 16384)?;
            let raw = l::read(&root.join("own-receive-original"), 4096)?;
            let (capacity, receive) = parse_original_scopes(&raw)?;
            l::need(capacity == w::Capacity::DposI5LocalV1)?;
            let sender_raw = l::read(&root.join("sender-original"), 4096)?;
            let (_, sender) = parse_original_scopes(&sender_raw)?;
            authenticate_current_delivery_original(&root.join("own-receive-original"), &receive)?;
            authenticate_current_delivery_original(&root.join("sender-original"), &sender)?;
            Ok((root, own, anchored, raw, receive, sender))
        };
        let alice = load("p")?;
        let bob = load("q")?;
        let carol = load("r")?;
        let mut anchor = l::Cursor::new(&bob.2);
        anchor.tag(b"PNDRS17EN\x01")?;
        let pair = checked(w::Pair::parse_for_capacity(
            anchor.blob(4096)?,
            w::Capacity::DposI5LocalV1,
        ))?;
        // The same production authenticator accepts original-kit projections.
        // Hypothetical imported paths are DATA; no restored directory is made.
        for receive in [true, false] {
            let scopes = if receive { &bob.4 } else { &bob.5 };
            let check = |root: &Path,
                         scopes: &[OriginalReadScope],
                         original: &[u8],
                         own: &[u8],
                         anchored: &[u8],
                         receiving: Option<&[OriginalReadScope]>| {
                authenticate_s12_imported_scopes(
                    root, receive, scopes, original, own, anchored, receiving,
                )
            };
            check(&bob.0, scopes, &pair.original, &bob.1, &bob.2, Some(&bob.4))?;
            for foreign in [&alice, &carol] {
                assert!(
                    check(
                        &foreign.0,
                        scopes,
                        &pair.original,
                        &bob.1,
                        &bob.2,
                        Some(&bob.4)
                    )
                    .is_err()
                );
                assert!(
                    check(
                        &bob.0,
                        &foreign.4,
                        &pair.original,
                        &bob.1,
                        &bob.2,
                        Some(&bob.4)
                    )
                    .is_err()
                );
                assert!(
                    check(
                        &bob.0,
                        scopes,
                        &pair.original,
                        &foreign.1,
                        &bob.2,
                        Some(&bob.4)
                    )
                    .is_err()
                );
            }
            let mut wrong = pair.original;
            wrong[0] ^= 1;
            assert!(check(&bob.0, scopes, &wrong, &bob.1, &bob.2, Some(&bob.4)).is_err());
            let mut swapped = scopes.clone();
            swapped.swap(0, 1);
            assert!(
                check(
                    &bob.0,
                    &swapped,
                    &pair.original,
                    &bob.1,
                    &bob.2,
                    Some(&bob.4)
                )
                .is_err()
            );
            assert!(
                check(
                    &bob.0,
                    scopes,
                    &pair.original,
                    &bob.1[..bob.1.len() - 1],
                    &bob.2,
                    Some(&bob.4)
                )
                .is_err()
            );
            if !receive {
                assert!(check(&bob.0, scopes, &pair.original, &bob.1, &bob.2, None).is_err());
            }
        }
        let mut wrong = bob.3.to_vec();
        wrong[0] ^= 1;
        assert!(parse_original_scopes(&wrong).is_err());
        assert!(parse_original_scopes(&bob.3[..bob.3.len() - 1]).is_err());
        // Flip a signed capability byte while retaining the complete framing.
        let mut wrong = bob.3.to_vec();
        let last = wrong.len() - 1;
        wrong[last] ^= 1;
        assert!(parse_original_scopes(&wrong).is_err());
        Ok(())
    }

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
    fn bob_imported_discovery_routes_only_exact_original_inputs() {
        for selected in [l::PRIVATE_DPOS_S06_PREFLIGHT, l::PRIVATE_DPOS_S06]
            .into_iter()
            .chain(l::PRIVATE_SWAPS_S04_ROOTS)
            .chain(l::PRIVATE_SWAPS_S05_ROOTS)
            .chain(l::PRIVATE_SWAPS_S06_ROOTS)
            .chain(l::PRIVATE_SWAPS_S08_ROOTS)
            .chain(l::PRIVATE_SWAPS_S07_ROOTS)
        {
            let root = Path::new(selected);
            let inputs = root.join("restored/bob/original-inputs");
            assert_eq!(
                s12_imported_discovery(&inputs.join("receive-discovery")),
                Some((root.join("q"), true))
            );
            assert_eq!(
                s12_imported_discovery(&inputs.join("change-discovery")),
                Some((root.join("q"), false))
            );
            for name in [
                "restored/operator/original-inputs/receive-discovery",
                "restored/alice/original-inputs/receive-discovery",
                "w/q/receive-discovery",
                "restored/bob/original-inputs/./receive-discovery",
                "restored/bob/original-inputs//receive-discovery",
                "restored/bob/original-inputs/../original-inputs/receive-discovery",
                "restored/bob/original-inputs/receive-discovery-other",
            ] {
                assert!(s12_imported_discovery(&root.join(name)).is_none());
            }
            for name in ["receive-discovery", "change-discovery"] {
                assert!(
                    s12_imported_discovery(&PathBuf::from(format!(
                        "{selected}-other/restored/bob/original-inputs/{name}"
                    )))
                    .is_none()
                );
                let mut request = b"PNDRS17D\x01\x03".to_vec();
                path_blob(&mut request, &inputs.join(name)).unwrap();
                path_blob(&mut request, &root.join("recovery-checks/delivery-objects")).unwrap();
                assert!(current_original_request(&request).is_ok());
                for role in [0, 1, 2, 4, 255] {
                    request[b"PNDRS17D\x01".len()] = role;
                    assert!(current_original_request(&request).is_err());
                }
            }
        }
    }
    #[test]
    fn current_original_serialization_keeps_profile_bound_wide_counts() -> Result<()> {
        let cap = w::Capacity::S28LocalV1;
        let mut response = original_response_tag(cap).to_vec();
        response.extend(original_domain_count(cap, 256)?);
        response.extend(original_domain_count(cap, 2500)?);
        assert_eq!(response, b"PNDRS17RD\x02\x01\x00\x09\xc4");
        assert!(original_domain_count(cap, cap.max_members() + 1).is_err());
        assert_eq!(
            original_response_tag(w::Capacity::DposI5LocalV1),
            b"PNDRS17RD\x02"
        );
        assert_eq!(
            original_domain_count(w::Capacity::DposI5LocalV1, 160)?,
            vec![0, 160]
        );
        Ok(())
    }
}
