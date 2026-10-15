//! Role probes cross the real Node dispatcher with authentic scoped grants.
use super::*;
use pndr_mailbox::{
    admission as a, journal as j,
    migration_client::{self as client, Client},
    protocol as p,
};

fn clients(fixture: &bootstrap::Fixture, maintenance: bool) -> [Client; 4] {
    std::array::from_fn(|slot| Client {
        endpoint: fixture.roots[slot].join("m.sock"),
        capability: if maintenance {
            fixture.credentials[slot].maintenance.clone()
        } else {
            fixture.credentials[slot].discovery.clone()
        },
    })
}
fn funded(
    client: &Client,
    op: u8,
    cap: &a::Permission,
    request: p::Id,
    body: &[u8],
    arrangement: Option<p::Id>,
) -> Result<Vec<u8>> {
    let frame = a::request(op, cap, request, body)?;
    if let Some(arrangement) = arrangement {
        let mut outer = arrangement.to_vec();
        outer.extend((frame.len() as u32).to_be_bytes());
        outer.extend(frame.as_slice());
        client.call(m::ADMISSION, &outer)
    } else {
        let response = client.exchange(&frame)?;
        Ok(a::response_body(&response, op, &request)?.to_vec())
    }
}
fn deposit(
    client: &Client,
    domain: &l::Original,
    ciphertext: &[u8],
    arrangement: Option<p::Id>,
    until: u64,
) -> Result<(p::Id, Vec<u8>)> {
    let metrics = Metrics::default();
    let object = l::random()?;
    let request = l::random()?;
    let stage = &domain.puts[0];
    let cap = domain
        .permissions
        .iter()
        .find(|cap| cap.fields().right == 1 && cap.fields().stage == stage.grant().id)
        .ok_or(Error::Invalid)?;
    let reserve = a::reserve_body(
        object,
        ciphertext.len() as u32,
        p::hash(ciphertext, &metrics),
        131,
    );
    let ticket = funded(client, 1, cap, request, &reserve, arrangement)?;
    need(ticket.len() == a::TICKET_LEN)?;
    let mut materialize = ticket;
    materialize.extend(ciphertext);
    let raw = funded(client, 2, cap, request, &materialize, arrangement)?;
    let receipt = p::Receipt::verify(
        &raw,
        domain.catalog.pin(),
        domain.catalog.namespace(),
        &object,
        &metrics,
    )?;
    receipt.verify_bytes(ciphertext, &metrics)?;
    let association = a::Association::from_receipt(&receipt);
    let protect = domain
        .permissions
        .iter()
        .find(|cap| cap.fields().right == 2 && cap.fields().stage == stage.grant().id)
        .ok_or(Error::Invalid)?;
    let body = a::protect_body(until, &[association])?;
    let protected = funded(client, 3, protect, l::random()?, &body, arrangement)?;
    need(!protected.is_empty())?;
    Ok((object, receipt.bytes().to_vec()))
}
pub fn least_authority(
    fixture: &bootstrap::Fixture,
    work: &Path,
    old: &m::wire::AnchorProof,
    active: bool,
) -> Result<(u64, u64)> {
    let exchanges_before = client::exchange_count();
    let discovery = clients(fixture, false);
    let maintenance = clients(fixture, true);
    let arrangement = if active {
        Some(
            m::wire::Arrangement::genesis(&fixture.enrollment)
                .map_err(|_| Error::Invalid)?
                .identity()
                .map_err(|_| Error::Invalid)?,
        )
    } else {
        None
    };
    let mut calls = 0;
    let query = l::random()?;
    let mut forged =
        m::request(m::DISCOVER, &fixture.credentials[0].discovery, query, &[])?.to_vec();
    let capability = &forged[14..14 + m::CAP_BODY];
    let mut message = b"CEC-PNDR-S13-MAINTENANCE-CAP\x01".to_vec();
    message.extend((capability.len() as u32).to_be_bytes());
    message.extend(capability);
    let signature = fixture.authority.sign(&message).to_bytes();
    forged[14 + m::CAP_BODY..14 + m::CAP_LEN].copy_from_slice(&signature);
    let response = discovery[0].exchange(&forged)?;
    need(matches!(
        m::response_body(&response, m::DISCOVER, &query),
        Err(Error::Denied)
    ))?;
    calls += 1;
    // This is actual encrypted enrollment DATA created by the owner helper after
    // original enrollment. It supplies a copy-control dependency, never a claim
    // that the complete owner/native archive is reconstructed in this role probe.
    let ciphertext = read(&fixture.envelope, 262144)?;
    let ciphertext = &ciphertext[..ciphertext.len().min(65536)];
    let mut objects = Vec::new();
    for slot in 0..2 {
        objects.push(deposit(
            &discovery[slot],
            &fixture.domains[slot],
            ciphertext,
            arrangement,
            fixture.enrollment.retention_until,
        )?);
        calls += 3;
    }
    let mut refusals = 1;
    for slot in 0..2 {
        let domain = &fixture.domains[slot];
        let query = l::random()?;
        let frame = j::request(j::OBSERVE, &domain.credentials.read, query, &[])?;
        let response = discovery[slot].exchange(&frame)?;
        j::response_body(&response, j::OBSERVE, &query)?;
        calls += 1;
        // A complete canonical SELECT header with a genuine READ credential reaches
        // Header12's explicit operation/right authorization check. Its 144-byte body
        // shape is valid, so refusal is not an earlier length or parse error.
        let mut denied = ((j::HEADER + 144) as u32).to_be_bytes().to_vec();
        denied.extend(b"PNDRJ12Q\x01");
        denied.push(j::SELECT);
        denied.extend(domain.credentials.read.bytes());
        denied.extend(query);
        denied.extend(144u32.to_be_bytes());
        denied.extend([0; 144]);
        let response = discovery[slot].exchange(&denied)?;
        need(matches!(
            j::response_body(&response, j::SELECT, &query),
            Err(Error::Denied)
        ))?;
        calls += 1;
        refusals += 1;
        let query = l::random()?;
        let frame = p::request(2, domain.catalog.read(), query, objects[slot].0, &[])?;
        let response = discovery[slot].exchange(&frame)?;
        let (_, fetched) = p::verify_get(
            &response,
            &query,
            domain.catalog.namespace(),
            &objects[slot].0,
            domain.catalog.pin(),
            &Metrics::default(),
        )?;
        need(fetched == ciphertext)?;
        calls += 1;
        // Reusing a genuine journal grant in a correctly framed payload request
        // fails the target credential-domain validator. This is distinct from the
        // same-family READ->SELECT operation/right denial above.
        let mut cross = frame.to_vec();
        cross[14..14 + p::CAP_LEN].copy_from_slice(&domain.credentials.read.bytes()[..p::CAP_LEN]);
        let response = discovery[slot].exchange(&cross)?;
        need(matches!(
            p::verify_get(
                &response,
                &query,
                domain.catalog.namespace(),
                &objects[slot].0,
                domain.catalog.pin(),
                &Metrics::default()
            ),
            Err(Error::Denied)
        ))?;
        refusals += 1;
        let response = discovery[slot].exchange(&frame)?;
        let (_, unchanged) = p::verify_get(
            &response,
            &query,
            domain.catalog.namespace(),
            &objects[slot].0,
            domain.catalog.pin(),
            &Metrics::default(),
        )?;
        need(unchanged == ciphertext)?;
        let mut cross = m::request(
            m::DISCOVER,
            &fixture.credentials[slot].discovery,
            query,
            &[],
        )?
        .to_vec();
        cross[14..14 + m::CAP_LEN].copy_from_slice(&domain.credentials.read.bytes()[..m::CAP_LEN]);
        let response = discovery[slot].exchange(&cross)?;
        need(matches!(
            m::response_body(&response, m::DISCOVER, &query),
            Err(Error::Denied)
        ))?;
        refusals += 1;
        let query = l::random()?;
        let frame = p::request(1, domain.catalog.read(), query, l::random()?, ciphertext)?;
        let response = discovery[slot].exchange(&frame)?;
        need(matches!(
            p::verify_put(
                &response,
                domain.catalog.read(),
                &query,
                &[0; 32],
                ciphertext,
                domain.catalog.pin(),
                &Metrics::default()
            ),
            Err(Error::Denied)
        ))?;
        calls += 1;
        refusals += 1;
        // A genuine DISCOVERY capability parses at the service then refuses a
        // maintenance operation; authenticated maintenance controls succeed below.
        let mut body = Vec::new();
        let encoded = old.encode().map_err(|_| Error::Invalid)?;
        body.extend((encoded.len() as u32).to_be_bytes());
        body.extend(encoded);
        need(matches!(
            discovery[slot].call(m::ACTIVATE, &body),
            Err(Error::Denied)
        ))?;
        calls += 1;
        refusals += 1;
        maintenance[slot].activate(old)?;
        calls += 1;
        let mut changed = old.clone();
        changed.enrollment.initial_native.head[0] ^= 1;
        need(matches!(
            maintenance[slot].activate(&changed),
            Err(Error::Denied)
        ))?;
        refusals += 1;
        maintenance[slot].activate(old)?;
        if active {
            use pndr_mailbox::publication;
            let history = old.epochs[0].history.last().ok_or(Error::Invalid)?;
            let statement = publication::wire::Statement::parse(&history.statement)
                .map_err(|_| Error::Invalid)?;
            need(statement.kind == publication::wire::FENCE)?;
            let mut body = Vec::new();
            for bytes in [
                history.statement.as_slice(),
                if slot == 0 {
                    &[]
                } else {
                    history.records.first().ok_or(Error::Invalid)?.as_slice()
                },
            ] {
                body.extend((bytes.len() as u32).to_be_bytes());
                body.extend(bytes);
            }
            let query = l::random()?;
            let control = publication::request(
                publication::PREPARE,
                &domain.credentials.recovery,
                query,
                &body,
            )?;
            let mut cross = control.to_vec();
            cross[14..14 + j::CAP_LEN12].fill(0);
            cross[14..14 + m::CAP_LEN]
                .copy_from_slice(fixture.credentials[slot].maintenance.bytes());
            let response = discovery[slot].exchange(&cross)?;
            need(matches!(
                publication::response_body(&response, publication::PREPARE, &query),
                Err(Error::Denied)
            ))?;
            refusals += 1;
            // Exact full original owner FENCE retry is the authorized target-family
            // positive, with its real statement and peer signature, not a dummy body.
            let response = discovery[slot].exchange(&control)?;
            let record = publication::response_body(&response, publication::PREPARE, &query)?;
            publication::wire::Record::parse(record, &statement_pair(fixture)?)
                .map_err(|_| Error::Denied)?;
        }
    }
    let mut trust = directory(d::DirectoryTrust::new(
        fixture.enrollment.network,
        fixture.enrollment.directory_key,
    ))?;
    let directory = directory(trust.verify(&fixture.proof.directory, 101))?;
    let maximum = m::finite_import_maximum();
    let outcome = client::replace(
        &fixture.enrollment,
        directory,
        old,
        1,
        &maintenance,
        maximum,
        &requirements(),
        101,
        l::random()?,
        |stage, intent, reservation| {
            if stage == client::Progress::Reserved {
                let mut bytes = b"PNDRS13-RETAINED-INTENT\x01".to_vec();
                let raw = intent.encode().map_err(|_| Error::Invalid)?;
                bytes.extend((raw.len() as u32).to_be_bytes());
                bytes.extend(raw);
                bytes.extend(reservation.bytes());
                write(&work.join("role-transition"), &bytes)?;
            }
            Ok(())
        },
    )?;
    need(
        outcome.selected_slot == 2
            && outcome
                .package
                .inventory
                .items
                .iter()
                .any(|entry| entry.kind == m::wire::OBJECT),
    )?;
    let transition = outcome.proof.epochs[0]
        .transition
        .as_ref()
        .ok_or(Error::Invalid)?;
    need(
        transition.records[2] != transition.records[3]
            && transition.records[3] != transition.records[4],
    )?;
    let _ = calls;
    Ok((
        client::exchange_count()
            .checked_sub(exchanges_before)
            .ok_or(Error::Invalid)?,
        refusals,
    ))
}
fn statement_pair(fixture: &bootstrap::Fixture) -> Result<pndr_mailbox::publication::wire::Pair> {
    m::wire::Arrangement::genesis(&fixture.enrollment)
        .and_then(|a| a.pair(&fixture.enrollment))
        .map_err(|_| Error::Invalid)
}
fn checked<T>(value: m::wire::Result<T>) -> Result<T> {
    value.map_err(|_| Error::Denied)
}
fn maximum() -> m::wire::Counts {
    m::finite_import_maximum()
}
fn scoped_intent(enrollment: &m::wire::Enrollment) -> Result<m::wire::MigrationIntent> {
    let old = checked(m::wire::Arrangement::genesis(enrollment))?;
    Ok(m::wire::MigrationIntent {
        enrollment: checked(enrollment.identity())?,
        request: l::random()?,
        old: old.clone(),
        new: checked(old.successor(enrollment, [1, 2]))?,
        survivor: 1,
        target: 2,
        retention_until: enrollment.retention_until,
    })
}
fn report(layer: &'static str, before: u64, refusals: u64) -> Observation {
    Observation {
        scope: "I",
        status: "PASS",
        refusal_layer: layer,
        positive_controls: Some(1),
        intended_refusals: Some(refusals),
        service_calls: client::exchange_count().checked_sub(before),
        child_interruptions: Some(0),
        native_mutations: Some(0),
        native_reopens: Some(0),
    }
}
fn maintenance_scope(runtime: &mut Runtime) -> Result<Observation> {
    let before = client::exchange_count();
    let old = runtime.current_proof()?;
    let clients = runtime.maintenance_clients();
    let discovery = runtime.discovery_clients();
    let initial = m::Audit13::parse(&discovery[2].call(m::AUDIT, &[])?)?;
    // Each foreign proposal remains canonically encoded, uses authentic same-node
    // maintenance authentication, and differs only at the named enrollment scope.
    for mutation in 0..3 {
        let mut foreign = runtime.fixture.enrollment.clone();
        match mutation {
            0 => foreign.original[128] ^= 1,
            1 => foreign.namespaces[1][0] ^= 1,
            _ => {
                let key = fresh_key()?;
                foreign.domains[2].key = key.verifying_key().to_bytes();
                foreign.domains[2].service = d::service_id(&foreign.domains[2].key);
            }
        }
        let intent = scoped_intent(&foreign)?;
        let mut proposal = old.clone();
        proposal.enrollment = foreign;
        need(matches!(
            clients[2].reserve(&intent, maximum(), &proposal),
            Err(Error::Denied)
        ))?;
        need(m::Audit13::parse(&discovery[2].call(m::AUDIT, &[])?)? == initial)?;
    }
    let intent = scoped_intent(&runtime.fixture.enrollment)?;
    let reservation = clients[2].reserve(&intent, maximum(), &old)?;
    let package = clients[1].freeze(&intent, &reservation, &old)?;
    clients[2].install(&package)?;
    let (index, entry) = package
        .inventory
        .items
        .iter()
        .enumerate()
        .find(|(_, entry)| entry.kind == m::wire::OBJECT)
        .ok_or(Error::Invalid)?;
    let id = checked(intent.identity())?;
    let mut body = id.to_vec();
    body.extend((index as u64).to_be_bytes());
    let raw = clients[1].call_with_query(m::EXPORT_PAGE, m::wire::digest(&body), &body)?;
    let mut cursor = Cursor { raw: &raw, at: 0 };
    need(cursor.take(1)? == [m::wire::OBJECT] && cursor.take(32)? == entry.key)?;
    let ciphertext = cursor.blob(65536)?.to_vec();
    cursor.end()?;
    let mut changed = ciphertext.clone();
    need(!changed.is_empty())?;
    changed[0] ^= 1;
    let mut body = id.to_vec();
    body.extend(entry.key);
    body.extend((changed.len() as u32).to_be_bytes());
    body.extend(changed);
    need(matches!(
        clients[2].call_with_query(m::IMPORT_OBJECT, m::wire::digest(&body), &body),
        Err(Error::ImmutableConflict)
    ))?;
    // Exact original ciphertext under the same immutable intent remains usable.
    clients[1].copy_entry(&clients[2], &package, index)?;
    let outcome = client::complete(
        &runtime.fixture.enrollment,
        &old,
        &clients,
        &intent,
        &reservation,
        &mut |_, _, _| Ok(()),
    )?;
    need(outcome.selected_slot == 2)?;
    Ok(report("node.maintenance_scope", before, 4))
}
fn offline(runtime: &mut Runtime) -> Result<Observation> {
    let before = client::exchange_count();
    let old = runtime.current_proof()?;
    let endpoint = runtime.coordinator.endpoint().to_owned();
    runtime.coordinator.stop(false)?;
    need(std::os::unix::net::UnixStream::connect(&endpoint).is_err())?;
    let clients = runtime.maintenance_clients();
    let mut trust = directory(d::DirectoryTrust::new(
        runtime.fixture.enrollment.network,
        runtime.fixture.enrollment.directory_key,
    ))?;
    let verified = directory(trust.verify(&old.directory, 101))?;
    // Only scoped maintenance grants plus public authenticated lineage enter this
    // ordinary copy worker. No owner/journal recovery grant or callback is used.
    let outcome = client::replace(
        &runtime.fixture.enrollment,
        verified,
        &old,
        1,
        &clients,
        maximum(),
        &requirements(),
        101,
        l::random()?,
        |_, _, _| Ok(()),
    )?;
    need(
        outcome
            .package
            .inventory
            .items
            .iter()
            .any(|entry| entry.kind == m::wire::OBJECT)
            && outcome
                .package
                .inventory
                .items
                .iter()
                .any(|entry| entry.kind == m::wire::PUBLICATION),
    )?;
    super::copy_cases::readback(runtime, &outcome)?;
    Ok(report("node.maintenance_without_owner_callback", before, 0))
}
pub fn run(schedule: &str, runtime: &mut Runtime) -> Result<Observation> {
    match schedule {
        "T02.least_authority/main" => {
            let old = runtime.current_proof()?;
            let before = client::exchange_count();
            let (_, refusals) = least_authority(&runtime.fixture, &runtime.work, &old, true)?;
            Ok(report("node.role_dispatch", before, refusals))
        }
        "T02.maintenance_scope/main" => maintenance_scope(runtime),
        "T02.offline_recipient/main" => offline(runtime),
        _ => Err(Error::Invalid),
    }
}
