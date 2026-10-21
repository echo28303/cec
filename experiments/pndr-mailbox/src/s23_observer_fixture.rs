//! Fresh disposable metadata only. No payment/native/owner/wallet operation.
//! Provider startup and Tor retained stop/resume belong to the outer controller.
use super::*;
use pndr_mailbox::{s23_provider_observer as observer, store::Store};

fn admission_call(
    store: &Store,
    metrics: &Metrics,
    op: u8,
    cap: &a::Permission,
    query: p::Id,
    body: &[u8],
) -> Result<Vec<u8>> {
    let frame = a::request(op, cap, query, body)?;
    let header = a::Header10::parse(
        frame.len() - 4,
        &frame[4..4 + a::HEADER],
        &store.pin(),
        metrics,
    )?;
    store.handle10(&header, &frame[4 + a::HEADER..])
}
fn member(
    store: &Store,
    original: &l::Original,
    metrics: &Metrics,
) -> Result<([u8; 140], [u8; 64])> {
    let stage = original
        .permissions
        .iter()
        .find(|cap| cap.fields().right == 1 && cap.fields().grant == original.puts[0].grant().id)
        .ok_or(Error::Denied)?;
    let sponsor = original
        .permissions
        .iter()
        .find(|cap| cap.fields().right == 2 && cap.fields().stage == stage.fields().grant)
        .ok_or(Error::Denied)?;
    let request = l::random()?;
    let payload = b"CEC S23 disposable provider observer metadata; NO PAYMENT";
    let length = payload.len() as u32;
    let digest = p::hash(payload, metrics);
    let ticket = a::Ticket::verify(
        &admission_call(
            store,
            metrics,
            1,
            stage,
            request,
            &a::reserve_body(request, length, digest, 140),
        )?,
        &original.enrollment.pin,
        &a::TicketFields {
            namespace: original.enrollment.namespace,
            account: original.enrollment.account,
            policy: original.enrollment.policy,
            stage: stage.fields().grant,
            request,
            object: request,
            digest,
            generation: 1,
            length,
            admitted_at: 100,
            expires: 140,
        },
        metrics,
    )?;
    let mut body = ticket.bytes().to_vec();
    body.extend(payload);
    let receipt = p::Receipt::verify(
        &admission_call(store, metrics, 2, stage, request, &body)?,
        &original.enrollment.pin,
        &original.enrollment.namespace,
        &request,
        metrics,
    )?;
    receipt.verify_bytes(payload, metrics)?;
    let association = a::Association::from_receipt(&receipt);
    let query = l::random()?;
    let members = vec![association.clone()];
    let units = a::set_units(&members)?;
    a::Protected::verify(
        &admission_call(
            store,
            metrics,
            3,
            sponsor,
            query,
            &a::protect_body(180, &members)?,
        )?,
        &original.enrollment.pin,
        &a::ProtectedFields {
            namespace: original.enrollment.namespace,
            account: original.enrollment.account,
            policy: original.enrollment.policy,
            original_grant: sponsor.fields().grant,
            original_request: query,
            operation_grant: sponsor.fields().grant,
            operation_request: query,
            previous: [0; 32],
            generation: 1,
            admitted_at: 100,
            recorded_at: 100,
            until: 180,
            charge: a::cost(units, 100, 180)?,
            units,
            step: 0,
            members,
        },
        metrics,
    )?;
    let mut wire = Vec::new();
    association.encode(&mut wire);
    let mut reference = [0; 64];
    reference[..32].copy_from_slice(&sponsor.fields().grant);
    reference[32..].copy_from_slice(&query);
    Ok((wire.try_into().map_err(|_| Error::Invalid)?, reference))
}
pub(super) fn prepare(r: &mut l::Cursor<'_>) -> Result<()> {
    let root = r.path()?;
    let socks = r.path()?;
    let onion = std::str::from_utf8(r.blob(62)?)
        .map_err(|_| Error::Invalid)?
        .to_owned();
    let remaining = u32::from_be_bytes(r.array()?);
    let workorder_sha256 = r.array()?;
    let runtime_sha256 = r.array()?;
    r.end()?;
    let disposable = root.parent().ok_or(Error::Denied)?;
    let name = disposable
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(Error::Denied)?;
    let scoped = disposable.parent() == Some(Path::new(l::PRIVATE_S23))
        && name.len() == 6
        && name.starts_with("c23g")
        && name.as_bytes()[4..].iter().all(u8::is_ascii_digit);
    let expected_socks = disposable.join("t/client/socks");
    l::need(
        scoped
            && root == disposable.join("p")
            && socks == expected_socks
            && remaining > 0
            && remaining <= 1_800_000
            && workorder_sha256 != [0; 32]
            && runtime_sha256 != [0; 32],
    )?;
    g::routes::validate_onion(&onion).map_err(|_| Error::Denied)?;
    pndr_mailbox::private_root(&root)?;
    l::need(
        std::fs::read_dir(&root)
            .map_err(|_| Error::StorageUnavailable)?
            .next()
            .is_none(),
    )?;
    let deadline = Instant::now() + Duration::from_millis(remaining as u64);
    let clock = root.join("clock");
    l::write(&clock, &100u64.to_be_bytes())?;
    for name in ["g0", "g2"] {
        private_dir(&root.join(name))?;
    }
    let network = l::random()?;
    let session = l::random()?;
    let mut seeds = [Zeroizing::new(l::random()?), Zeroizing::new(l::random()?)];
    seeds.sort_by_key(|seed| SigningKey::from_bytes(seed).verifying_key().to_bytes());
    let mut originals = Vec::new();
    for (name, seed) in ["sa", "sb"].into_iter().zip(&seeds) {
        originals.push(l::provision_s18_capacity_domain(
            &root.join(name),
            network,
            session,
            &clock,
            seed,
            false,
            w::Capacity::S18LabV1,
        )?);
    }
    drop(seeds);
    let mut context = [0; 160];
    for part in context.chunks_exact_mut(32) {
        part.copy_from_slice(&l::random()?);
    }
    context[..32].copy_from_slice(&network);
    let metrics = Arc::new(Metrics::default());
    let pair = pair(context, &originals[0], &originals[1], &metrics);
    let pair_id = checked(pair.identity())?;
    let logical = Arc::new(l::LogicalClock(clock.clone()));
    let stores = [
        Store::open_with_clock(&originals[0].root, metrics.clone(), logical.clone())?,
        Store::open_with_clock(&originals[1].root, metrics.clone(), logical.clone())?,
    ];
    for domain in 0..2 {
        stores[domain].enroll_publication(&pair, domain as u8, [0; 32])?;
    }
    let prepared = [
        member(&stores[0], &originals[0], &metrics)?,
        member(&stores[1], &originals[1], &metrics)?,
    ];
    let statement = w::Statement {
        capacity: pair.capacity,
        pair: pair_id,
        request: l::random()?,
        kind: w::PUBLISH,
        generation: 1,
        session,
        native: w::NativeBinding {
            parent: [0; 32],
            head: l::random()?,
            private_manifest: l::random()?,
            public_record: l::random()?,
            command: l::random()?,
            command_kind: 2,
            archive_digest: p::hash(b"NONFINANCIAL-OBSERVER-FIXTURE", &metrics),
            archive_length: 29,
        },
        intents: [prepared[0].0, prepared[1].0],
        closure: std::array::from_fn(|i| w::Closure {
            root: prepared[i].0,
            members: vec![prepared[i].0],
            sets: vec![prepared[i].1],
        }),
        expected: [[0; 112]; 2],
        next_session: [0; 32],
        next_grants: [[0; 32]; 2],
    };
    let a = stores[0].publication_prepare(&originals[0].credentials.writer, &statement, None)?;
    let b =
        stores[1].publication_prepare(&originals[1].credentials.writer, &statement, Some(&a))?;
    let id = checked(statement.identity())?;
    let c = stores[0].publication_decide(&originals[0].credentials.writer, id, Some(&b), true)?;
    let r =
        stores[1].publication_resolve(&originals[1].credentials.recovery, &statement, &a, &c)?;
    let z = stores[0].publication_settle(&originals[0].credentials.recovery, id, &r)?;
    let transaction = v::Transaction {
        statement: statement.clone(),
        records: vec![a, b, c, r, z],
    };
    certificate(&pair, &transaction)?;
    // Give both CURRENT reads the same complete signed shared certificate.
    stores[1].publication_retain_terminal(&originals[1].credentials.recovery, &transaction)?;
    drop(stores);
    let issuer = SigningKey::from_bytes(&Zeroizing::new(l::random()?));
    let binding = g::routes::Binding::new(
        network,
        l::random()?,
        l::random()?,
        issuer.verifying_key().to_bytes(),
    )
    .map_err(|_| Error::Denied)?;
    let operations = [v::OBSERVE, v::CURRENT]
        .into_iter()
        .map(|op| g::operation_id(g::FAMILY_PUBLICATION, op).ok_or(Error::Invalid))
        .collect::<Result<Vec<_>>>()?;
    let routes = (0..2)
        .map(|domain| {
            g::routes::Route::new(
                g::routes::RouteRole::Provider,
                pair.domains[domain].key,
                b::PROVIDER_ALIASES[domain * 2].to_owned(),
                onion.clone(),
                81 + domain as u16 * 2,
                operations.clone(),
            )
            .map_err(|_| Error::Denied)
        })
        .collect::<Result<Vec<_>>>()?;
    let wall = time()?;
    let expires = wall.checked_add(3600).ok_or(Error::Invalid)?;
    let manifest = g::routes::Manifest::new(binding.clone(), 1, [0; 32], wall, expires, routes)
        .map_err(|_| Error::Denied)?;
    let mut signed = manifest.encode().map_err(|_| Error::Invalid)?;
    signed.extend(
        issuer
            .sign(&g::routes::signature_message(&signed).map_err(|_| Error::Invalid)?)
            .to_bytes(),
    );
    drop(issuer);
    let manifest_digest = g::routes::signed_digest(&signed).map_err(|_| Error::Denied)?;
    let mut domains = Vec::new();
    for domain in 0..2 {
        let slot = domain * 2;
        let config = g::Config {
            policy: g::routes::Policy::PrivateTorV1,
            binding: binding.clone(),
            expected_manifest_digest: manifest_digest,
            manifest: signed.clone(),
            service_key: pair.domains[domain].key,
            alias: b::PROVIDER_ALIASES[slot].to_owned(),
            socks_socket: socks.clone(),
            listen_socket: root.join(format!("g{slot}/m.sock")),
            capacity: pair.capacity,
            handshake_timeout: Duration::from_secs(90),
            request_timeout: Duration::from_secs(90),
            service_timeout: Duration::from_secs(1800),
            max_connections: 4,
        };
        let raw = config.encode().map_err(|_| Error::Denied)?;
        let path = root.join(format!("gateway-{slot}.config"));
        l::write(&path, &raw)?;
        domains.push(observer::DomainInput {
            enrollment: originals[domain].enrollment.clone(),
            read: originals[domain].credentials.read.clone(),
            gateway_config: path,
            gateway_sha256: observer::sha256(&raw),
            endpoint: config.listen_socket,
        });
    }
    let config = observer::Config {
        workorder_sha256,
        runtime_sha256,
        pair,
        generation: 1,
        session,
        allowed_statements: vec![statement],
        floors: [(0, pair_id); 2],
        valid_until_unix: expires,
        retained_authority: None,
        domains: domains.try_into().map_err(|_| Error::Invalid)?,
    };
    observer::write_expected(&config, &root)?;
    let raw = config.encode()?;
    l::write(&root.join("observer.config"), &raw)?;
    l::write(
        &root.join("observer-config.sha256"),
        &observer::sha256(&raw),
    )?;
    l::write(&root.join("fixture-current"), &transaction.encode()?)?;
    let mut provider = super::super::TAG.to_vec();
    provider.push(2);
    for path in [&originals[0].root, &originals[1].root, &clock] {
        path_blob(&mut provider, path)?;
    }
    l::write(&root.join("sender-provider.plan"), &provider)?;
    l::need(Instant::now() < deadline)?;
    l::write(&root.join("fixture-ready"),b"S23_OBSERVER_FIXTURE_READY metadata_only=true sender_namespaces=2 native_roles=0 wallets=0\n")
}
