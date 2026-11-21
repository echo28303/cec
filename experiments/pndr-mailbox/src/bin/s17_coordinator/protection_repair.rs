//! Original recipient copy maintenance. The coordinator routes only a retained
//! association selected by the local operator and owned by the active command.
use super::*;
use ed25519_dalek::{Signer, SigningKey};
use pndr_mailbox::copy_repair as copy;

pub(super) const INSPECT: u8 = 52;
pub(super) const RESTORE: u8 = 53;
#[cfg(feature = "s04-disposable-fixture")]
pub(super) const FIXTURE_LOSS: u8 = 54;

const MAINTAINER: &str = "s04-maintainer-key";

pub(super) fn prepare_maintainer(root: &Path) -> Result<Option<p::Id>> {
    if root != Path::new(pndr_mailbox::pndr_s28_grant::WALLET_W21_W27_S04_ROOT) {
        return Ok(None);
    }
    copy::prepare_sender_cut(root)?;
    let path = root.join(MAINTAINER);
    if !path.try_exists().map_err(|_| Error::StorageUnavailable)? {
        let seed = Zeroizing::new(l::random()?);
        l::write(&path, &*seed)?;
    }
    Ok(Some(maintainer(root)?.verifying_key().to_bytes()))
}

fn maintainer(root: &Path) -> Result<SigningKey> {
    let seed = l::read(&root.join(MAINTAINER), 32)?;
    let seed: &[u8; 32] = seed.as_slice().try_into().map_err(|_| Error::Denied)?;
    if *seed == [0; 32] {
        return Err(Error::Denied);
    }
    Ok(SigningKey::from_bytes(seed))
}

fn root(driver: &Driver) -> Result<PathBuf> {
    let root = PathBuf::from(pndr_mailbox::pndr_s28_grant::WALLET_W21_W27_S04_ROOT);
    l::need(
        driver.sender.work == root.join("p/send")
            && driver.sender.pair.capacity == w::Capacity::S28LocalV1
            && driver.recipient.pair.capacity == w::Capacity::S28LocalV1
            && driver.replacement.is_none()
            && driver.sender.s13.is_none()
            && driver.recipient.admission.is_none()
            && !driver.same_failure_domain
            && driver.domains[0] != driver.domains[1]
            && driver.active_route.is_some_and(|route| route != [0; 32])
            && driver
                .delivery_command
                .is_some_and(|command| command != [0; 32]),
    )?;
    Ok(root)
}

fn select(
    driver: &Driver,
    root: &Path,
    selected: &copy::RepairSelection,
) -> Result<(a::Association, a::Protected)> {
    l::need(
        driver.active_route == Some(selected.route)
            && driver.delivery_command == Some(selected.command),
    )?;
    let index = usize::from(selected.scope);
    let upload = &driver.upload.as_ref().ok_or(Error::Denied)?[index];
    let service = &driver.recipient.services[index / 2];
    let named = if index == 0 {
        "q/ra/m.sock"
    } else {
        "q/rb/m.sock"
    };
    l::need(
        service.endpoint == root.join(named)
            && service.catalog.config_digest() == &selected.local.config_digest,
    )?;
    let member = upload
        .members
        .iter()
        .find(|member| member.object == selected.local.selector.object)
        .ok_or(Error::Denied)?
        .clone();
    let position = upload
        .sets
        .iter()
        .position(|reference| reference == &selected.local.selector.reference)
        .ok_or(Error::Denied)?;
    let (expected, raw) = upload.receipts.get(position).ok_or(Error::Denied)?;
    let protection =
        a::Protected::verify_saved_body(raw, service.catalog.pin(), expected, &driver.recipient.m)?;
    protection.current_at(driver.sender.now()?)?;
    l::need(protection.fields().members.contains(&member))?;
    Ok((member, protection))
}

fn current(driver: &Driver, expected: copy::Current) -> Result<()> {
    let challenge = l::random()?;
    let sender = &driver.sender;
    let pair = checked(sender.pair.identity())?;
    for domain in 0..2 {
        let raw = sender.call(
            domain,
            v::OBSERVE,
            &sender.services[domain].read,
            challenge,
            &v::observe_body(0, pair),
        )?;
        let observation = v::Observation::parse(&raw, &sender.pair)?;
        let snapshot = checked(w::Snapshot::verify(
            &observation.snapshot,
            &sender.pair,
            challenge,
            domain as u8,
        ))?;
        let fields = snapshot.fields();
        l::need(
            fields.ready
                && fields.pending == [0; 32]
                && fields.head == expected.head
                && fields.generation == expected.generation
                && fields.session == expected.session,
        )?;
    }
    Ok(())
}

struct CheckedCopy {
    proof: Vec<u8>,
    available: bool,
    nonce: Option<p::Id>,
}

fn call(
    driver: &Driver,
    selection: &copy::RepairSelection,
    authority: &SigningKey,
    op: u8,
    expected_current: copy::Current,
    challenge: p::Id,
    request_id: p::Id,
    nonce: p::Id,
    bytes: &[u8],
    expected_member: &a::Association,
    expected_protection: &a::Protected,
) -> Result<CheckedCopy> {
    let index = usize::from(selection.scope);
    let service = &driver.recipient.services[index / 2];
    let metrics = &driver.recipient.m;
    let mut body = Zeroizing::new(Vec::with_capacity(copy::REQUEST_LEN + bytes.len()));
    selection.local.selector.encode(&mut body);
    expected_current.encode(&mut body);
    let digest = if bytes.is_empty() {
        [0; 32]
    } else {
        p::hash(bytes, metrics)
    };
    let attestation = copy::authorization_message(
        selection.local,
        op,
        challenge,
        expected_current,
        digest,
        request_id,
        nonce,
    );
    body.extend(authority.sign(&attestation).to_bytes());
    body.extend(request_id);
    body.extend(nonce);
    body.extend_from_slice(bytes);
    let request = a::request(op, &service.stage, challenge, &body)?;
    let raw = l::exchange(&service.endpoint, &request, a::MAX_FRAME + 4)?;
    let raw = a::response_body(&raw, op, &challenge)?;
    let (proof, suffix) = raw
        .split_at_checked(copy::EVIDENCE_LEN)
        .ok_or(Error::Invalid)?;
    let evidence = copy::Evidence::verify(proof, service.catalog.pin(), challenge, metrics)?;
    l::need(
        &evidence.namespace == service.catalog.namespace()
            && &evidence.account == service.catalog.account()
            && &evidence.policy == service.catalog.policy()
            && &evidence.config_digest == service.catalog.config_digest()
            && evidence.reference == selection.local.selector.reference
            && evidence.current == expected_current
            && &evidence.association == expected_member
            && evidence.protection_digest == p::hash(expected_protection.bytes(), metrics)
            && evidence.funded_until == expected_protection.fields().until
            && evidence.checked_at <= driver.sender.now()?,
    )?;
    let nonce = if op == copy::PROBE && !evidence.available && request_id != [0; 32] {
        let nonce: p::Id = suffix.try_into().map_err(|_| Error::Invalid)?;
        l::need(nonce != [0; 32])?;
        Some(nonce)
    } else {
        l::need(suffix.is_empty() && (op == copy::PROBE || evidence.available))?;
        None
    };
    Ok(CheckedCopy {
        proof: proof.to_vec(),
        available: evidence.available,
        nonce,
    })
}

pub(super) fn handle(driver: &mut Driver, operation: u8, body: &[u8]) -> Result<Vec<u8>> {
    let root = root(driver)?;
    #[cfg(feature = "s04-disposable-fixture")]
    if operation == FIXTURE_LOSS {
        return fixture_loss(driver, &root, body);
    }
    let selected = copy::RepairSelection::parse(&l::read(
        &root.join("s04-copy-repair"),
        copy::SELECTION_LEN,
    )?)?;
    let (member, protection) = select(driver, &root, &selected)?;
    let _cut = copy::sender_cut_guard(false)?;
    let authority = maintainer(&root)?;
    let index = usize::from(selected.scope);
    let mut input = l::Cursor::new(body);
    match operation {
        INSPECT => {
            let expected_current = copy::Current::parse(input.take(copy::CURRENT_LEN)?)?;
            let mut challenges = [[0; 32]; 4];
            for challenge in &mut challenges {
                *challenge = input.array()?;
            }
            input.end()?;
            l::need(challenges.iter().enumerate().all(|(i, challenge)| {
                *challenge != [0; 32] && !challenges[..i].contains(challenge)
            }))?;
            current(driver, expected_current)?;
            let checked_copy = call(
                driver,
                &selected,
                &authority,
                copy::PROBE,
                expected_current,
                challenges[index],
                [0; 32],
                [0; 32],
                &[],
                &member,
                &protection,
            )?;
            let mut out = b"PNDRS04OBS\x01".to_vec();
            out.push(selected.scope);
            out.extend(checked_copy.proof);
            if !checked_copy.available {
                let scopes = driver
                    .evidence_scopes()?
                    .into_iter()
                    .filter(|scope| scope.index != index)
                    .collect::<Vec<_>>();
                let healthy = read_evidence_at_scoped(
                    &driver.sender.pair,
                    &scopes,
                    Some(&challenges),
                    None,
                    || driver.sender.now(),
                    &mut EvidenceDiagnostic::new(false),
                    Some(index),
                )?;
                evidence_response_growth(driver.sender.pair.capacity, out.len(), healthy.len())?;
                out.extend(healthy);
            }
            current(driver, expected_current)?;
            Ok(out)
        }
        RESTORE => {
            let index = input.byte()?;
            let selector = copy::Selector::parse(input.take(copy::SELECTOR_LEN)?)?;
            let expected_current = copy::Current::parse(input.take(copy::CURRENT_LEN)?)?;
            let request_id = input.array()?;
            let bytes = input.take(member.length as usize)?;
            input.end()?;
            l::need(
                index == selected.scope
                    && request_id != [0; 32]
                    && selector == selected.local.selector
                    && p::hash(bytes, &driver.recipient.m) == member.digest,
            )?;
            current(driver, expected_current)?;
            let checked_copy = call(
                driver,
                &selected,
                &authority,
                copy::PROBE,
                expected_current,
                l::random()?,
                request_id,
                [0; 32],
                &[],
                &member,
                &protection,
            )?;
            if !checked_copy.available {
                let nonce = checked_copy.nonce.ok_or(Error::Denied)?;
                current(driver, expected_current)?;
                call(
                    driver,
                    &selected,
                    &authority,
                    copy::RESTORE,
                    expected_current,
                    l::random()?,
                    request_id,
                    nonce,
                    bytes,
                    &member,
                    &protection,
                )?;
            }
            current(driver, expected_current)?;
            Ok(b"PNDRS04REPAIR\x01".to_vec())
        }
        _ => Err(Error::Denied),
    }
}

#[cfg(feature = "s04-disposable-fixture")]
pub(super) fn publish_fixture_file(root: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let target = root.join(name);
    if !target.try_exists().map_err(|_| Error::StorageUnavailable)? {
        let staging = root.join(format!("{name}.staging"));
        s26::stable(&staging, bytes)?;
        std::fs::rename(staging, &target).map_err(|_| Error::PersistenceUncertain)?;
        pndr_mailbox::private_root(root)?
            .sync_all()
            .map_err(|_| Error::PersistenceUncertain)?;
    }
    l::need(l::read(&target, bytes.len())?.as_slice() == bytes)
}

#[cfg(feature = "s04-disposable-fixture")]
fn fixture_loss(driver: &Driver, root: &Path, body: &[u8]) -> Result<Vec<u8>> {
    let digest: p::Id = body.try_into().map_err(|_| Error::Invalid)?;
    let upload = &driver.upload.as_ref().ok_or(Error::Denied)?[0];
    let service = &driver.recipient.services[0];
    l::need(service.endpoint == root.join("q/ra/m.sock") && digest != [0; 32])?;
    let mut found = upload.members.iter().filter(|m| m.digest == digest);
    let member = found.next().ok_or(Error::Denied)?;
    l::need(found.next().is_none())?;
    let mut reference = None;
    for (r, (expected, raw)) in upload.sets.iter().zip(&upload.receipts) {
        let protection = a::Protected::verify_saved_body(
            raw,
            service.catalog.pin(),
            expected,
            &driver.recipient.m,
        )?;
        if protection.fields().members.contains(member) {
            l::need(reference.replace(*r).is_none())?;
        }
    }
    let selection = copy::RepairSelection {
        scope: 0,
        route: driver.active_route.ok_or(Error::Denied)?,
        command: driver.delivery_command.ok_or(Error::Denied)?,
        local: copy::LocalSelection {
            config_digest: *service.catalog.config_digest(),
            selector: copy::Selector {
                reference: reference.ok_or(Error::Denied)?,
                object: member.object,
            },
        },
    };
    select(driver, root, &selection)?;
    let request = selection.encode();
    driver
        .sender
        .stable(&root.join("s04-copy-repair"), &request)?;
    let ack = root.join("s04-copy-lost");
    let deadline = Instant::now() + Duration::from_secs(3);
    while !ack.try_exists().map_err(|_| Error::StorageUnavailable)? {
        l::need(Instant::now() < deadline)?;
        std::thread::sleep(Duration::from_millis(20));
    }
    l::need(l::read(&ack, 32)?.as_slice() == p::hash(&request, &driver.recipient.m))?;
    Ok(b"PNDRS04LOSS\x01".to_vec())
}
