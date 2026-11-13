//! Device handoff uses the existing signed provider decision and writer grants.
use super::*;
use w::device_fence::DeviceFenceRequest;

const ACTIVE: &str = "active-device-fence";
const DIRECTORY_PREFIX: &str = "device-fence-";

pub(super) fn root(driver: &Driver) -> Option<PathBuf> {
    l::current_local_root(&driver.sender.work).filter(|root| {
        (l::is_wallet_s08_root(root) || l::is_wallet_w06_s09_root(root))
            && driver.sender.work == root.join("p/send")
    })
}

pub(super) fn check_admission(driver: &Driver, operation: u8) -> Result<()> {
    let pending = present(&driver.sender.work.join(ACTIVE))?;
    if matches!(operation, 33 | 36)
        && root(driver).is_some_and(|root| l::is_wallet_w06_s09_root(&root))
    {
        // Initial explicit original-account recovery remains owned by s26.
        // Once ANY device operation exists, including a completed/uncertain
        // original, this route cannot rebind or take over the shared writer.
        return check_initial_recovery_lane(&driver.sender.work, pending);
    }
    check_operation(operation, pending)
}

fn check_initial_recovery_lane(work: &Path, pending: bool) -> Result<()> {
    if pending {
        return Err(Error::Busy);
    }
    pndr_mailbox::private_root(work)?;
    let mut count = 0usize;
    for entry in std::fs::read_dir(work).map_err(|_| Error::StorageUnavailable)? {
        count = count.checked_add(1).ok_or(Error::Busy)?;
        // The existing publication/operation bounds own this finite inventory.
        l::need(count <= 4 * w::S28Local::MAX_PUBLICATIONS + 256)?;
        let entry = entry.map_err(|_| Error::StorageUnavailable)?;
        let name = entry.file_name().into_string().map_err(|_| Error::Denied)?;
        if name.starts_with(DIRECTORY_PREFIX) {
            return Err(Error::Busy);
        }
    }
    Ok(())
}

fn check_operation(operation: u8, pending: bool) -> Result<()> {
    l::need(matches!(
        operation,
        1 | 2 | 3 | 4 | 17 | 18 | 21 | 23 | 24 | 32 | 34 | 35 | 37 | 44 | 45 | 46
    ))?;
    if pending && !matches!(operation, 1 | 2) {
        return Err(Error::Busy);
    }
    Ok(())
}

fn present(path: &Path) -> Result<bool> {
    path.try_exists().map_err(|_| Error::StorageUnavailable)
}

pub(super) fn key(root: &Path) -> Result<p::Id> {
    use std::os::unix::fs::MetadataExt;

    l::need(l::is_wallet_s08_root(root) || l::is_wallet_w06_s09_root(root))?;
    wallet_s01b::admission(root)?;
    let directory = root.join("native");
    pndr_mailbox::private_root(&directory)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(directory.join(if l::is_wallet_w06_s09_root(root) {
            "s09-dispatch-key"
        } else {
            "s08-dispatch-key"
        }))
        .map_err(|_| Error::Denied)?;
    let metadata = file.metadata().map_err(|_| Error::Denied)?;
    l::need(
        metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o7777 == 0o400
            && metadata.nlink() == 1
            && metadata.len() == 32,
    )?;
    let mut key = [0; 32];
    file.read_exact(&mut key).map_err(|_| Error::Denied)?;
    l::need(file.read(&mut [0]).map_err(|_| Error::Denied)? == 0 && key != [0; 32])?;
    Ok(key)
}

fn operation_directory(c: &Coordinator, request: &DeviceFenceRequest) -> PathBuf {
    c.work
        .join(format!("{DIRECTORY_PREFIX}{}", hex_id(&request.operation)))
}

fn read_transaction(c: &Coordinator, path: &Path) -> Result<v::Transaction> {
    v::Transaction::parse(&l::read(path, c.pair.capacity.max_body())?, &c.pair)
}

fn read_request(c: &Coordinator, directory: &Path, key: p::Id) -> Result<DeviceFenceRequest> {
    let signed = l::read(&directory.join("request"), DeviceFenceRequest::SIGNED_BYTES)?;
    let request = checked(DeviceFenceRequest::authenticate(&signed, key))?;
    l::need(directory == operation_directory(c, &request))?;
    Ok(request)
}

fn epoch(statement: &w::Statement) -> Result<(u64, p::Id)> {
    if statement.kind == w::FENCE {
        Ok((
            statement.generation.checked_add(1).ok_or(Error::Invalid)?,
            statement.next_session,
        ))
    } else {
        Ok((statement.generation, statement.session))
    }
}

/// Every domain independently attests the same ready publication under a
/// fresh challenge. Its signed suffix must extend the actual certificate cut.
fn check_current(c: &Coordinator, proof: &w::Committed) -> Result<()> {
    check_current_from(c, proof, proof)
}

fn check_current_from(
    c: &Coordinator,
    proof: &w::Committed,
    ancestor: &w::Committed,
) -> Result<()> {
    let statement = proof.statement();
    let (generation, session) = epoch(statement)?;
    let publication = checked(statement.identity())?;
    for domain in 0..2 {
        let ordinal = if domain == 0 { 4 } else { 3 };
        let base = &ancestor.records()[ordinal];
        let target = proof.records()[ordinal].identity();
        let (mut revision, mut cut) = (base.fields().revision, base.identity());
        let mut joined = cut == target;
        let challenge = l::random()?;
        let response = c.call(
            domain,
            v::OBSERVE,
            &c.services[domain].read,
            challenge,
            &v::observe_body(revision, cut),
        )?;
        let observation = v::Observation::parse(&response, &c.pair)?;
        let snapshot = checked(w::Snapshot::verify(
            &observation.snapshot,
            &c.pair,
            challenge,
            domain as u8,
        ))?;
        for record in observation.records {
            let fields = record.fields();
            l::need(
                fields.domain == domain as u8
                    && revision.checked_add(1) == Some(fields.revision)
                    && cut == fields.previous,
            )?;
            revision = fields.revision;
            cut = record.identity();
            joined |= cut == target;
        }
        let fields = snapshot.fields();
        l::need(joined && fields.revision == revision && fields.cut == cut)?;
        if (
            fields.generation,
            fields.session,
            fields.head,
            fields.publication,
        ) != (generation, session, statement.native.head, publication)
        {
            return Err(Error::Stale);
        }
        if !fields.ready || fields.pending != [0; 32] {
            return Err(Error::Busy);
        }
    }
    Ok(())
}

fn prepare(
    driver: &Driver,
    directory: &Path,
    previous: &w::Committed,
    request: &DeviceFenceRequest,
) -> Result<w::Statement> {
    let c = &driver.sender;
    let prior = previous.statement();
    let path = directory.join("intent");
    let intent = if present(&path)? {
        checked(c.parse_intent(&l::read(&path, c.pair.capacity.max_statement())?))?
    } else {
        let mut native = prior.native.clone();
        native.parent = native.head;
        let mut expected = [[0; 112]; 2];
        let mut closure = prior.closure.clone();
        for (i, service) in c.services.iter().enumerate() {
            let query = l::random()?;
            let response = l::exchange(
                &service.endpoint,
                &j::request(j::OBSERVE, &service.read, query, &[])?,
                j::MAX_WIRE,
            )?;
            let raw = j::response_body(&response, j::OBSERVE, &query)?;
            let observed = j::Observation::verify(raw, &service.enrollment, &query, None, &c.m)?;
            let position = observed.expected();
            // The signed P3 journal remains at its original enrollment. The
            // separate PNDR publication epoch advances and is checked by OBSERVE.
            l::need(position == service.enrollment.initial(&c.m))?;
            let mut encoded = Vec::with_capacity(112);
            encoded.extend(position.revision.to_be_bytes());
            encoded.extend(position.cut);
            encoded.extend(position.selected);
            encoded.extend(position.generation.to_be_bytes());
            encoded.extend(position.session);
            expected[i] = encoded.try_into().map_err(|_| Error::Invalid)?;
            let (grant, set, _) = c.proposed_set(
                directory,
                i,
                0,
                2,
                vec![control_bytes(c.pair.capacity) as u32],
            )?;
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&grant);
            reference[32..].copy_from_slice(&set);
            closure[i].sets.push(reference);
        }
        let intent = checked(w::Intent::new(w::Statement {
            capacity: c.pair.capacity,
            pair: request.pair,
            request: checked(request.commitment())?,
            kind: w::FENCE,
            generation: request.generation,
            session: request.session,
            native,
            intents: [[0; 140]; 2],
            closure,
            expected,
            next_session: request.next_session,
            next_grants: request.next_grants,
        }))?;
        c.stable(&path, &checked(intent.encode())?)?;
        intent
    };
    checked(request.check_statement(intent.template()))?;
    driver.prepare_native_control(directory, &checked(intent.encode())?)?;
    let control = l::read(
        &directory.join("control"),
        control_bytes(c.pair.capacity) as usize,
    )?;
    let mut associations = [[0; 140]; 2];
    for (i, association) in associations.iter_mut().enumerate() {
        *association =
            encode_association(&driver.planned_native_member(directory, i, 0, 2, &control)?);
    }
    let statement = checked(intent.finish(associations))?;
    c.stable(&directory.join("statement"), &checked(statement.encode())?)?;
    Ok(statement)
}

fn retain_both(c: &Coordinator, tx: &v::Transaction) -> Result<()> {
    let id = checked(tx.statement.identity())?;
    let raw = tx.encode()?;
    c.call(1, v::RETAIN_TERMINAL, &c.services[1].recovery, id, &raw)?;
    let peer = c.get(1, id)?;
    certificate(&c.pair, &peer)?;
    l::need(peer.encode()? == raw)
}

fn reconcile(
    driver: &Driver,
    directory: &Path,
    previous: &w::Committed,
    request: &DeviceFenceRequest,
    reconcile_only: bool,
) -> Result<v::Transaction> {
    let c = &driver.sender;
    let path = directory.join("statement");
    let staged = present(&path)?;
    let statement = if staged {
        checked(c.parse_statement(&l::read(&path, c.pair.capacity.max_statement())?))?
    } else {
        l::need(!reconcile_only)?;
        check_current(c, previous)?;
        prepare(driver, directory, previous, request)?
    };
    checked(request.check_candidate(previous, &statement))?;
    let id = checked(statement.identity())?;
    match (c.get(0, id), c.get(1, id)) {
        (Ok(a), peer) => {
            l::need(a.statement == statement)?;
            match peer {
                Ok(b) => l::need(b.statement == statement)?,
                Err(Error::MissingObject) => (),
                Err(error) => return Err(error),
            }
        }
        (Err(Error::MissingObject), Err(Error::MissingObject)) => {
            l::need(!reconcile_only)?;
            check_current(c, previous)?;
            // Freeze the complete statement and exact ciphertext associations
            // before allocating the control objects or reserving protection.
            if staged {
                let rebuilt = prepare(driver, directory, previous, request)?;
                l::need(rebuilt == statement)?;
            }
            let control = l::read(
                &directory.join("control"),
                control_bytes(c.pair.capacity) as usize,
            )?;
            for domain in 0..2 {
                let association = c.deposit(directory, domain, 0, 2, &control)?;
                l::need(encode_association(&association) == statement.intents[domain])?;
                let reference = c.protect(directory, domain, 0, 2, &[association])?;
                l::need(statement.closure[domain].sets.last() == Some(&reference))?;
            }
            check_current(c, previous)?;
        }
        (Err(Error::MissingObject), Ok(_)) => return Err(Error::IntegrityFailure),
        (Err(Error::MissingObject), Err(error)) | (Err(error), _) => return Err(error),
    }
    c.reconcile(&statement, false)
}

pub(super) fn handle(
    driver: &mut Driver,
    root: &Path,
    raw: &[u8],
    reconcile_only: bool,
) -> Result<Vec<u8>> {
    l::need(
        driver.sender.pair.capacity == w::Capacity::DposI5LocalV1
            && driver.replacement.is_none()
            && driver.startup_pending.is_none()
            && driver.active_route.is_none()
            && driver.delivery_command.is_none(),
    )?;
    let key = key(root)?;
    let request = checked(DeviceFenceRequest::authenticate(raw, key))?;
    let c = &driver.sender;
    l::need(request.pair == checked(c.pair.identity())?)?;
    let directory = operation_directory(c, &request);
    let active = c.work.join(ACTIVE);
    let already_active = present(&active)?;
    if already_active {
        l::need(l::read(&active, DeviceFenceRequest::SIGNED_BYTES)?.as_slice() == raw)?;
    }
    let committed_path = directory.join("committed");
    if !already_active && present(&committed_path)? {
        let retained = read_request(c, &directory, key)?;
        l::need(retained == request)?;
        let previous = read_transaction(c, &directory.join("predecessor"))?;
        let completed = read_transaction(c, &committed_path)?;
        let proof = certificate(&c.pair, &completed)?;
        checked(request.check_transition(&certificate(&c.pair, &previous)?, &proof))?;
        check_current(c, &proof)?;
        return completed.encode();
    }
    if !already_active {
        l::need(!reconcile_only)?;
        s19::require_no_pending_publication(driver)?;
        let predecessor = c.current()?;
        let proof = certificate(&c.pair, &predecessor)?;
        checked(request.check_predecessor(&proof))?;
        check_current(c, &proof)?;
        for service in &c.services {
            let writer = service.writer.as_ref().ok_or(Error::Denied)?.fields();
            l::need((writer.generation, writer.session) == (request.generation, request.session))?;
        }
        s26::directory(&directory)?;
        c.stable(&directory.join("request"), raw)?;
        c.stable(&directory.join("predecessor"), &predecessor.encode()?)?;
        c.stable(&active, raw)?;
    }
    l::need(read_request(c, &directory, key)? == request)?;
    let previous = read_transaction(c, &directory.join("predecessor"))?;
    let before = certificate(&c.pair, &previous)?;
    checked(request.check_predecessor(&before))?;
    let transaction = if present(&committed_path)? {
        read_transaction(c, &committed_path)?
    } else {
        reconcile(driver, &directory, &before, &request, reconcile_only)?
    };
    let proof = certificate(&c.pair, &transaction)?;
    checked(request.check_transition(&before, &proof))?;
    let result = transaction.encode()?;
    c.stable(&committed_path, &result)?;
    retain_both(c, &transaction)?;
    check_current(c, &proof)?;
    driver.sender.install_writer_at(&proof, &directory, true)?;
    s19::discover_current_complete(driver, None)?;
    check_current(&driver.sender, &proof)?;
    l::need(l::read(&active, DeviceFenceRequest::SIGNED_BYTES)?.as_slice() == raw)?;
    std::fs::remove_file(&active).map_err(|_| Error::PersistenceUncertain)?;
    pndr_mailbox::private_root(&driver.sender.work)?
        .sync_all()
        .map_err(|_| Error::PersistenceUncertain)?;
    Ok(result)
}

/// A restarted coordinator permits only the exact original request while
/// an admission is pending. A completed handoff can restore only its already
/// issued successor credentials, verified against freshly challenged state.
pub(super) fn restart(driver: &mut Driver) -> Result<bool> {
    let Some(root) = root(driver) else {
        return Ok(false);
    };
    let key = key(&root)?;
    let c = &driver.sender;
    let active = c.work.join(ACTIVE);
    if present(&active)? {
        let raw = l::read(&active, DeviceFenceRequest::SIGNED_BYTES)?;
        let request = checked(DeviceFenceRequest::authenticate(&raw, key))?;
        let directory = operation_directory(c, &request);
        l::need(read_request(c, &directory, key)? == request)?;
        let before = read_transaction(c, &directory.join("predecessor"))?;
        checked(request.check_predecessor(&certificate(&c.pair, &before)?))?;
        return Ok(true);
    }
    let current = match c.current() {
        Ok(current) => current,
        Err(Error::MissingObject) => return Ok(false),
        Err(error) => return Err(error),
    };
    let current = certificate(&c.pair, &current)?;
    let expected = epoch(current.statement())?;
    let original = &c.services[0].enrollment.lane;
    if expected == (original.writer_generation, original.writer_session) {
        return Ok(false);
    }
    let mut selected = None;
    let mut count = 0;
    for entry in std::fs::read_dir(&c.work).map_err(|_| Error::StorageUnavailable)? {
        let directory = entry.map_err(|_| Error::StorageUnavailable)?.path();
        if !directory
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(DIRECTORY_PREFIX))
        {
            continue;
        }
        count += 1;
        l::need(count <= c.pair.capacity.max_transactions())?;
        let committed = directory.join("committed");
        if !present(&committed)? {
            continue;
        }
        let request = read_request(c, &directory, key)?;
        let before = read_transaction(c, &directory.join("predecessor"))?;
        let fence = read_transaction(c, &committed)?;
        let fence = certificate(&c.pair, &fence)?;
        checked(request.check_transition(&certificate(&c.pair, &before)?, &fence))?;
        if epoch(fence.statement())? == expected {
            l::need(selected.replace((directory, fence)).is_none())?;
        }
    }
    if selected.is_none() && l::is_wallet_w06_s09_root(&root) {
        // Initial original-account recovery belongs to the existing singleton
        // I5 validator. No device selection is invented for it. The caller
        // immediately authenticates that full owning inventory on this route.
        return Ok(false);
    }
    let (directory, fence) = selected.ok_or(Error::Denied)?;
    // When a later PUBLISH is current, the observed suffix still proves
    // ancestry from the exact signed FENCE rather than a matching DATA epoch.
    check_current_from(c, &current, &fence)?;
    driver.sender.install_writer_at(&fence, &directory, false)?;
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_s09_recovery_refuses_every_retained_device_operation_even_after_reply() -> Result<()>
    {
        use std::os::unix::fs::DirBuilderExt;
        let work = std::env::temp_dir().join(format!(
            "cec-s09-initial-recovery-{}-{}",
            std::process::id(),
            hex_id(&l::random()?)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&work)
            .map_err(|_| Error::StorageUnavailable)?;
        let result = (|| {
            check_initial_recovery_lane(&work, false)?;
            assert_eq!(check_initial_recovery_lane(&work, true), Err(Error::Busy));
            for name in [
                format!("device-fence-{}", hex_id(&[1; 32])),
                "device-fence-incomplete".into(),
            ] {
                let path = work.join(name);
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&path)
                    .map_err(|_| Error::StorageUnavailable)?;
                // A completed row and an incomplete row both keep the recovery
                // lane closed even while ACTIVE is absent.
                assert_eq!(check_initial_recovery_lane(&work, false), Err(Error::Busy));
                std::fs::remove_dir(path).map_err(|_| Error::StorageUnavailable)?;
            }
            for operation in [33, 36] {
                assert!(check_operation(operation, false).is_err());
                assert!(check_operation(operation, true).is_err());
            }
            Ok(())
        })();
        let _ = std::fs::remove_dir_all(work);
        result
    }
    #[test]
    fn ordinary_use_admits_own_receive_evidence_and_preserves_handoff_guard() {
        assert_eq!(check_operation(44, false), Ok(()));
        assert_eq!(check_operation(44, true), Err(Error::Busy));
        for operation in [1, 2] {
            assert_eq!(check_operation(operation, true), Ok(()));
        }
        for operation in [33, 36, 40, 41, 42, 43] {
            assert!(check_operation(operation, false).is_err());
            assert!(check_operation(operation, true).is_err());
        }
    }
}
