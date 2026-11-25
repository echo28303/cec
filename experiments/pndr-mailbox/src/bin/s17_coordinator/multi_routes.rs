//! Multiple independently enrolled delivery routes under one owner writer.
//!
//! Requests select only immutable route identifiers installed before provider
//! startup. Per-command upload journals retain exact associations across retry;
//! an upload acknowledgement or registration never grants release authority.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct RecipientRoute {
    pub(super) recipient: RecipientDelivery,
    uploads: BTreeMap<p::Id, [Upload; 2]>,
}
#[derive(Clone, PartialEq, Eq)]
pub(super) struct AggregateRegistration {
    command: p::Id,
    children: Vec<(p::Id, p::Id)>,
}

fn enabled(driver: &Driver) -> bool {
    (driver.replacement.is_none() || s30::is_nam_replacement(driver))
        && routed_transport(&driver.sender.work, driver.sender.pair.capacity)
}
fn routed_transport(work: &Path, capacity: w::Capacity) -> bool {
    // The authenticated in-process adapter exposes only the scalar operations
    // (45/46 are refused). I5 storage capacity does not select aggregate coverage.
    // Scalar coverage still runs coverage_digest's full fresh evidence checks;
    // a routed caller never falls back when its registration is missing.
    pndr_mailbox::in_process::component_binding().is_none()
        && l::current_local_root(work).is_some_and(|root| {
            l::is_current_local_owner_root(&root) && capacity == current_local::capacity(&root)
        })
}
fn empty() -> Upload {
    Upload {
        members: vec![],
        sets: vec![],
        receipts: vec![],
    }
}
pub(super) fn route_work(sender: &Path, recipient: &Path, root: &Path) -> bool {
    let Some(owner) = sender.parent() else {
        return false;
    };
    if !l::current_owner_names(root)
        .iter()
        .any(|name| owner == root.join(name))
        && !(root == Path::new(l::PRIVATE_NAM_S09) && owner == root.join("recovery/q"))
        || sender != owner.join("send")
    {
        return false;
    }
    let Some(route) = recipient.parent() else {
        return false;
    };
    route.parent() == Some(owner.join("routes").as_path())
        && recipient == route.join("recv")
        && route
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name.len() == 64
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
}

/// This runs before provider DB ownership begins; only scoped delivery
/// credentials, never another owner's writer/recovery authority, are copied.
pub(super) fn initialize<const N: usize>(
    root: &Path,
    receives: &[PathBuf; N],
    changes: &[PathBuf; N],
    mut drivers: [&mut Driver; N],
) -> Result<()> {
    l::need(l::is_current_local_owner_root(root) && N == l::current_owner_names(root).len())?;
    l::need(
        drivers
            .iter()
            .all(|driver| driver.sender.pair.capacity == current_local::capacity(root)),
    )?;
    let peers = drivers
        .each_ref()
        .map(|driver| {
            let own = driver.own_receive.as_ref().ok_or(Error::Denied)?;
            Ok((
                own.pair.clone(),
                [own.services[0].clone(), own.services[1].clone()],
            ))
        })
        .into_iter()
        .collect::<Result<Vec<_>>>()?;
    for (index, driver) in drivers.iter_mut().enumerate() {
        let owner = driver.sender.work.parent().ok_or(Error::Denied)?.to_owned();
        let route_root = owner.join("routes");
        s26::directory(&route_root)?;
        let change = l::read(&changes[index], 65536)?;
        driver.route_sender_key = Some(p::hash(&change, &driver.sender.m));
        if root == Path::new(l::PRIVATE_NAM_S09) {
            stable_private_file(&owner.join("original-change-key-cipher"), &change)?;
        }
        for (peer, (pair, services)) in peers.iter().enumerate() {
            let key = l::read(&receives[peer], 65536)?;
            let locator = p::hash(&key, &driver.sender.m);
            let route_root = route_root.join(hex_id(&locator));
            s26::directory(&route_root)?;
            if root == Path::new(l::PRIVATE_NAM_S09) {
                stable_private_file(&route_root.join("original-receive-key-cipher"), &key)?;
                if pair.original == driver.recipient.pair.original {
                    stable_private_file(&owner.join("original-peer-key-cipher"), &key)?;
                }
                if peer == index {
                    stable_private_file(&owner.join("original-own-key-cipher"), &key)?;
                }
            }
            let work = route_root.join("recv");
            s26::directory(&work)?;
            let recipient = RecipientDelivery::from_recovery(
                pair.clone(),
                services.clone(),
                work,
                driver.sender.clock.clone(),
                true,
            )?;
            let mut enrolled = b"PNDRS17EN\x01".to_vec();
            l::blob(&mut enrolled, &checked(driver.sender.pair.encode())?)?;
            l::blob(&mut enrolled, &checked(recipient.pair.encode())?)?;
            for domain in 0..2 {
                enrollment(
                    &mut enrolled,
                    &recipient.services[domain].catalog,
                    driver.domains[domain],
                )?;
                enrollment(
                    &mut enrolled,
                    &driver.sender.services[domain].catalog,
                    driver.domains[domain],
                )?;
            }
            s26::stable(&route_root.join("enrollment"), &enrolled)?;
            l::need(
                driver
                    .routes
                    .insert(
                        locator,
                        RecipientRoute {
                            recipient,
                            uploads: BTreeMap::new(),
                        },
                    )
                    .is_none(),
            )?;
        }
    }
    Ok(())
}

pub(super) fn initialize_healthy_owner(driver: &mut Driver) -> Result<()> {
    let owner = driver.sender.work.parent().ok_or(Error::Denied)?.to_owned();
    l::need(owner == Path::new(l::PRIVATE_NAM_S09).join("p"))?;
    let change = l::read(&owner.join("original-change-key-cipher"), 65536)?;
    driver.route_sender_key = Some(p::hash(&change, &driver.sender.m));
    for own in [false, true] {
        let source = if own {
            driver.own_receive.as_ref().ok_or(Error::Denied)?
        } else {
            &driver.recipient
        };
        let key = l::read(
            &owner.join(if own {
                "original-own-key-cipher"
            } else {
                "original-peer-key-cipher"
            }),
            65536,
        )?;
        let locator = p::hash(&key, &driver.sender.m);
        let route = owner.join("routes").join(hex_id(&locator));
        l::need(
            l::read(&route.join("original-receive-key-cipher"), 65536)?.as_slice()
                == key.as_slice(),
        )?;
        let mut recipient = RecipientDelivery::from_recovery(
            source.pair.clone(),
            [source.services[0].clone(), source.services[1].clone()],
            route.join("recv"),
            driver.sender.clock.clone(),
            true,
        )?;
        recipient.admission = source.admission.clone();
        driver.routes.insert(
            locator,
            RecipientRoute {
                recipient,
                uploads: BTreeMap::new(),
            },
        );
    }
    Ok(())
}

/// A successor installs only the already selected outgoing receive route.
/// The change key is original-factor material, never an expected-answer input.
pub(super) fn initialize_replacement(driver: &mut Driver) -> Result<()> {
    let owner = driver.sender.work.parent().ok_or(Error::Denied)?;
    l::need(owner == Path::new(l::PRIVATE_NAM_S09).join("recovery/q"))?;
    let (receive, change) = s30::replacement_route_keys(driver)?;
    let locator = p::hash(&receive, &driver.sender.m);
    driver.route_sender_key = Some(p::hash(&change, &driver.sender.m));
    let route_root = owner.join("routes").join(hex_id(&locator));
    s26::directory(&owner.join("routes"))?;
    s26::directory(&route_root)?;
    s26::directory(&route_root.join("recv"))?;
    let mut recipient = RecipientDelivery::from_recovery(
        driver.recipient.pair.clone(),
        [
            driver.recipient.services[0].clone(),
            driver.recipient.services[1].clone(),
        ],
        route_root.join("recv"),
        driver.sender.clock.clone(),
        true,
    )?;
    recipient.admission = driver.recipient.admission.clone();
    driver.routes.insert(
        locator,
        RecipientRoute {
            recipient,
            uploads: BTreeMap::new(),
        },
    );
    Ok(())
}

/// Authenticate the operation's own retained physical associations, plus its
/// pre-enrolled key. Other senders' notes remain outside this projection.
fn selected_upload(
    prefix: &c::VerifiedCatalogPrefix,
    endpoint: &Path,
    enrollment: &c::Enrollment,
    work: &Path,
    command: p::Id,
    key: p::Id,
    domain: usize,
    now: u64,
    native: Option<&Upload>,
) -> Result<Upload> {
    let mut upload = empty();
    let pin = enrollment.pin();
    let keys = prefix
        .objects()
        .iter()
        .filter(|receipt| receipt.fields().digest == key)
        .collect::<Vec<_>>();
    let canonical =
        if l::current_local_root(work).is_some_and(|root| root == Path::new(l::PRIVATE_NAM_S09)) {
            s26::canonical_key_receipt(
                endpoint,
                enrollment,
                prefix,
                key,
                || Ok(now),
                &Metrics::default(),
            )?
        } else {
            l::need(keys.len() == 1)?;
            keys[0].clone()
        };
    upload
        .members
        .push(a::Association::from_receipt(&canonical));
    let folder = work.join("admitted-delivery").join(hex_id(&command));
    if folder.try_exists().map_err(|_| Error::StorageUnavailable)? {
        pndr_mailbox::private_root(&folder)?;
        let mut count = 0usize;
        for leaf in std::fs::read_dir(&folder).map_err(|_| Error::StorageUnavailable)? {
            count += 1;
            l::need(count <= 2048)?;
            let leaf = leaf.map_err(|_| Error::StorageUnavailable)?;
            let name = leaf.file_name().into_string().map_err(|_| Error::Invalid)?;
            if !name.starts_with(&format!("receipt-{domain}-")) {
                continue;
            }
            let raw = l::read(&leaf.path(), p::RECEIPT_LEN)?;
            let selected = prefix
                .objects()
                .iter()
                .find(|receipt| receipt.bytes() == raw.as_slice())
                .ok_or(Error::IntegrityFailure)?;
            let member = a::Association::from_receipt(selected);
            if !upload.members.contains(&member) {
                upload.members.push(member);
            }
        }
    }
    let mut covered = BTreeSet::new();
    for protected in prefix.retained_sets() {
        let fields = protected.fields();
        if fields
            .members
            .iter()
            .all(|member| upload.members.contains(member))
        {
            protected.current_at(now)?;
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&fields.original_grant);
            reference[32..].copy_from_slice(&fields.original_request);
            upload.sets.push(reference);
            upload
                .receipts
                .push((fields.expected_body(pin)?, protected.bytes().to_vec()));
            for member in &fields.members {
                covered.insert(member.object);
            }
        }
    }
    if !covered.contains(&upload.members[0].object)
        && let Some(native) = native
        && retained_member_covered(native, &upload.members[0], enrollment.namespace(), pin, now)?
    {
        // The complete signed set stays in native evidence. Do not copy its
        // history-dependent membership into this command's immutable batches.
        covered.insert(upload.members[0].object);
    }
    // A crash may leave a newly uploaded object before its protection set. It
    // stays in the snapshot and must be completed by the exact upload retry.
    l::need(covered.contains(&upload.members[0].object))?;
    upload
        .members
        .retain(|member| covered.contains(&member.object));
    Ok(upload)
}

fn retained_member_covered(
    upload: &Upload,
    member: &a::Association,
    namespace: &p::Id,
    pin: &p::Pin,
    now: u64,
) -> Result<bool> {
    l::need(upload.sets.len() == upload.receipts.len())?;
    let mut covered = false;
    for (reference, (expected, receipt)) in upload.sets.iter().zip(&upload.receipts) {
        let protected =
            a::Protected::verify_saved_body(receipt, pin, expected, &Metrics::default())?;
        let fields = protected.fields();
        l::need(
            fields.namespace == *namespace
                && reference[..32] == fields.original_grant
                && reference[32..] == fields.original_request
                && fields
                    .members
                    .iter()
                    .all(|member| upload.members.contains(member)),
        )?;
        protected.current_at(now)?;
        covered |= fields.members.contains(member);
    }
    Ok(covered)
}

/// Startup reconstructs native physical associations in the base sender
/// snapshot, while native_upload holds publications made since that startup.
/// Routed delivery replaces the base snapshot only for its own command journal;
/// retain the independently authenticated historical native portion separately.
fn restored_native_upload(
    base: &Upload,
    native: &BTreeSet<(p::Id, u32)>,
    sender_key: Option<(p::Id, u32)>,
    namespace: &p::Id,
    pin: &p::Pin,
    metrics: &Metrics,
    now: u64,
) -> Result<Upload> {
    l::need(base.sets.len() == base.receipts.len())?;
    let mut upload = empty();
    for member in &base.members {
        if native.contains(&(member.digest, member.length)) {
            if let Some(old) = upload
                .members
                .iter()
                .find(|old| old.object == member.object)
            {
                l::need(old == member)?;
            } else {
                upload.members.push(member.clone());
            }
        }
    }
    let mut covered = BTreeSet::new();
    for (reference, (expected, receipt)) in base.sets.iter().zip(&base.receipts) {
        let protected = a::Protected::verify_saved_body(receipt, pin, expected, metrics)?;
        let fields = protected.fields();
        l::need(fields.namespace == *namespace)?;
        l::need(
            reference[..32] == fields.original_grant && reference[32..] == fields.original_request,
        )?;
        if fields
            .members
            .iter()
            .any(|member| native.contains(&(member.digest, member.length)))
            && fields.members.iter().all(|member| {
                upload.members.contains(member)
                    || (sender_key == Some((member.digest, member.length))
                        && base.members.contains(member))
            })
        {
            protected.current_at(now)?;
            // Migration can protect native objects together with the original
            // sender key. Retain that exact enrolled dependency and the whole
            // signed set; unrelated command notes never enter this closure.
            for member in &fields.members {
                if let Some(old) = upload
                    .members
                    .iter()
                    .find(|old| old.object == member.object)
                {
                    l::need(old == member)?;
                } else {
                    upload.members.push(member.clone());
                }
            }
            upload.sets.push(*reference);
            upload.receipts.push((expected.clone(), receipt.clone()));
            covered.extend(fields.members.iter().map(|member| member.object));
        }
    }
    // A signed mixed/uncovered set cannot be truncated to manufacture native
    // coverage. The ordinary evidence reader still authenticates every member.
    l::need(
        upload
            .members
            .iter()
            .all(|member| covered.contains(&member.object)),
    )?;
    Ok(upload)
}

fn routed_native_uploads(driver: &Driver) -> Result<[Upload; 2]> {
    let mut native = driver.native_upload.clone();
    let Some(base) = driver.upload.as_ref() else {
        return Ok(native);
    };
    let identities = driver
        .native_copies
        .iter()
        .map(|(_, bytes)| {
            Ok((
                p::hash(bytes, &driver.sender.m),
                u32::try_from(bytes.len()).map_err(|_| Error::Invalid)?,
            ))
        })
        .collect::<Result<BTreeSet<_>>>()?;
    let now = driver.sender.now()?;
    let sender_key = s30::native_sender_key_dependency(driver)?;
    let restored = [0, 1]
        .map(|domain| {
            restored_native_upload(
                &base[domain * 2 + 1],
                &identities,
                sender_key,
                driver.sender.services[domain].catalog.namespace(),
                driver.sender.services[domain].catalog.pin(),
                &driver.sender.m,
                now,
            )
        })
        .into_iter()
        .collect::<Result<Vec<_>>>()?
        .try_into()
        .map_err(|_| Error::Invalid)?;
    merge_native_uploads(&mut native, &restored)?;
    Ok(native)
}

/// The all-zero transport selector denotes Sender, never a receiving route.
/// It selects only the command's real sender objects plus retained native history.
fn with_sender<T>(
    driver: &mut Driver,
    command: Option<p::Id>,
    action: impl FnOnce(&mut Driver, Option<[c::VerifiedCatalogPrefix; 2]>) -> Result<T>,
) -> Result<T> {
    let native = preflight::at(preflight::Stage::RoutedNativeInventory, || {
        routed_native_uploads(driver)
    })?;
    let mut selected = None;
    let mut catalogs = None;
    if let Some(command) = command {
        l::need(command != [0; 32])?;
        let uploads = if let Some(upload) = driver.route_sender_uploads.remove(&command) {
            upload
        } else {
            let key = driver.route_sender_key.ok_or(Error::Denied)?;
            let prefixes = [driver.sender.catalog(0)?, driver.sender.catalog(1)?];
            let uploads = [0, 1]
                .map(|domain| {
                    selected_upload(
                        &prefixes[domain],
                        &driver.sender.services[domain].endpoint,
                        &driver.sender.services[domain].catalog,
                        &driver.sender.work,
                        command,
                        key,
                        domain,
                        driver.sender.now()?,
                        s30::is_nam_replacement(driver).then_some(&native[domain]),
                    )
                })
                .into_iter()
                .collect::<Result<Vec<_>>>()?
                .try_into()
                .map_err(|_| Error::Invalid)?;
            catalogs = Some(prefixes);
            uploads
        };
        selected = Some([empty(), uploads[0].clone(), empty(), uploads[1].clone()]);
    }
    let previous_native = std::mem::replace(&mut driver.native_upload, native);
    let previous = if command.is_some() {
        std::mem::replace(&mut driver.upload, selected)
    } else {
        None
    };
    driver.active_route = Some([0; 32]);
    driver.delivery_command = command;
    let result = action(driver, catalogs).and_then(|value| {
        s30::retain_live_associations(driver)?;
        Ok(value)
    });
    driver.native_upload = previous_native;
    driver.active_route = None;
    driver.delivery_command = None;
    if let Some(command) = command {
        if let Some(current) = std::mem::replace(&mut driver.upload, previous) {
            driver
                .route_sender_uploads
                .insert(command, [current[1].clone(), current[3].clone()]);
        }
    }
    result
}

fn with_route<T>(
    driver: &mut Driver,
    route_id: p::Id,
    command: Option<p::Id>,
    action: impl FnOnce(&mut Driver) -> Result<T>,
) -> Result<T> {
    l::need(enabled(driver) && driver.active_route.is_none() && driver.delivery_command.is_none())?;
    if route_id == [0; 32] {
        return with_sender(driver, command, |driver, _| action(driver));
    }
    let mut route = driver.routes.remove(&route_id).ok_or(Error::Denied)?;
    let result = (|| {
        let routed_native = preflight::at(preflight::Stage::RoutedNativeInventory, || {
            routed_native_uploads(driver)
        })?;
        let mut selected = None;
        if let Some(command) = command {
            l::need(command != [0; 32])?;
            let mut recipient_upload = route.uploads.remove(&command);
            if recipient_upload.is_none() {
                recipient_upload = Some(
                    [0, 1]
                        .map(|domain| {
                            let prefix = route.recipient.catalog(domain)?;
                            selected_upload(
                                &prefix,
                                &route.recipient.services[domain].endpoint,
                                &route.recipient.services[domain].catalog,
                                &route.recipient.work,
                                command,
                                route_id,
                                domain,
                                driver.sender.now()?,
                                None,
                            )
                        })
                        .into_iter()
                        .collect::<Result<Vec<_>>>()?
                        .try_into()
                        .map_err(|_| Error::Invalid)?,
                );
            }
            let mut sender_upload = driver.route_sender_uploads.remove(&command);
            if sender_upload.is_none() {
                let key = driver.route_sender_key.ok_or(Error::Denied)?;
                sender_upload = Some(
                    [0, 1]
                        .map(|domain| {
                            let prefix = driver.sender.catalog(domain)?;
                            selected_upload(
                                &prefix,
                                &driver.sender.services[domain].endpoint,
                                &driver.sender.services[domain].catalog,
                                &driver.sender.work,
                                command,
                                key,
                                domain,
                                driver.sender.now()?,
                                s30::is_nam_replacement(driver).then_some(&routed_native[domain]),
                            )
                        })
                        .into_iter()
                        .collect::<Result<Vec<_>>>()?
                        .try_into()
                        .map_err(|_| Error::Invalid)?,
                );
            }
            let recipients = recipient_upload.ok_or(Error::Denied)?;
            let senders = sender_upload.ok_or(Error::Denied)?;
            selected = Some([
                recipients[0].clone(),
                senders[0].clone(),
                recipients[1].clone(),
                senders[1].clone(),
            ]);
        }
        // Keep restored native associations out of the command upload journal:
        // its stable protection-batch IDs must not depend on history length.
        std::mem::swap(&mut driver.recipient, &mut route.recipient);
        let previous_native = std::mem::replace(&mut driver.native_upload, routed_native);
        let previous = if command.is_some() {
            std::mem::replace(&mut driver.upload, selected)
        } else {
            None
        };
        driver.active_route = Some(route_id);
        driver.delivery_command = command;
        let result = action(driver).and_then(|value| {
            s30::retain_live_associations(driver)?;
            Ok(value)
        });
        // Supported route actions upload delivery data, read evidence or check
        // funding; none publishes native state. Retain the original global set.
        driver.native_upload = previous_native;
        driver.active_route = None;
        driver.delivery_command = None;
        if let Some(command) = command {
            if let Some(current) = std::mem::replace(&mut driver.upload, previous) {
                route
                    .uploads
                    .insert(command, [current[0].clone(), current[2].clone()]);
                driver
                    .route_sender_uploads
                    .insert(command, [current[1].clone(), current[3].clone()]);
            }
        }
        std::mem::swap(&mut driver.recipient, &mut route.recipient);
        result
    })();
    driver.routes.insert(route_id, route);
    result
}

pub(super) fn handle(driver: &mut Driver, body: &[u8]) -> Result<Vec<u8>> {
    l::need(enabled(driver))?;
    let mut request = l::Cursor::new(body);
    let route = request.array()?;
    let operation = request.byte()?;
    let protection_repair = matches!(operation, protection_repair::INSPECT | protection_repair::RESTORE);
    #[cfg(feature = "s04-disposable-fixture")]
    let protection_repair = protection_repair || operation == protection_repair::FIXTURE_LOSS;
    l::need(matches!(operation, 21 | 34 | 35) || protection_repair)?;
    let command = if matches!(operation, 21 | 34) || protection_repair {
        Some(request.array()?)
    } else {
        None
    };
    let remaining = request.take(
        body.len()
            .checked_sub(33 + if command.is_some() { 32 } else { 0 })
            .ok_or(Error::Invalid)?,
    )?;
    request.end()?;
    if route == [0; 32] && operation == 34 {
        l::need(driver.active_route.is_none() && driver.delivery_command.is_none())?;
        return with_sender(driver, command, |driver, catalogs| {
            l::need(s25_upload_only_allowed(
                driver.sender.pair.capacity,
                driver.recipient.pair.capacity,
                &driver.sender.work,
                &driver.recipient.work,
            ))?;
            driver
                .upload_sender_objects(remaining, catalogs)
                .map(|()| b"PNDRS23UPLOAD\x01".to_vec())
        });
    }
    with_route(driver, route, command, |driver| {
        driver.handle_inner(operation, remaining)
    })
}
fn parse_registration(body: &[u8]) -> Result<(p::Id, AggregateRegistration)> {
    let mut request = l::Cursor::new(body);
    let global = request.array()?;
    let command = request.array()?;
    let count = usize::from(u16::from_be_bytes(request.array()?));
    l::need(global != [0; 32] && command != [0; 32] && (1..=7).contains(&count))?;
    let mut children = Vec::with_capacity(count);
    for _ in 0..count {
        let route = request.array()?;
        let child = request.array()?;
        l::need(
            (route != [0; 32] || count == 1)
                && child != [0; 32]
                && children
                    .last()
                    .is_none_or(|(previous, _)| previous < &route),
        )?;
        children.push((route, child));
    }
    request.end()?;
    Ok((global, AggregateRegistration { command, children }))
}
pub(super) fn register(driver: &mut Driver, body: &[u8]) -> Result<Vec<u8>> {
    l::need(enabled(driver))?;
    let (global, registration) = parse_registration(body)?;
    l::need(
        registration
            .children
            .iter()
            .all(|(route, _)| *route == [0; 32] || driver.routes.contains_key(route)),
    )?;
    if let Some(previous) = driver.aggregate_routes.get(&global) {
        l::need(previous == &registration)?;
    } else {
        // The current selected proof bounds operation outputs; this is only an
        // ephemeral exact-operation lookup, never a durable validation token.
        l::need(driver.aggregate_routes.len() < w::S28Local::MAX_PUBLICATIONS)?;
        driver.aggregate_routes.insert(global, registration);
    }
    Ok(b"PNDRNAMROUTES\x01".to_vec())
}
pub(super) fn coverage(
    driver: &mut Driver,
    global: p::Id,
    command: p::Id,
    until: u64,
) -> Result<p::Id> {
    if !enabled(driver) {
        return driver.coverage_digest(global, command, until);
    }
    let registration = driver
        .aggregate_routes
        .get(&global)
        .cloned()
        .ok_or(Error::Denied)?;
    l::need(registration.command == command)?;
    let mut bytes = b"PNDR-NAM-MULTI-COVERAGE\x01".to_vec();
    bytes.extend(global);
    for (route, child) in registration.children {
        let coverage = with_route(driver, route, Some(registration.command), |driver| {
            driver.coverage_digest(child, registration.command, until)
        })?;
        bytes.extend(route);
        bytes.extend(child);
        bytes.extend(coverage);
    }
    Ok(p::hash(&bytes, &driver.sender.m))
}
pub(super) fn check_command_directories(root: &Path) -> Result<()> {
    let mut count = 0usize;
    for command in std::fs::read_dir(root).map_err(|_| Error::StorageUnavailable)? {
        count += 1;
        l::need(count <= w::S28Local::MAX_PUBLICATIONS)?;
        let command = command.map_err(|_| Error::StorageUnavailable)?;
        let name = command
            .file_name()
            .into_string()
            .map_err(|_| Error::Invalid)?;
        // The ordinary pre-enrolled key may retain root-level files from its
        // original setup. Command records are strictly named private dirs.
        if name.len() == 64
            && name
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            pndr_mailbox::private_root(&command.path())?;
            let mut leaves = 0usize;
            for leaf in std::fs::read_dir(command.path()).map_err(|_| Error::StorageUnavailable)? {
                leaves += 1;
                l::need(leaves <= 2048)?;
                let leaf = leaf.map_err(|_| Error::StorageUnavailable)?;
                let metadata = leaf.metadata().map_err(|_| Error::StorageUnavailable)?;
                l::need(
                    metadata.is_file()
                        && !leaf
                            .file_type()
                            .map_err(|_| Error::StorageUnavailable)?
                            .is_symlink(),
                )?;
            }
        } else {
            l::need(
                command
                    .file_type()
                    .map_err(|_| Error::StorageUnavailable)?
                    .is_file(),
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn in_process_scalar_coverage_does_not_enable_routed_operations() -> Result<()> {
        use pndr_mailbox::{in_process::Component, pndr_in_process::ComponentScope};
        use std::os::unix::fs::DirBuilderExt;
        let routed = Path::new(l::PRIVATE_DPOS_P6).join("p/send");
        assert!(routed_transport(&routed, w::Capacity::DposI5LocalV1));
        assert!(!routed_transport(&routed, w::Capacity::S28LocalV1));
        let parent = std::env::temp_dir().join(format!(
            "cec-scalar-coverage-{}-{}",
            std::process::id(),
            hex_id(&l::random()?)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&parent)
            .unwrap();
        let root = parent.join("component");
        let session = [91; 32];
        let original = [92; 160];
        ComponentScope::create(&root, session, original).unwrap();
        let component = Component::initialized(&root, session, &original)?;
        component.scope(|| {
            let work = root.join("p/send");
            assert!(!routed_transport(&work, w::Capacity::DposI5LocalV1));
            assert!(current_local::original_operation_allowed(&work, 17));
            for op in [45, 46] {
                assert!(!current_local::original_operation_allowed(&work, op));
            }
            assert!(!current_local::original_operation_allowed(&routed, 17));
            Ok(())
        })?;
        drop(component);
        assert!(routed_transport(&routed, w::Capacity::DposI5LocalV1));
        std::fs::remove_dir_all(parent).unwrap();
        Ok(())
    }
    #[test]
    fn aggregate_registration_is_strict_and_route_order_binds() -> Result<()> {
        let body = |routes: &[(p::Id, p::Id)]| {
            let mut bytes = [1; 32].to_vec();
            bytes.extend([2; 32]);
            bytes.extend((routes.len() as u16).to_be_bytes());
            for (route, child) in routes {
                bytes.extend(route);
                bytes.extend(child);
            }
            bytes
        };
        assert!(parse_registration(&body(&[([3; 32], [4; 32]), ([5; 32], [6; 32])])).is_ok());
        assert!(parse_registration(&body(&[])).is_err());
        assert!(parse_registration(&body(&[([0; 32], [4; 32])])).is_ok());
        assert!(parse_registration(&body(&[([0; 32], [4; 32]), ([5; 32], [6; 32])])).is_err());
        assert!(parse_registration(&body(&[([0; 32], [0; 32])])).is_err());
        assert!(parse_registration(&body(&[([3; 32], [4; 32]), ([3; 32], [6; 32])])).is_err());
        assert!(parse_registration(&body(&[([5; 32], [4; 32]), ([3; 32], [6; 32])])).is_err());
        let mut changed = body(&[([3; 32], [4; 32])]);
        changed.push(0);
        assert!(parse_registration(&changed).is_err());
        Ok(())
    }
    #[test]
    fn restarted_sender_routes_preserve_native_history_without_cross_scope_or_duplicates()
    -> Result<()> {
        use ed25519_dalek::{Signer, SigningKey};
        let metrics = Metrics::default();
        let key = SigningKey::from_bytes(&[81; 32]);
        let pin = p::Pin::new([82; 32], key.verifying_key().to_bytes(), &metrics)?;
        let namespace = [83; 32];
        let member = |object: u8, bytes: &[u8]| a::Association {
            object: [object; 32],
            length: bytes.len() as u32,
            digest: p::hash(bytes, &metrics),
            grant: [84; 32],
            generation: 1,
            request: [object; 32],
        };
        let protected = |namespace: p::Id,
                         mut members: Vec<a::Association>,
                         marker: u8|
         -> Result<([u8; 64], (Vec<u8>, Vec<u8>))> {
            members.sort_by_key(|member| member.object);
            let units = a::set_units(&members)?;
            let fields = a::ProtectedFields {
                namespace,
                account: [85; 32],
                policy: [86; 32],
                original_grant: [marker; 32],
                original_request: [marker + 1; 32],
                operation_grant: [marker; 32],
                operation_request: [marker + 1; 32],
                previous: [0; 32],
                generation: 1,
                admitted_at: 100,
                recorded_at: 100,
                until: 1000,
                charge: a::cost(units, 100, 1000)?,
                units,
                step: 0,
                members,
            };
            let expected = fields.expected_body(&pin)?;
            let mut message = b"CEC-PNDR-S10-AUTH\x01".to_vec();
            message.push(3);
            message.extend((expected.len() as u32).to_be_bytes());
            message.extend(&expected);
            let mut receipt = expected.clone();
            receipt.extend(key.sign(&message).to_bytes());
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&fields.original_grant);
            reference[32..].copy_from_slice(&fields.original_request);
            Ok((reference, (expected, receipt)))
        };
        let old = member(1, b"restored native archive");
        let alias = member(2, b"restored native archive");
        let new = member(3, b"native archive since startup");
        let unrelated = member(4, b"another sender command note");
        let current_key = member(5, b"current sender recovery key");
        let current_change = member(6, b"current command change");
        let old_set = protected(namespace, vec![old.clone(), alias.clone()], 90)?;
        let unrelated_set = protected(namespace, vec![unrelated.clone()], 92)?;
        let new_set = protected(namespace, vec![new.clone()], 94)?;
        let base = Upload {
            members: vec![old.clone(), alias.clone(), unrelated.clone()],
            sets: vec![old_set.0, unrelated_set.0],
            receipts: vec![old_set.1.clone(), unrelated_set.1.clone()],
        };
        let native = BTreeSet::from([(old.digest, old.length), (new.digest, new.length)]);
        let restored =
            restored_native_upload(&base, &native, None, &namespace, &pin, &metrics, 110)?;
        l::need(
            restored.members == vec![old.clone(), alias.clone()]
                && restored.sets == vec![old_set.0],
        )?;
        // Existing in-process native associations may overlap the startup view.
        // Merging keeps every physical alias exactly once and both set receipts.
        let current = Upload {
            members: vec![old.clone(), alias.clone(), new.clone()],
            sets: vec![old_set.0, new_set.0],
            receipts: vec![old_set.1.clone(), new_set.1.clone()],
        };
        let mut merged = [current.clone(), current];
        merge_native_uploads(&mut merged, &[restored.clone(), restored])?;
        for upload in &merged {
            l::need(
                upload.members == vec![old.clone(), alias.clone(), new.clone()]
                    && upload.sets == vec![old_set.0, new_set.0],
            )?;
            let evidence = [current_key.clone(), current_change.clone()]
                .into_iter()
                .chain(upload.members.iter().cloned())
                .collect::<Vec<_>>();
            l::need(
                evidence.len() == 5
                    && evidence
                        .iter()
                        .map(|member| member.object)
                        .collect::<BTreeSet<_>>()
                        .len()
                        == 5
                    && !evidence.contains(&unrelated),
            )?;
        }
        // A correctly signed foreign namespace cannot supply sender history.
        let foreign = protected([99; 32], vec![old.clone(), alias.clone()], 96)?;
        let foreign_base = Upload {
            members: vec![old.clone(), alias.clone()],
            sets: vec![foreign.0],
            receipts: vec![foreign.1],
        };
        l::need(
            restored_native_upload(
                &foreign_base,
                &native,
                None,
                &namespace,
                &pin,
                &metrics,
                110,
            )
            .is_err(),
        )?;
        let mut missing = base.clone();
        missing.sets.remove(0);
        missing.receipts.remove(0);
        l::need(
            restored_native_upload(&missing, &native, None, &namespace, &pin, &metrics, 110)
                .is_err(),
        )?;
        // Sender-only routes reuse this exact verifier for the complete real
        // native archive closure: expired or mixed sets cannot supply it.
        l::need(
            restored_native_upload(&base, &native, None, &namespace, &pin, &metrics, 1001).is_err(),
        )?;
        let mixed = protected(namespace, vec![old.clone(), unrelated.clone()], 98)?;
        let mixed_base = Upload {
            members: vec![old.clone(), unrelated.clone()],
            sets: vec![mixed.0],
            receipts: vec![mixed.1],
        };
        l::need(
            restored_native_upload(&mixed_base, &native, None, &namespace, &pin, &metrics, 110)
                .is_err(),
        )?;
        // The imported S30 target groups a complete eight-object set:
        // seven real native objects plus the already-enrolled sender key.
        let imported_native = (10..17u8)
            .map(|object| member(object, &[object]))
            .collect::<Vec<_>>();
        let imported_identities = imported_native
            .iter()
            .map(|member| (member.digest, member.length))
            .collect::<BTreeSet<_>>();
        let mut imported_members = imported_native.clone();
        imported_members.push(current_key.clone());
        let imported_set = protected(namespace, imported_members.clone(), 102)?;
        let imported = Upload {
            members: imported_members.clone(),
            sets: vec![imported_set.0],
            receipts: vec![imported_set.1.clone()],
        };
        let dependency = (current_key.digest, current_key.length);
        let complete = restored_native_upload(
            &imported,
            &imported_identities,
            Some(dependency),
            &namespace,
            &pin,
            &metrics,
            110,
        )?;
        l::need(
            complete.members.len() == 8
                && imported_members
                    .iter()
                    .all(|member| complete.members.contains(member))
                && complete.sets == imported.sets
                && complete.receipts == imported.receipts,
        )?;
        for wrong in [
            None,
            Some(([0; 32], current_key.length)),
            Some((current_key.digest, current_key.length + 1)),
        ] {
            l::need(
                restored_native_upload(
                    &imported,
                    &imported_identities,
                    wrong,
                    &namespace,
                    &pin,
                    &metrics,
                    110,
                )
                .is_err(),
            )?;
        }
        // Command selection can rely on this exact current signed coverage,
        // while keeping all native members out of its stable upload journal.
        l::need(retained_member_covered(
            &complete,
            &current_key,
            &namespace,
            &pin,
            110,
        )?)?;
        l::need(!retained_member_covered(
            &complete, &unrelated, &namespace, &pin, 110,
        )?)?;
        let mut unprotected = complete.clone();
        unprotected.sets.clear();
        unprotected.receipts.clear();
        l::need(!retained_member_covered(
            &unprotected,
            &current_key,
            &namespace,
            &pin,
            110,
        )?)?;
        let mut incomplete = complete.clone();
        incomplete
            .members
            .retain(|member| member != &imported_native[0]);
        l::need(
            retained_member_covered(&incomplete, &current_key, &namespace, &pin, 110).is_err(),
        )?;
        l::need(retained_member_covered(&complete, &current_key, &namespace, &pin, 1001).is_err())?;
        // Evidence merges this full closure with the same command's key and
        // change. Shared physical key membership is counted exactly once.
        let command_set = protected(
            namespace,
            vec![current_key.clone(), current_change.clone()],
            104,
        )?;
        let command = Upload {
            members: vec![current_key.clone(), current_change.clone()],
            sets: vec![command_set.0],
            receipts: vec![command_set.1],
        };
        let mut evidence = [command.clone(), command];
        merge_native_uploads(&mut evidence, &[complete.clone(), complete.clone()])?;
        for upload in &evidence {
            l::need(
                upload.members.len() == 9
                    && upload.sets.len() == 2
                    && upload.receipts.len() == 2
                    && upload
                        .members
                        .iter()
                        .filter(|member| **member == current_key)
                        .count()
                        == 1
                    && !upload.members.contains(&unrelated),
            )?;
        }
        l::need(
            restored_native_upload(
                &imported,
                &imported_identities,
                Some(dependency),
                &namespace,
                &pin,
                &metrics,
                1001,
            )
            .is_err(),
        )?;
        let mut damaged_import = imported.clone();
        let last = damaged_import.receipts[0].1.len() - 1;
        damaged_import.receipts[0].1[last] ^= 1;
        l::need(
            retained_member_covered(&damaged_import, &current_key, &namespace, &pin, 110).is_err(),
        )?;
        l::need(
            restored_native_upload(
                &damaged_import,
                &imported_identities,
                Some(dependency),
                &namespace,
                &pin,
                &metrics,
                110,
            )
            .is_err(),
        )?;
        let mut absent_key = imported.clone();
        absent_key.members.retain(|member| member != &current_key);
        l::need(
            restored_native_upload(
                &absent_key,
                &imported_identities,
                Some(dependency),
                &namespace,
                &pin,
                &metrics,
                110,
            )
            .is_err(),
        )?;
        l::need(
            restored_native_upload(
                &mixed_base,
                &native,
                Some(dependency),
                &namespace,
                &pin,
                &metrics,
                110,
            )
            .is_err(),
        )?;
        let mut corrupt = base.clone();
        *corrupt.receipts[0].1.last_mut().ok_or(Error::Invalid)? ^= 1;
        l::need(
            restored_native_upload(&corrupt, &native, None, &namespace, &pin, &metrics, 110)
                .is_err(),
        )?;
        Ok(())
    }

    #[test]
    fn b04_staged_routes_admit_only_the_two_selected_originals() {
        let root = Path::new(pndr_mailbox::pndr_s28_grant::DPOS_B04_ROOT);
        assert!(staged_route_count_allowed(root, 1));
        assert!(staged_route_count_allowed(root, 2));
        assert!(!staged_route_count_allowed(root, 0));
        assert!(!staged_route_count_allowed(root, 3));
        assert!(!staged_route_count_allowed(&root.join("child"), 2));
        let b06 = Path::new(pndr_mailbox::pndr_s28_grant::DPOS_B06_ROOT);
        assert!(staged_route_count_allowed(b06, 1));
        assert!(!staged_route_count_allowed(b06, 2));
    }

    #[test]
    fn staged_s01b_admits_only_the_original_self_route_count() {
        for root in [
            pndr_mailbox::pndr_s28_grant::WALLET_W04_W05_S01B_ROOT,
            pndr_mailbox::pndr_s28_grant::DPOS_B06_ROOT,
        ]
        .into_iter()
        .chain(pndr_mailbox::pndr_s28_grant::WALLET_W06_W10_S10_ROUTES.map(|r| r.root))
        {
            let root = Path::new(root);
            assert!(staged_route_count_allowed(root, 1));
            for count in [0, 2, 3] {
                assert!(!staged_route_count_allowed(root, count));
            }
            for neighbor in [
                root.join("child"),
                PathBuf::from(format!("{}-other", root.display())),
            ] {
                assert!(!staged_route_count_allowed(&neighbor, 1));
            }
        }
        for legacy in pndr_mailbox::pndr_s28_grant::WALLET_W03_S07_ROOTS
            .iter()
            .chain(pndr_mailbox::pndr_s28_grant::WALLET_W03_S08_ROOTS.iter())
        {
            assert!(staged_route_count_allowed(Path::new(legacy), 1));
            assert!(staged_route_count_allowed(Path::new(legacy), 2));
            assert!(!staged_route_count_allowed(Path::new(legacy), 0));
            assert!(!staged_route_count_allowed(Path::new(legacy), 3));
        }
    }

    #[test]
    fn delivery_route_work_requires_exact_enrolled_owner_root() {
        for root in [l::PRIVATE_NAM_S07, l::PRIVATE_NAM_S08] {
            let root = Path::new(root);
            let sender = root.join("p/send");
            let good = root.join("p/routes").join("ab".repeat(32)).join("recv");
            assert!(route_work(&sender, &good, root));
            assert!(!route_work(&root.join("q/send"), &good, root));
            assert!(!route_work(
                &sender,
                &root.join("p/routes/arbitrary/recv"),
                root
            ));
        }
    }
}

fn staged_route_count_allowed(root: &Path, count: usize) -> bool {
    if l::is_dpos_b04_root(root) {
        return (1..=2).contains(&count);
    }
    if l::is_wallet_s01b_root(root)
        || l::is_dpos_s02_root(root)
        || l::is_wallet_s08_root(root)
        || l::is_dpos_b06_root(root)
        || l::is_wallet_s09_root(root)
        || l::is_wallet_s05b_root(root)
        || l::is_wallet_gui_s11_root(root)
        || l::is_wallet_s07r1_root(root)
        || l::is_wallet_w06_s06_root(root)
        || l::is_wallet_w06_s09_root(root)
        || l::is_wallet_w06_s10_root(root)
        || l::is_wallet_s10_root(root)
    {
        // Stage-1 initialization retains its original self delivery route.
        count == 1
    } else {
        pndr_mailbox::pndr_s28_grant::WALLET_W03_S07_ROOTS
            .iter()
            .chain(pndr_mailbox::pndr_s28_grant::WALLET_W03_S08_ROOTS.iter())
            .any(|p| root == Path::new(p))
            && (1..=2).contains(&count)
    }
}

/// Finite S07 route additions. Only delivery-scoped peer factors are accepted;
/// original self-enrollment and recovery kit remain byte-for-byte immutable.
pub(super) fn initialize_staged(
    driver: &mut Driver,
    change: &[u8],
    peers: &[(RecipientDelivery, Vec<u8>)],
) -> Result<()> {
    let root = l::current_local_root(&driver.sender.work).ok_or(Error::Denied)?;
    l::need(staged_route_count_allowed(&root, peers.len()))?;
    if l::is_wallet_s01b_root(&root)
        || l::is_dpos_s02_root(&root)
        || l::is_wallet_s08_root(&root)
        || (l::is_dpos_b04_root(&root) || l::is_dpos_b06_root(&root))
        || l::is_wallet_s09_root(&root)
        || l::is_wallet_s05b_root(&root)
        || l::is_wallet_gui_s11_root(&root)
        || l::is_wallet_s07r1_root(&root)
        || l::is_wallet_w06_s06_root(&root)
        || l::is_wallet_w06_s09_root(&root)
        || l::is_wallet_w06_s10_root(&root)
        || l::is_wallet_s10_root(&root)
    {
        super::wallet_s01b::admission(&root)?;
        let own = driver.own_receive.as_ref().ok_or(Error::Denied)?;
        let peer = &peers[0].0;
        if l::is_dpos_b04_root(&root) {
            let owner = ["p", "q"]
                .into_iter()
                .find(|name| driver.sender.work == root.join(name).join("send"))
                .ok_or(Error::Denied)?;
            l::need(
                driver.recipient.work == root.join(owner).join("recv")
                    && driver.sender.pair.capacity == w::Capacity::DposI5LocalV1
                    && own.pair == driver.recipient.pair
                    && own.pair.original == driver.sender.pair.original,
            )?;
            l::need(peers.iter().any(|(peer, _)| {
                peer.pair == own.pair
                    && (0..2).all(|domain| {
                        peer.services[domain].endpoint == own.services[domain].endpoint
                            && current_local::same_catalog_scope(
                                &peer.services[domain].catalog,
                                &own.services[domain].catalog,
                            )
                    })
            }))?;
            for (peer, _) in peers {
                // A second original route uses the same independently pinned
                // provider domains but its distinct enrollment/namespace.
                l::need(
                    peer.pair.capacity == driver.sender.pair.capacity
                        && (0..2).all(|domain| {
                            let a = peer.services[domain].catalog.pin();
                            let b = own.services[domain].catalog.pin();
                            a.service() == b.service()
                                && a.public_key() == b.public_key()
                                && a.network() == b.network()
                        }),
                )?;
            }
        } else {
            l::need(
                driver.sender.work == root.join("p/send")
                    && driver.recipient.work == root.join("p/recv")
                    && driver.sender.pair.capacity == w::Capacity::DposI5LocalV1
                    && own.pair == driver.recipient.pair
                    && own.pair.original == driver.sender.pair.original
                    && peer.pair == own.pair
                    && (0..2).all(|domain| {
                        peer.services[domain].endpoint == own.services[domain].endpoint
                            && current_local::same_catalog_scope(
                                &peer.services[domain].catalog,
                                &own.services[domain].catalog,
                            )
                    }),
            )?;
        }
    }
    let owner = driver.sender.work.parent().ok_or(Error::Denied)?;
    stable_private_file(&owner.join("original-change-key-cipher"), change)?;
    driver.route_sender_key = Some(p::hash(change, &driver.sender.m));
    s26::directory(&owner.join("routes"))?;
    for (peer, key) in peers {
        l::need(
            peer.pair.capacity == driver.sender.pair.capacity
                && peer.pair.original[..128] == driver.sender.pair.original[..128],
        )?;
        let locator = p::hash(key, &driver.sender.m);
        let route = owner.join("routes").join(hex_id(&locator));
        s26::directory(&route)?;
        s26::directory(&route.join("recv"))?;
        stable_private_file(&route.join("original-receive-key-cipher"), key)?;
        let recipient = RecipientDelivery::from_recovery(
            peer.pair.clone(),
            [peer.services[0].clone(), peer.services[1].clone()],
            route.join("recv"),
            driver.sender.clock.clone(),
            true,
        )?;
        let mut enrolled = b"PNDRS17EN\x01".to_vec();
        l::blob(&mut enrolled, &checked(driver.sender.pair.encode())?)?;
        l::blob(&mut enrolled, &checked(recipient.pair.encode())?)?;
        for domain in 0..2 {
            enrollment(
                &mut enrolled,
                &recipient.services[domain].catalog,
                driver.domains[domain],
            )?;
            enrollment(
                &mut enrolled,
                &driver.sender.services[domain].catalog,
                driver.domains[domain],
            )?;
        }
        s26::stable(&route.join("enrollment"), &enrolled)?;
        l::need(
            driver
                .routes
                .insert(
                    locator,
                    RecipientRoute {
                        recipient,
                        uploads: BTreeMap::new(),
                    },
                )
                .is_none(),
        )?;
    }
    Ok(())
}
