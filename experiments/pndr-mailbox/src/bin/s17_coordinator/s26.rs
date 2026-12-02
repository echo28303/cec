//! Current provider inventory, exact original-pair takeover and key protection.
//! S28 and the distinct DPoS profile retain their independently authenticated
//! grants, original factors, signed history and current writer/FENCE checks.
use super::*;
use std::{os::unix::fs::DirBuilderExt, thread::JoinHandle};

type Association = [u8; 140];
type NativeObjectMap = std::collections::BTreeMap<Association, Vec<u8>>;

/// Reconstruct the provider's runtime inventory from authenticated statement
/// DATA only. The caller has independently verified each complete certificate.
/// Signed settlement order and native parent/selection links must agree before
/// any reconstructed copies/counter become visible to ordinary owner services.
struct NativeHistoryEntry<'a> {
    position: (usize, u64),
    pair: &'a w::Pair,
    statement: &'a w::Statement,
}
pub(super) fn native_inventory(
    work: &Path,
    pair: &w::Pair,
    current: &w::Statement,
    statements: &[(u64, w::Statement)],
    objects: &[NativeObjectMap; 2],
) -> Result<(Vec<(u8, Vec<u8>)>, u64)> {
    l::need(
        !statements.is_empty()
            && statements.len() <= { w::S28Local::MAX_PUBLICATIONS }
            && pair.capacity == current.capacity,
    )?;
    let entries = statements
        .iter()
        .map(|(revision, statement)| NativeHistoryEntry {
            position: (0, *revision),
            pair,
            statement,
        })
        .collect::<Vec<_>>();
    native_inventory_entries(work, current, &entries, objects)
}
/// Each epoch/pair and signed position comes from the complete verified proof.
/// Preserve the whole native/archive ancestry across pair changes.
pub(super) fn native_inventory_history(
    work: &Path,
    current: &w::Statement,
    history: &[s13::HistoricalTransaction],
    objects: &[NativeObjectMap; 2],
) -> Result<(Vec<(u8, Vec<u8>)>, u64)> {
    let entries = history
        .iter()
        .map(|source| {
            let committed = certificate(&source.pair, &source.transaction)?;
            Ok(NativeHistoryEntry {
                position: (source.epoch, committed.records()[4].fields().revision),
                pair: &source.pair,
                statement: &source.transaction.statement,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    native_inventory_entries(work, current, &entries, objects)
}
fn native_inventory_entries(
    work: &Path,
    current: &w::Statement,
    entries: &[NativeHistoryEntry<'_>],
    objects: &[NativeObjectMap; 2],
) -> Result<(Vec<(u8, Vec<u8>)>, u64)> {
    l::need(l::is_s28_capacity_path(work))?;
    let stream_limit = w::S28Local::SEALED_ARCHIVE_BYTES as usize;
    let publication_limit = w::S28Local::MAX_PUBLICATIONS;
    l::need(
        current.capacity == super::current_local::capacity(work)
            && !entries.is_empty()
            && entries.len() <= current.capacity.max_members(),
    )?;
    let chunk_bytes = super::current_local::chunk_bytes(current.capacity);
    let object = |domain: usize, association: &Association| -> Result<&[u8]> {
        let bytes = objects[domain]
            .get(association)
            .ok_or(Error::MissingObject)?;
        l::need(
            bytes.len()
                == u32::from_be_bytes(association[32..36].try_into().map_err(|_| Error::Invalid)?)
                    as usize
                && p::hash(bytes, &Metrics::default()).as_slice() == &association[36..68],
        )?;
        Ok(bytes)
    };
    let mut ordered = entries.iter().collect::<Vec<_>>();
    ordered.sort_by_key(|entry| entry.position);
    let mut prior_position = None;
    let mut head = [0; 32];
    let mut latest_native: Option<w::NativeBinding> = None;
    let mut heads = std::collections::BTreeSet::new();
    let mut copies = Vec::new();
    for entry in &ordered {
        let statement = entry.statement;
        l::need(
            entry.position.1 > 0
                && prior_position.is_none_or(|prior| entry.position > prior)
                && statement.pair == checked(entry.pair.identity())?
                && statement.capacity == current.capacity,
        )?;
        prior_position = Some(entry.position);
        let mut groups = [Vec::new(), Vec::new()];
        let mut archive = [false; 2];
        for domain in 0..2 {
            let closure = &statement.closure[domain];
            let capsule = { object(domain, &closure.root)?.starts_with(b"PNDRS12R\x28") };
            for member in &closure.members {
                object(domain, member)?;
            }
            archive[domain] = capsule
                && statement.kind == w::PUBLISH
                && statement.native.parent != statement.native.head;
            if archive[domain] {
                l::need(
                    statement.kind == w::PUBLISH
                        && closure.members.last() == Some(&statement.intents[domain]),
                )?;
                let start = closure
                    .members
                    .iter()
                    .position(|member| member == &closure.root)
                    .ok_or(Error::MissingObject)?;
                l::need(
                    closure
                        .members
                        .iter()
                        .filter(|member| *member == &closure.root)
                        .count()
                        == 1,
                )?;
                for member in &closure.members[start..closure.members.len() - 1] {
                    groups[domain].push(object(domain, member)?.to_vec());
                }
            }
        }
        l::need(archive[0] == archive[1])?;
        if archive[0] {
            l::need(
                groups[0] == groups[1]
                    && groups[0].len() >= 2
                    && groups[0].len() <= 1 + stream_limit.div_ceil(chunk_bytes)
                    && groups[0][0].len() <= 5623
                    && statement.native.parent == head
                    && statement.native.head != head
                    && heads.insert(statement.native.head),
            )?;
            let chunks = &groups[0][1..];
            let mut stream_bytes = 0usize;
            for (index, chunk) in chunks.iter().enumerate() {
                l::need(
                    !chunk.is_empty()
                        && chunk.len() <= chunk_bytes
                        && (index + 1 == chunks.len() || chunk.len() == chunk_bytes),
                )?;
                stream_bytes = stream_bytes
                    .checked_add(chunk.len())
                    .ok_or(Error::Invalid)?;
            }
            l::need(stream_bytes <= stream_limit && heads.len() <= publication_limit)?;
            copies.push((0, groups[0][0].clone()));
            copies.extend(chunks.iter().cloned().map(|bytes| (1, bytes)));
            head = statement.native.head;
            latest_native = Some(statement.native.clone());
        } else {
            let expected = latest_native.as_ref().ok_or(Error::MissingObject)?;
            let mut actual = statement.native.clone();
            actual.parent = expected.parent;
            l::need(actual == *expected && statement.native.head == head)?;
        }
        let a = object(0, &statement.intents[0])?;
        let b = object(1, &statement.intents[1])?;
        l::need(a == b && super::current_local::control_cipher(current.capacity, a))?;
        copies.push((2, a.to_vec()));
    }
    let expected = latest_native.ok_or(Error::MissingObject)?;
    let mut selected = current.native.clone();
    selected.parent = expected.parent;
    l::need(
        selected == expected
            && current.native.head == head
            && current == ordered.last().ok_or(Error::MissingObject)?.statement
            && copies.len() <= current.capacity.max_members(),
    )?;
    Ok((copies, heads.len() as u64))
}

pub(super) fn takeover(driver: &mut Driver) -> Result<Vec<u8>> {
    let imported = current_local::i5_recovery_inputs(driver)?;
    l::need(imported.is_some())?;
    if let Some([original, backend, _]) = imported {
        l::need(driver.sender.original == original && driver.owner_backend == backend)?;
    }
    // Explicit local restore has already opened the owner recovery factor.
    // Authenticate the retained complete original catalog before relinquishing
    // the working server's old epoch. Old actor Authorities remain fenced.
    s19::discover(driver)?;
    for service in &mut driver.sender.services {
        service.writer = None;
    }
    s19::takeover(driver)
}
pub(super) fn rebind(driver: &mut Driver, body: &[u8]) -> Result<Vec<u8>> {
    let normalized;
    let body = if l::current_local_root(&driver.sender.work)
        .is_some_and(|root| l::is_wallet_gui_s25_root(&root))
    {
        normalized = current_local::gui_s25_rebind_inputs(driver, body)?;
        normalized.as_slice()
    } else if l::current_local_root(&driver.sender.work)
        .is_some_and(|root| l::is_swaps_s18_root(&root))
    {
        normalized = current_local::s18_rebind_inputs(driver, body)?;
        normalized.as_slice()
    } else if l::current_local_root(&driver.sender.work).is_some_and(|root| {
        l::is_wallet_s01b_root(&root)
            || l::is_dpos_s02_root(&root)
            || ((l::is_dpos_b04_root(&root) || l::is_dpos_b06_root(&root))
                || l::is_wallet_s09_root(&root)
                || l::is_wallet_s05b_root(&root)
                || l::is_wallet_gui_s11_root(&root)
                || (l::is_wallet_w06_s06_root(&root) || l::is_wallet_w06_s09_root(&root)))
            || l::is_wallet_s10_root(&root)
    }) {
        normalized = super::wallet_s01b::rebind_inputs(driver, body)?;
        normalized.as_slice()
    } else {
        body
    };
    let imported = current_local::i5_recovery_inputs(driver)?;
    l::need(imported.is_some())?;
    let mut request = l::Cursor::new(body);
    let original = request.path()?;
    let backend = request.path()?;
    let kit = request.path()?;
    request.end()?;
    let inputs = original.parent().ok_or(Error::Denied)?;
    if let Some(expected) = &imported {
        l::need([&original, &backend, &kit] == expected.each_ref())?;
    } else {
        return Err(Error::Denied);
    }
    l::need(l::read(&original, 160)?.as_slice() == driver.sender.pair.original)?;
    let root = driver.sender.work.parent().ok_or(Error::Denied)?;
    let recovery_root = l::current_local_root(&driver.sender.work)
        .filter(|run| l::is_current_same_pair_recovery_root(run));
    let w03 = l::current_local_root(&driver.sender.work).filter(|run| {
        pndr_mailbox::pndr_s28_grant::WALLET_W03_S07_ROOTS
            .iter()
            .any(|p| run == Path::new(p))
    });
    l::need(if let Some(run) = w03 {
        ["p", "q"].iter().any(|name| root == run.join(name))
    } else {
        root == if let Some(recovery_root) = recovery_root {
            recovery_root.join(if l::is_bob_same_pair_recovery_root(&recovery_root)
                || l::is_wallet_gui_s25_root(&recovery_root)
            {
                "q"
            } else {
                "p"
            })
        } else {
            Path::new(l::PRIVATE_DPOS_I5).join("r")
        }
    })?;
    let pin = l::read(&root.join("archive-worker-pin"), 2048)?;
    let mut pin = l::Cursor::new(&pin);
    let worker = PathBuf::from(std::str::from_utf8(pin.blob(1000)?).map_err(|_| Error::Invalid)?);
    let worker_hash = pin.array()?;
    pin.end()?;
    let raw = l::read(&kit, 16384)?;
    let mut proposed = s19::load_original_bytes(
        &raw,
        root,
        backend.clone(),
        driver.sender.clock.clone(),
        &worker,
        worker_hash,
        true,
    )?;
    l::need(
        proposed.sender.pair == driver.sender.pair
            && proposed.recipient.pair == driver.recipient.pair,
    )?;
    proposed.sender.original = original.clone();
    proposed.restored_s02 = driver.restored_s02;
    // Open a real existing owner control in fresh capture paths. An old cached
    // successful decrypt cannot validate a wrong or changed imported factor.
    let prefix = proposed.sender.catalog(0)?;
    let mut cipher = None;
    for receipt in prefix.objects() {
        let bytes = proposed.sender.fetch(0, receipt)?;
        if super::current_local::control_cipher(proposed.sender.pair.capacity, &bytes) {
            cipher = Some(bytes);
            break;
        }
    }
    open_rebound_control(&proposed, root, &cipher.ok_or(Error::MissingObject)?)?;
    if imported.is_some() {
        // The fresh real factor opening above is the only gate for replacing
        // these sources. Keep every current route, inventory, session, epoch,
        // native publication and child record of the existing I5 coordinator.
        driver.sender.original = original;
        driver.owner_backend = backend;
    } else {
        *driver = proposed;
    }
    Ok(b"PNDRS26REBIND\x01".to_vec())
}

pub(super) fn open_rebound_control(
    driver: &Driver,
    root: &Path,
    cipher: &[u8],
) -> Result<w::Intent> {
    let validation = root.join(format!("rebind-{}", hex_id(&l::random()?)));
    directory(&validation)?;
    let input = validation.join("control");
    let output = validation.join("intent");
    driver.sender.stable(&input, cipher)?;
    driver.invoke_owner(&validation, 5, &[&input, &output])?;
    let intent = checked(w::Intent::parse_for_capacity(
        &l::read(&output, driver.sender.pair.capacity.max_statement())?,
        driver.sender.pair.capacity,
    ))?;
    l::need(intent.template().pair == checked(driver.sender.pair.identity())?)?;
    Ok(intent)
}
pub(super) fn directory(path: &Path) -> Result<()> {
    l::need(l::is_s28_path(path))?;
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {
            pndr_mailbox::private_root(path.parent().ok_or(Error::Denied)?)?
                .sync_all()
                .map_err(|_| Error::PersistenceUncertain)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err(Error::StorageUnavailable),
    }
    pndr_mailbox::private_root(path).map(drop)
}
pub(super) fn stable(path: &Path, bytes: &[u8]) -> Result<()> {
    if !path.try_exists().map_err(|_| Error::StorageUnavailable)? {
        l::write(path, bytes)?;
    }
    l::need(l::read(path, 16384)?.as_slice() == bytes)
}
pub(super) fn retained_random(path: &Path) -> Result<Zeroizing<p::Id>> {
    if !path.try_exists().map_err(|_| Error::StorageUnavailable)? {
        l::write(path, &l::random()?)?;
    }
    Ok(Zeroizing::new(
        l::read(path, 32)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)?,
    ))
}
pub(super) fn domain(
    root: &Path,
    network: p::Id,
    session: p::Id,
    clock: &Path,
    seed: &[u8; 32],
    delivery: bool,
) -> Result<l::Original> {
    // NAM retains its existing eight-object receiving grant. Its replacement
    // namespaces are separately funded before loss; enabling original-rooted
    // migration must not silently change the original receiving profile.
    let s30 = l::current_local_root(root)
        .is_some_and(|run| super::s30::is_root(&run) && run != Path::new(l::PRIVATE_NAM_S09));
    if root.try_exists().map_err(|_| Error::StorageUnavailable)? {
        // Never reprovision a partially written or uncertain namespace.
        let original = l::reopen_s28_domain(root, clock)?;
        // Retained original three-object grants are immutable. Fresh S30
        // receivers instead use the existing funded S28 profile, so their
        // initial key cannot consume one of the three onward upload slots.
        let delivery = if delivery && s30 {
            let small = original.puts.len() == 1;
            l::need(small || original.puts.len() == 3)?;
            let namespace = original.catalog.namespace();
            for (index, put) in original.puts.iter().enumerate() {
                let grant = put.grant();
                l::need(
                    grant.capacity == w::Capacity::S28LocalV1
                        && &grant.namespace == namespace
                        && grant.right == 1
                        && grant.generation == 1
                        && grant.max_object
                            == if small {
                                65536
                            } else {
                                w::S28Local::MAX_OBJECT_BYTES as u32
                            }
                        && grant.max_bytes
                            == if small {
                                3 * 65536
                            } else {
                                w::S28Local::PUT_BYTES[index]
                            }
                        && grant.max_objects
                            == if small {
                                3
                            } else {
                                w::S28Local::PUT_OBJECTS[index]
                            },
                )?;
            }
            let read = original.catalog.read().grant();
            l::need(
                read.capacity == w::Capacity::S28LocalV1
                    && &read.namespace == namespace
                    && read.right == 2
                    && read.generation == 1
                    && read.max_object
                        == if small {
                            65536
                        } else {
                            w::S28Local::MAX_OBJECT_BYTES as u32
                        }
                    && read.max_bytes
                        == if small {
                            3 * 65536
                        } else {
                            w::S28Local::NAMESPACE_BYTES
                        }
                    && read.max_objects
                        == if small {
                            3
                        } else {
                            w::S28Local::NAMESPACE_OBJECTS
                        },
            )?;
            small
        } else {
            delivery
        };
        l::need(
            *original.catalog.pin().network() == network
                && original.enrollment.lane.writer_session == session
                && original.credentials.writer.fields().session == session,
        )?;
        let expected = ed25519_dalek::SigningKey::from_bytes(seed)
            .verifying_key()
            .to_bytes();
        l::need(
            *original.catalog.pin().public_key() == expected
                && l::original_capacity(&original) == super::current_local::capacity(root)
                && original.puts.iter().enumerate().all(|(index, put)| {
                    put.grant().max_objects
                        == if delivery {
                            l::delivery_object_allowance(root)
                        } else if l::is_s28_capacity_path(root) {
                            w::S28Local::PUT_OBJECTS[index]
                        } else if put.grant().max_objects == 16 {
                            16
                        } else {
                            128
                        }
                }),
        )?;
        Ok(original)
    } else {
        l::provision_current_domain(
            root,
            network,
            session,
            clock,
            seed,
            delivery && !s30,
            super::current_local::capacity(root),
        )
    }
}
pub(super) fn stale_socket(path: &Path) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    l::need(l::is_s28_path(path))?;
    pndr_mailbox::private_root(path.parent().ok_or(Error::Denied)?)?;
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(Error::StorageUnavailable),
    };
    l::need(
        metadata.file_type().is_socket()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o7777 == 0o600,
    )?;
    let address = pndr_mailbox::local_socket::PinnedSocketPath::new(path)
        .map_err(|_| Error::StorageUnavailable)?;
    address
        .check_current()
        .map_err(|_| Error::StorageUnavailable)?;
    let connected = UnixStream::connect(address.kernel_path());
    address
        .check_current()
        .map_err(|_| Error::StorageUnavailable)?;
    match connected {
        Ok(_) => return Err(Error::Busy),
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => (),
        Err(_) => return Err(Error::StorageUnavailable),
    }
    let current = std::fs::symlink_metadata(path).map_err(|_| Error::StorageUnavailable)?;
    l::need(current.dev() == metadata.dev() && current.ino() == metadata.ino())?;
    std::fs::remove_file(path).map_err(|_| Error::StorageUnavailable)
}
pub(super) struct Listener {
    socket: PathBuf,
    socket_path: pndr_mailbox::local_socket::PinnedSocketPath,
    pub(super) listener: Option<UnixListener>,
}
impl Listener {
    pub(super) fn close(mut self) -> Result<()> {
        self.remove()
    }
    fn remove(&mut self) -> Result<()> {
        if self.listener.take().is_some() {
            self.socket_path
                .check_current()
                .map_err(|_| Error::StorageUnavailable)?;
            std::fs::remove_file(&self.socket).map_err(|_| Error::StorageUnavailable)?;
        }
        Ok(())
    }
}
impl Drop for Listener {
    fn drop(&mut self) {
        if self.remove().is_err() {
            eprintln!("S26_COORDINATOR_SOCKET_CLOSE_FAILED");
        }
    }
}

pub(super) fn restore_current_startup_inventory(driver: &mut Driver) -> Result<()> {
    l::need(
        driver.sender.pair.capacity == current_local::capacity(&driver.sender.work)
            && l::is_s28_capacity_path(&driver.sender.work),
    )?;
    restore_inventory_mode(driver, true, true)
}
pub(super) fn restore_current_complete_inventory(driver: &mut Driver) -> Result<()> {
    l::need(
        driver.sender.pair.capacity == current_local::capacity(&driver.sender.work)
            && l::is_s28_capacity_path(&driver.sender.work),
    )?;
    restore_inventory_mode(driver, false, true)
}
fn restore_inventory_mode(
    driver: &mut Driver,
    current_startup: bool,
    complete_retry: bool,
) -> Result<()> {
    fn stage<T>(name: &'static str, domain: usize, result: Result<T>) -> Result<T> {
        result.inspect_err(|error| {
            eprintln!(
                "CURRENT_LOCAL_INVENTORY_FAIL stage={name} domain={domain} class={}",
                *error as u8
            )
        })
    }
    let inventory = stage(
        "SENDER_INVENTORY",
        2,
        s19::StartupSenderInventory::read(driver),
    )?;
    if inventory.has_controls(driver.sender.pair.capacity) {
        // Discovery authenticates the complete history and constructs all four
        // uploads itself. A preliminary recipient scan/upload would only be
        // discarded; it supplies no authority to that discovery.
        return if current_startup {
            s19::discover_current_startup(driver, inventory)
        } else if complete_retry {
            s19::discover_current_complete(driver, Some(inventory))
        } else {
            s19::discover(driver).map(|_| ())
        };
    }
    let mut uploads = std::array::from_fn(|_| Upload {
        members: vec![],
        sets: vec![],
        receipts: vec![],
    });
    let now = driver.sender.now()?;
    let mut any = false;
    for domain in 0..2 {
        let sender = inventory.catalog(domain);
        let recipient = stage(
            "RECIPIENT_CATALOG",
            domain,
            driver.recipient.catalog(domain),
        )?;
        any |= !sender.objects().is_empty() || !recipient.objects().is_empty();
        uploads[domain * 2 + 1] = stage(
            "SENDER_UPLOAD",
            domain,
            s19::discovered_upload(&sender, driver.sender.services[domain].catalog.pin(), now),
        )?;
        uploads[domain * 2] = stage(
            "RECIPIENT_UPLOAD",
            domain,
            s19::discovered_upload(
                &recipient,
                driver.recipient.services[domain].catalog.pin(),
                now,
            ),
        )?;
    }
    if any {
        driver.upload = Some(uploads);
    }
    if current_startup {
        // A local pending operation without its complete authenticated control
        // inventory cannot acquire a startup exception.
        stage(
            "NO_STARTUP_PENDING",
            2,
            s19::require_no_startup_pending(driver),
        )?;
    }
    Ok(())
}

pub(super) fn key_upload_body(
    capacity: w::Capacity,
    receive: Option<&[u8]>,
    change: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let count = u8::from(receive.is_some()) + u8::from(change.is_some());
    let mut objects = {
        let mut bytes = b"PNDRS28UP\x01".to_vec();
        bytes.extend(capacity.identity());
        bytes.extend(u32::from(count).to_be_bytes());
        bytes
    };
    for (scope, bytes) in [(0u8, receive), (1, change)] {
        if let Some(bytes) = bytes {
            l::need(!bytes.is_empty() && bytes.len() <= 65536)?;
            objects.push(scope);
            {
                objects.extend(0u32.to_be_bytes());
            }
            l::blob(&mut objects, bytes)?;
        }
    }
    Ok(objects)
}
// Catalog authentication belongs to the caller. Keep set freshness even when
// this scope has no requested key; key readiness needs only its exact readback.
fn verify_key_readiness(
    objects: &[p::Receipt],
    sets: &[a::Protected],
    expected: Option<&[u8]>,
    mut now: impl FnMut() -> Result<u64>,
    metrics: &Metrics,
    fetch: impl FnOnce(&p::Receipt) -> Result<(p::Receipt, Vec<u8>)>,
) -> Result<()> {
    for set in sets {
        set.current_at(now()?)?;
    }
    let Some(expected) = expected else {
        return Ok(());
    };
    let digest = p::hash(expected, metrics);
    let mut matches = objects.iter().filter(|receipt| {
        receipt.fields().length as usize == expected.len() && receipt.fields().digest == digest
    });
    let receipt = matches.next().ok_or(Error::MissingObject)?;
    l::need(matches.next().is_none())?;
    let member = a::Association::from_receipt(receipt);
    l::need(
        sets.iter()
            .any(|set| set.fields().members.contains(&member)),
    )?;
    let (actual, bytes) = fetch(receipt)?;
    l::need(actual.bytes() == receipt.bytes() && bytes == expected)?;
    Ok(())
}
fn check_key_readiness(
    endpoint: &Path,
    enrollment: &c::Enrollment,
    prefix: &c::VerifiedCatalogPrefix,
    expected: Option<&[u8]>,
    now: impl FnMut() -> Result<u64>,
    metrics: &Metrics,
) -> Result<()> {
    verify_key_readiness(
        prefix.objects(),
        prefix.retained_sets(),
        expected,
        now,
        metrics,
        |receipt| {
            let query = l::random()?;
            let response = l::exchange(
                endpoint,
                &p::request(2, enrollment.read(), query, receipt.fields().object, &[])?,
                p::MAX_RESPONSE + 4,
            )?;
            p::verify_get(
                &response,
                &query,
                enrollment.namespace(),
                &receipt.fields().object,
                enrollment.pin(),
                metrics,
            )
        },
    )
}
// A recovery key is one logical ciphertext even when an earlier setup left
// multiple physical receipts. Authenticate every retained alias before choosing
// a stable representative; aliases stay in the signed catalog and provider DB.
fn key_alias_projection(
    objects: &[p::Receipt],
    sets: &[a::Protected],
    digest: p::Id,
    mut now: impl FnMut() -> Result<u64>,
    metrics: &Metrics,
    mut fetch: impl FnMut(&p::Receipt) -> Result<(p::Receipt, Vec<u8>)>,
) -> Result<(p::Receipt, std::collections::BTreeSet<p::Id>)> {
    for set in sets {
        set.current_at(now()?)?;
    }
    let aliases = objects
        .iter()
        .filter(|receipt| receipt.fields().digest == digest)
        .collect::<Vec<_>>();
    let selected = aliases
        .iter()
        .min_by_key(|receipt| receipt.fields().object)
        .map(|receipt| (**receipt).clone())
        .ok_or(Error::MissingObject)?;
    let mut expected = None;
    let mut redundant = std::collections::BTreeSet::new();
    for receipt in aliases {
        let member = a::Association::from_receipt(receipt);
        l::need(
            sets.iter()
                .any(|set| set.fields().members.contains(&member)),
        )?;
        let (actual, bytes) = fetch(receipt)?;
        l::need(
            actual.bytes() == receipt.bytes()
                && bytes.len() == receipt.fields().length as usize
                && p::hash(&bytes, metrics) == digest
                && expected.as_ref().is_none_or(|expected| *expected == bytes),
        )?;
        expected = Some(bytes);
        if receipt.fields().object != selected.fields().object {
            redundant.insert(receipt.fields().object);
        }
    }
    // Key setup uses individual protected sets. Never discard another object's
    // required readback or a signed set's member merely to hide a duplicate key.
    for set in sets {
        set.current_at(now()?)?;
        if set
            .fields()
            .members
            .iter()
            .any(|member| redundant.contains(&member.object))
        {
            l::need(
                set.fields()
                    .members
                    .iter()
                    .all(|member| redundant.contains(&member.object)),
            )?;
        }
    }
    Ok((selected, redundant))
}
pub(super) fn canonical_key_receipt(
    endpoint: &Path,
    enrollment: &c::Enrollment,
    prefix: &c::VerifiedCatalogPrefix,
    digest: p::Id,
    now: impl FnMut() -> Result<u64>,
    metrics: &Metrics,
) -> Result<p::Receipt> {
    key_alias_projection(
        prefix.objects(),
        prefix.retained_sets(),
        digest,
        now,
        metrics,
        |receipt| {
            let query = l::random()?;
            let response = l::exchange(
                endpoint,
                &p::request(2, enrollment.read(), query, receipt.fields().object, &[])?,
                p::MAX_RESPONSE + 4,
            )?;
            p::verify_get(
                &response,
                &query,
                enrollment.namespace(),
                &receipt.fields().object,
                enrollment.pin(),
                metrics,
            )
        },
    )
    .map(|(receipt, _)| receipt)
}
pub(super) fn canonical_key_inventory(
    endpoint: &Path,
    enrollment: &c::Enrollment,
    prefix: &c::VerifiedCatalogPrefix,
    digest: p::Id,
    mut now: impl FnMut() -> Result<u64>,
    metrics: &Metrics,
) -> Result<Upload> {
    let (_, redundant) = key_alias_projection(
        prefix.objects(),
        prefix.retained_sets(),
        digest,
        &mut now,
        metrics,
        |receipt| {
            let query = l::random()?;
            let response = l::exchange(
                endpoint,
                &p::request(2, enrollment.read(), query, receipt.fields().object, &[])?,
                p::MAX_RESPONSE + 4,
            )?;
            p::verify_get(
                &response,
                &query,
                enrollment.namespace(),
                &receipt.fields().object,
                enrollment.pin(),
                metrics,
            )
        },
    )?;
    let mut upload = Upload {
        members: vec![],
        sets: vec![],
        receipts: vec![],
    };
    upload.members.extend(
        prefix
            .objects()
            .iter()
            .filter(|receipt| !redundant.contains(&receipt.fields().object))
            .map(a::Association::from_receipt),
    );
    for set in prefix.retained_sets() {
        set.current_at(now()?)?;
        if set
            .fields()
            .members
            .iter()
            .any(|member| redundant.contains(&member.object))
        {
            continue;
        }
        let fields = set.fields();
        let mut reference = [0; 64];
        reference[..32].copy_from_slice(&fields.original_grant);
        reference[32..].copy_from_slice(&fields.original_request);
        upload.sets.push(reference);
        upload.receipts.push((
            fields.expected_body(enrollment.pin())?,
            set.bytes().to_vec(),
        ));
    }
    Ok(upload)
}

pub(super) fn protect_keys(
    driver: &mut Driver,
    receive: Option<&[u8]>,
    change: Option<&[u8]>,
) -> Result<()> {
    let quarantined = driver.startup_pending.is_some();
    let nam = l::current_local_root(&driver.sender.work).is_some_and(|root| {
        root == Path::new(l::PRIVATE_NAM_S09)
            || pndr_mailbox::pndr_s28_grant::WALLET_W03_S07_ROOTS
                .iter()
                .chain(pndr_mailbox::pndr_s28_grant::WALLET_W03_S08_ROOTS.iter())
                .any(|p| root == Path::new(p))
    });
    let mut present = [false; 2];
    if nam && !quarantined {
        for (scope, expected) in [receive, change].into_iter().enumerate() {
            if let Some(expected) = expected {
                let mut complete = true;
                for domain in 0..2 {
                    let (endpoint, catalog, prefix) = if scope == 0 {
                        let service = &driver.recipient.services[domain];
                        (
                            &service.endpoint,
                            &service.catalog,
                            driver.recipient.catalog(domain)?,
                        )
                    } else {
                        let service = &driver.sender.services[domain];
                        (
                            &service.endpoint,
                            &service.catalog,
                            driver.sender.catalog(domain)?,
                        )
                    };
                    let digest = p::hash(expected, &driver.sender.m);
                    if prefix
                        .objects()
                        .iter()
                        .any(|receipt| receipt.fields().digest == digest)
                    {
                        canonical_key_receipt(
                            endpoint,
                            catalog,
                            &prefix,
                            digest,
                            || driver.sender.now(),
                            &driver.sender.m,
                        )?;
                    } else {
                        complete = false;
                    }
                }
                present[scope] = complete;
            }
        }
    }
    if quarantined {
        l::need(l::is_s28_capacity_path(&driver.sender.work))?;
    } else {
        if (!present[0] && receive.is_some()) || (!present[1] && change.is_some()) {
            let objects = key_upload_body(
                driver.sender.pair.capacity,
                if present[0] { None } else { receive },
                if present[1] { None } else { change },
            )?;
            driver.upload_objects(&objects)?;
        }
    }
    for domain in 0..2 {
        let sender = driver.sender.catalog(domain)?;
        let recipient = driver.recipient.catalog(domain)?;
        for (scope, expected, prefix) in [(0usize, receive, &recipient), (1usize, change, &sender)]
        {
            let (endpoint, catalog) = if scope == 0 {
                let service = &driver.recipient.services[domain];
                (&service.endpoint, &service.catalog)
            } else {
                let service = &driver.sender.services[domain];
                (&service.endpoint, &service.catalog)
            };
            if nam && let Some(expected) = expected {
                let upload = canonical_key_inventory(
                    endpoint,
                    catalog,
                    prefix,
                    p::hash(expected, &driver.sender.m),
                    || driver.sender.now(),
                    &driver.sender.m,
                )?;
                driver.upload.as_mut().ok_or(Error::MissingObject)?[domain * 2 + scope] = upload;
            } else {
                check_key_readiness(
                    endpoint,
                    catalog,
                    prefix,
                    expected,
                    || driver.sender.now(),
                    &driver.sender.m,
                )?;
            }
        }
    }
    Ok(())
}
pub(super) fn listener(root: &Path) -> Result<Listener> {
    let socket = root.join("c.sock");
    stale_socket(&socket)?;
    let socket_path = pndr_mailbox::local_socket::PinnedSocketPath::new(&socket)
        .map_err(|_| Error::StorageUnavailable)?;
    socket_path
        .check_current()
        .map_err(|_| Error::StorageUnavailable)?;
    let bound = UnixListener::bind(socket_path.kernel_path());
    socket_path
        .check_current()
        .map_err(|_| Error::StorageUnavailable)?;
    let listener = bound.map_err(|_| Error::StorageUnavailable)?;
    let owned = Listener {
        socket,
        socket_path,
        listener: Some(listener),
    };
    std::fs::set_permissions(&owned.socket, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| Error::StorageUnavailable)?;
    owned
        .listener
        .as_ref()
        .ok_or(Error::IntegrityFailure)?
        .set_nonblocking(true)
        .map_err(|_| Error::StorageUnavailable)?;
    Ok(owned)
}
pub(super) fn peer_allowed(stream: &UnixStream) -> bool {
    use std::os::fd::AsRawFd;
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut len,
        ) == 0
            && len as usize == std::mem::size_of::<libc::ucred>()
            && credentials.uid == libc::geteuid()
    }
}

#[cfg(test)]
mod inventory_tests {
    use super::*;
    #[test]
    fn nam_duplicate_key_aliases_require_every_signed_current_readback_in_both_domains()
    -> Result<()> {
        use ed25519_dalek::{Signer, SigningKey};
        fn sign(key: &SigningKey, domain: &[u8], kind: u8, body: &[u8]) -> Vec<u8> {
            let mut message = domain.to_vec();
            message.push(kind);
            message.extend((body.len() as u32).to_be_bytes());
            message.extend(body);
            key.sign(&message).to_bytes().to_vec()
        }
        for domain in 0..2u8 {
            let metrics = Metrics::default();
            let key = SigningKey::from_bytes(&[91 + domain; 32]);
            let pin = p::Pin::new([93; 32], key.verifying_key().to_bytes(), &metrics)?;
            let namespace = [94 + domain; 32];
            let bytes = b"original enrolled opaque recovery key";
            let receipt = |object: u8| -> Result<p::Receipt> {
                let mut raw = b"PNDRS09A\x01\x01".to_vec();
                for id in [
                    *pin.network(),
                    *pin.service(),
                    namespace,
                    [96; 32],
                    [object; 32],
                    [object; 32],
                ] {
                    raw.extend(id);
                }
                raw.extend((bytes.len() as u32).to_be_bytes());
                raw.extend(p::hash(bytes, &metrics));
                raw.extend((object as u64).to_be_bytes());
                raw.extend(1u64.to_be_bytes());
                raw.extend(sign(&key, b"CEC-PNDR-S09-AUTH\x01", 2, &raw));
                p::Receipt::verify(&raw, &pin, &namespace, &[object; 32], &metrics)
            };
            let objects = vec![receipt(2)?, receipt(1)?];
            let protect = |receipt: &p::Receipt| -> Result<a::Protected> {
                let members = vec![a::Association::from_receipt(receipt)];
                let units = a::set_units(&members)?;
                let fields = a::ProtectedFields {
                    namespace,
                    account: [97; 32],
                    policy: [98; 32],
                    original_grant: [99; 32],
                    original_request: receipt.fields().object,
                    operation_grant: [99; 32],
                    operation_request: receipt.fields().object,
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
                let mut signed = expected.clone();
                signed.extend(sign(&key, b"CEC-PNDR-S10-AUTH\x01", 3, &expected));
                a::Protected::verify_saved_body(&signed, &pin, &expected, &metrics)
            };
            let sets = objects.iter().map(protect).collect::<Result<Vec<_>>>()?;
            let query = [100; 32];
            let response = |receipt: &p::Receipt| {
                let mut raw = vec![0; 4];
                raw.extend(b"PNDRS09R\x01");
                raw.extend([2, 0]);
                raw.extend(query);
                raw.extend(receipt.bytes());
                raw.extend(bytes);
                let length = (raw.len() - 4) as u32;
                raw[..4].copy_from_slice(&length.to_be_bytes());
                raw
            };
            let verify = |receipt: &p::Receipt, raw: &[u8], expected_namespace: &p::Id| {
                p::verify_get(
                    raw,
                    &query,
                    expected_namespace,
                    &receipt.fields().object,
                    &pin,
                    &metrics,
                )
            };
            let mut fetched = Vec::new();
            let (selected, redundant) = key_alias_projection(
                &objects,
                &sets,
                p::hash(bytes, &metrics),
                || Ok(110),
                &metrics,
                |receipt| {
                    fetched.push(receipt.fields().object);
                    verify(receipt, &response(receipt), &namespace)
                },
            )?;
            assert_eq!(selected.fields().object, [1; 32]);
            assert_eq!(redundant, std::collections::BTreeSet::from([[2; 32]]));
            assert_eq!(fetched.len(), 2);
            assert_eq!(objects.len(), 2);
            assert_eq!(sets.len(), 2);
            // Original exact-one readiness remains strict. The server projects
            // only after both real signatures, coverage and GET bytes pass.
            assert!(
                verify_key_readiness(
                    &objects,
                    &sets,
                    Some(bytes),
                    || Ok(110),
                    &metrics,
                    |receipt| verify(receipt, &response(receipt), &namespace)
                )
                .is_err()
            );
            for case in 0..5 {
                let selected_sets = if case == 0 {
                    &sets[..1]
                } else {
                    sets.as_slice()
                };
                assert!(
                    key_alias_projection(
                        &objects,
                        selected_sets,
                        p::hash(bytes, &metrics),
                        || Ok(if case == 1 { 1000 } else { 110 }),
                        &metrics,
                        |receipt| {
                            let mut raw = response(receipt);
                            if case == 2 && receipt.fields().object == [2; 32] {
                                let end = raw.len() - 1;
                                raw[end] ^= 1;
                            }
                            if case == 3 && receipt.fields().object == [2; 32] {
                                raw[47 + p::RECEIPT_LEN - 1] ^= 1;
                            }
                            verify(
                                receipt,
                                &raw,
                                if case == 4 { &[101; 32] } else { &namespace },
                            )
                        }
                    )
                    .is_err()
                );
            }
        }
        Ok(())
    }
    #[test]
    fn key_readiness_requires_exact_signed_current_coverage_and_fresh_readback() -> Result<()> {
        use ed25519_dalek::{Signer, SigningKey};
        let metrics = Metrics::default();
        let key = SigningKey::from_bytes(&[71; 32]);
        let pin = p::Pin::new([72; 32], key.verifying_key().to_bytes(), &metrics)?;
        let namespace = [73; 32];
        let bytes = b"enrolled recovery key";
        let receipt = |scope: p::Id, object: u8, sequence: u64| -> Result<p::Receipt> {
            let mut raw = b"PNDRS09A\x01\x01".to_vec();
            for id in [
                *pin.network(),
                *pin.service(),
                scope,
                [74; 32],
                [object; 32],
                [object; 32],
            ] {
                raw.extend(id);
            }
            raw.extend((bytes.len() as u32).to_be_bytes());
            raw.extend(p::hash(bytes, &metrics));
            raw.extend(sequence.to_be_bytes());
            raw.extend(1u64.to_be_bytes());
            let mut message = b"CEC-PNDR-S09-AUTH\x01".to_vec();
            message.push(2);
            message.extend((raw.len() as u32).to_be_bytes());
            message.extend(&raw);
            raw.extend(key.sign(&message).to_bytes());
            p::Receipt::verify(&raw, &pin, &scope, &[object; 32], &metrics)
        };
        let original = receipt(namespace, 75, 1)?;
        let members = vec![a::Association::from_receipt(&original)];
        let units = a::set_units(&members)?;
        let fields = a::ProtectedFields {
            namespace,
            account: [76; 32],
            policy: [77; 32],
            original_grant: [78; 32],
            original_request: [79; 32],
            operation_grant: [78; 32],
            operation_request: [79; 32],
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
        let protect = |fields: &a::ProtectedFields| {
            let expected = fields.expected_body(&pin)?;
            let mut message = b"CEC-PNDR-S10-AUTH\x01".to_vec();
            message.push(3);
            message.extend((expected.len() as u32).to_be_bytes());
            message.extend(&expected);
            let mut signed = expected.clone();
            signed.extend(key.sign(&message).to_bytes());
            a::Protected::verify_saved_body(&signed, &pin, &expected, &metrics)
        };
        let protected = protect(&fields)?;
        let query = [80; 32];
        let response = |receipt: &p::Receipt, payload: &[u8]| {
            let mut raw = vec![0; 4];
            raw.extend(b"PNDRS09R\x01");
            raw.extend([2, 0]);
            raw.extend(query);
            raw.extend(receipt.bytes());
            raw.extend(payload);
            let length = (raw.len() - 4) as u32;
            raw[..4].copy_from_slice(&length.to_be_bytes());
            raw
        };
        let check = |objects: &[p::Receipt],
                     sets: &[a::Protected],
                     expected: Option<&[u8]>,
                     now,
                     raw: &[u8]| {
            verify_key_readiness(
                objects,
                sets,
                expected,
                || Ok(now),
                &metrics,
                |selected| {
                    p::verify_get(
                        raw,
                        &query,
                        &namespace,
                        &selected.fields().object,
                        &pin,
                        &metrics,
                    )
                },
            )
        };
        let objects = std::slice::from_ref(&original);
        let sets = std::slice::from_ref(&protected);
        let good = response(&original, bytes);
        check(objects, sets, Some(bytes), 110, &good)?;
        // An omitted key scope still authenticates every retained set's time.
        check(objects, sets, None, 110, &[])?;
        assert!(check(objects, sets, None, 1000, &[]).is_err());
        assert!(check(&[], sets, Some(bytes), 110, &good).is_err());
        let alias = receipt(namespace, 81, 2)?;
        assert!(
            check(
                &[original.clone(), alias.clone()],
                sets,
                Some(bytes),
                110,
                &good
            )
            .is_err()
        );
        assert!(check(objects, &[], Some(bytes), 110, &good).is_err());
        assert!(check(objects, sets, Some(bytes), 1000, &good).is_err());
        let mut other = fields.clone();
        other.members = vec![a::Association::from_receipt(&alias)];
        let uncovered = protect(&other)?;
        assert!(check(objects, &[uncovered], Some(bytes), 110, &good).is_err());
        other.until = 105;
        other.charge = a::cost(other.units, other.admitted_at, other.until)?;
        let stale = protect(&other)?;
        assert!(
            check(
                objects,
                &[protected.clone(), stale],
                Some(bytes),
                110,
                &good
            )
            .is_err()
        );
        let foreign = receipt([82; 32], 75, 1)?;
        assert!(check(objects, sets, Some(bytes), 110, &response(&foreign, bytes)).is_err());
        assert!(
            check(
                objects,
                sets,
                Some(bytes),
                110,
                &response(&original, b"wrong key")
            )
            .is_err()
        );
        let changed = receipt(namespace, 75, 2)?;
        assert!(check(objects, sets, Some(bytes), 110, &response(&changed, bytes)).is_err());
        let mut corrupt = good;
        corrupt[47 + p::RECEIPT_LEN - 1] ^= 1;
        assert!(check(objects, sets, Some(bytes), 110, &corrupt).is_err());
        Ok(())
    }
    // Pure reconstruction DATA after the caller's certificate checks; these
    // cases grant no public-history, archive-decryption or monetary authority.
    fn fixture_pair() -> w::Pair {
        w::Pair {
            capacity: w::Capacity::DposI5LocalV1,
            original: [9; 160],
            domains: std::array::from_fn(|domain| w::Domain {
                service: [domain as u8 + 1; 32],
                key: ed25519_dalek::SigningKey::from_bytes(&[domain as u8 + 2; 32])
                    .verifying_key()
                    .to_bytes(),
                enrollment: [domain as u8 + 4; 32],
            }),
        }
    }
    fn association(domain: usize, ordinal: u8, bytes: &[u8]) -> Association {
        let mut out = [domain as u8 + 1; 140];
        out[..32].fill(ordinal);
        out[32..36].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
        out[36..68].copy_from_slice(&p::hash(bytes, &Metrics::default()));
        out
    }
    fn native_statement(
        pair: &w::Pair,
        number: u8,
        version: u8,
        previous: Option<&w::Statement>,
        objects: &mut [NativeObjectMap; 2],
    ) -> w::Statement {
        let mut capsule = b"PNDRS12R".to_vec();
        capsule.extend([version, number, 17]);
        let mut control = b"PNDRS12V\x28".to_vec();
        control.extend([number, 29]);
        let chunks = [
            vec![number; w::S28Local::ARCHIVE_CHUNK_BYTES],
            vec![number + 40; 13],
        ];
        let mut intents = [[0; 140]; 2];
        let closure = std::array::from_fn(|domain| {
            let mut members = previous.map_or(Vec::new(), |s| s.closure[domain].members.clone());
            let root = association(domain, number * 4, &capsule);
            for (ordinal, bytes) in std::iter::once(&capsule)
                .chain(chunks.iter())
                .chain(std::iter::once(&control))
                .enumerate()
            {
                let a = association(domain, number * 4 + ordinal as u8, bytes);
                objects[domain].insert(a, bytes.clone());
                members.push(a);
                if ordinal == 3 {
                    intents[domain] = a;
                }
            }
            w::Closure {
                root,
                members,
                sets: vec![],
            }
        });
        w::Statement {
            capacity: pair.capacity,
            pair: pair.identity().unwrap(),
            request: [number; 32],
            kind: w::PUBLISH,
            generation: 1,
            session: [7; 32],
            native: w::NativeBinding {
                parent: previous.map_or([0; 32], |s| s.native.head),
                head: [number; 32],
                private_manifest: [number + 10; 32],
                public_record: [number + 20; 32],
                command: [number + 30; 32],
                command_kind: if number == 1 { 3 } else { 1 },
                archive_digest: [number + 40; 32],
                archive_length: 100,
            },
            intents,
            closure,
            expected: [[0; 112]; 2],
            next_session: [0; 32],
            next_grants: [[0; 32]; 2],
        }
    }
    #[test]
    fn selected_codec_inventory_keeps_authenticated_publication_and_chunk_order() {
        let pair = fixture_pair();
        let work = Path::new(l::PRIVATE_NAM_S10).join("p/send");
        let mut objects = std::array::from_fn(|_| NativeObjectMap::new());
        let first = native_statement(&pair, 1, 0x28, None, &mut objects);
        let second = native_statement(&pair, 2, 0x28, Some(&first), &mut objects);
        // Deliberately reverse discovery order. Signed settlement revisions and
        // parent selection, not ciphertext digests, determine the inventory.
        let rows = [(6, second.clone()), (3, first.clone())];
        let (copies, serial) = native_inventory(&work, &pair, &second, &rows, &objects).unwrap();
        assert_eq!(serial, 2);
        assert_eq!(
            copies.iter().map(|(kind, _)| *kind).collect::<Vec<_>>(),
            vec![0, 1, 1, 2, 0, 1, 1, 2]
        );
        assert_eq!(copies[1].1, vec![1; w::S28Local::ARCHIVE_CHUNK_BYTES]);
        assert_eq!(copies[2].1, vec![41; 13]);
        assert_eq!(copies[5].1, vec![2; w::S28Local::ARCHIVE_CHUNK_BYTES]);
        assert_eq!(copies[6].1, vec![42; 13]);
        assert_eq!(&copies[0].1[..9], b"PNDRS12R\x28");
        assert_eq!(&copies[4].1[..9], b"PNDRS12R\x28");
        let mut fenced = second.clone();
        fenced.kind = w::FENCE;
        fenced.request = [99; 32];
        fenced.native.parent = fenced.native.head;
        let control = b"PNDRS12V\x28same-head-fence".to_vec();
        let mut fenced_objects = objects.clone();
        for domain in 0..2 {
            let a = association(domain, 99, &control);
            fenced_objects[domain].insert(a, control.clone());
            fenced.intents[domain] = a;
            fenced.closure[domain].members.push(a);
        }
        let fenced_rows = [(9, fenced.clone()), (6, second.clone()), (3, first.clone())];
        let (fenced_copies, fenced_serial) =
            native_inventory(&work, &pair, &fenced, &fenced_rows, &fenced_objects).unwrap();
        assert_eq!(fenced_serial, 2);
        assert_eq!(fenced_copies.len(), 9);
        assert_eq!(fenced_copies.last().unwrap().1, control);

        assert!(native_inventory(&work, &pair, &second, &[(6, second.clone())], &objects).is_err());
        assert!(
            native_inventory(
                &work,
                &pair,
                &second,
                &[(3, first.clone()), (3, first.clone()), (6, second.clone())],
                &objects
            )
            .is_err()
        );
        let mut conflict = second.clone();
        conflict.native.parent = [88; 32];
        assert!(
            native_inventory(
                &work,
                &pair,
                &conflict,
                &[(3, first.clone()), (6, conflict.clone())],
                &objects
            )
            .is_err()
        );
        let mut missing = objects.clone();
        missing[1].remove(&second.closure[1].members[5]);
        assert!(native_inventory(&work, &pair, &second, &rows, &missing).is_err());
        let mut v6_objects = std::array::from_fn(|_| NativeObjectMap::new());
        let v6 = native_statement(&pair, 1, 6, None, &mut v6_objects);
        assert!(native_inventory(&work, &pair, &v6, &[(3, v6.clone())], &v6_objects).is_err());
        let q = Path::new(l::PRIVATE_NAM_S10).join("q/send");
        assert!(native_inventory(&q, &pair, &v6, &[(3, v6.clone())], &v6_objects).is_err());
    }
    #[test]
    fn epoch_inventory_keeps_prior_archives_when_signed_revisions_restart() {
        // Archive framing/ancestry only. The public multi-epoch entry point
        // independently requires genuine complete certificates for every row.
        let first_pair = fixture_pair();
        let mut next_pair = first_pair.clone();
        next_pair.domains.swap(0, 1);
        let work = Path::new(l::PRIVATE_NAM_S10).join("p/send");
        let mut objects = std::array::from_fn(|_| NativeObjectMap::new());
        let first = native_statement(&first_pair, 1, 0x28, None, &mut objects);
        let next = native_statement(&next_pair, 2, 0x28, Some(&first), &mut objects);
        let entries = [
            NativeHistoryEntry {
                position: (1, 3),
                pair: &next_pair,
                statement: &next,
            },
            NativeHistoryEntry {
                position: (0, 9),
                pair: &first_pair,
                statement: &first,
            },
        ];
        let (copies, serial) = native_inventory_entries(&work, &next, &entries, &objects).unwrap();
        assert_eq!(serial, 2);
        assert_eq!(copies.len(), 8);
        assert_eq!(copies[1].1, vec![1; w::S28Local::ARCHIVE_CHUNK_BYTES]);
        assert_eq!(copies[5].1, vec![2; w::S28Local::ARCHIVE_CHUNK_BYTES]);
        assert!(
            native_inventory(
                &work,
                &first_pair,
                &next,
                &[(9, first.clone()), (3, next.clone())],
                &objects
            )
            .is_err()
        );
        let mut missing = objects.clone();
        missing[1].remove(&first.closure[1].root);
        assert!(native_inventory_entries(&work, &next, &entries, &missing).is_err());
        let wrong = [
            NativeHistoryEntry {
                position: (1, 3),
                pair: &first_pair,
                statement: &next,
            },
            NativeHistoryEntry {
                position: (0, 9),
                pair: &first_pair,
                statement: &first,
            },
        ];
        assert!(native_inventory_entries(&work, &next, &wrong, &objects).is_err());
    }
}
