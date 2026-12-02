//! Current healthy three-owner local composition. Financial state stays in the
//! wallet actor; these adapters retain original grants and exact publications.
use super::*;

#[path = "w03_staged.rs"]
mod w03_staged;

const TAG: &[u8] = b"PNDRCURRENTD\x01";
const SWAPS_S18_TAG: &[u8] = b"PNDRSWAPS18D\x01";
const EXACT_COMPLETION_TAG: &[u8] = b"PNDRCURRENTLATE\x01";

// This owner-local command opens one already configured provider. The plan
// carries its original permission and exact DATA paths, never signing material.
struct ExactCompletionPlan {
    provider: PathBuf,
    clock: PathBuf,
    network: p::Id,
    public_key: p::Id,
    permission: Zeroizing<Vec<u8>>,
    ticket: PathBuf,
    ciphertext: PathBuf,
    receipt: PathBuf,
    certificate: PathBuf,
    planned_at: u64,
    not_after: u64,
}
impl ExactCompletionPlan {
    fn parse(raw: &[u8], plan_path: &Path) -> Result<Self> {
        let mut r = l::Cursor::new(raw);
        r.tag(EXACT_COMPLETION_TAG)?;
        let root = r.path()?;
        let provider = r.path()?;
        let clock = r.path()?;
        let network = r.array()?;
        let public_key = r.array()?;
        let permission = Zeroizing::new(r.blob(a::PERMISSION_LEN)?.to_vec());
        let ticket = r.path()?;
        let ciphertext = r.path()?;
        let receipt = r.path()?;
        let certificate = r.path()?;
        let planned_at = u64::from_be_bytes(r.array()?);
        let not_after = u64::from_be_bytes(r.array()?);
        r.end()?;
        l::need(
            (l::is_current_nam_root(&root) || l::is_dpos_s06_root(&root))
                && clock.as_os_str() == root.join("clock").as_os_str()
                && ["p", "q", "r"].into_iter().any(|owner| {
                    ["sa", "sb", "ra", "rb"]
                        .into_iter()
                        .any(|name| provider.as_os_str() == root.join(owner).join(name).as_os_str())
                })
                && permission.len() == a::PERMISSION_LEN
                && planned_at > 0
                && not_after
                    .checked_sub(planned_at)
                    .is_some_and(|seconds| (1..=a::MAX_COMPLETION_SECONDS).contains(&seconds)),
        )?;
        let paths = [
            plan_path,
            &clock,
            &ticket,
            &ciphertext,
            &receipt,
            &certificate,
        ];
        for (index, path) in paths.iter().enumerate() {
            l::need(
                path.starts_with(&root)
                    && !path.starts_with(&provider)
                    && path.to_str().is_some_and(|text| {
                        !text.as_bytes().contains(&0)
                            && text
                                .split('/')
                                .skip(1)
                                .all(|part| !matches!(part, "" | "." | ".."))
                    })
                    && paths[..index].iter().all(|other| *other != *path),
            )?;
        }
        Ok(Self {
            provider,
            clock,
            network,
            public_key,
            permission,
            ticket,
            ciphertext,
            receipt,
            certificate,
            planned_at,
            not_after,
        })
    }
}

pub(super) fn complete_late_reservation(plan_path: &Path) -> Result<()> {
    let raw = l::read(plan_path, 8192)?;
    let plan = ExactCompletionPlan::parse(&raw, plan_path)?;
    let metrics = Arc::new(Metrics::default());
    let pin = p::Pin::new(plan.network, plan.public_key, &metrics)?;
    let permission = a::Permission::verify(&plan.permission, &pin, &metrics)?;
    let ticket = l::read(&plan.ticket, a::TICKET_LEN)?;
    let bytes = l::read(&plan.ciphertext, p::MAX_OBJECT)?;
    let now = u64::from_be_bytes(
        l::read(&plan.clock, 8)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)?,
    );
    l::need(now >= plan.planned_at && ticket.len() == a::TICKET_LEN && !bytes.is_empty())?;
    let node = Node::open_with_clock(
        &plan.provider,
        metrics.clone(),
        Arc::new(l::LogicalClock(plan.clock.clone())),
    )?;
    let result = (|| {
        let completed = node.control().complete_late_reservation(
            &permission,
            &ticket,
            &bytes,
            plan.not_after,
        )?;
        completed.receipt.verify_bytes(&bytes, &metrics)?;
        a::CompletionCertificate::verify(
            completed.certificate.bytes(),
            &pin,
            &ticket,
            &completed.receipt,
            &metrics,
        )?;
        // Exclusive writes plus exact readback permit recovery after a lost
        // result without replacing either original terminal record.
        stable_private_file(&plan.receipt, completed.receipt.bytes())?;
        stable_private_file(&plan.certificate, completed.certificate.bytes())
    })();
    // A stopped serve uses Node's normal pinned-socket cleanup and accepts no
    // requests. Always run it, including operation or export failures.
    let cleanup = node.serve(Arc::new(AtomicBool::new(true)));
    result.and(cleanup)
}

const CAPACITY: &[u8] = b"PNDRCURRENTCAP\x01";
fn base() -> &'static Path {
    Path::new(l::PRIVATE_S28)
}
pub(super) fn capacity(work: &Path) -> w::Capacity {
    // Desired configuration DATA only. Startup must compare this with the
    // independently authenticated original enrollment and native permit.
    if l::current_local_root(work).is_some_and(|root| l::uses_dpos_local_capacity(&root)) {
        w::Capacity::DposI5LocalV1
    } else {
        w::Capacity::S28LocalV1
    }
}
pub(super) fn original_operation_allowed(work: &Path, operation: u8) -> bool {
    if pndr_mailbox::in_process::component_binding().is_some() {
        return l::current_local_root(work).is_some()
            && matches!(operation, 1 | 2 | 3 | 4 | 17 | 18 | 21 | 23 | 24 | 34 | 35);
    }

    if l::current_local_root(work).is_some_and(|root| l::is_wallet_installed_root(&root)) {
        return matches!(
            operation,
            1 | 2 | 3 | 4 | 17..=24 | 32 | 35 | 44..=46
        );
    }
    if let Some(root) = l::current_local_root(work).filter(|root| l::is_wallet_gui_s25_root(root)) {
        return !matches!(operation, 40..=43)
            && (!matches!(operation, 33 | 36)
                || work.as_os_str() == root.join("q/send").as_os_str());
    }
    if l::current_local_root(work).is_some_and(|root| l::is_current_same_pair_recovery_root(&root))
    {
        // Selected same-pair fixtures permit original factor rebind and
        // takeover. Provider replacement/renewal controls remain closed.
        return !matches!(operation, 40..=43);
    }
    !l::current_local_root(work).is_some_and(|root| {
        l::is_nam_s10_root(&root)
            || l::is_dpos_p6_root(&root)
            || l::is_dpos_original_operator_root(&root)
    }) || !matches!(operation, 33 | 36 | 40..=43)
}

pub(super) fn installed_recipient_upload_allowed(
    sender: &Path,
    recipient: &Path,
    selected: Option<(p::Id, p::Id)>,
) -> bool {
    let Some((route, command)) = selected else {
        return false;
    };
    let root = Path::new(pndr_mailbox::pndr_s28_grant::WALLET_INSTALLED_ROOT);
    route != [0; 32]
        && command != [0; 32]
        && ["p", "q"].into_iter().any(|role| {
            let owner = root.join(role);
            sender.as_os_str() == owner.join("send").as_os_str()
                && recipient.as_os_str()
                    == owner.join("routes").join(hex_id(&route)).join("recv").as_os_str()
        })
}

pub(super) fn stream_limit(_work: &Path) -> u32 {
    w::S28Local::SEALED_ARCHIVE_BYTES as u32
}

pub(super) fn publication_limit(_work: &Path) -> u64 {
    w::S28Local::MAX_PUBLICATIONS as u64
}

pub(super) fn raw_limit(_cap: w::Capacity) -> usize {
    w::S28Local::RAW_ARCHIVE_BYTES as usize
}
pub(super) fn stable_native_archive(
    path: &Path,
    bytes: &[u8],
    capacity: w::Capacity,
) -> Result<()> {
    let limit = raw_limit(capacity);
    // Refuse before allocating durable state. Re-entry keeps the original
    // transcript, including an archive retained before a failed readback.
    l::need(!bytes.is_empty() && bytes.len() <= limit)?;
    match std::fs::symlink_metadata(path) {
        Ok(_) => (),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => l::write(path, bytes)?,
        Err(_) => return Err(Error::StorageUnavailable),
    }
    l::need(l::read(path, limit)?.as_slice() == bytes)
}
pub(super) fn sealed_limit(_cap: w::Capacity) -> usize {
    w::S28Local::SEALED_ARCHIVE_BYTES as usize
}
pub(super) fn control_cipher(_cap: w::Capacity, bytes: &[u8]) -> bool {
    bytes.starts_with(b"PNDRS12V\x28")
}
pub(super) fn chunk_bytes(_cap: w::Capacity) -> usize {
    w::S28Local::ARCHIVE_CHUNK_BYTES
}
pub(super) fn j5(work: &Path) -> bool {
    l::current_local_root(work).is_some_and(|root| {
        if l::is_current_local_owner_root(&root) {
            return l::current_owner_names(&root)
                .iter()
                .any(|name| work == root.join(name).join("send"))
                || (root == Path::new(l::PRIVATE_NAM_S09) && work == root.join("recovery/q/send"));
        }
        ["p/send", "q/send"].iter().any(|name| {
            work == root.join(name)
                || (s30::is_root(&root) && work == root.join("recovery").join(name))
        }) || (root == Path::new(l::PRIVATE_S30)
            && work == root.join("recovery/q/arrangement-2/send"))
    })
}
pub(super) fn j6(work: &Path) -> bool {
    l::current_local_root(work).is_some_and(|root| {
        if l::is_current_local_owner_root(&root) {
            return false;
        }
        work == root.join("r/send")
            || (s30::is_root(&root) && work == root.join("recovery/r/send"))
            || (root == Path::new(l::PRIVATE_S30)
                && work == root.join("recovery/r/arrangement-2/send"))
    })
}
pub(in super::super) fn retention_until(
    work: &Path,
    dir: &Path,
    domain: usize,
    batch: usize,
    planned_until: u64,
) -> Result<u64> {
    if !l::is_s28_path(work) {
        return Ok(planned_until);
    }
    let selected = dir.join(format!("retention-until-{domain}-{batch}"));
    if !selected.exists() {
        // Old expected request bytes may already have reached a provider. Their
        // signed term cannot change under the retained request identity.
        let until = if dir.join(format!("expected-{domain}-{batch}")).exists() {
            planned_until
        } else if l::is_s28_capacity_path(work) {
            let root = l::current_local_root(work).ok_or(Error::Invalid)?;
            let raw = l::read(&root.join("funding-origin"), 8)?;
            let origin = u64::from_be_bytes(raw.as_slice().try_into().map_err(|_| Error::Invalid)?);
            origin
                .checked_add(w::S28Local::FUNDED_SECONDS)
                .ok_or(Error::Invalid)?
        } else {
            990
        };
        l::write(&selected, &until.to_be_bytes())?;
    }
    let raw = l::read(&selected, 8)?;
    let until = u64::from_be_bytes(raw.as_slice().try_into().map_err(|_| Error::Invalid)?);
    l::need(until > 0 && (l::is_s28_capacity_path(work) || until <= 1000))?;
    Ok(until)
}
pub(in super::super) fn expected_path(
    work: &Path,
    dir: &Path,
    domain: usize,
    batch: usize,
) -> PathBuf {
    if l::is_s28_path(work) {
        dir.join(format!("expected-actual-{domain}-{batch}"))
    } else {
        dir.join(format!("expected-{domain}-{batch}"))
    }
}

pub(super) fn upload_only(sender: &Path, recipient: &Path) -> bool {
    l::current_local_root(sender).is_some_and(|root| {
        if l::is_current_local_owner_root(&root)
            && multi_routes::route_work(sender, recipient, &root)
        {
            return true;
        }
        l::current_owner_names(&root).iter().any(|name| {
            (sender == root.join(name).join("send") && recipient == root.join(name).join("recv"))
                || (s30::is_root(&root)
                    && sender == root.join("recovery").join(name).join("send")
                    && recipient == root.join("recovery").join(name).join("recv"))
        }) || (root == Path::new(l::PRIVATE_S30)
            && ["q", "r"].iter().any(|role| {
                sender == root.join("recovery").join(role).join("arrangement-2/send")
                    && recipient == root.join("recovery").join(role).join("arrangement-2/recv")
            }))
    })
}
fn readmission_path(work: &Path, dir: &Path, domain: usize, ordinal: usize) -> Option<PathBuf> {
    if work == Path::new(l::PRIVATE_S30).join("p/send")
        && dir == work.join("native-2")
        && domain == 0
        && ordinal == 0
    {
        return Some(dir.join("readmission-0-00"));
    }
    let run = Path::new(l::PRIVATE_NAM_S09);
    let owner = work.parent()?.parent()?.parent()?;
    let hex = |path: &Path| {
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name.len() == 64
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
    };
    (domain < 2
        && (1..=7).contains(&ordinal)
        && [run.join("p"), run.join("recovery/q")]
            .iter()
            .any(|allowed| owner == allowed)
        && multi_routes::route_work(&owner.join("send"), work, run)
        && dir.parent() == Some(work.join("admitted-delivery").as_path())
        && hex(dir))
    .then(|| dir.join(format!("readmission-{domain}-{ordinal:02}")))
}
pub(in super::super) fn retained_admission_time(
    work: &Path,
    dir: &Path,
    domain: usize,
    ordinal: usize,
    original: u64,
) -> Result<u64> {
    if let Some(path) = readmission_path(work, dir, domain, ordinal) {
        if path.try_exists().map_err(|_| Error::StorageUnavailable)? {
            let time = u64::from_be_bytes(
                l::read(&path, 8)?
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Invalid)?,
            );
            l::need(time >= original.checked_add(40).ok_or(Error::Invalid)?)?;
            return Ok(time);
        }
    }
    Ok(original)
}
pub(in super::super) fn reservation_admission_time(
    coordinator: &Coordinator,
    dir: &Path,
    domain: usize,
    ordinal: usize,
    stage: &a::Permission,
    planned: &a::TicketFields,
) -> Result<u64> {
    if readmission_path(&coordinator.work, dir, domain, ordinal).is_none() {
        return Ok(planned.admitted_at);
    }
    checked_reservation_admission_time(
        &coordinator.work,
        dir,
        domain,
        ordinal,
        stage,
        planned,
        &coordinator.services[domain].endpoint,
        &coordinator.services[domain].enrollment.pin,
        coordinator.now()?,
        coordinator.s13.is_some(),
        &coordinator.m,
    )
}
pub(super) fn checked_reservation_admission_time(
    work: &Path,
    dir: &Path,
    domain: usize,
    ordinal: usize,
    stage: &a::Permission,
    planned: &a::TicketFields,
    endpoint: &Path,
    pin: &p::Pin,
    now: u64,
    admitted: bool,
    metrics: &Metrics,
) -> Result<u64> {
    let Some(path) = readmission_path(work, dir, domain, ordinal) else {
        return Ok(planned.admitted_at);
    };
    let retained = retained_admission_time(work, dir, domain, ordinal, planned.admitted_at)?;
    if retained == planned.admitted_at && now < planned.expires {
        return Ok(planned.admitted_at);
    }
    l::need(admitted)?;
    // A raw request under ACTIVE cannot create a new reservation. An existing
    // exact V row is returned before that barrier, so only Stale demonstrates
    // that this original request was not admitted. Keep that original evidence.
    let request = a::request(
        1,
        stage,
        planned.request,
        &a::reserve_body(
            planned.object,
            planned.length,
            planned.digest,
            planned.expires,
        ),
    )?;
    if retained != planned.admitted_at {
        // A timestamp alone is not the retained absence check. Reopen both
        // exact original records; never renew an expired readmission again.
        l::need(
            l::read(
                &dir.join(format!("readmission-request-{domain}-{ordinal:02}")),
                65536,
            )?
            .as_slice()
                == request.as_slice(),
        )?;
        let response = l::read(
            &dir.join(format!("readmission-response-{domain}-{ordinal:02}")),
            65536,
        )?;
        l::need(matches!(
            a::response_body(&response, 1, &planned.request),
            Err(Error::Stale)
        ))?;
        return Ok(retained);
    }
    stable_private_file(
        &dir.join(format!("readmission-request-{domain}-{ordinal:02}")),
        &request,
    )?;
    let response = l::exchange(endpoint, &request, 65536)?;
    stable_private_file(
        &dir.join(format!("readmission-response-{domain}-{ordinal:02}")),
        &response,
    )?;
    match a::response_body(&response, 1, &planned.request) {
        Err(Error::Stale) => (),
        Err(error) => return Err(error),
        Ok(ticket) => {
            a::Ticket::verify_retained_request_timing(ticket, pin, planned, now, metrics)?;
            return Err(Error::Stale);
        }
    }
    // The new term is prospective and single-use; the original timestamp,
    // grant, request, object and digest remain intact. The Store atomically
    // rejects a changed expiry if any prior V row appeared before this call.
    stable_private_file(&path, &now.to_be_bytes())?;
    Ok(now)
}
struct Owner {
    original: PathBuf,
    backend: PathBuf,
    receive: PathBuf,
    change: PathBuf,
}
fn i5_original_expected_pins(original: &[u8]) -> Result<[p::Id; 4]> {
    let mut reader = l::Cursor::new(original);
    reader.tag(b"CEC-DPOS-I5-ORIGINAL-PUBLIC-BINDINGS-v1\0")?;
    let genesis: p::Id = reader.array()?;
    let permit: p::Id = reader.array()?;
    let trust: p::Id = reader.array()?;
    let setup: p::Id = reader.array()?;
    reader.end()?;
    l::need(
        [genesis, permit, trust, setup]
            .iter()
            .all(|id| *id != [0; 32]),
    )?;
    Ok([genesis, permit, trust, setup])
}
fn i5_original_public_pins(root: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    l::need(l::is_dpos_i5_root(root))?;
    // Normal admitted setup retains these independent ORIGINAL expectations
    // before the first r kit export and loss. Neither imported kit bytes nor an
    // RPC/path/flag may create or replace this expected-identity file.
    let original = l::read(&root.join("original-public-bindings"), 256)?;
    let [genesis, permit, trust, setup] = i5_original_expected_pins(&original)?;
    for (path, limit, expected) in [
        (
            root.join("native/engine-genesis.json"),
            32 * 1024 * 1024,
            genesis,
        ),
        (
            root.join("native/pndr-local-authorization.json"),
            262144,
            permit,
        ),
    ] {
        l::inside(&path)?;
        pndr_mailbox::private_root(path.parent().ok_or(Error::Denied)?)?;
        let metadata = std::fs::symlink_metadata(&path).map_err(|_| Error::Denied)?;
        l::need(
            metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.mode() & 0o777 == 0o400
                && metadata.len() <= limit,
        )?;
        l::need(immutable_executable_hash(&path)? == expected)?;
    }
    for (path, limit, expected) in [
        (
            root.join("recovery/r/original-inputs/history-trust"),
            262144,
            trust,
        ),
        (root.join("provider-setup-inputs"), 32, setup),
    ] {
        l::need(p::hash(&l::read(&path, limit)?, &Metrics::default()) == expected)?;
    }
    Ok(())
}

fn i5_imported_owner(root: &Path, owner: &Owner) -> Result<Option<Owner>> {
    if !l::is_dpos_i5_root(root) {
        return Ok(None);
    }
    let inputs = root.join("recovery/r/original-inputs");
    let offline = root.join("original-owner-offline.json");
    // Presence is routing DATA only. Once the original device is offline,
    // missing imports must refuse; no fallback can reopen its credentials.
    let present = |path: &Path| -> Result<bool> {
        match std::fs::symlink_metadata(path) {
            Ok(m) => {
                l::need(!m.file_type().is_symlink())?;
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(Error::StorageUnavailable),
        }
    };
    if !present(&offline)? {
        l::need(!present(&inputs)?)?;
        return Ok(None);
    }
    i5_original_public_pins(root)?;
    l::need(
        owner.original == root.join("w/r/original")
            && owner.backend == root.join("w/r/recovery-backend")
            && owner.receive == root.join("w/r/receive-key.cipher")
            && owner.change == root.join("w/r/change-key.cipher"),
    )?;
    let kit = l::read(&inputs.join("service-recovery"), 16384)?;
    l::need(kit.as_slice() == l::read(&root.join("r/original-recovery-kit"), 16384)?.as_slice())?;
    l::need(
        l::read(&root.join("r/original-kit-binding"), 32)?.as_slice()
            == p::hash(&kit, &Metrics::default()),
    )?;
    l::need(
        l::read(&inputs.join("enrollment"), 16384)?.as_slice()
            == l::read(&root.join("r/own-receive-enrollment"), 16384)?.as_slice(),
    )?;
    let original: [u8; 160] = l::read(&inputs.join("original"), 160)?
        .as_slice()
        .try_into()
        .map_err(|_| Error::Invalid)?;
    let outgoing = l::read(&root.join("r/enrollment"), 16384)?;
    let configs = [
        l::read(&root.join("r/sa/config"), 16384)?,
        l::read(&root.join("r/sb/config"), 16384)?,
    ];
    pndr_mailbox::pndr_s28_grant::verify_local_archive_authority(
        &original,
        &outgoing,
        &kit,
        [&configs[0], &configs[1]],
        w::Capacity::DposI5LocalV1.identity(),
    )
    .map_err(|_| Error::Denied)?;
    Ok(Some(Owner {
        original: inputs.join("original"),
        backend: inputs.join("software-backend"),
        receive: inputs.join("receive-key-cipher"),
        change: inputs.join("change-key-cipher"),
    }))
}

fn same_pair_owner(root: &Path) -> Option<(usize, &'static str, &'static str, &'static str)> {
    if l::is_bob_same_pair_recovery_root(root) {
        Some((1, "q", "w/q", "restored/bob/original-inputs"))
    } else if l::is_dpos_same_pair_recovery_root(root) {
        Some((0, "p", "w/operator", "restored/operator/original-inputs"))
    } else {
        None
    }
}

fn recovery_imported_owner(root: &Path, owner: &Owner) -> Result<Option<Owner>> {
    let Some((_, label, wallet, inputs)) = same_pair_owner(root) else {
        return Ok(None);
    };
    let inputs = root.join(inputs);
    let wallet = root.join(wallet);
    let service = root.join(label);
    let offline = root.join("original-owner-offline.json");
    let present = |path: &Path| -> Result<bool> {
        match std::fs::symlink_metadata(path) {
            Ok(m) => {
                l::need(!m.file_type().is_symlink())?;
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(Error::StorageUnavailable),
        }
    };
    if !present(&offline)? {
        l::need(!present(&inputs)?)?;
        return Ok(None);
    }
    l::need(
        owner.original == wallet.join("original")
            && owner.backend == wallet.join("recovery-backend")
            && owner.receive == wallet.join("receive-key.cipher")
            && owner.change == wallet.join("change-key.cipher"),
    )?;
    // The marker only removes old-device routing. Actual authority is the
    // original provider enrollment, original kit digest and exact setup bytes.
    let kit = l::read(&inputs.join("service-recovery"), 16384)?;
    l::need(
        kit.as_slice() == l::read(&service.join("original-recovery-kit"), 16384)?.as_slice()
            && l::read(&service.join("original-kit-binding"), 32)?.as_slice()
                == p::hash(&kit, &Metrics::default())
            && l::read(&inputs.join("enrollment"), 16384)?.as_slice()
                == l::read(&service.join("own-receive-enrollment"), 16384)?.as_slice(),
    )?;
    let original: [u8; 160] = l::read(&inputs.join("original"), 160)?
        .as_slice()
        .try_into()
        .map_err(|_| Error::Invalid)?;
    let outgoing = l::read(&service.join("enrollment"), 16384)?;
    let configs = [
        l::read(&service.join("sa/config"), 16384)?,
        l::read(&service.join("sb/config"), 16384)?,
    ];
    pndr_mailbox::pndr_s28_grant::verify_local_archive_authority(
        &original,
        &outgoing,
        &kit,
        [&configs[0], &configs[1]],
        w::Capacity::DposI5LocalV1.identity(),
    )
    .map_err(|_| Error::Denied)?;
    Ok(Some(Owner {
        original: inputs.join("original"),
        backend: inputs.join("software-backend"),
        receive: inputs.join("receive-key-cipher"),
        change: inputs.join("change-key-cipher"),
    }))
}

fn setup_inputs(raw: &[u8], owners: &[Owner]) -> Result<Zeroizing<Vec<u8>>> {
    let mut inputs = Zeroizing::new(raw.to_vec());
    for owner in owners {
        for path in [
            &owner.original,
            &owner.backend,
            &owner.receive,
            &owner.change,
        ] {
            l::blob(&mut inputs, &l::read(path, 65536)?)?;
        }
    }
    Ok(inputs)
}

fn s18_bootstrap_bind(mounted: &File, exported: &File) -> Result<()> {
    use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
    let a = mounted.metadata().map_err(|_| Error::Denied)?;
    let b = exported.metadata().map_err(|_| Error::Denied)?;
    l::need(a.is_dir() && b.is_dir() && a.dev() == b.dev() && a.ino() == b.ino())?;
    for file in [mounted, exported] {
        let metadata = file.metadata().map_err(|_| Error::Denied)?;
        l::need(metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o7777 == 0o700)?;
        let mut filesystem: libc::statfs = unsafe { std::mem::zeroed() };
        l::need(
            unsafe { libc::fstatfs(file.as_raw_fd(), &mut filesystem) } == 0
                && filesystem.f_type == libc::TMPFS_MAGIC,
        )?;
    }
    Ok(())
}

fn s18_existing_file(path: &Path, maximum: u64, exact: Option<u64>) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    pndr_mailbox::private_root(path.parent().ok_or(Error::Denied)?)?;
    let metadata = std::fs::symlink_metadata(path).map_err(|_| Error::Denied)?;
    l::need(
        metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o7777 == 0o600
            && metadata.nlink() == 1
            && metadata.len() <= maximum
            && exact.is_none_or(|size| metadata.len() == size),
    )
}

fn s18_existing_provider_layout(root: &Path, locators: &[p::Id; 4]) -> Result<()> {
    for seed in [
        "service-a",
        "service-b",
        "domain-a",
        "domain-b",
        "session-a",
        "session-b",
        "session-c",
        "session-validator3",
    ] {
        s18_existing_file(&root.join(seed), 32, Some(32))?;
    }
    s18_existing_file(&root.join("funding-origin"), 8, Some(8))?;
    for name in ["p", "q", "r", "validator3"] {
        let endpoint = root.join(name);
        pndr_mailbox::private_root(&endpoint)?;
        for name in ["send", "recv", "own-recv", "routes"] {
            pndr_mailbox::private_root(&endpoint.join(name))?;
        }
        for name in [
            "archive-worker-pin",
            "enrollment",
            "own-receive-enrollment",
            "writer-context",
            "sender-original",
            "recipient-original",
            "own-receive-original",
            "original-recovery-kit",
            "original-kit-binding",
            "bootstrap-ready",
        ] {
            s18_existing_file(&endpoint.join(name), 16384, None)?;
        }
        for role in ["sa", "sb", "ra", "rb"] {
            let domain = endpoint.join(role);
            pndr_mailbox::private_root(&domain)?;
            s18_existing_file(&domain.join("config"), 16384, None)?;
            s18_existing_file(&domain.join("seed"), 32, Some(32))?;
            pndr_mailbox::private_root(&domain.join("db"))?;
        }
        for locator in locators {
            let route = endpoint.join("routes").join(hex_id(locator));
            pndr_mailbox::private_root(&route.join("recv"))?;
            s18_existing_file(&route.join("enrollment"), 16384, None)?;
        }
    }
    Ok(())
}

fn s18_retained_setup(raw: &[u8], retained: &[u8], inputs: &[u8], digest: &[u8]) -> Result<()> {
    l::need(raw == retained && digest == p::hash(inputs, &Metrics::default()))
}

fn s18_provider_bootstrap_after_loss(root: &Path, raw: &[u8], owners: &[Owner]) -> Result<bool> {
    l::need(l::is_swaps_s18_root(root) && owners.len() == 4)?;
    match std::fs::symlink_metadata(root.join("original-owner-offline.json")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(Error::Denied),
        Ok(_) => s18_existing_file(&root.join("original-owner-offline.json"), 65536, None)?,
    }
    s18_retained_provider_exports(root, raw, owners)?;
    Ok(true)
}

fn s18_retained_provider_exports(root: &Path, raw: &[u8], owners: &[Owner]) -> Result<()> {
    l::need(l::is_swaps_s18_root(root) && owners.len() == 4)?;
    // Provider provisioning has its own pre-loss export. The original plan's
    // /w paths must name that SAME private tmpfs bind, never source financial
    // custody or not-yet-created destination original-inputs. This is startup
    // DATA only; takeover/rebind retain their existing recovered-owner route.
    let exported = pndr_mailbox::private_root(&root.join("service-inputs/w"))?;
    let mounted = pndr_mailbox::private_root(&root.join("w"))?;
    s18_bootstrap_bind(&mounted, &exported)?;
    for name in ["p", "q", "r", "validator3"] {
        let owner = root.join("w").join(name);
        pndr_mailbox::private_root(&owner)?;
        match std::fs::symlink_metadata(owner.join("account")) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err(Error::Denied),
        }
    }
    s18_retained_setup(
        raw,
        &l::read(&root.join("provider-setup-plan"), 16384)?,
        &setup_inputs(raw, owners)?,
        &l::read(&root.join("provider-setup-inputs"), 32)?,
    )?;
    let mut locators = [[0; 32]; 4];
    for (locator, owner) in locators.iter_mut().zip(owners) {
        *locator = p::hash(&l::read(&owner.receive, 65536)?, &Metrics::default());
    }
    // The generic producer may create a fresh seed/domain/work directory when
    // absent. A stopped after-loss restart may only reopen its complete cut.
    s18_existing_provider_layout(root, &locators)?;
    Ok(())
}

enum PlanContext<'a> {
    Selected,
    ProviderStartup,
    ProtectedFinancial(&'a Driver),
}

struct Plan {
    root: PathBuf,
    clock: PathBuf,
    worker: PathBuf,
    worker_hash: p::Id,
    owners: Vec<Owner>,
}
impl Plan {
    fn parse(raw: &[u8]) -> Result<Self> {
        Self::parse_selected(raw, false)
    }
    fn parse_selected(raw: &[u8], swaps_s18: bool) -> Result<Self> {
        Self::parse_selected_context(raw, swaps_s18, PlanContext::Selected)
    }
    fn parse_provider_selected(raw: &[u8], swaps_s18: bool) -> Result<Self> {
        Self::parse_selected_context(raw, swaps_s18, PlanContext::ProviderStartup)
    }
    fn parse_workflow(raw: &[u8], driver: &Driver) -> Result<Self> {
        let root = l::current_local_root(&driver.sender.work).ok_or(Error::Denied)?;
        let swaps_s18 = l::is_swaps_s18_root(&root);
        let context = if swaps_s18
            && driver.sender.work.as_os_str() == root.join("q/send").as_os_str()
            && root
                .join("original-owner-offline.json")
                .try_exists()
                .map_err(|_| Error::Denied)?
        {
            PlanContext::ProtectedFinancial(driver)
        } else {
            PlanContext::Selected
        };
        Self::parse_selected_context(raw, swaps_s18, context)
    }
    fn parse_selected_context(
        raw: &[u8],
        swaps_s18: bool,
        context: PlanContext<'_>,
    ) -> Result<Self> {
        let mut r = l::Cursor::new(raw);
        r.tag(if swaps_s18 { SWAPS_S18_TAG } else { TAG })?;
        l::need(r.byte()? == 1)?;
        let root = r.path()?;
        l::need(l::is_swaps_s18_root(&root) == swaps_s18 && !l::is_dpos_s02_root(&root))?;
        if l::is_wallet_installed_root(&root) {
            l::require_wallet_installed_provider_namespace(&root)?;
        }
        let clock = r.path()?;
        let worker = PathBuf::from(std::str::from_utf8(r.blob(1000)?).map_err(|_| Error::Invalid)?);
        let worker_hash = r.array()?;
        let mut owners = Vec::new();
        let owner_count = if swaps_s18 {
            4
        } else if l::is_dpos_original_operator_root(&root) {
            1
        } else {
            3
        };
        for _ in 0..owner_count {
            owners.push(Owner {
                original: r.path()?,
                backend: r.path()?,
                receive: r.path()?,
                change: r.path()?,
            });
        }
        r.end()?;
        if l::is_dpos_s06_root(&root)
            || l::is_wallet_gui_s25_root(&root)
            || l::is_wallet_installed_root(&root)
            || swaps_s18
        {
            for (owner, name) in owners.iter().zip(l::current_owner_names(&root)) {
                let base = root.join("w").join(name);
                l::need(
                    owner.original == base.join("original")
                        && owner.backend == base.join("recovery-backend")
                        && owner.receive == base.join("receive-key.cipher")
                        && owner.change == base.join("change-key.cipher"),
                )?;
            }
        }
        if l::is_dpos_p6_root(&root) {
            for (owner, name) in owners.iter().zip(["sender", "recipient", "onward"]) {
                let base = root.join("w").join(name);
                l::need(
                    owner.original == base.join("original")
                        && owner.backend == base.join("recovery-backend")
                        && owner.receive == base.join("receive-key.cipher")
                        && owner.change == base.join("change-key.cipher"),
                )?;
            }
        }
        if l::is_dpos_original_operator_root(&root) {
            let owner = &owners[0];
            let base = root.join("w/operator");
            l::need(
                owner.original == base.join("original")
                    && owner.backend == base.join("recovery-backend")
                    && owner.receive == base.join("receive-key.cipher")
                    && owner.change == base.join("change-key.cipher"),
            )?;
        }
        l::need(
            l::current_local_root(&root).as_ref() == Some(&root)
                && clock == root.join("clock")
                && worker.is_absolute()
                && worker_hash != [0; 32],
        )?;
        for owner in &owners {
            for path in [
                &owner.original,
                &owner.backend,
                &owner.receive,
                &owner.change,
            ] {
                l::need(l::is_s28_path(path) && path.starts_with(&root))?;
            }
        }
        if owners.len() == 3
            && let Some(imported) = i5_imported_owner(&root, &owners[2])?
        {
            owners[2] = imported;
            l::need(raw == l::read(&root.join("provider-setup-plan"), 16384)?.as_slice())?;
            // Retain the ORIGINAL raw plan in the digest. Only identical
            // original kit bytes may substitute for the lost device's inputs.
            let actual = p::hash(&setup_inputs(raw, &owners)?, &Metrics::default());
            l::need(l::read(&root.join("provider-setup-inputs"), 32)?.as_slice() == actual)?;
        }
        let retained_s18 = match context {
            PlanContext::Selected => false,
            PlanContext::ProviderStartup => {
                swaps_s18 && s18_provider_bootstrap_after_loss(&root, raw, &owners)?
            }
            PlanContext::ProtectedFinancial(driver) => {
                l::need(swaps_s18)?;
                s18_protected_financial_plan(&root, raw, &owners, driver)?;
                true
            }
        };
        if !retained_s18
            && let Some((index, _, _, _)) = same_pair_owner(&root)
            && let Some(imported) = recovery_imported_owner(&root, &owners[index])?
        {
            owners[index] = imported;
            l::need(raw == l::read(&root.join("provider-setup-plan"), 16384)?.as_slice())?;
            let actual = p::hash(&setup_inputs(raw, &owners)?, &Metrics::default());
            l::need(l::read(&root.join("provider-setup-inputs"), 32)?.as_slice() == actual)?;
        }
        let originals: Vec<_> = owners
            .iter()
            .map(|o| l::read(&o.original, 160))
            .collect::<Result<_>>()?;
        l::need(
            originals
                .iter()
                .all(|o| o.len() == 160 && o[..128] == originals[0][..128])
                && originals.iter().enumerate().all(|(index, original)| {
                    originals[..index].iter().all(|prior| prior != original)
                }),
        )?;
        Ok(Self {
            root,
            clock,
            worker,
            worker_hash,
            owners,
        })
    }
}

pub(super) fn nam_replacement_key_digests(root: &Path) -> Result<[p::Id; 2]> {
    l::need(root == Path::new(l::PRIVATE_NAM_S09))?;
    let plan = Plan::parse(&l::read(&root.join("provider-setup-plan"), 16384)?)?;
    Ok([
        p::hash(
            &l::read(&plan.owners[0].receive, 65536)?,
            &Metrics::default(),
        ),
        p::hash(
            &l::read(&plan.owners[1].change, 65536)?,
            &Metrics::default(),
        ),
    ])
}
fn s18_rebind_paths(root: &Path, sender: &Path, recipient: &Path) -> Result<[PathBuf; 3]> {
    l::need(
        l::is_swaps_s18_root(root)
            && sender == root.join("q/send")
            && recipient == root.join("q/recv"),
    )?;
    let inputs = root.join("q/restore-inputs");
    Ok([
        inputs.join("original"),
        inputs.join("software-backend"),
        inputs.join("service-recovery"),
    ])
}

fn i5_recovery_enrollment(driver: &Driver, recipient: &RecipientDelivery) -> Result<Vec<u8>> {
    let mut out = b"PNDRS17EN\x01".to_vec();
    l::blob(&mut out, &checked(driver.sender.pair.encode())?)?;
    l::blob(&mut out, &checked(recipient.pair.encode())?)?;
    for domain in 0..2 {
        enrollment(
            &mut out,
            &recipient.services[domain].catalog,
            driver.domains[domain],
        )?;
        enrollment(
            &mut out,
            &driver.sender.services[domain].catalog,
            driver.domains[domain],
        )?;
    }
    Ok(out)
}

fn s18_rebind_owner_context(driver: &Driver) -> Result<[PathBuf; 3]> {
    let root = l::current_local_root(&driver.sender.work).ok_or(Error::Denied)?;
    let own = driver.own_receive.as_ref().ok_or(Error::Denied)?;
    let paths = s18_financial_owner_paths(&root, &driver.sender.work, &own.work)?;
    l::need(
        driver.replacement.is_none()
            && driver.sender.pair.capacity == w::Capacity::DposI5LocalV1
            && own.pair.capacity == w::Capacity::DposI5LocalV1
            && own.pair.original == driver.sender.pair.original,
    )?;
    s18_existing_file(&root.join("original-owner-offline.json"), 65536, None)?;
    let provider = pndr_mailbox::private_root(&root.join("q"))?;
    s18_bootstrap_bind(&provider, &provider)?;
    let mounted = pndr_mailbox::private_root(&root.join("w"))?;
    let exported = pndr_mailbox::private_root(&root.join("service-inputs/w"))?;
    s18_bootstrap_bind(&mounted, &exported)?;
    match std::fs::symlink_metadata(root.join("w/q/account")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        _ => return Err(Error::Denied),
    }
    l::need(
        i5_recovery_enrollment(driver, own)?.as_slice()
            == l::read(&root.join("q/own-receive-enrollment"), 16384)?.as_slice(),
    )?;
    Ok(paths)
}

fn s18_financial_owner_paths(
    root: &Path,
    sender: &Path,
    own_receive: &Path,
) -> Result<[PathBuf; 3]> {
    let paths = s18_rebind_paths(root, sender, &root.join("q/recv"))?;
    l::need(own_receive.as_os_str() == root.join("q/own-recv").as_os_str())?;
    Ok(paths)
}

fn s18_rebind_context(driver: &Driver) -> Result<[PathBuf; 3]> {
    let paths = s18_rebind_owner_context(driver)?;
    let root = l::current_local_root(&driver.sender.work).ok_or(Error::Denied)?;
    s18_rebind_paths(&root, &driver.sender.work, &driver.recipient.work)?;
    l::need(
        driver.recipient.pair.capacity == w::Capacity::DposI5LocalV1
            && i5_recovery_enrollment(driver, &driver.recipient)?.as_slice()
                == l::read(&root.join("q/enrollment"), 16384)?.as_slice(),
    )?;
    Ok(paths)
}

/// Financial use of the retained exports additionally requires the original
/// recovered factors and the authenticated current successor of the saved FENCE.
/// A provider-startup plan alone never grants this route.
fn s18_protected_financial_plan(
    root: &Path,
    raw: &[u8],
    owners: &[Owner],
    driver: &Driver,
) -> Result<()> {
    l::need(l::current_local_root(&driver.sender.work).as_deref() == Some(root))?;
    let paths = s18_rebind_owner_context(driver)?;
    s18_retained_provider_exports(root, raw, owners)?;
    let inputs = pndr_mailbox::private_root(paths[0].parent().ok_or(Error::Denied)?)?;
    s18_bootstrap_bind(&inputs, &inputs)?;
    let original = l::read(&paths[0], 160)?;
    let backend = l::read(&paths[1], 234)?;
    let kit = l::read(&paths[2], 16384)?;
    s18_financial_factor_binding(
        [&original, &backend, &kit],
        [
            &l::read(&owners[1].original, 160)?,
            &l::read(&owners[1].backend, 234)?,
        ],
        &driver.sender.pair.original,
        &l::read(&root.join("q/original-recovery-kit"), 16384)?,
        &l::read(&root.join("q/original-kit-binding"), 32)?,
    )?;
    let outgoing = l::read(&root.join("q/enrollment"), 16384)?;
    let configs = [
        l::read(&root.join("q/sa/config"), 16384)?,
        l::read(&root.join("q/sb/config"), 16384)?,
    ];
    pndr_mailbox::pndr_s28_grant::verify_local_archive_authority(
        &driver.sender.pair.original,
        &outgoing,
        &kit,
        [&configs[0], &configs[1]],
        w::Capacity::DposI5LocalV1.identity(),
    )
    .map_err(|_| Error::Denied)?;
    let fence = v::Transaction::parse(
        &l::read(
            &driver.sender.work.join("fence/committed"),
            driver.sender.pair.capacity.max_body(),
        )?,
        &driver.sender.pair,
    )?;
    let proof = certificate(&driver.sender.pair, &fence)?;
    let writers = s19::saved_fence_writers(&driver.sender, &proof)?;
    let current = driver.sender.current()?;
    certificate(&driver.sender.pair, &current)?;
    l::need(
        current.statement == fence.statement
            || (current.statement.kind == w::PUBLISH
                && current.statement.pair == fence.statement.pair
                && writers.iter().all(|writer| {
                    current.statement.generation == writer.fields().generation
                        && current.statement.session == writer.fields().session
                })),
    )
}

fn s18_financial_factor_binding(
    factors: [&[u8]; 3],
    exported: [&[u8]; 2],
    original: &[u8; 160],
    kit: &[u8],
    kit_digest: &[u8],
) -> Result<()> {
    l::need(
        factors[0] == original
            && factors[0] == exported[0]
            && factors[1].len() == 234
            && factors[1] == exported[1]
            && !factors[2].is_empty()
            && factors[2] == kit
            && kit_digest == p::hash(kit, &Metrics::default()),
    )
}

fn s18_inline_rebind_factors(body: &[u8], original: &[u8; 160]) -> Result<[Zeroizing<Vec<u8>>; 3]> {
    let mut request = l::Cursor::new(body);
    request.tag(b"PNDRW09REBIND\x01")?;
    let factors = [
        Zeroizing::new(request.blob(160)?.to_vec()),
        Zeroizing::new(request.blob(234)?.to_vec()),
        Zeroizing::new(request.blob(16384)?.to_vec()),
    ];
    request.end()?;
    l::need(
        factors[0].as_slice() == original && factors[1].len() == 234 && !factors[2].is_empty(),
    )?;
    Ok(factors)
}

fn s18_rebind_stage_with(
    paths: &[PathBuf; 3],
    factors: &[Zeroizing<Vec<u8>>; 3],
    mut stable: impl FnMut(&Path, &[u8]) -> Result<()>,
) -> Result<Vec<u8>> {
    let mut normalized = Vec::new();
    for (path, bytes) in paths.iter().zip(factors) {
        stable(path, bytes)?;
        path_blob(&mut normalized, path)?;
    }
    Ok(normalized)
}

/// Carry only recovered original factors into the already retained provider's
/// private tmpfs. This does not expose the destination wallet or select a new
/// kit, pair, enrollment, writer generation, term or service grant.
pub(super) fn s18_rebind_inputs(driver: &Driver, body: &[u8]) -> Result<Vec<u8>> {
    let paths = s18_rebind_context(driver)?;
    let factors = s18_inline_rebind_factors(body, &driver.sender.pair.original)?;
    let root = driver.sender.work.parent().ok_or(Error::Denied)?;
    l::need(
        factors[2].as_slice() == l::read(&root.join("original-recovery-kit"), 16384)?.as_slice()
            && l::read(&root.join("original-kit-binding"), 32)?.as_slice()
                == p::hash(&factors[2], &Metrics::default()),
    )?;
    let inputs = paths[0].parent().ok_or(Error::Denied)?;
    s26::directory(inputs)?;
    let directory = pndr_mailbox::private_root(inputs)?;
    s18_bootstrap_bind(&directory, &directory)?;
    s18_rebind_stage_with(&paths, &factors, s26::stable)
}

fn gui_s25_rebind_context(driver: &Driver) -> Result<[PathBuf; 3]> {
    let root = l::current_local_root(&driver.sender.work).ok_or(Error::Denied)?;
    let q = root.join("q");
    let own = driver.own_receive.as_ref().ok_or(Error::Denied)?;
    l::need(
        l::is_wallet_gui_s25_root(&root)
            && driver.sender.work.as_os_str() == q.join("send").as_os_str()
            && driver.recipient.work.as_os_str() == q.join("recv").as_os_str()
            && own.work.as_os_str() == q.join("own-recv").as_os_str()
            && driver.replacement.is_none()
            && driver.sender.pair.capacity == w::Capacity::DposI5LocalV1
            && driver.recipient.pair.capacity == w::Capacity::DposI5LocalV1
            && own.pair.capacity == w::Capacity::DposI5LocalV1
            && own.pair.original == driver.sender.pair.original
            && i5_recovery_enrollment(driver, own)?.as_slice()
                == l::read(&q.join("own-receive-enrollment"), 16384)?.as_slice()
            && i5_recovery_enrollment(driver, &driver.recipient)?.as_slice()
                == l::read(&q.join("enrollment"), 16384)?.as_slice(),
    )?;
    let directory = pndr_mailbox::private_root(&q)?;
    s18_bootstrap_bind(&directory, &directory)?;
    // Only these three exact recovered factors may enter q's existing service
    // namespace. The destination process need never mount the old wallet or w/q.
    let inputs = q.join("restore-inputs");
    Ok(["original", "software-backend", "service-recovery"].map(|leaf| inputs.join(leaf)))
}

fn gui_s25_rebind_kit(driver: &Driver, kit: &[u8]) -> Result<()> {
    let q = driver.sender.work.parent().ok_or(Error::Denied)?;
    l::need(
        kit == l::read(&q.join("original-recovery-kit"), 16384)?.as_slice()
            && l::read(&q.join("original-kit-binding"), 32)?.as_slice()
                == p::hash(kit, &Metrics::default()),
    )
}

pub(super) fn gui_s25_rebind_inputs(driver: &Driver, body: &[u8]) -> Result<Vec<u8>> {
    let paths = gui_s25_rebind_context(driver)?;
    let factors = s18_inline_rebind_factors(body, &driver.sender.pair.original)?;
    gui_s25_rebind_kit(driver, &factors[2])?;
    let inputs = paths[0].parent().ok_or(Error::Denied)?;
    s26::directory(inputs)?;
    let directory = pndr_mailbox::private_root(inputs)?;
    s18_bootstrap_bind(&directory, &directory)?;
    s18_rebind_stage_with(&paths, &factors, s26::stable)
}

pub(super) fn i5_recovery_inputs(driver: &Driver) -> Result<Option<[PathBuf; 3]>> {
    if driver.sender.pair.capacity != w::Capacity::DposI5LocalV1 {
        return Ok(None);
    }
    if l::current_local_root(&driver.sender.work)
        .is_some_and(|root| l::is_wallet_gui_s25_root(&root))
    {
        let paths = gui_s25_rebind_context(driver)?;
        l::need(
            l::read(&paths[0], 160)?.as_slice() == driver.sender.pair.original
                && l::read(&paths[1], 234)?.len() == 234,
        )?;
        gui_s25_rebind_kit(driver, &l::read(&paths[2], 16384)?)?;
        return Ok(Some(paths));
    }
    if l::current_local_root(&driver.sender.work).is_some_and(|root| l::is_swaps_s18_root(&root)) {
        let paths = s18_rebind_context(driver)?;
        let root = driver.sender.work.parent().ok_or(Error::Denied)?;
        l::need(
            l::read(&paths[0], 160)?.as_slice() == driver.sender.pair.original
                && l::read(&paths[1], 234)?.len() == 234
                && l::read(&paths[2], 16384)?.as_slice()
                    == l::read(&root.join("original-recovery-kit"), 16384)?.as_slice(),
        )?;
        return Ok(Some(paths));
    }
    if let Some(root) = l::current_local_root(&driver.sender.work).filter(|root| {
        l::is_wallet_s01b_root(root)
            || l::is_dpos_s02_root(root)
            || ((l::is_dpos_b04_root(root) || l::is_dpos_b06_root(root))
                || l::is_wallet_s09_root(root)
                || l::is_wallet_s05b_root(root)
                || l::is_wallet_gui_s11_root(root)
                || (l::is_wallet_s07r1_root(root) || l::is_wallet_w06_s10_root(root))
                || (l::is_wallet_w06_s06_root(root) || l::is_wallet_w06_s09_root(root)))
            || l::is_wallet_s10_root(root)
    }) {
        super::wallet_s01b::admission(&root)?;
        l::need(
            driver.sender.work == root.join("p/send")
                && driver.recipient.work == root.join("p/recv")
                && driver.recipient.pair.original == driver.sender.pair.original,
        )?;
        let base = root.join("p/restore-inputs");
        return Ok(Some([
            base.join("original"),
            base.join("software-backend"),
            base.join("service-recovery"),
        ]));
    }
    if l::current_local_root(&driver.sender.work).is_some_and(|root| w03_staged::is_root(&root)) {
        return w03_staged::recovery_inputs(driver).map(Some);
    }
    let recovery_root = l::current_local_root(&driver.sender.work)
        .filter(|root| l::is_current_same_pair_recovery_root(root));
    let root = recovery_root
        .as_deref()
        .unwrap_or(Path::new(l::PRIVATE_DPOS_I5));
    let selected = same_pair_owner(root);
    let label = selected.map_or("r", |(_, label, _, _)| label);
    l::need(
        driver.replacement.is_none()
            && driver.sender.work == root.join(label).join("send")
            && driver.recipient.work == root.join(label).join("recv")
            && driver.recipient.pair.capacity == w::Capacity::DposI5LocalV1,
    )?;
    let raw = l::read(&root.join("provider-setup-plan"), 16384)?;
    let plan = Plan::parse_selected(&raw, l::is_swaps_s18_root(root))?;
    let owner = &plan.owners[selected.map_or(2, |(index, _, _, _)| index)];
    let inputs =
        root.join(selected.map_or("recovery/r/original-inputs", |(_, _, _, inputs)| inputs));
    l::need(
        owner.original == inputs.join("original")
            && owner.backend == inputs.join("software-backend")
            && l::read(&owner.original, 160)?.as_slice() == driver.sender.pair.original,
    )?;
    let own = driver.own_receive.as_ref().ok_or(Error::Denied)?;
    l::need(
        own.pair.original == driver.sender.pair.original
            && own.pair.capacity == w::Capacity::DposI5LocalV1,
    )?;
    l::need(
        i5_recovery_enrollment(driver, own)?.as_slice()
            == l::read(&inputs.join("enrollment"), 16384)?.as_slice()
            && i5_recovery_enrollment(driver, &driver.recipient)?.as_slice()
                == l::read(&root.join(label).join("enrollment"), 16384)?.as_slice(),
    )?;
    Ok(Some([
        owner.original.clone(),
        owner.backend.clone(),
        inputs.join("service-recovery"),
    ]))
}

pub(super) fn same_catalog_scope(a: &c::Enrollment, b: &c::Enrollment) -> bool {
    a.pin().network() == b.pin().network()
        && a.pin().service() == b.pin().service()
        && a.pin().public_key() == b.pin().public_key()
        && a.namespace() == b.namespace()
        && a.catalog() == b.catalog()
        && a.config_digest() == b.config_digest()
        && a.account() == b.account()
        && a.policy() == b.policy()
        && a.generation() == b.generation()
        && a.max_events() == b.max_events()
        && a.discover().bytes() == b.discover().bytes()
        && a.read().bytes() == b.read().bytes()
}

pub(in super::super) fn checked_catalog_head(
    response: &[u8],
    enrollment: &c::Enrollment,
    challenge: &p::Id,
    metrics: &Metrics,
) -> Result<c::Head> {
    let result = c::response_body(response, 1, challenge)
        .and_then(|raw| c::Head::verify(raw, enrollment, challenge, metrics));
    if result.is_err() {
        let family = match response.get(4..13) {
            Some(b"PNDRS09R\x01") => "S09",
            Some(b"PNDRS11R\x01") => "S11",
            _ => "OTHER",
        };
        eprintln!(
            "CURRENT_LOCAL_CATALOG_HEAD_FAIL family={family} op={} error={} len={} query_matches={}",
            response.get(13).copied().unwrap_or(255),
            response.get(14).copied().unwrap_or(255),
            response.len(),
            response.get(15..47) == Some(challenge.as_slice()),
        );
    }
    result
}

struct Providers {
    children: Vec<Child>,
    root: PathBuf,
}
fn provider_plan_path(root: &Path, domain: u8, request: &[u8]) -> PathBuf {
    if w03_staged::is_root(root) || root == Path::new(l::PRIVATE_NAM_S09) {
        // Original enrollment adds standby scopes to a later child request.
        // Keep each exact request immutable without rewriting its predecessor;
        // the provider parser still authenticates the required role/path shape.
        root.join(format!(
            "provider-{domain}-{}.plan",
            hex_id(&p::hash(request, &Metrics::default()))
        ))
    } else {
        root.join(format!("provider-{domain}.plan"))
    }
}
impl Providers {
    fn start(
        root: &Path,
        clock: &Path,
        roots: &[PathBuf],
        scopes: &[(PathBuf, c::Enrollment)],
    ) -> Result<Self> {
        // One authenticated HEAD per exact namespace. No empty connections are
        // left occupying the provider's two bounded workers before inventory.
        let mut readiness = Vec::<(&Path, &c::Enrollment)>::new();
        for (endpoint, enrollment) in scopes {
            if let Some((_, previous)) = readiness
                .iter()
                .find(|(path, _)| *path == endpoint.as_path())
            {
                l::need(same_catalog_scope(previous, enrollment))?;
            } else {
                readiness.push((endpoint.as_path(), enrollment));
            }
        }
        l::need(
            readiness.len() == roots.len()
                && roots.iter().all(|root| {
                    readiness
                        .iter()
                        .any(|(endpoint, _)| *endpoint == root.join("m.sock"))
                }),
        )?;
        for namespace in roots {
            s26::stale_socket(&namespace.join("m.sock"))?;
        }
        let mut owned = Self {
            children: Vec::new(),
            root: root.to_owned(),
        };
        let executable = std::env::current_exe().map_err(|_| Error::StorageUnavailable)?;
        let repair_maintainer = protection_repair::prepare_maintainer(root)?;
        for domain in 0..2 {
            let swaps_s18 = l::is_swaps_s18_root(root);
            let mut request = if swaps_s18 { SWAPS_S18_TAG } else { TAG }.to_vec();
            request.push(2);
            path_blob(&mut request, root)?;
            path_blob(&mut request, clock)?;
            request.push(domain);
            for index in (0..roots.len()).step_by(2) {
                path_blob(&mut request, &roots[index + domain as usize])?;
            }
            if let Some(public_key) = repair_maintainer {
                request.extend(public_key);
            }
            let plan = provider_plan_path(root, domain, &request);
            s26::stable(&plan, &request)?;
            let capture = |suffix: &str| {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(root.join(format!(
                        "provider-{domain}-{}.{suffix}",
                        hex_id(&l::random()?)
                    )))
                    .map_err(|_| Error::StorageUnavailable)
            };
            let child = Command::new(&executable)
                .arg(if swaps_s18 {
                    "--swaps-s18-current"
                } else {
                    "--local-current"
                })
                .arg(&plan)
                .env_clear()
                .stdin(Stdio::null())
                .stdout(capture("stdout")?)
                .stderr(capture("stderr")?)
                .spawn()
                .map_err(|_| Error::StorageUnavailable)?;
            owned.children.push(child);
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        for (endpoint, enrollment) in readiness {
            // Only an absent listener is retried. Any reply, malformed framing,
            // foreign context or failed signature remains a hard startup error.
            loop {
                owned.check()?;
                l::need(Instant::now() < deadline)?;
                if std::fs::symlink_metadata(endpoint).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let challenge = l::random()?;
            let request = c::request(1, enrollment.discover(), challenge, &[])?;
            let response = l::exchange_catalog_head_until(endpoint, &request, deadline)?;
            checked_catalog_head(&response, enrollment, &challenge, &Metrics::default())?;
        }
        owned.check()?;
        Ok(owned)
    }
    fn check(&mut self) -> Result<()> {
        for child in &mut self.children {
            l::need(
                child
                    .try_wait()
                    .map_err(|_| Error::StorageUnavailable)?
                    .is_none(),
            )?;
        }
        Ok(())
    }
    fn finish(&mut self) -> Result<()> {
        let mut good = true;
        for (index, mut child) in self.children.drain(..).enumerate() {
            unsafe {
                libc::kill(child.id() as i32, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(10);
            let status = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break Some(status),
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    _ => {
                        let _ = child.kill();
                        break child.wait().ok();
                    }
                }
            };
            if let Some(status) = status {
                good &= status.success();
                let path = self
                    .root
                    .join(format!("provider-{index}-{}.exit", hex_id(&l::random()?)));
                l::write(&path, &status.into_raw().to_be_bytes())?;
            } else {
                good = false;
            }
        }
        l::need(good)
    }
}
impl Drop for Providers {
    fn drop(&mut self) {
        if self.finish().is_err() {
            eprintln!("CURRENT_LOCAL_PROVIDER_CLOSE_FAILED");
        }
    }
}
fn provider(raw: &[u8]) -> Result<()> {
    let swaps_s18 = raw.starts_with(SWAPS_S18_TAG);
    let mut r = l::Cursor::new(raw);
    r.tag(if swaps_s18 { SWAPS_S18_TAG } else { TAG })?;
    l::need(r.byte()? == 2)?;
    let root = r.path()?;
    let clock = r.path()?;
    let domain = r.byte()?;
    l::need(
        l::current_local_root(&root).as_ref() == Some(&root)
            && clock == root.join("clock")
            && domain < 2
            && l::is_swaps_s18_root(&root) == swaps_s18,
    )?;
    let s02 = l::is_dpos_s02_root(&root);
    if s02 {
        super::wallet_s01b::admission(&root)?;
    }
    let mut names: Vec<&str> = if w03_staged::is_root(&root) {
        let mut names = if domain == 0 {
            vec!["p/sa", "p/ra"]
        } else {
            vec!["p/sb", "p/rb"]
        };
        if !s02 && root.join("q/own-receive-enrollment").exists() {
            names.extend(if domain == 0 {
                ["q/sa", "q/ra"]
            } else {
                ["q/sb", "q/rb"]
            });
        }
        names
    } else if l::is_dpos_original_operator_root(&root) {
        if domain == 0 {
            vec!["p/sa", "p/ra"]
        } else {
            vec!["p/sb", "p/rb"]
        }
    } else if l::is_current_local_owner_root(&root) {
        if domain == 0 {
            vec!["p/sa", "p/ra", "q/sa", "q/ra", "r/sa", "r/ra"]
        } else {
            vec!["p/sb", "p/rb", "q/sb", "q/rb", "r/sb", "r/rb"]
        }
    } else if domain == 0 {
        vec!["p/sa", "p/ra", "q/sa", "q/ra", "r/sa"]
    } else {
        vec!["p/sb", "p/rb", "q/sb", "q/rb", "r/sb"]
    };
    if swaps_s18 {
        names.extend(if domain == 0 {
            ["validator3/sa", "validator3/ra"]
        } else {
            ["validator3/sb", "validator3/rb"]
        });
    }
    if root == Path::new(l::PRIVATE_NAM_S09)
        && root.join("q/original-replacement-bootstrap").exists()
    {
        names.extend(if domain == 0 {
            ["q/sc", "q/rc", "p/rc", "p/sc"]
        } else {
            ["q/sd", "q/rd", "p/rd", "p/sd"]
        });
    }
    let mut nodes = Vec::new();
    let mut selected = Vec::new();
    for name in names {
        let path = r.path()?;
        l::need(path == root.join(name))?;
        selected.push(path);
    }
    let _repair_maintainer: Option<p::Id> =
        if root == Path::new(pndr_mailbox::pndr_s28_grant::WALLET_W21_W27_S04_ROOT) {
            Some(r.array()?)
        } else {
            None
        };
    r.end()?;
    #[cfg(feature = "s04-disposable-fixture")]
    let mut disposable = None;
    for path in selected {
        s26::stale_socket(&path.join("m.sock"))?;
        let node = Node::open_with_clock(
            &path,
            Arc::new(Metrics::default()),
            Arc::new(l::LogicalClock(clock.clone())),
        )?;
        if l::is_swaps_s08_root(&root) {
            node.control().require_original_catalog_delivery()?;
        }
        #[cfg(feature = "s04-disposable-fixture")]
        if root == Path::new(pndr_mailbox::pndr_s28_grant::WALLET_W21_W27_S04_ROOT)
            && path == root.join("q/ra")
        {
            disposable = Some(node.control());
        }
        nodes.push(node);
    }
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    let flag = Arc::new(AtomicBool::new(false));
    let mut threads = Vec::new();
    let s28_batches = l::is_s28_path(&root);
    for node in nodes {
        let flag = flag.clone();
        threads.push(std::thread::spawn(move || {
            if s28_batches {
                node.serve_current_s28_batches(flag)
            } else {
                node.serve(flag)
            }
        }));
    }
    let monitor = (|| {
        while !STOP.load(Ordering::SeqCst) && threads.iter().all(|t| !t.is_finished()) {
            #[cfg(feature = "s04-disposable-fixture")]
            if let Some(control) = disposable.as_ref() {
                use pndr_mailbox::copy_repair::{RepairSelection, SELECTION_LEN};

                let request = root.join("s04-copy-repair");
                if request.try_exists().map_err(|_| Error::StorageUnavailable)? {
                    let raw = l::read(&request, SELECTION_LEN)?;
                    control.omit_disposable_copy(
                        &RepairSelection::parse(&raw)?,
                        _repair_maintainer.ok_or(Error::Denied)?,
                    )?;
                    protection_repair::publish_fixture_file(
                        &root,
                        "s04-copy-lost",
                        &p::hash(&raw, &Metrics::default()),
                    )?;
                    disposable = None;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    })();
    flag.store(true, Ordering::SeqCst);
    let mut good = true;
    for child in threads {
        good &= matches!(child.join(), Ok(Ok(())));
    }
    monitor?;
    l::need(good)
}

/// Private diagnostic projection, not a capacity or monetary authorization.
pub(super) fn prefix_capacity(driver: &Driver) -> Result<Vec<u8>> {
    l::need(upload_only(&driver.sender.work, &driver.recipient.work))?;
    let mut out = b"PNDRCURRENTPREFIX\x01".to_vec();
    out.extend(checked(driver.sender.pair.identity())?);
    out.extend(driver.publication_serial.to_be_bytes());
    for domain in 0..2 {
        let sender = driver.sender.catalog(domain)?;
        let recipient = driver.recipient.catalog(domain)?;
        for prefix in [&sender, &recipient] {
            let bytes = prefix.objects().iter().try_fold(0u64, |sum, receipt| {
                sum.checked_add(u64::from(receipt.fields().length))
                    .ok_or(Error::Busy)
            })?;
            out.extend(prefix.count().to_be_bytes());
            out.extend((prefix.objects().len() as u64).to_be_bytes());
            out.extend((prefix.retained_sets().len() as u64).to_be_bytes());
            out.extend(bytes.to_be_bytes());
        }
    }
    Ok(out)
}
fn checked_stages(
    driver: &Driver,
    sender: &c::VerifiedCatalogPrefix,
    recipient: Option<&c::VerifiedCatalogPrefix>,
    domain: usize,
) -> Result<()> {
    let scopes = std::iter::once((&driver.sender.work, sender))
        .chain(recipient.map(|prefix| (&driver.recipient.work, prefix)));
    for (work, prefix) in scopes {
        let mut count = 0;
        // An installed successor requires its complete retained binding even
        // when every recovery filename has disappeared since startup.
        let successor = work == &driver.sender.work
            && driver.sender.services.iter().any(|service| {
                service.writer.as_ref().is_some_and(|writer| {
                    *writer.fields()
                        != cap_fields(
                            &service.enrollment,
                            j::WRITER,
                            service.enrollment.lane.writer_generation,
                            service.enrollment.lane.writer_session,
                            service.enrollment.lane.writer_grant,
                        )
                })
            });
        let s08 = l::current_local_root(&driver.sender.work)
            .is_some_and(|root| l::is_wallet_s08_root(&root) || l::is_wallet_w06_s09_root(&root));
        let s09 = l::current_local_root(&driver.sender.work)
            .is_some_and(|root| l::is_wallet_w06_s09_root(&root));
        let s08_recovered = if successor && s08 {
            Some(if s09 {
                s19::checked_s09_recovered_entries(driver, prefix, domain)?
            } else {
                s19::checked_s08_recovered_entries(driver, prefix, domain)?
            })
        } else {
            None
        };
        let mut recovered = if successor && !s08 {
            Some(s19::checked_i5_recovered_entries(driver, prefix, domain)?)
        } else {
            None
        };
        for entry in std::fs::read_dir(work).map_err(|_| Error::StorageUnavailable)? {
            count += 1;
            l::need(count <= { 2 * w::S28Local::MAX_PUBLICATIONS + 8 })?;
            let entry = entry.map_err(|_| Error::StorageUnavailable)?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| Error::Invalid)?;
            if work == &driver.sender.work
                && s08_recovered
                    .as_ref()
                    .is_some_and(|names| names.contains(&name))
            {
                continue;
            }
            if work == &driver.sender.work
                && (name == "fence"
                    || name.starts_with("recovered-writer-")
                    || name.starts_with("writer-scope-"))
            {
                if recovered.is_none() {
                    recovered = Some(s19::checked_i5_recovered_entries(driver, prefix, domain)?);
                }
                l::need(
                    recovered
                        .as_ref()
                        .is_some_and(|names| names.contains(&name)),
                )?;
                continue;
            }
            pndr_mailbox::private_root(&entry.path())?;
            if name == "admitted-delivery" && driver.active_route.is_some() {
                multi_routes::check_command_directories(&entry.path())?;
                continue;
            }
            if name == "admitted-delivery" {
                let mut leaves = 0;
                for leaf in
                    std::fs::read_dir(entry.path()).map_err(|_| Error::StorageUnavailable)?
                {
                    leaves += 1;
                    l::need(leaves <= 2048)?;
                    let leaf = leaf.map_err(|_| Error::StorageUnavailable)?;
                    let name = leaf.file_name().into_string().map_err(|_| Error::Invalid)?;
                    if let Some(tail) = name.strip_prefix(&format!("request-{domain}-")) {
                        let request = l::read(&leaf.path(), 32)?;
                        l::need(request.len() == 32)?;
                        let receipt = prefix
                            .objects()
                            .iter()
                            .find(|receipt| {
                                receipt.fields().put_request.as_slice() == request.as_slice()
                            })
                            .ok_or(Error::Busy)?;
                        l::need(
                            l::read(
                                &entry.path().join(format!("receipt-{domain}-{tail}")),
                                p::RECEIPT_LEN,
                            )?
                            .as_slice()
                                == receipt.bytes(),
                        )?;
                        let member = a::Association::from_receipt(receipt);
                        l::need(
                            prefix
                                .retained_sets()
                                .iter()
                                .any(|set| set.fields().members.contains(&member)),
                        )?;
                    } else if name.starts_with(&format!("protected-{domain}-")) {
                        let raw = l::read(&leaf.path(), a::MAX_PROTECTED)?;
                        l::need(
                            prefix
                                .retained_sets()
                                .iter()
                                .any(|set| set.bytes() == raw.as_slice()),
                        )?;
                    } else {
                        l::need(
                            [
                                "request-",
                                "receipt-",
                                "admission-",
                                "ticket-",
                                "set-",
                                "set-time-",
                                "expected-",
                                "protected-",
                                "retention-until-",
                                "ticket-response-",
                            ]
                            .iter()
                            .any(|prefix| name.starts_with(prefix)),
                        )?;
                        l::read(&leaf.path(), a::MAX_PROTECTED)?;
                        for kind in ["ticket", "receipt", "admission"] {
                            if let Some(tail) = name.strip_prefix(&format!("{kind}-{domain}-")) {
                                l::read(
                                    &entry.path().join(format!("request-{domain}-{tail}")),
                                    32,
                                )?;
                                l::read(
                                    &entry.path().join(format!("receipt-{domain}-{tail}")),
                                    p::RECEIPT_LEN,
                                )?;
                            }
                        }
                        for kind in ["set-time", "set", "expected"] {
                            if let Some(tail) = name.strip_prefix(&format!("{kind}-{domain}-")) {
                                let raw = l::read(
                                    &entry.path().join(format!("protected-{domain}-{tail}")),
                                    a::MAX_PROTECTED,
                                )?;
                                l::need(
                                    prefix
                                        .retained_sets()
                                        .iter()
                                        .any(|set| set.bytes() == raw.as_slice()),
                                )?;
                            }
                        }
                    }
                }
            } else if let Some(number) = name.strip_prefix("native-") {
                l::need(work == &driver.sender.work)?;
                let number = number.parse::<u64>().map_err(|_| Error::Busy)?;
                l::need(number > 0 && number <= driver.publication_serial)?;
                let raw = l::read(
                    &entry.path().join("committed"),
                    driver.sender.pair.capacity.max_body(),
                )?;
                let transaction = v::Transaction::parse(&raw, &driver.sender.pair)?;
                let committed = certificate(&driver.sender.pair, &transaction)?;
                let binding = checked(w::NativeBinding::parse(&l::read(
                    &entry.path().join("native-binding"),
                    201,
                )?))?;
                l::need(
                    committed.statement().native == binding
                        && committed.statement().kind == w::PUBLISH,
                )?;
            } else {
                l::need(
                    work == &driver.sender.work
                        && name.strip_prefix("discovery-").is_some_and(|tail| {
                            tail.len() == 64 && tail.bytes().all(|b| b.is_ascii_hexdigit())
                        }),
                )?;
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WorkflowStage {
    Fresh,
    Checkpointed,
    SignedPendingProtected,
}
impl WorkflowStage {
    fn mode(self) -> Option<u8> {
        match self {
            Self::Fresh => None,
            Self::Checkpointed => Some(1),
            Self::SignedPendingProtected => Some(2),
        }
    }
    fn reuses_delivery(self) -> bool {
        self != Self::Fresh
    }
}
fn workflow_header(
    request: &mut l::Cursor<'_>,
    body: &[u8],
    capacity: w::Capacity,
    sender_only: bool,
) -> Result<WorkflowStage> {
    let stage = if body.starts_with(b"PNDRCURRENTCAP\x03") {
        WorkflowStage::Checkpointed
    } else if body.starts_with(b"PNDRCURRENTCAP\x04") {
        WorkflowStage::SignedPendingProtected
    } else {
        WorkflowStage::Fresh
    };
    l::need(!stage.reuses_delivery() || true)?;
    let tag: &[u8] = match stage {
        WorkflowStage::Checkpointed => b"PNDRCURRENTCAP\x03",
        WorkflowStage::SignedPendingProtected => b"PNDRCURRENTCAP\x04",
        WorkflowStage::Fresh if true => b"PNDRCURRENTCAP\x02",
        WorkflowStage::Fresh => CAPACITY,
    };
    let minimum = tag.len() + { 32 } + usize::from(stage.mode().is_some()) + 1 + 4 + 4 + 8 + 8 + 2;
    l::need(body.len() >= minimum)?;
    let recipient = usize::from(body[minimum - 2]);
    let sender = usize::from(body[minimum - 1]);
    l::need(
        (if sender_only {
            recipient == 0
        } else {
            recipient > 0
        }) && recipient + sender <= 7
            && body.len()
                == minimum
                    + if stage.reuses_delivery() {
                        (if sender_only {
                            1 + sender
                        } else {
                            2 + recipient + sender
                        }) * 32
                    } else {
                        0
                    },
    )?;
    request.tag(tag)?;
    {
        l::need(request.array::<32>()? == capacity.identity())?;
    }
    if let Some(mode) = stage.mode() {
        l::need(request.byte()? == mode)?;
    }
    Ok(stage)
}

fn recipient_funding_root<'a>(
    run: &Path,
    service: &'a delivery::DeliveryService,
    pair: &w::Pair,
    domain: usize,
) -> Result<&'a Path> {
    let expected = pair.domains.get(domain).ok_or(Error::Denied)?;
    let root = service.endpoint.parent().ok_or(Error::Denied)?;
    l::need(
        service.endpoint == root.join("m.sock")
            && root.file_name().and_then(|name| name.to_str())
                == Some(if domain == 0 { "ra" } else { "rb" })
            && l::is_s28_path(root)
            && l::current_local_root(root).as_deref() == Some(run)
            && service.catalog.pin().network().as_slice() == &pair.original[..32]
            && service.catalog.pin().service() == &expected.service
            && service.catalog.pin().public_key() == &expected.key
            && service.catalog.read().grant().capacity == pair.capacity
            && service.put.grant().namespace == *service.catalog.namespace(),
    )?;
    Ok(root)
}

/// The W16–W20 original upload paths retain new objects through the original
/// funded endpoint (see retention_until). Use that storage obligation for the
/// capacity projection while preserving the signed contact admission window.
fn workflow_projection_until(
    work: &Path,
    policy: &a::Policy,
    original_origin: Option<u64>,
    now: u64,
    required_until: u64,
) -> Result<u64> {
    if !l::current_local_root(work).as_deref().is_some_and(|root| {
        l::is_wallet_gui_s25_root(root)
            || l::is_wallet_installed_root(root)
            || pndr_mailbox::pndr_s28_grant::W16_W20_FINANCIAL_ROOTS
                .into_iter()
                .chain(pndr_mailbox::pndr_s28_grant::w16_w20_dpos_financial_roots())
                .any(|run| root == Path::new(run))
    }) {
        return Ok(required_until);
    }
    let origin = original_origin.ok_or(Error::Denied)?;
    let funded_until = origin
        .checked_add(w::S28Local::FUNDED_SECONDS)
        .ok_or(Error::Invalid)?;
    l::need(
        policy.capacity == capacity(work)
            && l::is_s28_capacity_path(work)
            && policy.origin()? == origin
            && policy.max_funded_until == funded_until
            && now >= origin
            && now < required_until
            && required_until <= funded_until,
    )?;
    Ok(funded_until)
}

pub(super) fn workflow(driver: &Driver, body: &[u8]) -> Result<Vec<u8>> {
    use preflight::Stage;
    preflight::at(Stage::WorkflowHeader, || {
        l::need(j5(&driver.sender.work) && upload_only(&driver.sender.work, &driver.recipient.work))
    })?;
    let mut request = l::Cursor::new(body);
    let sender_only = driver.active_route == Some([0; 32]);
    let stage = preflight::at(Stage::WorkflowHeader, || {
        workflow_header(&mut request, body, driver.sender.pair.capacity, sender_only)
    })?;
    let remaining = usize::from(preflight::at(Stage::WorkflowHeader, || request.byte())?);
    preflight::at(Stage::WorkflowHeader, || {
        l::need(
            stage != WorkflowStage::SignedPendingProtected
                || remaining == w::S28Local::MAX_SEND_PUBLICATIONS,
        )
    })?;
    let recipient_key =
        u32::from_be_bytes(preflight::at(Stage::WorkflowHeader, || request.array())?);
    let sender_key = u32::from_be_bytes(preflight::at(Stage::WorkflowHeader, || request.array())?);
    let until = u64::from_be_bytes(preflight::at(Stage::WorkflowHeader, || request.array())?);
    let reserve = u64::from_be_bytes(preflight::at(Stage::WorkflowHeader, || request.array())?);
    let recipient_outputs = usize::from(preflight::at(Stage::WorkflowHeader, || request.byte())?);
    let sender_outputs = usize::from(preflight::at(Stage::WorkflowHeader, || request.byte())?);
    preflight::at(Stage::WorkflowHeader, || {
        l::need(
            recipient_outputs + sender_outputs <= 7
                && if sender_only {
                    recipient_key == 0 && recipient_outputs == 0
                } else {
                    recipient_outputs > 0
                },
        )
    })?;
    let completed = if stage.reuses_delivery() {
        let mut groups = [Vec::new(), Vec::new()];
        for (index, (group, outputs)) in groups
            .iter_mut()
            .zip([recipient_outputs, sender_outputs])
            .enumerate()
        {
            if sender_only && index == 0 {
                continue;
            }
            for _ in 0..=outputs {
                group.push(preflight::at(Stage::WorkflowHeader, || request.array())?);
            }
        }
        Some(groups)
    } else {
        None
    };
    preflight::at(Stage::WorkflowHeader, || request.end())?;
    preflight::at(Stage::WorkflowBudget, || {
        l::need(
            (1..={ w::S28Local::MAX_SEND_PUBLICATIONS }).contains(&remaining)
                && driver.publication_serial + remaining as u64
                    <= publication_limit(&driver.sender.work)
                && reserve >= 32768,
        )
    })?;
    let run = preflight::at(Stage::WorkflowOwnerKeyBinding, || {
        l::current_local_root(&driver.sender.work).ok_or(Error::Denied)
    })?;
    let (receive, change, selected_origin) = preflight::at(Stage::WorkflowOwnerKeyBinding, || {
        Ok(
            if let Some((component_root, session)) = pndr_mailbox::in_process::component_binding() {
                let scope =
                    pndr_mailbox::pndr_in_process::ComponentScope::open(&component_root, session)
                        .map_err(|_| Error::Denied)?;
                l::need(
                    scope.original() == driver.sender.pair.original
                        && scope.original() == driver.recipient.pair.original
                        && run == component_root
                        && !sender_only,
                )?;
                let receive = scope
                    .read(&component_root.join("original-receive-key-cipher"), 65536)
                    .map_err(|_| Error::IntegrityFailure)?;
                let change = scope
                    .read(&component_root.join("original-change-key-cipher"), 65536)
                    .map_err(|_| Error::IntegrityFailure)?;
                let origin = u64::from_be_bytes(
                    l::read(&component_root.join("funding-origin"), 8)?
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::Invalid)?,
                );
                (receive, change, Some(origin))
            } else if driver.replacement.is_some() {
                let (receive, change, origin) = s30::workflow_keys(
                    driver,
                    completed.as_ref().and_then(|digests| digests[0].first()),
                )?;
                (receive, change, Some(origin))
            } else if run == Path::new(l::PRIVATE_NAM_S09) || w03_staged::is_root(&run) {
                let owner = driver.sender.work.parent().ok_or(Error::Denied)?;
                let change = l::read(&owner.join("original-change-key-cipher"), 65536)?.to_vec();
                l::need(driver.route_sender_key == Some(p::hash(&change, &driver.sender.m)))?;
                let receive = if sender_only {
                    Vec::new()
                } else {
                    let route = driver.active_route.ok_or(Error::Denied)?;
                    let key = l::read(
                        &owner
                            .join("routes")
                            .join(hex_id(&route))
                            .join("original-receive-key-cipher"),
                        65536,
                    )?
                    .to_vec();
                    l::need(p::hash(&key, &driver.sender.m) == route)?;
                    key
                };
                let origin = u64::from_be_bytes(
                    l::read(&run.join("funding-origin"), 8)?
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::Invalid)?,
                );
                (receive, change, Some(origin))
            } else {
                let plan = Plan::parse_workflow(
                    &l::read(&run.join("provider-setup-plan"), 16384)?,
                    driver,
                )?;
                let owner = l::current_owner_names(&run)
                    .iter()
                    .position(|name| driver.sender.work == run.join(name).join("send"))
                    .ok_or(Error::Denied)?;
                let target = if sender_only {
                    owner
                } else if driver.active_route.is_some() {
                    plan.owners
                        .iter()
                        .position(|candidate| {
                            l::read(&candidate.original, 160).is_ok_and(|raw| {
                                raw.as_slice() == driver.recipient.pair.original.as_slice()
                            })
                        })
                        .ok_or(Error::Denied)?
                } else if run == Path::new(l::PRIVATE_NAM_S09) && owner == 1 {
                    0
                } else {
                    owner + 1
                };
                l::need(target < plan.owners.len())?;
                let receive = if sender_only {
                    Vec::new()
                } else {
                    l::read(&plan.owners[target].receive, 65536)?.to_vec()
                };
                let change = l::read(&plan.owners[owner].change, 65536)?.to_vec();
                l::need(
                    driver.sender.pair.original.as_slice()
                        == l::read(&plan.owners[owner].original, 160)?.as_slice(),
                )?;
                if completed.is_some() && !sender_only {
                    l::need(
                        driver.recipient.pair.original.as_slice()
                            == l::read(&plan.owners[target].original, 160)?.as_slice(),
                    )?;
                }
                let origin = {
                    Some(u64::from_be_bytes(
                        l::read(&run.join("funding-origin"), 8)?
                            .as_slice()
                            .try_into()
                            .map_err(|_| Error::Invalid)?,
                    ))
                };
                (receive, change, origin)
            },
        )
    })?;
    preflight::at(Stage::WorkflowOwnerKeyBinding, || {
        l::need(receive.len() == recipient_key as usize && change.len() == sender_key as usize)
    })?;
    if let Some(digests) = &completed {
        preflight::at(Stage::WorkflowOwnerKeyBinding, || {
            l::need(
                (sender_only || digests[0][0] == p::hash(&receive, &driver.sender.m))
                    && digests[1][0] == p::hash(&change, &driver.sender.m),
            )
        })?;
    }
    let now = preflight::at(Stage::WorkflowClock, || driver.sender.now())?;
    let mut response = {
        let mut b = match stage {
            WorkflowStage::Checkpointed => b"PNDRCURRENTCAPR\x03".to_vec(),
            WorkflowStage::SignedPendingProtected => b"PNDRCURRENTCAPR\x04".to_vec(),
            WorkflowStage::Fresh => b"PNDRCURRENTCAPR\x02".to_vec(),
        };
        b.extend(driver.sender.pair.capacity.identity());
        if let Some(mode) = stage.mode() {
            b.extend([mode, 0, 0]);
        }
        b.extend(selected_origin.ok_or(Error::Invalid)?.to_be_bytes());
        b
    };
    response.extend(checked(driver.sender.pair.identity())?);
    response.extend(now.to_be_bytes());
    response.extend(until.to_be_bytes());
    {
        response.extend(
            u16::try_from(driver.publication_serial)
                .map_err(|_| Error::Invalid)?
                .to_be_bytes(),
        );
    }
    response.push(u8::try_from(remaining).map_err(|_| Error::Invalid)?);
    response.extend(stream_limit(&driver.sender.work).to_be_bytes());
    {
        response.extend(
            u16::try_from(publication_limit(&driver.sender.work))
                .map_err(|_| Error::Invalid)?
                .to_be_bytes(),
        );
    }
    for domain in 0..2 {
        let sender = preflight::at(Stage::WorkflowSenderCatalog(domain), || {
            driver.sender.catalog(domain)
        })?;
        let recipient = if sender_only {
            None
        } else {
            Some(preflight::at(
                Stage::WorkflowRecipientCatalog(domain),
                || driver.recipient.catalog(domain),
            )?)
        };
        if driver.replacement.is_some() {
            preflight::at(Stage::WorkflowRetainedStages(domain), || {
                s30::checked_stages(driver, &sender, recipient.as_ref(), until)
            })?;
        } else {
            preflight::at(Stage::WorkflowRetainedStages(domain), || {
                checked_stages(driver, &sender, recipient.as_ref(), domain)
            })?;
        }
        if let Some(digests) = &completed {
            if let Some(recipient) = &recipient {
                preflight::at(Stage::WorkflowRecipientOutputs(domain), || {
                    preflight::completed_outputs(
                        recipient,
                        &driver.recipient.services[domain].put,
                        &digests[0],
                        recipient_key,
                        now,
                        until,
                        driver.active_route.is_none(),
                    )
                })?;
            }
            preflight::at(Stage::WorkflowSenderOutputs(domain), || {
                preflight::completed_outputs(
                    &sender,
                    &driver.sender.services[domain].puts[0],
                    &digests[1],
                    sender_key,
                    now,
                    until,
                    false,
                )
            })?;
        } else if let Some(recipient) = &recipient {
            if driver.active_route.is_some() {
                preflight::at(Stage::WorkflowRecipientOutputs(domain), || {
                    let digest = p::hash(&receive, &driver.sender.m);
                    if run == Path::new(l::PRIVATE_NAM_S09) {
                        // Earlier setup may retain several physical receipts
                        // for this one key. Authenticate every alias and its
                        // current protection/GET before the logical readiness
                        // check; projection below still counts the raw catalog.
                        let service = &driver.recipient.services[domain];
                        let key = s26::canonical_key_receipt(
                            &service.endpoint,
                            &service.catalog,
                            recipient,
                            digest,
                            || driver.sender.now(),
                            &driver.recipient.m,
                        )?;
                        l::need(key.fields().length == recipient_key)
                    } else {
                        preflight::fresh_recipient_with_history(recipient, digest, recipient_key)
                    }
                })?;
            } else {
                preflight::at(Stage::WorkflowRecipientOutputs(domain), || {
                    preflight::fresh_current_recipient(
                        recipient,
                        p::hash(&receive, &driver.sender.m),
                        recipient_key,
                    )
                })?;
            }
        }
        let service = &driver.sender.services[domain];
        let query = l::random()?;
        let observed = preflight::at(Stage::WorkflowObserve(domain), || {
            driver.sender.call(
                domain,
                v::OBSERVE,
                &service.read,
                query,
                &v::observe_body(0, checked(driver.sender.pair.identity())?),
            )
        })?;
        let observation = preflight::at(Stage::WorkflowSnapshot(domain), || {
            v::Observation::parse(&observed, &driver.sender.pair)
        })?;
        let snapshot = preflight::at(Stage::WorkflowSnapshot(domain), || {
            checked(w::Snapshot::verify(
                &observation.snapshot,
                &driver.sender.pair,
                query,
                domain as u8,
            ))
        })?;
        preflight::at(Stage::WorkflowSnapshot(domain), || {
            l::need(snapshot.fields().pending == [0; 32])
        })?;
        let root = preflight::at(Stage::WorkflowSenderPolicy(domain), || {
            driver.sender.work.parent().ok_or(Error::Denied)
        })?;
        let policy = preflight::at(Stage::WorkflowSenderPolicy(domain), || {
            Ok(if driver.replacement.is_some() {
                s30::funding_policy(driver, false, domain)?
            } else {
                l::original_funding_policy(
                    &root.join(if domain == 0 { "sa" } else { "sb" }),
                    &service.catalog,
                )?
            })
        })?;
        if let Some(origin) = selected_origin {
            preflight::at(Stage::WorkflowSenderPolicy(domain), || {
                l::need(policy.origin()? == origin)
            })?;
        }
        let sender_storage_until = preflight::at(Stage::WorkflowSenderPolicy(domain), || {
            workflow_projection_until(&driver.sender.work, &policy, selected_origin, now, until)
        })?;
        let report = preflight::at(Stage::WorkflowProjectSender(domain), || {
            preflight::project_current(
                &service.catalog,
                &service.puts,
                &service.funded,
                &sender,
                &policy,
                now,
                sender_storage_until,
                reserve,
                remaining,
                sender_key,
                true,
                stream_limit(&driver.sender.work),
                stage.reuses_delivery(),
                sender_outputs,
                &driver.sender.m,
            )
        })?;
        for value in report {
            response.extend(value.to_be_bytes());
        }
        let Some(recipient) = recipient else {
            for value in [0u64; 6] {
                response.extend(value.to_be_bytes());
            }
            continue;
        };
        let service = &driver.recipient.services[domain];
        let policy = preflight::at(Stage::WorkflowRecipientPolicy(domain), || {
            Ok(if driver.replacement.is_some() {
                s30::funding_policy(driver, true, domain)?
            } else {
                // The outgoing peer can use another owner's receive namespace.
                // Its original endpoint selects the config; its signed catalog
                // still authenticates that config's exact digest and funding scope.
                let policy_root =
                    recipient_funding_root(&run, service, &driver.recipient.pair, domain)?;
                l::original_funding_policy(policy_root, &service.catalog)?
            })
        })?;
        let permissions = [service.stage.clone(), service.sponsor.clone()];
        if let Some(origin) = selected_origin {
            preflight::at(Stage::WorkflowRecipientPolicy(domain), || {
                l::need(policy.origin()? == origin)
            })?;
        }
        let recipient_storage_until =
            preflight::at(Stage::WorkflowRecipientPolicy(domain), || {
                let storage = workflow_projection_until(
                    &driver.recipient.work,
                    &policy,
                    selected_origin,
                    now,
                    until,
                )?;
                l::need(storage == sender_storage_until)?;
                Ok(storage)
            })?;
        let report = preflight::at(Stage::WorkflowProjectRecipient(domain), || {
            preflight::project_current(
                &service.catalog,
                std::slice::from_ref(&service.put),
                &permissions,
                &recipient,
                &policy,
                now,
                recipient_storage_until,
                reserve,
                remaining,
                recipient_key,
                false,
                stream_limit(&driver.sender.work),
                stage.reuses_delivery(),
                recipient_outputs,
                &driver.recipient.m,
            )
        })?;
        for value in report {
            response.extend(value.to_be_bytes());
        }
    }
    Ok(response)
}
fn own_recipient(driver: &Driver) -> Result<RecipientDelivery> {
    let root = driver.sender.work.parent().ok_or(Error::Invalid)?;
    l::need(l::current_local_root(root).is_some_and(|run| l::is_current_local_owner_root(&run)))?;
    let a = l::reopen_s28_domain(&root.join("ra"), &driver.sender.clock)?;
    let b = l::reopen_s28_domain(&root.join("rb"), &driver.sender.clock)?;
    let pair = pair(driver.sender.pair.original, &a, &b, &driver.sender.m);
    s26::directory(&root.join("own-recv"))?;
    RecipientDelivery::reopen(
        pair,
        [a, b],
        root.join("own-recv"),
        driver.sender.clock.clone(),
    )
}
pub(super) fn own_receive_evidence(driver: &Driver, body: &[u8]) -> Result<Vec<u8>> {
    // Never reopen provider-owned databases at request time. The immutable
    // scoped credentials were authenticated before the provider children start.
    let own = driver.own_receive.as_ref().ok_or(Error::Denied)?;
    let mut r = l::Cursor::new(body);
    let challenges = [r.array()?, r.array()?, r.array()?, r.array()?];
    r.end()?;
    let mut scopes = driver.evidence_scopes()?;
    for domain in 0..2 {
        let prefix = own.catalog(domain)?;
        scopes[domain * 2] = ReadEvidenceScope {
            index: domain * 2,
            endpoint: &own.services[domain].endpoint,
            catalog: &own.services[domain].catalog,
            metrics: &own.m,
            domain: driver.declared_catalog_domain(domain, &own.services[domain].catalog),
            upload: if l::current_local_root(&driver.sender.work)
                .is_some_and(|run| run == Path::new(l::PRIVATE_NAM_S09))
            {
                let owner = driver.sender.work.parent().ok_or(Error::Denied)?;
                let key = if s30::is_nam_replacement(driver) {
                    driver
                        .sender
                        .original
                        .parent()
                        .ok_or(Error::Denied)?
                        .join("receive-key-cipher")
                } else {
                    owner.join("original-own-key-cipher")
                };
                let digest = p::hash(&l::read(&key, 65536)?, &driver.sender.m);
                s26::canonical_key_inventory(
                    &own.services[domain].endpoint,
                    &own.services[domain].catalog,
                    &prefix,
                    digest,
                    || driver.sender.now(),
                    &own.m,
                )?
            } else {
                s19::discovered_upload(
                    &prefix,
                    own.services[domain].catalog.pin(),
                    driver.sender.now()?,
                )?
            },
        };
    }
    read_evidence(
        &driver.sender.pair,
        &scopes,
        Some(&challenges),
        None,
        || driver.sender.now(),
    )
}
/// Bounded offline read-only proof that retained renewal capabilities do or
/// do not match the exact set identities already selected by this execution.
pub(super) fn renewal_audit(root: &Path) -> Result<()> {
    l::need(l::current_local_root(root).as_deref() == Some(root) && l::is_s28_path(root))?;
    let mut seen = std::collections::BTreeSet::new();
    let mut namespaces = 0u64;
    let mut grants = 0u64;
    let mut sets = 0u64;
    let mut matching = 0u64;
    for role in l::current_owner_names(root) {
        let endpoint = root.join(role);
        let raw = l::read(&endpoint.join("original-recovery-kit"), 16384)?;
        let mut cursor = l::Cursor::new(&raw);
        cursor.tag(b"PNDRS19SK\x01")?;
        let pair = checked(w::Pair::parse_for_capacity(
            cursor.blob(4096)?,
            capacity(root),
        ))?;
        let recipient = checked(w::Pair::parse_for_capacity(
            cursor.blob(4096)?,
            capacity(root),
        ))?;
        for domain in 0..2 {
            cursor.array::<32>()?;
            let sender = s19::load_sender(&mut cursor, &pair, domain, &Metrics::default())?;
            let receiver =
                s19::load_recipient(&mut cursor, &recipient, domain, &Metrics::default())?;
            for (socket, catalog, work) in [
                (&sender.endpoint, &sender.catalog, endpoint.join("send")),
                (&receiver.endpoint, &receiver.catalog, endpoint.join("recv")),
            ] {
                if !seen.insert(*catalog.namespace()) {
                    continue;
                }
                let mut requests = Vec::new();
                let mut folders = Vec::new();
                if work.is_dir() {
                    for entry in std::fs::read_dir(&work).map_err(|_| Error::StorageUnavailable)? {
                        let entry = entry.map_err(|_| Error::StorageUnavailable)?;
                        let name = entry
                            .file_name()
                            .into_string()
                            .map_err(|_| Error::Invalid)?;
                        if name == "admitted-delivery"
                            || name.strip_prefix("native-").is_some_and(|n| {
                                n.parse::<u64>()
                                    .is_ok_and(|n| n > 0 && n <= publication_limit(root))
                            })
                        {
                            folders.push(entry.path());
                        }
                    }
                }
                l::need(folders.len() <= publication_limit(root) as usize + 1)?;
                for folder in folders {
                    pndr_mailbox::private_root(&folder)?;
                    let mut count = 0;
                    for entry in std::fs::read_dir(folder).map_err(|_| Error::StorageUnavailable)? {
                        count += 1;
                        l::need(count <= 2048)?;
                        let entry = entry.map_err(|_| Error::StorageUnavailable)?;
                        let name = entry
                            .file_name()
                            .into_string()
                            .map_err(|_| Error::Invalid)?;
                        if name
                            .strip_prefix(&format!("set-{domain}-"))
                            .is_some_and(|n| n.parse::<usize>().is_ok())
                        {
                            let raw = l::read(&entry.path(), 32)?;
                            requests.push(raw.as_slice().try_into().map_err(|_| Error::Invalid)?);
                        }
                    }
                }
                let service_root = socket.parent().ok_or(Error::Invalid)?;
                let (n, m) = l::original_renewal_match_counts(service_root, catalog, &requests)?;
                namespaces += 1;
                grants += n;
                sets += requests.len() as u64;
                matching += m;
            }
        }
        cursor.end()?;
    }
    println!(
        "{{\"schema\":\"cec-current-local-renewal-audit-v1\",\"provider_databases_opened\":0,\"issuer_seeds_read\":0,\"authenticated_namespaces\":{namespaces},\"right3_capabilities\":{grants},\"retained_set_requests\":{sets},\"matching_renewal_set_requests\":{matching},\"any_matching_renewal_authority\":{}}}",
        matching > 0
    );
    Ok(())
}

// Closed stage names and error classes only: no paths, credentials, identifiers
// or archived wallet DATA are formatted by startup diagnostics.
fn startup<T>(stage: &'static str, action: impl FnOnce() -> Result<T>) -> Result<T> {
    let start = Instant::now();
    action()
        .inspect(|_| {
            if matches!(
                stage,
                "ASSEMBLE_P"
                    | "ASSEMBLE_Q"
                    | "ASSEMBLE_R"
                    | "INVENTORY_P"
                    | "INVENTORY_Q"
                    | "INVENTORY_R"
                    | "S02_RESTORED_FACTORS"
                    | "S02_RESTORED_PROVIDERS"
                    | "S02_RESTORED_INVENTORY"
                    | "KEY_P"
                    | "KEY_Q"
                    | "KEY_R"
            ) {
                eprintln!(
                    "CURRENT_LOCAL_STARTUP_OK stage={stage} elapsed_ms={}",
                    start.elapsed().as_millis()
                );
            }
        })
        .inspect_err(|error| {
            eprintln!(
                "CURRENT_LOCAL_STARTUP_FAIL stage={stage} class={}",
                *error as u8
            );
        })
}
pub(super) fn run(raw: &[u8]) -> Result<()> {
    startup("SETUP_OR_SERVE", || run_at(raw))
}
pub(super) fn run_swaps_s18(raw: &[u8]) -> Result<()> {
    l::need(raw.starts_with(SWAPS_S18_TAG))?;
    startup("SWAPS_S18_SETUP_OR_SERVE", || run_at_selected(raw, true))
}
fn run_offline_sender(plan: &Plan) -> Result<()> {
    l::need(
        s30::is_root(&plan.root)
            && !plan
                .root
                .join("w/owner-2")
                .try_exists()
                .map_err(|_| Error::StorageUnavailable)?
            && plan
                .root
                .join("q/original-replacement-bootstrap")
                .try_exists()
                .map_err(|_| Error::StorageUnavailable)?,
    )?;
    let root = plan.root.join("p");
    let kit = l::read(&root.join("original-recovery-kit"), 16384)?;
    let mut driver = s19::load_original_bytes(
        &kit,
        &root,
        plan.owners[0].backend.clone(),
        plan.clock.clone(),
        &plan.worker,
        plan.worker_hash,
        true,
    )?;
    l::need(
        driver.sender.pair.original.as_slice()
            == l::read(&plan.owners[0].original, 160)?.as_slice()
            && driver.recipient.pair.original.as_slice()
                == l::read(&plan.owners[1].original, 160)?.as_slice(),
    )?;
    driver.sender.original = plan.owners[0].original.clone();
    let roots: [PathBuf; 10] = [
        "p/sa", "p/sb", "p/ra", "p/rb", "q/sa", "q/sb", "q/ra", "q/rb", "r/sa", "r/sb",
    ]
    .map(|path| plan.root.join(path));
    let scopes = roots
        .iter()
        .map(|root| {
            Ok((
                root.join("m.sock"),
                l::reopen_s28_domain(root, &plan.clock)?.catalog,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut providers = Providers::start(&plan.root, &plan.clock, &roots, &scopes)?;
    s30::install_original_admission(&mut driver)?;
    s19::discover_s30_original_pending(&mut driver)?;
    let listener = s26::listener(&root)?;
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    let result = (|| {
        while !STOP.load(Ordering::SeqCst) {
            providers.check()?;
            s18::serve_request(
                listener.listener.as_ref().ok_or(Error::IntegrityFailure)?,
                &mut driver,
                true,
                false,
            )?;
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    })();
    result.and(listener.close()).and(providers.finish())
}
/// P7 and P9 have one original owner and one self-owned claim archive. Reuse the
/// existing sender/receive domains and immutable kit; no recipient route or
/// replacement-device authority is introduced by this setup.
fn run_original_operator(raw: &[u8], plan: &Plan) -> Result<()> {
    l::need(l::is_dpos_original_operator_root(&plan.root) && plan.owners.len() == 1)?;
    startup("ARCHIVE_PIN", || {
        l::need(immutable_executable_hash(&plan.worker)? == plan.worker_hash)
    })?;
    pndr_mailbox::private_root(&plan.root)?;
    s26::stable(&plan.root.join("provider-setup-plan"), raw)?;
    let owner = &plan.owners[0];
    let original = l::read(&owner.original, 160)?.to_vec();
    let network = original[..32].try_into().map_err(|_| Error::Invalid)?;
    let inputs = setup_inputs(raw, &plan.owners)?;
    s26::stable(
        &plan.root.join("provider-setup-inputs"),
        &p::hash(&inputs, &Metrics::default()),
    )?;
    drop(inputs);
    let mut seeds = Zeroizing::new([
        *s26::retained_random(&plan.root.join("service-a"))?,
        *s26::retained_random(&plan.root.join("service-b"))?,
    ]);
    if ed25519_dalek::SigningKey::from_bytes(&seeds[0])
        .verifying_key()
        .to_bytes()
        > ed25519_dalek::SigningKey::from_bytes(&seeds[1])
            .verifying_key()
            .to_bytes()
    {
        seeds.swap(0, 1);
    }
    let domains = [
        *s26::retained_random(&plan.root.join("domain-a"))?,
        *s26::retained_random(&plan.root.join("domain-b"))?,
    ];
    l::need(domains[0] != domains[1])?;
    let endpoint = plan.root.join("p");
    s26::directory(&endpoint)?;
    let mut pin = Vec::new();
    path_blob(&mut pin, &plan.worker)?;
    pin.extend(plan.worker_hash);
    s26::stable(&endpoint.join("archive-worker-pin"), &pin)?;
    let roots = ["sa", "sb", "ra", "rb"].map(|name| endpoint.join(name));
    let session = *s26::retained_random(&plan.root.join("session-a"))?;
    let domain = |index: usize, delivery: bool| {
        s26::domain(
            &roots[index],
            network,
            session,
            &plan.clock,
            &seeds[index % 2],
            delivery,
        )
    };
    let mut driver = startup("ASSEMBLE_P", || {
        assemble_driver(
            &endpoint,
            owner.original.clone(),
            plan.clock.clone(),
            owner.backend.clone(),
            plan.worker.clone(),
            plan.worker_hash,
            [original.clone(), original.clone()],
            domain(0, false)?,
            domain(2, true)?,
            domain(1, false)?,
            domain(3, true)?,
            domains,
        )
    })?;
    let own = own_recipient(&driver)?;
    let mut enrolled = b"PNDRS17EN\x01".to_vec();
    l::blob(&mut enrolled, &checked(driver.sender.pair.encode())?)?;
    l::blob(&mut enrolled, &checked(own.pair.encode())?)?;
    for domain in 0..2 {
        enrollment(
            &mut enrolled,
            &own.services[domain].catalog,
            driver.domains[domain],
        )?;
        enrollment(
            &mut enrolled,
            &driver.sender.services[domain].catalog,
            driver.domains[domain],
        )?;
    }
    s26::stable(&endpoint.join("own-receive-enrollment"), &enrolled)?;
    delivery::save_original(
        &endpoint.join("own-receive-original"),
        [
            (own.services[0].endpoint.as_path(), &own.services[0].catalog),
            (own.services[1].endpoint.as_path(), &own.services[1].catalog),
        ],
    )?;
    l::need(
        own.pair.original.as_slice() == original.as_slice()
            && driver.sender.pair.capacity == capacity(&plan.root)
            && driver.recipient.pair.capacity == capacity(&plan.root),
    )?;
    driver.own_receive = Some(own);
    let kit = startup("KIT_ENCODE_P", || s19::encode_original(&driver))?;
    s26::stable(&endpoint.join("original-recovery-kit"), &kit)?;
    s26::stable(
        &endpoint.join("original-kit-binding"),
        &p::hash(&kit, &driver.sender.m),
    )?;
    let checked = startup("KIT_VERIFY_P", || {
        s19::load_original_bytes(
            &kit,
            &endpoint,
            driver.owner_backend.clone(),
            plan.clock.clone(),
            &plan.worker,
            plan.worker_hash,
            true,
        )
    })?;
    l::need(
        checked.sender.pair == driver.sender.pair
            && checked.recipient.pair == driver.recipient.pair,
    )?;
    let scopes = driver
        .sender
        .services
        .iter()
        .map(|service| (service.endpoint.clone(), service.catalog.clone()))
        .chain(
            driver
                .recipient
                .services
                .iter()
                .map(|service| (service.endpoint.clone(), service.catalog.clone())),
        )
        .collect::<Vec<_>>();
    let mut providers = startup("PROVIDER_START", || {
        Providers::start(&plan.root, &plan.clock, &roots, &scopes)
    })?;
    startup("ADMISSION_P", || {
        s30::install_original_admission(&mut driver)
    })?;
    startup("INVENTORY_P", || {
        s26::restore_current_startup_inventory(&mut driver)
    })?;
    startup("KEY_P", || {
        s26::protect_keys(
            &mut driver,
            Some(&l::read(&owner.receive, 65536)?),
            Some(&l::read(&owner.change, 65536)?),
        )
    })?;
    let listener = startup("LISTENER_P", || s26::listener(&endpoint))?;
    s26::stable(
        &endpoint.join("bootstrap-ready"),
        b"CURRENT_LOCAL_REAL_KEY_PROTECTION_READY_NOT_NATIVE_AUTHORITY\n",
    )?;
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    let outcome = (|| {
        while !STOP.load(Ordering::SeqCst) {
            providers.check()?;
            s18::serve_request(
                listener.listener.as_ref().ok_or(Error::IntegrityFailure)?,
                &mut driver,
                true,
                false,
            )?;
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    })();
    outcome.and(listener.close()).and(providers.finish())
}

// Keep Alice's ordinary writer and own receive route usable while only Bob's
// original copy is unavailable. Providers are externally owned by the S30
// daemon; this mode opens no failed provider or lost owner material.
fn run_healthy_nam_owner(raw: &[u8]) -> Result<()> {
    let mut input = l::Cursor::new(raw);
    input.tag(TAG)?;
    l::need(input.byte()? == 3)?;
    let run = input.path()?;
    let clock = input.path()?;
    let worker = PathBuf::from(std::str::from_utf8(input.blob(1000)?).map_err(|_| Error::Invalid)?);
    let worker_hash = input.array()?;
    let original = input.path()?;
    let backend = input.path()?;
    input.end()?;
    l::need(
        run == Path::new(l::PRIVATE_NAM_S09)
            && clock == run.join("clock")
            && original.starts_with(run.join("w"))
            && backend.starts_with(run.join("w")),
    )?;
    let root = run.join("p");
    let kit = l::read(&root.join("original-recovery-kit"), 16384)?;
    let mut driver =
        s19::load_original_bytes(&kit, &root, backend, clock, &worker, worker_hash, true)?;
    l::need(l::read(&original, 160)?.as_slice() == driver.sender.pair.original)?;
    driver.sender.original = original;
    let own = startup("HEALTHY_OWNER_RECEIVE_SCOPES", || {
        s30::original_nam_own_receive(&driver)
    })?;
    let mut own_route = RecipientDelivery::from_recovery(
        own.pair.clone(),
        [own.services[0].clone(), own.services[1].clone()],
        root.join("recv"),
        driver.sender.clock.clone(),
        true,
    )?;
    driver.own_receive = Some(own);
    s30::install_original_admission(&mut driver)?;
    own_route.admission = driver
        .own_receive
        .as_ref()
        .ok_or(Error::Denied)?
        .admission
        .clone();
    let peer = std::mem::replace(&mut driver.recipient, own_route);
    s26::restore_current_startup_inventory(&mut driver)?;
    startup("HEALTHY_OWNER_ORIGINAL_WRITER", || {
        driver.restore_healthy_nam_original_writer()
    })?;
    driver.recipient = peer;
    multi_routes::initialize_healthy_owner(&mut driver)?;
    let listener = s26::listener(&root)?;
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    let result = (|| {
        while !STOP.load(Ordering::SeqCst) {
            s18::serve_request(
                listener.listener.as_ref().ok_or(Error::IntegrityFailure)?,
                &mut driver,
                true,
                false,
            )?;
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    })();
    result.and(listener.close())
}

// S09's unused third owner shares Alice as its original outgoing peer.
// Protect its distinct own receiving scope without changing that immutable
// peer enrollment or repeating Alice's already protected key upload.
fn protect_third_own_keys(
    driver: &mut Driver,
    own_key: &[u8],
    change: &[u8],
    peer_key: &[u8],
) -> Result<()> {
    l::need(driver.sender.work == Path::new(l::PRIVATE_NAM_S09).join("r/send"))?;
    let mut own = driver.own_receive.take().ok_or(Error::Denied)?;
    std::mem::swap(&mut driver.recipient, &mut own);
    let result = (|| {
        if driver.upload.is_none() {
            driver.upload = Some(std::array::from_fn(|_| Upload {
                members: vec![],
                sets: vec![],
                receipts: vec![],
            }));
        }
        for domain in 0..2 {
            let prefix = driver.recipient.catalog(domain)?;
            let upload = s19::discovered_upload(
                &prefix,
                driver.recipient.services[domain].catalog.pin(),
                driver.sender.now()?,
            )?;
            driver.upload.as_mut().ok_or(Error::MissingObject)?[domain * 2] = upload;
        }
        s26::protect_keys(driver, Some(own_key), Some(change))
    })();
    std::mem::swap(&mut driver.recipient, &mut own);
    driver.own_receive = Some(own);
    result?;
    // The temporary own-scope upload must never masquerade as the original
    // outgoing peer's evidence. Rebuild that peer view from its signed APIs.
    for domain in 0..2 {
        let service = &driver.recipient.services[domain];
        let prefix = driver.recipient.catalog(domain)?;
        let upload = s26::canonical_key_inventory(
            &service.endpoint,
            &service.catalog,
            &prefix,
            p::hash(peer_key, &driver.sender.m),
            || driver.sender.now(),
            &driver.recipient.m,
        )?;
        driver.upload.as_mut().ok_or(Error::MissingObject)?[domain * 2] = upload;
    }
    Ok(())
}

/// The original master Catalog uses q's actual archive services. NativeCatalog
/// enroll reauthenticates these existing signed capabilities with both services.
fn export_catalog_providers(root: &Path, bob: &Driver) -> Result<()> {
    l::need(
        bob.sender.work.as_os_str() == root.join("q/send").as_os_str()
            && bob.sender.pair.capacity == w::Capacity::DposI5LocalV1,
    )?;
    let mut providers = Zeroizing::new(b"PNDRW09CATS\x01".to_vec());
    for (service, role) in bob.sender.services.iter().zip(["sa", "sb"]) {
        let pin = service.catalog.pin();
        let capability = service
            .puts
            .iter()
            .find(|capability| capability.grant().right == 1)
            .ok_or(Error::Denied)?;
        let grant = capability.grant();
        l::need(
            service.endpoint == root.join("q").join(role).join("m.sock")
                && pin.network().as_slice() == &bob.sender.pair.original[..32]
                && grant.capacity == bob.sender.pair.capacity
                && grant.namespace == *service.catalog.namespace()
                && capability.bytes().len() <= 492,
        )?;
        providers.extend(pin.service());
        providers.extend(pin.public_key());
        providers.extend(pin.network());
        providers.extend((capability.bytes().len() as u16).to_be_bytes());
        providers.extend(capability.bytes());
    }
    let inputs = root.join("recovery-inputs");
    s26::directory(&inputs)?;
    if l::is_wallet_gui_s25_root(root) {
        let directory = pndr_mailbox::private_root(&inputs)?;
        s18_bootstrap_bind(&directory, &directory)?;
        let [a, b] = &bob.sender.services;
        l::need(
            a.catalog.pin().service() != b.catalog.pin().service()
                && a.catalog.pin().public_key() != b.catalog.pin().public_key()
                && bob.domains[0] != bob.domains[1],
        )?;
    }
    s26::stable(&inputs.join("catalog-provider-enrollment"), &providers)
}

fn run_at(raw: &[u8]) -> Result<()> {
    run_at_selected(raw, false)
}
fn run_at_selected(raw: &[u8], swaps_s18: bool) -> Result<()> {
    l::need(raw.starts_with(SWAPS_S18_TAG) == swaps_s18)?;
    if !swaps_s18 && (raw.starts_with(w03_staged::TAG) || raw.starts_with(w03_staged::S08_TAG)) {
        return w03_staged::run(raw);
    }
    if !swaps_s18 && raw.get(TAG.len()) == Some(&3) {
        return startup("HEALTHY_OWNER", || run_healthy_nam_owner(raw));
    }
    if raw.get(TAG.len()) == Some(&2) {
        return startup("PROVIDER_CHILD", || provider(raw));
    }
    let plan = startup("PLAN", || Plan::parse_provider_selected(raw, swaps_s18))?;
    if l::is_dpos_original_operator_root(&plan.root) {
        return run_original_operator(raw, &plan);
    }
    startup("ARCHIVE_PIN", || {
        l::need(immutable_executable_hash(&plan.worker)? == plan.worker_hash)
    })?;
    pndr_mailbox::private_root(&plan.root)?;
    s26::stable(&plan.root.join("provider-setup-plan"), raw)?;
    if s30::is_root(&plan.root)
        && !plan.owners[1]
            .backend
            .try_exists()
            .map_err(|_| Error::StorageUnavailable)?
    {
        return startup("OFFLINE_SENDER", || run_offline_sender(&plan));
    }
    let originals: Vec<Vec<u8>> = plan
        .owners
        .iter()
        .map(|owner| l::read(&owner.original, 160).map(|b| b.to_vec()))
        .collect::<Result<_>>()?;
    let network = originals[0][..32].try_into().map_err(|_| Error::Invalid)?;
    let inputs = setup_inputs(raw, &plan.owners)?;
    s26::stable(
        &plan.root.join("provider-setup-inputs"),
        &p::hash(&inputs, &Metrics::default()),
    )?;
    let mut seeds = Zeroizing::new([
        *s26::retained_random(&plan.root.join("service-a"))?,
        *s26::retained_random(&plan.root.join("service-b"))?,
    ]);
    if ed25519_dalek::SigningKey::from_bytes(&seeds[0])
        .verifying_key()
        .to_bytes()
        > ed25519_dalek::SigningKey::from_bytes(&seeds[1])
            .verifying_key()
            .to_bytes()
    {
        seeds.swap(0, 1);
    }
    let domains = [
        *s26::retained_random(&plan.root.join("domain-a"))?,
        *s26::retained_random(&plan.root.join("domain-b"))?,
    ];
    l::need(domains[0] != domains[1])?;
    let p_root = plan.root.join("p");
    let q_root = plan.root.join("q");
    let r_root = plan.root.join("r");
    let validator_root = plan.root.join("validator3");
    for root in [&p_root, &q_root, &r_root]
        .into_iter()
        .chain(swaps_s18.then_some(&validator_root))
    {
        s26::directory(root)?;
        let mut pin = Vec::new();
        path_blob(&mut pin, &plan.worker)?;
        pin.extend(plan.worker_hash);
        s26::stable(&root.join("archive-worker-pin"), &pin)?;
    }
    let mut roots = vec![
        p_root.join("sa"),
        p_root.join("sb"),
        p_root.join("ra"),
        p_root.join("rb"),
        q_root.join("sa"),
        q_root.join("sb"),
        q_root.join("ra"),
        q_root.join("rb"),
        r_root.join("sa"),
        r_root.join("sb"),
    ];
    let nam = l::is_current_local_owner_root(&plan.root);
    if nam {
        roots.extend([r_root.join("ra"), r_root.join("rb")]);
    }
    if swaps_s18 {
        roots.extend([
            validator_root.join("sa"),
            validator_root.join("sb"),
            validator_root.join("ra"),
            validator_root.join("rb"),
        ]);
    }
    let mut sessions = vec![
        *s26::retained_random(&plan.root.join("session-a"))?,
        *s26::retained_random(&plan.root.join("session-b"))?,
        *s26::retained_random(&plan.root.join("session-c"))?,
    ];
    if swaps_s18 {
        sessions.push(*s26::retained_random(
            &plan.root.join("session-validator3"),
        )?);
    }
    let domain = |index: usize, session: usize, delivery: bool| {
        let stage = [
            "DOMAIN_P_SA",
            "DOMAIN_P_SB",
            "DOMAIN_P_RA",
            "DOMAIN_P_RB",
            "DOMAIN_Q_SA",
            "DOMAIN_Q_SB",
            "DOMAIN_Q_RA",
            "DOMAIN_Q_RB",
            "DOMAIN_R_SA",
            "DOMAIN_R_SB",
            "DOMAIN_R_RA",
            "DOMAIN_R_RB",
            "DOMAIN_VALIDATOR3_SA",
            "DOMAIN_VALIDATOR3_SB",
            "DOMAIN_VALIDATOR3_RA",
            "DOMAIN_VALIDATOR3_RB",
        ][index];
        startup(stage, || {
            s26::domain(
                &roots[index],
                network,
                sessions[session],
                &plan.clock,
                &seeds[index % 2],
                delivery,
            )
        })
    };
    if nam {
        domain(2, 0, true)?;
        domain(3, 0, true)?;
        domain(6, 1, true)?;
        domain(7, 1, true)?;
        domain(10, 2, true)?;
        domain(11, 2, true)?;
        if swaps_s18 {
            domain(14, 3, true)?;
            domain(15, 3, true)?;
        }
    }
    // Each sender's archive pair is fixed for its entire wallet lifetime.
    let mut a = startup("ASSEMBLE_P", || {
        assemble_driver(
            &p_root,
            plan.owners[0].original.clone(),
            plan.clock.clone(),
            plan.owners[0].backend.clone(),
            plan.worker.clone(),
            plan.worker_hash,
            [originals[0].clone(), originals[1].clone()],
            domain(0, 0, false)?,
            if nam {
                domain(6, 1, true)?
            } else {
                domain(2, 1, true)?
            },
            domain(1, 0, false)?,
            if nam {
                domain(7, 1, true)?
            } else {
                domain(3, 1, true)?
            },
            domains,
        )
    })?;
    let mut b = startup("ASSEMBLE_Q", || {
        assemble_driver(
            &q_root,
            plan.owners[1].original.clone(),
            plan.clock.clone(),
            plan.owners[1].backend.clone(),
            plan.worker.clone(),
            plan.worker_hash,
            [
                originals[1].clone(),
                if plan.root == Path::new(l::PRIVATE_NAM_S09) {
                    originals[0].clone()
                } else if s30::is_root(&plan.root) {
                    originals[1].clone()
                } else {
                    originals[2].clone()
                },
            ],
            domain(4, 1, false)?,
            if plan.root == Path::new(l::PRIVATE_NAM_S09) {
                l::reopen_s28_domain(&roots[2], &plan.clock)?
            } else if nam {
                domain(10, 2, true)?
            } else if s30::is_root(&plan.root) {
                l::reopen_s28_domain(&roots[2], &plan.clock)?
            } else {
                domain(6, 2, true)?
            },
            domain(5, 1, false)?,
            if plan.root == Path::new(l::PRIVATE_NAM_S09) {
                l::reopen_s28_domain(&roots[3], &plan.clock)?
            } else if nam {
                domain(11, 2, true)?
            } else if s30::is_root(&plan.root) {
                l::reopen_s28_domain(&roots[3], &plan.clock)?
            } else {
                domain(7, 2, true)?
            },
            domains,
        )
    })?;
    if s30::is_root(&plan.root) && !nam {
        domain(6, 2, true)?;
        domain(7, 2, true)?;
    }
    let mut c = startup("ASSEMBLE_R", || {
        assemble_driver(
            &r_root,
            plan.owners[2].original.clone(),
            plan.clock.clone(),
            plan.owners[2].backend.clone(),
            plan.worker.clone(),
            plan.worker_hash,
            [
                originals[2].clone(),
                if nam {
                    originals[0].clone()
                } else {
                    originals[2].clone()
                },
            ],
            domain(8, 2, false)?,
            startup("DOMAIN_R_RA", || {
                l::reopen_s28_domain(&roots[if nam { 2 } else { 6 }], &plan.clock)
            })?,
            domain(9, 2, false)?,
            startup("DOMAIN_R_RB", || {
                l::reopen_s28_domain(&roots[if nam { 3 } else { 7 }], &plan.clock)
            })?,
            domains,
        )
    })?;
    let mut d = if swaps_s18 {
        Some(startup("ASSEMBLE_VALIDATOR3", || {
            assemble_driver(
                &validator_root,
                plan.owners[3].original.clone(),
                plan.clock.clone(),
                plan.owners[3].backend.clone(),
                plan.worker.clone(),
                plan.worker_hash,
                [originals[3].clone(), originals[3].clone()],
                domain(12, 3, false)?,
                domain(14, 3, true)?,
                domain(13, 3, false)?,
                domain(15, 3, true)?,
                domains,
            )
        })?)
    } else {
        None
    };
    if nam {
        for (index, driver) in [&mut a, &mut b, &mut c]
            .into_iter()
            .chain(d.iter_mut())
            .enumerate()
        {
            let own = own_recipient(driver)?;
            let root = driver.sender.work.parent().ok_or(Error::Invalid)?;
            let mut enrolled = b"PNDRS17EN\x01".to_vec();
            l::blob(&mut enrolled, &checked(driver.sender.pair.encode())?)?;
            l::blob(&mut enrolled, &checked(own.pair.encode())?)?;
            for domain in 0..2 {
                enrollment(
                    &mut enrolled,
                    &own.services[domain].catalog,
                    driver.domains[domain],
                )?;
                enrollment(
                    &mut enrolled,
                    &driver.sender.services[domain].catalog,
                    driver.domains[domain],
                )?;
            }
            s26::stable(&root.join("own-receive-enrollment"), &enrolled)?;
            delivery::save_original(
                &root.join("own-receive-original"),
                [
                    (own.services[0].endpoint.as_path(), &own.services[0].catalog),
                    (own.services[1].endpoint.as_path(), &own.services[1].catalog),
                ],
            )?;
            l::need(own.pair.original.as_slice() == originals[index].as_slice())?;
            driver.own_receive = Some(own);
        }
    }
    if l::is_current_local_owner_root(&plan.root) {
        l::need([&a, &b, &c].into_iter().chain(d.iter()).all(|driver| {
            driver.sender.pair.capacity == capacity(&plan.root)
                && driver.recipient.pair.capacity == capacity(&plan.root)
        }))?;
        if let Some(d) = d.as_mut() {
            multi_routes::initialize(
                &plan.root,
                &std::array::from_fn::<_, 4, _>(|index| plan.owners[index].receive.clone()),
                &std::array::from_fn::<_, 4, _>(|index| plan.owners[index].change.clone()),
                [&mut a, &mut b, &mut c, d],
            )?;
        } else {
            multi_routes::initialize(
                &plan.root,
                &std::array::from_fn(|index| plan.owners[index].receive.clone()),
                &std::array::from_fn(|index| plan.owners[index].change.clone()),
                [&mut a, &mut b, &mut c],
            )?;
        }
    }
    for (index, driver) in [&a, &b, &c].into_iter().chain(d.iter()).enumerate() {
        let root = driver.sender.work.parent().ok_or(Error::Invalid)?;
        let kit = startup(
            [
                "KIT_ENCODE_P",
                "KIT_ENCODE_Q",
                "KIT_ENCODE_R",
                "KIT_ENCODE_VALIDATOR3",
            ][index],
            || s19::encode_original(driver),
        )?;
        s26::stable(&root.join("original-recovery-kit"), &kit)?;
        s26::stable(
            &root.join("original-kit-binding"),
            &p::hash(&kit, &driver.sender.m),
        )?;
        let checked = startup(
            [
                "KIT_VERIFY_P",
                "KIT_VERIFY_Q",
                "KIT_VERIFY_R",
                "KIT_VERIFY_VALIDATOR3",
            ][index],
            || {
                s19::load_original_bytes(
                    &kit,
                    root,
                    driver.owner_backend.clone(),
                    plan.clock.clone(),
                    &plan.worker,
                    plan.worker_hash,
                    true,
                )
            },
        )?;
        l::need(
            checked.sender.pair == driver.sender.pair
                && checked.recipient.pair == driver.recipient.pair,
        )?;
    }
    let mut scopes = Vec::new();
    for driver in [&a, &b, &c].into_iter().chain(d.iter()) {
        if let Some(own) = &driver.own_receive {
            for service in &own.services {
                scopes.push((service.endpoint.clone(), service.catalog.clone()));
            }
        }
        for service in &driver.sender.services {
            scopes.push((service.endpoint.clone(), service.catalog.clone()));
        }
        for service in &driver.recipient.services {
            scopes.push((service.endpoint.clone(), service.catalog.clone()));
        }
    }
    if plan.root == Path::new(l::PRIVATE_NAM_S09)
        && plan.root.join("q/original-replacement-bootstrap").exists()
    {
        for name in [
            "q/sc", "q/sd", "q/rc", "q/rd", "p/rc", "p/rd", "p/sc", "p/sd",
        ] {
            let path = plan.root.join(name);
            scopes.push((
                path.join("m.sock"),
                l::reopen_s28_domain(&path, &plan.clock)?.catalog,
            ));
            roots.push(path);
        }
    }
    if swaps_s18 {
        startup("SWAPS_S18_CATALOG_PROVIDER_EXPORT", || {
            export_catalog_providers(&plan.root, &b)
        })?;
    }
    let mut providers = startup("PROVIDER_START", || {
        Providers::start(&plan.root, &plan.clock, &roots, &scopes)
    })?;
    if l::is_wallet_gui_s25_root(&plan.root) {
        startup("GUI_S25_CATALOG_PROVIDER_EXPORT", || {
            export_catalog_providers(&plan.root, &b)
        })?;
    }
    for (index, driver) in [&mut a, &mut b, &mut c]
        .into_iter()
        .chain(d.iter_mut())
        .enumerate()
    {
        startup(
            [
                "ADMISSION_P",
                "ADMISSION_Q",
                "ADMISSION_R",
                "ADMISSION_VALIDATOR3",
            ][index],
            || s30::install_original_admission(driver),
        )?;
        startup(
            [
                "INVENTORY_P",
                "INVENTORY_Q",
                "INVENTORY_R",
                "INVENTORY_VALIDATOR3",
            ][index],
            || s26::restore_current_startup_inventory(driver),
        )?;
    }
    l::need(
        [&a, &b, &c]
            .into_iter()
            .chain(d.iter())
            .filter(|driver| driver.startup_pending.is_some())
            .count()
            <= 1,
    )?;
    if nam {
        for (index, driver) in [&mut a, &mut b, &mut c]
            .into_iter()
            .chain(d.iter_mut())
            .enumerate()
        {
            let target = if plan.root == Path::new(l::PRIVATE_NAM_S09) && index == 1 {
                0
            } else if index == 3 {
                3 // The operator has its own receive namespace and no swap route.
            } else {
                (index + 1) % 3
            };
            startup(["KEY_P", "KEY_Q", "KEY_R", "KEY_VALIDATOR3"][index], || {
                if plan.root == Path::new(l::PRIVATE_NAM_S09) && index == 2 {
                    protect_third_own_keys(
                        driver,
                        &l::read(&plan.owners[index].receive, 65536)?,
                        &l::read(&plan.owners[index].change, 65536)?,
                        &l::read(&plan.owners[target].receive, 65536)?,
                    )
                } else {
                    s26::protect_keys(
                        driver,
                        Some(&l::read(&plan.owners[target].receive, 65536)?),
                        Some(&l::read(&plan.owners[index].change, 65536)?),
                    )
                }
            })?;
        }
    } else {
        // Ordinary owner setup challenges both original key records before its
        // first archive. Other local workflows protect change during the candidate
        // upload and retained full snapshot before release.
        startup("KEY_P", || {
            let change = if s30::is_root(&plan.root) {
                Some(l::read(&plan.owners[0].change, 65536)?)
            } else {
                None
            };
            s26::protect_keys(
                &mut a,
                Some(&l::read(&plan.owners[1].receive, 65536)?),
                change.as_ref().map(|bytes| bytes.as_slice()),
            )
        })?;
        if s30::is_root(&plan.root) {
            startup("KEY_Q_HOME", || {
                s26::protect_keys(&mut b, None, Some(&l::read(&plan.owners[1].change, 65536)?))
            })?;
        }
        startup("KEY_Q", || {
            let change = if s30::is_root(&plan.root) {
                Some(l::read(&plan.owners[2].change, 65536)?)
            } else {
                None
            };
            s26::protect_keys(
                if s30::is_root(&plan.root) {
                    &mut c
                } else {
                    &mut b
                },
                Some(&l::read(&plan.owners[2].receive, 65536)?),
                change.as_ref().map(|bytes| bytes.as_slice()),
            )
        })?;
        if s30::is_root(&plan.root) {
            // Bob's home route shares the receiving namespace already protected
            // by the first sender. Reconstruct its genuine service inventory;
            // another upload would duplicate the key and consume a delivery slot.
            startup("KEY_Q_HOME_RECEIVE_INVENTORY", || {
                let now = b.sender.now()?;
                for domain in 0..2 {
                    let prefix = b.recipient.catalog(domain)?;
                    let upload = s19::discovered_upload(
                        &prefix,
                        b.recipient.services[domain].catalog.pin(),
                        now,
                    )?;
                    b.upload.as_mut().ok_or(Error::MissingObject)?[domain * 2] = upload;
                }
                Ok(())
            })?;
        }
    }
    let mut listeners = vec![
        startup("LISTENER_P", || s26::listener(&p_root))?,
        startup("LISTENER_Q", || s26::listener(&q_root))?,
        startup("LISTENER_R", || s26::listener(&r_root))?,
    ];
    if swaps_s18 {
        listeners.push(startup("LISTENER_VALIDATOR3", || {
            s26::listener(&validator_root)
        })?);
    }
    for root in [&p_root, &q_root, &r_root]
        .into_iter()
        .chain(swaps_s18.then_some(&validator_root))
    {
        s26::stable(
            &root.join("bootstrap-ready"),
            b"CURRENT_LOCAL_REAL_KEY_PROTECTION_READY_NOT_NATIVE_AUTHORITY\n",
        )?;
    }
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    let outcome = (|| {
        while !STOP.load(Ordering::SeqCst) {
            providers.check()?;
            for (listener, driver) in listeners
                .iter()
                .zip([&mut a, &mut b, &mut c].into_iter().chain(d.iter_mut()))
            {
                s18::serve_request(
                    listener.listener.as_ref().ok_or(Error::IntegrityFailure)?,
                    driver,
                    true,
                    false,
                )?;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    })();
    let mut close = Ok(());
    for listener in listeners {
        close = close.and(listener.close());
    }
    outcome.and(close).and(providers.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_recipient_upload_requires_the_selected_command_and_route() {
        let root = Path::new(pndr_mailbox::pndr_s28_grant::WALLET_INSTALLED_ROOT);
        let route = [7; 32];
        let command = [8; 32];
        for role in ["p", "q"] {
            let owner = root.join(role);
            let sender = owner.join("send");
            let recipient = owner.join("routes").join(hex_id(&route)).join("recv");
            let allowed = |selected| installed_recipient_upload_allowed(&sender, &recipient, selected);
            assert!(!original_operation_allowed(&sender, 34));
            assert!(original_operation_allowed(&sender, 45));
            assert!(original_operation_allowed(&sender, 46));
            assert!(!allowed(None));
            assert!(!allowed(Some(([0; 32], command))));
            assert!(!allowed(Some((route, [0; 32]))));
            assert!(!allowed(Some(([9; 32], command))));
            assert!(allowed(Some((route, command))));
            assert!(upload_only(&sender, &recipient));
            assert!(!installed_recipient_upload_allowed(
                &sender, &owner.join("recv"), Some((route, command)),
            ));
        }
        let receiver = root.join("r");
        assert!(!installed_recipient_upload_allowed(
            &receiver.join("send"),
            &receiver.join("routes").join(hex_id(&route)).join("recv"),
            Some((route, command)),
        ));
    }

    #[test]
    fn gui_s25_takeover_is_admitted_only_for_the_exact_installed_q() {
        let run = Path::new(pndr_mailbox::pndr_s28_grant::WALLET_GUI_S25_ROOT);
        let q = run.join("q/send");
        assert_eq!(l::current_local_root(&q).as_deref(), Some(run));
        assert_eq!(capacity(&q), w::Capacity::DposI5LocalV1);
        for op in [33, 36] {
            assert!(original_operation_allowed(&q, op));
            assert!(!original_operation_allowed(&run.join("p/send"), op));
            assert!(!original_operation_allowed(&run.join("r/send"), op));
        }
        for suffix in ["q/./send", "q//send", "q/../p/send", "desktop/destination/other", "w/s"] {
            assert!(l::current_local_root(&run.join(suffix)).is_none());
        }
        assert!(!original_operation_allowed(&q, 41));
    }

    #[test]
    fn swaps_s18_financial_plan_requires_exact_recovered_provider_and_original_factors() {
        for selected in l::PRIVATE_SWAPS_S18_ROOTS {
            let root = Path::new(selected);
            assert_eq!(
                s18_financial_owner_paths(root, &root.join("q/send"), &root.join("q/own-recv"))
                    .unwrap(),
                s18_rebind_paths(root, &root.join("q/send"), &root.join("q/recv")).unwrap(),
            );
            for (sender, own) in [
                (root.join("p/send"), root.join("p/own-recv")),
                (root.join("q/send"), root.join("q/recv")),
                (root.join("q/send"), root.join("restored/bob/own-recv")),
                (root.join("q/send"), root.join("q/own-recv/child")),
            ] {
                assert!(s18_financial_owner_paths(root, &sender, &own).is_err());
            }
            for foreign in l::PRIVATE_SWAPS_S18_ROOTS
                .into_iter()
                .filter(|other| *other != selected)
            {
                let other = Path::new(foreign);
                assert!(
                    s18_financial_owner_paths(
                        root,
                        &other.join("q/send"),
                        &root.join("q/own-recv")
                    )
                    .is_err()
                );
                assert!(
                    s18_financial_owner_paths(
                        root,
                        &root.join("q/send"),
                        &other.join("q/own-recv")
                    )
                    .is_err()
                );
            }
        }
        let original = [7; 160];
        let backend = [8; 234];
        let kit = b"exact original provider-authenticated kit";
        let digest = p::hash(kit, &Metrics::default());
        let check = |factors: [&[u8]; 3], exported: [&[u8]; 2], digest: &[u8]| {
            s18_financial_factor_binding(factors, exported, &original, kit, digest)
        };
        assert!(check([&original, &backend, kit], [&original, &backend], &digest).is_ok());
        assert!(check([&[], &backend, kit], [&original, &backend], &digest).is_err());
        assert!(check([&original, &[], kit], [&original, &backend], &digest).is_err());
        assert!(check([&original, &backend, &[]], [&original, &backend], &digest).is_err());
        assert!(check([&original, &backend, kit], [&[9; 160], &backend], &digest).is_err());
        assert!(check([&original, &backend, kit], [&original, &[9; 234]], &digest).is_err());
        assert!(check([&original, &backend, kit], [&original, &backend], &[]).is_err());
        assert!(check([&original, &backend, kit], [&original, &backend], &[0; 32]).is_err());
    }

    fn s18_inline_rebind_request(original: &[u8], backend: &[u8], recovery: &[u8]) -> Vec<u8> {
        let mut body = b"PNDRW09REBIND\x01".to_vec();
        for bytes in [original, backend, recovery] {
            l::blob(&mut body, bytes).unwrap();
        }
        body
    }

    #[test]
    fn swaps_s18_rebind_selects_only_original_bob_provider_inputs() {
        for selected_root in l::PRIVATE_SWAPS_S18_ROOTS {
            check_swaps_s18_rebind_selects_only_original_bob_provider_inputs(selected_root);
        }
    }

    fn check_swaps_s18_rebind_selects_only_original_bob_provider_inputs(selected_root: &str) {
        let root = Path::new(selected_root);
        let paths = s18_rebind_paths(root, &root.join("q/send"), &root.join("q/recv")).unwrap();
        assert_eq!(
            paths,
            [
                root.join("q/restore-inputs/original"),
                root.join("q/restore-inputs/software-backend"),
                root.join("q/restore-inputs/service-recovery"),
            ]
        );
        for (sender, recipient) in [
            (root.join("p/send"), root.join("p/recv")),
            (root.join("r/send"), root.join("r/recv")),
            (root.join("q/send"), root.join("p/recv")),
            (root.join("q/send"), root.join("restored/bob/recv")),
        ] {
            assert!(s18_rebind_paths(root, &sender, &recipient).is_err());
        }
        for other in l::PRIVATE_SWAPS_S18_ROOTS
            .into_iter()
            .filter(|other| *other != selected_root)
        {
            let other = Path::new(other);
            assert!(s18_rebind_paths(root, &other.join("q/send"), &root.join("q/recv")).is_err());
            assert!(s18_rebind_paths(root, &root.join("q/send"), &other.join("q/recv")).is_err());
        }
        let foreign = Path::new(l::PRIVATE_SWAPS_S09_ROOTS[0]);
        assert!(
            s18_rebind_paths(foreign, &foreign.join("q/send"), &foreign.join("q/recv")).is_err()
        );
        assert!(s18_rebind_paths(root, &foreign.join("q/send"), &root.join("q/recv")).is_err());
    }

    #[test]
    fn swaps_s18_rebind_decodes_only_three_bounded_inline_original_factors() {
        let original = [7; 160];
        let backend = [8; 234];
        let recovery = b"inert original kit DATA; normal rebind authenticates it";
        let body = s18_inline_rebind_request(&original, &backend, recovery);
        let factors = s18_inline_rebind_factors(&body, &original).unwrap();
        assert_eq!(factors[0].as_slice(), original);
        assert_eq!(factors[1].as_slice(), backend);
        assert_eq!(factors[2].as_slice(), recovery);
        for malformed in [
            s18_inline_rebind_request(&[6; 160], &backend, recovery),
            s18_inline_rebind_request(&original[..159], &backend, recovery),
            s18_inline_rebind_request(&original, &backend[..233], recovery),
            s18_inline_rebind_request(&original, &backend, &[]),
            s18_inline_rebind_request(&original, &backend, &vec![9; 16385]),
            [body.clone(), vec![0]].concat(),
            body[..body.len() - 1].to_vec(),
            body[b"PNDRW09REBIND\x01".len()..].to_vec(),
        ] {
            assert!(s18_inline_rebind_factors(&malformed, &original).is_err());
        }
    }

    #[test]
    fn swaps_s18_rebind_staging_keeps_exact_paths_bytes_and_stable_collision() {
        for selected_root in l::PRIVATE_SWAPS_S18_ROOTS {
            check_swaps_s18_rebind_staging_keeps_exact_paths_bytes_and_stable_collision(
                selected_root,
            );
        }
    }

    fn check_swaps_s18_rebind_staging_keeps_exact_paths_bytes_and_stable_collision(
        selected_root: &str,
    ) {
        use std::collections::BTreeMap;
        let root = Path::new(selected_root);
        let paths = s18_rebind_paths(root, &root.join("q/send"), &root.join("q/recv")).unwrap();
        let original = [7; 160];
        let body = s18_inline_rebind_request(&original, &[8; 234], b"original kit");
        let factors = s18_inline_rebind_factors(&body, &original).unwrap();
        // Exercise the adapter's existing stable-file boundary without naming
        // a retained run on disk. The production callback is s26::stable.
        let mut retained = BTreeMap::<PathBuf, Vec<u8>>::new();
        let mut stage = |factors: &[Zeroizing<Vec<u8>>; 3]| {
            s18_rebind_stage_with(&paths, factors, |path, bytes| {
                let prior = retained
                    .entry(path.to_owned())
                    .or_insert_with(|| bytes.to_vec());
                l::need(prior.as_slice() == bytes)
            })
        };
        let normalized = stage(&factors).unwrap();
        assert_eq!(stage(&factors).unwrap(), normalized);
        let mut request = l::Cursor::new(&normalized);
        for path in &paths {
            assert_eq!(request.path().unwrap(), *path);
        }
        request.end().unwrap();
        let changed_body = s18_inline_rebind_request(&original, &[9; 234], b"original kit");
        let changed = s18_inline_rebind_factors(&changed_body, &original).unwrap();
        assert!(stage(&changed).is_err());
        drop(stage);
        assert_eq!(retained.len(), 3);
        for (path, bytes) in paths.iter().zip(&factors) {
            assert_eq!(retained[path].as_slice(), bytes.as_slice());
        }
    }

    struct S18BootstrapScratch(PathBuf);
    impl S18BootstrapScratch {
        fn new(parent: &Path) -> Self {
            use std::os::unix::fs::DirBuilderExt;
            let path = parent.join(format!(
                ".cec-s18-provider-bootstrap-{}",
                hex_id(&l::random().unwrap())
            ));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .unwrap();
            Self(path)
        }
        fn directory(&self, relative: &str) {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(self.0.join(relative))
                .unwrap();
        }
        fn file(&self, relative: &str, bytes: &[u8]) {
            use std::io::Write;
            let path = self.0.join(relative);
            self.directory(
                path.parent()
                    .unwrap()
                    .strip_prefix(&self.0)
                    .unwrap()
                    .to_str()
                    .unwrap(),
            );
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            file.write_all(bytes).unwrap();
        }
    }
    impl Drop for S18BootstrapScratch {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn swaps_s18_after_loss_bootstrap_requires_same_private_tmpfs_bind() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let tmpfs = S18BootstrapScratch::new(Path::new("/dev/shm"));
        tmpfs.directory("exported");
        tmpfs.directory("crossed");
        let exported = pndr_mailbox::private_root(&tmpfs.0.join("exported")).unwrap();
        let same = pndr_mailbox::private_root(&tmpfs.0.join("exported")).unwrap();
        let crossed = pndr_mailbox::private_root(&tmpfs.0.join("crossed")).unwrap();
        assert!(s18_bootstrap_bind(&same, &exported).is_ok());
        assert_eq!(s18_bootstrap_bind(&crossed, &exported), Err(Error::Invalid));
        std::fs::set_permissions(
            tmpfs.0.join("exported"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        assert_eq!(s18_bootstrap_bind(&same, &exported), Err(Error::Invalid));
        std::fs::set_permissions(
            tmpfs.0.join("exported"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        symlink(tmpfs.0.join("exported"), tmpfs.0.join("alias")).unwrap();
        assert!(pndr_mailbox::private_root(&tmpfs.0.join("alias")).is_err());
        // This checkout's ordinary filesystem cannot substitute for tmpfs.
        // Neither scratch directory names a retained run or provider namespace.
        let disk = S18BootstrapScratch::new(Path::new(env!("CARGO_MANIFEST_DIR")));
        let file = pndr_mailbox::private_root(&disk.0).unwrap();
        assert_eq!(s18_bootstrap_bind(&file, &file), Err(Error::Invalid));
    }

    #[test]
    fn swaps_s18_after_loss_layout_refuses_missing_seed_domain_or_history() {
        let scratch = S18BootstrapScratch::new(Path::new("/dev/shm"));
        for seed in [
            "service-a",
            "service-b",
            "domain-a",
            "domain-b",
            "session-a",
            "session-b",
            "session-c",
            "session-validator3",
        ] {
            scratch.file(seed, &[1; 32]);
        }
        scratch.file("funding-origin", &[1; 8]);
        let locators = [[1; 32], [2; 32], [3; 32], [4; 32]];
        // These inert bytes demonstrate only stopped-file completeness. The
        // normal config/credential/WAL readers still authenticate real state.
        for owner in ["p", "q", "r", "validator3"] {
            for work in ["send", "recv", "own-recv", "routes"] {
                scratch.directory(&format!("{owner}/{work}"));
            }
            for name in [
                "archive-worker-pin",
                "enrollment",
                "own-receive-enrollment",
                "writer-context",
                "sender-original",
                "recipient-original",
                "own-receive-original",
                "original-recovery-kit",
                "original-kit-binding",
                "bootstrap-ready",
            ] {
                scratch.file(&format!("{owner}/{name}"), b"inert retained DATA");
            }
            for domain in ["sa", "sb", "ra", "rb"] {
                scratch.file(&format!("{owner}/{domain}/config"), b"inert retained DATA");
                scratch.file(&format!("{owner}/{domain}/seed"), &[1; 32]);
                scratch.directory(&format!("{owner}/{domain}/db"));
            }
            for locator in locators {
                let route = format!("{owner}/routes/{}", hex_id(&locator));
                scratch.directory(&format!("{route}/recv"));
                scratch.file(&format!("{route}/enrollment"), b"inert retained DATA");
            }
        }
        assert!(s18_existing_provider_layout(&scratch.0, &locators).is_ok());
        for (name, bytes) in [
            ("session-validator3".to_owned(), vec![1; 32]),
            ("q/sb/seed".to_owned(), vec![1; 32]),
            (
                format!("r/routes/{}/enrollment", hex_id(&locators[0])),
                b"inert retained DATA".to_vec(),
            ),
        ] {
            std::fs::remove_file(scratch.0.join(&name)).unwrap();
            assert_eq!(
                s18_existing_provider_layout(&scratch.0, &locators),
                Err(Error::Denied)
            );
            assert!(!scratch.0.join(&name).exists());
            scratch.file(&name, &bytes);
        }
        std::fs::remove_dir(scratch.0.join("q/recv")).unwrap();
        assert_eq!(
            s18_existing_provider_layout(&scratch.0, &locators),
            Err(Error::Denied)
        );
        assert!(!scratch.0.join("q/recv").exists());
    }

    #[test]
    fn swaps_s18_after_loss_bootstrap_requires_original_setup_bytes_and_digest() {
        let raw = b"original four-owner provider plan";
        let inputs = b"original plan plus exact protected service export bytes";
        let digest = p::hash(inputs, &Metrics::default());
        assert!(s18_retained_setup(raw, raw, inputs, &digest).is_ok());
        assert_eq!(
            s18_retained_setup(raw, b"replacement", inputs, &digest),
            Err(Error::Invalid)
        );
        assert_eq!(
            s18_retained_setup(raw, raw, b"different bootstrap", &digest),
            Err(Error::Invalid)
        );
        assert_eq!(
            s18_retained_setup(raw, raw, inputs, &[0; 32]),
            Err(Error::Invalid)
        );
        for root in l::PRIVATE_SWAPS_S18_ROOTS {
            assert_eq!(
                same_pair_owner(Path::new(root)),
                Some((1, "q", "w/q", "restored/bob/original-inputs"))
            );
        }
        assert_eq!(
            s18_provider_bootstrap_after_loss(Path::new(l::PRIVATE_SWAPS_S09_ROOTS[0]), &[], &[]),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn swaps_s18_setup_has_distinct_magic_and_four_exact_owner_paths() {
        for selected_root in l::PRIVATE_SWAPS_S18_ROOTS {
            check_swaps_s18_setup_has_distinct_magic_and_four_exact_owner_paths(selected_root);
        }
    }

    fn check_swaps_s18_setup_has_distinct_magic_and_four_exact_owner_paths(selected_root: &str) {
        let root = Path::new(selected_root);
        assert_eq!(l::current_owner_names(root), ["p", "q", "r", "validator3"]);
        assert_eq!(capacity(root), w::Capacity::DposI5LocalV1);
        let encode = |tag: &[u8], selected: &Path, owners: &[&str]| {
            let mut raw = tag.to_vec();
            raw.push(1);
            for path in [
                selected.to_owned(),
                selected.join("clock"),
                PathBuf::from("/immutable/archive"),
            ] {
                path_blob(&mut raw, &path).unwrap();
            }
            raw.extend([7; 32]);
            for owner in owners {
                for leaf in [
                    "original",
                    "recovery-backend",
                    "receive-key.cipher",
                    "change-key.cipher",
                ] {
                    path_blob(&mut raw, &selected.join("w").join(owner).join(leaf)).unwrap();
                }
            }
            raw
        };
        // These reject in framing/path admission, before retained-owner reads.
        for (tag, selected, owners) in [
            (TAG, root.to_owned(), vec!["p", "q", "r", "validator3"]),
            (SWAPS_S18_TAG, root.to_owned(), vec!["p", "q", "r"]),
            (SWAPS_S18_TAG, root.to_owned(), vec!["p", "q", "r", "q"]),
            (
                SWAPS_S18_TAG,
                root.join("../r2"),
                vec!["p", "q", "r", "validator3"],
            ),
            (
                SWAPS_S18_TAG,
                PathBuf::from(l::PRIVATE_SWAPS_S09_ROOTS[0]),
                vec!["p", "q", "r", "validator3"],
            ),
        ] {
            assert!(Plan::parse_selected(&encode(tag, &selected, &owners), true).is_err());
        }
        assert!(Plan::parse(&encode(SWAPS_S18_TAG, root, &["p", "q", "r", "validator3"])).is_err());
        assert!(j5(&root.join("validator3/send")));
        assert!(upload_only(
            &root.join("validator3/send"),
            &root.join("validator3/recv")
        ));
        assert!(!j5(&root.join("validator4/send")));
        assert_eq!(
            l::current_owner_names(Path::new(l::PRIVATE_SWAPS_S09_ROOTS[0])),
            ["p", "q", "r"]
        );
    }

    #[test]
    fn wallet_financial_projects_original_storage_without_renewing_contact_window() {
        let root = Path::new(pndr_mailbox::pndr_s28_grant::WALLET_W16_W20_S03_ROOT);
        let origin = 100;
        let now = origin + 10;
        let required = origin + 1800;
        let policy = a::Policy::s28_local([1; 32], [2; 32], origin).unwrap();
        // The original short contact validity cannot serve as the storage
        // projection: its remaining time is below the real funded drain.
        assert!(required - now < policy.drain);
        let sender = root.join("p/send");
        let recipient = root.join("p/routes").join("01".repeat(32)).join("recv");
        for work in [&sender, &recipient] {
            let storage =
                workflow_projection_until(work, &policy, Some(origin), now, required).unwrap();
            assert_eq!(storage, origin + w::S28Local::FUNDED_SECONDS);
            assert!(storage - now >= policy.drain);
            assert!(
                workflow_projection_until(work, &policy, Some(origin + 1), now, required).is_err()
            );
            assert!(workflow_projection_until(work, &policy, None, now, required).is_err());
            assert!(
                workflow_projection_until(work, &policy, Some(origin), required, required).is_err()
            );
            assert!(
                workflow_projection_until(work, &policy, Some(origin), now, storage + 1).is_err()
            );
            let mut changed = policy.clone();
            changed.max_funded_until += 1;
            assert!(
                workflow_projection_until(work, &changed, Some(origin), now, required).is_err()
            );
        }
        let dpos = a::Policy::dpos_i5_local([3; 32], [4; 32], origin).unwrap();
        for root in pndr_mailbox::pndr_s28_grant::WALLET_W16_W20_S06_ROOTS.map(Path::new) {
            for work in [
                root.join("p/send"),
                root.join("p/routes").join("01".repeat(32)).join("recv"),
            ] {
                assert_eq!(
                    workflow_projection_until(&work, &dpos, Some(origin), now, required)
                        .unwrap(),
                    origin + w::S28Local::FUNDED_SECONDS
                );
                assert!(
                    workflow_projection_until(&work, &policy, Some(origin), now, required)
                        .is_err()
                );
                assert!(
                    workflow_projection_until(&work, &dpos, Some(origin), required, required)
                        .is_err()
                );
            }
        }
        assert_eq!(
            workflow_projection_until(
                &Path::new(l::PRIVATE_DPOS_S06).join("p/send"),
                &dpos,
                Some(origin),
                now,
                required
            )
            .unwrap(),
            required
        );
        assert_eq!(
            workflow_projection_until(
                &Path::new(l::PRIVATE_NAM_S07).join("p/send"),
                &policy,
                Some(origin),
                now,
                required
            )
            .unwrap(),
            required
        );
    }

    #[test]
    fn s06_setup_plan_refuses_retired_and_crossed_namespaces_before_private_reads() {
        let encode = |root: &Path, changed: Option<(usize, &Path)>| {
            let mut raw = TAG.to_vec();
            raw.push(1);
            for path in [
                root.to_path_buf(),
                root.join("clock"),
                PathBuf::from("/synthetic/archive-worker"),
            ] {
                l::blob(&mut raw, path.as_os_str().as_encoded_bytes()).unwrap();
            }
            raw.extend([1; 32]);
            for (index, name) in ["p", "q", "r"].into_iter().enumerate() {
                for leaf in [
                    "original",
                    "recovery-backend",
                    "receive-key.cipher",
                    "change-key.cipher",
                ] {
                    let path =
                        if leaf == "original" && changed.is_some_and(|(owner, _)| owner == index) {
                            changed.unwrap().1.to_path_buf()
                        } else {
                            root.join("w").join(name).join(leaf)
                        };
                    l::blob(&mut raw, path.as_os_str().as_encoded_bytes()).unwrap();
                }
            }
            raw
        };
        for selected in [l::PRIVATE_DPOS_S06_PREFLIGHT, l::PRIVATE_DPOS_S06] {
            let root = Path::new(selected);
            let foreign = Path::new(if selected == l::PRIVATE_DPOS_S06 {
                l::PRIVATE_DPOS_S06_PREFLIGHT
            } else {
                l::PRIVATE_DPOS_S06
            });
            for index in 0..3 {
                for wrong in [
                    root.join("w").join(["q", "r", "p"][index]).join("original"),
                    foreign.join("w/p/original"),
                ] {
                    assert!(matches!(
                        Plan::parse(&encode(root, Some((index, &wrong)))),
                        Err(Error::Invalid)
                    ));
                }
            }
            for retired in [
                "preflight-01",
                "run-01",
                "preflight-04",
                "preflight-05",
                "run-03",
            ] {
                assert!(matches!(
                    Plan::parse(&encode(&root.parent().unwrap().join(retired), None)),
                    Err(Error::Invalid)
                ));
            }
        }
    }
    #[test]
    fn dpos_s06_bob_routes_exact_original_pair_without_replacement() {
        for selected in [l::PRIVATE_DPOS_S06_PREFLIGHT, l::PRIVATE_DPOS_S06] {
            let root = Path::new(selected);
            assert_eq!(
                same_pair_owner(root),
                Some((1, "q", "w/q", "restored/bob/original-inputs"))
            );
            assert_eq!(capacity(root), w::Capacity::DposI5LocalV1);
            for role in ["p", "q", "r"] {
                let work = root.join(role).join("send");
                assert!(j5(&work) && !j6(&work));
                for operation in [33, 36] {
                    assert!(original_operation_allowed(&work, operation));
                }
                for operation in [40, 41, 42, 43] {
                    assert!(!original_operation_allowed(&work, operation));
                }
            }
            assert!(!l::is_dpos_original_operator_root(root));
        }
    }
    #[test]
    fn nam_s12_bob_routes_same_pair_without_operator_or_replacement_authority() {
        for selected in [l::PRIVATE_NAM_S12_PREFLIGHT, l::PRIVATE_NAM_S12] {
            let root = Path::new(selected);
            assert_eq!(
                same_pair_owner(root),
                Some((1, "q", "w/q", "restored/bob/original-inputs"))
            );
            assert_eq!(capacity(root), w::Capacity::DposI5LocalV1);
            for owner in ["p", "q", "r"] {
                let send = root.join(owner).join("send");
                assert!(j5(&send) && !j6(&send));
                for op in [33, 36] {
                    assert!(original_operation_allowed(&send, op));
                }
                for op in [40, 41, 42, 43] {
                    assert!(!original_operation_allowed(&send, op));
                }
            }
            assert!(!l::is_dpos_original_operator_root(root));
        }
        assert!(same_pair_owner(Path::new(l::PRIVATE_NAM_S10)).is_none());
    }
    #[test]
    fn nam_s10_closed_fixtures_select_current_three_owner_routes_and_capacity() {
        for selected in [l::PRIVATE_NAM_S10_PREFLIGHT, l::PRIVATE_NAM_S10] {
            let root = Path::new(selected);
            assert_eq!(capacity(root), w::Capacity::DposI5LocalV1);
            assert_eq!(stream_limit(root), w::S28Local::SEALED_ARCHIVE_BYTES as u32);
            assert_eq!(
                publication_limit(root),
                w::S28Local::MAX_PUBLICATIONS as u64
            );
            for owner in ["p", "q", "r"] {
                let send = root.join(owner).join("send");
                let receive = root.join(owner).join("recv");
                let route = root
                    .join(owner)
                    .join("routes")
                    .join("ab".repeat(32))
                    .join("recv");
                assert!(j5(&send) && !j6(&send));
                assert!(upload_only(&send, &receive) && upload_only(&send, &route));
                for op in [1, 2, 3, 4, 32, 34, 35, 37, 44, 45, 46] {
                    assert!(original_operation_allowed(&send, op));
                }
                for op in [33, 36, 40, 41, 42, 43] {
                    assert!(!original_operation_allowed(&send, op));
                }
                let foreign = Path::new(if root == Path::new(l::PRIVATE_NAM_S10) {
                    l::PRIVATE_NAM_S10_PREFLIGHT
                } else {
                    l::PRIVATE_NAM_S10
                });
                assert!(!upload_only(&send, &foreign.join(owner).join("recv")));
                assert!(!j5(&root.join("recovery").join(owner).join("send")));
            }
        }
        assert_eq!(
            capacity(Path::new(l::PRIVATE_NAM_S09)),
            w::Capacity::S28LocalV1
        );
        assert_eq!(
            capacity(Path::new(l::PRIVATE_DPOS_P6)),
            w::Capacity::DposI5LocalV1
        );
    }
    #[test]
    fn nam_delivery_readmission_is_only_exact_original_or_restored_owner_data_slot() {
        let root = Path::new(l::PRIVATE_NAM_S09);
        for name in ["p", "recovery/q"] {
            let work = root
                .join(name)
                .join("routes")
                .join("ab".repeat(32))
                .join("recv");
            let dir = work.join("admitted-delivery").join("cd".repeat(32));
            for domain in 0..2 {
                assert_eq!(
                    readmission_path(&work, &dir, domain, 1),
                    Some(dir.join(format!("readmission-{domain}-01")))
                );
            }
            assert!(readmission_path(&work, &dir, 0, 0).is_none());
            assert!(readmission_path(&work, &dir, 2, 1).is_none());
            assert!(readmission_path(&work, &dir, 0, 8).is_none());
            assert!(
                readmission_path(&work, &work.join("admitted-delivery/arbitrary"), 0, 1).is_none()
            );
            assert!(
                readmission_path(&work, &root.join("other").join("cd".repeat(32)), 0, 1).is_none()
            );
        }
        for root in [l::PRIVATE_NAM_S07, l::PRIVATE_DPOS_P10, l::PRIVATE_NAM_S09] {
            for owner in ["q", "r", "recovery/p"] {
                let work = Path::new(root)
                    .join(owner)
                    .join("routes")
                    .join("ab".repeat(32))
                    .join("recv");
                let dir = work.join("admitted-delivery").join("cd".repeat(32));
                assert!(readmission_path(&work, &dir, 0, 1).is_none());
            }
        }
        let old = Path::new(l::PRIVATE_S30).join("p/send");
        assert_eq!(
            readmission_path(&old, &old.join("native-2"), 0, 0),
            Some(old.join("native-2/readmission-0-00"))
        );
    }
    #[test]
    fn nam_standby_provider_restart_preserves_each_immutable_child_request() -> Result<()> {
        let root = Path::new(l::PRIVATE_NAM_S09);
        let request = |domain: u8, standbys: bool| -> Result<Vec<u8>> {
            let mut raw = TAG.to_vec();
            raw.push(2);
            path_blob(&mut raw, root)?;
            path_blob(&mut raw, &root.join("clock"))?;
            raw.push(domain);
            let original = if domain == 0 {
                ["p/sa", "p/ra", "q/sa", "q/ra", "r/sa", "r/ra"]
            } else {
                ["p/sb", "p/rb", "q/sb", "q/rb", "r/sb", "r/rb"]
            };
            for name in original {
                path_blob(&mut raw, &root.join(name))?;
            }
            if standbys {
                for name in if domain == 0 {
                    ["q/sc", "q/rc", "p/rc", "p/sc"]
                } else {
                    ["q/sd", "q/rd", "p/rd", "p/sd"]
                } {
                    path_blob(&mut raw, &root.join(name))?;
                }
            }
            Ok(raw)
        };
        for domain in 0..2 {
            let original = request(domain, false)?;
            let with_standbys = request(domain, true)?;
            let original_path = provider_plan_path(root, domain, &original);
            let expanded_path = provider_plan_path(root, domain, &with_standbys);
            assert_ne!(original_path, expanded_path);
            assert_ne!(original_path, root.join(format!("provider-{domain}.plan")));
            assert_eq!(
                expanded_path,
                provider_plan_path(root, domain, &request(domain, true)?)
            );
            // Historical profiles keep their established child-plan routing.
            for unchanged in [l::PRIVATE_NAM_S07, l::PRIVATE_NAM_S08, l::PRIVATE_DPOS_P10] {
                let unchanged = Path::new(unchanged);
                assert_eq!(
                    provider_plan_path(unchanged, domain, &with_standbys),
                    unchanged.join(format!("provider-{domain}.plan"))
                );
            }
        }
        assert_ne!(
            provider_plan_path(root, 0, &request(0, true)?),
            provider_plan_path(root, 1, &request(1, true)?)
        );
        Ok(())
    }
    #[test]
    fn late_completion_plan_refuses_window_scope_aliases_and_trailing_bytes() -> Result<()> {
        let root = Path::new(l::PRIVATE_NAM_S08_SECOND);
        let plan_path = root.join("control/completion-plan");
        let encode = |provider: &Path, receipt: &Path, planned_at: u64, not_after: u64| {
            let mut raw = EXACT_COMPLETION_TAG.to_vec();
            for path in [root, provider, &root.join("clock")] {
                l::blob(&mut raw, path.as_os_str().as_encoded_bytes()).unwrap();
            }
            raw.extend([1; 32]);
            raw.extend([2; 32]);
            l::blob(&mut raw, &[0; a::PERMISSION_LEN]).unwrap();
            for path in [
                root.join("p/send/native-139/ticket-response-0-00"),
                root.join("p/send/native-139/capsule"),
                receipt.to_path_buf(),
                root.join("control/completion-certificate"),
            ] {
                l::blob(&mut raw, path.as_os_str().as_encoded_bytes()).unwrap();
            }
            raw.extend(planned_at.to_be_bytes());
            raw.extend(not_after.to_be_bytes());
            raw
        };
        let provider = root.join("p/sa");
        let receipt = root.join("control/completion-receipt");
        let raw = encode(&provider, &receipt, 1000, 1600);
        let parsed = ExactCompletionPlan::parse(&raw, &plan_path)?;
        assert_eq!(parsed.provider, provider);
        assert_eq!(parsed.not_after, 1600);
        for (start, end) in [
            (0, 600),
            (1000, 1000),
            (1000, 999),
            (1000, 1601),
            (u64::MAX, 1),
        ] {
            assert!(
                ExactCompletionPlan::parse(&encode(&provider, &receipt, start, end), &plan_path)
                    .is_err()
            );
        }
        for foreign in [
            root.join("p/sa/child"),
            root.join("s/sa"),
            root.join("p/../q/sa"),
            root.join("p//sa"),
            root.join("p/./sa"),
        ] {
            assert!(
                ExactCompletionPlan::parse(&encode(&foreign, &receipt, 1000, 1600), &plan_path)
                    .is_err()
            );
        }
        for alias in [
            &plan_path,
            &root.join("clock"),
            &root.join("p/sa/config"),
            &root.join("p/send/native-139/capsule"),
        ] {
            assert!(
                ExactCompletionPlan::parse(&encode(&provider, alias, 1000, 1600), &plan_path)
                    .is_err()
            );
        }
        let mut trailing = raw;
        trailing.push(0);
        assert!(ExactCompletionPlan::parse(&trailing, &plan_path).is_err());
        Ok(())
    }
    #[test]
    fn native_archive_stable_io_uses_existing_capacity_and_preserves_exact_bytes() -> Result<()> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};

        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let directory = Path::new(l::PRIVATE_DPOS_I5)
            .join(format!(".native-archive-io-test-{}", hex_id(&l::random()?)));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .map_err(|_| Error::StorageUnavailable)?;
        let _scratch = Scratch(directory.clone());
        let cap = w::Capacity::DposI5LocalV1;
        let bytes = vec![0x5a; 7_302_997];
        assert!(bytes.len() > 6 * 1024 * 1024 && bytes.len() <= raw_limit(cap));

        let path = directory.join("archive");
        stable_native_archive(&path, &bytes, cap)?;
        let before = std::fs::metadata(&path).map_err(|_| Error::StorageUnavailable)?;
        stable_native_archive(&path, &bytes, cap)?;
        let after = std::fs::metadata(&path).map_err(|_| Error::StorageUnavailable)?;
        assert_eq!(
            (
                before.dev(),
                before.ino(),
                before.len(),
                before.mtime(),
                before.mtime_nsec()
            ),
            (
                after.dev(),
                after.ino(),
                after.len(),
                after.mtime(),
                after.mtime_nsec()
            )
        );
        assert_eq!(l::read(&path, raw_limit(cap))?.as_slice(), bytes.as_slice());

        let mut changed = bytes.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert!(stable_native_archive(&path, &changed, cap).is_err());
        stable_native_archive(&path, &bytes, w::Capacity::S28LocalV1)?;
        assert_eq!(l::read(&path, raw_limit(cap))?.as_slice(), bytes.as_slice());
        let refused = directory.join("refused-archive");
        assert!(stable_native_archive(&refused, &[], cap).is_err());
        let over_limit = vec![0; raw_limit(cap) + 1];
        assert!(stable_native_archive(&refused, &over_limit, cap).is_err());
        assert!(stable_native_archive(&path, &over_limit, cap).is_err());
        assert!(
            !refused
                .try_exists()
                .map_err(|_| Error::StorageUnavailable)?
        );
        let after_refusals = std::fs::metadata(&path).map_err(|_| Error::StorageUnavailable)?;
        assert_eq!(
            (
                before.dev(),
                before.ino(),
                before.len(),
                before.mtime(),
                before.mtime_nsec()
            ),
            (
                after_refusals.dev(),
                after_refusals.ino(),
                after_refusals.len(),
                after_refusals.mtime(),
                after_refusals.mtime_nsec()
            )
        );
        assert_eq!(l::read(&path, raw_limit(cap))?.as_slice(), bytes.as_slice());
        Ok(())
    }
    #[test]
    fn i5_original_expected_public_pins_require_exact_pre_loss_contract() {
        let mut raw = b"CEC-DPOS-I5-ORIGINAL-PUBLIC-BINDINGS-v1\0".to_vec();
        for n in 1..=4 {
            raw.extend([n; 32]);
        }
        assert_eq!(
            i5_original_expected_pins(&raw).unwrap(),
            [[1; 32], [2; 32], [3; 32], [4; 32]]
        );
        for size in [0, 1, raw.len() - 1] {
            assert!(i5_original_expected_pins(&raw[..size]).is_err());
        }
        let mut extra = raw.clone();
        extra.push(0);
        assert!(i5_original_expected_pins(&extra).is_err());
        let mut zero = raw.clone();
        let end = zero.len();
        zero[end - 32..].fill(0);
        assert!(i5_original_expected_pins(&zero).is_err());
        let mut foreign = raw;
        foreign[0] ^= 1;
        assert!(i5_original_expected_pins(&foreign).is_err());
    }
    #[test]
    #[ignore = "requires the retained independently authenticated original I5 kit"]
    fn i5_original_imports_preserve_setup_binding_without_old_owner_reads() -> Result<()> {
        let root = Path::new(l::PRIVATE_DPOS_I5);
        let raw = l::read(&root.join("provider-setup-plan"), 16384)?;
        let plan = Plan::parse(&raw)?;
        let inputs = root.join("recovery/r/original-inputs");
        assert_eq!(plan.owners[2].original, inputs.join("original"));
        assert_eq!(plan.owners[2].backend, inputs.join("software-backend"));
        assert_eq!(plan.owners[2].receive, inputs.join("receive-key-cipher"));
        assert_eq!(plan.owners[2].change, inputs.join("change-key-cipher"));
        assert_eq!(plan.owners[0].backend, root.join("w/p/recovery-backend"));
        assert_eq!(plan.owners[1].backend, root.join("w/q/recovery-backend"));
        let encoded = setup_inputs(&raw, &plan.owners)?;
        let expected = l::read(&root.join("provider-setup-inputs"), 32)?;
        assert_eq!(
            p::hash(&encoded, &Metrics::default()).as_slice(),
            expected.as_slice()
        );
        // Alter only the imported factor in memory. Neither original nor
        // imported credential files are changed by this read-only check.
        let mut changed = encoded;
        let mut at = raw.len();
        for _ in 0..9 {
            let len = u32::from_be_bytes(changed[at..at + 4].try_into().unwrap()) as usize;
            at += 4 + len;
        }
        changed[at + 4] ^= 1;
        assert_ne!(
            p::hash(&changed, &Metrics::default()).as_slice(),
            expected.as_slice()
        );
        let mut wrong = raw.to_vec();
        // The retained original plan itself cannot be rewritten to appoint a
        // different provider input path, even below the approved fixed root.
        let old = b"w/r/recovery-backend";
        let offset = wrong.windows(old.len()).position(|p| p == old).unwrap();
        wrong[offset + 2] = b'q';
        assert!(Plan::parse(&wrong).is_err());
        let owner = Owner {
            original: inputs.join("original"),
            backend: inputs.join("software-backend"),
            receive: inputs.join("receive-key-cipher"),
            change: inputs.join("change-key-cipher"),
        };
        assert!(i5_imported_owner(root, &owner).is_err());
        let kit = l::read(&inputs.join("service-recovery"), 16384)?;
        let original: [u8; 160] = l::read(&inputs.join("original"), 160)?
            .as_slice()
            .try_into()
            .unwrap();
        let enrollment = l::read(&root.join("r/enrollment"), 16384)?;
        let a = l::read(&root.join("r/sa/config"), 16384)?;
        let b = l::read(&root.join("r/sb/config"), 16384)?;
        assert!(
            pndr_mailbox::pndr_s28_grant::verify_local_archive_authority(
                &original,
                &enrollment,
                &kit,
                [&a, &b],
                w::Capacity::S28LocalV1.identity()
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn retained_workflow_headers_refuse_cross_stage_profile_or_framing() {
        let capacity = w::Capacity::S28LocalV1;
        let build = |version: u8, mode: Option<u8>| {
            let mut body = b"PNDRCURRENTCAP".to_vec();
            body.push(version);
            body.extend(capacity.identity());
            if let Some(mode) = mode {
                body.push(mode);
            }
            body.push(w::S28Local::MAX_SEND_PUBLICATIONS as u8);
            body.extend(100u32.to_be_bytes());
            body.extend(101u32.to_be_bytes());
            body.extend(180u64.to_be_bytes());
            body.extend(32768u64.to_be_bytes());
            body.extend([1, 2]);
            if mode.is_some() {
                body.extend([7; 5 * 32]);
            }
            body
        };
        let parse = |body: &[u8], capacity| {
            workflow_header(&mut l::Cursor::new(body), body, capacity, false)
        };
        let fresh = build(2, None);
        let checkpointed = build(3, Some(1));
        let pending = build(4, Some(2));
        assert_eq!(parse(&fresh, capacity).unwrap(), WorkflowStage::Fresh);
        assert_eq!(
            parse(&checkpointed, capacity).unwrap(),
            WorkflowStage::Checkpointed
        );
        assert_eq!(
            parse(&pending, capacity).unwrap(),
            WorkflowStage::SignedPendingProtected
        );
        for body in [
            build(3, Some(2)),
            build(4, Some(1)),
            build(2, Some(2)),
            build(4, None),
            build(5, Some(2)),
        ] {
            assert!(parse(&body, capacity).is_err());
        }
        assert!(parse(&pending, w::Capacity::DposI5LocalV1).is_err());
        assert!(parse(&checkpointed, w::Capacity::DposI5LocalV1).is_err());
        let mut changed = pending.clone();
        changed[15] ^= 1;
        assert!(parse(&changed, capacity).is_err());
        assert!(parse(&pending[..pending.len() - 1], capacity).is_err());
        let mut trailing = pending;
        trailing.push(0);
        assert!(parse(&trailing, capacity).is_err());
        for outputs in [0u8, 2, 7] {
            let mut sender = build(4, Some(2));
            let minimum = sender.len() - 5 * 32;
            sender[minimum - 2..minimum].copy_from_slice(&[0, outputs]);
            sender.truncate(minimum);
            sender.extend(vec![7; (1 + usize::from(outputs)) * 32]);
            assert!(workflow_header(&mut l::Cursor::new(&sender), &sender, capacity, true).is_ok());
            assert!(parse(&sender, capacity).is_err());
            let mut omitted_key = sender.clone();
            omitted_key.truncate(omitted_key.len() - 32);
            assert!(
                workflow_header(
                    &mut l::Cursor::new(&omitted_key),
                    &omitted_key,
                    capacity,
                    true
                )
                .is_err()
            );
        }
        assert!(workflow_header(&mut l::Cursor::new(&fresh), &fresh, capacity, true).is_err());
    }
    #[test]
    fn nam_s09_original_and_successor_routes_keep_existing_limits() {
        let root = Path::new(l::PRIVATE_NAM_S09);
        assert_eq!(capacity(root), w::Capacity::S28LocalV1);
        assert_eq!(stream_limit(root), w::S28Local::SEALED_ARCHIVE_BYTES as u32);
        assert_eq!(
            publication_limit(root),
            w::S28Local::MAX_PUBLICATIONS as u64
        );
        assert!(j5(&root.join("recovery/q/send")));
        assert!(!j6(&root.join("recovery/q/send")));
        assert!(upload_only(
            &root.join("recovery/q/send"),
            &root.join("recovery/q/recv")
        ));
        let route = root
            .join("recovery/q/routes")
            .join("ab".repeat(32))
            .join("recv");
        assert!(multi_routes::route_work(
            &root.join("recovery/q/send"),
            &route,
            root
        ));
        assert!(!multi_routes::route_work(
            &root.join("recovery/p/send"),
            &route,
            root
        ));
    }
    #[test]
    fn current_graph_selects_only_its_exact_roles_and_codecs() {
        let i5 = Path::new(l::PRIVATE_DPOS_I5);
        assert_eq!(capacity(i5), w::Capacity::DposI5LocalV1);
        assert_eq!(capacity(&i5.join("p/send")), w::Capacity::DposI5LocalV1);
        for owner in ["p", "q", "r"] {
            assert!(j5(&i5.join(owner).join("send")));
            assert!(!j6(&i5.join(owner).join("send")));
            assert!(upload_only(
                &i5.join(owner).join("send"),
                &i5.join(owner).join("recv")
            ));
        }
        assert!(!l::is_current_nam_root(i5));
        let p6 = Path::new(l::PRIVATE_DPOS_P6);
        assert_eq!(capacity(p6), w::Capacity::DposI5LocalV1);
        for owner in ["p", "q", "r"] {
            let work = p6.join(owner).join("send");
            assert!(j5(&work));
            assert!(!j6(&work));
            assert!(upload_only(&work, &p6.join(owner).join("recv")));
            for op in [1, 2, 3, 4, 32, 34, 35, 37, 44, 45, 46] {
                assert!(original_operation_allowed(&work, op));
            }
            for op in [33, 36, 40, 41, 42, 43] {
                assert!(!original_operation_allowed(&work, op));
            }
        }
        for selected_root in [l::PRIVATE_DPOS_P7, l::PRIVATE_DPOS_P9] {
            let p7 = Path::new(selected_root);
            assert_eq!(capacity(p7), w::Capacity::DposI5LocalV1);
            let work = p7.join("p/send");
            assert!(j5(&work) && !j6(&work));
            assert!(!j5(&p7.join("recovery/q/send")));
            assert!(upload_only(&work, &p7.join("p/recv")));
            for op in [1, 2, 3, 4, 32, 34, 35, 37, 44, 45, 46] {
                assert!(original_operation_allowed(&work, op));
            }
            for op in [33, 36, 40, 41, 42, 43] {
                assert!(!original_operation_allowed(&work, op));
            }
        }
        for root in [l::PRIVATE_DPOS_P10, l::PRIVATE_DPOS_P11] {
            let root = Path::new(root);
            let work = root.join("p/send");
            assert_eq!(capacity(&work), w::Capacity::DposI5LocalV1);
            assert!(j5(&work) && !j6(&work));
            assert!(upload_only(&work, &root.join("p/recv")));
            assert!(!upload_only(&work, &root.join("q/recv")));
            for op in [1, 2, 3, 4, 32, 33, 34, 35, 36, 37, 44, 45, 46] {
                assert!(original_operation_allowed(&work, op));
            }
            for op in [40, 41, 42, 43] {
                assert!(!original_operation_allowed(&work, op));
            }
        }
        assert!(!l::is_s28_path(&i5.parent().unwrap().join("run-02/p/send")));
        assert!(j5(&base().join("p/send")) && j5(&base().join("q/send")));
        assert!(j6(&base().join("r/send")));
        assert!(!j6(&base().join("q/send")) && !j5(&base().join("r/send")));
        assert!(upload_only(&base().join("q/send"), &base().join("q/recv")));
        assert!(!upload_only(&base().join("p/send"), &base().join("q/recv")));
        assert!(!j5(&base().join("q/../p/send")));
        assert!(!l::is_s28_path(&base().join("../run-02")));
        let second = base().parent().unwrap().join("run-02");
        assert!(j5(&second.join("p/send")) && j6(&second.join("r/send")));
        assert!(!upload_only(&base().join("q/send"), &second.join("q/recv")));
        let newroot = base().parent().unwrap().join("run-03");
        assert!(l::is_s28_path(&newroot.join("p/send")));
        assert_eq!(capacity(&newroot), w::Capacity::S28LocalV1);
        assert_eq!(capacity(base()), w::Capacity::S28LocalV1);
        assert_eq!(
            stream_limit(&newroot),
            w::S28Local::SEALED_ARCHIVE_BYTES as u32
        );
        assert!(!l::is_s28_path(
            &base().parent().unwrap().join("run-05/p/send")
        ));
        for nam in [l::PRIVATE_NAM_S07, l::PRIVATE_NAM_S08] {
            let nam = Path::new(nam);
            assert!(
                j5(&nam.join("p/send"))
                    && j5(&nam.join("q/send"))
                    && j5(&nam.join("r/send"))
                    && !j6(&nam.join("r/send"))
            );
            assert_eq!(capacity(nam), w::Capacity::S28LocalV1);
            assert!(l::is_current_nam_root(nam));
            assert!(!l::is_s28_path(&nam.join("../run-03/p/send")));
        }
        let s08 = Path::new(l::PRIVATE_NAM_S08);
        let s07 = Path::new(l::PRIVATE_NAM_S07);
        let route = "ab".repeat(32);
        assert!(upload_only(
            &s08.join("p/send"),
            &s08.join("p/routes").join(&route).join("recv")
        ));
        assert!(!upload_only(
            &s08.join("p/send"),
            &s07.join("p/routes").join(&route).join("recv")
        ));
        assert!(!upload_only(
            &s07.join("p/send"),
            &s08.join("p/routes").join(&route).join("recv")
        ));
        let foreign = s08.parent().unwrap().join("integration-run-03");
        assert!(!j5(&foreign.join("p/send")));
        assert!(!upload_only(
            &foreign.join("p/send"),
            &foreign.join("p/recv")
        ));
        for run in ["run-01", "run-02", "run-04"] {
            let other = Path::new(l::PRIVATE_NAM_S07).parent().unwrap().join(run);
            assert!(!l::is_current_nam_root(&other));
            assert!(!l::is_s28_path(&other.join("p/send")));
            assert!(!upload_only(&other.join("p/send"), &other.join("p/recv")));
        }
    }
}
