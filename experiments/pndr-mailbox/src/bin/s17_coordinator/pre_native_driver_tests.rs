//! Test-only bridge for the parent's fresh financial/history fixture. Providers
//! use the pinned ordinary executable; only the coordinator is a test process.
//! PRIVATE_S23 must be shadowed by an empty disposable mount before invocation.
use super::*;
use std::os::unix::fs::MetadataExt;
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, Ordering},
};

static SELECTED4_ROUTE: AtomicBool = AtomicBool::new(false);
const SHADOW_MARKER: &[u8] = b"S23_PRE_NATIVE_DISPOSABLE_SHADOW_ONLY\n";
struct OwnerInputs {
    original: PathBuf,
    backend: PathBuf,
    context: [u8; 160],
}
static OWNER_INPUTS: OnceLock<OwnerInputs> = OnceLock::new();
static NATIVE4_PINS: OnceLock<[p::Id; 4]> = OnceLock::new();

// This adapter changes only expected owner input paths in cfg(test). It cannot
// select a financial head, alter a profile, or substitute any retained bytes.
pub(super) fn owner_inputs(root: &Path, pair: &w::Pair) -> Result<Option<(PathBuf, PathBuf)>> {
    if !SELECTED4_ROUTE.load(Ordering::SeqCst) {
        return Ok(None);
    }
    let expected = Path::new(l::PRIVATE_S23).join("rescue-01/p");
    l::need(root == expected)?;
    let inputs = OWNER_INPUTS.get().ok_or(Error::Denied)?;
    l::need(
        inputs.context == pair.original
            && inputs.original == expected.join("pre-native-original")
            && inputs
                .backend
                .starts_with(Path::new(l::PRIVATE_S19).join("s23-prep-01"))
            && inputs.backend.file_name()
                == Some(std::ffi::OsStr::new("original-recovery-backend"))
            && l::read(&expected.join("pre-native-shadow-only"), 128)?.as_slice() == SHADOW_MARKER
            && l::read(&inputs.original, 160)?.as_slice() == pair.original,
    )?;
    pndr_mailbox::private_root(inputs.backend.parent().ok_or(Error::Denied)?)?;
    // The original recovery backend is an owner-only secret FILE. Validate
    // metadata only; the pinned owner worker retains all decoding/key access.
    let metadata =
        std::fs::symlink_metadata(&inputs.backend).map_err(|_| Error::StorageUnavailable)?;
    l::need(
        metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && matches!(metadata.mode() & 0o7777, 0o400 | 0o600)
            && metadata.nlink() == 1
            && metadata.len() > 0
            && metadata.len() <= 234,
    )?;
    Ok(Some((inputs.original.clone(), inputs.backend.clone())))
}
pub(super) fn bind_native4_pins(pins: [p::Id; 4]) -> Result<()> {
    if let Some(expected) = NATIVE4_PINS.get() {
        return l::need(*expected == pins);
    }
    NATIVE4_PINS.set(pins).map_err(|_| Error::Denied)
}
pub(super) fn native4_pins() -> Result<[p::Id; 4]> {
    NATIVE4_PINS.get().copied().ok_or(Error::Denied)
}
pub(super) fn after_publication(driver: &mut Driver, body: &[u8], response: &[u8]) -> Result<()> {
    l::need(SELECTED4_ROUTE.load(Ordering::SeqCst))?;
    driver.check_pre_native_strict_restart_and_replay(body, response)?;
    driver.sender.stable(
        &driver.child_receipt_root.join(format!(
            "strict-suffix-replay-{}",
            driver.publication_serial
        )),
        format!(
            "S23_PRE_NATIVE_STRICT_SUFFIX_PASS serial={} committed_replay_unchanged=true\n",
            driver.publication_serial
        )
        .as_bytes(),
    )
}

pub(super) fn route_active() -> bool {
    SELECTED4_ROUTE.load(Ordering::SeqCst)
}
pub(super) fn check_archive_bound(body: &[u8]) -> Result<()> {
    if !route_active() {
        return Ok(());
    }
    bounded_archive_frame(body)
}
fn bounded_archive_frame(body: &[u8]) -> Result<()> {
    let mut reader = l::Cursor::new(body);
    reader.take(201)?;
    reader.blob(24576)?;
    let length = u64::from_be_bytes(reader.array()?);
    l::need(length > 0 && length <= 1_300_000)?;
    reader.take(length as usize)?;
    reader.end()
}
#[test]
fn selected4_driver_archive_bound_matches_strict_restart_before_traffic() -> Result<()> {
    let mut body = vec![0; 201];
    l::blob(&mut body, b"descriptor")?;
    let length_at = body.len();
    body.extend(1_300_000u64.to_be_bytes());
    body.resize(body.len() + 1_300_000, 0);
    bounded_archive_frame(&body)?;
    body[length_at..length_at + 8].copy_from_slice(&1_300_001u64.to_be_bytes());
    body.push(0);
    assert!(bounded_archive_frame(&body).is_err());
    body[length_at..length_at + 8].copy_from_slice(&0u64.to_be_bytes());
    assert!(bounded_archive_frame(&body).is_err());
    Ok(())
}

pub(super) fn selected4_route(driver: &Driver) -> Result<bool> {
    if !SELECTED4_ROUTE.load(Ordering::SeqCst) || driver.publication_serial < 4 {
        return Ok(false);
    }
    driver.check_pre_native_selected4_route()?;
    driver.sender.stable(
        &driver.child_receipt_root.join(format!(
            "selected4-route-before-{}",
            driver.publication_serial + 1
        )),
        b"GENUINE_SIGNED_NATIVE4_ANCESTOR_AND_CURRENT_VERIFIED\n",
    )?;
    Ok(true)
}

fn pin(value: &std::ffi::OsStr) -> Result<p::Id> {
    let value = value.to_str().ok_or(Error::Denied)?;
    l::need(value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))?;
    let mut result = [0; 32];
    for (index, byte) in result.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).map_err(|_| Error::Denied)?;
    }
    Ok(result)
}

// Match S19's executable field: bounded UTF-8, with executable identity and
// immutable metadata checked separately. Plan and DATA paths retain path().
fn worker_path(reader: &mut l::Cursor<'_>) -> Result<PathBuf> {
    Ok(PathBuf::from(
        std::str::from_utf8(reader.blob(1000)?).map_err(|_| Error::Invalid)?,
    ))
}

#[test]
fn selected4_driver_worker_parser_accepts_artifact_path_and_preserves_data_scope() -> Result<()> {
    let worker = b"/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store/objects/sha256/test-owner-worker";
    let hash = [0x39; 32];
    let mut raw = Vec::new();
    l::blob(&mut raw, worker)?;
    raw.extend(hash);
    let mut reader = l::Cursor::new(&raw);
    assert_eq!(
        worker_path(&mut reader)?,
        PathBuf::from(std::str::from_utf8(worker).unwrap())
    );
    assert_eq!(reader.array::<32>()?, hash);
    reader.end()?;
    // Only the worker executable uses this parser. The same external path is
    // still rejected for every plan/DATA field decoded with Cursor::path.
    assert!(l::Cursor::new(&raw).path().is_err());
    for invalid in [vec![0xff], vec![b'x'; 1001]] {
        let mut raw = Vec::new();
        l::blob(&mut raw, &invalid)?;
        assert!(worker_path(&mut l::Cursor::new(&raw)).is_err());
    }
    let truncated = [0, 0, 0, 2, b'x'];
    assert!(worker_path(&mut l::Cursor::new(&truncated)).is_err());
    Ok(())
}

#[test]
#[ignore = "parent-owned fresh bwrap shadow only; genuine provider protocol and offline wallet/history fixture"]
fn selected4_genuine_driver_child() -> Result<()> {
    let plan = PathBuf::from(
        std::env::var_os("CEC_PNDR_S23_PRE_NATIVE_PROVIDER_PLAN").ok_or(Error::Denied)?,
    );
    let executable = PathBuf::from(
        std::env::var_os("CEC_PNDR_S23_PRE_NATIVE_PROVIDER_EXE").ok_or(Error::Denied)?,
    );
    let expected =
        pin(&std::env::var_os("CEC_PNDR_S23_PRE_NATIVE_PROVIDER_SHA256").ok_or(Error::Denied)?)?;
    l::need(immutable_executable_hash(&executable)? == expected)?;
    let raw = l::read(&plan, 8192)?;
    let mut reader = l::Cursor::new(&raw);
    reader.tag(s19::TAG)?;
    let role = reader.byte()?;
    let root = reader.path()?;
    l::need(
        l::is_s19_path(&root) && root.starts_with(Path::new(l::PRIVATE_S19).join("s23-prep-01")),
    )?;
    let shadow = Path::new(l::PRIVATE_S23).join("rescue-01/p");
    pndr_mailbox::private_root(&shadow)?;
    let work = shadow.join("send");
    let marker = shadow.join("pre-native-shadow-only");
    let original = shadow.join("pre-native-original");
    if role == 1 {
        pndr_mailbox::private_root(&work)?;
        l::need(
            std::fs::read_dir(&work)
                .map_err(|_| Error::StorageUnavailable)?
                .next()
                .is_none(),
        )?;
        l::need(!marker.try_exists().map_err(|_| Error::StorageUnavailable)?)?;
    } else {
        l::need(matches!(role, 3 | 4) && l::read(&marker, 128)?.as_slice() == SHADOW_MARKER)?;
    }
    let mut driver = match role {
        1 => {
            let alice = reader.path()?;
            let bob = reader.path()?;
            let clock = reader.path()?;
            let backend = reader.path()?;
            let worker = worker_path(&mut reader)?;
            let hash = reader.array()?;
            reader.end()?;
            let driver = provision(&root, alice, bob, clock, &executable, backend, worker, hash)?;
            l::write(&original, &driver.sender.pair.original)?;
            l::write(&marker, SHADOW_MARKER)?;
            driver
        }
        3 | 4 => {
            let kit = reader.path()?;
            let backend = reader.path()?;
            let clock = reader.path()?;
            let worker = worker_path(&mut reader)?;
            let hash = reader.array()?;
            reader.end()?;
            s19::load_original(&kit, &root, backend, clock, &worker, hash, role == 4)?
        }
        _ => return Err(Error::Denied),
    };
    l::need(l::read(&original, 160)?.as_slice() == driver.sender.pair.original)?;
    // This common test-only owner input is exactly the independently supplied
    // original context. The backend remains the fresh original-kit backend;
    // no retained financial head, archive, answer or signer is injected.
    driver.sender.original = original;
    driver.sender.work = work;
    OWNER_INPUTS
        .set(OwnerInputs {
            original: driver.sender.original.clone(),
            backend: driver.owner_backend.clone(),
            context: driver.sender.pair.original,
        })
        .map_err(|_| Error::Denied)?;
    SELECTED4_ROUTE.store(true, Ordering::SeqCst);
    let result = s19::serve_driver(&root, driver);
    SELECTED4_ROUTE.store(false, Ordering::SeqCst);
    result
}

// Same ordinary S19 request dispatcher, with only the provider executable
// selected explicitly so the test process never doubles as a service binary.
#[test]
#[ignore = "primary-owned disposable ordinary S19 lifecycle fixture only"]
fn ordinary_resume_driver_child() -> Result<()> {
    let plan = PathBuf::from(
        std::env::var_os("CEC_PNDR_S23_PRE_NATIVE_PROVIDER_PLAN").ok_or(Error::Denied)?,
    );
    let executable = PathBuf::from(
        std::env::var_os("CEC_PNDR_S23_PRE_NATIVE_PROVIDER_EXE").ok_or(Error::Denied)?,
    );
    let expected =
        pin(&std::env::var_os("CEC_PNDR_S23_PRE_NATIVE_PROVIDER_SHA256").ok_or(Error::Denied)?)?;
    l::need(immutable_executable_hash(&executable)? == expected)?;
    let raw = l::read(&plan, 8192)?;
    let mut reader = l::Cursor::new(&raw);
    reader.tag(s19::TAG)?;
    let role = reader.byte()?;
    let root = reader.path()?;
    l::need(l::is_s19_path(&root))?;
    let driver = match role {
        1 => {
            let alice = reader.path()?;
            let bob = reader.path()?;
            let clock = reader.path()?;
            let backend = reader.path()?;
            let worker = worker_path(&mut reader)?;
            let hash = reader.array()?;
            reader.end()?;
            provision(&root, alice, bob, clock, &executable, backend, worker, hash)?
        }
        3 | 4 => {
            let kit = reader.path()?;
            let backend = reader.path()?;
            let clock = reader.path()?;
            let worker = worker_path(&mut reader)?;
            let hash = reader.array()?;
            reader.end()?;
            s19::load_original(&kit, &root, backend, clock, &worker, hash, role == 4)?
        }
        _ => return Err(Error::Denied),
    };
    s19::serve_driver(&root, driver)
}

// Disposable retained-fixture diagnosis only. STORE mode requires stopped
// providers; SOCKET mode uses only the primary's existing providers and never
// opens their databases. Neither mode provisions or protects/publishes data.
#[test]
#[ignore = "parent-owned stopped Fresh14 provider only; one retained audit measurement"]
fn selected4_retained14_audit_boundary() -> Result<()> {
    use pndr_mailbox::metric;
    let root = Path::new(l::PRIVATE_S19).join("s23-prep-01/p-14");
    l::need(
        std::env::var_os("CEC_PNDR_S23_RETAINED14_AUDIT").as_deref()
            == Some(std::ffi::OsStr::new("stopped-disposable-provider"))
            && l::read(
                &Path::new(l::PRIVATE_S23).join("rescue-01/p/pre-native-shadow-only"),
                128,
            )?
            .as_slice()
                == SHADOW_MARKER,
    )?;
    let metrics = Arc::new(Metrics::default());
    let store = Store::open_with_clock(
        &root.join("sa"),
        metrics.clone(),
        Arc::new(l::LogicalClock(root.join("clock"))),
    )?;
    let before = metrics.snapshot_s12();
    let started = Instant::now();
    store.audit()?;
    let elapsed = started.elapsed().as_millis();
    let after = metrics.snapshot_s12();
    for index in [
        metric::SYNC_BATCH,
        metric::RESERVATION,
        metric::MATERIALIZED,
        metric::PROTECTED_SET,
        metric::RENEWAL,
        metric::JOURNAL_PREPARED,
        metric::JOURNAL_SELECTED,
        metric::JOURNAL_FENCED,
    ] {
        l::need(after[index] == before[index])?;
    }
    eprintln!(
        "S23_RETAINED_AUDIT case=14 result=PASS elapsed_ms={elapsed} verify={} hash={} lookup={} readback={} catalog_audit={}",
        after[metric::VERIFY] - before[metric::VERIFY],
        after[metric::HASH] - before[metric::HASH],
        after[metric::LOOKUP] - before[metric::LOOKUP],
        after[metric::READBACK] - before[metric::READBACK],
        after[metric::CAT_AUDIT] - before[metric::CAT_AUDIT]
    );
    Ok(())
}

#[test]
#[ignore = "parent-owned Fresh12 DATA fixture only; exact ordinal16 admission/materialization replay"]
fn selected4_retained12_deposit_boundary() -> Result<()> {
    retained_deposit_boundary(12)
}
#[test]
#[ignore = "parent-owned Fresh13 DATA fixture only; exact ordinal16 admission/materialization replay"]
fn selected4_retained13_deposit_boundary() -> Result<()> {
    retained_deposit_boundary(13)
}
#[test]
#[ignore = "parent-owned Fresh14 DATA fixture only; exact native6 ordinal17 socket replay"]
fn selected4_retained14_deposit_boundary() -> Result<()> {
    retained_deposit_boundary(14)
}
fn retained_deposit_boundary(case: u8) -> Result<()> {
    fn stage<T>(case: u8, name: &'static str, action: impl FnOnce() -> Result<T>) -> Result<T> {
        let started = Instant::now();
        let result = action();
        eprintln!(
            "S23_RETAINED_DEPOSIT case={case} stage={name} result={} elapsed_ms={}",
            result
                .as_ref()
                .err()
                .map_or_else(|| "PASS".to_owned(), |e| format!("{e:?}")),
            started.elapsed().as_millis(),
        );
        result
    }
    macro_rules! stage {
        ($name:expr, $action:expr $(,)?) => {
            stage(case, $name, || $action)
        };
    }
    let (root, backend_path, plan_env, stream_length, serial, ordinal) = match case {
        12 => (
            "s23-prep-01/p-12",
            "s23-prep-01/e-12/sender-recovery/original-recovery-backend",
            "CEC_PNDR_S23_RETAINED12_PLAN",
            1_007_738,
            1,
            16,
        ),
        13 => (
            "s23-prep-01/p-13",
            "s23-prep-01/e-13/sender-recovery/original-recovery-backend",
            "CEC_PNDR_S23_RETAINED13_PLAN",
            1_006_474,
            1,
            16,
        ),
        14 => (
            "s23-prep-01/p-14",
            "s23-prep-01/e-14/sender-recovery/original-recovery-backend",
            "CEC_PNDR_S23_RETAINED14_PLAN",
            1_111_113,
            6,
            17,
        ),
        _ => return Err(Error::Denied),
    };
    l::need(stream_length > 0)?;
    let socket = match std::env::var("CEC_PNDR_S23_RETAINED_DEPOSIT_MODE").as_deref() {
        Ok("socket") => true,
        Ok("store") | Err(std::env::VarError::NotPresent) => false,
        _ => return Err(Error::Denied),
    };
    l::need(case != 14 || socket)?;
    let root = Path::new(l::PRIVATE_S19).join(root);
    let shadow = Path::new(l::PRIVATE_S23).join("rescue-01/p");
    let native = shadow.join(format!("send/native-{serial}"));
    let plan = PathBuf::from(std::env::var_os(plan_env).ok_or(Error::Denied)?);
    l::need(plan == root.join("provider-plan"))?;
    let raw = l::read(&plan, 8192)?;
    let mut reader = l::Cursor::new(&raw);
    reader.tag(s19::TAG)?;
    l::need(reader.byte()? == 1 && reader.path()? == root)?;
    let alice = reader.path()?;
    let bob = reader.path()?;
    let clock = reader.path()?;
    let backend = reader.path()?;
    let worker = worker_path(&mut reader)?;
    let worker_hash = reader.array::<32>()?;
    reader.end()?;
    l::need(
        clock == root.join("clock")
            && backend == Path::new(l::PRIVATE_S19).join(backend_path)
            && immutable_executable_hash(&worker)? == worker_hash
            && l::read(&shadow.join("pre-native-shadow-only"), 128)?.as_slice() == SHADOW_MARKER,
    )?;
    let kit = l::read(&root.join("original-recovery-kit"), 16 * 1024)?;
    let mut reader = l::Cursor::new(&kit);
    reader.tag(b"PNDRS19SK\x01")?;
    let pair = checked(w::Pair::parse_for_capacity(
        reader.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    let recipient = checked(w::Pair::parse_for_capacity(
        reader.blob(4096)?,
        pair.capacity,
    ))?;
    l::need(
        pair.original[..128] == recipient.original[..128]
            && pair.original != recipient.original
            && l::read(&alice, 160)?.as_slice() == pair.original
            && l::read(&bob, 160)?.as_slice() == recipient.original
            && l::read(&shadow.join("pre-native-original"), 160)?.as_slice() == pair.original,
    )?;
    let metrics = Arc::new(Metrics::default());
    let mut services = Vec::new();
    let mut domains = Vec::new();
    for domain in 0..2 {
        domains.push(reader.array::<32>()?);
        services.push(s19::load_sender(&mut reader, &pair, domain, &metrics)?);
        s19::load_recipient(&mut reader, &recipient, domain, &metrics)?;
    }
    reader.end()?;
    l::need(domains[0] != domains[1])?;
    let service = &services[0];
    let store_root = service.endpoint.parent().ok_or(Error::Denied)?;
    l::need(
        [root.join("sa/m.sock"), root.join("sb/m.sock")].contains(&service.endpoint)
            && !native
                .join("publication-request")
                .try_exists()
                .map_err(|_| Error::StorageUnavailable)?
            && !native
                .join(format!("receipt-0-{ordinal:02}"))
                .try_exists()
                .map_err(|_| Error::StorageUnavailable)?
            && !native
                .join("admission-1-00")
                .try_exists()
                .map_err(|_| Error::StorageUnavailable)?,
    )?;
    let stream = l::read(&native.join("stream"), 4 * 1024 * 1024)?;
    let capsule = l::read(&native.join("capsule"), 65536)?;
    // Bind this diagnostic to its observed fixture, not an arbitrary
    // caller-selected offset or mutable admission request.
    l::need(stream.len() == stream_length && !capsule.is_empty() && capsule.len() <= 5623)?;
    let mut blobs: Vec<&[u8]> = vec![&capsule];
    blobs.extend(stream.chunks(65536));
    l::need(blobs.len() == ordinal + 1)?;
    let mut members = Vec::new();
    for (ordinal, bytes) in blobs.iter().enumerate().take(ordinal) {
        let request: p::Id = l::read(&native.join(format!("request-0-{ordinal:02}")), 32)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)?;
        let receipt = p::Receipt::verify(
            &l::read(
                &native.join(format!("receipt-0-{ordinal:02}")),
                p::RECEIPT_LEN,
            )?,
            &service.enrollment.pin,
            &service.enrollment.namespace,
            &request,
            &metrics,
        )?;
        receipt.verify_bytes(bytes, &metrics)?;
        members.push(a::Association::from_receipt(&receipt));
    }
    let slot = service
        .puts
        .iter()
        .position(|put| put.grant().id == members[0].grant)
        .ok_or(Error::Denied)?;
    l::need(
        slot < 2
            && members
                .iter()
                .all(|member| member.grant == members[0].grant),
    )?;
    for batch in 0..2 {
        let protected = a::Protected::verify_saved_body(
            &l::read(
                &native.join(format!("protected-0-{batch}")),
                a::MAX_PROTECTED,
            )?,
            &service.enrollment.pin,
            &l::read(
                &native.join(format!("expected-0-{batch}")),
                a::MAX_PROTECTED,
            )?,
            &metrics,
        )?;
        let mut expected = members[batch * 8..(batch + 1) * 8].to_vec();
        expected.sort_by_key(|member| member.object);
        l::need(protected.fields().members == expected)?;
    }
    let request: p::Id = l::read(&native.join(format!("request-0-{ordinal:02}")), 32)?
        .as_slice()
        .try_into()
        .map_err(|_| Error::Invalid)?;
    let admitted = u64::from_be_bytes(
        l::read(&native.join(format!("admission-0-{ordinal:02}")), 8)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)?,
    );
    l::need(l::read(&clock, 8)?.as_slice() == admitted.to_be_bytes())?;
    let stage_permission = service
        .funded
        .iter()
        .find(|permission| {
            permission.fields().right == 1
                && permission.fields().grant == service.puts[slot].grant().id
        })
        .ok_or(Error::Denied)?;
    let store = if socket {
        None
    } else {
        let store = stage!(
            "open_existing_store",
            Store::open_with_clock(
                store_root,
                metrics.clone(),
                Arc::new(l::LogicalClock(clock)),
            )
        )?;
        l::need(store.pin().service() == service.enrollment.pin.service())?;
        Some(store)
    };
    let bytes = blobs[ordinal];
    let expires = admitted.checked_add(40).ok_or(Error::Invalid)?;
    let fields = a::TicketFields {
        namespace: service.enrollment.namespace,
        account: service.enrollment.account,
        policy: service.enrollment.policy,
        stage: stage_permission.fields().grant,
        request,
        object: request,
        digest: p::hash(bytes, &metrics),
        generation: 1,
        length: bytes.len() as u32,
        admitted_at: admitted,
        expires,
    };
    let dispatch = |op, body: &[u8]| -> Result<Vec<u8>> {
        let (request_stage, exchange_stage, response_stage, store_stage) = match op {
            1 => (
                "reserve_request",
                "reserve_transport",
                "reserve_response",
                "reserve_store",
            ),
            2 => (
                "materialize_request",
                "materialize_transport",
                "materialize_response",
                "materialize_store",
            ),
            _ => return Err(Error::Invalid),
        };
        let wire = stage!(
            request_stage,
            a::request(op, stage_permission, request, body)
        )?;
        if socket {
            let raw = stage!(exchange_stage, l::exchange(&service.endpoint, &wire, 65536))?;
            return stage!(
                response_stage,
                Ok(a::response_body(&raw, op, &request)?.to_vec())
            );
        }
        let header = a::Header10::parse(
            wire.len() - 4,
            &wire[4..4 + a::HEADER],
            &service.enrollment.pin,
            &metrics,
        )?;
        stage!(
            store_stage,
            store
                .as_ref()
                .ok_or(Error::Denied)?
                .handle10(&header, &wire[4 + a::HEADER..])
        )
    };
    let ticket_bytes = stage!(
        "reserve",
        dispatch(
            1,
            &a::reserve_body(request, fields.length, fields.digest, expires),
        ),
    )?;
    let ticket = stage!(
        "ticket_verify",
        a::Ticket::verify(&ticket_bytes, &service.enrollment.pin, &fields, &metrics),
    )?;
    let mut body = Zeroizing::new(ticket.bytes().to_vec());
    body.extend(bytes);
    let receipt_bytes = stage!("materialize", dispatch(2, &body))?;
    let receipt = stage!(
        "receipt_verify",
        p::Receipt::verify(
            &receipt_bytes,
            &service.enrollment.pin,
            &service.enrollment.namespace,
            &request,
            &metrics,
        ),
    )?;
    stage!(
        "receipt_bytes_verify",
        receipt.verify_bytes(bytes, &metrics),
    )?;
    l::need(receipt.fields().put_grant == service.puts[slot].grant().id)?;
    stage!(
        "receipt_write",
        l::write(
            &native.join(format!("receipt-0-{ordinal:02}")),
            &receipt_bytes
        ),
    )?;
    eprintln!("S23_RETAINED_DEPOSIT_COMPLETE case={case} exact_saved_request_only=true");
    Ok(())
}
