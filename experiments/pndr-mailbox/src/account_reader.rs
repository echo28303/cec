//! Independent bounded READ/DISCOVER adapter. Never opens owner state or Store.
#[path = "../../../crates/cec-disclosure/src/account_reader_wire.rs"]
pub mod wire;
use crate::{Error, Metrics, Result, account_view, catalog, protocol};
use std::{
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::UnixStream,
        },
    },
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
fn catalog_failure(e: catalog::ClientError) -> Error {
    match e {
        catalog::ClientError::KnownRollback => Error::Stale,
        catalog::ClientError::KnownFork => Error::IntegrityFailure,
        catalog::ClientError::Incomplete => Error::Invalid,
        catalog::ClientError::Refused(e) => e,
    }
}
fn transport_error(e: std::io::Error) -> Error {
    if matches!(
        e.kind(),
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::InvalidInput
    ) {
        Error::Denied
    } else {
        Error::StorageUnavailable
    }
}
fn denied<T>(_: T) -> Error {
    Error::Denied
}
fn enrollment(s: &account_view::wire::ReadScope, m: &Metrics) -> Result<catalog::Enrollment> {
    let pin = protocol::Pin::new(s.network, s.public_key, m)?;
    if *pin.service() != s.service || s.generation != 1 {
        return Err(Error::Denied);
    }
    let discover = catalog::Discover::parse(&s.discover, &pin, m)?;
    let read = protocol::Capability::parse(&s.read, &pin, m)?;
    if read.grant().generation != s.generation {
        return Err(Error::Denied);
    }
    catalog::Enrollment::new(
        pin,
        s.namespace,
        s.catalog,
        s.configuration,
        s.max_events,
        s.account,
        s.policy,
        s.generation,
        discover,
        read,
        m,
    )
}
fn scopes(q: &wire::Request) -> Result<Vec<account_view::wire::ReadScope>> {
    wire::encode_request(q).map_err(denied)?;
    let scopes = account_view::wire::decode_scopes(&q.scopes).map_err(denied)?;
    if scopes.len() != 4 {
        return Err(Error::Denied);
    }
    for (i, (s, e)) in scopes.iter().zip(&q.endpoints).enumerate() {
        if s.role != ((i / 2) + 1) as u8
            || s.domain != (i % 2) as u8
            || (s.role, s.domain, s.service, s.public_key)
                != (e.role, e.domain, e.service, e.public_key)
        {
            return Err(Error::Denied);
        }
        enrollment(s, &Metrics::default())?;
    }
    Ok(scopes)
}
fn catalog(
    q: &wire::Request,
    i: usize,
    s: &account_view::wire::ReadScope,
    e: &wire::ScopeEvidence,
    m: &Metrics,
) -> Result<catalog::VerifiedCatalogPrefix> {
    let challenge = wire::query(q, i, 1, 0);
    let head_raw = catalog::response_body(&e.head, 1, &challenge)?;
    let head = catalog::Head::verify(head_raw, &enrollment(s, m)?, &challenge, m)?;
    if head.count() > q.limits.max_events as u64 {
        return Err(Error::ImmutableConflict);
    }
    let en = enrollment(s, m)?;
    let limit = en.discover().max_page();
    let mut v = catalog::Verifier::begin(
        en,
        head_raw,
        challenge,
        q.floors[i].map(|f| catalog::Floor::independently_retained(f.count, f.tail)),
        m,
    )
    .map_err(catalog_failure)?;
    let count = head.count().div_ceil(limit as u64) as usize;
    if e.pages.len() != count {
        return Err(Error::Denied);
    }
    for (n, p) in e.pages.iter().enumerate() {
        let id = wire::query(q, i, 2, n as u64);
        let raw = catalog::response_body(p, 2, &id)?;
        v.accept(raw, id, limit, m).map_err(catalog_failure)?;
    }
    v.finish().map_err(catalog_failure)
}
/// Rebuild all accepted catalog/object facts from original signed evidence.
pub fn verify(q: &wire::Request, e: &wire::Evidence) -> Result<wire::Report> {
    let ss = scopes(q)?;
    let digest = wire::request_digest(q).map_err(denied)?;
    if e.request_digest != digest
        || e.scopes.len() != 4
        || wire::encode_evidence(e).map_err(denied)?.len() > q.limits.max_bytes as usize
    {
        return Err(Error::Denied);
    }
    let m = Metrics::default();
    let mut reports = Vec::new();
    for (i, (s, ev)) in ss.iter().zip(&e.scopes).enumerate() {
        // A failed operation confers no new facts; older authenticated cache is retained by its caller.
        if ev.status != 0 {
            let outcome = wire::Outcome::from_code(ev.status).map_err(denied)?;
            if !ev.head.is_empty() || !ev.pages.is_empty() || !ev.gets.is_empty() {
                return Err(Error::Denied);
            }
            reports.push(wire::ScopeReport {
                outcome,
                floor: None,
                objects: vec![],
            });
            continue;
        }
        let prefix = catalog(q, i, s, ev, &m)?;
        if prefix.objects().len() > q.limits.max_objects as usize {
            return Err(Error::Denied);
        }
        let en = enrollment(s, &m)?;
        let mut gets = ev.gets.iter();
        let mut objects = Vec::new();
        for (n, r) in prefix.objects().iter().enumerate() {
            let mut body = Vec::new();
            if r.fields().length as usize == wire::ND1_BYTES {
                let raw = gets.next().ok_or(Error::Denied)?;
                if !raw.is_empty() {
                    let (got, b) = protocol::verify_get(
                        raw,
                        &wire::query(q, i, 3, n as u64),
                        en.namespace(),
                        &r.fields().object,
                        en.pin(),
                        &m,
                    )?;
                    if got.bytes() != r.bytes() {
                        return Err(Error::Denied);
                    }
                    body = b;
                }
            }
            objects.push(wire::Object {
                receipt: r.bytes().to_vec(),
                body,
            });
        }
        if gets.next().is_some() {
            return Err(Error::Denied);
        }
        reports.push(wire::ScopeReport {
            outcome: wire::Outcome::Complete,
            floor: Some(wire::Floor {
                count: prefix.count(),
                tail: prefix.tail(),
            }),
            objects,
        });
    }
    Ok(wire::Report {
        request_digest: digest,
        evidence_digest: wire::evidence_digest(e).map_err(denied)?,
        scopes: reports,
    })
}
fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(Error::StorageUnavailable)
}
fn wait_fd(fd: i32, events: i16, deadline: Instant) -> Result<()> {
    loop {
        let ms = remaining(deadline)?.as_millis().min(i32::MAX as u128) as i32;
        let mut p = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut p, 1, ms.max(1)) };
        if rc > 0 {
            return Ok(());
        }
        if rc == 0 {
            return Err(Error::StorageUnavailable);
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Err(Error::StorageUnavailable);
        }
    }
}
/// Nonblocking connect/read/write share one absolute request deadline.
fn exchange(
    path: &str,
    request: &[u8],
    max: usize,
    deadline: Instant,
    bytes_left: &mut usize,
) -> Result<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::path::Path::new(path);
    let pin = crate::local_socket::PinnedSocketPath::new(path).map_err(transport_error)?;
    let meta = std::fs::symlink_metadata(path).map_err(transport_error)?;
    if !meta.file_type().is_socket()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o7777 != 0o600
    {
        return Err(Error::Denied);
    }
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return Err(Error::StorageUnavailable);
    }
    let mut stream = unsafe { UnixStream::from_raw_fd(fd) };
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as _;
    let bytes = pin.kernel_path().as_os_str().as_bytes();
    if bytes.len() >= addr.sun_path.len() {
        return Err(Error::Denied);
    }
    for (d, s) in addr.sun_path.iter_mut().zip(bytes) {
        *d = *s as _;
    }
    remaining(deadline)?;
    let rc = unsafe {
        libc::connect(
            fd,
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of_val(&addr) as _,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS)
            && err.kind() != std::io::ErrorKind::WouldBlock
        {
            return Err(Error::StorageUnavailable);
        }
        wait_fd(fd, libc::POLLOUT, deadline)?;
        let mut code: i32 = 0;
        let mut n = std::mem::size_of_val(&code) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                &mut code as *mut _ as *mut _,
                &mut n,
            )
        } != 0
            || code != 0
        {
            return Err(Error::StorageUnavailable);
        }
    }
    pin.check_current().map_err(denied)?;
    let current = std::fs::symlink_metadata(path).map_err(transport_error)?;
    if (meta.dev(), meta.ino()) != (current.dev(), current.ino()) {
        return Err(Error::Denied);
    }
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut n = std::mem::size_of_val(&peer) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut peer as *mut _ as *mut _,
            &mut n,
        )
    } != 0
        || peer.uid != unsafe { libc::geteuid() }
    {
        return Err(Error::Denied);
    }
    let mut rest = request;
    while !rest.is_empty() {
        remaining(deadline)?;
        match stream.write(rest) {
            Ok(0) => return Err(Error::StorageUnavailable),
            Ok(n) => rest = &rest[n..],
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                wait_fd(fd, libc::POLLOUT, deadline)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => (),
            Err(_) => return Err(Error::StorageUnavailable),
        }
    }
    fn read(
        stream: &mut UnixStream,
        mut bytes: &mut [u8],
        deadline: Instant,
        bytes_left: &mut usize,
    ) -> Result<()> {
        while !bytes.is_empty() {
            remaining(deadline)?;
            match stream.read(bytes) {
                Ok(0) => return Err(Error::StorageUnavailable),
                Ok(n) => {
                    *bytes_left = bytes_left.checked_sub(n).ok_or(Error::ImmutableConflict)?;
                    bytes = &mut bytes[n..];
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    wait_fd(stream.as_raw_fd(), libc::POLLIN, deadline)?
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => (),
                Err(_) => return Err(Error::StorageUnavailable),
            }
        }
        Ok(())
    }
    let mut len = [0; 4];
    if *bytes_left < 4 {
        return Err(Error::ImmutableConflict);
    }
    read(&mut stream, &mut len, deadline, bytes_left)?;
    let n = u32::from_be_bytes(len) as usize;
    if n > max {
        return Err(Error::Denied);
    }
    if n > *bytes_left {
        return Err(Error::ImmutableConflict);
    }
    let mut out = vec![0; 4 + n];
    out[..4].copy_from_slice(&len);
    read(&mut stream, &mut out[4..], deadline, bytes_left)?;
    Ok(out)
}
pub fn read(q: &wire::Request) -> Result<wire::Evidence> {
    let ss = scopes(q)?;
    let deadline = Instant::now() + Duration::from_millis(q.limits.milliseconds as u64);
    let m = Metrics::default();
    // Keep the retained response small enough for its later request+evidence
    // verification envelope as well as the caller-selected aggregate bound.
    let evidence_cap = (q.limits.max_bytes as usize).min(
        wire::MAX_WIRE
            .checked_sub(wire::encode_request(q).map_err(denied)?.len() + 16)
            .ok_or(Error::Denied)?,
    );
    let mut bytes_left = evidence_cap.saturating_sub(1024);
    let mut evidence = wire::Evidence {
        request_digest: wire::request_digest(q).map_err(denied)?,
        scopes: Vec::new(),
    };
    for (i, s) in ss.iter().enumerate() {
        let result = (|| -> Result<wire::ScopeEvidence> {
            let mut bounded_exchange = |path: &str, req: &[u8], max: usize| -> Result<Vec<u8>> {
                // Charge evidence blob framing even on a failed exchange, and
                // charge partial response reads inside exchange as they occur.
                bytes_left = bytes_left.checked_sub(4).ok_or(Error::ImmutableConflict)?;
                exchange(path, req, max, deadline, &mut bytes_left)
            };
            let en = enrollment(s, &m)?;
            let path = &q.endpoints[i].path;
            let challenge = wire::query(q, i, 1, 0);
            let head = bounded_exchange(
                path,
                &catalog::request(1, en.discover(), challenge, &[])?,
                catalog::MAX_RESPONSE11,
            )?;
            let h = catalog::Head::verify(
                catalog::response_body(&head, 1, &challenge)?,
                &en,
                &challenge,
                &m,
            )?;
            if h.count() > q.limits.max_events as u64 {
                return Err(Error::ImmutableConflict);
            }
            let mut ev = wire::ScopeEvidence {
                status: 0,
                head,
                pages: vec![],
                gets: vec![],
            };
            let limit = en.discover().max_page();
            for (n, offset) in (0..h.count()).step_by(limit as usize).enumerate() {
                let id = wire::query(q, i, 2, n as u64);
                ev.pages.push(bounded_exchange(
                    path,
                    &catalog::request(
                        2,
                        en.discover(),
                        id,
                        &catalog::page_body(&h, offset, limit),
                    )?,
                    catalog::MAX_RESPONSE11,
                )?);
            }
            let prefix = catalog(q, i, s, &ev, &m)?;
            if prefix.objects().len() > q.limits.max_objects as usize {
                return Err(Error::ImmutableConflict);
            }
            for (n, r) in prefix.objects().iter().enumerate() {
                if r.fields().length as usize == wire::ND1_BYTES {
                    let id = wire::query(q, i, 3, n as u64);
                    let response = bounded_exchange(
                        path,
                        &protocol::request(2, en.read(), id, r.fields().object, &[])?,
                        protocol::RESPONSE_FIXED + protocol::RECEIPT_LEN + wire::ND1_BYTES,
                    )
                    .ok()
                    .filter(|raw| {
                        protocol::verify_get(
                            raw,
                            &id,
                            en.namespace(),
                            &r.fields().object,
                            en.pin(),
                            &m,
                        )
                        .is_ok_and(|(got, _)| got.bytes() == r.bytes())
                    })
                    .unwrap_or_default();
                    ev.gets.push(response);
                }
            }
            Ok(ev)
        })();
        evidence
            .scopes
            .push(result.unwrap_or_else(|err| wire::ScopeEvidence {
                status: match err {
                    Error::StorageUnavailable
                    | Error::Busy
                    | Error::MissingObject
                    | Error::PersistenceUncertain => 1,
                    Error::Invalid => 3,
                    Error::Stale => 4,
                    Error::IntegrityFailure => 5,
                    Error::ImmutableConflict => 6,
                    _ => 2,
                },
                head: vec![],
                pages: vec![],
                gets: vec![],
            }));
    }
    verify(q, &evidence)?;
    Ok(evidence)
}
pub fn run() -> Result<()> {
    let mode = std::env::args().nth(1).ok_or(Error::Invalid)?;
    if std::env::args().count() != 2 {
        return Err(Error::Invalid);
    }
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take((wire::MAX_WIRE + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(denied)?;
    if raw.len() > wire::MAX_WIRE {
        return Err(Error::Denied);
    }
    let out = match mode.as_str() {
        "read" => {
            let q = wire::decode_request(&raw).map_err(denied)?;
            wire::encode_evidence(&read(&q)?).map_err(denied)?
        }
        "verify" => {
            let (q, e) = wire::decode_verify(&raw).map_err(denied)?;
            wire::encode_report(&verify(&q, &e)?).map_err(denied)?
        }
        _ => return Err(Error::Denied),
    };
    std::io::stdout().lock().write_all(&out).map_err(denied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pndr_publication::Capacity;
    use std::sync::Arc;
    fn fixture() -> (wire::Request, wire::Evidence, Vec<protocol::ServiceSigner>) {
        let m = Arc::new(Metrics::default());
        let mut scopes = vec![];
        let mut endpoints = vec![];
        let mut signers = vec![];
        for i in 0..4 {
            let signer =
                protocol::ServiceSigner::from_seed(&[30 + (i % 2) as u8; 32], [1; 32], m.clone())
                    .unwrap();
            let namespace = [2 + i as u8; 32];
            let read = signer
                .capability(protocol::Grant {
                    capacity: Capacity::S28LocalV1,
                    namespace,
                    id: [8; 32],
                    right: 2,
                    max_object: 65536,
                    max_bytes: 524288,
                    max_objects: 8,
                    generation: 1,
                })
                .unwrap();
            let discover = signer
                .catalog_capability(
                    catalog::DiscoverFields::new(namespace, [9; 32], [10; 32], 1, 1).unwrap(),
                )
                .unwrap();
            scopes.push(account_view::wire::ReadScope {
                role: 1 + (i / 2) as u8,
                domain: (i % 2) as u8,
                network: [1; 32],
                service: *signer.pin.service(),
                public_key: *signer.pin.public_key(),
                failure_domain: [20 + (i % 2) as u8; 32],
                namespace,
                account: [11; 32],
                policy: [12; 32],
                catalog: [9; 32],
                configuration: [13; 32],
                max_events: 64,
                generation: 1,
                read: read.bytes().to_vec(),
                discover: discover.bytes().to_vec(),
            });
            endpoints.push(wire::Endpoint {
                role: 1 + (i / 2) as u8,
                domain: (i % 2) as u8,
                service: *signer.pin.service(),
                public_key: *signer.pin.public_key(),
                path: format!("/private/provider-{i}.sock"),
            });
            signers.push(signer);
        }
        let q = wire::Request {
            identity: [99; 32],
            scopes: account_view::wire::encode_scopes(&scopes).unwrap(),
            endpoints,
            floors: vec![None; 4],
            limits: wire::Limits::default(),
        };
        let mut evidence = wire::Evidence {
            request_digest: wire::request_digest(&q).unwrap(),
            scopes: vec![],
        };
        for (i, s) in scopes.iter().enumerate() {
            let signer = &signers[i];
            let en = enrollment(s, &m).unwrap();
            let mut tail = en.anchor(&m);
            let mut events = vec![];
            let mut receipts = vec![];
            // Different domains intentionally have different counts. A large signed
            // archive is retained without requesting its body.
            let lengths = if i == 1 {
                vec![2048]
            } else {
                vec![2048, 65536]
            };
            for (n, length) in lengths.iter().copied().enumerate() {
                let body = vec![42; length];
                let receipt = signer
                    .receipt(protocol::ReceiptFields {
                        namespace: s.namespace,
                        put_grant: [14; 32],
                        put_request: [40 + n as u8; 32],
                        object: [50 + n as u8; 32],
                        length: length as u32,
                        digest: protocol::hash(&body, &m),
                        sequence: n as u64 + 1,
                        generation: 1,
                    })
                    .unwrap();
                let mut event = b"PNDRS11E\x01".to_vec();
                event.extend((n as u64 + 1).to_be_bytes());
                event.extend(tail);
                event.push(1);
                event.extend((receipt.bytes().len() as u32).to_be_bytes());
                event.extend(receipt.bytes());
                tail = catalog::test_event_hash(&event, &m).unwrap();
                events.push(event);
                receipts.push(receipt);
            }
            let challenge = wire::query(&q, i, 1, 0);
            let h = signer
                .catalog_head(catalog::HeadFields {
                    enrollment: en,
                    challenge,
                    count: events.len() as u64,
                    tail,
                })
                .unwrap();
            let mut pages = vec![];
            for (n, event) in events.into_iter().enumerate() {
                let query = wire::query(&q, i, 2, n as u64);
                let page = signer
                    .catalog_page(catalog::PageFields {
                        snapshot: h.identity(&m),
                        query,
                        start: n as u64,
                        limit: 1,
                        next: n as u64 + 1,
                        more: n + 1 < lengths.len(),
                        events: vec![event],
                    })
                    .unwrap();
                pages.push(catalog::response(2, &query, Ok(page.bytes().to_vec())).to_vec());
            }
            evidence.scopes.push(wire::ScopeEvidence {
                status: 0,
                head: catalog::response(1, &challenge, Ok(h.bytes().to_vec())).to_vec(),
                pages,
                gets: vec![
                    protocol::response(
                        2,
                        &wire::query(&q, i, 3, 0),
                        Ok((receipts[0].clone(), vec![42; 2048])),
                    )
                    .to_vec(),
                ],
            });
        }
        (q, evidence, signers)
    }
    #[test]
    fn independent_complete_prefix_exact_get_and_size_classification() {
        let (q, e, _) = fixture();
        let report = verify(&q, &e).unwrap();
        // A retained floor still requires the whole prefix from zero.
        let mut retained_q = wire::decode_request(&wire::encode_request(&q).unwrap()).unwrap();
        retained_q.floors = report.scopes.iter().map(|s| s.floor).collect();
        let mut retained_e = e.clone();
        retained_e.request_digest = wire::request_digest(&retained_q).unwrap();
        assert!(verify(&retained_q, &retained_e).is_ok());
        retained_e.scopes[0].pages.remove(0);
        assert!(verify(&retained_q, &retained_e).is_err());
        assert_eq!(report.scopes[0].floor.unwrap().count, 2);
        assert_eq!(report.scopes[1].floor.unwrap().count, 1);
        assert_eq!(report.scopes[0].objects[0].body.len(), 2048);
        assert!(report.scopes[0].objects[1].body.is_empty());
        let raw = wire::encode_verify(&q, &e).unwrap();
        let (q, e) = wire::decode_verify(&raw).unwrap();
        assert_eq!(
            wire::encode_report(&verify(&q, &e).unwrap()).unwrap(),
            wire::encode_report(&report).unwrap()
        );
    }
    #[test]
    fn challenge_mapping_floor_and_incomplete_prefix_refuse() {
        let (mut q, mut e, _) = fixture();
        let original = wire::encode_request(&q).unwrap();
        q.identity[0] ^= 1;
        e.request_digest = wire::request_digest(&q).unwrap();
        assert!(verify(&q, &e).is_err());
        q = wire::decode_request(&original).unwrap();
        e.request_digest = wire::request_digest(&q).unwrap();
        q.endpoints[0].public_key[0] ^= 1;
        e.request_digest = wire::request_digest(&q).unwrap();
        assert!(verify(&q, &e).is_err());
        q = wire::decode_request(&original).unwrap();
        e.request_digest = wire::request_digest(&q).unwrap();
        q.floors[0] = Some(wire::Floor {
            count: 3,
            tail: [1; 32],
        });
        e.request_digest = wire::request_digest(&q).unwrap();
        assert!(verify(&q, &e).is_err());
        q.floors[0] = Some(wire::Floor {
            count: 1,
            tail: [1; 32],
        });
        e.request_digest = wire::request_digest(&q).unwrap();
        assert!(verify(&q, &e).is_err());
        q.floors[0] = None;
        e.request_digest = wire::request_digest(&q).unwrap();
        e.scopes[0].pages.remove(0);
        assert!(verify(&q, &e).is_err());
    }
    #[test]
    fn substituted_valid_signed_get_receipt_and_body_refuse() {
        let (q, mut e, signers) = fixture();
        let m = Metrics::default();
        let scopes = scopes(&q).unwrap();
        let body = vec![42; 2048];
        let receipt = signers[0]
            .receipt(protocol::ReceiptFields {
                namespace: scopes[0].namespace,
                put_grant: [15; 32],
                put_request: [40; 32],
                object: [50; 32],
                length: 2048,
                digest: protocol::hash(&body, &m),
                sequence: 1,
                generation: 1,
            })
            .unwrap();
        e.scopes[0].gets[0] =
            protocol::response(2, &wire::query(&q, 0, 3, 0), Ok((receipt, body))).to_vec();
        assert!(verify(&q, &e).is_err());
        let (q, mut e, _) = fixture();
        *e.scopes[0].gets[0].last_mut().unwrap() ^= 1;
        assert!(verify(&q, &e).is_err());
    }
    #[test]
    fn explicit_gaps_and_unavailable_scope_preserve_other_authenticated_floors() {
        let (q, mut e, _) = fixture();
        e.scopes[0].gets[0].clear();
        e.scopes[1] = wire::ScopeEvidence {
            status: 1,
            head: vec![],
            pages: vec![],
            gets: vec![],
        };
        let report = verify(&q, &e).unwrap();
        assert!(report.scopes[0].floor.is_some());
        assert!(report.scopes[0].objects[0].body.is_empty());
        assert!(report.scopes[1].floor.is_none());
        assert!(report.scopes[2].floor.is_some());
        let raw = wire::encode_evidence(&e).unwrap();
        assert!(wire::decode_evidence(&raw[..raw.len() - 1]).is_err());
        let mut tiny = wire::decode_request(&wire::encode_request(&q).unwrap()).unwrap();
        tiny.limits.max_events = 1;
        e.request_digest = wire::request_digest(&tiny).unwrap();
        assert!(verify(&tiny, &e).is_err());
    }
    #[test]
    fn live_transport_emits_only_head_page_get_and_skips_large_objects() {
        use std::os::unix::{
            fs::{DirBuilderExt, PermissionsExt},
            net::UnixListener,
        };
        let (mut q, mut e, _) = fixture();
        let mut random = [0; 8];
        getrandom::fill(&mut random).unwrap();
        let root = std::env::temp_dir().join(format!(
            "cec-account-reader-{}-{}",
            std::process::id(),
            u64::from_be_bytes(random)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let m = Metrics::default();
        let ss = scopes(&q).unwrap();
        let mut threads = vec![];
        for (i, s) in ss.iter().enumerate() {
            let path = root.join(format!("provider-{i}.sock"));
            q.endpoints[i].path = path.to_str().unwrap().to_owned();
            let listener = UnixListener::bind(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let en = enrollment(s, &m).unwrap();
            let challenge = wire::query(&q, i, 1, 0);
            let h = catalog::Head::verify(
                catalog::response_body(&e.scopes[i].head, 1, &challenge).unwrap(),
                &en,
                &challenge,
                &m,
            )
            .unwrap();
            let mut script = vec![(
                catalog::request(1, en.discover(), challenge, &[])
                    .unwrap()
                    .to_vec(),
                e.scopes[i].head.clone(),
            )];
            for (n, p) in e.scopes[i].pages.iter().enumerate() {
                script.push((
                    catalog::request(
                        2,
                        en.discover(),
                        wire::query(&q, i, 2, n as u64),
                        &catalog::page_body(&h, n as u64, 1),
                    )
                    .unwrap()
                    .to_vec(),
                    p.clone(),
                ));
            }
            script.push((
                protocol::request(2, en.read(), wire::query(&q, i, 3, 0), [50; 32], &[])
                    .unwrap()
                    .to_vec(),
                e.scopes[i].gets[0].clone(),
            ));
            threads.push(std::thread::spawn(move || {
                for (expected, response) in script {
                    let (mut peer, _) = listener.accept().unwrap();
                    let mut size = [0; 4];
                    peer.read_exact(&mut size).unwrap();
                    let mut raw = vec![0; 4 + u32::from_be_bytes(size) as usize];
                    raw[..4].copy_from_slice(&size);
                    peer.read_exact(&mut raw[4..]).unwrap();
                    assert_eq!(raw, expected);
                    peer.write_all(&response).unwrap();
                }
            }));
        }
        e.request_digest = wire::request_digest(&q).unwrap();
        let received = read(&q).unwrap();
        assert_eq!(received, e);
        assert!(
            verify(&q, &received)
                .unwrap()
                .scopes
                .iter()
                .all(|s| s.floor.is_some())
        );
        for child in threads {
            child.join().unwrap();
        }
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn stalled_read_has_one_bounded_deadline_and_no_floor() {
        use std::os::unix::{
            fs::{DirBuilderExt, PermissionsExt},
            net::UnixListener,
        };
        let (mut q, _, _) = fixture();
        let mut random = [0; 8];
        getrandom::fill(&mut random).unwrap();
        let root = std::env::temp_dir().join(format!(
            "cec-account-reader-timeout-{}-{}",
            std::process::id(),
            u64::from_be_bytes(random)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let path = root.join("stalled.sock");
        let listener = UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        q.endpoints[0].path = path.to_str().unwrap().to_owned();
        q.limits.milliseconds = 30;
        let child = std::thread::spawn(move || {
            let (_peer, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_millis(150));
        });
        let start = Instant::now();
        let e = read(&q).unwrap();
        assert!(start.elapsed() < Duration::from_secs(1));
        let p = verify(&q, &e).unwrap();
        assert!(p.scopes.iter().all(|s| s.floor.is_none()));
        assert_eq!(p.scopes[0].outcome, wire::Outcome::Unavailable);
        child.join().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }
}
