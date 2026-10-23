//! Explicit amended S25 fixture carrier. Same provider frames, authentication,
//! admission and protection; no SOCKS, Tor-route activation or production fallback.
use super::*;
use crate::{journal as j, migration as m, publication as v};
use std::{
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    sync::atomic::{AtomicBool, Ordering},
    thread::{self, JoinHandle},
    time::Instant,
};

const READY: &[u8] = b"S25_ISOLATED_LOCAL_CARRIER_READY\n";
const CLOSED: &[u8] = b"S25_ISOLATED_LOCAL_CARRIER_CLOSED\n";
// Physical local-fixture work, not provider funding/admission or a Tor route
// allowance. Historical gateway configuration remains authenticated unchanged.
const HISTORICAL_GATEWAY_CONNECTIONS: u32 = 1000;
const MAX_CONNECTIONS: usize = 10_000;
const MAX_WORKERS: usize = 2;
struct Lane {
    source: PathBuf,
    alias: PathBuf,
    pin: p::Pin,
    route: g::routes::Route,
    capacity: Capacity,
    timeout: Duration,
}
#[derive(Clone, Copy)]
struct Family {
    id: u8,
    header: usize,
    request: usize,
    response: usize,
    tag: &'static [u8; 9],
}
fn family(tag: &[u8; 9]) -> Result<Family> {
    let (id, header, request, response, response_tag) = match tag {
        b"PNDRS09Q\x01" => (
            g::FAMILY_OBJECT,
            p::REQUEST_FIXED,
            p::MAX_REQUEST,
            p::MAX_RESPONSE,
            b"PNDRS09R\x01",
        ),
        b"PNDRS10Q\x01" => (
            g::FAMILY_ADMISSION,
            a::HEADER,
            a::MAX_FRAME,
            43 + a::MAX_BODY,
            b"PNDRS10R\x01",
        ),
        b"PNDRS11Q\x01" => (
            g::FAMILY_CATALOG,
            c::HEADER,
            c::MAX_REQUEST11,
            c::MAX_RESPONSE11,
            b"PNDRS11R\x01",
        ),
        b"PNDRJ12Q\x01" => (
            g::FAMILY_JOURNAL,
            j::HEADER,
            j::MAX_WIRE - 4,
            j::MAX_WIRE - 4,
            b"PNDRJ12R\x01",
        ),
        b"PNDRPUBQ\x01" => (
            g::FAMILY_PUBLICATION,
            v::HEADER,
            v::MAX_WIRE - 4,
            v::MAX_WIRE - 4,
            b"PNDRPUBR\x01",
        ),
        b"PNDRM13Q\x01" => (
            g::FAMILY_MIGRATION,
            m::HEADER,
            m::MAX_FRAME,
            m::MAX_BODY + 47,
            b"PNDRM13A\x01",
        ),
        _ => return Err(Error::Denied),
    };
    Ok(Family {
        id,
        header,
        request,
        response,
        tag: response_tag,
    })
}
fn authorize(lane: &Lane, f: Family, declared: usize, raw: &[u8]) -> Result<(u8, p::Id)> {
    l::need(declared >= f.header && declared <= f.request && raw.len() == f.header)?;
    let metrics = Metrics::default();
    let (op, query, length) = match f.id {
        g::FAMILY_OBJECT => {
            let h = p::Header::parse(
                declared,
                raw.try_into().map_err(|_| Error::Invalid)?,
                &lane.pin,
                &metrics,
            )?;
            l::need(h.capability.grant().capacity == lane.capacity)?;
            (h.op, h.request, h.length)
        }
        g::FAMILY_ADMISSION => {
            let h = a::Header10::parse(declared, raw, &lane.pin, &metrics)?;
            (h.op, h.request, h.length)
        }
        g::FAMILY_CATALOG => {
            let h = c::Header11::parse(declared, raw, &lane.pin, &metrics)?;
            (h.op, h.query, h.length)
        }
        g::FAMILY_JOURNAL => {
            let h = j::Header12::parse(declared, raw, &lane.pin, &metrics)?;
            (h.op, h.query, h.length)
        }
        g::FAMILY_PUBLICATION => {
            let h =
                v::Header::parse_for_capacity(declared, raw, &lane.pin, &metrics, lane.capacity)?;
            (h.op, h.query, h.length)
        }
        g::FAMILY_MIGRATION => {
            let h = m::Header13::parse(declared, raw, &lane.pin)?;
            (h.op, h.query, h.length)
        }
        _ => return Err(Error::Denied),
    };
    l::need(
        f.header.checked_add(length) == Some(declared)
            && lane
                .route
                .allows(g::operation_id(f.id, op).ok_or(Error::Denied)?),
    )?;
    Ok((op, query))
}
fn check_response(lane: &Lane, f: Family, op: u8, query: p::Id, raw: &[u8]) -> Result<()> {
    let max = if f.id == g::FAMILY_PUBLICATION {
        f.response.min(lane.capacity.max_body() + 43)
    } else {
        f.response
    };
    l::need(
        raw.len() >= 47
            && raw.len() - 4 <= max
            && u32::from_be_bytes(raw[..4].try_into().map_err(|_| Error::Invalid)?) as usize
                == raw.len() - 4
            && &raw[4..13] == f.tag
            && raw[13] == op,
    )?;
    let (status, saved, minimum) = if f.id == g::FAMILY_MIGRATION {
        l::need(
            raw.len() >= 51
                && u32::from_be_bytes(raw[47..51].try_into().map_err(|_| Error::Invalid)?) as usize
                    + 51
                    == raw.len(),
        )?;
        (raw[46], &raw[14..46], 51)
    } else {
        (raw[14], &raw[15..47], 47)
    };
    l::need(
        saved == query.as_slice()
            && (status == 0 || (Error::from_byte(status).is_some() && raw.len() == minimum)),
    )
}
fn peer(stream: &UnixStream) -> bool {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut size,
        ) == 0
            && size as usize == std::mem::size_of::<libc::ucred>()
            && cred.uid == libc::geteuid()
    }
}
fn connection(mut socket: UnixStream, lane: Arc<Lane>, deadline: Instant) -> Result<()> {
    l::need(peer(&socket))?;
    let metrics = Metrics::default();
    let request_deadline = deadline.min(Instant::now() + lane.timeout);
    let mut prefix = [0; 4];
    crate::read_deadline(&mut socket, &mut prefix, request_deadline, &metrics)?;
    let declared = u32::from_be_bytes(prefix) as usize;
    l::need((10..=m::MAX_FRAME.max(a::MAX_FRAME)).contains(&declared))?;
    let mut tag = [0; 9];
    crate::read_deadline(&mut socket, &mut tag, request_deadline, &metrics)?;
    let f = family(&tag)?;
    l::need(declared >= f.header && declared <= f.request)?;
    let mut fixed = Zeroizing::new(vec![0; f.header]);
    fixed[..9].copy_from_slice(&tag);
    crate::read_deadline(&mut socket, &mut fixed[9..], request_deadline, &metrics)?;
    let (op, query) = authorize(&lane, f, declared, &fixed)?;
    let mut request = Zeroizing::new(Vec::with_capacity(4 + declared));
    request.extend(prefix);
    request.extend_from_slice(fixed.as_slice());
    request.resize(4 + declared, 0);
    crate::read_deadline(
        &mut socket,
        &mut request[4 + f.header..],
        request_deadline,
        &metrics,
    )?;
    // The maintained Unix carrier has 10s write +15s response bounds. Admit the
    // whole unchanged allowance before dispatch; no cancellation or retry.
    l::need(
        deadline
            .checked_duration_since(Instant::now())
            .is_some_and(|left| left >= Duration::from_secs(25)),
    )?;
    let response = Zeroizing::new(crate::migration_client::exchange_frame(
        &lane.source,
        &request,
    )?);
    check_response(&lane, f, op, query, &response)?;
    crate::write_deadline(
        &mut socket,
        &response,
        deadline.min(Instant::now() + lane.timeout),
        &metrics,
    )
}
struct OwnedSocket {
    path: PathBuf,
    device: u64,
    inode: u64,
}
impl OwnedSocket {
    fn remove(&self) -> Result<()> {
        let meta = fs::symlink_metadata(&self.path).map_err(|_| Error::StorageUnavailable)?;
        l::need(
            meta.file_type().is_socket() && meta.dev() == self.device && meta.ino() == self.inode,
        )?;
        fs::remove_file(&self.path).map_err(|_| Error::StorageUnavailable)
    }
}
impl Drop for OwnedSocket {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}
fn lanes() -> Result<Vec<Arc<Lane>>> {
    super::check_isolated_local_transport()?;
    let base = Path::new(l::PRIVATE_S25);
    let root = base.join("p");
    let stage = root.join("transport-renewal-01");
    let mut lanes = Vec::new();
    for (slot, name) in ["sa", "ra", "sb", "rb", "qa", "qb"].into_iter().enumerate() {
        let config = g::Config::load(&stage.join(format!("gateway-{slot}.config")))
            .map_err(|_| Error::IntegrityFailure)?;
        let manifest = super::transport_manifest(&config)?;
        let route = manifest
            .routes
            .into_iter()
            .find(|r| r.alias == super::ALIASES[slot] && r.service_key == config.service_key)
            .ok_or(Error::IntegrityFailure)?;
        l::need(
            config.listen_socket == root.join(format!("g{slot}/m.sock"))
                && config.max_connections == HISTORICAL_GATEWAY_CONNECTIONS
                && config.service_timeout == Duration::from_secs(1800),
        )?;
        let source = root.join(name).join("m.sock");
        crate::private_root(source.parent().ok_or(Error::Denied)?)?;
        let raw = l::read(&root.join(name).join("config"), j::MAX_CONFIG12)?;
        let base11 = if slot < 4 {
            j::config_sections(&raw)?.0
        } else {
            raw.as_slice()
        };
        let base_config = c::config_sections(base11)?.0;
        let (capacity, offset) = crate::store::namespace_config_capacity(base_config)?;
        l::need(
            capacity == config.capacity
                && base_config.get(offset..offset + 32) == Some(config.binding.network.as_slice())
                && base_config.get(offset + 64..offset + 96) == Some(config.service_key.as_slice()),
        )?;
        let meta = fs::symlink_metadata(&source).map_err(|_| Error::StorageUnavailable)?;
        l::need(
            meta.file_type().is_socket()
                && meta.uid() == unsafe { libc::geteuid() }
                && meta.mode() & 0o7777 == 0o600,
        )?;
        lanes.push(Arc::new(Lane {
            source,
            alias: config.listen_socket,
            pin: p::Pin::new(
                config.binding.network,
                config.service_key,
                &Metrics::default(),
            )?,
            route,
            capacity,
            timeout: config.request_timeout,
        }));
    }
    Ok(lanes)
}
/// No socket/proxy is inferred from a failed Tor exchange. This sole process is
/// selected explicitly by the amended fixture CLI and owns one finite session.
pub(super) fn serve(stop: &AtomicBool) -> Result<()> {
    use sha2::{Digest, Sha256};
    let base = Path::new(l::PRIVATE_S25);
    for name in ["a.sock", "b.sock"] {
        l::need(
            matches!(fs::symlink_metadata(base.join(name)),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
        )?;
    }
    let lanes = lanes()?;
    let captures = [
        "01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12",
    ]
    .map(|suffix| base.join(format!("p/isolated-local-carrier-{suffix}")));
    let mut selected = None;
    for capture in captures {
        match fs::symlink_metadata(&capture) {
            Ok(_) => {
                l::need(selected.is_none())?;
                crate::private_root(&capture)?;
                l::need(
                    l::read(&capture.join("closed"), 64)?.as_slice() == CLOSED
                        && matches!(fs::symlink_metadata(capture.join("ready")),
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                )?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if selected.is_none() {
                    selected = Some(capture);
                }
            }
            Err(_) => return Err(Error::StorageUnavailable),
        }
    }
    let capture = selected.ok_or(Error::Denied)?;
    super::new_dir(&capture)?;
    let mut config = b"CEC-S25-ISOLATED-LOCAL-UNIX-v1\n".to_vec();
    config.extend(b"local_connections_per_lane=10000;workers_per_lane=2;seconds=1800\n");
    for slot in 0..6 {
        config.extend(Sha256::digest(
            l::read(
                &base.join(format!("p/transport-renewal-01/gateway-{slot}.config")),
                g::MAX_CONFIG_BYTES,
            )?
            .as_slice(),
        ));
    }
    l::write(&capture.join("config"), &config)?;
    let mut listeners = Vec::new();
    let mut guards = Vec::new();
    for lane in &lanes {
        crate::private_root(lane.alias.parent().ok_or(Error::Denied)?)?;
        l::need(
            matches!(fs::symlink_metadata(&lane.alias),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
        )?;
        let listener = UnixListener::bind(&lane.alias).map_err(|_| Error::StorageUnavailable)?;
        let meta = fs::symlink_metadata(&lane.alias).map_err(|_| Error::StorageUnavailable)?;
        guards.push(OwnedSocket {
            path: lane.alias.clone(),
            device: meta.dev(),
            inode: meta.ino(),
        });
        fs::set_permissions(&lane.alias, fs::Permissions::from_mode(0o600))
            .map_err(|_| Error::StorageUnavailable)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| Error::StorageUnavailable)?;
        listeners.push(listener);
    }
    let deadline = Instant::now() + Duration::from_secs(1800);
    l::write(&capture.join("ready"), READY)?;
    let mut workers: Vec<(usize, JoinHandle<Result<()>>)> = Vec::new();
    let mut count = [0usize; 6];
    let result = (|| -> Result<()> {
        while !stop.load(Ordering::SeqCst)
            && Instant::now() < deadline
            && count.iter().all(|count| *count < MAX_CONNECTIONS)
        {
            let mut at = 0;
            while at < workers.len() {
                if workers[at].1.is_finished() {
                    let (_, worker) = workers.swap_remove(at);
                    // A rejected connection remains a bounded failed exchange;
                    // a panicked worker is a systemic stop, never a retry.
                    if let Err(error) = worker.join().map_err(|_| Error::StorageUnavailable)? {
                        eprintln!("S25_LOCAL_EXCHANGE_REFUSED class={}", error as u8);
                    }
                } else {
                    at += 1;
                }
            }
            for (slot, listener) in listeners.iter().enumerate() {
                if count[slot] >= MAX_CONNECTIONS {
                    continue;
                }
                match listener.accept() {
                    Ok((socket, _)) => {
                        count[slot] += 1;
                        if workers.iter().filter(|(s, _)| *s == slot).count() >= MAX_WORKERS {
                            continue;
                        }
                        let lane = lanes[slot].clone();
                        let worker = thread::Builder::new()
                            .spawn(move || connection(socket, lane, deadline))
                            .map_err(|_| Error::StorageUnavailable)?;
                        workers.push((slot, worker));
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) =>
                    {
                        ()
                    }
                    Err(_) => return Err(Error::StorageUnavailable),
                }
            }
            thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    })();
    let reason = if result.is_err() {
        "error"
    } else if stop.load(Ordering::SeqCst) {
        "signal"
    } else if count.iter().any(|count| *count >= MAX_CONNECTIONS) {
        "connection_limit"
    } else {
        "deadline"
    };
    eprintln!("S25_LOCAL_CARRIER_CLOSE reason={reason} connections={count:?}");
    let mut joined = fs::remove_file(capture.join("ready")).map_err(|_| Error::StorageUnavailable);
    drop(listeners);
    for (_, worker) in workers {
        match worker.join() {
            Ok(Ok(())) => (),
            Ok(Err(error)) => eprintln!("S25_LOCAL_EXCHANGE_REFUSED class={}", error as u8),
            Err(_) => joined = Err(Error::StorageUnavailable),
        }
    }
    for guard in &guards {
        if guard.remove().is_err() {
            joined = Err(Error::StorageUnavailable);
        }
    }
    result?;
    joined?;
    l::write(&capture.join("closed"), CLOSED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    fn request_fixture(source: PathBuf) -> Result<(Lane, Zeroizing<Vec<u8>>)> {
        let signer = p::ServiceSigner::from_seed(&[61; 32], [1; 32], Arc::new(Metrics::default()))?;
        let capability = signer.capability(p::Grant {
            capacity: Capacity::Legacy,
            namespace: [2; 32],
            id: [3; 32],
            right: 2,
            max_object: 64,
            max_bytes: 64,
            max_objects: 1,
            generation: 1,
        })?;
        let route = g::routes::Route::new(
            g::routes::RouteRole::Provider,
            *signer.pin.public_key(),
            "fixture-local".into(),
            format!("{}d.onion", "a".repeat(55)),
            81,
            vec![0x0902],
        )
        .map_err(|_| Error::Invalid)?;
        let request = p::request(2, &capability, [4; 32], [5; 32], &[])?;
        Ok((
            Lane {
                source,
                alias: PathBuf::from("/fixture/g0/m.sock"),
                pin: signer.pin,
                route,
                capacity: Capacity::Legacy,
                timeout: Duration::from_secs(10),
            },
            request,
        ))
    }
    #[test]
    fn local_header_preserves_pin_operation_capacity_and_family_bounds() -> Result<()> {
        let (mut lane, request) = request_fixture(PathBuf::from("/fixture/provider/m.sock"))?;
        let f = family(request[4..13].try_into().map_err(|_| Error::Invalid)?)?;
        let declared = request.len() - 4;
        authorize(&lane, f, declared, &request[4..])?;
        lane.route.operations = vec![0x0901];
        l::need(authorize(&lane, f, declared, &request[4..]).is_err())?;
        lane.route.operations = vec![0x0902];
        lane.capacity = Capacity::S18LabV1;
        l::need(authorize(&lane, f, declared, &request[4..]).is_err())?;
        lane.capacity = Capacity::Legacy;
        lane.pin =
            p::ServiceSigner::from_seed(&[62; 32], [1; 32], Arc::new(Metrics::default()))?.pin;
        l::need(
            authorize(&lane, f, declared, &request[4..]).is_err()
                && authorize(&lane, f, p::MAX_REQUEST + 1, &request[4..]).is_err()
                && family(b"PNDRS25W\x01").is_err(),
        )
    }
    #[test]
    fn forwards_exact_frame_and_provider_refusal() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "cec-s25-local-{}-{}",
            std::process::id(),
            u64::from_be_bytes(l::random()?[..8].try_into().map_err(|_| Error::Invalid)?)
        ));
        fs::create_dir(&root).map_err(|_| Error::StorageUnavailable)?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
            .map_err(|_| Error::StorageUnavailable)?;
        let path = root.join("m.sock");
        let provider = UnixListener::bind(&path).map_err(|_| Error::StorageUnavailable)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .map_err(|_| Error::StorageUnavailable)?;
        provider
            .set_nonblocking(true)
            .map_err(|_| Error::StorageUnavailable)?;
        let (lane, request) = request_fixture(path.clone())?;
        let expected_request = request.to_vec();
        let refusal = p::response(2, &[4; 32], Err(Error::Denied));
        let expected_refusal = refusal.to_vec();
        let remote = thread::spawn(move || -> Result<()> {
            let end = Instant::now() + Duration::from_secs(2);
            let mut socket = loop {
                match provider.accept() {
                    Ok((socket, _)) => break socket,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end =>
                    {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(_) => return Err(Error::StorageUnavailable),
                }
            };
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .map_err(|_| Error::StorageUnavailable)?;
            socket
                .set_write_timeout(Some(Duration::from_secs(2)))
                .map_err(|_| Error::StorageUnavailable)?;
            let mut actual = vec![0; expected_request.len()];
            socket
                .read_exact(&mut actual)
                .map_err(|_| Error::StorageUnavailable)?;
            l::need(actual == expected_request)?;
            socket
                .write_all(&refusal)
                .map_err(|_| Error::StorageUnavailable)
        });
        let (mut client, local) = UnixStream::pair().map_err(|_| Error::StorageUnavailable)?;
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(|_| Error::StorageUnavailable)?;
        client
            .set_write_timeout(Some(Duration::from_secs(2)))
            .map_err(|_| Error::StorageUnavailable)?;
        let forwarding = thread::spawn(move || {
            connection(
                local,
                Arc::new(lane),
                Instant::now() + Duration::from_secs(30),
            )
        });
        client
            .write_all(&request)
            .map_err(|_| Error::StorageUnavailable)?;
        let mut observed = Vec::new();
        client
            .take(1024)
            .read_to_end(&mut observed)
            .map_err(|_| Error::StorageUnavailable)?;
        let forwarded = forwarding.join().map_err(|_| Error::StorageUnavailable)?;
        let served = remote.join().map_err(|_| Error::StorageUnavailable)?;
        fs::remove_file(&path).map_err(|_| Error::StorageUnavailable)?;
        fs::remove_dir(&root).map_err(|_| Error::StorageUnavailable)?;
        forwarded?;
        served?;
        l::need(observed == expected_refusal)
    }
}
