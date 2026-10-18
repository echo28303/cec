//! Finite S22 opaque provider fixture/client. Never starts a service or wallet.
use pndr_mailbox::{
    Error, Metrics, Result, admission as a, catalog as c, protocol as p,
    store::{Limits, Store},
};
use std::{
    collections::{BTreeMap, VecDeque},
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    sync::{Arc, Barrier},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const ROUNDS: usize = 120;
const PACE_MS: u64 = 250;
const PAYLOAD: usize = 1024;
const MAX_STATE: usize = 32768;
const TAG: &[u8; 8] = b"S22MBOX1";

fn need(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::Invalid) }
}
fn random() -> Result<p::Id> {
    let mut id = [0; 32];
    getrandom::fill(&mut id).map_err(|_| Error::StorageUnavailable)?;
    Ok(id)
}
fn io<T>(result: std::io::Result<T>) -> Result<T> {
    result.map_err(|_| Error::StorageUnavailable)
}
fn checked_path(path: &Path) -> Result<()> {
    need(
        path.is_absolute()
            && path.components().all(|p| {
                matches!(
                    p,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )
            }),
    )
}
fn private_open(root: &Path, name: &str, append: bool, create: bool) -> Result<File> {
    pndr_mailbox::private_root(root)?;
    let file = io(OpenOptions::new()
        .read(!append && !create)
        .write(append || create)
        .append(append)
        .create_new(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(root.join(name)))?;
    let meta = io(file.metadata())?;
    need(
        meta.is_file()
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o7777 == 0o600
            && meta.nlink() == 1
            && meta.len() <= 262144,
    )?;
    Ok(file)
}
fn read_private(root: &Path, name: &str, maximum: usize) -> Result<Zeroizing<Vec<u8>>> {
    let file = private_open(root, name, false, false)?;
    let mut bytes = Zeroizing::new(Vec::new());
    io(file.take(maximum as u64 + 1).read_to_end(&mut bytes))?;
    need(bytes.len() <= maximum)?;
    Ok(bytes)
}
fn create_private(root: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let mut file = private_open(root, name, false, true)?;
    io(file.write_all(bytes))?;
    io(file.sync_all())?;
    io(pndr_mailbox::private_root(root)?.sync_all())
}
fn blob(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    need(bytes.len() <= MAX_STATE)?;
    out.extend((bytes.len() as u32).to_be_bytes());
    out.extend(bytes);
    Ok(())
}
struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Error::Invalid)?;
        let out = self.bytes.get(self.at..end).ok_or(Error::Invalid)?;
        self.at = end;
        Ok(out)
    }
    fn id(&mut self) -> Result<p::Id> {
        self.take(32)?.try_into().map_err(|_| Error::Invalid)
    }
    fn number(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| Error::Invalid)?,
        ))
    }
    fn blob(&mut self) -> Result<Vec<u8>> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Invalid)?) as usize;
        need(n <= MAX_STATE)?;
        Ok(self.take(n)?.to_vec())
    }
    fn end(&self) -> Result<()> {
        need(self.at == self.bytes.len())
    }
}
#[derive(Clone)]
struct Pending {
    object: p::Id,
    request: p::Id,
    ticket: Vec<u8>,
}
#[derive(Clone)]
struct Fixture {
    enrollment: c::Enrollment,
    stages: [a::Permission; 2],
    sponsor: a::Permission,
    baseline: Pending,
    prepared: [Pending; 2],
    receipt: Vec<u8>,
    protected: Vec<u8>,
    protect_request: p::Id,
    payload: Vec<u8>,
    challenge: p::Id,
    initial_head: Vec<u8>,
}
impl Fixture {
    fn encode(&self) -> Result<Vec<u8>> {
        let mut out = TAG.to_vec();
        let e = &self.enrollment;
        for id in [
            e.pin().network(),
            e.pin().public_key(),
            e.namespace(),
            e.catalog(),
            e.config_digest(),
            e.account(),
            e.policy(),
        ] {
            out.extend(id);
        }
        out.extend(e.max_events().to_be_bytes());
        out.extend(e.generation().to_be_bytes());
        blob(&mut out, e.discover().bytes())?;
        blob(&mut out, e.read().bytes())?;
        for permission in [&self.stages[0], &self.stages[1], &self.sponsor] {
            blob(&mut out, permission.bytes())?;
        }
        for pending in [&self.baseline, &self.prepared[0], &self.prepared[1]] {
            out.extend(pending.object);
            out.extend(pending.request);
            blob(&mut out, &pending.ticket)?;
        }
        for bytes in [
            &self.receipt,
            &self.protected,
            &self.payload,
            &self.initial_head,
        ] {
            blob(&mut out, bytes)?;
        }
        out.extend(self.protect_request);
        out.extend(self.challenge);
        need(out.len() <= MAX_STATE)?;
        Ok(out)
    }
    fn load(root: &Path) -> Result<Self> {
        let raw = read_private(root, "fixture", MAX_STATE)?;
        let mut r = Cursor { bytes: &raw, at: 0 };
        need(r.take(8)? == TAG)?;
        let metrics = Metrics::default();
        let pin = p::Pin::new(r.id()?, r.id()?, &metrics)?;
        let namespace = r.id()?;
        let catalog = r.id()?;
        let config = r.id()?;
        let account = r.id()?;
        let policy = r.id()?;
        let maximum = r.number()?;
        let generation = r.number()?;
        let discover = c::Discover::parse(&r.blob()?, &pin, &metrics)?;
        let read = p::Capability::parse(&r.blob()?, &pin, &metrics)?;
        let enrollment = c::Enrollment::new(
            pin.clone(),
            namespace,
            catalog,
            config,
            maximum,
            account,
            policy,
            generation,
            discover,
            read,
            &metrics,
        )?;
        let stages = [
            a::Permission::verify(&r.blob()?, &pin, &metrics)?,
            a::Permission::verify(&r.blob()?, &pin, &metrics)?,
        ];
        let sponsor = a::Permission::verify(&r.blob()?, &pin, &metrics)?;
        let mut pending = Vec::new();
        for _ in 0..3 {
            pending.push(Pending {
                object: r.id()?,
                request: r.id()?,
                ticket: r.blob()?,
            });
        }
        let receipt = r.blob()?;
        let protected = r.blob()?;
        let payload = r.blob()?;
        let initial_head = r.blob()?;
        let protect_request = r.id()?;
        let challenge = r.id()?;
        r.end()?;
        need(payload.len() == PAYLOAD && protected.len() >= 64)?;
        let fixture = Self {
            enrollment,
            stages,
            sponsor,
            baseline: pending.remove(0),
            prepared: [pending.remove(0), pending.remove(0)],
            receipt,
            protected,
            protect_request,
            payload,
            challenge,
            initial_head,
        };
        fixture.verify_baseline(&metrics)?;
        Ok(fixture)
    }
    fn verify_baseline(&self, metrics: &Metrics) -> Result<()> {
        let receipt = p::Receipt::verify(
            &self.receipt,
            self.enrollment.pin(),
            self.enrollment.namespace(),
            &self.baseline.object,
            metrics,
        )?;
        receipt.verify_bytes(&self.payload, metrics)?;
        a::Protected::verify_saved_body(
            &self.protected,
            self.enrollment.pin(),
            &self.protected[..self.protected.len() - 64],
            metrics,
        )?;
        c::Head::verify(
            &self.initial_head,
            &self.enrollment,
            &self.challenge,
            metrics,
        )?;
        for (pending, permission) in [
            (&self.baseline, &self.stages[0]),
            (&self.prepared[0], &self.stages[0]),
            (&self.prepared[1], &self.stages[1]),
        ] {
            self.verify_ticket(pending, permission, metrics)?;
        }
        Ok(())
    }
    fn verify_ticket(
        &self,
        pending: &Pending,
        permission: &a::Permission,
        metrics: &Metrics,
    ) -> Result<()> {
        let f = permission.fields();
        a::Ticket::verify(
            &pending.ticket,
            self.enrollment.pin(),
            &a::TicketFields {
                namespace: *self.enrollment.namespace(),
                account: f.account,
                policy: f.policy,
                stage: f.grant,
                request: pending.request,
                object: pending.object,
                digest: p::hash(&self.payload, metrics),
                generation: f.generation,
                length: PAYLOAD as u32,
                admitted_at: 100,
                expires: 140,
            },
            metrics,
        )
        .map(|_| ())
    }
    fn protect_body(&self, metrics: &Metrics) -> Result<Vec<u8>> {
        let receipt = p::Receipt::verify(
            &self.receipt,
            self.enrollment.pin(),
            self.enrollment.namespace(),
            &self.baseline.object,
            metrics,
        )?;
        a::protect_body(120, &[a::Association::from_receipt(&receipt)])
    }
}
struct Clock;
impl a::Clock for Clock {
    fn seconds(&self) -> Result<u64> {
        Ok(100)
    }
}
fn local(
    store: &Store,
    op: u8,
    permission: &a::Permission,
    request: p::Id,
    body: &[u8],
) -> Result<Vec<u8>> {
    store.handle10(
        &a::Header10 {
            op,
            permission: permission.clone(),
            request,
            length: body.len(),
        },
        body,
    )
}
fn provision(provider: &Path, client: &Path) -> Result<()> {
    checked_path(provider)?;
    checked_path(client)?;
    need(!provider.starts_with(client) && !client.starts_with(provider))?;
    pndr_mailbox::private_root(provider.parent().ok_or(Error::Denied)?)?;
    pndr_mailbox::private_root(client.parent().ok_or(Error::Denied)?)?;
    need(fs::symlink_metadata(provider).is_err() && fs::symlink_metadata(client).is_err())?;
    io(fs::create_dir(client))?;
    io(fs::set_permissions(
        client,
        fs::Permissions::from_mode(0o700),
    ))?;
    create_private(client, "clock", &100u64.to_be_bytes())?;
    let metrics = Arc::new(Metrics::default());
    let network = random()?;
    let namespace = random()?;
    let put_ids = [random()?, random()?];
    let mut grants = Vec::new();
    for (right, id) in [(1, put_ids[0]), (1, put_ids[1]), (2, random()?)] {
        grants.push(p::Grant {
            capacity: p::Capacity::Legacy,
            namespace,
            id,
            right,
            max_object: 65536,
            max_bytes: 1048576,
            max_objects: 64,
            generation: 1,
        });
    }
    let policy = a::Policy::laboratory(random()?, random()?);
    let protect_request = random()?;
    let mut fields = Vec::new();
    for right in [1, 2, 3] {
        for stage in put_ids {
            fields.push(a::PermissionFields {
                namespace,
                grant: if right == 1 { stage } else { random()? },
                account: policy.account,
                policy: policy.id,
                stage,
                set_request: if right == 3 { protect_request } else { [0; 32] },
                generation: 1,
                right,
            });
        }
    }
    let (funded, enrollment) = Store::provision_catalog(
        provider,
        network,
        namespace,
        Limits {
            objects: 32,
            bytes: 32768,
        },
        grants,
        policy.clone(),
        fields,
        c::DiscoverFields::new(namespace, random()?, random()?, 1, 2)?,
        c::reserved_metadata(&policy)?,
        metrics.clone(),
    )?;
    let stages = [funded.permissions[0].clone(), funded.permissions[1].clone()];
    let sponsor = funded.permissions[2].clone();
    let store = Store::open_with_clock(provider, metrics.clone(), Arc::new(Clock))?;
    let mut payload = vec![0; PAYLOAD];
    getrandom::fill(&mut payload).map_err(|_| Error::StorageUnavailable)?;
    let mut pending = Vec::new();
    for permission in [&stages[0], &stages[0], &stages[1]] {
        let object = random()?;
        let request = random()?;
        let body = a::reserve_body(object, PAYLOAD as u32, p::hash(&payload, &metrics), 140);
        let ticket = local(&store, 1, permission, request, &body)?;
        pending.push(Pending {
            object,
            request,
            ticket,
        });
    }
    let baseline = pending.remove(0);
    let prepared = [pending.remove(0), pending.remove(0)];
    let mut upload = baseline.ticket.clone();
    upload.extend(&payload);
    let receipt = local(&store, 2, &stages[0], baseline.request, &upload)?;
    let checked = p::Receipt::verify(
        &receipt,
        enrollment.pin(),
        &namespace,
        &baseline.object,
        &metrics,
    )?;
    checked.verify_bytes(&payload, &metrics)?;
    let protected = local(
        &store,
        3,
        &sponsor,
        protect_request,
        &a::protect_body(120, &[a::Association::from_receipt(&checked)])?,
    )?;
    let challenge = random()?;
    let initial_head = store.handle11(
        &c::Header11 {
            op: 1,
            capability: enrollment.discover().clone(),
            query: challenge,
            length: 0,
        },
        &[],
    )?;
    need(store.service_status()?.retained_obligations && !store.service_status()?.draining)?;
    store.audit()?;
    let fixture = Fixture {
        enrollment,
        stages,
        sponsor,
        baseline,
        prepared,
        receipt,
        protected,
        protect_request,
        payload,
        challenge,
        initial_head,
    };
    fixture.verify_baseline(&metrics)?;
    create_private(client, "fixture", &fixture.encode()?)?;
    println!(
        "{{\"schema\":\"cec-s22-provider-fixture-v1\",\"phase\":\"provision\",\"status\":\"PASS\",\"protected_objects\":1,\"preadmitted_uploads\":2,\"opaque_object_bytes\":1024}}"
    );
    Ok(())
}

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(Error::StorageUnavailable)
}
fn peer(stream: &UnixStream) -> Result<()> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    need(unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut size,
        ) == 0
            && size as usize == std::mem::size_of::<libc::ucred>()
            && credentials.uid == libc::geteuid()
    })
}
fn connect(endpoint: &Path, deadline: Instant) -> Result<UnixStream> {
    checked_path(endpoint)?;
    need(endpoint.as_os_str().len() <= 100)?;
    pndr_mailbox::private_root(endpoint.parent().ok_or(Error::Denied)?)?;
    let meta = io(fs::symlink_metadata(endpoint))?;
    use std::os::unix::fs::FileTypeExt;
    need(
        meta.file_type().is_socket()
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o7777 == 0o600,
    )?;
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
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in address
        .sun_path
        .iter_mut()
        .zip(endpoint.as_os_str().as_bytes())
    {
        *slot = *byte as libc::c_char;
    }
    let length = (std::mem::size_of::<libc::sa_family_t>() + endpoint.as_os_str().len() + 1)
        as libc::socklen_t;
    if unsafe { libc::connect(fd, (&address as *const libc::sockaddr_un).cast(), length) } != 0 {
        need(std::io::Error::last_os_error().raw_os_error() == Some(libc::EINPROGRESS))?;
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let millis = remaining(deadline)?.as_millis().clamp(1, i32::MAX as u128) as i32;
        if unsafe { libc::poll(&mut poll, 1, millis) } <= 0 {
            return Err(Error::StorageUnavailable);
        }
        let mut error: libc::c_int = 0;
        let mut len = std::mem::size_of_val(&error) as libc::socklen_t;
        need(
            unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&mut error as *mut libc::c_int).cast(),
                    &mut len,
                ) == 0
            } && error == 0,
        )?;
    }
    io(stream.set_nonblocking(false))?;
    peer(&stream)?;
    Ok(stream)
}
fn write_until(stream: &mut UnixStream, mut raw: &[u8], deadline: Instant) -> Result<()> {
    while !raw.is_empty() {
        io(stream.set_write_timeout(Some(remaining(deadline)?)))?;
        let n = io(stream.write(raw))?;
        need(n != 0)?;
        raw = &raw[n..];
    }
    Ok(())
}
fn read_until(stream: &mut UnixStream, mut raw: &mut [u8], deadline: Instant) -> Result<()> {
    while !raw.is_empty() {
        io(stream.set_read_timeout(Some(remaining(deadline)?)))?;
        let n = io(stream.read(raw))?;
        need(n != 0)?;
        raw = &mut raw[n..];
    }
    Ok(())
}
fn exchange(endpoint: &Path, raw: &[u8], episode: Instant) -> Result<Vec<u8>> {
    let deadline = episode.min(Instant::now() + Duration::from_secs(2));
    let mut stream = connect(endpoint, deadline)?;
    // A saturated server may send its fixed refusal and close before reading
    // our body. Preserve that observed refusal even when the write races close.
    let sent = write_until(&mut stream, raw, deadline).is_ok();
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut prefix = [0; 4];
    read_until(&mut stream, &mut prefix, deadline)?;
    let length = u32::from_be_bytes(prefix) as usize;
    need((43..=p::MAX_RESPONSE).contains(&length))?;
    let mut response = vec![0; length + 4];
    response[..4].copy_from_slice(&prefix);
    read_until(&mut stream, &mut response[4..], deadline)?;
    need(sent || slot_refusal(&response))?;
    Ok(response)
}
fn slot_refusal(response: &[u8]) -> bool {
    response.len() == 47
        && &response[4..13] == b"PNDRS09R\x01"
        && response[13] == 0
        && response[14] == Error::Busy as u8
        && response[15..47] == [0; 32]
}
#[derive(Clone, Copy)]
enum Refusal {
    Slot,
    Admission,
    Unexpected,
}
type Attempt<T> = std::result::Result<T, Refusal>;
fn classify(error: Error) -> Refusal {
    if error == Error::Busy {
        Refusal::Admission
    } else {
        Refusal::Unexpected
    }
}
fn wire(endpoint: &Path, raw: &[u8], deadline: Instant) -> Attempt<Vec<u8>> {
    let response = exchange(endpoint, raw, deadline).map_err(|_| Refusal::Unexpected)?;
    if slot_refusal(&response) {
        return Err(Refusal::Slot);
    }
    Ok(response)
}
fn funded(
    endpoint: &Path,
    op: u8,
    permission: &a::Permission,
    query: p::Id,
    body: &[u8],
    deadline: Instant,
) -> Attempt<Vec<u8>> {
    let request = a::request(op, permission, query, body).map_err(|_| Refusal::Unexpected)?;
    let response = wire(endpoint, &request, deadline)?;
    a::response_body(&response, op, &query)
        .map(|v| v.to_vec())
        .map_err(classify)
}
fn head(
    endpoint: &Path,
    fixture: &Fixture,
    deadline: Instant,
    metrics: &Metrics,
) -> Attempt<(Vec<u8>, c::Head)> {
    let request = c::request(1, fixture.enrollment.discover(), fixture.challenge, &[])
        .map_err(|_| Refusal::Unexpected)?;
    let response = wire(endpoint, &request, deadline)?;
    let raw = c::response_body(&response, 1, &fixture.challenge)
        .map_err(classify)?
        .to_vec();
    let parsed = c::Head::verify(&raw, &fixture.enrollment, &fixture.challenge, metrics)
        .map_err(|_| Refusal::Unexpected)?;
    Ok((raw, parsed))
}
fn get(endpoint: &Path, fixture: &Fixture, deadline: Instant, metrics: &Metrics) -> Attempt<()> {
    let query = random().map_err(|_| Refusal::Unexpected)?;
    let request = p::request(
        2,
        fixture.enrollment.read(),
        query,
        fixture.baseline.object,
        &[],
    )
    .map_err(|_| Refusal::Unexpected)?;
    let response = wire(endpoint, &request, deadline)?;
    let (receipt, bytes) = p::verify_get(
        &response,
        &query,
        fixture.enrollment.namespace(),
        &fixture.baseline.object,
        fixture.enrollment.pin(),
        metrics,
    )
    .map_err(classify)?;
    if receipt.bytes() != fixture.receipt || bytes != fixture.payload {
        return Err(Refusal::Unexpected);
    }
    Ok(())
}
fn require<T>(attempt: Attempt<T>) -> Result<T> {
    attempt.map_err(|_| Error::IntegrityFailure)
}
fn prior_head(client: &Path, fixture: &Fixture) -> Result<Vec<u8>> {
    match fs::symlink_metadata(client.join("observations")) {
        Ok(_) => {
            let raw = read_private(client, "observations", 65536)?;
            need(!raw.is_empty() && raw.len() % c::HEAD_LEN == 0)?;
            Ok(raw[raw.len() - c::HEAD_LEN..].to_vec())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(fixture.initial_head.clone())
        }
        Err(_) => Err(Error::StorageUnavailable),
    }
}
fn check(client: &Path, endpoint: &Path, after_drain: bool) -> Result<()> {
    let fixture = Fixture::load(client)?;
    let metrics = Metrics::default();
    let deadline = Instant::now() + Duration::from_secs(45);
    if after_drain {
        let body = a::reserve_body(
            random()?,
            PAYLOAD as u32,
            p::hash(&fixture.payload, &metrics),
            140,
        );
        need(matches!(
            funded(endpoint, 1, &fixture.stages[0], random()?, &body, deadline),
            Err(Refusal::Admission)
        ))?;
    }
    require(get(endpoint, &fixture, deadline, &metrics))?;
    let mut upload = fixture.baseline.ticket.clone();
    upload.extend(&fixture.payload);
    need(
        require(funded(
            endpoint,
            2,
            &fixture.stages[0],
            fixture.baseline.request,
            &upload,
            deadline,
        ))? == fixture.receipt,
    )?;
    need(
        require(funded(
            endpoint,
            3,
            &fixture.sponsor,
            fixture.protect_request,
            &fixture.protect_body(&metrics)?,
            deadline,
        ))? == fixture.protected,
    )?;
    let old = prior_head(client, &fixture)?;
    let old_head = c::Head::verify(&old, &fixture.enrollment, &fixture.challenge, &metrics)?;
    let (raw, current) = require(head(endpoint, &fixture, deadline, &metrics))?;
    if after_drain {
        need(raw == old)?;
    }
    let floor = c::Floor::independently_retained(old_head.count(), old_head.tail());
    let mut verifier = c::Verifier::begin(
        fixture.enrollment.clone(),
        &raw,
        fixture.challenge,
        Some(floor),
        &metrics,
    )
    .map_err(|_| Error::IntegrityFailure)?;
    let mut offset = 0;
    while offset < current.count() {
        let query = random()?;
        let body = c::page_body(&current, offset, 2);
        let request = c::request(2, fixture.enrollment.discover(), query, &body)?;
        let response = require(wire(endpoint, &request, deadline))?;
        let page = c::response_body(&response, 2, &query)?;
        verifier
            .accept(page, query, 2, &metrics)
            .map_err(|_| Error::IntegrityFailure)?;
        offset += (current.count() - offset).min(2);
    }
    let verified = verifier.finish().map_err(|_| Error::IntegrityFailure)?;
    need(
        verified
            .objects()
            .iter()
            .any(|r| r.bytes() == fixture.receipt),
    )?;
    let protection = verified
        .retained_sets()
        .iter()
        .find(|r| r.bytes() == fixture.protected)
        .ok_or(Error::IntegrityFailure)?;
    need(
        protection.fields().charge
            == a::cost(a::set_units(&protection.fields().members)?, 100, 120)?,
    )?;
    if fs::symlink_metadata(client.join("observations")).is_err() {
        create_private(client, "observations", &raw)?;
    } else {
        let mut journal = private_open(client, "observations", true, false)?;
        io(journal.write_all(&raw))?;
        io(journal.sync_all())?;
    }
    println!(
        "{{\"schema\":\"cec-s22-provider-fixture-v1\",\"phase\":\"{}\",\"status\":\"PASS\",\"protected_objects_verified\":1,\"catalog_events_verified\":{},\"exact_receipts_preserved\":true,\"signed_funding_charge_verified\":true,\"fresh_admission_refused\":{}}}",
        if after_drain { "after-drain" } else { "check" },
        verified.count(),
        after_drain
    );
    Ok(())
}

#[derive(Default)]
struct Counts {
    attempted: u64,
    accepted: u64,
    slots: u64,
    admissions: u64,
    unexpected: u64,
    puts: u64,
    initial_puts: u64,
    catalogs: u64,
    gets: u64,
}
impl Counts {
    fn record<T>(&mut self, result: &Attempt<T>) {
        self.attempted += 1;
        match result {
            Ok(_) => self.accepted += 1,
            Err(Refusal::Slot) => self.slots += 1,
            Err(Refusal::Admission) => self.admissions += 1,
            Err(Refusal::Unexpected) => self.unexpected += 1,
        }
    }
    fn add(&mut self, value: Self) {
        self.attempted += value.attempted;
        self.accepted += value.accepted;
        self.slots += value.slots;
        self.admissions += value.admissions;
        self.unexpected += value.unexpected;
        self.puts += value.puts;
        self.initial_puts += value.initial_puts;
        self.catalogs += value.catalogs;
        self.gets += value.gets;
    }
}
fn journal(file: &mut File, kind: u8, pending: &Pending, bytes: &[u8]) -> Result<()> {
    let mut raw = vec![kind];
    raw.extend(pending.object);
    raw.extend(pending.request);
    blob(&mut raw, &pending.ticket)?;
    blob(&mut raw, bytes)?;
    io(file.write_all(&(raw.len() as u32).to_be_bytes()))?;
    io(file.write_all(&raw))?;
    io(file.sync_all())
}
fn pressure_worker(
    slot: usize,
    client: PathBuf,
    endpoint: PathBuf,
    fixture: Fixture,
    barrier: Arc<Barrier>,
    start: Instant,
    deadline: Instant,
) -> Counts {
    let mut counts = Counts::default();
    let metrics = Metrics::default();
    let mut log = match private_open(&client, &format!("pressure-{slot}"), false, true) {
        Ok(file) => file,
        Err(_) => {
            counts.unexpected += 1;
            barrier.wait();
            return counts;
        }
    };
    let mut pending = VecDeque::new();
    let mut initial_done = false;
    let mut active_recorded = false;
    if slot < 2 {
        pending.push_back(fixture.prepared[slot].clone());
    }
    barrier.wait();
    for round in 0..ROUNDS {
        if Instant::now() >= deadline || counts.unexpected != 0 {
            counts.unexpected += u64::from(Instant::now() >= deadline);
            break;
        }
        if slot < 2 {
            let current = pending
                .front()
                .cloned()
                .unwrap_or_else(|| fixture.prepared[slot].clone());
            let mut body = current.ticket.clone();
            body.extend(&fixture.payload);
            let result = funded(
                &endpoint,
                2,
                &fixture.stages[slot],
                current.request,
                &body,
                deadline,
            )
            .and_then(|raw| {
                let receipt = p::Receipt::verify(
                    &raw,
                    fixture.enrollment.pin(),
                    fixture.enrollment.namespace(),
                    &current.object,
                    &metrics,
                )
                .map_err(|_| Refusal::Unexpected)?;
                receipt
                    .verify_bytes(&fixture.payload, &metrics)
                    .map_err(|_| Refusal::Unexpected)?;
                let expected = fixture.stages[slot].fields();
                if receipt.fields().put_request != current.request
                    || receipt.fields().put_grant != expected.stage
                    || receipt.fields().generation != expected.generation
                {
                    return Err(Refusal::Unexpected);
                }
                journal(&mut log, 2, &current, &raw).map_err(|_| Refusal::Unexpected)?;
                Ok(())
            });
            counts.record(&result);
            if result.is_ok() {
                counts.puts += 1;
                if current.object == fixture.prepared[slot].object && !initial_done {
                    initial_done = true;
                    counts.initial_puts += 1;
                }
                if pending.front().is_some_and(|p| p.object == current.object) {
                    pending.pop_front();
                }
            }
            let reservation = (|| -> Attempt<Pending> {
                let object = random().map_err(|_| Refusal::Unexpected)?;
                let request = random().map_err(|_| Refusal::Unexpected)?;
                let intent = Pending {
                    object,
                    request,
                    ticket: Vec::new(),
                };
                journal(&mut log, 0, &intent, &[]).map_err(|_| Refusal::Unexpected)?;
                let body = a::reserve_body(
                    object,
                    PAYLOAD as u32,
                    p::hash(&fixture.payload, &metrics),
                    140,
                );
                let ticket = funded(
                    &endpoint,
                    1,
                    &fixture.stages[slot],
                    request,
                    &body,
                    deadline,
                )?;
                let item = Pending {
                    object,
                    request,
                    ticket,
                };
                fixture
                    .verify_ticket(&item, &fixture.stages[slot], &metrics)
                    .map_err(|_| Refusal::Unexpected)?;
                journal(&mut log, 1, &item, &[]).map_err(|_| Refusal::Unexpected)?;
                Ok(item)
            })();
            counts.record(&reservation);
            if let Ok(item) = reservation {
                pending.push_back(item);
            }
        } else {
            let result = head(&endpoint, &fixture, deadline, &metrics).map(|_| ());
            counts.record(&result);
            counts.catalogs += u64::from(result.is_ok());
            let result = get(&endpoint, &fixture, deadline, &metrics);
            counts.record(&result);
            counts.gets += u64::from(result.is_ok());
        }
        if !active_recorded && counts.accepted > 0 {
            if create_private(
                &client,
                &format!("pressure-active-{slot}"),
                b"AUTHENTICATED_EXCHANGE_COMPLETED\n",
            )
            .is_err()
            {
                counts.unexpected += 1;
            }
            active_recorded = true;
        }
        let next = start + Duration::from_millis((round as u64 + 1) * PACE_MS);
        if let Some(wait) = next.checked_duration_since(Instant::now()) {
            std::thread::sleep(wait.min(remaining(deadline).unwrap_or_default()));
        }
    }
    counts
}
fn pressure(client: &Path, endpoint: &Path) -> Result<()> {
    let fixture = Fixture::load(client)?;
    create_private(client, "pressure-once", b"S22-mixed-admission-restore-pressure-v1\nrounds=120\npace_ms=250\nclients=4\nrequest_bound=960\ndeadline_seconds=90\n")?;
    let start = Instant::now();
    let deadline = start + Duration::from_secs(90);
    let barrier = Arc::new(Barrier::new(5));
    let mut children = Vec::new();
    for slot in 0..4 {
        let fixture = fixture.clone();
        let barrier = barrier.clone();
        let client = client.to_owned();
        let endpoint = endpoint.to_owned();
        children.push(std::thread::spawn(move || {
            pressure_worker(slot, client, endpoint, fixture, barrier, start, deadline)
        }));
    }
    barrier.wait();
    let mut counts = Counts::default();
    for child in children {
        match child.join() {
            Ok(value) => counts.add(value),
            Err(_) => counts.unexpected += 1,
        }
    }
    create_private(
        client,
        "pressure-finished",
        b"ALL_PRESSURE_WORKERS_FINISHED\n",
    )?;
    let passed = counts.attempted == 960
        && counts.unexpected == 0
        && counts.initial_puts == 2
        && counts.catalogs != 0
        && counts.gets != 0
        && counts.slots + counts.admissions != 0;
    println!(
        "{{\"schema\":\"cec-s22-provider-fixture-v1\",\"phase\":\"mixed-admission-restore-pressure\",\"status\":\"{}\",\"request_bound\":960,\"attempted\":{},\"accepted\":{},\"refused_slots\":{},\"refused_admission\":{},\"unexpected\":{},\"put_successes\":{},\"preadmitted_puts_materialized\":{},\"catalog_successes\":{},\"get_successes\":{},\"elapsed_ms\":{}}}",
        if passed { "PASS" } else { "FAIL" },
        counts.attempted,
        counts.accepted,
        counts.slots,
        counts.admissions,
        counts.unexpected,
        counts.puts,
        counts.initial_puts,
        counts.catalogs,
        counts.gets,
        start.elapsed().as_millis()
    );
    need(passed)
}
fn run() -> Result<()> {
    unsafe {
        libc::umask(0o077);
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        need(libc::setrlimit(libc::RLIMIT_CORE, &limit) == 0)?;
    }
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    need(!args.is_empty() && args.len() <= 9 && args.len() % 2 == 1)?;
    let action = args[0].to_str().ok_or(Error::Invalid)?;
    let mut fields = BTreeMap::new();
    for pair in args[1..].chunks_exact(2) {
        let name = pair[0].to_str().ok_or(Error::Invalid)?;
        need(fields.insert(name, &pair[1]).is_none())?;
    }
    let path = |name: &str| -> Result<PathBuf> {
        let value = PathBuf::from(fields.get(name).ok_or(Error::Invalid)?);
        checked_path(&value)?;
        Ok(value)
    };
    match action {
        "provision" => {
            need(fields.len() == 2)?;
            provision(&path("--provider-root")?, &path("--client-root")?)
        }
        "check" | "after-drain" => {
            need(fields.len() == 2)?;
            check(
                &path("--client-root")?,
                &path("--endpoint")?,
                action == "after-drain",
            )
        }
        "pressure" => {
            need(
                fields.len() == 4
                    && fields
                        .get("--rounds")
                        .is_some_and(|s| s.as_os_str() == "120")
                    && fields
                        .get("--pace-ms")
                        .is_some_and(|s| s.as_os_str() == "250"),
            )?;
            pressure(&path("--client-root")?, &path("--endpoint")?)
        }
        _ => Err(Error::Invalid),
    }
}
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("S22_HOST_FIXTURE_REFUSED")));
    if run().is_err() {
        eprintln!("S22_HOST_FIXTURE_REFUSED");
        std::process::exit(1);
    }
}
