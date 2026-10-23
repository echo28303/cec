//! One finite funded service composition, driven by the genuine HPKE test.
//! Private payloads/captures stay under the explicitly supplied private root.
use crate as mailbox;
use mailbox::{
    Error, Metrics, Node, admission as a, catalog as c, protocol as p,
    store::{Limits, Store},
};
use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
#[track_caller]
fn good<T>(r: Result<T, impl Sized>) -> T {
    match r {
        Ok(v) => v,
        Err(_) => panic!("S24_SERVICE_STAGE"),
    }
}
fn random() -> p::Id {
    let mut id = [0; 32];
    good(getrandom::fill(&mut id));
    id
}
struct Clock;
impl a::Clock for Clock {
    fn seconds(&self) -> mailbox::Result<u64> {
        Ok(100)
    }
}
struct Service {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<mailbox::Result<()>>>,
}
impl Service {
    fn start(root: &Path, m: Arc<Metrics>) -> Self {
        let node = good(Node::open_with_clock(root, m, Arc::new(Clock)));
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        Self {
            stop,
            thread: Some(thread::spawn(move || node.serve(s))),
        }
    }
    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            good(good(t.join()));
        }
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        self.stop();
    }
}
#[derive(Default, Clone, Copy)]
struct Traffic {
    requests: u64,
    sent: u64,
    received: u64,
}
fn exchange(socket: &Path, request: &[u8], t: &mut Traffic) -> Vec<u8> {
    // Same finite Unix exchange as the maintained discovery tests; all request and
    // response semantics use maintained protocol encoders/verifiers below.
    let mut s = good(UnixStream::connect(socket));
    good(s.set_read_timeout(Some(Duration::from_secs(4))));
    good(s.set_write_timeout(Some(Duration::from_secs(4))));
    good(s.write_all(request));
    let mut n = [0; 4];
    good(s.read_exact(&mut n));
    let n = u32::from_be_bytes(n) as usize;
    assert!(n <= p::MAX_RESPONSE.max(c::MAX_RESPONSE11));
    let mut out = (n as u32).to_be_bytes().to_vec();
    out.resize(4 + n, 0);
    good(s.read_exact(&mut out[4..]));
    t.requests += 1;
    t.sent += request.len() as u64;
    t.received += out.len() as u64;
    out
}
fn private_write(root: &Path, name: &str, bytes: &[u8]) {
    let mut f = good(
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(name)),
    );
    good(f.write_all(bytes));
}
fn head(socket: &Path, e: &c::Enrollment, m: &Metrics, t: &mut Traffic) -> (c::Head, p::Id) {
    let q = random();
    let raw = exchange(socket, &good(c::request(1, e.discover(), q, &[])), t);
    (
        good(c::Head::verify(
            good(c::response_body(&raw, 1, &q)),
            e,
            &q,
            m,
        )),
        q,
    )
}
fn page(
    socket: &Path,
    e: &c::Enrollment,
    h: &c::Head,
    offset: u64,
    m: &Metrics,
    t: &mut Traffic,
) -> (Vec<u8>, p::Id) {
    let q = random();
    let raw = exchange(
        socket,
        &good(c::request(2, e.discover(), q, &c::page_body(h, offset, 2))),
        t,
    );
    let data = good(c::response_body(&raw, 2, &q)).to_vec();
    good(c::Page::parse(&data, e.pin(), m));
    (data, q)
}
fn get(socket: &Path, e: &c::Enrollment, r: &p::Receipt, m: &Metrics, t: &mut Traffic) -> Vec<u8> {
    let q = random();
    let raw = exchange(
        socket,
        &good(p::request(2, e.read(), q, r.fields().object, &[])),
        t,
    );
    let (saved, bytes) = good(p::verify_get(
        &raw,
        &q,
        e.namespace(),
        &r.fields().object,
        e.pin(),
        m,
    ));
    assert!(saved.bytes() == r.bytes());
    bytes
}
#[test]
#[ignore = "requires fresh S24 private encrypted objects"]
fn s24_service() {
    let parent = PathBuf::from(std::env::var_os("PNDR_S24_ROOT").expect("S24_ROOT"));
    let meta = good(fs::symlink_metadata(&parent));
    assert!(
        meta.is_dir()
            && !meta.file_type().is_symlink()
            && meta.mode() & 0o777 == 0o700
            && meta.uid() == unsafe { libc::geteuid() }
    );
    let root = parent.join("provider");
    assert!(!root.exists());
    let socket = root.join("m.sock");
    assert!(socket.as_os_str().len() <= 100);
    let objects: Vec<_> = (0..3)
        .map(|i| good(fs::read(parent.join(format!("object{i}")))))
        .collect();
    assert_eq!(objects[0].len(), 2048);
    assert_eq!(objects[1].len(), 2048);
    assert!(objects[2].len() > 2048);
    assert!(objects.iter().map(Vec::len).sum::<usize>() <= 8192);
    let setup_start = Instant::now();
    let m = Arc::new(Metrics::default());
    let network = random();
    let namespace = random();
    let stage = random();
    let read = random();
    let policy = a::Policy::laboratory(random(), random());
    let grants = [(stage, 1), (read, 2)]
        .into_iter()
        .map(|(id, right)| p::Grant {
            capacity: p::Capacity::Legacy,
            namespace,
            id,
            right,
            max_object: 65536,
            max_bytes: 1048576,
            max_objects: 64,
            generation: 1,
        })
        .collect();
    // Existing funded enrollment requires stage, sponsor and renewal rights,
    // even though this workload only uses stage admission.
    let permissions = (1..=3)
        .map(|right| a::PermissionFields {
            namespace,
            grant: if right == 1 { stage } else { random() },
            account: policy.account,
            policy: policy.id,
            stage,
            set_request: if right == 3 { random() } else { [0; 32] },
            generation: 1,
            right,
        })
        .collect();
    let (funded, enrollment) = good(Store::provision_catalog(
        &root,
        network,
        namespace,
        Limits {
            objects: 32,
            bytes: 32768,
        },
        grants,
        policy.clone(),
        permissions,
        good(c::DiscoverFields::new(namespace, random(), random(), 1, 2)),
        good(c::reserved_metadata(&policy)),
        m.clone(),
    ));
    let mut service = Service::start(&root, m.clone());
    let setup_us = setup_start.elapsed().as_micros();
    let permission = &funded.permissions[0];
    let mut traffic = Traffic::default();
    let transfer = Instant::now();
    let mut receipts = Vec::new();
    let mut retained = Vec::new();
    for bytes in &objects {
        let q = random();
        let object = random();
        let digest = p::hash(bytes, &m);
        let len = bytes.len() as u32;
        let fields = a::TicketFields {
            namespace,
            account: policy.account,
            policy: policy.id,
            stage,
            request: q,
            object,
            digest,
            generation: 1,
            length: len,
            admitted_at: 100,
            expires: 140,
        };
        let raw = exchange(
            &socket,
            &good(a::request(
                1,
                permission,
                q,
                &a::reserve_body(object, len, digest, 140),
            )),
            &mut traffic,
        );
        let ticket = good(a::Ticket::verify(
            good(a::response_body(&raw, 1, &q)),
            enrollment.pin(),
            &fields,
            &m,
        ));
        let mut body = ticket.bytes().to_vec();
        body.extend(bytes);
        let request = good(a::request(2, permission, q, &body));
        let raw = exchange(&socket, &request, &mut traffic);
        let receipt = good(p::Receipt::verify(
            good(a::response_body(&raw, 2, &q)),
            enrollment.pin(),
            &namespace,
            &object,
            &m,
        ));
        good(receipt.verify_bytes(bytes, &m));
        assert_eq!(receipt.fields().length, len);
        assert_eq!(receipt.fields().put_request, q);
        assert_eq!(receipt.fields().put_grant, stage);
        retained.push(request);
        receipts.push(receipt);
    }
    let upload_us = transfer.elapsed().as_micros();
    let upload = traffic;
    // Retry exact retained request before and after one durable service reopen.
    let before = m.snapshot();
    let raw = exchange(&socket, &retained[0], &mut traffic);
    assert!(
        good(a::response_body(&raw, 2, &receipts[0].fields().put_request)) == receipts[0].bytes()
    );
    assert_eq!(
        m.snapshot()[mailbox::metric::MATERIALIZED],
        before[mailbox::metric::MATERIALIZED]
    );
    service.stop();
    service = Service::start(&root, m.clone());
    let raw = exchange(&socket, &retained[0], &mut traffic);
    assert!(
        good(a::response_body(&raw, 2, &receipts[0].fields().put_request)) == receipts[0].bytes()
    );
    assert_eq!(
        m.snapshot()[mailbox::metric::MATERIALIZED],
        before[mailbox::metric::MATERIALIZED]
    );
    let mut full = Traffic::default();
    let start = Instant::now();
    let (h, q) = head(&socket, &enrollment, &m, &mut full);
    assert_eq!(h.count(), 3);
    let mut verifier = good(c::Verifier::begin(
        enrollment.clone(),
        h.bytes(),
        q,
        None,
        &m,
    ));
    for offset in [0, 2] {
        let (raw, q) = page(&socket, &enrollment, &h, offset, &m, &mut full);
        good(verifier.accept(&raw, q, 2, &m));
    }
    let prefix = good(verifier.finish());
    assert_eq!(prefix.objects().len(), 3);
    for (i, r) in prefix.objects().iter().enumerate() {
        assert!(r.bytes() == receipts[i].bytes());
        let bytes = get(&socket, &enrollment, r, &m, &mut full);
        assert!(bytes == objects[i]);
        private_write(&parent, &format!("received{i}"), &bytes);
    }
    let full_us = start.elapsed().as_micros();
    // Incremental observation reads the last event/page and already-known object.
    // It is explicitly not a new complete/fresh catalog proof.
    let mut incremental = Traffic::default();
    let start = Instant::now();
    let (h, _) = head(&socket, &enrollment, &m, &mut incremental);
    let (raw, _) = page(&socket, &enrollment, &h, 2, &m, &mut incremental);
    assert_eq!(
        good(c::Page::parse(&raw, enrollment.pin(), &m)).returned(),
        1
    );
    assert!(get(&socket, &enrollment, &receipts[2], &m, &mut incremental) == objects[2]);
    let incremental_us = start.elapsed().as_micros();
    // Same preauthorization refusal for existing/missing objects, damaged capability,
    // wrong right and malformed declared length. No object lookup/body allocation.
    let before = m.snapshot();
    let mut refusals = Vec::new();
    for object in [receipts[0].fields().object, random()] {
        let mut request = good(p::request(2, enrollment.read(), random(), object, &[]));
        request[14] ^= 1;
        refusals.push(exchange(&socket, &request, &mut traffic));
    }
    let wrong = good(p::request(1, enrollment.read(), random(), random(), &[1]));
    refusals.push(exchange(&socket, &wrong, &mut traffic));
    refusals.push(exchange(&socket, &u32::MAX.to_be_bytes(), &mut traffic));
    assert!(refusals.iter().all(|r| r == &refusals[0]));
    assert_eq!(refusals[0].len(), 47);
    assert_eq!(refusals[0][14], Error::Denied as u8);
    assert!(refusals[0][15..].iter().all(|b| *b == 0));
    assert_eq!(
        m.snapshot()[mailbox::metric::LOOKUP],
        before[mailbox::metric::LOOKUP]
    );
    assert_eq!(
        m.snapshot()[mailbox::metric::BODY_ALLOCS],
        before[mailbox::metric::BODY_ALLOCS]
    );
    // Authorized missing object retains the real typed result and association.
    let q = random();
    let object = random();
    let raw = exchange(
        &socket,
        &good(p::request(2, enrollment.read(), q, object, &[])),
        &mut traffic,
    );
    assert!(matches!(
        p::verify_get(&raw, &q, &namespace, &object, enrollment.pin(), &m),
        Err(Error::MissingObject)
    ));
    service.stop();
    assert!(!socket.exists());
    private_write(&parent,"measurements",format!("setup_us={setup_us} upload_us={upload_us} upload_requests={} upload_sent={} upload_received={} full_us={full_us} full_requests={} full_sent={} full_received={} full_pages=2 incremental_us={incremental_us} incremental_requests={} incremental_sent={} incremental_received={} incremental_pages=1 exact_retries=2 materializations={} catalog_events=3 refusals=4 reopens=1\\n",upload.requests,upload.sent,upload.received,full.requests,full.sent,full.received,incremental.requests,incremental.sent,incremental.received,m.snapshot()[mailbox::metric::MATERIALIZED]).as_bytes());
    println!(
        "S24_SERVICE_PASS objects=3 full_pages=2 incremental_pages=1 retries=2 reopens=1 unauthorized_refusals=4 stopped=true"
    );
}
