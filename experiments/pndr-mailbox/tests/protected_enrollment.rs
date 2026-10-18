//! Real original credentials and X-to-Y privilege handoff, without service or
//! financial-network startup. All durable state is fresh S12h-owned private data.
#[allow(dead_code)]
#[path = "../src/lib.rs"]
mod mailbox;
use mailbox::pndr_publication;
use mailbox::{
    Error, Metrics, admission as a, catalog as c, protocol as p,
    store::{Limits, Store, journal as j},
};
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::Zeroizing;
type R<T = ()> = mailbox::Result<T>;
fn need(ok: bool) -> R {
    if ok { Ok(()) } else { Err(Error::Invalid) }
}
fn random() -> R<p::Id> {
    let mut id = [0; 32];
    getrandom::fill(&mut id).map_err(|_| Error::StorageUnavailable)?;
    Ok(id)
}
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn take(&mut self, n: usize) -> R<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::Invalid)?;
        let out = self.bytes.get(self.pos..end).ok_or(Error::Invalid)?;
        self.pos = end;
        Ok(out)
    }
    fn id(&mut self) -> R<p::Id> {
        self.take(32)?.try_into().map_err(|_| Error::Invalid)
    }
    fn u16(&mut self) -> R<usize> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().map_err(|_| Error::Invalid)?) as usize)
    }
    fn u64(&mut self) -> R<u64> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| Error::Invalid)?,
        ))
    }
    fn byte(&mut self) -> R<u8> {
        Ok(self.take(1)?[0])
    }
    fn blob(&mut self) -> R<&'a [u8]> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Invalid)?) as usize;
        need(n <= 16384)?;
        self.take(n)
    }
    fn end(&self) -> R {
        need(self.pos == self.bytes.len())
    }
}
fn blob(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}
fn private_read(path: &Path, cap: usize) -> R<Zeroizing<Vec<u8>>> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Error::StorageUnavailable)?;
    let m = f.metadata().map_err(|_| Error::StorageUnavailable)?;
    need(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o777 == 0o600
            && m.len() <= cap as u64,
    )?;
    let mut out = Zeroizing::new(Vec::new());
    Read::by_ref(&mut f)
        .take(cap as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| Error::StorageUnavailable)?;
    need(out.len() <= cap)?;
    Ok(out)
}
fn private_write(path: &Path, bytes: &[u8]) -> R {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Error::StorageUnavailable)?;
    f.write_all(bytes).map_err(|_| Error::StorageUnavailable)?;
    f.sync_all().map_err(|_| Error::StorageUnavailable)
}
struct Clock;
impl a::Clock for Clock {
    fn seconds(&self) -> R<u64> {
        Ok(100)
    }
}
struct Original {
    endpoint: Vec<u8>,
    catalog: c::Enrollment,
    journal: j::Enrollment,
    put: Vec<p::Capability>,
    permissions: Vec<a::Permission>,
    read: j::Capability12,
    recovery: j::Capability12,
}
fn provision(root: &Path, network: p::Id, m: Arc<Metrics>) -> R<Original> {
    let namespace = random()?;
    let stage = random()?;
    let grants = [1, 2]
        .into_iter()
        .map(|right| {
            Ok(p::Grant {
                capacity: p::Capacity::Legacy,
                namespace,
                id: if right == 1 { stage } else { random()? },
                right,
                max_object: 65536,
                max_bytes: 1048576,
                max_objects: 64,
                generation: 1,
            })
        })
        .collect::<R<Vec<_>>>()?;
    let policy = a::Policy::laboratory(random()?, random()?);
    let fields = (1..=3)
        .map(|right| {
            Ok(a::PermissionFields {
                namespace,
                grant: if right == 1 { stage } else { random()? },
                account: policy.account,
                policy: policy.id,
                stage,
                set_request: if right == 3 { random()? } else { [0; 32] },
                generation: 1,
                right,
            })
        })
        .collect::<R<Vec<_>>>()?;
    let catalog_id = random()?;
    let discover = c::DiscoverFields::new(namespace, catalog_id, random()?, 1, 2)?;
    let lane = j::LaneFields {
        lane: random()?,
        config: random()?,
        writer_generation: 1,
        writer_session: random()?,
        writer_grant: random()?,
        read_grant: random()?,
        recovery_grant: random()?,
    };
    let reserved = c::reserved_metadata(&policy)?;
    let (funded, journal, credentials) = Store::provision_journal(
        root,
        network,
        namespace,
        Limits {
            objects: 32,
            bytes: 32768,
        },
        grants,
        policy.clone(),
        fields,
        discover.clone(),
        reserved,
        lane,
        m.clone(),
    )?;
    let store = Store::open_with_clock(root, m.clone(), Arc::new(Clock))?;
    let config = mailbox::private_read(root, "config", j::MAX_CONFIG12)?;
    let read = funded
        .legacy
        .capabilities
        .iter()
        .find(|cap| cap.grant().right == 2)
        .ok_or(Error::Invalid)?
        .clone();
    let catalog = c::Enrollment::new(
        funded.legacy.pin.clone(),
        namespace,
        catalog_id,
        p::hash(&config, &m),
        c::maximum_events(&policy)?,
        policy.account,
        policy.id,
        1,
        store.test_discover(discover)?,
        read,
        &m,
    )?;
    store.authorize_catalog_access(catalog.discover().bytes(), c::Access::Discover)?;
    store.authorize_catalog_access(catalog.read().bytes(), c::Access::Read)?;
    store.authorize12(&credentials.read)?;
    store.authorize12(&credentials.recovery)?;
    let endpoint = root
        .join("m.sock")
        .to_str()
        .ok_or(Error::Invalid)?
        .as_bytes()
        .to_vec();
    need(endpoint.len() <= 100)?;
    Ok(Original {
        endpoint,
        catalog,
        journal,
        put: funded
            .legacy
            .capabilities
            .into_iter()
            .filter(|cap| cap.grant().right == 1)
            .collect(),
        permissions: funded.permissions,
        read: credentials.read,
        recovery: credentials.recovery,
    })
}
fn produce(parent: &Path, input: &Path) -> R {
    let m = Arc::new(Metrics::default());
    let network = random()?;
    let mut originals = [
        provision(&parent.join("w01-y-a"), network, m.clone())?,
        provision(&parent.join("w01-y-b"), network, m.clone())?,
    ];
    originals.sort_by_key(|o| *o.catalog.pin().public_key());
    let mut retrieval = Zeroizing::new(vec![2]);
    let mut journal = Zeroizing::new(vec![2]);
    let mut repair = Zeroizing::new(vec![2]);
    for o in &originals {
        let e = &o.catalog;
        retrieval.extend_from_slice(&(o.endpoint.len() as u16).to_be_bytes());
        retrieval.extend_from_slice(&o.endpoint);
        for id in [
            e.pin().network(),
            e.pin().public_key(),
            e.namespace(),
            e.catalog(),
            e.config_digest(),
        ] {
            retrieval.extend_from_slice(id);
        }
        retrieval.extend_from_slice(&e.max_events().to_be_bytes());
        retrieval.extend_from_slice(e.account());
        retrieval.extend_from_slice(e.policy());
        retrieval.extend_from_slice(&e.generation().to_be_bytes());
        retrieval.extend_from_slice(e.discover().bytes());
        retrieval.extend_from_slice(e.read().bytes());
        journal.extend_from_slice(&(o.endpoint.len() as u16).to_be_bytes());
        journal.extend_from_slice(&o.endpoint);
        journal.extend_from_slice(&o.journal.encode());
        journal.extend_from_slice(o.read.bytes());
        journal.extend_from_slice(o.recovery.bytes());
        repair.extend_from_slice(e.pin().service());
        repair.push(o.put.len() as u8);
        for cap in &o.put {
            repair.extend_from_slice(cap.bytes());
        }
        repair.push(o.permissions.len() as u8);
        for cap in &o.permissions {
            repair.extend_from_slice(cap.bytes());
        }
    }
    let mut out = Zeroizing::new(network.to_vec());
    for _ in 0..4 {
        out.extend_from_slice(&random()?);
    }
    blob(&mut out, &retrieval);
    blob(&mut out, &journal);
    blob(&mut out, &repair);
    private_write(input, &out)
}
fn request12(
    store: &Store,
    m: &Metrics,
    op: u8,
    cap: &j::Capability12,
    query: p::Id,
    body: &[u8],
) -> R<Vec<u8>> {
    let raw = j::request(op, cap, query, body)?;
    let header = j::Header12::parse(raw.len() - 4, &raw[4..4 + j::HEADER], &store.pin(), m)?;
    store.handle12(&header, &raw[4 + j::HEADER..])
}
fn request10(
    store: &Store,
    m: &Metrics,
    op: u8,
    cap: &a::Permission,
    query: p::Id,
    body: &[u8],
) -> R<Vec<u8>> {
    let raw = a::request(op, cap, query, body)?;
    let header = a::Header10::parse(raw.len() - 4, &raw[4..4 + a::HEADER], &store.pin(), m)?;
    store.handle10(&header, &raw[4 + a::HEADER..])
}
fn selected_entry(
    store: &Store,
    m: &Metrics,
    permissions: &[a::Permission],
    writer: &j::Capability12,
    e: &j::Enrollment,
) -> R<j::Expected> {
    let stage = permissions
        .iter()
        .find(|p| p.fields().right == 1)
        .ok_or(Error::Invalid)?;
    let sponsor = permissions
        .iter()
        .find(|p| p.fields().right == 2)
        .ok_or(Error::Invalid)?;
    let bytes = Zeroizing::new(vec![87; 41]);
    let q = random()?;
    let digest = p::hash(&bytes, m);
    let ticket = a::Ticket::verify(
        &request10(store, m, 1, stage, q, &a::reserve_body(q, 41, digest, 140))?,
        &e.pin,
        &a::TicketFields {
            namespace: e.namespace,
            account: e.account,
            policy: e.policy,
            stage: stage.fields().grant,
            request: q,
            object: q,
            digest,
            generation: 1,
            length: 41,
            admitted_at: 100,
            expires: 140,
        },
        m,
    )?;
    let mut deposited = ticket.bytes().to_vec();
    deposited.extend_from_slice(&bytes);
    let receipt = p::Receipt::verify(
        &request10(store, m, 2, stage, q, &deposited)?,
        &e.pin,
        &e.namespace,
        &q,
        m,
    )?;
    receipt.verify_bytes(&bytes, m)?;
    let members = vec![a::Association::from_receipt(&receipt)];
    let protected_request = random()?;
    let units = a::set_units(&members)?;
    let protected = request10(
        store,
        m,
        3,
        sponsor,
        protected_request,
        &a::protect_body(130, &members)?,
    )?;
    a::Protected::verify(
        &protected,
        &e.pin,
        &a::ProtectedFields {
            namespace: e.namespace,
            account: e.account,
            policy: e.policy,
            original_grant: sponsor.fields().grant,
            original_request: protected_request,
            operation_grant: sponsor.fields().grant,
            operation_request: protected_request,
            previous: [0; 32],
            generation: 1,
            admitted_at: 100,
            recorded_at: 100,
            until: 130,
            charge: a::cost(units, 100, 130)?,
            units,
            step: 0,
            members: members.clone(),
        },
        m,
    )?;
    let entry = j::Entry {
        id: random()?,
        parent: [0; 32],
        root: members[0].clone(),
        protections: vec![j::ProtectionRef {
            grant: sponsor.fields().grant,
            request: protected_request,
        }],
    };
    let initial = e.initial(m);
    let prepare_request = random()?;
    let prepare = request12(
        store,
        m,
        j::PREPARE,
        writer,
        prepare_request,
        &j::prepare_body(&initial, &entry)?,
    )?;
    let prepared = j::SignedReceipt::verify_intent(
        &prepare,
        e,
        j::PREPARE,
        &prepare_request,
        &initial,
        &writer.fields().grant,
        &entry.encode()?,
        m,
    )?
    .expected_after(m)?;
    let select_request = random()?;
    let selected = request12(
        store,
        m,
        j::SELECT,
        writer,
        select_request,
        &j::select_body(&prepared, entry.id),
    )?;
    let selection = j::SignedReceipt::verify_intent(
        &selected,
        e,
        j::SELECT,
        &select_request,
        &prepared,
        &writer.fields().grant,
        &entry.id,
        m,
    )?;
    let mut wrong = select_request;
    wrong[0] ^= 1;
    need(matches!(
        j::SignedReceipt::verify_intent(
            &selected,
            e,
            j::SELECT,
            &wrong,
            &prepared,
            &writer.fields().grant,
            &entry.id,
            m
        ),
        Err(Error::Denied)
    ))?;
    selection.expected_after(m)
}
fn verify(parent: &Path) -> R {
    let m = Arc::new(Metrics::default());
    for suffix in ["a", "b"] {
        println!("W01_Y_STAGE stage=1");
        let read_raw = private_read(&parent.join(format!("w01-x-read-{suffix}.bin")), 2048)?;
        let mut r = Cursor::new(&read_raw);
        need(r.take(9)? == b"PNDRS12G\x01")?;
        let n = r.u16()?;
        let endpoint = std::str::from_utf8(r.take(n)?).map_err(|_| Error::Invalid)?;
        let root = Path::new(endpoint).parent().ok_or(Error::Invalid)?;
        let store = Store::open_with_clock(root, m.clone(), Arc::new(Clock))?;
        let pin = store.pin();
        let e = j::Enrollment::parse(r.take(444)?, &pin, &m)?;
        need(e.encode() == store.enrollment12()?.encode())?;
        let read = j::Capability12::parse(r.take(370)?, &pin, &m)?;
        r.end()?;
        need(read.fields().right == j::READ)?;
        store.authorize12(&read)?;
        let mut bad_signature = Zeroizing::new(read.bytes().to_vec());
        bad_signature[369] ^= 1;
        need(matches!(
            j::Capability12::parse(&bad_signature, &pin, &m),
            Err(Error::Denied)
        ))?;
        let foreign_pin = p::Pin::new(random()?, *pin.public_key(), &m)?;
        need(matches!(
            j::Capability12::parse(read.bytes(), &foreign_pin, &m),
            Err(Error::Denied)
        ))?;
        println!("W01_Y_STAGE stage=2");
        let recovery_raw =
            private_read(&parent.join(format!("w01-x-recovery-{suffix}.bin")), 2048)?;
        let mut r = Cursor::new(&recovery_raw);
        need(r.take(9)? == b"PNDRS12G\x01")?;
        let n = r.u16()?;
        need(r.take(n)? == endpoint.as_bytes())?;
        need(j::Enrollment::parse(r.take(444)?, &pin, &m)?.encode() == e.encode())?;
        let recovery = j::Capability12::parse(r.take(370)?, &pin, &m)?;
        r.end()?;
        need(recovery.fields().right == j::RECOVERY)?;
        store.authorize12(&recovery)?;
        let repair_raw = private_read(&parent.join(format!("w01-x-repair-{suffix}.bin")), 4096)?;
        let mut r = Cursor::new(&repair_raw);
        need(r.take(9)? == b"PNDRS12H\x01" && r.id()? == *pin.service())?;
        let puts = r.byte()?;
        need((1..=3).contains(&puts))?;
        for _ in 0..puts {
            let cap = p::Capability::parse(r.take(226)?, &pin, &m)?;
            need(cap.grant().right == 1)?;
            store.authorize(&cap, 1)?;
        }
        let count = r.byte()?;
        need((1..=7).contains(&count))?;
        let mut permissions = Vec::new();
        for _ in 0..count {
            let cap = a::Permission::verify(r.take(338)?, &pin, &m)?;
            store.authorize10(&cap)?;
            permissions.push(cap);
        }
        r.end()?;
        println!("W01_Y_STAGE stage=3");
        let config = mailbox::private_read(root, "config", j::MAX_CONFIG12)?;
        let mut r = Cursor::new(&config);
        need(r.take(9)? == b"PNDRJ12F\x01")?;
        r.blob()?;
        let section = r.blob()?;
        r.end()?;
        let writer = j::Capability12::parse(&section[444..814], &pin, &m)?;
        let before = selected_entry(&store, &m, &permissions, &writer, &e)?;
        println!("W01_Y_STAGE stage=4");
        let challenge = random()?;
        let observation = request12(&store, &m, j::OBSERVE, &read, challenge, &[])?;
        need(j::Observation::verify(&observation, &e, &challenge, None, &m)?.expected() == before)?;
        let query = random()?;
        let session = random()?;
        let grant = random()?;
        let body = j::fence_body(&before, session, grant);
        // The public builder correctly refuses READ/FENCE at construction. To
        // exercise the real header authorization layer, retain the canonical
        // positive request and substitute only the original signed READ bytes.
        let mut read_fence = j::request(j::FENCE, &recovery, query, &body)?;
        read_fence[14..14 + j::CAP_LEN12].copy_from_slice(read.bytes());
        need(matches!(
            j::Header12::parse(
                read_fence.len() - 4,
                &read_fence[4..4 + j::HEADER],
                &pin,
                &m
            ),
            Err(Error::Denied)
        ))?;
        println!("W01_Y_STAGE stage=5");
        let raw = request12(&store, &m, j::FENCE, &recovery, query, &body)?;
        let fenced = j::FenceResult::verify_intent(
            &raw,
            &e,
            &query,
            &before,
            &recovery.fields().grant,
            &session,
            &grant,
            &m,
        )?;
        let mut wrong = query;
        wrong[0] ^= 1;
        need(matches!(
            j::FenceResult::verify_intent(
                &raw,
                &e,
                &wrong,
                &before,
                &recovery.fields().grant,
                &session,
                &grant,
                &m
            ),
            Err(Error::Denied)
        ))?;
        for field in 0..3 {
            let mut actor = recovery.fields().grant;
            let mut changed_session = session;
            let mut changed_grant = grant;
            match field {
                0 => actor[0] ^= 1,
                1 => changed_session[0] ^= 1,
                _ => changed_grant[0] ^= 1,
            }
            need(matches!(
                j::FenceResult::verify_intent(
                    &raw,
                    &e,
                    &query,
                    &before,
                    &actor,
                    &changed_session,
                    &changed_grant,
                    &m
                ),
                Err(Error::Denied)
            ))?;
        }
        let mut wrong = before;
        wrong.cut[0] ^= 1;
        need(matches!(
            j::FenceResult::verify_intent(
                &raw,
                &e,
                &query,
                &wrong,
                &recovery.fields().grant,
                &session,
                &grant,
                &m
            ),
            Err(Error::Denied)
        ))?;
        store.authorize12(&read)?;
        store.authorize12(&recovery)?;
        need(matches!(store.authorize12(&writer), Err(Error::Denied)))?;
        store.authorize12(&fenced.writer)?;
        let challenge = random()?;
        let observation = request12(&store, &m, j::OBSERVE, &read, challenge, &[])?;
        let current = j::Observation::verify(&observation, &e, &challenge, None, &m)?;
        need(
            current.writer_grant() == grant
                && current.expected().generation == before.generation + 1
                && current.expected().session == session,
        )?;
        println!("W01_Y_STAGE stage=6");
    }
    Ok(())
}
#[test]
fn w01_real_original_parser_handoff() -> R {
    let parent = PathBuf::from(std::env::var_os("PNDR_S12H_PRIVATE_DIR").ok_or(Error::Invalid)?);
    let input = PathBuf::from(std::env::var_os("PNDR_W01_INPUT").ok_or(Error::Invalid)?);
    match std::env::var("PNDR_S12H_MODE")
        .map_err(|_| Error::Invalid)?
        .as_str()
    {
        "produce" => produce(&parent, &input),
        "verify" => verify(&parent),
        _ => Err(Error::Invalid),
    }
}
