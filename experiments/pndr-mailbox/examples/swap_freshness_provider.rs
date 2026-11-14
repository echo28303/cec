//! Disposable DIAG6 transport bridge. Every object/protection/publication below
//! is owned by the production Store and its synchronous WAL/full audit paths.
//! Framed stdin/stdout replaces sockets only; no original roots or keys are read.
use pndr_mailbox::{
    Error, Metrics, Result, admission as a, catalog as c, journal as j, protocol as p,
    publication::{self as v, wire as w},
    store::{Limits, Store},
};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
};

const MAX: usize = 72 * 1024 * 1024;
struct Clock;
impl a::Clock for Clock {
    fn seconds(&self) -> Result<u64> {
        Ok(100)
    }
}
fn random() -> Result<[u8; 32]> {
    let mut x = [0; 32];
    getrandom::fill(&mut x).map_err(|_| Error::StorageUnavailable)?;
    Ok(x)
}
fn checked<T>(r: w::Result<T>) -> Result<T> {
    r.map_err(|_| Error::Invalid)
}
fn blob(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let n = u32::try_from(bytes.len()).map_err(|_| Error::Invalid)?;
    out.extend(n.to_be_bytes());
    out.extend(bytes);
    Ok(())
}
struct Input<'a>(&'a [u8]);
impl<'a> Input<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(Error::Invalid);
        }
        let (x, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(x)
    }
    fn u32(&mut self) -> Result<usize> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as usize)
    }
    fn id(&mut self) -> Result<[u8; 32]> {
        Ok(self.take(32)?.try_into().unwrap())
    }
    fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()?;
        self.take(n)
    }
    fn end(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}
struct Domain {
    store: Store,
    funded: a::FundedProvisioned,
    enrolled: j::Enrollment,
    credentials: j::Credentials,
    metrics: Arc<Metrics>,
}
impl Domain {
    fn new(root: &Path, network: p::Id, session: p::Id) -> Result<Self> {
        let metrics = Arc::new(Metrics::default());
        let namespace = random()?;
        let policy = a::Policy::s28_local(random()?, random()?, 100)?;
        let stage = random()?;
        let capacity = w::Capacity::S28LocalV1;
        let lane = random()?;
        let grants = [(1, stage), (2, random()?)]
            .into_iter()
            .map(|(right, id)| p::Grant {
                capacity,
                namespace,
                id,
                right,
                max_object: capacity.max_object() as u32,
                max_bytes: w::S28Local::NAMESPACE_BYTES,
                max_objects: w::S28Local::NAMESPACE_OBJECTS,
                generation: 1,
            })
            .collect();
        let permissions = [
            (1, stage, [0; 32]),
            (2, random()?, [0; 32]),
            (3, random()?, random()?),
        ]
        .into_iter()
        .map(|(right, grant, set_request)| a::PermissionFields {
            namespace,
            grant,
            account: policy.account,
            policy: policy.id,
            stage,
            set_request,
            generation: 1,
            right,
        })
        .collect();
        let seed = random()?;
        let (funded, enrolled, credentials) = Store::provision_journal_service(
            root,
            network,
            namespace,
            Limits {
                objects: w::S28Local::NAMESPACE_OBJECTS,
                bytes: w::S28Local::NAMESPACE_BYTES,
            },
            grants,
            policy.clone(),
            permissions,
            c::DiscoverFields::new(namespace, random()?, random()?, 1, 2)?,
            c::reserved_metadata(&policy)?,
            j::LaneFields {
                lane,
                config: capacity.config_binding(namespace, policy.account, policy.id, lane),
                writer_generation: 1,
                writer_session: session,
                writer_grant: random()?,
                read_grant: random()?,
                recovery_grant: random()?,
            },
            Some(&seed),
            metrics.clone(),
        )?;
        let store = Store::open_with_clock(root, metrics.clone(), Arc::new(Clock))?;
        Ok(Self {
            store,
            funded,
            enrolled,
            credentials,
            metrics,
        })
    }
    fn store_blobs(&self, blobs: &[Vec<u8>]) -> Result<(w::Closure, [u8; 140])> {
        if blobs.len() < 2 || blobs.len() > 128 {
            return Err(Error::Invalid);
        }
        let reserve = self
            .funded
            .permissions
            .iter()
            .find(|p| p.fields().right == 1)
            .ok_or(Error::Invalid)?;
        let protect = self
            .funded
            .permissions
            .iter()
            .find(|p| p.fields().right == 2)
            .ok_or(Error::Invalid)?;
        let mut members = Vec::new();
        for bytes in blobs {
            if bytes.is_empty() || bytes.len() > self.funded.policy.capacity.max_object() {
                return Err(Error::Invalid);
            }
            let request = random()?;
            let object = random()?;
            let body = a::reserve_body(
                object,
                bytes.len() as u32,
                p::hash(bytes, &self.metrics),
                140,
            );
            let mut ticket = self.store.handle10(
                &a::Header10 {
                    op: 1,
                    permission: reserve.clone(),
                    request,
                    length: body.len(),
                },
                &body,
            )?;
            ticket.extend(bytes);
            let receipt = self.store.handle10(
                &a::Header10 {
                    op: 2,
                    permission: reserve.clone(),
                    request,
                    length: ticket.len(),
                },
                &ticket,
            )?;
            let receipt = p::Receipt::verify(
                &receipt,
                &self.funded.legacy.pin,
                &self.enrolled.namespace,
                &object,
                &self.metrics,
            )?;
            members.push(a::Association::from_receipt(&receipt));
        }
        let mut intent = Vec::new();
        members.last().unwrap().encode(&mut intent);
        let mut protected_members = members.clone();
        protected_members.sort_by_key(|m| m.object);
        let mut sets = Vec::new();
        for batch in protected_members.chunks(8) {
            let request = random()?;
            let body = a::protect_body(self.funded.policy.max_funded_until, batch)?;
            self.store.handle10(
                &a::Header10 {
                    op: 3,
                    permission: protect.clone(),
                    request,
                    length: body.len(),
                },
                &body,
            )?;
            let mut set = [0; 64];
            set[..32].copy_from_slice(&protect.fields().grant);
            set[32..].copy_from_slice(&request);
            sets.push(set);
        }
        let members = members
            .iter()
            .map(|m| {
                let mut raw = Vec::new();
                m.encode(&mut raw);
                raw.try_into().map_err(|_| Error::Invalid)
            })
            .collect::<Result<Vec<[u8; 140]>>>()?;
        Ok((
            w::Closure {
                root: members[0],
                members,
                sets,
            },
            intent.try_into().map_err(|_| Error::Invalid)?,
        ))
    }
}
struct Fixture {
    pair: w::Pair,
    domains: [Domain; 2],
    session: p::Id,
    publications: u64,
    objects: u64,
    bytes: u64,
}
impl Fixture {
    fn new(root: &Path, original: [u8; 160]) -> Result<Self> {
        let meta = fs::symlink_metadata(root).map_err(|_| Error::Denied)?;
        if !root.is_absolute()
            || root.canonicalize().map_err(|_| Error::Denied)? != root
            || !meta.is_dir()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o777 != 0o700
            || fs::read_dir(root)
                .map_err(|_| Error::Denied)?
                .next()
                .is_some()
        {
            return Err(Error::Denied);
        }
        let network = original[..32].try_into().unwrap();
        let session = random()?;
        let a = Domain::new(&root.join("a"), network, session)?;
        let b = Domain::new(&root.join("b"), network, session)?;
        let domains = [a, b];
        let pair = w::Pair {
            capacity: w::Capacity::S28LocalV1,
            original,
            domains: domains.each_ref().map(|d| w::Domain {
                service: *d.enrolled.pin.service(),
                key: *d.enrolled.pin.public_key(),
                enrollment: d.enrolled.identity(&d.metrics),
            }),
        };
        checked(pair.encode())?;
        for (i, d) in domains.iter().enumerate() {
            d.store.enroll_publication(&pair, i as u8, [0; 32])?;
        }
        Ok(Self {
            pair,
            domains,
            session,
            publications: 0,
            objects: 0,
            bytes: 0,
        })
    }
    fn publication_bytes(tx: v::Transaction) -> Result<Vec<u8>> {
        if tx.records.len() != 5 {
            return Err(Error::Invalid);
        }
        let mut out = Vec::new();
        blob(&mut out, &checked(tx.statement.encode())?)?;
        for record in tx.records {
            blob(&mut out, record.bytes())?;
        }
        Ok(out)
    }
    fn current(&self) -> Result<Vec<u8>> {
        Self::publication_bytes(
            self.domains[0]
                .store
                .publication_current(&self.domains[0].credentials.read)?,
        )
    }
    fn publish(&mut self, input: &mut Input<'_>) -> Result<Vec<u8>> {
        let binding = checked(w::NativeBinding::parse(input.take(201)?))?;
        let n = input.u32()?;
        if !(2..=128).contains(&n) {
            return Err(Error::Invalid);
        }
        let mut blobs = Vec::new();
        for _ in 0..n {
            let b = input.bytes()?;
            if b.len() > self.pair.capacity.max_object() {
                return Err(Error::Invalid);
            }
            blobs.push(b.to_vec());
        }
        let mut closures = Vec::new();
        let mut intents = Vec::new();
        for d in &self.domains {
            let (c, i) = d.store_blobs(&blobs)?;
            closures.push(c);
            intents.push(i);
        }
        let statement = w::Statement {
            capacity: self.pair.capacity,
            pair: checked(self.pair.identity())?,
            request: random()?,
            kind: w::PUBLISH,
            generation: 1,
            session: self.session,
            native: binding,
            intents: intents.try_into().map_err(|_| Error::Invalid)?,
            closure: closures.try_into().map_err(|_| Error::Invalid)?,
            expected: [[0; 112]; 2],
            next_session: [0; 32],
            next_grants: [[0; 32]; 2],
        };
        let id = checked(statement.identity())?;
        let da = &self.domains[0];
        let db = &self.domains[1];
        let pa = da
            .store
            .publication_prepare(&da.credentials.writer, &statement, None)?;
        let pb = db
            .store
            .publication_prepare(&db.credentials.writer, &statement, Some(&pa))?;
        let decision = da
            .store
            .publication_decide(&da.credentials.writer, id, Some(&pb), true)?;
        let resolved =
            db.store
                .publication_resolve(&db.credentials.writer, &statement, &pa, &decision)?;
        da.store
            .publication_settle(&da.credentials.writer, id, &resolved)?;
        self.publications += 1;
        self.objects += 2 * n as u64;
        self.bytes += 2 * blobs.iter().map(|x| x.len() as u64).sum::<u64>();
        self.current()
    }
    fn command(&mut self, op: u8, input: &mut Input<'_>) -> Result<Vec<u8>> {
        match op {
            2 => {
                let challenge = input.id()?;
                let mut out = Vec::new();
                for d in &self.domains {
                    let revision = u64::from_be_bytes(input.take(8)?.try_into().unwrap());
                    let cut = input.id()?;
                    let o = d.store.publication_observe(
                        &d.credentials.read,
                        challenge,
                        revision,
                        cut,
                    )?;
                    blob(&mut out, &o.snapshot)?;
                    out.extend((o.records.len() as u32).to_be_bytes());
                    for r in o.records {
                        blob(&mut out, r.bytes())?;
                    }
                }
                Ok(out)
            }
            3 => self.current(),
            4 => self.publish(input),
            5 => {
                let mut out = Vec::new();
                for n in [self.publications, self.objects, self.bytes] {
                    out.extend(n.to_be_bytes());
                }
                for d in &self.domains {
                    for n in d.metrics.snapshot_s12() {
                        out.extend(n.to_be_bytes());
                    }
                }
                Ok(out)
            }
            255 => {
                for d in &self.domains {
                    d.store.audit()?;
                }
                Ok(Vec::new())
            }
            _ => Err(Error::Invalid),
        }
    }
}
fn read_frame(input: &mut impl Read) -> Result<Option<Vec<u8>>> {
    let mut len = [0; 8];
    let n = input
        .read(&mut len[..1])
        .map_err(|_| Error::StorageUnavailable)?;
    if n == 0 {
        return Ok(None);
    }
    input
        .read_exact(&mut len[1..])
        .map_err(|_| Error::StorageUnavailable)?;
    let n = u64::from_be_bytes(len);
    if n > MAX as u64 {
        return Err(Error::Invalid);
    }
    let mut raw = vec![0; n as usize];
    input
        .read_exact(&mut raw)
        .map_err(|_| Error::StorageUnavailable)?;
    Ok(Some(raw))
}
fn run() -> Result<()> {
    unsafe {
        libc::umask(0o077);
    }
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let init = read_frame(&mut input)?.ok_or(Error::Invalid)?;
    let mut r = Input(&init);
    if r.take(1)? != [1] {
        return Err(Error::Invalid);
    }
    let root = PathBuf::from(std::str::from_utf8(r.bytes()?).map_err(|_| Error::Invalid)?);
    let original = r.take(160)?.try_into().unwrap();
    r.end()?;
    let mut fixture = Fixture::new(&root, original)?;
    let pair = checked(fixture.pair.encode())?;
    output
        .write_all(&(pair.len() as u64).to_be_bytes())
        .and_then(|_| output.write_all(&pair))
        .and_then(|_| output.flush())
        .map_err(|_| Error::StorageUnavailable)?;
    while let Some(raw) = read_frame(&mut input)? {
        let mut r = Input(&raw);
        let op = r.take(1)?[0];
        let result = fixture
            .command(op, &mut r)
            .and_then(|out| r.end().map(|_| out));
        let response = match result {
            Ok(mut x) => {
                x.insert(0, 0);
                x
            }
            Err(e) => vec![1, e as u8],
        };
        output
            .write_all(&(response.len() as u64).to_be_bytes())
            .and_then(|_| output.write_all(&response))
            .and_then(|_| output.flush())
            .map_err(|_| Error::StorageUnavailable)?;
        if op == 255 {
            break;
        }
    }
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("DIAG6_PROVIDER_BRIDGE_FAILURE class={}", error as u8);
        std::process::exit(1)
    }
}
