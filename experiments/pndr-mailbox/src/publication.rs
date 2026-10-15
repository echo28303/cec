//! Inactive original-pair publication authority. All mutations share Store.write
//! and its synchronous WAL batch; a permission precheck is never a commit permit.
#[path = "../../../crates/cec-core/src/pndr_publication.rs"]
pub mod wire;
use super::super::{Error, Result, metric};
use super::admission::Association;
use super::journal::{self as j, Capability12};
use super::{Store, durability};
use rocksdb::WriteBatch;
use std::collections::{BTreeMap, BTreeSet};
use wire::{Id, Pair, Record, Statement};
use zeroize::Zeroizing;

const MARKER: &[u8] = b"v\x01";
const STATE: &[u8] = b"w\x01";
pub(super) const FUNDING: &[u8] = b"h\x01";
const ZERO: Id = [0; 32];
pub const PREPARE: u8 = 1;
pub const COMMIT: u8 = 2;
pub const ABORT: u8 = 3;
pub const RESOLVE: u8 = 4;
pub const SETTLE: u8 = 5;
pub const OBSERVE: u8 = 6;
pub const GET: u8 = 7;
pub const WRITER: u8 = 8;
pub const CURRENT: u8 = 9;
pub const HEADER: usize = 416;
pub const MAX_BODY: usize = 32768;
pub const MAX_WIRE: usize = 65536;
const RECORD_LEN: usize = 243;
// Explicit S12h laboratory instrumentation. Ordinary builds and unconfigured
// stores have no pause. The registry lock is never held across the barrier.
#[cfg(any(test, feature = "s12h-coordinator"))]
struct S12hPreparePause {
    endpoint: std::path::PathBuf,
    request: Id,
    state: std::sync::atomic::AtomicU8,
}
#[cfg(any(test, feature = "s12h-coordinator"))]
static S12H_PREPARE_PAUSES: std::sync::OnceLock<
    std::sync::Mutex<BTreeMap<Id, std::sync::Arc<S12hPreparePause>>>,
> = std::sync::OnceLock::new();
#[cfg(any(test, feature = "s12h-coordinator"))]
pub fn configure_s12h_prepare_pause(
    service: Id,
    endpoint: std::path::PathBuf,
    request: Id,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    super::super::laboratory::inside(&endpoint)?;
    let parent = endpoint.parent().ok_or(Error::Denied)?;
    let metadata = std::fs::symlink_metadata(parent).map_err(|_| Error::StorageUnavailable)?;
    if endpoint.as_os_str().len() > 100
        || request == ZERO
        || service == ZERO
        || !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o700
    {
        return Err(Error::Denied);
    }
    let mut pauses = S12H_PREPARE_PAUSES
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| Error::StorageUnavailable)?;
    if pauses.len() >= 2 || pauses.contains_key(&service) {
        return Err(Error::Busy);
    }
    pauses.insert(
        service,
        std::sync::Arc::new(S12hPreparePause {
            endpoint,
            request,
            state: std::sync::atomic::AtomicU8::new(0),
        }),
    );
    Ok(())
}
#[cfg(any(test, feature = "s12h-coordinator"))]
impl Store {
    fn s12h_prepare_pause(&self, s: &Statement, peer: Option<&Record>) -> Result<()> {
        use std::{
            io::{Read, Write},
            os::unix::{fs::MetadataExt, net::UnixStream},
            sync::atomic::Ordering,
            time::Duration,
        };
        if s.kind != wire::PUBLISH {
            return Ok(());
        }
        let Some(registry) = S12H_PREPARE_PAUSES.get() else {
            return Ok(());
        };
        let pause = registry
            .lock()
            .map_err(|_| Error::StorageUnavailable)?
            .get(self.pin().service())
            .cloned();
        let Some(pause) = pause else {
            return Ok(());
        };
        if pause.request != s.request {
            return Ok(());
        }
        match pause
            .state
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
        {
            Ok(_) => (),
            Err(2) => return Ok(()),
            Err(_) => return Err(Error::Busy),
        }
        let result = (|| {
            // A valid first request reaches this point with no mutation lock.
            // These observations are prechecks only; they confer no authority.
            let (pair, domain) = self.publication_context()?;
            let id = checked(s.identity())?;
            self.publication_check_candidate(&pair, domain, s, &self.publication_state()?)?;
            if domain == 0 {
                if peer.is_some() {
                    return Err(Error::Invalid);
                }
            } else {
                checked(peer.ok_or(Error::Invalid)?.matches(s, wire::PREPARED_A))?;
            }
            self.publication_validate_closure(s, domain, true)?;
            let metadata = std::fs::symlink_metadata(&pause.endpoint)
                .map_err(|_| Error::StorageUnavailable)?;
            use std::os::unix::fs::FileTypeExt;
            if !metadata.file_type().is_socket()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o777 != 0o600
            {
                return Err(Error::Denied);
            }
            let mut stream =
                UnixStream::connect(&pause.endpoint).map_err(|_| Error::StorageUnavailable)?;
            let deadline = std::time::Instant::now() + Duration::from_secs(120);
            let remaining = || {
                deadline
                    .checked_duration_since(std::time::Instant::now())
                    .filter(|d| !d.is_zero())
                    .ok_or(Error::Busy)
            };
            use std::os::fd::AsRawFd;
            let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
            let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            if unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut credentials as *mut libc::ucred).cast(),
                    &mut length,
                )
            } != 0
                || length as usize != std::mem::size_of::<libc::ucred>()
                || credentials.uid != unsafe { libc::geteuid() }
            {
                return Err(Error::Denied);
            }
            let mut frame = b"PNDR-S12H-PROVIDER-PREPARE-BARRIER-v1\n".to_vec();
            frame.extend(self.pin().service());
            frame.extend(s.request);
            frame.extend(id);
            stream
                .set_write_timeout(Some(remaining()?))
                .map_err(|_| Error::StorageUnavailable)?;
            stream
                .write_all(&frame)
                .and_then(|_| stream.shutdown(std::net::Shutdown::Write))
                .map_err(|_| Error::StorageUnavailable)?;
            stream
                .set_read_timeout(Some(remaining()?))
                .map_err(|_| Error::StorageUnavailable)?;
            let mut release = [255; 1];
            stream.read_exact(&mut release).map_err(|_| Error::Busy)?;
            stream
                .set_read_timeout(Some(remaining()?))
                .map_err(|_| Error::StorageUnavailable)?;
            let mut extra = [0; 1];
            if release[0] != 0 || stream.read(&mut extra).map_err(|_| Error::Busy)? != 0 {
                return Err(Error::Invalid);
            }
            Ok(())
        })();
        pause
            .state
            .store(if result.is_ok() { 2 } else { 3 }, Ordering::SeqCst);
        result
    }
}
fn checked<T>(v: wire::Result<T>) -> Result<T> {
    v.map_err(|e| match e {
        wire::Error::Conflict => Error::ImmutableConflict,
        wire::Error::Context | wire::Error::Signature => Error::Denied,
        _ => Error::Invalid,
    })
}
fn key(prefix: u8, id: &Id) -> Vec<u8> {
    let mut k = vec![prefix, 1];
    k.extend(id);
    k
}
struct Cursor<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Cursor<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, p: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let e = self.p.checked_add(n).ok_or(Error::Invalid)?;
        let v = self.b.get(self.p..e).ok_or(Error::Invalid)?;
        self.p = e;
        Ok(v)
    }
    fn id(&mut self) -> Result<Id> {
        self.take(32)?.try_into().map_err(|_| Error::Invalid)
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| Error::Invalid)?,
        ))
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn blob(&mut self) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Invalid)?) as usize;
        if n > MAX_BODY {
            return Err(Error::Invalid);
        }
        self.take(n)
    }
    fn end(&self) -> Result<()> {
        if self.p != self.b.len() {
            Err(Error::Invalid)
        } else {
            Ok(())
        }
    }
}
fn blob(out: &mut Vec<u8>, b: &[u8]) {
    out.extend((b.len() as u32).to_be_bytes());
    out.extend(b)
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Funding {
    pub spent: u64,
    pub members: u64,
    pub bytes: u64,
    pub transactions: u64,
}
impl Funding {
    pub(super) fn encode(self) -> Vec<u8> {
        [self.spent, self.members, self.bytes, self.transactions]
            .into_iter()
            .flat_map(u64::to_be_bytes)
            .collect()
    }
    pub(super) fn parse(raw: &[u8]) -> Result<Self> {
        let mut r = Cursor::new(raw);
        let f = Self {
            spent: r.u64()?,
            members: r.u64()?,
            bytes: r.u64()?,
            transactions: r.u64()?,
        };
        r.end()?;
        Ok(f)
    }
}
#[derive(Clone, PartialEq, Eq)]
struct State {
    generation: u64,
    session: Id,
    head: Id,
    publication: Id,
    revision: u64,
    cut: Id,
    pending: Id,
    grant: Id,
}
impl State {
    fn initial(pair: &Pair, e: &j::Enrollment) -> Result<Self> {
        Ok(Self {
            generation: e.lane.writer_generation,
            session: e.lane.writer_session,
            head: ZERO,
            publication: ZERO,
            revision: 0,
            cut: checked(pair.identity())?,
            pending: ZERO,
            grant: e.lane.writer_grant,
        })
    }
    fn encode(&self) -> Vec<u8> {
        let mut v = self.generation.to_be_bytes().to_vec();
        v.extend(self.session);
        v.extend(self.head);
        v.extend(self.publication);
        v.extend(self.revision.to_be_bytes());
        v.extend(self.cut);
        v.extend(self.pending);
        v.extend(self.grant);
        v
    }
    fn parse(raw: &[u8]) -> Result<Self> {
        let mut r = Cursor::new(raw);
        let s = Self {
            generation: r.u64()?,
            session: r.id()?,
            head: r.id()?,
            publication: r.id()?,
            revision: r.u64()?,
            cut: r.id()?,
            pending: r.id()?,
            grant: r.id()?,
        };
        r.end()?;
        Ok(s)
    }
    fn apply_commit(&mut self, s: &Statement, domain: usize) -> Result<()> {
        if self.generation != s.generation
            || self.session != s.session
            || self.head != s.native.parent
        {
            return Err(Error::IntegrityFailure);
        }
        self.head = s.native.head;
        if s.kind == wire::FENCE {
            self.generation = self
                .generation
                .checked_add(1)
                .ok_or(Error::IntegrityFailure)?;
            self.session = s.next_session;
            self.grant = s.next_grants[domain]
        }
        Ok(())
    }
}
#[derive(Clone, Default)]
struct Tx {
    records: [Id; 5],
    charge: u64,
    members: u64,
    bytes: u64,
}
impl Tx {
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        for r in self.records {
            v.extend(r)
        }
        for n in [self.charge, self.members, self.bytes] {
            v.extend(n.to_be_bytes())
        }
        v
    }
    fn parse(raw: &[u8]) -> Result<Self> {
        let mut r = Cursor::new(raw);
        let mut records = [ZERO; 5];
        for v in &mut records {
            *v = r.id()?
        }
        let t = Self {
            records,
            charge: r.u64()?,
            members: r.u64()?,
            bytes: r.u64()?,
        };
        r.end()?;
        Ok(t)
    }
}
pub struct Transaction {
    pub statement: Statement,
    pub records: Vec<Record>,
}
impl Transaction {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut v = Vec::new();
        blob(&mut v, &checked(self.statement.encode())?);
        v.push(self.records.len() as u8);
        for r in &self.records {
            blob(&mut v, r.bytes())
        }
        if v.len() > MAX_BODY {
            return Err(Error::Invalid);
        }
        Ok(v)
    }
    pub fn parse(raw: &[u8], pair: &Pair) -> Result<Self> {
        let mut c = Cursor::new(raw);
        let statement = checked(Statement::parse(c.blob()?))?;
        let n = c.byte()? as usize;
        if n > 5 {
            return Err(Error::Invalid);
        }
        let mut records = Vec::new();
        for _ in 0..n {
            let r = checked(Record::parse(c.blob()?, pair))?;
            if r.fields().statement != checked(statement.identity())? {
                return Err(Error::Denied);
            }
            records.push(r)
        }
        c.end()?;
        Ok(Self { statement, records })
    }
}
pub struct Observation {
    pub snapshot: Vec<u8>,
    pub records: Vec<Record>,
}
impl Observation {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut v = Vec::new();
        blob(&mut v, &self.snapshot);
        v.push(self.records.len() as u8);
        for r in &self.records {
            blob(&mut v, r.bytes())
        }
        if v.len() > MAX_BODY {
            return Err(Error::Invalid);
        }
        Ok(v)
    }
    pub fn parse(raw: &[u8], pair: &Pair) -> Result<Self> {
        let mut c = Cursor::new(raw);
        let snapshot = c.blob()?.to_vec();
        let n = c.byte()? as usize;
        if n > wire::MAX_TRANSACTIONS * 3 {
            return Err(Error::Invalid);
        }
        let mut records = Vec::new();
        for _ in 0..n {
            records.push(checked(Record::parse(c.blob()?, pair))?)
        }
        c.end()?;
        Ok(Self { snapshot, records })
    }
}

impl Store {
    pub(super) fn publication_enrolled(&self) -> Result<bool> {
        Ok(self.read(MARKER, 512)?.is_some())
    }
    fn publication_context(&self) -> Result<(Pair, usize)> {
        let raw = self.required(MARKER, 512)?;
        let mut r = Cursor::new(&raw);
        let pair = checked(Pair::parse(r.blob()?))?;
        let domain = r.byte()? as usize;
        r.end()?;
        if domain > 1 {
            return Err(Error::IntegrityFailure);
        }
        let e = self.enrollment12()?;
        let d = &pair.domains[domain];
        if pair.original[..32] != *e.pin.network()
            || d.key != *e.pin.public_key()
            || d.service != *e.pin.service()
            || d.enrollment != e.identity(&self.metrics)
        {
            return Err(Error::IntegrityFailure);
        }
        for d in &pair.domains {
            let p = super::super::protocol::Pin::new(*e.pin.network(), d.key, &self.metrics)?;
            if *p.service() != d.service {
                return Err(Error::IntegrityFailure);
            }
        }
        Ok((pair, domain))
    }
    fn publication_state(&self) -> Result<State> {
        State::parse(&self.required(STATE, 208)?)
    }
    pub(super) fn publication_funding(&self) -> Result<Funding> {
        match self.read(FUNDING, 32)? {
            Some(v) => Funding::parse(&v),
            None => Ok(Funding::default()),
        }
    }
    fn publication_tx(&self, id: &Id) -> Result<Tx> {
        Tx::parse(&self.required(&key(b't', id), 184)?)
    }
    fn publication_statement(&self, id: &Id) -> Result<Statement> {
        let raw = self
            .read(&key(b'x', id), wire::MAX_STATEMENT)?
            .ok_or(Error::MissingObject)?;
        let s = checked(Statement::parse(&raw))?;
        if checked(s.identity())? != *id {
            return Err(Error::IntegrityFailure);
        }
        Ok(s)
    }
    fn publication_record(&self, id: &Id, pair: &Pair) -> Result<Record> {
        let r = checked(Record::parse(
            &self.required(&key(b'y', id), RECORD_LEN)?,
            pair,
        ))?;
        if r.identity() != *id {
            return Err(Error::IntegrityFailure);
        }
        Ok(r)
    }
    fn publication_auth(&self, cap: &Capability12, rights: &[u8]) -> Result<()> {
        if !self.publication_enrolled()? {
            return Err(Error::Denied);
        }
        if let Err(error) = self.authorize12(cap) {
            // Preserve P3 authorization and classify only an authenticated,
            // correctly enrolled v2 WRITER from an actually older epoch.
            if error == Error::Denied && cap.fields().right == j::WRITER {
                let e = self.enrollment12()?;
                let verified = Capability12::parse(cap.bytes(), &e.pin, &self.metrics)?;
                let c = verified.fields();
                if c.namespace == e.namespace
                    && c.account == e.account
                    && c.policy == e.policy
                    && c.lane == e.lane.lane
                    && c.config == e.lane.config
                    && c.generation < self.publication_state()?.generation
                {
                    return Err(Error::Stale);
                }
            }
            return Err(error);
        }
        if !rights.contains(&cap.fields().right) {
            return Err(Error::Denied);
        }
        Ok(())
    }
    /// Authenticate the versioned header before reading or allocating its body.
    /// Each operation still checks its own rights and repeats authorization.
    pub(crate) fn authorize_publication_header(&self, cap: &Capability12) -> Result<()> {
        self.publication_auth(cap, &[j::READ, j::WRITER, j::RECOVERY])
    }
    pub(super) fn publication_check_writer(&self, cap: &Capability12) -> Result<()> {
        let s = self.publication_state()?;
        let c = cap.fields();
        if c.grant != s.grant || c.generation != s.generation || c.session != s.session {
            return Err(Error::IntegrityFailure);
        }
        Ok(())
    }
    /// Owner-local, once, before the first P3 mutation. Only ZERO may bootstrap;
    /// a genuine complete first PUBLISH must establish native authority.
    pub fn enroll_publication(&self, pair: &Pair, domain: u8, initial_head: Id) -> Result<()> {
        let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            if domain > 1 || initial_head != ZERO {
                return Err(Error::Invalid);
            }
            let mut marker = Vec::new();
            blob(&mut marker, &checked(pair.encode())?);
            marker.push(domain);
            if let Some(old) = self.read(MARKER, 512)? {
                return if old == marker {
                    Ok(())
                } else {
                    Err(Error::ImmutableConflict)
                };
            }
            let e = self.enrollment12()?;
            let d = &pair.domains[domain as usize];
            if d.key != *e.pin.public_key()
                || d.service != *e.pin.service()
                || d.enrollment != e.identity(&self.metrics)
                || pair.original[..32] != *e.pin.network()
            {
                return Err(Error::Denied);
            }
            if !self.journal_records()?.is_empty() {
                return Err(Error::ImmutableConflict);
            }
            let mut b = WriteBatch::default();
            b.put(MARKER, &marker);
            b.put(STATE, State::initial(pair, &e)?.encode());
            b.put(FUNDING, Funding::default().encode());
            self.publication_write(b)?;
            self.audit_inner()?;
            Ok(())
        })())
    }
    fn publication_write(&self, b: WriteBatch) -> Result<()> {
        self.db
            .write_opt(b, &durability())
            .map_err(|_| Error::PersistenceUncertain)?;
        self.metrics.add(metric::SYNC_BATCH, 1);
        self.barrier()
    }
    fn publication_save_record(&self, b: &mut WriteBatch, r: &Record) -> Result<()> {
        let k = key(b'y', &r.identity());
        if let Some(old) = self.read(&k, RECORD_LEN)? {
            if old != r.bytes() {
                return Err(Error::IntegrityFailure);
            }
        } else {
            b.put(k, r.bytes())
        }
        Ok(())
    }
    fn publication_new_record(
        &self,
        pair: &Pair,
        domain: usize,
        s: &Statement,
        state: &mut State,
        phase: u8,
        peer: Id,
    ) -> Result<Record> {
        let record = self.signer.publication_record(
            wire::RecordFields {
                pair: checked(pair.identity())?,
                request: s.request,
                statement: checked(s.identity())?,
                revision: state
                    .revision
                    .checked_add(1)
                    .ok_or(Error::IntegrityFailure)?,
                previous: state.cut,
                peer_record: peer,
                phase,
                domain: domain as u8,
            },
            pair,
        )?;
        state.revision = record.fields().revision;
        state.cut = record.identity();
        Ok(record)
    }
    fn publication_validate_closure(
        &self,
        s: &Statement,
        domain: usize,
        current: bool,
    ) -> Result<(u64, u64)> {
        let e = self.enrollment12()?;
        let closure = &s.closure[domain];
        let mut members = Vec::new();
        let mut total = 0u64;
        for raw in &closure.members {
            let a = Association::from_wire(raw)?;
            if self
                .read(
                    &super::key(b'O', &[&e.namespace, &a.object]),
                    super::super::protocol::MAX_OBJECT,
                )?
                .is_none()
            {
                return Err(Error::Denied);
            }
            let (r, bytes) = self.association(&a.object)?;
            if Association::from_receipt(&r) != a || bytes.len() != a.length as usize {
                return Err(Error::Denied);
            }
            total = total
                .checked_add(u64::from(a.length))
                .ok_or(Error::Invalid)?;
            members.push(a)
        }
        let mut covered = BTreeSet::new();
        for raw in &closure.sets {
            let grant: Id = raw[..32].try_into().map_err(|_| Error::Invalid)?;
            let request: Id = raw[32..].try_into().map_err(|_| Error::Invalid)?;
            let p = self.retained_protection(&grant, &request, current)?;
            let f = p.fields();
            if f.namespace != e.namespace || f.account != e.account || f.policy != e.policy {
                return Err(Error::Denied);
            }
            for member in &f.members {
                let index = members
                    .iter()
                    .position(|m| m == member)
                    .ok_or(Error::Denied)?;
                covered.insert(index);
            }
        }
        if covered.len() != members.len() {
            return Err(Error::Denied);
        }
        Ok((members.len() as u64, total))
    }
    fn publication_charge(s: &Statement, domain: usize) -> Result<u64> {
        let mut n = 1u64
            .checked_add((checked(s.encode())?.len() as u64).div_ceil(1024))
            .and_then(|n| n.checked_add(s.closure[domain].members.len() as u64))
            .ok_or(Error::Invalid)?;
        for m in &s.closure[domain].members {
            n = n
                .checked_add(u64::from(Association::from_wire(m)?.length).div_ceil(1024))
                .ok_or(Error::Invalid)?
        }
        Ok(n)
    }
    fn publication_admit(
        &self,
        b: &mut WriteBatch,
        s: &Statement,
        id: Id,
        domain: usize,
        hold: bool,
    ) -> Result<Tx> {
        let encoded = checked(s.encode())?;
        if self.read(&key(b'i', &s.request), 32)?.is_some() {
            return Err(Error::ImmutableConflict);
        }
        let (members, bytes, charge) = if hold {
            let (members, bytes) = self.publication_validate_closure(s, domain, true)?;
            (members, bytes, Self::publication_charge(s, domain)?)
        } else {
            (0, 0, 1 + (encoded.len() as u64).div_ceil(1024))
        };
        let mut f = self.publication_funding()?;
        f.spent = f.spent.checked_add(charge).ok_or(Error::Invalid)?;
        f.members = f.members.checked_add(members).ok_or(Error::Invalid)?;
        f.bytes = f.bytes.checked_add(bytes).ok_or(Error::Invalid)?;
        f.transactions = f.transactions.checked_add(1).ok_or(Error::Invalid)?;
        if f.transactions > wire::MAX_TRANSACTIONS as u64 {
            return Err(Error::Busy);
        }
        self.publication_fund_batch(b, f)?;
        b.put(key(b'x', &id), encoded);
        b.put(key(b'i', &s.request), id);
        Ok(Tx {
            records: [ZERO; 5],
            charge,
            members,
            bytes,
        })
    }
    fn publication_release(&self, b: &mut WriteBatch, tx: &mut Tx) -> Result<()> {
        let mut f = self.publication_funding()?;
        f.members = f
            .members
            .checked_sub(tx.members)
            .ok_or(Error::IntegrityFailure)?;
        f.bytes = f
            .bytes
            .checked_sub(tx.bytes)
            .ok_or(Error::IntegrityFailure)?;
        self.publication_fund_batch(b, f)?;
        tx.members = 0;
        tx.bytes = 0;
        Ok(())
    }
    fn publication_check_candidate(
        &self,
        pair: &Pair,
        domain: usize,
        s: &Statement,
        state: &State,
    ) -> Result<()> {
        if s.pair != checked(pair.identity())?
            || s.generation != state.generation
            || s.session != state.session
            || s.native.parent != state.head
            || state.pending != ZERO
        {
            return Err(Error::ImmutableConflict);
        }
        if s.kind == wire::FENCE {
            let e = self.enrollment12()?;
            let mut expected = Vec::new();
            e.initial(&self.metrics).encode(&mut expected);
            if expected != s.expected[domain]
                || [
                    e.lane.writer_grant,
                    e.lane.read_grant,
                    e.lane.recovery_grant,
                    state.grant,
                ]
                .contains(&s.next_grants[domain])
            {
                return Err(Error::Denied);
            }
        }
        Ok(())
    }
    pub fn publication_prepare(
        &self,
        cap: &Capability12,
        s: &Statement,
        peer: Option<&Record>,
    ) -> Result<Record> {
        self.publication_auth(
            cap,
            &[if s.kind == wire::FENCE {
                j::RECOVERY
            } else {
                j::WRITER
            }],
        )?;
        #[cfg(any(test, feature = "s12h-coordinator"))]
        self.s12h_prepare_pause(s, peer)?;
        let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            self.publication_auth(
                cap,
                &[if s.kind == wire::FENCE {
                    j::RECOVERY
                } else {
                    j::WRITER
                }],
            )?;
            let (pair, domain) = self.publication_context()?;
            let id = checked(s.identity())?;
            if let Some(raw) = self.read(&key(b't', &id), 184)? {
                let tx = Tx::parse(&raw)?;
                let index = domain;
                if (domain == 0 && peer.is_some())
                    || (domain == 1 && peer.map(Record::identity) != Some(tx.records[0]))
                {
                    return Err(Error::ImmutableConflict);
                }
                if tx.records[index] != ZERO {
                    return self.publication_record(&tx.records[index], &pair);
                }
                return Err(Error::ImmutableConflict);
            }
            let mut state = self.publication_state()?;
            self.publication_check_candidate(&pair, domain, s, &state)?;
            let peer_id = if domain == 0 {
                if peer.is_some() {
                    return Err(Error::Invalid);
                }
                ZERO
            } else {
                let p = peer.ok_or(Error::Invalid)?;
                checked(p.matches(s, wire::PREPARED_A))?;
                p.identity()
            };
            let mut b = WriteBatch::default();
            let mut tx = self.publication_admit(&mut b, s, id, domain, true)?;
            if let Some(p) = peer {
                self.publication_save_record(&mut b, p)?;
                tx.records[0] = p.identity()
            }
            let record = self.publication_new_record(
                &pair,
                domain,
                s,
                &mut state,
                if domain == 0 {
                    wire::PREPARED_A
                } else {
                    wire::PREPARED_B
                },
                peer_id,
            )?;
            tx.records[domain] = record.identity();
            state.pending = id;
            self.publication_save_record(&mut b, &record)?;
            b.put(key(b't', &id), tx.encode());
            b.put(STATE, state.encode());
            self.publication_write(b)?;
            self.audit_inner()?;
            Ok(record)
        })())
    }
    pub fn publication_decide(
        &self,
        cap: &Capability12,
        id: Id,
        peer: Option<&Record>,
        commit: bool,
    ) -> Result<Record> {
        self.publication_auth(
            cap,
            if commit {
                &[j::WRITER, j::RECOVERY]
            } else {
                &[j::RECOVERY]
            },
        )?;
        let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            self.publication_auth(cap, &[j::WRITER, j::RECOVERY])?;
            let (pair, domain) = self.publication_context()?;
            if domain != 0 {
                return Err(Error::Denied);
            }
            let s = self.publication_statement(&id)?;
            if s.kind == wire::FENCE {
                self.publication_auth(cap, &[j::RECOVERY])?;
            }
            if commit {
                self.publication_auth(
                    cap,
                    &[if s.kind == wire::FENCE {
                        j::RECOVERY
                    } else {
                        j::WRITER
                    }],
                )?
            }
            let mut tx = self.publication_tx(&id)?;
            if tx.records[2] != ZERO {
                let r = self.publication_record(&tx.records[2], &pair)?;
                return if r.fields().phase == if commit { wire::COMMIT } else { wire::ABORT }
                    && (!commit || peer.map(Record::identity) == Some(r.fields().peer_record))
                {
                    Ok(r)
                } else {
                    Err(Error::ImmutableConflict)
                };
            }
            let mut state = self.publication_state()?;
            if state.pending != id || tx.records[0] == ZERO {
                return Err(Error::ImmutableConflict);
            }
            let mut b = WriteBatch::default();
            let peer_id = if commit {
                let p = peer.ok_or(Error::Invalid)?;
                checked(p.matches(&s, wire::PREPARED_B))?;
                if p.fields().peer_record != tx.records[0] {
                    return Err(Error::Denied);
                }
                self.publication_save_record(&mut b, p)?;
                tx.records[1] = p.identity();
                p.identity()
            } else {
                tx.records[0]
            };
            let r = self.publication_new_record(
                &pair,
                domain,
                &s,
                &mut state,
                if commit { wire::COMMIT } else { wire::ABORT },
                peer_id,
            )?;
            tx.records[2] = r.identity();
            if commit {
                state.apply_commit(&s, domain)?;
                self.publication_registry(&mut b, &s, domain, &state)?
            }
            self.publication_save_record(&mut b, &r)?;
            b.put(key(b't', &id), tx.encode());
            b.put(STATE, state.encode());
            self.publication_write(b)?;
            self.audit_inner()?;
            Ok(r)
        })())
    }
    pub fn publication_resolve(
        &self,
        cap: &Capability12,
        s: &Statement,
        prepare: &Record,
        decision: &Record,
    ) -> Result<Record> {
        self.publication_auth(cap, &[j::WRITER, j::RECOVERY])?;
        let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            self.publication_auth(cap, &[j::WRITER, j::RECOVERY])?;
            let (pair, domain) = self.publication_context()?;
            if domain != 1 {
                return Err(Error::Denied);
            }
            let id = checked(s.identity())?;
            if s.kind == wire::FENCE {
                self.publication_auth(cap, &[j::RECOVERY])?;
            }
            checked(prepare.matches(s, wire::PREPARED_A))?;
            let commit = decision.fields().phase == wire::COMMIT;
            if !commit && decision.fields().phase != wire::ABORT {
                return Err(Error::Denied);
            }
            checked(decision.matches(s, if commit { wire::COMMIT } else { wire::ABORT }))?;
            let mut state = self.publication_state()?;
            let mut b = WriteBatch::default();
            let mut tx = if let Some(raw) = self.read(&key(b't', &id), 184)? {
                Tx::parse(&raw)?
            } else {
                if commit || decision.fields().peer_record != prepare.identity() {
                    return Err(Error::Denied);
                }
                self.publication_check_candidate(&pair, domain, s, &state)?;
                self.publication_admit(&mut b, s, id, domain, false)?
            };
            if tx.records[3] != ZERO {
                let r = self.publication_record(&tx.records[3], &pair)?;
                return if r.fields().peer_record == decision.identity() {
                    Ok(r)
                } else {
                    Err(Error::ImmutableConflict)
                };
            }
            if (state.pending != id && state.pending != ZERO)
                || (!commit && decision.fields().peer_record != prepare.identity())
                || decision.fields().previous != prepare.identity()
            {
                return Err(Error::Denied);
            }
            if commit && (tx.records[1] == ZERO || decision.fields().peer_record != tx.records[1]) {
                return Err(Error::Denied);
            }
            tx.records[0] = prepare.identity();
            tx.records[2] = decision.identity();
            self.publication_save_record(&mut b, prepare)?;
            self.publication_save_record(&mut b, decision)?;
            let r = self.publication_new_record(
                &pair,
                domain,
                s,
                &mut state,
                if commit {
                    wire::RESOLVED_COMMIT
                } else {
                    wire::RESOLVED_ABORT
                },
                decision.identity(),
            )?;
            tx.records[3] = r.identity();
            if commit {
                state.apply_commit(s, domain)?;
                state.publication = id;
                self.publication_registry(&mut b, s, domain, &state)?
            }
            state.pending = ZERO;
            if tx.members != 0 {
                self.publication_release(&mut b, &mut tx)?
            }
            self.publication_save_record(&mut b, &r)?;
            b.put(key(b't', &id), tx.encode());
            b.put(STATE, state.encode());
            self.publication_write(b)?;
            self.audit_inner()?;
            Ok(r)
        })())
    }
    pub fn publication_settle(&self, cap: &Capability12, id: Id, peer: &Record) -> Result<Record> {
        self.publication_auth(cap, &[j::WRITER, j::RECOVERY])?;
        let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            self.publication_auth(cap, &[j::WRITER, j::RECOVERY])?;
            let (pair, domain) = self.publication_context()?;
            if domain != 0 {
                return Err(Error::Denied);
            }
            let s = self.publication_statement(&id)?;
            if s.kind == wire::FENCE {
                self.publication_auth(cap, &[j::RECOVERY])?;
            }
            let mut tx = self.publication_tx(&id)?;
            if tx.records[4] != ZERO {
                let r = self.publication_record(&tx.records[4], &pair)?;
                return if r.fields().peer_record == peer.identity() {
                    Ok(r)
                } else {
                    Err(Error::ImmutableConflict)
                };
            }
            let mut state = self.publication_state()?;
            if state.pending != id || tx.records[2] == ZERO {
                return Err(Error::ImmutableConflict);
            }
            let decision = self.publication_record(&tx.records[2], &pair)?;
            let commit = decision.fields().phase == wire::COMMIT;
            checked(peer.matches(
                &s,
                if commit {
                    wire::RESOLVED_COMMIT
                } else {
                    wire::RESOLVED_ABORT
                },
            ))?;
            if peer.fields().peer_record != decision.identity() {
                return Err(Error::Denied);
            }
            let mut b = WriteBatch::default();
            self.publication_save_record(&mut b, peer)?;
            tx.records[3] = peer.identity();
            let r = self.publication_new_record(
                &pair,
                domain,
                &s,
                &mut state,
                if commit {
                    wire::SETTLED_COMMIT
                } else {
                    wire::SETTLED_ABORT
                },
                peer.identity(),
            )?;
            tx.records[4] = r.identity();
            if commit {
                state.publication = id
            }
            state.pending = ZERO;
            self.publication_release(&mut b, &mut tx)?;
            self.publication_save_record(&mut b, &r)?;
            b.put(key(b't', &id), tx.encode());
            b.put(STATE, state.encode());
            self.publication_write(b)?;
            self.audit_inner()?;
            Ok(r)
        })())
    }
    fn publication_registry(
        &self,
        b: &mut WriteBatch,
        s: &Statement,
        domain: usize,
        state: &State,
    ) -> Result<()> {
        if s.kind != wire::FENCE {
            return Ok(());
        }
        let e = self.enrollment12()?;
        let cap = self.signer.journal_capability(j::CapabilityFields {
            namespace: e.namespace,
            account: e.account,
            policy: e.policy,
            lane: e.lane.lane,
            config: e.lane.config,
            grant: s.next_grants[domain],
            session: state.session,
            generation: state.generation,
            right: j::WRITER,
        })?;
        b.put(j::REGISTRY, cap.bytes());
        Ok(())
    }
    fn publication_ready(&self, state: &State, domain: usize) -> Result<bool> {
        if state.pending != ZERO || state.publication == ZERO {
            return Ok(false);
        }
        let s = self.publication_statement(&state.publication)?;
        match self.publication_validate_closure(&s, domain, true) {
            Ok(_) => Ok(true),
            Err(Error::Denied | Error::Invalid | Error::ImmutableConflict) => Ok(false),
            Err(e) => Err(e),
        }
    }
    pub fn publication_observe(
        &self,
        cap: &Capability12,
        challenge: Id,
        floor_revision: u64,
        floor_cut: Id,
    ) -> Result<Observation> {
        self.publication_auth(cap, &[j::READ, j::RECOVERY, j::WRITER])?;
        let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            let (pair, domain) = self.publication_context()?;
            let state = self.publication_state()?;
            let mut records = self.publication_local_records(&pair, domain)?;
            if floor_revision > state.revision {
                return Err(Error::ImmutableConflict);
            }
            let floor = if floor_revision == 0 {
                checked(pair.identity())?
            } else {
                records
                    .iter()
                    .find(|r| r.fields().revision == floor_revision)
                    .ok_or(Error::IntegrityFailure)?
                    .identity()
            };
            if floor != floor_cut {
                return Err(Error::ImmutableConflict);
            }
            records.retain(|r| r.fields().revision > floor_revision);
            let snapshot = self.signer.publication_snapshot(wire::SnapshotFields {
                pair: checked(pair.identity())?,
                challenge,
                generation: state.generation,
                session: state.session,
                head: state.head,
                publication: state.publication,
                revision: state.revision,
                cut: state.cut,
                pending: state.pending,
                ready: self.publication_ready(&state, domain)?,
                domain: domain as u8,
            })?;
            Ok(Observation { snapshot, records })
        })())
    }
    pub fn publication_get(&self, cap: &Capability12, id: Id) -> Result<Transaction> {
        self.publication_auth(cap, &[j::READ, j::RECOVERY, j::WRITER])?;
        let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            let (pair, _) = self.publication_context()?;
            let statement = self.publication_statement(&id)?;
            let tx = self.publication_tx(&id)?;
            let mut records = Vec::new();
            for id in tx.records {
                if id != ZERO {
                    records.push(self.publication_record(&id, &pair)?)
                }
            }
            Ok(Transaction { statement, records })
        })())
    }
    pub fn publication_current(&self, cap: &Capability12) -> Result<Transaction> {
        self.publication_auth(cap, &[j::READ, j::RECOVERY, j::WRITER])?;
        let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            let (pair, _) = self.publication_context()?;
            let state = self.publication_state()?;
            if state.publication == ZERO {
                return Err(Error::MissingObject);
            }
            let statement = self.publication_statement(&state.publication)?;
            let tx = self.publication_tx(&state.publication)?;
            let mut records = Vec::new();
            for id in tx.records {
                if id != ZERO {
                    records.push(self.publication_record(&id, &pair)?)
                }
            }
            Ok(Transaction { statement, records })
        })())
    }
    pub fn publication_writer(
        &self,
        cap: &Capability12,
        committed: &wire::Committed,
    ) -> Result<Capability12> {
        self.publication_auth(cap, &[j::RECOVERY])?;
        let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            let (pair, domain) = self.publication_context()?;
            let state = self.publication_state()?;
            let s = committed.statement();
            if s.kind != wire::FENCE
                || s.pair != checked(pair.identity())?
                || checked(s.identity())? != state.publication
                || s.next_session != state.session
                || s.next_grants[domain] != state.grant
                || s.generation.checked_add(1) != Some(state.generation)
                || !self.publication_ready(&state, domain)?
            {
                return Err(Error::Denied);
            }
            j::Capability12::parse(
                &self.required(j::REGISTRY, j::CAP_LEN12)?,
                &self.signer.pin,
                &self.metrics,
            )
        })())
    }
    fn publication_local_records(&self, pair: &Pair, domain: usize) -> Result<Vec<Record>> {
        let mut it = self.db.raw_iterator();
        it.seek(b"y\x01");
        let mut rows = Vec::new();
        let mut seen = 0;
        while it.valid() && it.key().is_some_and(|k| k.starts_with(b"y\x01")) {
            seen += 1;
            if seen > wire::MAX_TRANSACTIONS * 5 {
                return Err(Error::IntegrityFailure);
            }
            let r = checked(Record::parse(
                it.value().ok_or(Error::IntegrityFailure)?,
                pair,
            ))?;
            if r.fields().domain as usize == domain {
                rows.push(r)
            }
            it.next()
        }
        it.status().map_err(|_| Error::IntegrityFailure)?;
        rows.sort_by_key(|r| r.fields().revision);
        Ok(rows)
    }
    pub(super) fn publication_key(&self, k: &[u8], v: &[u8]) -> bool {
        (k == MARKER && v.len() <= 512)
            || (k == STATE && v.len() == 208)
            || (k == FUNDING && v.len() == 32)
            || (k.len() == 34
                && match k[0] {
                    b'x' => v.len() <= wire::MAX_STATEMENT,
                    b'y' => v.len() == RECORD_LEN,
                    b't' => v.len() == 184,
                    b'i' => v.len() == 32,
                    _ => false,
                })
    }
    pub(super) fn publication_audit(&self) -> Result<()> {
        if !self.publication_enrolled()? {
            let mut it = self.db.raw_iterator();
            it.seek_to_first();
            while it.valid() {
                if self.publication_key(
                    it.key().ok_or(Error::IntegrityFailure)?,
                    it.value().ok_or(Error::IntegrityFailure)?,
                ) {
                    return Err(Error::IntegrityFailure);
                }
                it.next()
            }
            return it.status().map_err(|_| Error::IntegrityFailure);
        }
        let (pair, domain) = self.publication_context()?;
        let e = self.enrollment12()?;
        let mut state = State::initial(&pair, &e)?;
        let mut transactions = BTreeMap::new();
        let mut expected_keys = BTreeSet::new();
        for k in [MARKER, STATE, FUNDING] {
            expected_keys.insert(k.to_vec());
        }
        let mut funding = Funding::default();
        let mut it = self.db.raw_iterator();
        it.seek(b"t\x01");
        while it.valid() && it.key().is_some_and(|k| k.starts_with(b"t\x01")) {
            if transactions.len() >= wire::MAX_TRANSACTIONS {
                return Err(Error::IntegrityFailure);
            }
            let k = it.key().ok_or(Error::IntegrityFailure)?;
            let id: Id = k
                .get(2..)
                .ok_or(Error::IntegrityFailure)?
                .try_into()
                .map_err(|_| Error::IntegrityFailure)?;
            let tx = Tx::parse(it.value().ok_or(Error::IntegrityFailure)?)?;
            let s = self.publication_statement(&id)?;
            if s.pair != checked(pair.identity())?
                || self.required(&key(b'i', &s.request), 32)? != id
            {
                return Err(Error::IntegrityFailure);
            }
            let prepared = tx.records[domain] != ZERO;
            let charge = if prepared {
                Self::publication_charge(&s, domain)?
            } else {
                1 + (checked(s.encode())?.len() as u64).div_ceil(1024)
            };
            if charge != tx.charge {
                return Err(Error::IntegrityFailure);
            }
            if prepared {
                self.publication_validate_closure(&s, domain, false)?;
            } else if domain != 1 || tx.records[3] == ZERO {
                return Err(Error::IntegrityFailure);
            }
            let terminal = if domain == 0 {
                tx.records[4] != ZERO
            } else {
                tx.records[3] != ZERO
            };
            let expected_hold = if prepared && !terminal {
                let members = s.closure[domain].members.len() as u64;
                let bytes = s.closure[domain].members.iter().try_fold(0u64, |n, m| {
                    n.checked_add(u64::from(Association::from_wire(m)?.length))
                        .ok_or(Error::IntegrityFailure)
                })?;
                (members, bytes)
            } else {
                (0, 0)
            };
            if (tx.members, tx.bytes) != expected_hold {
                return Err(Error::IntegrityFailure);
            }
            funding.spent = funding
                .spent
                .checked_add(charge)
                .ok_or(Error::IntegrityFailure)?;
            funding.members = funding
                .members
                .checked_add(tx.members)
                .ok_or(Error::IntegrityFailure)?;
            funding.bytes = funding
                .bytes
                .checked_add(tx.bytes)
                .ok_or(Error::IntegrityFailure)?;
            funding.transactions += 1;
            for prefix in [b't', b'x'] {
                expected_keys.insert(key(prefix, &id));
            }
            expected_keys.insert(key(b'i', &s.request));
            let phases = [wire::PREPARED_A, wire::PREPARED_B, 0, 0, 0];
            for (index, id) in tx.records.iter().enumerate() {
                if *id == ZERO {
                    continue;
                }
                let r = self.publication_record(id, &pair)?;
                checked(r.matches(
                    &s,
                    if index == 2 {
                        if r.fields().phase == wire::COMMIT {
                            wire::COMMIT
                        } else {
                            wire::ABORT
                        }
                    } else if index == 3 {
                        if r.fields().phase == wire::RESOLVED_COMMIT {
                            wire::RESOLVED_COMMIT
                        } else {
                            wire::RESOLVED_ABORT
                        }
                    } else if index == 4 {
                        if r.fields().phase == wire::SETTLED_COMMIT {
                            wire::SETTLED_COMMIT
                        } else {
                            wire::SETTLED_ABORT
                        }
                    } else {
                        phases[index]
                    },
                ))?;
                expected_keys.insert(key(b'y', id));
            }
            for (index, previous) in [(1, 0), (3, 2), (4, 3)] {
                if tx.records[index] != ZERO {
                    let r = self.publication_record(&tx.records[index], &pair)?;
                    if r.fields().peer_record != tx.records[previous] {
                        return Err(Error::IntegrityFailure);
                    }
                }
            }
            if tx.records[2] != ZERO {
                let r = self.publication_record(&tx.records[2], &pair)?;
                if r.fields().peer_record
                    != tx.records[if r.fields().phase == wire::COMMIT {
                        1
                    } else {
                        0
                    }]
                {
                    return Err(Error::IntegrityFailure);
                }
            }
            for (old, new) in [(0, 2), (2, 4), (1, 3)] {
                if tx.records[old] != ZERO && tx.records[new] != ZERO {
                    let a = self.publication_record(&tx.records[old], &pair)?;
                    let b = self.publication_record(&tx.records[new], &pair)?;
                    if b.fields().previous != a.identity()
                        || a.fields().revision.checked_add(1) != Some(b.fields().revision)
                    {
                        return Err(Error::IntegrityFailure);
                    }
                }
            }
            transactions.insert(id, (s, tx));
            it.next();
        }
        it.status().map_err(|_| Error::IntegrityFailure)?;
        for r in self.publication_local_records(&pair, domain)? {
            let (s, tx) = transactions
                .get(&r.fields().statement)
                .ok_or(Error::IntegrityFailure)?;
            if r.fields().revision != state.revision + 1 || r.fields().previous != state.cut {
                return Err(Error::IntegrityFailure);
            }
            let id = checked(s.identity())?;
            match r.fields().phase {
                wire::PREPARED_A | wire::PREPARED_B => {
                    self.publication_check_candidate(&pair, domain, s, &state)
                        .map_err(|_| Error::IntegrityFailure)?;
                    state.pending = id
                }
                wire::COMMIT => {
                    if state.pending != id {
                        return Err(Error::IntegrityFailure);
                    }
                    state.apply_commit(s, domain)?
                }
                wire::ABORT => {
                    if state.pending != id {
                        return Err(Error::IntegrityFailure);
                    }
                }
                wire::RESOLVED_COMMIT => {
                    if state.pending != id {
                        return Err(Error::IntegrityFailure);
                    }
                    state.apply_commit(s, domain)?;
                    state.publication = id;
                    state.pending = ZERO
                }
                wire::RESOLVED_ABORT => {
                    if state.pending != id {
                        if tx.records[1] != ZERO {
                            return Err(Error::IntegrityFailure);
                        }
                        self.publication_check_candidate(&pair, domain, s, &state)
                            .map_err(|_| Error::IntegrityFailure)?;
                    }
                    state.pending = ZERO
                }
                wire::SETTLED_COMMIT => {
                    if state.pending != id {
                        return Err(Error::IntegrityFailure);
                    }
                    state.publication = id;
                    state.pending = ZERO
                }
                wire::SETTLED_ABORT => {
                    if state.pending != id {
                        return Err(Error::IntegrityFailure);
                    }
                    state.pending = ZERO
                }
                _ => return Err(Error::IntegrityFailure),
            }
            state.revision = r.fields().revision;
            state.cut = r.identity();
        }
        if state != self.publication_state()? || funding != self.publication_funding()? {
            return Err(Error::IntegrityFailure);
        }
        let cap = Capability12::parse(
            &self.required(j::REGISTRY, j::CAP_LEN12)?,
            &self.signer.pin,
            &self.metrics,
        )?;
        self.publication_check_writer(&cap)?;
        let mut actual = BTreeSet::new();
        let mut bytes = 0usize;
        let mut it = self.db.raw_iterator();
        it.seek_to_first();
        while it.valid() {
            let k = it.key().ok_or(Error::IntegrityFailure)?;
            let v = it.value().ok_or(Error::IntegrityFailure)?;
            if self.publication_key(k, v) {
                actual.insert(k.to_vec());
                bytes = bytes
                    .checked_add(k.len() + v.len())
                    .ok_or(Error::IntegrityFailure)?;
            }
            it.next()
        }
        it.status().map_err(|_| Error::IntegrityFailure)?;
        if actual != expected_keys || bytes > wire::RESERVED_METADATA {
            return Err(Error::IntegrityFailure);
        }
        Ok(())
    }
    #[cfg(test)]
    pub fn test_publication_oracle(&self) -> Result<[u64; 8]> {
        let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.audit_inner()?;
        let (_, domain) = self.publication_context()?;
        let s = self.publication_state()?;
        let f = self.publication_funding()?;
        Ok([
            f.spent,
            f.members,
            f.bytes,
            f.transactions,
            s.generation,
            s.revision,
            u64::from(s.pending != ZERO),
            u64::from(self.publication_ready(&s, domain)?),
        ])
    }
    #[cfg(test)]
    pub fn test_publication_metadata(&self) -> Result<[u64; 2]> {
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.audit_inner()?;
        let mut rows = 0u64;
        let mut bytes = 0u64;
        let mut iterator = self.db.raw_iterator();
        iterator.seek_to_first();
        while iterator.valid() {
            let key = iterator.key().ok_or(Error::IntegrityFailure)?;
            let value = iterator.value().ok_or(Error::IntegrityFailure)?;
            if self.publication_key(key, value) {
                rows += 1;
                bytes = bytes
                    .checked_add((key.len() + value.len()) as u64)
                    .ok_or(Error::IntegrityFailure)?;
            }
            iterator.next();
        }
        iterator.status().map_err(|_| Error::IntegrityFailure)?;
        Ok([rows, bytes])
    }
}

pub struct Header {
    pub op: u8,
    pub capability: Capability12,
    pub query: Id,
    pub length: usize,
}
impl Header {
    pub fn parse(
        declared: usize,
        raw: &[u8],
        pin: &super::super::protocol::Pin,
        m: &super::super::Metrics,
    ) -> Result<Self> {
        if raw.len() != HEADER
            || &raw[..9] != b"PNDRPUBQ\x01"
            || !(PREPARE..=CURRENT).contains(&raw[9])
        {
            return Err(Error::Invalid);
        }
        let length =
            u32::from_be_bytes(raw[412..416].try_into().map_err(|_| Error::Invalid)?) as usize;
        if length > MAX_BODY
            || HEADER.checked_add(length) != Some(declared)
            || declared + 4 > MAX_WIRE
        {
            return Err(Error::Invalid);
        }
        let capability = Capability12::parse(&raw[10..380], pin, m)?;
        let query = raw[380..412].try_into().map_err(|_| Error::Invalid)?;
        Ok(Self {
            op: raw[9],
            capability,
            query,
            length,
        })
    }
}
pub fn request(op: u8, cap: &Capability12, query: Id, body: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if !(PREPARE..=CURRENT).contains(&op) || body.len() > MAX_BODY {
        return Err(Error::Invalid);
    }
    let mut v = Zeroizing::new(((HEADER + body.len()) as u32).to_be_bytes().to_vec());
    v.extend(b"PNDRPUBQ\x01");
    v.push(op);
    v.extend(cap.bytes());
    v.extend(query);
    v.extend((body.len() as u32).to_be_bytes());
    v.extend(body);
    Ok(v)
}
pub fn prepare_body(s: &Statement, peer: Option<&Record>) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    blob(&mut v, &checked(s.encode())?);
    blob(&mut v, peer.map_or(&[], Record::bytes));
    Ok(v)
}
pub fn decide_body(id: Id, peer: Option<&Record>) -> Vec<u8> {
    let mut v = id.to_vec();
    blob(&mut v, peer.map_or(&[], Record::bytes));
    v
}
pub fn resolve_body(s: &Statement, a: &Record, d: &Record) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    blob(&mut v, &checked(s.encode())?);
    blob(&mut v, a.bytes());
    blob(&mut v, d.bytes());
    Ok(v)
}
pub fn settle_body(id: Id, r: &Record) -> Vec<u8> {
    let mut v = id.to_vec();
    blob(&mut v, r.bytes());
    v
}
pub fn observe_body(revision: u64, cut: Id) -> Vec<u8> {
    let mut v = revision.to_be_bytes().to_vec();
    v.extend(cut);
    v
}
pub fn writer_body(c: &wire::Committed) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    blob(&mut v, &checked(c.statement().encode())?);
    for r in c.records() {
        blob(&mut v, r.bytes())
    }
    Ok(v)
}
impl Store {
    pub fn handle_publication(&self, h: &Header, body: &[u8]) -> Result<Vec<u8>> {
        if body.len() != h.length {
            return Err(Error::Invalid);
        }
        self.authorize_publication_header(&h.capability)?;
        let (pair, _) = self.publication_context()?;
        let mut r = Cursor::new(body);
        let out = match h.op {
            PREPARE => {
                let s = checked(Statement::parse(r.blob()?))?;
                let p = r.blob()?;
                let peer = if p.is_empty() {
                    None
                } else {
                    Some(checked(Record::parse(p, &pair))?)
                };
                r.end()?;
                self.publication_prepare(&h.capability, &s, peer.as_ref())?
                    .bytes()
                    .to_vec()
            }
            COMMIT | ABORT => {
                let id = r.id()?;
                let p = r.blob()?;
                let peer = if p.is_empty() {
                    None
                } else {
                    Some(checked(Record::parse(p, &pair))?)
                };
                r.end()?;
                self.publication_decide(&h.capability, id, peer.as_ref(), h.op == COMMIT)?
                    .bytes()
                    .to_vec()
            }
            RESOLVE => {
                let s = checked(Statement::parse(r.blob()?))?;
                let a = checked(Record::parse(r.blob()?, &pair))?;
                let d = checked(Record::parse(r.blob()?, &pair))?;
                r.end()?;
                self.publication_resolve(&h.capability, &s, &a, &d)?
                    .bytes()
                    .to_vec()
            }
            SETTLE => {
                let id = r.id()?;
                let p = checked(Record::parse(r.blob()?, &pair))?;
                r.end()?;
                self.publication_settle(&h.capability, id, &p)?
                    .bytes()
                    .to_vec()
            }
            OBSERVE => {
                let revision = r.u64()?;
                let cut = r.id()?;
                r.end()?;
                self.publication_observe(&h.capability, h.query, revision, cut)?
                    .encode()?
            }
            GET => {
                let id = r.id()?;
                r.end()?;
                self.publication_get(&h.capability, id)?.encode()?
            }
            CURRENT => {
                r.end()?;
                self.publication_current(&h.capability)?.encode()?
            }
            WRITER => {
                let s = checked(Statement::parse(r.blob()?))?;
                let mut raw = Vec::new();
                for _ in 0..5 {
                    raw.push(r.blob()?)
                }
                r.end()?;
                let c = checked(wire::Committed::verify(
                    &pair,
                    s,
                    [raw[0], raw[1], raw[2], raw[3], raw[4]],
                ))?;
                self.publication_writer(&h.capability, &c)?.bytes().to_vec()
            }
            _ => return Err(Error::Invalid),
        };
        Ok(out)
    }
}
pub(crate) fn response(op: u8, query: &Id, value: Result<Vec<u8>>) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(vec![0; 4]);
    v.extend(b"PNDRPUBR\x01");
    v.push(op);
    v.push(value.as_ref().err().map_or(0, |e| *e as u8));
    v.extend(query);
    if let Ok(bytes) = value {
        v.extend(bytes)
    }
    let n = (v.len() - 4) as u32;
    v[..4].copy_from_slice(&n.to_be_bytes());
    v
}
pub fn response_body<'a>(raw: &'a [u8], op: u8, query: &Id) -> Result<&'a [u8]> {
    if raw.len() < 47
        || raw.len() > MAX_BODY + 47
        || u32::from_be_bytes(raw[..4].try_into().map_err(|_| Error::Invalid)?) as usize
            != raw.len() - 4
        || &raw[4..13] != b"PNDRPUBR\x01"
        || raw[13] != op
        || raw[15..47] != *query
    {
        return Err(Error::Invalid);
    }
    if raw[14] != 0 {
        if raw.len() != 47 {
            return Err(Error::Invalid);
        }
        return Err(if raw[14] == 9 {
            Error::Stale
        } else {
            Error::from_byte(raw[14]).ok_or(Error::Invalid)?
        });
    }
    Ok(&raw[47..])
}
